"""Database engine, session factory, and boot-time auto-migration."""
from __future__ import annotations

import logging
import re
from collections.abc import AsyncGenerator

from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from api.core.config import get_settings

log = logging.getLogger("open-ctem.db")

_engine = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


# The web app's sessions: a transaction left open this long is ended by Postgres, so a forgotten one can't hold
# locks (and every query queued behind them) for minutes. Workers don't get it: a sync may page an API mid-transaction.
IDLE_IN_TRANSACTION_MS = 300_000


def _make_engine():
    settings = get_settings()
    extra = {}
    if settings.database_url.startswith("postgresql+asyncpg"):
        extra["connect_args"] = {"server_settings": {"idle_in_transaction_session_timeout": str(IDLE_IN_TRANSACTION_MS)}}
    return create_async_engine(
        settings.database_url,
        pool_pre_ping=True,
        pool_size=20,
        max_overflow=40,
        echo=settings.debug,
        **extra,
    )


async def init_db() -> None:
    """
    Boot-time schema management:
      1. create_all  -- creates any tables that don't exist yet
      2. _evolve     -- adds missing columns and indexes to existing tables
    No manual SQL ever needed after a code upgrade.
    """
    global _engine, _session_factory

    _engine = _make_engine()
    _session_factory = async_sessionmaker(_engine, expire_on_commit=False)

    # Import every model module so their tables register with Base.metadata
    from api.models.base import Base  # noqa: PLC0415
    import api.models.user          # noqa: F401
    import api.models.device        # noqa: F401
    import api.models.vuln          # noqa: F401
    import api.models.vuln_scope    # noqa: F401 -- a scoped Vulnerabilities list's saved counts
    import api.models.risk          # noqa: F401 -- includes ThirdPartyRisk/Gap + RiskException
    import api.models.integration   # noqa: F401
    import api.models.tag           # noqa: F401
    import api.models.settings      # noqa: F401
    import api.models.identity      # noqa: F401
    import api.models.idv           # noqa: F401 -- identity verification (Persona)
    import api.models.ip_history    # noqa: F401 -- IP address usage history
    import api.models.collector     # noqa: F401
    import api.models.grc           # noqa: F401
    import api.models.rules         # noqa: F401
    import api.models.dashboard     # noqa: F401
    import api.models.tag_role      # noqa: F401
    import api.models.user_access   # noqa: F401
    import api.models.software      # noqa: F401
    import api.models.hardening     # noqa: F401
    import api.models.posture_request     # noqa: F401
    import api.models.edr_policy    # noqa: F401
    import api.models.alert_feed    # noqa: F401
    import api.models.alert_action  # noqa: F401
    import api.models.alert_allow   # noqa: F401
    import api.models.alert_suppress   # noqa: F401 -- alerts suppressed for the whole team
    import api.models.posture_exception   # noqa: F401
    import api.models.finding_history     # noqa: F401
    import api.models.zscaler       # noqa: F401
    import api.models.hunt_data     # noqa: F401
    import api.models.cloud         # noqa: F401
    import api.models.attack_surface   # noqa: F401 -- External Attack Surface ranges and egress decisions
    import api.models.fortigate   # noqa: F401 -- FortiGates and their live WAN links (FortiManager)
    import api.models.utilization   # noqa: F401
    import api.models.snapshot      # noqa: F401
    import api.models.threat_rule   # noqa: F401
    import api.models.rfi           # noqa: F401 -- requests for information sent as links
    import api.models.report_template  # noqa: F401 -- PowerPoint report templates
    import api.models.asset           # noqa: F401 -- Asset Management undo snapshots
    import api.models.priority        # noqa: F401 -- the Priority Calculator's derived inputs
    import api.models.incident        # noqa: F401 -- saved hunts and Cyber Incidents
    import api.models.directory_sid   # noqa: F401 -- which account or group each AD SID names

    # Enum values must be added outside any transaction (Postgres requirement)
    async with _engine.connect() as conn:
        ac = await conn.execution_options(isolation_level="AUTOCOMMIT")
        await ac.run_sync(_evolve_enums, Base.metadata)

    async with _engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            # app, worker, and beat boot together; let one migrate while the others wait
            await conn.execute(text("SELECT pg_advisory_xact_lock(7243105)"))
        await conn.run_sync(Base.metadata.create_all)   # new tables only
        await conn.run_sync(_evolve, Base.metadata)      # columns + indexes for existing
        if MISSING_COLUMNS:   # stop here (and roll back): a deploy must not go on to start code that reads them
            raise RuntimeError("auto-migrate could not add " + ", ".join(sorted(MISSING_COLUMNS))
                               + ": a long transaction holds the table; try again when it ends")
        if "roles.grants_seal" in ADDED_COLUMNS:
            # The upgrade to 1.35.0: custom roles made before it move onto the permission catalog in the transaction
            # that adds the column, so both land or neither does (and the next boot tries again)
            from sqlalchemy.ext.asyncio import AsyncSession
            from api.core.seed import _legacy_custom_roles
            try:
                async with AsyncSession(bind=conn) as s:
                    await _legacy_custom_roles(s)
            finally:
                ADDED_COLUMNS.discard("roles.grants_seal")   # never again in this process

    await _run_seed()


# ── Schema evolution (forward-only, non-destructive) ─────────────────────────

_ENUM_WORD = re.compile(r"^[a-z][a-z0-9_]{0,62}$")


def _evolve_enums(conn, metadata) -> None:
    """Add any new enum values to existing Postgres ENUM types (autocommit required).

    ALTER TYPE takes no bind parameters, so the type and value are written into the statement. Both come
    from the models in this codebase, never from a request, and must still match a plain lowercase word."""
    if conn.dialect.name != "postgresql":
        return
    existing = {(t, v) for t, v in conn.execute(text(
        "SELECT t.typname, e.enumlabel FROM pg_enum e JOIN pg_type t ON t.oid = e.enumtypid"))}
    known_types = {t for t, _ in existing}
    for table in metadata.sorted_tables:
        for col in table.columns:
            type_name = getattr(col.type, "name", None)
            if not hasattr(col.type, "enums") or type_name not in known_types:
                continue   # create_all makes brand-new types with every value
            for val in col.type.enums:
                if (type_name, val) in existing:
                    continue
                if not (_ENUM_WORD.match(type_name) and _ENUM_WORD.match(val)):
                    log.error("enum evolve refused %r.%r: not a plain identifier", type_name, val)
                    continue
                try:
                    conn.execute(text(f"ALTER TYPE {type_name} ADD VALUE IF NOT EXISTS '{val}'"))  # nosec B608 -- allow-listed above
                    existing.add((type_name, val))
                    log.info("enum %s: added value %s", type_name, val)
                except Exception:
                    log.exception("enum evolve failed for %s.%s", type_name, val)


# Unique constraints replaced by narrower indexes: dropped only once every replacement exists. Reviewed one by one.
_SUPERSEDED = {"users": ("uq_username", ("uq_account_username", "uq_person_username"))}   # accounts vs directory people

# Columns this process added at boot ("table.column"): a one-time data move tied to a new column runs only in the
# boot that added it, so no row in the database (which a database writer could reset) can start it again
ADDED_COLUMNS: set[str] = set()

# NOT NULL columns the models made optional. Reviewed one by one; dropping NOT NULL never loses data.
_RELAXED = {"vuln_exceptions": ("vuln_id",)}   # rule exceptions cover many vulnerabilities


MISSING_COLUMNS: set[str] = set()   # columns the models have that couldn't be added (a deploy must stop on these)
LOCK_WAIT = "5s"   # how long one ALTER may wait for its table: never long enough to queue every query behind it
LOCK_TRIES = 6


def _add_column(conn, ddl: str) -> bool:  # noqa: ANN001
    """ADD COLUMN without stalling the site: an ALTER waiting on a busy table makes every later query on it wait
    too, so it gives up after LOCK_WAIT and tries again, a few times."""
    import time
    pg = conn.dialect.name == "postgresql"
    for attempt in range(LOCK_TRIES if pg else 1):
        try:
            with conn.begin_nested():  # savepoint: a failure must not abort the boot transaction
                if pg:
                    conn.execute(text(f"SET LOCAL lock_timeout = '{LOCK_WAIT}'"))
                conn.execute(text(ddl))
            return True
        except Exception as exc:  # noqa: BLE001
            log.warning("auto-migrate: %s (try %d) -- %s", ddl, attempt + 1, str(exc).splitlines()[0][:200])
            time.sleep(2)
    return False


def _evolve(conn, metadata) -> None:  # noqa: ANN001
    """
    Safe forward-only DDL:
      - ADD COLUMN for each model column missing from the live DB
      - CREATE INDEX IF NOT EXISTS for each model index missing from the live DB

    Each statement runs in its own savepoint so one failure can't block the rest.
    Type changes and dropped columns are intentionally not automated -- they need
    a carefully reviewed one-time migration, not a boot-time surprise.
    """
    inspector = inspect(conn)

    for table in metadata.sorted_tables:
        if not inspector.has_table(table.name):
            continue  # just created by create_all; nothing to evolve

        existing_cols = {col["name"] for col in inspector.get_columns(table.name)}
        existing_idx  = {idx["name"] for idx in inspector.get_indexes(table.name)}

        # ── New columns ───────────────────────────────────────────────────────
        for col in table.columns:
            if col.name in existing_cols:
                continue
            col_type = col.type.compile(conn.dialect)
            nullable = "NULL" if col.nullable else "NOT NULL"
            default  = ""
            if col.server_default is not None:
                default = f" DEFAULT {col.server_default.arg}"
            elif col.default is not None and hasattr(col.default, "arg") and not callable(col.default.arg):
                # a Python-side default such as `list` or a lambda has no SQL form; the app fills it on insert
                raw = col.default.arg
                default = f" DEFAULT {raw!r}" if isinstance(raw, str) else f" DEFAULT {raw}"
            # Boolean/integer NOT NULL without a default would reject existing rows.
            # Fall back to NULL so the ALTER always succeeds; app code uses Python defaults.
            if not col.nullable and not default:
                nullable = "NULL"
                log.warning(
                    "auto-migrate: %s.%s added as NULL (no server_default) -- "
                    "set a value manually if NOT NULL is required",
                    table.name, col.name,
                )
            ddl = f"ALTER TABLE {table.name} ADD COLUMN {col.name} {col_type} {nullable}{default}"
            if _add_column(conn, ddl):
                log.info("auto-migrate: added column %s.%s", table.name, col.name)
                ADDED_COLUMNS.add(f"{table.name}.{col.name}")
            else:
                MISSING_COLUMNS.add(f"{table.name}.{col.name}")
                log.error("auto-migrate: could NOT add column %s.%s; the code that reads it will fail until it exists",
                          table.name, col.name)

        # ── Columns that became optional (an explicit, reviewed list) ─────────
        for col_name in _RELAXED.get(table.name, ()):
            col = table.columns.get(col_name)
            live = next((c for c in inspector.get_columns(table.name) if c["name"] == col_name), None)
            if col is None or not col.nullable or live is None or live.get("nullable", True) or conn.dialect.name != "postgresql":
                continue
            try:
                with conn.begin_nested():
                    conn.execute(text(f"ALTER TABLE {table.name} ALTER COLUMN {col_name} DROP NOT NULL"))  # nosec B608 -- names from _RELAXED
                log.info("auto-migrate: %s.%s may now be NULL", table.name, col_name)
            except Exception as exc:
                log.warning("auto-migrate: couldn't relax %s.%s -- %s", table.name, col_name, exc)

        # ── New indexes ───────────────────────────────────────────────────────
        for idx in table.indexes:
            if not idx.name or idx.name in existing_idx:
                continue
            if idx.info.get("concurrent") and conn.dialect.name == "postgresql":
                continue   # big tables: built after boot without locking writes (api/core/db_indexes.py)
            try:
                # Render (not run) the CREATE INDEX so it can go inside a savepoint
                from sqlalchemy.schema import CreateIndex
                create_stmt = str(CreateIndex(idx).compile(dialect=conn.dialect)).strip()
                # PostgreSQL supports IF NOT EXISTS; wrap for safety
                if "IF NOT EXISTS" not in create_stmt.upper():
                    create_stmt = create_stmt.replace("CREATE INDEX", "CREATE INDEX IF NOT EXISTS", 1)
                with conn.begin_nested():
                    conn.execute(text(create_stmt))
                log.info("auto-migrate: created index %s on %s", idx.name, table.name)
            except Exception as exc:
                log.warning("auto-migrate: skipped index %s -- %s", idx.name, exc)

        if table.name in _SUPERSEDED and conn.dialect.name == "postgresql":
            _drop_superseded(conn, table.name, *_SUPERSEDED[table.name])


def _drop_superseded(conn, table: str, old: str, needs: tuple) -> None:
    live = {i["name"] for i in inspect(conn).get_indexes(table)}
    held = {c["name"] for c in inspect(conn).get_unique_constraints(table)}
    if old not in held or not set(needs) <= live:
        return
    try:
        with conn.begin_nested():
            conn.execute(text(f"ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {old}"))  # nosec B608 -- names from _SUPERSEDED
        log.info("auto-migrate: %s.%s replaced by %s", table, old, ", ".join(needs))
    except Exception as exc:
        log.warning("auto-migrate: couldn't drop %s.%s -- %s", table, old, exc)


# ── Seed on startup ───────────────────────────────────────────────────────────

async def _run_seed() -> None:
    from api.core.seed import run_seed
    settings = get_settings()
    async with _session_factory() as db:
        await run_seed(db, settings)
    try:
        from api.auth.sso_config import bind_unbound_subjects
        async with _session_factory() as db:
            if n := await bind_unbound_subjects(db):
                log.info("SSO: %d account(s) from before issuers were kept bound to the configured issuer", n)
    except Exception:  # noqa: BLE001 -- start anyway; those accounts just can't sign in through SSO until bound
        log.exception("SSO: binding accounts to the configured issuer failed")
    try:
        from api.core.reseal import reseal_secrets
        async with _session_factory() as db:
            await reseal_secrets(db)
    except Exception:  # noqa: BLE001 -- start anyway; those values stay in the older envelope and still read
        log.exception("re-sealing stored secrets in the bound envelope failed")


# ── Session helpers ───────────────────────────────────────────────────────────

def init_db_worker() -> None:
    """Set up engine/session for Celery workers -- NullPool so each asyncio.run() gets fresh connections."""
    global _engine, _session_factory
    if _session_factory is not None:
        return
    from sqlalchemy.pool import NullPool
    settings = get_settings()
    _engine = create_async_engine(
        settings.database_url,
        poolclass=NullPool,
        echo=settings.debug,
    )
    _session_factory = async_sessionmaker(_engine, expire_on_commit=False)
    # All models must be imported so SQLAlchemy can resolve relationships
    import api.models.user          # noqa: F401
    import api.models.device        # noqa: F401
    import api.models.vuln          # noqa: F401
    import api.models.vuln_scope    # noqa: F401 -- a scoped Vulnerabilities list's saved counts
    import api.models.risk          # noqa: F401
    import api.models.integration   # noqa: F401
    import api.models.tag           # noqa: F401
    import api.models.settings      # noqa: F401
    import api.models.identity      # noqa: F401
    import api.models.rules         # noqa: F401
    import api.models.dashboard     # noqa: F401
    import api.models.tag_role      # noqa: F401
    import api.models.user_access   # noqa: F401
    import api.models.software      # noqa: F401
    import api.models.hardening     # noqa: F401
    import api.models.posture_request     # noqa: F401
    import api.models.edr_policy    # noqa: F401
    import api.models.alert_feed    # noqa: F401
    import api.models.alert_action  # noqa: F401
    import api.models.alert_allow   # noqa: F401
    import api.models.alert_suppress   # noqa: F401 -- alerts suppressed for the whole team
    import api.models.zscaler       # noqa: F401
    import api.models.hunt_data     # noqa: F401
    import api.models.cloud         # noqa: F401
    import api.models.attack_surface   # noqa: F401 -- External Attack Surface ranges and egress decisions
    import api.models.fortigate   # noqa: F401 -- FortiGates and their live WAN links (FortiManager)
    import api.models.utilization   # noqa: F401
    import api.models.snapshot      # noqa: F401
    import api.models.threat_rule   # noqa: F401
    import api.models.rfi           # noqa: F401 -- requests for information sent as links
    import api.models.report_template  # noqa: F401 -- PowerPoint report templates
    import api.models.asset           # noqa: F401 -- Asset Management undo snapshots


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    if _session_factory is None:
        raise RuntimeError("Database not initialized -- call init_db() first")
    async with _session_factory() as session:
        yield session


def session_scope() -> AsyncSession:
    """A session for code outside a request: `async with session_scope() as db:`. It closes (and ends its
    transaction) the moment the block ends. Leaving `async for db in get_session()` with break or return instead
    keeps the generator, and the session's open transaction and its locks, alive until it's garbage-collected."""
    if _session_factory is None:
        raise RuntimeError("Database not initialized -- call init_db() first")
    return _session_factory()


async def close_db() -> None:
    if _engine:
        await _engine.dispose()
