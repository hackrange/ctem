"""Indexes on big tables, built CONCURRENTLY after boot so an upgrade never locks writes or delays start-up."""
from __future__ import annotations

import asyncio
import logging
import re

from sqlalchemy import text

log = logging.getLogger("open-ctem.db")

_LOCK = 7243106   # one builder across the app's workers (boot migration uses 7243105)
_NAME = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
_task: asyncio.Task | None = None


def wanted(metadata) -> list:
    """Model indexes marked info={"concurrent": True}."""
    return [idx for t in metadata.sorted_tables for idx in t.indexes if idx.name and idx.info.get("concurrent")]


def _ddl(idx, dialect) -> str:
    from sqlalchemy.schema import CreateIndex
    stmt = str(CreateIndex(idx).compile(dialect=dialect)).strip()
    return stmt.replace("CREATE INDEX", "CREATE INDEX CONCURRENTLY IF NOT EXISTS", 1)


async def build(engine, metadata) -> list[str]:
    """Create missing (or rebuild half-built) concurrent indexes. Returns the names built."""
    built: list[str] = []
    async with engine.connect() as conn:
        if conn.dialect.name != "postgresql":
            return built   # create_all and _evolve make them elsewhere
        conn = await conn.execution_options(isolation_level="AUTOCOMMIT")
        if not (await conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": _LOCK})).scalar():
            return built   # another worker is on it
        try:
            for idx in wanted(metadata):
                if not _NAME.match(idx.name):
                    log.error("concurrent index refused %r: not a plain identifier", idx.name)
                    continue
                valid = (await conn.execute(text(
                    "SELECT i.indisvalid FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid "
                    "WHERE c.relname = :n AND c.relkind = 'i'"), {"n": idx.name})).scalar()
                if valid:
                    continue
                if valid is False:   # an earlier build was cut off: IF NOT EXISTS would keep the broken one
                    await conn.execute(text(f"DROP INDEX CONCURRENTLY IF EXISTS {idx.name}"))  # nosec B608 -- name from the models, checked above
                log.info("building index %s on %s (concurrently; writes carry on)", idx.name, idx.table.name)
                try:
                    await conn.execute(text(_ddl(idx, conn.dialect)))
                    built.append(idx.name)
                    log.info("built index %s", idx.name)
                except Exception:  # noqa: BLE001 -- the next start tries again; lookups are only slower meanwhile
                    log.exception("building index %s failed", idx.name)
        finally:
            await conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": _LOCK})
    return built


def start(engine, metadata) -> None:
    """Fire and forget from app start-up; the task reference is kept so it isn't garbage collected."""
    global _task

    async def _run():
        try:
            await build(engine, metadata)
        except Exception:  # noqa: BLE001 -- never takes the app down
            log.exception("concurrent index build failed")
    _task = asyncio.get_running_loop().create_task(_run())
