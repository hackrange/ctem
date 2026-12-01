"""Which hosts Splunk holds recent events from, for the agent coverage widgets. One read-only metadata search per sync
(the cheapest way to list hosts: no events are read), capped like every other CTEM search."""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

log = logging.getLogger("open-ctem.splunk")
SOURCE = "splunk"
LOOKBACK = "-30d"
KEEP_DAYS = 30   # a host Splunk hasn't heard from in the lookback leaves the list
MAX_HOSTS = 50000
SEARCH = "| metadata type=hosts index=* | fields host lastTime"


def _parse(rows: list[dict]) -> dict[str, datetime]:
    from api.core.device_match import host_key
    now = datetime.now(timezone.utc)
    out: dict[str, datetime] = {}
    for r in rows:
        key = host_key(str(r.get("host") or "")[:253])
        try:
            at = datetime.fromtimestamp(float(r.get("lastTime")), timezone.utc)
        except (TypeError, ValueError, OverflowError, OSError):
            continue
        if not key:
            continue
        at = min(at, now)   # a host with a fast clock still sent something
        if key not in out or at > out[key]:
            out[key] = at
    return out


async def record_hosts(conn, db: AsyncSession) -> int:
    """Replace the host list with what Splunk answers. A failed search keeps the last good list."""
    from api.models.agent_seen import LogHost
    try:
        rows = await conn.run_search(SEARCH, earliest=LOOKBACK, max_rows=MAX_HOSTS)
    except Exception as e:  # noqa: BLE001 -- coverage can wait for the next sync
        log.warning("Splunk host list failed: %s", type(e).__name__)
        return -1
    hosts = _parse(rows)
    if not hosts:   # an empty answer is more likely a permission problem than a silent fleet: keep the last list to age out
        log.warning("Splunk host list came back empty; kept the previous one")
        return 0
    # merged, not replaced: two Splunk integrations (or two syncs at once) add to one list instead of wiping each other
    if db.bind.dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    else:
        from sqlalchemy.dialects.sqlite import insert
    items = sorted(hosts.items())
    try:
        for i in range(0, len(items), 1000):
            stmt = insert(LogHost).values([{"id": str(uuid.uuid4()), "source": SOURCE, "host_key": k, "last_seen": at}
                                           for k, at in items[i:i + 1000]])
            await db.execute(stmt.on_conflict_do_update(index_elements=["source", "host_key"],
                                                        set_={"last_seen": stmt.excluded.last_seen},
                                                        where=LogHost.last_seen < stmt.excluded.last_seen))
        await db.execute(delete(LogHost).where(LogHost.source == SOURCE,
                                               LogHost.last_seen < datetime.now(timezone.utc) - timedelta(days=KEEP_DAYS)))
        await db.commit()
    except Exception as e:  # noqa: BLE001 -- the alerts already synced; the host list waits for the next run
        await db.rollback()
        log.warning("Splunk host list not saved: %s", type(e).__name__)
        return -1
    log.info("Splunk host list: %d hosts", len(hosts))
    return len(hosts)
