"""Each Client Connector's service health (ZIA web protection, ZPA private access, ZDX digital experience) from
Zscaler's service-status export, stored on zscaler_devices for the asset's Zscaler tab and coverage.

Zscaler allows this export three times a day per IP (and 100 calls an hour for the rest of the Client Connector API),
so it is read at most once every 20 hours, whatever the sync schedule. One GET returns every device (CSV)."""
from __future__ import annotations

import csv
import io
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

log = logging.getLogger("open-ctem.zscaler")
EXPORT = "/zcc/papi/public/v1/downloadServiceStatus"
EVERY = timedelta(hours=20)
OS_TYPES = "1,2,3,4,5"   # iOS, Android, Windows, macOS, Linux
HEALTH = {"active": "Active", "inactive": "Inactive"}
SERVICES = (("zia", "ZIA"), ("zpa", "ZPA"), ("zdx", "ZDX"))


def when(v) -> datetime | None:
    """"2026-12-02 11:31:03 GMT" (or ISO): None for anything else."""
    text = str(v or "").strip().removesuffix(" GMT").removesuffix(" UTC").replace(" ", "T")
    if not text:
        return None
    try:
        t = datetime.fromisoformat(text)
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def parse(text: str) -> dict[str, dict]:
    """UDID: {zia_health, zia_seen, ...} for each row of the export; unknown values are left out, not guessed."""
    out: dict[str, dict] = {}
    for row in csv.DictReader(io.StringIO(text)):
        udid = str(row.get("UDID") or "").strip()[:128]
        if not udid:
            continue
        got = {}
        for key, label in SERVICES:
            enabled = str(row.get(f"{label} Enabled") or "").strip().lower()
            health = HEALTH.get(str(row.get(f"{label} Health") or "").strip().lower())
            got[f"{key}_health"] = "Disabled" if enabled == "false" else health
            got[f"{key}_seen"] = when(row.get(f"Last Seen Connected to {label}"))
        out[udid] = got
    return out


async def pull(conn, db: AsyncSession) -> int:
    """Read the export when it's due and store each device's health. Returns the devices updated (0 when not due)."""
    from api.integrations.base import load_sync_state, save_sync_state
    from api.models.zscaler import ZscalerDevice
    iid = getattr(conn, "integration_id", None)
    state = await load_sync_state(db, iid)
    now = datetime.now(timezone.utc)
    last = when(state.get("zcc_health_at"))
    if last is not None and now - last < EVERY:
        return 0
    # Recorded before asking: a refusal, rate limit or failure isn't retried on every sync (three a day is the limit)
    await save_sync_state(db, iid, {**state, "zcc_health_at": now.isoformat()})
    try:
        text = await conn.get_text(EXPORT, {"osTypes": OS_TYPES})
    except Exception as e:   # noqa: BLE001 -- health is extra: the rest of the sync goes on
        log.warning("Zscaler service status failed: %s", type(e).__name__)
        conn.notes.append("service status export failed; health stays as last read")
        return 0
    if not text:
        return 0
    health = parse(text)
    n = 0
    for z in (await db.execute(select(ZscalerDevice))).scalars():
        h = health.get(z.udid)
        if h is None:
            continue
        for k, v in h.items():
            setattr(z, k, v)
        z.health_at = now
        n += 1
    await db.commit()
    log.info("Zscaler service status: %d devices", n)
    return n
