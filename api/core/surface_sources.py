"""Shared egress beyond the EDR, for the Attack Surface's offices: the real client ISP address Zscaler logs for each
person (ZIA web logs' clientpublicIP, ZPA app logs' ClientPublicIP, as Zscaler's Splunk add-on names them), read from
Splunk once an hour over the last 24 hours. Only the address, how many people used it and when it was last seen are
kept; never who. Addresses registered to a cloud security proxy never count as offices (api/core/attack_surface.py)."""
from __future__ import annotations

import ipaddress
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.encryption import search_hash

log = logging.getLogger("open-ctem.surface")
FRESH = timedelta(hours=24)
MAX_ROWS = 20000
ZSCALER_SPL = (
    'search index=* ((sourcetype="zscalernss-web" clientpublicIP=*) OR (sourcetype="zscalerlss-zpa-app" ClientPublicIP=*)) '
    '| eval ip=coalesce(clientpublicIP, ClientPublicIP), who=lower(coalesce(user, Username)) '
    '| where isnotnull(who) AND who!="" '
    '| stats dc(who) as people max(_time) as last by ip | where people>=3 | fields ip people last')


def rows_to_egress(rows: list[dict], now: datetime) -> list[dict]:
    out = {}
    for r in rows:
        try:
            a = ipaddress.ip_address(str(r.get("ip") or "").strip())
            people = int(float(r.get("people") or 0))
            last = datetime.fromtimestamp(float(r.get("last")), timezone.utc) if r.get("last") not in (None, "") else now
        except (ValueError, TypeError, OverflowError):
            continue
        if not a.is_global or people < 3 or last < now - FRESH:
            continue
        out[str(a)] = {"ip": str(a), "people": min(people, 1_000_000), "seen_at": min(last, now)}
    return list(out.values())


async def zscaler(db: AsyncSession) -> int | None:
    """One Splunk search; None when no Splunk is connected or it failed (the last good rows stay until they're 24 hours old)."""
    from api.integrations import splunk_jobs
    from api.integrations.base import get_connector
    from api.models.attack_surface import SharedEgress
    from api.models.integration import IntegrationConfig, Vendor
    # The Splunk CTEM reaches itself (a shipper's local Splunk has no address here)
    cfg = next((c for c in (await db.execute(select(IntegrationConfig).where(
        IntegrationConfig.vendor == Vendor.splunk, IntegrationConfig.is_enabled.is_(True)))).scalars()
        if (c.config or {}).get("base_url") or (c.config or {}).get("host")), None)
    if cfg is None:
        return None

    async def no(_sid):
        return False
    try:
        got = await splunk_jobs.run(get_connector("splunk", cfg.config).jobs(), ZSCALER_SPL, "-24h", "now", MAX_ROWS, no, wait=600)
    except Exception as e:  # noqa: BLE001 -- the next run tries again
        log.info("attack surface: Zscaler egress search failed (%s)", type(e).__name__)
        return None
    if got.get("partial"):
        log.info("attack surface: Zscaler egress search stopped early; keeping the last full answer")
        return None
    now = datetime.now(timezone.utc)
    rows = rows_to_egress(got.get("rows") or [], now)
    await db.execute(delete(SharedEgress).where(SharedEgress.source == "ZS"))
    for r in rows:
        db.add(SharedEgress(source="ZS", ip=r["ip"], ip_hash=search_hash(r["ip"]), people=r["people"], seen_at=r["seen_at"]))
    await db.commit()
    return len(rows)


async def current(db: AsyncSession) -> list:
    from api.models.attack_surface import SharedEgress
    since = datetime.now(timezone.utc) - FRESH
    return list((await db.execute(select(SharedEgress).where(SharedEgress.seen_at >= since))).scalars())
