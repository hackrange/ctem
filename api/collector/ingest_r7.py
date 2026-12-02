"""A shipper's Rapid7 console batches: assets, the vuln catalog, software (whole or partial passes) and findings."""
from __future__ import annotations

import json

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

SOURCE = "rapid7_insightvm"
PARTIAL_KEY = "r7_sw_partial.{}"   # run id -> the hosts a partial software pass covered
PARTIAL_MAX = 100_000


async def apply(db: AsyncSession, batch, cfg) -> int:
    from api.integrations.base import pulls
    from api.integrations.rapid7_insightvm import InsightVMConnector
    want = (cfg.config if cfg else None) or {}   # the integration's Pull options: what it was set not to bring is dropped
    conn = InsightVMConnector({})
    n = await conn._console_upsert_assets([a.model_dump(exclude_none=True) for a in batch.assets], db)
    if pulls(want, "vulns"):
        n += await conn._console_upsert_vulns([v.model_dump(exclude_none=True) for v in batch.vulnerabilities], db)
        if batch.host_findings:
            from api.integrations.rapid7_console_findings import apply as findings
            n += await findings(db, [h.model_dump() for h in batch.host_findings], InsightVMConnector(want)._severities())
    if pulls(want, "software"):
        if batch.software_partial:
            await _note_partial(db, str(batch.run_id), batch.software_hosts)
        if batch.software:
            from api.core.software_ingest import upsert
            n += await upsert(db, [s.model_dump(exclude_none=True) for s in batch.software], SOURCE)
    return n


async def _note_partial(db: AsyncSession, run_id: str, hosts: list[str]) -> None:
    from api.models.settings import AppSetting
    key = PARTIAL_KEY.format(run_id)
    row = (await db.execute(select(AppSetting).where(AppSetting.key == key))).scalar_one_or_none()
    have = json.loads(row.value) if row and row.value else []
    have = list(dict.fromkeys(have + [h.strip()[:253] for h in hosts if h.strip()]))[:PARTIAL_MAX]
    if row is None:
        db.add(AppSetting(key=key, value=json.dumps(have)))
    else:
        row.value = json.dumps(have)


async def run_finished(db: AsyncSession, cfg, run_id: str, started) -> None:
    """A whole software pass mirrors the console: what it no longer lists is dropped. A partial pass drops uninstalled
    software only on the hosts it re-read; the rest keep theirs."""
    from api.core.software_ingest import prune_run
    from api.models.settings import AppSetting
    row = (await db.execute(select(AppSetting).where(AppSetting.key == PARTIAL_KEY.format(run_id)))).scalar_one_or_none()
    if row is not None:
        await prune_hosts(db, json.loads(row.value or "[]"), started)
        await db.delete(row)
        return
    if await prune_run(db, SOURCE, started) is not None:
        from api.collector.software_resend import restore
        await restore(db, str(cfg.id))   # and ends a "send software sooner" request


async def prune_hosts(db: AsyncSession, hosts: list[str], started) -> int:
    from api.core.device_match import find_device
    from api.models.software import SoftwareInstall
    ids = []
    for h in hosts:
        d = await find_device(db, h)
        if d is not None:
            ids.append(str(d.id))
    n = 0
    for i in range(0, len(ids), 500):
        r = await db.execute(delete(SoftwareInstall).where(
            SoftwareInstall.source == SOURCE, SoftwareInstall.device_id.in_(ids[i:i + 500]), SoftwareInstall.last_seen < started)
            .execution_options(synchronize_session=False))
        n += r.rowcount or 0
    return n
