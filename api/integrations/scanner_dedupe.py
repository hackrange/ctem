"""One finding per CVE per host when two scanners (InsightVM, Spotlight, ...) both report it.

For each host, a scanner finding whose every CVE another scanner's live finding there also covers is set to "merged"
(kept, out of every list, count and score; the one left reads "Found by Rapid7 InsightVM + CrowdStrike Spotlight").
Which one stays is stable: a finding someone is working (in progress) first, then by tool (PRIMARY), then by id, so
the line people work never flips between tools from one sync to the next. When the one left closes and the other
scanner still reports the CVE, the merged one opens again. A check covering CVEs the other tool doesn't have always
stays. Run before the agent merge (api/integrations/scanner_merge.py)."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import func, select, update

PRIMARY = ("rapid7_insightvm", "tenable", "qualys", "crowdstrike_spotlight", "msdefender")


def _rank(r) -> tuple:
    from api.models.vuln import FindingStatus as S
    return (r.status != S.in_progress, PRIMARY.index(r.source) if r.source in PRIMARY else len(PRIMARY), r.source or "", str(r.id))


def plan(rows: list) -> tuple[list, list]:
    """rows: one host's scanner findings (id, source, status, cves). Returns (ids to merge, ids to open again)."""
    from api.models.vuln import FindingStatus as S
    keep = sorted((r for r in rows if r.cves), key=_rank)
    for r in reversed(list(keep)):   # the least preferred first, so the preferred one is what stays
        if r.status == S.in_progress:
            continue
        others = [t for t in keep if t is not r and t.source != r.source]
        if all(any(c in t.cves for t in others) for c in r.cves):
            keep.remove(r)
    kept = {r.id for r in keep}
    merge = [r.id for r in rows if r.cves and r.status == S.open and r.id not in kept]
    reopen = [r.id for r in rows if r.status == S.merged and r.id in kept]
    return merge, reopen


async def reconcile(db, since: datetime | None = None, exclude: tuple = ()) -> set[str]:
    """Merge or reopen duplicate scanner findings; returns the devices whose findings changed.
    since: only devices whose findings changed since then; None (the nightly pass) means every host with two scanners."""
    from types import SimpleNamespace

    from api.integrations.scanner_merge import cves_of
    from api.models.device import Device
    from api.models.vuln import Finding, FindingStatus as S, Vulnerability
    statuses = (S.open, S.in_progress, S.merged)
    two = (select(Finding.device_id).where(Finding.source.not_in(exclude), Finding.status.in_(statuses))
           .group_by(Finding.device_id).having(func.count(func.distinct(Finding.source)) > 1))
    held = select(Finding.device_id).distinct().where(Finding.source.not_in(exclude), Finding.status == S.merged, Finding.closed_at.is_(None))
    if since is not None:   # a merged one whose line closed is on a device a sync just marked
        dirty = select(Device.id).where(Device.score_inputs_at >= since)
        two, held = two.where(Finding.device_id.in_(dirty)), held.where(Finding.device_id.in_(dirty))
    devices = sorted({str(d) for q in (two, held) for (d,) in (await db.execute(q)).all()})
    changed: set[str] = set()
    for i in range(0, len(devices), 300):
        chunk = devices[i:i + 300]
        by_dev: dict[str, list] = {}
        for r in (await db.execute(
                select(Finding.id, Finding.device_id, Finding.source, Finding.status, Finding.closed_at,
                       Vulnerability.cve_id, Vulnerability.cve_ids, Vulnerability.source_vuln_id)
                .join(Vulnerability, Vulnerability.id == Finding.vuln_id)
                .where(Finding.device_id.in_(chunk), Finding.source.not_in(exclude), Finding.status.in_(statuses)))).all():
            if r.status == S.merged and r.closed_at is not None:
                continue
            by_dev.setdefault(str(r.device_id), []).append(SimpleNamespace(
                id=r.id, source=r.source, status=r.status, cves=cves_of(r.cve_id, r.cve_ids, r.source_vuln_id)))
        merge, reopen = [], []
        for dev, rows in by_dev.items():
            m, o = plan(rows)
            merge += m
            reopen += o
            if m or o:
                changed.add(dev)
        for ids, status in ((merge, S.merged), (reopen, S.open)):
            for j in range(0, len(ids), 500):
                await db.execute(update(Finding).where(Finding.id.in_(ids[j:j + 500])).values(status=status)
                                 .execution_options(synchronize_session=False))
        await db.commit()
    if changed:
        from api.scoring.dirty import mark_devices
        await mark_devices(db, list(changed))
        await db.commit()
    return changed
