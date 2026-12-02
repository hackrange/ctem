"""Findings from the Rapid7 console, through a shipper: each host's whole list as of its latest scan. What's listed is
open; what isn't is closed, unless the cloud feed has a newer scan of that host (api/integrations/rapid7_scan.py)."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.integrations.rapid7_scan import _aware, mark, may_close, may_open

SOURCE = "rapid7_insightvm"
NOTE = "The Rapid7 console no longer lists it on this host"


def _asset_key(dev, asset_id: int) -> str:
    """The asset part of a finding's source_id: the cloud's id when it is this console asset, so both feeds agree."""
    sid = str(dev.source_id or "")
    m = re.search(r"-default-asset-(\d+)$", sid)
    return sid if m and int(m.group(1)) == asset_id else f"console-{asset_id}"


def _mine(row, asset_id: int) -> bool:
    aid = (row.source_id or "").partition(":")[0]
    return aid == f"console-{asset_id}" or aid.endswith(f"-default-asset-{asset_id}")


async def apply(db: AsyncSession, hosts: list[dict], keep: tuple[str, ...]) -> int:
    from api.core.device_match import find_device
    from api.models.vuln import Finding, FindingStatus, Vulnerability
    ids = sorted({f["id"] for h in hosts for f in h.get("findings") or []})
    known: dict[str, str] = {}
    for i in range(0, len(ids), 500):   # only checks CTEM keeps (the integration's minimum severity)
        for vid, rid in (await db.execute(select(Vulnerability.source_vuln_id, Vulnerability.id).where(
                Vulnerability.source == SOURCE, Vulnerability.source_vuln_id.in_(ids[i:i + 500]),
                Vulnerability.severity.in_(keep)))).all():
            known[vid] = str(rid)
    now, count = datetime.now(timezone.utc), 0
    for h in hosts:
        dev = await find_device(db, h["host"])
        if dev is None:
            continue   # the asset pass makes the device; a host it never named has nowhere to go
        scan, aid = _aware(h.get("scanned_at")), int(h["asset_id"])
        scan = min(scan, now) if scan else None   # a clock running ahead can't outrank every real scan for good
        key = _asset_key(dev, aid)
        existing = {f.vuln_id: f for f in (await db.execute(select(Finding).where(
            Finding.device_id == dev.id, Finding.source == SOURCE))).scalars()}
        listed = {f["id"] for f in h.get("findings") or []}
        for f in h.get("findings") or []:
            vuln_id = known.get(f["id"])
            if vuln_id is None:
                continue
            row = existing.get(vuln_id)
            if row is None:
                row = Finding(device_id=dev.id, vuln_id=vuln_id, source=SOURCE, source_id=f"{key}:{f['id']}"[:256])
                db.add(row)
                existing[vuln_id] = row
            elif row.status == FindingStatus.remediated:
                if not may_open(row, scan):
                    continue   # the cloud saw a newer scan without it
                row.status, row.closed_at, row.closed_note = FindingStatus.open, None, None
            elif row.status not in (FindingStatus.open, FindingStatus.in_progress):
                continue   # accepted, merged...: not the console's to change
            since = _aware(f.get("since"))
            if since and (row.first_detected is None or since < _aware(row.first_detected)):
                row.first_detected = since
            row.last_seen = scan or now
            ports = sorted({str(p) for p in f.get("ports") or [] if 0 < int(p) <= 65535}, key=int)
            row.exposure, row.ports, row.exposure_at = ("listening" if ports else "local"), " ".join(ports)[:128] or None, scan or now
            mark(row, scan)
            count += 1
        for row in existing.values():
            vid = (row.source_id or "").partition(":")[2]
            if row.status in (FindingStatus.open, FindingStatus.in_progress) and vid and vid not in listed \
                    and _mine(row, aid) and may_close(row, scan):
                row.status, row.closed_at, row.closed_note = FindingStatus.remediated, now, NOTE
                mark(row, scan)
        await db.commit()
    return count
