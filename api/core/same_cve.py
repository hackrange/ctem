"""The other records of one CVE: each scanner files its own (a host scanner's patch check, a web scanner's finding on a
site, a pentest's on the address in front of it), so a vulnerability's page names the others that are still open."""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

OPEN = ("open", "in_progress")
MAX = 10


async def also(db: AsyncSession, vuln, access) -> list[dict]:
    """[{id, title, source, domain, open}]: other records of vuln's CVE with open findings on assets the viewer may see
    (access: the viewer's device condition, None for everyone). Records with none the viewer may see aren't named."""
    from api.models.device import Device
    from api.models.vuln import Finding, FindingStatus, Vulnerability
    if not vuln.cve_id:
        return []
    n = func.count(Finding.id)
    q = (select(Vulnerability.id, Vulnerability.title, Vulnerability.source, Vulnerability.domain, n)
         .join(Finding, Finding.vuln_id == Vulnerability.id).join(Device, Device.id == Finding.device_id)
         .where(Vulnerability.cve_id == vuln.cve_id, Vulnerability.id != vuln.id,
                Finding.status.in_([FindingStatus(s) for s in OPEN]))
         .group_by(Vulnerability.id, Vulnerability.title, Vulnerability.source, Vulnerability.domain).order_by(n.desc()).limit(MAX))
    if access is not None:
        q = q.where(access)
    return [{"id": str(i), "title": t, "source": s, "domain": d, "open": c} for i, t, s, d, c in (await db.execute(q)).all()]
