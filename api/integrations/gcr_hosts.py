"""GitHub Code Review's rows are repositories and websites, never hosts (api/integrations/github_code_review.py)."""
from __future__ import annotations

import logging

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

log = logging.getLogger("open-ctem.gcr")
SRC = "github_code_review"


async def off_hosts(db: AsyncSession, dev_ids: set, have: dict) -> None:
    """GCR reports repositories and websites, never hosts. Its findings and its name on a host row came from a merge
    before 1.35.1 folded a site into a server named like it; GCR keeps its own copies on the site's row, so the host's
    are closed (they'd count twice, and GCR never revisits them) and the host stops listing GCR as a source."""
    from api.models.device import Device, NON_HOST_TYPES
    from api.models.vuln import FindingStatus
    hosts = (await db.execute(select(Device).where(
        or_(Device.id.in_(list(dev_ids)), Device.sources.like(f"%,{SRC},%")),
        Device.device_type.not_in(NON_HOST_TYPES)))).scalars().all()
    ids = {d.id for d in hosts}
    for (dev_id, _), f in have.items():
        if dev_id in ids and f.status in (FindingStatus.open, FindingStatus.in_progress):
            f.status = FindingStatus.remediated
    for d in hosts:
        if f",{SRC}," in (d.sources or ""):
            d.sources = (d.sources or "").replace(f",{SRC},", ",") if d.sources != f",{SRC}," else None
    if hosts:
        log.info("GCR: %d host rows no longer carry its findings or its name", len(hosts))
