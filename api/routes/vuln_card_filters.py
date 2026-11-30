"""Filters the Vulnerability Dashboard tiles link to: a CVSS ceiling (High without the criticals), exploit available,
found or fixed in the last N days. Each reads the same findings the tile counted."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import Query
from sqlalchemy import select

from api.core.device_scope_exempt import in_scope
from api.models.device import Device
from api.models.vuln import Finding, FindingStatus, Vulnerability

_OPEN = (FindingStatus.open, FindingStatus.in_progress)


def card_filters(below_cvss: float | None = Query(None, gt=0, le=10, description="Only CVSS below this (High = 7 to under 9)"),
                 exploit: bool | None = Query(None, description="Only vulnerabilities with a public exploit"),
                 new_days: int | None = Query(None, ge=1, le=365, description="An open finding first found in the last N days"),
                 fixed_days: int | None = Query(None, ge=1, le=365, description="A finding fixed in the last N days")) -> dict:
    return {"below_cvss": below_cvss, "exploit": exploit, "new_days": new_days, "fixed_days": fixed_days}


def apply(stmt, scope, f: dict):
    if f.get("below_cvss") is not None:
        stmt = stmt.where(Vulnerability.cvss_base < f["below_cvss"])
    if f.get("exploit") is not None:
        stmt = stmt.where(Vulnerability.exploit_available == f["exploit"])
    since = lambda d: datetime.now(timezone.utc) - timedelta(days=d)  # noqa: E731
    scoped = [scope] if scope is not None else []
    if f.get("new_days"):
        hit = select(Finding.id).join(Device, Device.id == Finding.device_id).where(
            Finding.vuln_id == Vulnerability.id, Finding.status.in_(_OPEN), Finding.first_detected >= since(f["new_days"]),
            in_scope(), *scoped)
        stmt = stmt.where(hit.correlate(Vulnerability).exists())
    if f.get("fixed_days"):
        hit = select(Finding.id).join(Device, Device.id == Finding.device_id).where(
            Finding.vuln_id == Vulnerability.id, Finding.status == FindingStatus.remediated,
            Finding.last_seen >= since(f["fixed_days"]), in_scope(), *scoped)
        stmt = stmt.where(hit.correlate(Vulnerability).exists())
    return stmt
