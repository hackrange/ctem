"""The Priority Calculator's matching vulnerabilities: open findings whose vulnerability has the picked exploitation and
whose asset has the picked exposure and business criticality, inside the type's picks and the viewer's own scope.

Every condition is on the same finding's asset, so a vulnerability matches only when one asset meets all of them.
An asset with no business criticality is never guessed: it's counted apart as not assessable."""
from __future__ import annotations

from sqlalchemy import String, and_, case, cast, func, or_, select, true

from api.core import vuln_type_conds as vt
from api.core.device_scope_exempt import in_scope
from api.models.device import Device, DeviceType, NON_HOST_TYPES
from api.models.vuln import Finding, FindingStatus, Vulnerability

MAX_ROWS = 200
_OPEN = (FindingStatus.open, FindingStatus.in_progress)
# the scanner's five-step business criticality folded into the matrix's three
CRITICALITY = {"High": ("very high", "high"), "Medium": ("medium",), "Low": ("low", "very low")}
_KNOWN = tuple(v for vals in CRITICALITY.values() for v in vals)


def _active():
    """Exploited for real: KEV-listed, threat intelligence names an actor, or your own pentest proved it."""
    intel = func.coalesce(cast(Vulnerability.threat_actors, String), "").not_in(("", "[]", "null"))
    return or_(Vulnerability.is_kev.is_(True), Vulnerability.pentest_exploited.is_(True), intel)


def exploitation_cond(level: str):
    """On Finding, by vulnerability id: Active and Proof of concept are a few thousand ids, so even None (everything
    else) is a cheap anti-join instead of a lookup per finding."""
    active = select(Vulnerability.id).where(_active())
    if level == "Active":
        return Finding.vuln_id.in_(active)
    poc = select(Vulnerability.id).where(Vulnerability.exploit_available.is_(True))
    if level == "Proof of concept":
        return and_(Finding.vuln_id.in_(poc), Finding.vuln_id.not_in(active))
    return and_(Finding.vuln_id.not_in(active), Finding.vuln_id.not_in(poc))


def _crit():
    return func.lower(func.trim(func.coalesce(Device.criticality, "")))


async def _asset_type(db, kind: str) -> list:
    """Infrastructure's asset type, as the SLA Report counts it: virtual desktops are their own type when Admin > Tag
    mapping marks them, and Workstations and Servers then leave them out."""
    from api.core import tag_roles
    vdi = await tag_roles.marked_devices(db, "virtual_desktop", await tag_roles.ensure(db))
    if kind == "virtual_desktop":
        return [Device.id.in_(vdi)] if vdi is not None else [Device.id.is_(None)]
    out = [Device.device_type == DeviceType(kind)]
    if vdi is not None and kind in ("workstation", "server"):
        out.append(Device.id.not_in(vdi))
    return out


async def _conds(db, scope, vtype: str, exploitation: str, exposure: str, picks: dict | None, asset_type: str | None) -> list:
    conds = [Finding.status.in_(_OPEN), Finding.domain == vtype, exploitation_cond(exploitation), in_scope(),
             Device.is_internet_exposed.is_(exposure == "External")]
    if scope is not None:
        conds.append(scope)
    if vtype == "infra":
        conds.append(Device.device_type.not_in(NON_HOST_TYPES))
        if asset_type:
            conds += await _asset_type(db, asset_type)
    picks = picks or {}
    if picks.get("category"):
        conds.append(Finding.vuln_id.in_(select(Vulnerability.id).where(vt.category_cond(picks["category"]))))
    if vtype == "code":
        from api.routes.exception_type_filters import _code_devices
        conds += _code_devices(picks)
    elif (c := vt.device_cond(vtype, picks)) is not None:
        conds.append(c)
    return conds


async def _affected(db, scope, ids: list) -> dict:
    """Each listed vulnerability's open assets of any type, exposure or criticality, inside the viewer's scope: what
    its own page counts, so "1 of 7,047" shows how few of them meet the picks."""
    if not ids:
        return {}
    conds = [Finding.vuln_id.in_(ids), Finding.status.in_(_OPEN), in_scope()]
    if scope is not None:
        conds.append(scope)
    q = (select(Finding.vuln_id, func.count(func.distinct(Finding.device_id))).select_from(Finding)
         .join(Device, Device.id == Finding.device_id).where(*conds).group_by(Finding.vuln_id))
    return {vid: n for vid, n in (await db.execute(q)).all()}


async def matches(db, scope, vtype: str, exploitation: str, exposure: str, criticality: str,
                  picks: dict | None = None, asset_type: str | None = None, limit: int = MAX_ROWS) -> dict:
    """The list (most affected assets first), its totals, and how many assets were left out for having no criticality.
    One pass over the open findings: every number below is read from the same set."""
    conds = await _conds(db, scope, vtype, exploitation, exposure, picks, asset_type)
    c = _crit()
    bucket = case((c.in_(CRITICALITY[criticality]), 1), (c.not_in(_KNOWN), 0), else_=-1)
    m = (select(Finding.vuln_id.label("vid"), Finding.device_id.label("did"), bucket.label("b"))
         .select_from(Finding).join(Device, Device.id == Finding.device_id).where(*conds).cte("m"))
    hit = m.c.b == 1
    per = (select(m.c.vid, func.count(m.c.did).label("n")).where(hit).group_by(m.c.vid)
           .order_by(func.count(m.c.did).desc()).limit(limit).subquery("per"))
    totals = select(func.count(func.distinct(case((hit, m.c.vid)))), func.count(func.distinct(case((hit, m.c.did)))),
                    func.count(func.distinct(case((m.c.b == 0, m.c.did)))))
    # one statement, so the set is built once (a CTE used twice is materialized)
    tot = totals.subquery("tot")
    q = (select(tot, per.c.n, Vulnerability.id, Vulnerability.title, Vulnerability.cve_id, Vulnerability.cvss_base,
                Vulnerability.severity, Vulnerability.is_kev, Vulnerability.pentest_exploited, Vulnerability.exploit_available)
         .select_from(tot).outerjoin(per, true()).outerjoin(Vulnerability, Vulnerability.id == per.c.vid))
    got = (await db.execute(q)).all()
    first = got[0]
    rows = sorted((r for r in got if r.id is not None), key=lambda r: (-r.n, -(r.cvss_base or 0), r.title or ""))
    affected = await _affected(db, scope, [r.id for r in rows])
    return {
        "vulns": [{"id": r.id, "title": r.title, "cve": r.cve_id, "cvss": r.cvss_base, "severity": r.severity,
                   "kev": r.is_kev, "pentest": r.pentest_exploited, "exploit": r.exploit_available, "assets": r.n,
                   "affected": affected.get(r.id, r.n)}
                  for r in rows],
        "total_vulns": first[0], "total_assets": first[1], "not_assessable_assets": first[2], "limit": limit,
    }


ASSET_ROWS = 500


async def assets(db, scope, vtype: str, exploitation: str, exposure: str, criticality: str, vuln_id: str,
                 picks: dict | None = None, asset_type: str | None = None, limit: int = ASSET_ROWS) -> dict:
    """The assets one listed vulnerability is open on that meet every pick: exactly the ones its count counts, inside
    the viewer's scope. A vulnerability they can't see, or that doesn't match, gives the same empty list."""
    conds = await _conds(db, scope, vtype, exploitation, exposure, picks, asset_type)
    conds += [Finding.vuln_id == vuln_id, _crit().in_(CRITICALITY[criticality])]
    q = (select(Device.id, Device.hostname, Device.device_type, Device.criticality, Device.os, Device.last_seen)
         .select_from(Finding).join(Device, Device.id == Finding.device_id).where(*conds).distinct()
         .order_by(Device.hostname).limit(limit + 1))
    got = (await db.execute(q)).all()
    return {"assets": [{"id": r.id, "hostname": r.hostname, "type": getattr(r.device_type, "value", r.device_type),
                        "criticality": r.criticality, "os": r.os, "last_seen": r.last_seen.isoformat() if r.last_seen else None}
                       for r in got[:limit]], "more": len(got) > limit}

