"""The Priority Calculator's matching vulnerabilities: open findings whose vulnerability has the picked exploitation and
whose asset has the picked exposure and business criticality, inside the type's picks and the viewer's own scope.

Every condition is on the same finding's asset, so a vulnerability matches only when one asset meets all of them.
An asset with no business criticality is never guessed. On Infrastructure it's counted apart as not assessable. On
Code, Web apps and Cloud the inputs come from evidence (api/core/priority_inputs.py, kept by priority_refresh.py) and an
asset whose criticality is still unknown is listed with its range: the matrix at High, Medium and Low, which always
covers the pick, labeled "criticality not set" (or "criticality not needed" when all three agree). Automatable and
Technical impact narrow the list when picked, from CISA's rating or else the CVSS vector (priority_signals)."""
from __future__ import annotations

from sqlalchemy import and_, case, false, func, literal, or_, select, true

from api.core import priority_inputs as pi
from api.core import priority_signals as signals
from api.core import vuln_type_conds as vt
from api.core.device_scope_exempt import in_scope
from api.models.device import Device, DeviceType, NON_HOST_TYPES
from api.models.priority import DevicePriority as DP, FindingPriority as FP
from api.models.vuln import Finding, FindingStatus, Vulnerability
from api.scoring import priority_matrix as pm

MAX_ROWS = 200
_OPEN = (FindingStatus.open, FindingStatus.in_progress)
# the scanner's five-step business criticality folded into the matrix's three
CRITICALITY = {"High": ("very high", "high"), "Medium": ("medium",), "Low": ("low", "very low")}
_KNOWN = tuple(v for vals in CRITICALITY.values() for v in vals)
DERIVED = ("code", "web", "cloud")   # types whose inputs come from priority_inputs


exploitation_cond = signals.exploitation_cond   # Active, Proof of concept, None: api/core/priority_signals.py


def _crit():
    return func.lower(func.trim(func.coalesce(Device.criticality, "")))


def _level(c):
    """Device.criticality in the matrix's three levels (an admin's word always wins), else None."""
    c = " ".join(str(c or "").split()).lower()
    return next((k for k, vals in CRITICALITY.items() if c in vals), None)


def _eff_crit():
    """The asset's criticality for Code, Web apps and Cloud: its own (set by an admin or Tag mapping) first, then the
    derived one (what it holds, its environment, the account classification); NULL when neither is known."""
    c = _crit()
    return case(*[(c.in_(vals), literal(k)) for k, vals in CRITICALITY.items()], else_=DP.criticality)


def _join(q, vtype: str):
    return q.outerjoin(FP, FP.finding_id == Finding.id).outerjoin(DP, DP.device_id == Device.id) if vtype in DERIVED else q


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


def unknown_cond(vtype: str):
    """The asset's criticality isn't known: a range on Code, Web apps and Cloud, not assessable on Infrastructure."""
    return _eff_crit().is_(None) if vtype in DERIVED else _crit().not_in(_KNOWN)


def crit_cond(vtype: str, criticality: str):
    """Listed under this criticality pick: the one rule the list and the facet counts share. On Code, Web apps and
    Cloud an asset with unknown criticality is listed under every pick (its range always covers it)."""
    if vtype in DERIVED:
        eff = _eff_crit()
        return or_(eff == criticality, eff.is_(None))
    return _crit().in_(CRITICALITY[criticality])


def group_cond(vtype: str, group: str, value: str, proven: dict | None = None):
    """One input's condition on a finding, as the list applies it (the facet counts reuse it per option)."""
    derived = vtype in DERIVED
    if group == "exploitation":
        if vtype == "cloud":   # a configuration check has no exploit evidence
            return true() if value == "None" else false()
        if derived:
            return signals.exploitation_cond(value, cross=True, own_poc=func.coalesce(FP.poc, False).is_(True))
        return exploitation_cond(value)
    if group == "exposure":
        asset_exposed = Device.is_internet_exposed.is_(value == "External")
        # derived per finding; until the worker has worked one out, the asset's own exposure
        return or_(FP.exposure == value, and_(FP.exposure.is_(None), asset_exposed)) if derived else asset_exposed
    if group == "criticality":
        return crit_cond(vtype, value)
    return signals.refinement_cond(group, value, proven, v4=derived)


async def base_conds(db, scope, vtype: str, picks: dict | None, asset_type: str | None) -> list:
    """Open findings of this type inside the viewer's scope and the type's own picks."""
    conds = [Finding.status.in_(_OPEN), Finding.domain == vtype, in_scope()]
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


async def _conds(db, scope, vtype: str, exploitation: str, exposure: str, picks: dict | None, asset_type: str | None,
                 refine: dict | None = None) -> list:
    proven = await signals.pentest_impacts(db) if (refine or {}).get("impact") else None
    conds = [c for k, v in (refine or {}).items() if (c := group_cond(vtype, k, v, proven)) is not None]
    conds += [group_cond(vtype, "exploitation", exploitation), group_cond(vtype, "exposure", exposure)]
    return conds + await base_conds(db, scope, vtype, picks, asset_type)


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


def _range(exploitation: str, exposure: str, refined: dict | None, refine: dict | None) -> dict | None:
    """The range an asset with unknown criticality gets, with this vulnerability's own refinements (else the picks)."""
    pick = lambda k: ((refined or {}).get(k) or {}).get("value") or (refine or {}).get(k) or "Unknown"  # noqa: E731
    return pm.assess_range(exploitation, exposure, pick("automatable"), pick("impact"))


async def _fixes(db, ids: list) -> dict:
    """Each listed code vulnerability's fix (one upgrade can resolve several advisory ids)."""
    if not ids:
        return {}
    q = (select(Finding.vuln_id, func.max(Finding.fix_key)).where(Finding.vuln_id.in_(ids), Finding.status.in_(_OPEN),
                                                               Finding.fix_key.isnot(None)).group_by(Finding.vuln_id))
    return {vid: fk for vid, fk in (await db.execute(q)).all()}


async def _elsewhere(db, cves: list) -> dict:
    """Which listed CVEs another source marks KEV, or with a public exploit (the same CVE counts across sources)."""
    if not cves:
        return {"kev_elsewhere": set(), "exploit_elsewhere": set()}
    rows = (await db.execute(select(Vulnerability.cve_id, func.max(case((Vulnerability.is_kev.is_(True), 1), else_=0)),
                                    func.max(case((Vulnerability.exploit_available.is_(True), 1), else_=0)))
                             .where(Vulnerability.cve_id.in_(list(set(cves)))).group_by(Vulnerability.cve_id))).all()
    return {"kev_elsewhere": {c for c, k, _ in rows if k}, "exploit_elsewhere": {c for c, _, e in rows if e}}


async def matches(db, scope, vtype: str, exploitation: str, exposure: str, criticality: str,
                  picks: dict | None = None, asset_type: str | None = None, limit: int = MAX_ROWS,
                  refine: dict | None = None) -> dict:
    """The list (most affected assets first), its totals, and how many assets were left out for having no criticality
    (Infrastructure) or listed with a range (Code, Web apps, Cloud). One pass over the open findings: every number
    below is read from the same set."""
    derived = vtype in DERIVED
    conds = await _conds(db, scope, vtype, exploitation, exposure, picks, asset_type, refine)
    h = case((crit_cond(vtype, criticality), 1), else_=0)
    u = case((unknown_cond(vtype), 1), else_=0)
    if derived:
        ne = case((FP.not_exploitable.is_(True), 1), else_=0)
        un = case((FP.reach == "unlikely", 1), else_=0)
        pc = case((FP.poc.is_(True), 1), else_=0)
    else:
        ne = un = pc = literal(0)
    m = _join(select(Finding.vuln_id.label("vid"), Finding.device_id.label("did"), h.label("h"), u.label("u"), ne.label("ne"),
                     un.label("un"), pc.label("pc")).select_from(Finding).join(Device, Device.id == Finding.device_id), vtype).where(*conds).cte("m")
    hit = m.c.h == 1
    per = (select(m.c.vid, func.count(m.c.did).label("n"), func.count(case((m.c.u == 1, m.c.did))).label("nr"),
                  func.sum(m.c.ne).label("ne"), func.sum(m.c.un).label("un"), func.sum(m.c.pc).label("pc"))
           .where(hit).group_by(m.c.vid).order_by(func.count(m.c.did).desc()).limit(limit).subquery("per"))
    totals = select(func.count(func.distinct(case((hit, m.c.vid)))), func.count(func.distinct(case((hit, m.c.did)))),
                    func.count(func.distinct(case((m.c.u == 1, m.c.did)))))
    # one statement, so the set is built once (a CTE used twice is materialized)
    tot = totals.subquery("tot")
    q = (select(tot, per.c.n, per.c.nr, per.c.ne, per.c.un, per.c.pc, Vulnerability.id, Vulnerability.title, Vulnerability.cve_id,
                Vulnerability.cvss_base, Vulnerability.severity, Vulnerability.is_kev, Vulnerability.pentest_exploited,
                Vulnerability.exploit_available)
         .select_from(tot).outerjoin(per, true()).outerjoin(Vulnerability, Vulnerability.id == per.c.vid))
    got = (await db.execute(q)).all()
    first = got[0]
    rows = sorted((r for r in got if r.id is not None), key=lambda r: (-r.n, -(r.cvss_base or 0), r.title or ""))
    ids = [r.id for r in rows]
    affected = await _affected(db, scope, ids)
    refined = await signals.refinements_for(db, ids, v4=derived)
    fixes = await _fixes(db, ids) if vtype == "code" else {}
    elsewhere = await _elsewhere(db, [r.cve_id for r in rows if r.cve_id]) if derived else {}
    shared: dict = {}
    for fk in fixes.values():
        shared[fk] = shared.get(fk, 0) + 1
    out = []
    for r in rows:
        v = {"id": r.id, "title": r.title, "cve": r.cve_id, "cvss": r.cvss_base, "severity": r.severity, "kev": r.is_kev,
             "pentest": r.pentest_exploited, "exploit": r.exploit_available, "assets": r.n,
             "affected": affected.get(r.id, r.n), **refined.get(r.id, {})}
        if derived:
            v |= {"range_assets": r.nr or 0, "not_exploitable": int(r.ne or 0), "unlikely_reachable": int(r.un or 0),
                  "same_fix": max(shared.get(fixes.get(r.id), 1) - 1, 0), "proof": int(r.pc or 0),
                  "proof_source": (pi.SRC_LIVE_SECRET if vtype == "code" else pi.SRC_ATTACK_PROOF) if r.pc else None,
                  **{k: r.cve_id in got_ for k, got_ in elsewhere.items()}}
            if r.nr:
                v["range"] = _range(exploitation, exposure, refined.get(r.id), refine)
        out.append(v)
    res = {"vulns": out, "total_vulns": first[0], "total_assets": first[1],
           "not_assessable_assets": 0 if derived else first[2], "limit": limit}
    if derived:
        res |= {"range_assets": first[2], "range": pm.assess_range(exploitation, exposure, (refine or {}).get("automatable", "Unknown"),
                                                                   (refine or {}).get("impact", "Unknown"))}
    return res


ASSET_ROWS = 500


async def assets(db, scope, vtype: str, exploitation: str, exposure: str, criticality: str, vuln_id: str,
                 picks: dict | None = None, asset_type: str | None = None, limit: int = ASSET_ROWS,
                 refine: dict | None = None) -> dict:
    """The assets one listed vulnerability is open on that meet every pick: exactly the ones its count counts, inside
    the viewer's scope, each with where its criticality (or its range) and its exposure came from. A vulnerability they
    can't see, or that doesn't match, gives the same empty list."""
    derived = vtype in DERIVED
    conds = await _conds(db, scope, vtype, exploitation, exposure, picks, asset_type, refine)
    conds.append(Finding.vuln_id == vuln_id)
    cols = [Device.id, Device.hostname, Device.device_type, Device.criticality, Device.os, Device.last_seen]
    conds.append(crit_cond(vtype, criticality))
    if derived:
        cols += [DP.criticality.label("dcrit"), DP.source.label("dsrc"), FP.exposure_src, FP.poc_src, FP.reach, FP.not_exploitable]
    q = (_join(select(*cols).select_from(Finding).join(Device, Device.id == Finding.device_id), vtype).where(*conds)
         .distinct().order_by(Device.hostname).limit(limit + 1))
    got = (await db.execute(q)).all()
    rng = None
    if derived and any(_level(r.criticality) is None and r.dcrit is None for r in got):
        rng = _range(exploitation, exposure, (await signals.refinements_for(db, [vuln_id], v4=True)).get(vuln_id), refine)
    out = []
    for r in got[:limit]:
        a = {"id": r.id, "hostname": r.hostname, "type": getattr(r.device_type, "value", r.device_type),
             "criticality": r.criticality, "os": r.os, "last_seen": r.last_seen.isoformat() if r.last_seen else None}
        if derived:
            own = _level(r.criticality)
            level = own or r.dcrit
            a |= {"level": level, "level_source": "set on the asset" if own else (r.dsrc if level else None),
                  "exposure_source": r.exposure_src, "exploit_source": r.poc_src, "reach": r.reach,
                  "not_exploitable": bool(r.not_exploitable)}
            if level is None:
                a["range"] = rng
        out.append(a)
    return {"assets": out, "more": len(got) > limit}
