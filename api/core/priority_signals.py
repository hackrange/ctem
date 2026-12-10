"""Where the Priority Calculator's vulnerability inputs come from, in one place for the matching list and the CVE
lookup. Most trusted first:

- Exploitation: Active when KEV-listed, named by threat intelligence, proven by your pentest, or rated active by CISA
  (SSVC); Proof of concept when a public exploit exists or CISA rates it poc; None otherwise.
- Automatable and Technical impact: your own autonomous pentest first (NodeZero exploited it here, so it is
  automatable; the impact its attack path proved: compromise of a host, domain, domain user or critical
  infrastructure, or ransomware exposure, is Total, sensitive data or brand exposure is Partial); then CISA's SSVC
  rating (api/enrichment/ssvc.py); then the CVSS 3 vector (network, low complexity, no privileges, no user
  interaction = Automatable; High confidentiality and integrity = Total); for Code, Web apps and Cloud also the CVSS 4
  vector (network, low complexity, no attack requirements, no privileges, no user interaction = Automatable; High
  confidentiality and integrity of the vulnerable system = Total); without any, Unknown.
  Nothing is guessed past that.
- Code and Web apps also take another source's word on the same CVE (cross=True): KEV-listed there is Active here,
  a public exploit there is a proof of concept here."""
from __future__ import annotations

import re

from sqlalchemy import String, and_, cast, func, or_, select, union
from sqlalchemy.orm import aliased

from api.models.vuln import CveSsvc, Finding, Vulnerability

_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_AUTO_VEC = "%/AV:N/AC:L/PR:N/UI:N/%"
_TOTAL_VEC = "%/C:H/I:H/%"   # high confidentiality and integrity: agrees with CISA's ratings more often than also requiring A:H
_AUTO_V4 = "%/AV:N/AC:L/AT:N/PR:N/UI:N/%"
_TOTAL_V4 = "%/VC:H/VI:H/%"
# A CVSS 3 base vector written without its "CVSS:3.x/" label (a web app scanner sends it that way): every base metric
# present, including PR, UI and S, which CVSS 2 doesn't have. Read as CVSS 3; the stored text is left as it came.
_BARE_V3 = re.compile(r"^AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH](/|$)")


def is_v3(vec) -> bool:
    v = str(vec or "")
    return v.startswith("CVSS:3") or bool(_BARE_V3.match(v))


def _v3_sql():
    vec = Vulnerability.cvss_vector
    return or_(vec.like("CVSS:3%"), and_(vec.like("AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_%"), ~vec.like("%(%")))


def _slashed():
    """The vector between slashes, so a pattern for its first metric matches a vector without a label too."""
    return func.concat("/", Vulnerability.cvss_vector, "/")


def _intel():
    return func.coalesce(cast(Vulnerability.threat_actors, String), "").not_in(("", "[]", "null"))


def _rated(col, value):
    """Vulnerability ids CISA rates `value` on that decision point."""
    return select(Vulnerability.id).join(CveSsvc, CveSsvc.cve_id == Vulnerability.cve_id).where(col == value)


def _same_cve(flag):
    """Vulnerability ids whose CVE another row (any source) marks with `flag`."""
    other = aliased(Vulnerability)
    return select(Vulnerability.id).where(Vulnerability.cve_id.in_(
        select(other.cve_id).where(flag(other).is_(True), other.cve_id.isnot(None))))


def active_ids(cross: bool = False):
    own = select(Vulnerability.id).where(or_(Vulnerability.is_kev.is_(True), Vulnerability.pentest_exploited.is_(True), _intel()))
    return union(own, _rated(CveSsvc.exploitation, "active"), *([_same_cve(lambda v: v.is_kev)] if cross else []))


def poc_ids(cross: bool = False):
    own = select(Vulnerability.id).where(Vulnerability.exploit_available.is_(True))
    return union(own, _rated(CveSsvc.exploitation, "poc"), *([_same_cve(lambda v: v.exploit_available)] if cross else []))


def exploitation_cond(level: str, cross: bool = False, own_poc=None):
    """On Finding, by vulnerability id: Active and Proof of concept are a few thousand ids, so even None (everything
    else) is a cheap anti-join instead of a lookup per finding. own_poc: a per-finding condition that is a proof of
    concept by itself (a live secret, a carried-out attack: api/core/priority_inputs.py)."""
    if level == "Active":
        return Finding.vuln_id.in_(active_ids(cross))
    poc = Finding.vuln_id.in_(poc_ids(cross))
    if own_poc is not None:
        poc = or_(poc, own_poc)
    if level == "Proof of concept":
        return and_(poc, Finding.vuln_id.not_in(active_ids(cross)))
    return and_(Finding.vuln_id.not_in(active_ids(cross)), ~poc)


def _from_vector(col, value: str, like: str, v4_like: str | None = None):
    """Vulnerability ids CISA hasn't rated on this point whose CVSS 3 vector (or, with v4_like, CVSS 4 vector) says
    `value` (yes/total or no/partial)."""
    vec, wrapped = Vulnerability.cvss_vector, _slashed()
    yes = value in ("yes", "total")
    says = and_(_v3_sql(), wrapped.like(like) if yes else ~wrapped.like(like))
    if v4_like:
        says = or_(says, and_(vec.like("CVSS:4%"), vec.like(v4_like) if yes else ~vec.like(v4_like)))
    return (select(Vulnerability.id).outerjoin(CveSsvc, CveSsvc.cve_id == Vulnerability.cve_id)
            .where(col.is_(None), says))


def _known_ids(col, v4: bool = False):
    """Vulnerability ids with a value on this point: CISA rated it, or it has a CVSS 3 (or, with v4, CVSS 4) vector."""
    vec = or_(_v3_sql(), Vulnerability.cvss_vector.like("CVSS:4%")) if v4 else _v3_sql()
    return select(Vulnerability.id).outerjoin(CveSsvc, CveSsvc.cve_id == Vulnerability.cve_id).where(or_(col.isnot(None), vec))


# NodeZero's impact types (horizon3_story): what each proved, in SSVC's terms
PENTEST_TOTAL = {"HostCompromise": "host compromise", "DomainCompromise": "domain compromise",
                 "DomainUserCompromise": "domain user compromise", "CriticalInfrastructureCompromise": "critical infrastructure compromise",
                 "RansomwareExposure": "ransomware exposure"}
PENTEST_PARTIAL = {"SensitiveDataExposure": "sensitive data exposure", "BrandCompromise": "brand compromise"}


async def pentest_impacts(db) -> dict:
    """Vulnerability id -> (total|partial, what was proved), from NodeZero's attack paths that are still open: the
    weaknesses each path ran through, and that CVE from every other scanner. Total wins over Partial."""
    from api.models.risk import AttackPath
    by_weakness: dict[str, tuple[str, str]] = {}
    for (g,) in (await db.execute(select(AttackPath.graph).where(AttackPath.is_active.is_(True)))).all():
        g = g if isinstance(g, dict) else {}
        t = str(g.get("impact_type") or "")
        level = ("total", PENTEST_TOTAL[t]) if t in PENTEST_TOTAL else ("partial", PENTEST_PARTIAL[t]) if t in PENTEST_PARTIAL else None
        if level is None:
            continue
        for w in g.get("weaknesses") or []:
            vid = str((w or {}).get("vuln_id") or "")[:200] if isinstance(w, dict) else ""
            if vid and (by_weakness.get(vid, ("",))[0] != "total"):
                by_weakness[vid] = level
    if not by_weakness:
        return {}
    own = (await db.execute(select(Vulnerability.id, Vulnerability.source_vuln_id, Vulnerability.cve_id)
                            .where(Vulnerability.source == "horizon3", Vulnerability.source_vuln_id.in_(list(by_weakness))))).all()
    out: dict = {}
    def put(vid, level):
        if out.get(vid, ("",))[0] != "total":
            out[vid] = level
    by_cve: dict[str, tuple[str, str]] = {}
    for vid, wid, cve in own:
        put(vid, by_weakness[wid])
        if cve:
            by_cve[cve] = by_weakness[wid] if by_cve.get(cve, ("",))[0] != "total" else by_cve[cve]
    by_cve |= {w: lv for w, lv in by_weakness.items() if _CVE.match(w) and by_cve.get(w, ("",))[0] != "total"}
    if by_cve:
        for vid, cve in (await db.execute(select(Vulnerability.id, Vulnerability.cve_id)
                                          .where(Vulnerability.cve_id.in_(list(by_cve))))).all():
            put(vid, by_cve[cve])
    return out


def _pentest_ids():
    return select(Vulnerability.id).where(Vulnerability.pentest_exploited.is_(True))


def refinement_cond(key: str, pick: str | None, proven: dict | None = None, v4: bool = False):
    """On Finding: automatable Yes/No or impact Total/Partial, by the first source that has a value (your pentest,
    then CISA, then the CVSS vector); Unknown means none does, so a vulnerability known to be automatable never shows
    under Unknown. proven: pentest_impacts(). None (not asked) doesn't narrow. v4: also read CVSS 4 vectors."""
    col, like, like4 = ((CveSsvc.automatable, _AUTO_VEC, _AUTO_V4) if key == "automatable"
                        else (CveSsvc.technical_impact, _TOTAL_VEC, _TOTAL_V4))
    if key == "automatable":
        ours_all, ours = _pentest_ids(), {"yes": _pentest_ids(), "no": None}
    else:
        proven = proven or {}
        ours_all = list(proven)
        ours = {"total": [v for v, (lv, _) in proven.items() if lv == "total"],
                "partial": [v for v, (lv, _) in proven.items() if lv == "partial"]}
    not_ours = Finding.vuln_id.not_in(ours_all)
    if pick == "Unknown":
        return and_(not_ours, Finding.vuln_id.not_in(_known_ids(col, v4)))
    want = {("automatable", "Yes"): "yes", ("automatable", "No"): "no",
            ("impact", "Total"): "total", ("impact", "Partial"): "partial"}.get((key, pick))
    if want is None:
        return None
    theirs = and_(not_ours, or_(Finding.vuln_id.in_(_rated(col, want)), Finding.vuln_id.in_(_from_vector(col, want, like, like4 if v4 else None))))
    return or_(Finding.vuln_id.in_(ours[want]), theirs) if ours.get(want) is not None else theirs


async def refinements_for(db, vuln_ids: list, v4: bool = False) -> dict:
    """Each listed vulnerability's Automatable and Technical impact with its source, for the list and the CSV."""
    if not vuln_ids:
        return {}
    rows = (await db.execute(select(Vulnerability.id, Vulnerability.cvss_vector, CveSsvc.automatable, CveSsvc.technical_impact,
                                    Vulnerability.pentest_exploited)
                             .outerjoin(CveSsvc, CveSsvc.cve_id == Vulnerability.cve_id)
                             .where(Vulnerability.id.in_(vuln_ids)))).all()
    proven = await pentest_impacts(db)
    out = {}
    for vid, vec, ca, ci, pen in rows:
        v_auto, v_impact = _vector_says(vec, v4)
        one = {}
        if pen:
            one["automatable"] = {"value": "Yes", "source": "your pentest"}
        if vid in proven:
            one["impact"] = {"value": proven[vid][0].capitalize(), "source": f"your pentest ({proven[vid][1]})"}
        for key, cisa, mapping, derived in (("automatable", ca, {"yes": "Yes", "no": "No"}, v_auto),
                                            ("impact", ci, {"total": "Total", "partial": "Partial"}, v_impact)):
            if key in one:
                continue
            if cisa in mapping:
                one[key] = {"value": mapping[cisa], "source": "CISA"}
            elif derived:
                one[key] = {"value": derived, "source": "CVSS 4 vector" if str(vec).startswith("CVSS:4") else "CVSS vector"}
            else:
                one[key] = {"value": "Unknown", "source": None}
        out[vid] = one
    return out


def _vector_says(vec: str | None, v4: bool = False) -> tuple[str | None, str | None]:
    if not vec:
        return None, None
    v = "/" + vec + "/"
    if is_v3(vec):
        return ("Yes" if "/AV:N/AC:L/PR:N/UI:N/" in v else "No"), ("Total" if "/C:H/I:H/" in v else "Partial")
    if v4 and vec.startswith("CVSS:4"):
        return ("Yes" if "/AV:N/AC:L/AT:N/PR:N/UI:N/" in v else "No"), ("Total" if "/VC:H/VI:H/" in v else "Partial")
    return None, None


async def for_cve(db, cve: str, include_own: bool) -> dict | None:
    """What the calculator can fill for one CVE, each with where it came from. include_own: this install's own
    findings (KEV, intelligence, pentest, exploit, CVSS vector) for someone who may read vulnerabilities; CISA's
    rating is public and shown either way."""
    cve = (cve or "").strip().upper()
    if not _CVE.match(cve):
        return None
    ssvc = (await db.execute(select(CveSsvc).where(CveSsvc.cve_id == cve))).scalar_one_or_none()
    rows = []
    if include_own:
        rows = (await db.execute(select(Vulnerability.id, Vulnerability.is_kev, Vulnerability.pentest_exploited, _intel().label("intel"),
                                        Vulnerability.exploit_available, Vulnerability.cvss_vector)
                                 .where(Vulnerability.cve_id == cve))).all()
    out: dict = {"cve": cve, "known": bool(rows), "cisa_rated": bool(ssvc and (ssvc.automatable or ssvc.exploitation))}
    why = [w for w, on in (("the KEV catalog", any(r.is_kev for r in rows)), ("threat intelligence", any(r.intel for r in rows)),
                           ("your pentest", any(r.pentest_exploited for r in rows)),
                           ("CISA (SSVC)", bool(ssvc and ssvc.exploitation == "active"))) if on]
    if why:
        out["exploitation"] = {"value": "Active", "source": " and ".join(why)}
    elif any(r.exploit_available for r in rows) or (ssvc and ssvc.exploitation == "poc"):
        src = [s for s, on in (("a public exploit", any(r.exploit_available for r in rows)),
                               ("CISA (SSVC)", bool(ssvc and ssvc.exploitation == "poc"))) if on]
        out["exploitation"] = {"value": "Proof of concept", "source": " and ".join(src)}
    elif rows or (ssvc and ssvc.exploitation == "none"):
        out["exploitation"] = {"value": "None", "source": "CISA (SSVC)" if ssvc and ssvc.exploitation == "none"
                               else "your scanners and threat intelligence, which know no exploit"}
    vec = next((r.cvss_vector for r in rows if r.cvss_vector and is_v3(r.cvss_vector)), None) or \
        next((r.cvss_vector for r in rows if r.cvss_vector and r.cvss_vector.startswith("CVSS:4")), None)
    v_auto, v_impact = _vector_says(vec, v4=True)
    vec_src = "the CVSS 4 vector" if vec and vec.startswith("CVSS:4") else "the CVSS vector"
    if any(r.pentest_exploited for r in rows):
        out["automatable"] = {"value": "Yes", "source": "your pentest (NodeZero exploited it)"}
    if rows:
        proven = await pentest_impacts(db)
        hit = sorted((proven[r.id] for r in rows if r.id in proven), key=lambda x: x[0] != "total")
        if hit:
            out["impact"] = {"value": hit[0][0].capitalize(), "source": f"your pentest ({hit[0][1]})"}
    for key, cisa, mapping, derived in (("automatable", ssvc and ssvc.automatable, {"yes": "Yes", "no": "No"}, v_auto),
                                        ("impact", ssvc and ssvc.technical_impact, {"total": "Total", "partial": "Partial"}, v_impact)):
        if key in out:
            continue
        if cisa in mapping:
            out[key] = {"value": mapping[cisa], "source": "CISA (SSVC)"}
        elif derived:
            out[key] = {"value": derived, "source": vec_src}
    return out
