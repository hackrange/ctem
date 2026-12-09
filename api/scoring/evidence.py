"""Evidence over theory: what is actually known about a finding (the same sources and order as the Priority
Calculator, api/core/priority_signals.py) and how it moves the risk-based score (api/scoring/risk_model.py) when
Admin > Risk model turns it on.

Likelihood. Proof outranks prediction: KEV, NodeZero exploiting it on this host, CISA rating it actively exploited,
or NodeZero exploiting the same CVE elsewhere in the estate each count as exploitation. A public exploit (CISA rates
it poc, or the scanner says one exists) is a middle rung: weaker, because scanners flag exploits CISA hasn't seen.
Automatable, as NodeZero proved it or CISA rated it, raises a likelihood that rests on prediction (EPSS, a public
exploit); known not automatable lowers it. Proof is left alone: it is already as likely as it gets. The CVSS vector's
reading of automatable is shown but moves nothing: it is the same theory as the CVSS score.

Impact. The severity half of impact uses the technical impact that was evidenced: what NodeZero's attack path proved
here, else CISA's rating. Without evidence it stays the CVSS score, as before (the vector's own reading is the
same theory as its score, so it isn't counted twice).

Floor. A finding the Priority Matrix rates Act (actively exploited, on an internet-facing asset of High business
criticality) scores at least act_floor, so its device can't look healthy while it carries a 3-day item; unless
NodeZero showed it isn't reachable or its port is closed (evidence it can't be hit there)."""
from __future__ import annotations

import time

from sqlalchemy import select

_HIGH = ("very high", "high")
_proven: dict = {"at": 0.0, "map": {}}
_PROVEN_TTL = 600.0   # attack paths change with a NodeZero sync; a full rescore reads them once, not per device


async def proven(db) -> dict:
    """NodeZero's still-open proven impacts by vulnerability id (api/core/priority_signals.pentest_impacts)."""
    if time.monotonic() - _proven["at"] > _PROVEN_TTL:
        from api.core.priority_signals import pentest_impacts
        _proven.update(at=time.monotonic(), map=await pentest_impacts(db))
    return _proven["map"]


def forget() -> None:
    _proven.update(at=0.0, map={})


async def ratings(db, cves: set[str]) -> dict:
    """CISA's SSVC row by CVE for one device's findings."""
    from api.models.vuln import CveSsvc
    cves = [c for c in cves if c]
    if not cves:
        return {}
    out = {}
    for i in range(0, len(cves), 1000):
        for r in (await db.execute(select(CveSsvc).where(CveSsvc.cve_id.in_(cves[i:i + 1000])))).scalars():
            out[r.cve_id] = r
    return out


def _vector_auto(vec: str | None) -> str | None:
    if not vec or not vec.startswith("CVSS:3"):
        return None
    return "yes" if "/AV:N/AC:L/PR:N/UI:N/" in vec + "/" else "no"


def facts(vuln, ssvc, proven_map: dict, here: bool, criticality: str | None) -> dict:
    """What is known about one finding, each with its source. here: NodeZero exploited it on this host."""
    if vuln is None:
        return {}
    pen = here or bool(vuln.pentest_exploited)
    cisa_x = getattr(ssvc, "exploitation", None)
    if here:
        auto = ("yes", "NodeZero exploited it here")
    elif vuln.pentest_exploited:
        auto = ("yes", "NodeZero exploited it in your estate")
    elif getattr(ssvc, "automatable", None) in ("yes", "no"):
        auto = (ssvc.automatable, "CISA")
    elif (v := _vector_auto(vuln.cvss_vector)):
        auto = (v, "the CVSS vector")
    else:
        auto = (None, None)
    if vuln.id in proven_map:
        lvl, what = proven_map[vuln.id]
        impact = (lvl, f"NodeZero proved {what}")
    elif getattr(ssvc, "technical_impact", None) in ("total", "partial"):
        impact = (ssvc.technical_impact, "CISA")
    else:
        impact = (None, None)
    return {
        "cisa_active": cisa_x == "active",
        "pentest_elsewhere": bool(vuln.pentest_exploited) and not here,
        "public_exploit": (cisa_x == "poc", bool(vuln.exploit_available)),
        "automatable": auto, "impact": impact,
        "intel": bool(vuln.threat_actors),
        "high_criticality": (criticality or "").strip().lower() in _HIGH,
        "pentest": pen,
    }


def likelihood(cfg: dict, base: tuple[float, str], ev: dict, kev: bool, ctx) -> tuple[float, str]:
    """The risk model's likelihood with the evidence the classic ladder doesn't read."""
    e = cfg["evidence"]
    options = [base]
    if ev.get("cisa_active"):
        options.append((e["cisa_active"], "CISA rates it actively exploited"))
    if ev.get("pentest_elsewhere"):
        options.append((e["pentest_elsewhere"], "NodeZero exploited this CVE elsewhere in your estate"))
    cisa_poc, scanner_poc = ev.get("public_exploit") or (False, False)
    auto, auto_src = ev.get("automatable") or (None, None)
    # Only an assessment moves it (NodeZero's proof, CISA's analysts): the vector's own reading is the same theory as
    # the CVSS score it came with
    if auto_src == "the CVSS vector":
        auto = None
    if cisa_poc or scanner_poc:
        src = "CISA rates a public proof of concept" if cisa_poc else "the scanner reports a public exploit"
        if auto == "yes":
            options.append((e["public_exploit_automatable"], f"{src}, and it is automatable ({auto_src})"))
        else:
            options.append((e["public_exploit"], src))
    value, why = max(options, key=lambda o: o[0])
    proof = kev or ctx.nodezero_confirmed_exploitable or ev.get("cisa_active") or ev.get("pentest_elsewhere") or ev.get("intel")
    if why.startswith("no EPSS yet"):   # only the CVSS prior: no prediction to refine
        return value, why
    if not proof and auto == "yes" and "automatable" not in why:
        value, why = min(1.0, value * (1 + e["automatable"])), f"{why}; automatable ({auto_src})"
    elif not proof and auto == "no":
        value, why = value * (1 - e["not_automatable"]), f"{why}; not automatable ({auto_src}): needs a targeted attacker"
    return value, why


def severity(cfg: dict, cvss: float, ev: dict) -> tuple[float, str]:
    """0-1 for the severity half of impact: evidenced technical impact, else the CVSS score."""
    lvl, src = ev.get("impact") or (None, None)
    if lvl == "total":
        return cfg["evidence"]["impact_total"], f"total technical impact ({src})"
    if lvl == "partial":
        return cfg["evidence"]["impact_partial"], f"partial technical impact ({src})"
    return cvss / 10.0, f"CVSS {cvss:.1f}"


def act_floor(cfg: dict, value: float, ev: dict, kev: bool, ctx) -> tuple[float, str | None]:
    """The Priority Matrix's Act on this finding keeps it in the top grade, unless evidence says it can't be hit."""
    active = kev or ctx.nodezero_confirmed_exploitable or ev.get("cisa_active") or ev.get("pentest") or ev.get("intel")
    if not (active and ctx.is_internet_exposed and ev.get("high_criticality")):
        return value, None
    if ctx.port_closed or ctx.nodezero_confirmed_not_exploitable:
        return value, None
    floor = cfg["evidence"]["act_floor"] * 100.0
    if value >= floor:
        return value, None
    return floor, "Priority Matrix: Act (actively exploited, internet-facing, High criticality)"
