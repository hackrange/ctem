"""NodeZero's open weaknesses across every pentest (its "weakness series", api/integrations/horizon3.py).

A weakness series follows one weakness on one host and port from pentest to pentest; NodeZero keeps it OPEN until
a later pentest shows it fixed. CTEM mirrors that: each open series is a finding on its host, whichever pentest last
saw it, and a NodeZero finding whose series is no longer open is closed. NodeZero found it from inside the network,
so the finding is reachable; one it proved by exploiting it is marked proved. Field names were confirmed against
the live API (it doesn't allow schema introspection)."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from sqlalchemy import select, update

SOURCE = "horizon3"
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
QUERY = """query q($page_input: PageInput!) { weakness_series_page(page_input: $page_input) { weakness_series {
  uuid vuln_id vuln_name vuln_category severity score ip port protocol status is_open first_seen_at last_seen_at
  last_op_id attack_paths_count affected_asset_short_name vuln { aliases cisa_kev known_ransomware_campaign_use base_score } } } }"""
OPEN = {"filter_by_inputs": [{"field_name": "status", "values": ["OPEN"]}]}
# A pentest's weaknesses it proved by exploiting them: a series stays exploited for as long as it stays open
PROVED_QUERY = """query q($op_id: String!, $page_input: PageInput) { weaknesses_page(input: {op_id: $op_id}, page_input: $page_input) {
  weaknesses { vuln_id ip port created_at time_to_finding_s proofs { proof_type created_at command_outputs { command output } } } } }"""
PROVED = {"filter_by_inputs": [{"field_name": "has_proof", "values": ["true"]}]}


def _dt(v):
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00")) if v else None
    except ValueError:
        return None
    return t.replace(tzinfo=timezone.utc) if t is not None and t.tzinfo is None else t   # NodeZero's times are UTC


_IPISH = re.compile(r"^[0-9a-f:.]+$", re.I)


def host_of(s: dict) -> str | None:
    """The host name in a series' asset ("portal.example.com : 443", "203.0.113.10 (portal.example.com) : 443"), or
    None when that is only an address."""
    head = str(s.get("affected_asset_short_name") or "").split(" : ", 1)[0].strip()
    named = re.match(r"^[0-9a-f:.]+\s*\(([^()\s]+)\)$", head, re.I)   # an address with the site NodeZero reached on it
    head = (named.group(1) if named else head.split(" (", 1)[0]).strip().lower().rstrip(".")
    return head if head and not _IPISH.match(head) and "." in head and len(head) <= 253 and " " not in head else None


def group(series: list[dict]) -> dict:
    """(ip, host name, weakness id) -> one finding's worth: a weakness open on several ports of a host is one finding;
    sites sharing an address (a CDN edge) are one each."""
    out: dict[tuple, dict] = {}
    for s in series:
        vid, ip = str(s.get("vuln_id") or "")[:200], s.get("ip")
        if not vid or not ip or s.get("is_open") is False:
            continue
        g = out.setdefault((ip, host_of(s), vid), {"ip": ip, "vuln_id": vid, "ports": set(), "first": None, "last": None, "paths": 0, "s": s})
        if isinstance(s.get("port"), int) and 0 < s["port"] < 65536:
            g["ports"].add(f"{s['port']}/{str(s.get('protocol') or 'tcp').lower()[:4]}")
        f, la = _dt(s.get("first_seen_at")), _dt(s.get("last_seen_at"))
        g["first"] = min(filter(None, [g["first"], f]), default=None)
        g["last"] = max(filter(None, [g["last"], la]), default=None)
        g["paths"] = max(g["paths"], s.get("attack_paths_count") or 0)
    return out


async def scope(db, iid: str | None):
    """This integration's NodeZero findings, plus untagged older ones while it's the only Horizon3 integration:
    another NodeZero account's findings are never written, closed or deleted by this one's run."""
    from sqlalchemy import func, or_

    from api.models.integration import IntegrationConfig, Vendor
    from api.models.vuln import Finding
    if not iid:
        raise RuntimeError("NodeZero findings are only written or closed for a known integration")
    every = (await db.execute(select(func.count()).select_from(IntegrationConfig)
                              .where(IntegrationConfig.vendor == Vendor.horizon3))).scalar_one()
    return or_(Finding.integration_id == iid, Finding.integration_id.is_(None)) if every <= 1 else Finding.integration_id == iid


async def apply(db, series: list[dict], proof: dict, find, iid: str | None = None, known=None) -> tuple[int, set]:
    """Write the open series as findings. proof: (ip, weakness id) -> how a pentest proved it (truthy).
    Returns (findings written, their source ids), so the caller can close the rest.

    NodeZero keeps a weakness open until a later pentest tests that host again, so a host that's gone stays open
    there for good. A series last seen before Data retention's cut-off is only written to a host CTEM still has
    (known(ip), never made for it) and the probe hasn't confirmed silent; otherwise it's left out, and close_the_rest
    removes its finding."""
    from api.core.stale_hosts import cutoffs, gone
    from api.models.vuln import Finding, FindingStatus, Vulnerability
    mine = await scope(db, iid)
    now, n, seen, vulns, fresh = datetime.now(timezone.utc), 0, set(), {}, set()
    cuts = await cutoffs(db)
    for (ip, name, vid), g in group(series).items():
        old = cuts is not None and g["last"] is not None and _utc(g["last"]) < cuts[0]
        s = g["s"]   # the name ("portal.example.com : 443") decides when the address is shared
        d = await (known or find)(ip, name) if old else await find(ip, name)
        if d is None or (old and gone(d, *cuts)):
            continue
        va = s.get("vuln") or {}
        cves = [a for a in (va.get("aliases") or []) if isinstance(a, str) and _CVE.match(a)]
        cve = vid if _CVE.match(vid) else (cves[0] if cves else None)
        v = vulns.get(vid)
        if v is None:
            v = (await db.execute(select(Vulnerability).where(Vulnerability.source == SOURCE, Vulnerability.source_vuln_id == vid))).scalar_one_or_none()
            if v is None:
                v = Vulnerability(source=SOURCE, source_vuln_id=vid, title=str(s.get("vuln_name") or vid)[:512], domain="infra")
                db.add(v)
            v.title, v.cve_id = str(s.get("vuln_name") or v.title)[:512], cve or v.cve_id
            base = va.get("base_score") if isinstance(va.get("base_score"), (int, float)) else s.get("score")
            if isinstance(base, (int, float)) and 0 <= base <= 10:
                v.cvss_base = float(base)
            v.is_kev = bool(va.get("cisa_kev")) or v.is_kev
            await db.flush()
            vulns[vid] = v
        from api.integrations.horizon3_story import verdict
        said = verdict(proof.get((ip, vid))) if proof.get((ip, vid)) else None
        proved = said == "confirmed"   # a check that ran and reached no verdict, or matched a version, isn't an exploit
        if v.cve_id is None and vid not in fresh:   # NodeZero's own check: only its proof this run says an exploit exists
            v.exploit_available = False
        fresh.add(vid)
        v.exploit_available = proved or v.exploit_available
        sid = f"{d.id}:{vid}"[:256]
        f = (await db.execute(select(Finding).where(Finding.source == SOURCE, Finding.source_id == sid, mine)
                              .limit(1))).scalar_one_or_none()
        if f is None:
            f = Finding(device_id=str(d.id), vuln_id=str(v.id), source=SOURCE, source_id=sid, domain="infra",
                        first_detected=g["first"] or now)
            db.add(f)
        f.integration_id = iid   # claims an untagged older row; another integration's rows were never matched
        f.status, f.last_seen = FindingStatus.open, g["last"] or now
        f.first_detected = min(_utc(t) for t in (f.first_detected, g["first"]) if t)
        if g["ports"]:
            f.ports, f.exposure = " ".join(sorted(g["ports"]))[:500], "listening"
        # Proved: NodeZero exploited it here. Otherwise it found the weakness on a service it reached (listening, above),
        # which the score reads as a listening service, not as an exploit
        f.is_reachable, f.reachability_source, f.reachability_updated_at = (True if proved else None), SOURCE, now
        f.details = {"has_proof": proved, "verdict": said, "category": s.get("vuln_category"), "impact_paths": g["paths"],
                     "where": str(s.get("affected_asset_short_name") or "")[:300], "series": str(s.get("uuid") or "")[:64],
                     "ransomware_use": bool(va.get("known_ransomware_campaign_use")), "last_pentest": str(s.get("last_op_id") or "")[:64],
                     "first_seen": g["first"].isoformat() if g["first"] else None, "last_seen": g["last"].isoformat() if g["last"] else None}
        if isinstance(proof.get((ip, vid)), dict):   # what NodeZero ran and what came back (encrypted with the details)
            f.details = {**f.details, "proof": proof[(ip, vid)]}
        seen.add(sid)
        n += 1
        if cve and proved:   # NodeZero exploited this CVE on this host: the same CVE from every other source there is too
            for other in (await db.execute(select(Finding).join(Vulnerability, Vulnerability.id == Finding.vuln_id).where(
                    Finding.device_id == d.id, Vulnerability.cve_id == cve, Finding.source != SOURCE,
                    Finding.status == FindingStatus.open))).scalars():
                other.is_reachable, other.reachability_source, other.reachability_updated_at = True, SOURCE, now
        if n % 500 == 0:
            await db.commit()
    await db.flush()
    await mark_exploited(db)
    await db.commit()
    return n, seen


def _utc(v):
    return v if v.tzinfo else v.replace(tzinfo=timezone.utc)


async def mark_exploited(db) -> None:
    """Pentest-exploited, on NodeZero's own entry and on that CVE from every source; cleared once nothing is open.
    Worked out from every NodeZero integration's open proved findings, so one integration's run never clears what
    another's pentests proved."""
    from api.models.vuln import Finding, FindingStatus, Vulnerability
    vuln_ids = {vid for vid, d in (await db.execute(select(Finding.vuln_id, Finding.details).where(
        Finding.source == SOURCE, Finding.status == FindingStatus.open))).all() if (d or {}).get("has_proof")}
    cves = {c for (c,) in (await db.execute(select(Vulnerability.cve_id).where(
        Vulnerability.id.in_(list(vuln_ids) or ["-"]), Vulnerability.cve_id.isnot(None)))).all()}
    await db.execute(update(Vulnerability).where(Vulnerability.pentest_exploited.is_(True)).values(pentest_exploited=False))
    ids = list(vuln_ids)
    for i in range(0, len(ids), 500):
        await db.execute(update(Vulnerability).where(Vulnerability.id.in_(ids[i:i + 500])).values(pentest_exploited=True))
    cl = list(cves)
    for i in range(0, len(cl), 500):
        await db.execute(update(Vulnerability).where(Vulnerability.cve_id.in_(cl[i:i + 500])).values(pentest_exploited=True))


async def close_the_rest(db, seen: set, iid: str | None) -> int:
    """This integration's NodeZero findings whose weakness series is no longer open are gone: CTEM keeps only what
    NodeZero has open now. Another integration's are never candidates (and nothing runs without an integration)."""
    from sqlalchemy import delete

    from api.models.vuln import Finding
    mine = await scope(db, iid)
    ids = [f.id for f in (await db.execute(select(Finding).where(Finding.source == SOURCE, mine))).scalars()
           if f.source_id not in seen]
    from api.scoring.dirty import mark_finding_devices
    for i in range(0, len(ids), 500):
        await mark_finding_devices(db, Finding.id.in_(ids[i:i + 500]))
        await db.execute(delete(Finding).where(Finding.id.in_(ids[i:i + 500])))
    await db.commit()
    return len(ids)
