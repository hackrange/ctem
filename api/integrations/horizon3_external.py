"""What NodeZero proved exploitable from the internet: a finding on the server behind it, and a Cyber Incident.

Two NodeZero results say an internet-facing host can be exploited: a weakness an external pentest proved (its
Continuous External Test included, while it is still running: it can run for days and a notable event appears long
before it ends), and a Rapid Response asset NodeZero marked external and exploitable. Each names a host and an
address. That address is often a CDN's or a load balancer's, shared by many sites, so it never picks the asset on its
own. CTEM ties the host to the internal server it reaches, best evidence first:

  1. name      an internal asset with that host name (or fully qualified name)
  2. address   the one internal asset whose own or public address it is (an address no other asset shares)
  3. same CVE  the one internal asset with the same vulnerability open (from any scanner or pentest): likely, not
               certain, and the incident asks the team to confirm it

The finding goes on that server (on the internet-facing host when nothing matched), marked proved and reachable from
the internet, with how it was matched. One incident is opened per host and vulnerability, once: a person closes it.
Only reads from NodeZero; writes CTEM's own findings and incidents."""
from __future__ import annotations

import ipaddress
import logging
import re
from datetime import datetime, timezone

from sqlalchemy import func, or_, select

log = logging.getLogger("open-ctem.horizon3")
SOURCE = "horizon3"
AUTHOR = "open-ctem"
KEY = "nodezero_external_incidents"   # AppSetting: "host|vuln" -> the incident opened for it
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_NAMED = re.compile(r"^\s*([0-9a-f:.]+)\s*\(([^()\s]{1,253})\)\s*$", re.I)   # "203.0.113.10 (portal.example.com)"
_EXPLOITABLE = ("EXPLOITABLE", "REGRESSED")

PROVED_WEAK = """query q($op_id: String!, $page_input: PageInput) { weaknesses_page(input: {op_id: $op_id}, page_input: $page_input) {
  weaknesses { vuln_id vuln_name vuln_aliases ip host_name has_proof affected_asset_text created_at severity context_severity score } } }"""
RESPONSES = """query q($page_input: PageInput) { rapid_responses_page(page_input: $page_input) {
  rapid_responses { uuid name vuln_id asset_status_counts { status count } } } }"""
RR_ASSETS = """query q($page_input: PageInput) { rapid_response_assets_page(page_input: $page_input) {
  rapid_response_assets { uuid asset_name exposure_status is_external exposure_opened_at status_changed_at } } }"""


# NodeZero's own wording for a result it couldn't confirm ("PHP Possibly Affected by ... (Inconclusive)")
_UNSURE = re.compile(r"\b(inconclusive|possibly affected|potentially affected)\b", re.I)


_LEVELS = ("low", "medium", "high", "critical")


def _level(word=None, score=None) -> str | None:
    """NodeZero's rating ("CRITICAL", "HIGH"... or a 0-10 score) as an incident severity; None when it gives neither."""
    w = str(word or "").lower()
    if w in _LEVELS:
        return w
    if w in ("info", "informational", "none"):
        return "low"
    if isinstance(score, (int, float)) and 0 <= score <= 10:
        return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    return None


def _dt(v) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00")) if v else None
    except ValueError:
        return None
    return t.replace(tzinfo=timezone.utc) if t is not None and t.tzinfo is None else t


def public(ip: str | None) -> bool:
    try:
        return ipaddress.ip_address(str(ip)).is_global
    except ValueError:
        return False


def _host(v) -> str | None:
    v = str(v or "").strip().lower().rstrip(".")
    return v if v and "." in v and len(v) <= 253 and re.fullmatch(r"[a-z0-9.-]+", v) and not re.fullmatch(r"[0-9.]+", v) else None


def split_asset(name: str) -> tuple[str | None, str | None]:
    """A Rapid Response asset's name: "203.0.113.10 (portal.example.com)", a bare address, or a bare host name."""
    m = _NAMED.match(str(name or ""))
    if m:
        return m.group(1), _host(m.group(2))
    n = str(name or "").strip()
    try:
        ipaddress.ip_address(n)
        return n, None
    except ValueError:
        return None, _host(n)


def _cve(vid: str, aliases=()) -> str | None:
    if _CVE.match(vid or ""):
        return vid
    return next((a for a in aliases or () if isinstance(a, str) and _CVE.match(a)), None)


async def collect(conn, client, ops: list[dict], since: datetime) -> list[dict]:
    """Every exploitable external host NodeZero has now: [{host, ip, vuln_id, cve, title, at, via, what}]."""
    from api.integrations.horizon3_series import PROVED
    out: list[dict] = []
    for op in ops:   # external pentests, running ones too (a Continuous External Test runs for days)
        if str(op.get("op_type") or "") != "ExternalAttack":
            continue
        if (_dt(op.get("launched_at")) or _dt(op.get("completed_at")) or since) < since:
            continue
        for w in await conn._pages(client, PROVED_WEAK, "weaknesses_page", "weaknesses", {"op_id": op["op_id"]},
                                   cap=50, page_extra=PROVED):
            vid = str(w.get("vuln_id") or "")[:200]
            ip, host = w.get("ip"), _host(w.get("host_name")) or split_asset(w.get("affected_asset_text") or "")[1]
            if _UNSURE.search(str(w.get("vuln_name") or "")):
                continue   # NodeZero's own "Possibly Affected ... (Inconclusive)": a lead, not a proven exploit
            if vid and w.get("has_proof") and (public(ip) or host):
                out.append({"host": host, "ip": ip if public(ip) else None, "vuln_id": vid, "cve": _cve(vid, w.get("vuln_aliases")),
                            "title": str(w.get("vuln_name") or vid)[:300], "at": _dt(w.get("created_at")) or _dt(op.get("launched_at")),
                            "severity": _level(w.get("context_severity") or w.get("severity"), w.get("score")),
                            "via": "external pentest", "what": str(op.get("name") or "External pentest")[:200]})
    responses = await conn._pages(client, RESPONSES, "rapid_responses_page", "rapid_responses", {}, cap=20)
    for r in responses:
        if not any(c.get("status") in _EXPLOITABLE and c.get("count") for c in r.get("asset_status_counts") or []):
            continue
        vid = str(r.get("vuln_id") or "")[:200]
        assets = await conn._pages(client, RR_ASSETS, "rapid_response_assets_page", "rapid_response_assets", {}, cap=20,
                                   page_extra={"filter_by_inputs": [{"field_name": "rapid_response_uuid", "values": [r["uuid"]]}]})
        for a in assets:
            if not a.get("is_external") or a.get("exposure_status") not in _EXPLOITABLE or not vid:
                continue
            ip, host = split_asset(a.get("asset_name"))
            if public(ip) or host:
                out.append({"host": host, "ip": ip if public(ip) else None, "vuln_id": vid, "cve": _cve(vid),
                            "title": str(r.get("name") or vid)[:300], "at": _dt(a.get("exposure_opened_at")) or _dt(a.get("status_changed_at")),
                            "via": "Rapid Response", "what": str(r.get("name") or "Rapid Response")[:200]})
    return out


def _outside(Device):
    """An asset that is the internet-facing side, never the server behind it: a website, a cloud resource record,
    or a host NodeZero made for an address nothing else knew."""
    from api.models.device import DeviceType
    return Device.device_type.in_([DeviceType.website, DeviceType.cloud_resource, DeviceType.unknown])


async def facing(db, host: str | None, ip: str | None):
    """The internet-facing asset: by host name, else by an address only one asset holds, else a new website asset."""
    from api.core.device_claim import claim_device
    from api.core.device_match import add_source
    from api.core.encryption import search_hash
    from api.models.device import Device, DeviceType
    d = None
    if host:
        d = (await db.execute(select(Device).where(or_(func.lower(Device.hostname) == host, func.lower(Device.fqdn) == host))
                              .order_by(Device.created_at).limit(1))).scalars().first()
    if d is None and ip:
        held = (await db.execute(select(Device).where(Device.ip_hash == search_hash(ip)).limit(2))).scalars().all()
        d = held[0] if len(held) == 1 else None
    if d is None:
        first = {"ip": ip, "ip_hash": search_hash(ip)} if ip else {}
        d = await claim_device(db, (host or ip)[:253], device_type=DeviceType.website if host else DeviceType.unknown,
                               source=SOURCE, **first)
        await db.flush()
    add_source(d, SOURCE)
    return d


async def behind(db, host: str | None, ip: str | None, cve: str | None, vid: str, skip) -> tuple:
    """(the internal asset, how it was matched, how sure) or (None, None, None)."""
    from api.core.encryption import search_hash
    from api.models.cloud import CloudAsset
    from api.models.device import Device
    from api.models.vuln import Finding, FindingStatus, Vulnerability
    inside = [~_outside(Device), Device.id != skip]
    if host:
        short = host.split(".", 1)[0]
        hits = (await db.execute(select(Device).where(*inside, or_(func.lower(Device.fqdn) == host, func.lower(Device.hostname) == host,
                                                                  func.lower(Device.hostname) == short)).limit(2))).scalars().all()
        if len(hits) == 1:
            return hits[0], f"an internal asset is named {host}", "confirmed"
    if ip:
        h = search_hash(ip)
        shared = (await db.execute(select(func.count()).select_from(Device).where(or_(Device.ip_hash == h, Device.public_ip_hash == h)))).scalar_one()
        hits = (await db.execute(select(Device).where(*inside, or_(Device.ip_hash == h, Device.public_ip_hash == h)).limit(2))).scalars().all()
        if len(hits) == 1 and shared == 1:
            return hits[0], f"{ip} is that asset's own address", "confirmed"
        if not hits:   # a cloud instance whose public address it is
            ids = {dev for dev, pubs in (await db.execute(select(CloudAsset.device_id, CloudAsset.public_ips)
                                                          .where(CloudAsset.device_id.is_not(None)))).all() if ip in (pubs or [])}
            if len(ids) == 1:
                d = await db.get(Device, next(iter(ids)))
                if d is not None and d.id != skip:
                    return d, f"{ip} is that cloud instance's public address", "confirmed"
    same = Vulnerability.cve_id == cve if cve else (Vulnerability.source == SOURCE) & (Vulnerability.source_vuln_id == vid)
    ids = (await db.execute(select(Finding.device_id).join(Vulnerability, Vulnerability.id == Finding.vuln_id)
                            .join(Device, Device.id == Finding.device_id)
                            .where(same, Finding.status == FindingStatus.open, *inside).distinct().limit(2))).scalars().all()
    if len(ids) == 1:
        return await db.get(Device, ids[0]), f"the only internal asset with {cve or vid} open", "likely"
    return None, None, None


async def _trusted(db, e: dict) -> dict:
    """NodeZero names an address with one host name, in a Rapid Response label ("203.0.113.10 (portal.example.com)")
    and in a weakness's host name alike. On an address several assets share (a CDN's), that name can belong to any of
    the sites behind it, so it is kept only to show ("labelled"), never to match: the server is then found by what
    doesn't depend on it (its own address, or the same vulnerability open), and the exposure is keyed by the address,
    so both NodeZero sources open one incident."""
    from api.core.encryption import search_hash
    from api.models.device import Device
    if not (e.get("host") and e.get("ip")):
        return e
    h = search_hash(e["ip"])
    held = (await db.execute(select(func.count()).select_from(Device).where(or_(Device.ip_hash == h, Device.public_ip_hash == h)))).scalar_one()
    return {**e, "host": None, "labelled": e["host"]} if held > 1 else e


async def apply(db, exposures: list[dict], iid: str | None) -> set:
    """Write each exposure as a finding and open its incident. Returns the findings' source ids (kept open)."""
    from api.models.vuln import Finding, Vulnerability
    from api.integrations.horizon3_series import scope
    mine = await scope(db, iid)
    now, kept, done = datetime.now(timezone.utc), set(), set()
    trusted = [await _trusted(db, e) for e in exposures]
    worst = {}   # one exposure reported by two NodeZero sources: the higher rating stands
    for e in trusted:
        k = f"{e['host'] or e['ip']}|{e['vuln_id']}".lower()
        rated, now_k = e.get("severity"), worst.get(k)
        if now_k is None or (rated and _LEVELS.index(rated) > _LEVELS.index(now_k)):
            worst[k] = rated or now_k
    for e in trusted:
        key = f"{e['host'] or e['ip']}|{e['vuln_id']}".lower()
        if key in done:
            continue
        done.add(key)
        e = {**e, "severity": worst.get(key)}
        edge = await facing(db, e["host"], e["ip"])
        inner, how, sure = await behind(db, e["host"], e["ip"], e["cve"], e["vuln_id"], edge.id)
        d = inner or edge
        v = (await db.execute(select(Vulnerability).where(Vulnerability.source == SOURCE, Vulnerability.source_vuln_id == e["vuln_id"]))).scalar_one_or_none()
        if v is None:
            v = Vulnerability(source=SOURCE, source_vuln_id=e["vuln_id"], title=e["title"][:512], domain="infra")
            db.add(v)
        v.cve_id = v.cve_id or e["cve"]
        v.exploit_available = True
        if e.get("severity") is None:   # a Rapid Response has no rating of its own: the vulnerability's CVSS, else critical
            score = v.cvss_base if v.cvss_base is not None else (await db.execute(
                select(func.max(Vulnerability.cvss_base)).where(Vulnerability.cve_id == e["cve"]))).scalar() if e["cve"] else None
            e = {**e, "severity": _level(None, score) or "critical"}
        v.severity = v.severity or e["severity"].capitalize()
        await db.flush()
        sid = f"{d.id}:{e['vuln_id']}"[:256]
        f = (await db.execute(select(Finding).where(Finding.source == SOURCE, Finding.source_id == sid, mine).limit(1))).scalar_one_or_none()
        if f is None:
            f = Finding(device_id=str(d.id), vuln_id=str(v.id), source=SOURCE, source_id=sid, domain="infra", first_detected=e["at"] or now)
            db.add(f)
        from api.models.vuln import FindingStatus
        f.integration_id, f.status, f.last_seen = iid, FindingStatus.open, max(_dt(t.isoformat()) for t in (f.last_seen, e["at"] or now) if t)
        f.is_reachable, f.reachability_source, f.reachability_updated_at, f.exposure = True, SOURCE, now, "internet"
        outside = {"host": e["host"], "ip": e["ip"], "labelled": e.get("labelled"), "asset": str(edge.id), "via": e["via"], "what": e["what"],
                   "at": e["at"].isoformat() if e["at"] else None, "matched": how, "confidence": sure}
        f.details = {**(f.details or {}), "has_proof": True, "verdict": "confirmed", "external": outside}
        for x in {d, edge}:
            x.is_internet_exposed = True
        kept.add(sid)
        await incident(db, key, e, d if inner else None, edge, how, sure)
    await db.flush()
    return kept


async def incident(db, key: str, e: dict, inner, edge, how, sure) -> None:
    """One Cyber Incident per host and vulnerability, opened once; later runs leave it to the team."""
    import json

    from api.models.incident import Incident, IncidentEntry
    from api.models.settings import AppSetting, AuditLog
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()
    opened = json.loads(row.value) if row is not None and row.value else {}
    if key in opened:
        return
    where = e["host"] or e["ip"]
    server = (inner.hostname if inner is not None else None)
    vname = e["cve"] or e["vuln_id"]
    title = f"Exploitable from the internet: {vname} on {where}"[:200]
    said = (f" (NodeZero labelled it {e['labelled']}; not used, because {e['ip']} is shared by several sites and the"
            " label can name any of them: check the site's certificate)") if e.get("labelled") else ""
    summary = (f"NodeZero ({e['via']}: {e['what']}) proved {e['title']} ({vname}) exploitable on {where}{said}"
               f"{' (' + e['ip'] + ')' if e['ip'] and e['host'] else ''}"
               f"{', found ' + e['at'].strftime('%Y-%m-%d %H:%M UTC') if e['at'] else ''}. "
               + (f"It reaches {server}: {how} ({'certain' if sure == 'confirmed' else 'likely, confirm it'})."
                  if server else "No internal server could be matched to it yet."))
    inc = Incident(title=title, severity=e.get("severity") or "critical", summary=summary[:4000], phase="identification", created_by=AUTHOR,
                   origin={"kind": "nodezero_external", "host": e["host"], "ip": e["ip"], "labelled": e.get("labelled"), "vuln": vname, "title": e["title"],
                           "via": e["via"], "what": e["what"], "at": e["at"].isoformat() if e["at"] else None,
                           "facing": str(edge.id), "server": str(inner.id) if inner is not None else None,
                           "server_name": server, "matched": how, "confidence": sure})
    db.add(inc)
    await db.flush()
    tasks = [("identification", "finding", summary),
             ("identification", "task", f"Confirm {where} reaches {server} ({how})" if server and sure != "confirmed"
              else f"Find the server behind {where}: its origin at the CDN or load balancer, then the internal host" if not server
              else f"Confirm the exposure on {server} in NodeZero's proof"),
             ("identification", "task", f"Look for exploitation of {vname} on {server or where} since it was exposed: web and application logs, EDR and the SIEM"),
             ("containment", "task", f"Restrict access to {where} (WAF or CDN rule, or take it off the internet) until it is fixed"),
             ("eradication", "task", f"Apply the vendor fix for {vname} on {server or where}"),
             ("recovery", "task", "Have NodeZero verify the fix (1-click verify) and confirm the exposure is closed"),
             ("lessons", "task", "Hold the lessons-learned review: how it was exposed, and what would catch the next one sooner")]
    for phase, kind, text in tasks:
        db.add(IncidentEntry(incident_id=inc.id, phase=phase, kind=kind, text=text[:4000], state="open" if kind == "task" else None,
                             ai_suggested=False, author=AUTHOR))
    opened[key] = inc.id
    if row is None:
        db.add(AppSetting(key=KEY, value=json.dumps(opened), is_sensitive=True))
    else:
        row.value = json.dumps(opened)
    db.add(AuditLog(actor_user_id=AUTHOR, actor_username=AUTHOR, action="incident.open", resource_type="incident",
                    resource_id=inc.id, detail=f"severity critical (from NodeZero: {e['via']})"))
    log.warning("Horizon3: opened incident %s, exploitable from the internet: %s", inc.id, vname)
