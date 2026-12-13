"""Who, what, when, where and why for one alert, from what the alert carries and what CTEM already knows.

Who: every account the alert names (its user field, the accounts a rule saw tried, the EDR's user) and the people
signed in to the hosts it names, each matched to the directory. What: the detection and its outcome. When: first and
last seen, and how many times. Where: each address and host, with the network that owns a public address, whether
it's one of our firewalls, and the CTEM device for a host. Why: the rule that fired and the facts that make it
matter (a firewall that allows admin sign-in from the internet).

Nothing here is guessed: what the alert doesn't carry is left out. Person details (name, title, department,
location, account state) need identity.view; without it only the account names show.
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

MAX_ACCOUNTS = 25
MAX_PLACES = 12
_NOT_A_USER = {"", "-", "unknown", "n/a", "na", "none", "null", "system", "nt authority\\system", "local service",
               "network service", "anonymous logon", "root"}
_ACCOUNT = re.compile(r"^[\w.$@\\ '-]{1,128}$")
_TRIED_KEYS = ("usernames_tried", "users", "accounts", "user_list")
_SRC_KEYS = ("src", "src_ip", "source_ip", "calling_station_id", "client_ip", "remote_ip")
_DEST_KEYS = ("dest", "dest_ip", "dest_host", "nas_identifier", "devicehostname", "device", "hostname")


def _s(v, n: int = 200) -> str | None:
    if v is None:
        return None
    if isinstance(v, list):
        v = v[0] if v else None
        if v is None:
            return None
    v = str(v).strip()
    return v[:n] if v else None


def _many(v) -> list[str]:
    """A field that may hold one value, a list, or a comma/space separated string."""
    if isinstance(v, list):
        items = v
    elif isinstance(v, str):
        items = re.split(r"[,;\s]+", v)
    else:
        return []
    return [x for x in (str(i).strip()[:128] for i in items[:200]) if x]


def _account_ok(a: str | None) -> bool:
    return bool(a) and a.strip().lower() not in _NOT_A_USER and bool(_ACCOUNT.match(a.strip()))


def _epoch(v) -> datetime | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    if not 946684800 < f < 4102444800:   # 2000..2100
        return None
    return datetime.fromtimestamp(f, timezone.utc)


def _iso(v) -> datetime | None:
    if not isinstance(v, str) or not v:
        return None
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return _epoch(v)
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _ip(v: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address((v or "").strip())
    except ValueError:
        return None


async def raw_item(db: AsyncSession, alert_id: str) -> dict:
    """The alert as the tool sent it (its raw row and its own fields), for the parts normalize() leaves out."""
    from api.models.settings import AppSetting
    key, _, idx = alert_id.partition("#")
    row = (await db.execute(select(AppSetting.value).where(AppSetting.key == key))).scalar_one_or_none()
    try:
        data = json.loads(row) if row else None
    except ValueError:
        return {}
    items = [x for x in (data if isinstance(data, list) else [data]) if isinstance(x, dict)]
    try:
        item = items[int(idx)] if idx else (items[0] if items else {})
    except (ValueError, IndexError):
        return {}
    item = dict(item)
    item.pop("detail_enc", None)
    return item


def accounts(alert: dict, item: dict, detail: dict) -> list[dict]:
    """[{account, how}] in the order they matter: the alert's own user, then the accounts it saw tried."""
    raw = item.get("raw") if isinstance(item.get("raw"), dict) else {}
    out: dict[str, dict] = {}

    def add(name, how):
        name = _s(name, 128)
        if _account_ok(name) and name.lower() not in out and len(out) < MAX_ACCOUNTS:
            out[name.lower()] = {"account": name, "how": how}

    add((alert.get("ends") or {}).get("user"), "Named in the alert")
    add(raw.get("user") or raw.get("user_name") or raw.get("username"), "Named in the alert")
    u = (detail or {}).get("user") or {}
    if isinstance(u, str):
        add(u, "Ran the detected activity")
    elif isinstance(u, dict) and u.get("name"):
        add(f"{u['domain']}\\{u['name']}" if u.get("domain") else u["name"], "Ran the detected activity")
    add((alert.get("fields") or {}).get("user"), "Ran the detected activity")
    for k in _TRIED_KEYS:
        for name in _many(raw.get(k)):
            add(name, "Tried in the attack")
    return list(out.values())


def hosts(alert: dict, item: dict) -> list[str]:
    raw = item.get("raw") if isinstance(item.get("raw"), dict) else {}
    names = [alert.get("hostname"), item.get("source_asset"), item.get("destination_asset"),
             (alert.get("ends") or {}).get("dest"), (alert.get("ends") or {}).get("source")]
    names += [raw.get(k) for k in _DEST_KEYS]
    out = []
    for n in names:
        n = _s(n, 253)
        if n and n != "-" and _ip(n) is None and n.lower() not in (x.lower() for x in out):
            out.append(n)
    return out[:MAX_PLACES]


def addresses(alert: dict, item: dict) -> list[tuple[str, str]]:
    """[(address, role)]: where it came from and where it went."""
    raw = item.get("raw") if isinstance(item.get("raw"), dict) else {}
    ends = alert.get("ends") or {}
    pairs = [(ends.get("source"), "Source"), (ends.get("dest"), "Target")]
    pairs += [(raw.get(k), "Source") for k in _SRC_KEYS] + [(raw.get(k), "Target") for k in ("dest", "dest_ip")]
    pairs += [(v, "Source") for v in _many(raw.get("sources")) + _many(raw.get("source_list"))]
    out, seen = [], set()
    for v, role in pairs:
        v = _s(v, 64)
        if v and _ip(v) is not None and v not in seen:
            seen.add(v)
            out.append((v, role))
    return out[:MAX_PLACES]


async def directory(db: AsyncSession, names: list[str]) -> dict[str, object]:
    """{lowercased account as given: User} for directory people, by sAMAccountName or UPN."""
    from api.core.encryption import search_hash
    from api.core.user_match import bare
    from api.models.user import User
    short = {n.lower(): bare(n) for n in names if bare(n)}
    if not short:
        return {}
    hashes = {search_hash(b) for b in short.values()} | {search_hash(n.strip().lower()) for n in short}
    rows = (await db.execute(select(User).where(or_(func.lower(User.username).in_(set(short.values())),
                                                    User.upn_local_hash.in_(hashes), User.upn_hash.in_(hashes)))
                             .limit(MAX_ACCOUNTS * 4))).scalars().all()
    by: dict[str, object] = {}
    for u in rows:
        for k in filter(None, {bare(u.username), bare(u.upn)}):
            if k not in by or (u.title and not getattr(by[k], "title", None)):   # the directory person over a login
                by[k] = u
    return {n: by[b] for n, b in short.items() if b in by}


def _person(u, details: bool) -> dict:
    if not details:
        return {"in_directory": True}
    loc = ", ".join(x for x in (u.city, u.state) if x)
    return {"in_directory": True, "name": u.display_name, "title": u.title, "department": u.department,
            "office": u.office, "location": loc or None, "service_account": bool(u.is_service_account),
            "disabled": bool(u.ad_disabled), "locked": bool(u.ad_locked_out),
            "last_logon": u.ad_last_logon.isoformat() if u.ad_last_logon else None,
            "admin_groups": sum(1 for g in (u.ad_groups or []) if re.search(r"admin|priv|domain admins", str(g), re.I))}


async def _signed_in(db: AsyncSession, names: list[str], scope: list) -> list[dict]:
    """The person last signed in to each host the alert names (devices the viewer may see)."""
    from api.core.device_match import host_key
    from api.models.device import Device
    keys = {host_key(n) for n in names} - {None}
    if not keys:
        return []
    rows = (await db.execute(select(Device).where(Device.host_key.in_(keys), *scope).limit(MAX_PLACES))).scalars().all()
    return [{"account": d.last_login_user, "how": f"Signed in to {d.hostname}", "device_id": str(d.id)}
            for d in rows if _account_ok(d.last_login_user)]


async def _fortigates(db: AsyncSession, names: list[str], ips: list[str]) -> dict[str, dict]:
    """{name or address: {fortigate, admin: [(interface, [protocols])]}} for our FortiGates the alert names."""
    from api.core.encryption import search_hash
    from api.core.fortigate import admin_on
    from api.models.fortigate import FortiGate, FortiGateLink
    by_name = {n.lower(): n for n in names}
    out: dict[str, dict] = {}
    gates = []
    if by_name:
        gates = (await db.execute(select(FortiGate).where(func.lower(FortiGate.name).in_(set(by_name)))
                                  .limit(MAX_PLACES))).scalars().all()
    hashes = {search_hash(a): a for a in ips}
    links_by_ip = []
    if hashes:
        links_by_ip = (await db.execute(select(FortiGateLink).where(FortiGateLink.address_hash.in_(set(hashes)))
                                        .limit(MAX_PLACES))).scalars().all()
    ids = {g.id for g in gates} | {ln.fortigate_id for ln in links_by_ip}
    if not ids:
        return {}
    every = (await db.execute(select(FortiGate).where(FortiGate.id.in_(ids)))).scalars().all()
    links = (await db.execute(select(FortiGateLink).where(FortiGateLink.fortigate_id.in_(ids)))).scalars().all()
    for g in every:
        mine = [ln for ln in links if ln.fortigate_id == g.id]
        info = {"fortigate": g.name, "admin": [{"interface": ln.name, "access": admin_on(ln)} for ln in mine
                                               if ln.public and admin_on(ln)],
                "addresses": [{"interface": ln.name, "address": ln.address, "public": bool(ln.public)}
                              for ln in sorted(mine, key=lambda x: (not x.public, x.name))][:8]}
        if g.name and g.name.lower() in by_name:
            out[by_name[g.name.lower()]] = info
        for ln in mine:
            if ln.address_hash in hashes:
                out[hashes[ln.address_hash]] = {**info, "interface": ln.name}
    return out


async def build(db: AsyncSession, alert: dict, detail: dict, *, details: bool, scope: list | None) -> dict:
    """The summary. details: the viewer may see people's directory details (identity.view); scope: the devices whose
    signed-in person the viewer may see (None: none of them)."""
    from api.enrichment.asn import lookup, reader
    item = await raw_item(db, alert["id"])
    raw = item.get("raw") if isinstance(item.get("raw"), dict) else {}

    # Who
    who = accounts(alert, item, detail)
    host_names = hosts(alert, item)
    for p in (await _signed_in(db, host_names, scope) if scope is not None else []):
        if p["account"].lower() not in {w["account"].lower() for w in who} and len(who) < MAX_ACCOUNTS:
            who.append(p)
    found = await directory(db, [w["account"] for w in who])
    for w in who:
        u = found.get(w["account"].lower())
        w["person"] = _person(u, details) if u is not None else None

    # When
    first = _epoch(raw.get("first")) or _iso(alert.get("detected_at"))
    last = _epoch(raw.get("last")) or _epoch(raw.get("last_seen")) or _iso(item.get("ended_at")) or first
    if first and last and first > last:   # the tool's own last time beats when CTEM first saw it
        first = last
    count = None
    for k in ("count", "attempts", "events"):
        try:
            count = int(float(raw.get(k)))
            break
        except (TypeError, ValueError):
            continue

    # Where
    ips = addresses(alert, item)
    r = await reader(db)
    gates = await _fortigates(db, host_names, [a for a, _ in ips])
    places = []
    for a, role in ips:
        ip = _ip(a)
        p = {"address": a, "role": role, "internet": bool(ip and ip.is_global)}
        if p["internet"]:
            hit = lookup(r, a)
            if hit:
                p["asn"], p["network"] = hit
        if a in gates:
            p["fortigate"] = gates[a]["fortigate"]
            p["interface"] = gates[a].get("interface")
        places.append(p)
    for n in host_names:
        p = {"host": n, "role": "Host"}
        if n in gates:
            p["fortigate"] = gates[n]["fortigate"]
        places.append(p)

    # Why
    why = []
    rule = _s(raw.get("search_name"), 200) or _s(item.get("type"), 200) or _s(alert.get("technique"), 200)
    if rule:
        why.append(f"Rule: {rule}")
    reason = _s(raw.get("description"), 200)
    if reason and reason != rule and reason != alert.get("title"):
        why.append(f"Reported as: {reason}")
    if alert.get("tactic"):
        why.append(f"MITRE ATT&CK: {alert['tactic']}" + (f" / {alert['technique']}" if alert.get("technique") else ""))
    for g in {v["fortigate"]: v for v in gates.values()}.values():
        for ad in g["admin"]:
            why.append(f"{g['fortigate']} allows admin sign-in ({', '.join(ad['access'])}) on its internet-facing "
                       f"interface {ad['interface']}")
    if any(p.get("internet") and p["role"] == "Source" for p in places):
        why.append("It came from the internet")

    out = {
        "who": who,
        "what": {"title": alert.get("title"), "description": alert.get("description"), "severity": alert.get("severity"),
                 "source": alert.get("source")},
        "when": {"first": first.isoformat() if first else None, "last": last.isoformat() if last else None,
                 "count": count},
        "where": places[:MAX_PLACES * 2],
        "why": why,
        "people_details": details,
        "more": more_kind(alert, item) is not None,
    }
    from api.core.alert_risk import assess
    out["risk"] = assess(alert, out, None, raw)
    return out


# --- One read-only follow-up search, for alerts whose own row leaves out where it came from ---------------------------

_NPS = re.compile(r"\bIAS_|\bRADIUS\b|\bNPS\b", re.I)


def more_kind(alert: dict, item: dict) -> str | None:
    """'nps' for a Microsoft NPS (RADIUS) result with an account: its log keeps the caller's address and the device it
    signed in to on a different line of the same session, so the alert can't carry them."""
    if alert.get("source") != "splunk":
        return None
    raw = item.get("raw") if isinstance(item.get("raw"), dict) else {}
    text = " ".join(str(raw.get(k) or "") for k in ("search_name", "description")) + " " + (alert.get("title") or "")
    user = _s(raw.get("user"), 128)
    return "nps" if _NPS.search(text) and _account_ok(user) else None


NPS_TYPE = "nps:log"
_INDEX = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


async def nps_indexes(db: AsyncSession) -> list[str]:
    """The Splunk indexes the hunt's schema saw NPS logs in (index=* is never searched)."""
    from api.hunt.schema import load_schema
    schema = await load_schema(db) or {}
    found = [name for name, info in (schema.get("indexes") or {}).items()
             if isinstance(info, dict) and NPS_TYPE in (info.get("types") or {}) and _INDEX.match(str(name))]
    return sorted(found)[:5]


def _where(indexes: list[str]) -> str:
    return "(" + " OR ".join(f"index={i}" for i in indexes) + f") sourcetype=\"{NPS_TYPE}\""


def nps_searches(user: str, when: datetime, indexes: list[str]) -> list[dict]:
    """SPL for one account's RADIUS sessions around the alert, each reject or accept with its caller and device."""
    from api.hunt.spl_guard import quote_value
    start, end = int(when.timestamp()) - 3600, int(when.timestamp()) + 600
    q = quote_value(user)
    return [{"earliest": str(start), "latest": str(end), "spl":
             f"search {_where(indexes)} fully_qualified_distinguished_name={q} "
             "| eventstats values(calling_station_id) as caller values(nas_identifier) as device "
             "values(connect_info) as kind values(client_friendly_name) as client values(client_ip_address) as client_ip by class "
             "| where packet_type=2 OR packet_type=3 | fillnull value=\"-\" caller device kind client client_ip "
             "| stats count by caller device kind client client_ip packet_type_description reason_code_description"}]


def nps_campaign(callers: list[str], indexes: list[str]) -> dict:
    """SPL for how many accounts each internet caller tried in the last day."""
    from api.hunt.spl_guard import quote_value
    terms = " OR ".join(f"calling_station_id={quote_value(c)}" for c in callers)
    return {"earliest": "-24h", "latest": "now", "spl":
            f"search {_where(indexes)} packet_type=1 ({terms}) "
            "| stats count dc(user_name) as accounts by calling_station_id"}


def _mv(v) -> list[str]:
    return [str(x)[:200] for x in (v if isinstance(v, list) else [v]) if x not in (None, "", "-")]


async def more(db: AsyncSession, alert: dict) -> dict:
    """Run the follow-up searches (read-only, vetted) and shape what they found; cached by the caller."""
    from api.hunt.spl_guard import vet_spl
    from api.integrations.base import get_connector
    from api.models.integration import IntegrationConfig
    item = await raw_item(db, alert["id"])
    if more_kind(alert, item) != "nps":
        return {"ok": False, "reason": "Nothing more to look up for this alert."}
    raw = item["raw"]
    when = _epoch(raw.get("last_seen")) or _epoch(raw.get("last")) or _iso(alert.get("detected_at"))
    if when is None:
        return {"ok": False, "reason": "The alert has no time to search around."}
    cfg = (await db.execute(select(IntegrationConfig).where(IntegrationConfig.vendor == "splunk",
                                                            IntegrationConfig.is_enabled.is_(True)))).scalars().first()
    if cfg is None:
        return {"ok": False, "reason": "Splunk isn't connected."}
    indexes = await nps_indexes(db)
    if not indexes:
        return {"ok": False, "reason": "No Splunk index with RADIUS (NPS) logs is known yet: the Hunt page's data "
                                       "map finds them."}
    sp = get_connector("splunk", cfg.config)
    sessions = []
    for s in nps_searches(raw["user"], when, indexes):
        for row in await sp.run_search(vet_spl(s["spl"], 100), earliest=s["earliest"], latest=s["latest"], max_rows=100):
            try:
                n = int(row.get("count") or 0)
            except ValueError:
                n = 0
            for caller in _mv(row.get("caller")) or [None]:
                sessions.append({"caller": caller, "device": ", ".join(_mv(row.get("device"))) or None,
                                 "client": ", ".join(_mv(row.get("client"))) or None,
                                 "client_ip": ", ".join(a for a in _mv(row.get("client_ip")) if _ip(a)) or None,
                                 "kind": ", ".join(_mv(row.get("kind"))) or None,
                                 "outcome": _s(row.get("packet_type_description"), 40),
                                 "reason": _s(row.get("reason_code_description"), 60), "count": n})
    callers = sorted({s["caller"] for s in sessions if s["caller"] and (ip := _ip(s["caller"])) and ip.is_global})[:5]
    campaign = []
    if callers:
        c = nps_campaign(callers, indexes)
        for row in await sp.run_search(vet_spl(c["spl"], 10), earliest=c["earliest"], latest=c["latest"], max_rows=10):
            campaign.append({"caller": _s(row.get("calling_station_id"), 64), "tries": _s(row.get("count"), 12),
                             "accounts": _s(row.get("accounts"), 12)})
    from api.enrichment.asn import lookup, reader
    r = await reader(db)
    nets = {c: lookup(r, c) for c in callers}
    devices = sorted({d.strip() for s in sessions if s["device"] for d in s["device"].split(",")})[:MAX_PLACES]
    client_ips = sorted({a.strip() for s in sessions if s["client_ip"] for a in s["client_ip"].split(",")})[:MAX_PLACES]
    gates = await _fortigates(db, devices, callers + client_ips)
    accepted = sum(s["count"] for s in sessions if (s["outcome"] or "").lower() == "access-accept")
    return {"ok": True, "kind": "nps", "sessions": sessions[:50], "campaign": campaign,
            "networks": {c: {"asn": v[0], "network": v[1]} for c, v in nets.items() if v},
            "fortigates": {k: v for k, v in gates.items() if k in devices or k in client_ips}, "accepted": accepted,
            "at": datetime.now(timezone.utc).isoformat()}
