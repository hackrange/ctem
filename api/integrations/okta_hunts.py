"""Identity hunts over Okta's System Log: sequences Okta doesn't flag on its own, each an Identity threat.

  spray        one address fails the password of TEN or more accounts in an hour, few accounts sign in from it
               (an office's shared address signs in dozens), and one of the failed accounts then signs in from it
  enrolled     someone else removes a person's MFA factor, a new factor is enrolled within a day, and the session
               that enrolled it is one Okta itself scored new or risky (high risk, a new country, or a new device
               from a new place); a help desk replacing a lost phone enrolls from the person's usual device
  push         two or more Okta Verify pushes denied within an hour, then a push approved within the hour after
  deactivated  an account signs in or opens an app after it was deactivated (an existing session kept going)
  zone         a person adds a range of AT_LEAST addresses to a network zone, i.e. widens what Okta trusts
  policy_off   a person turns off or deletes a sign-on, app access, MFA enrollment or password policy or rule
  api_token    an Okta API token is created (whoever holds it can act as that admin without signing in)
  revived      an account signs in after 90 days or more without an Okta sign-in or an Active Directory logon
               (okta_ingest.note_revived, from the users read and the directory integration's last logon)

Every read is a GET of /api/v1/logs through the connector's allow-list and rate limit. The findings carry the
people's sign-in names only in the encrypted raw record and as a hash, like the other Okta threats."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from api.integrations.okta_ingest import when

log = logging.getLogger("open-ctem.okta")
SPRAY_ACCOUNTS, SPRAY_SHARED = 10, 3      # accounts failing from one address in an hour; more signing in = shared
ENROLL_WINDOW = timedelta(hours=24)
PUSH_DENIALS, PUSH_WINDOW = 2, timedelta(hours=1)
AFTER_DEACTIVATION = timedelta(minutes=5)  # Okta ends sessions within moments; anything later kept going
DEACTIVATED_BACK = timedelta(hours=48)     # deactivations re-checked this long for activity after them
AT_LEAST = 256                             # addresses in one added zone range: a whole /24 or wider
BACK, OVERLAP = timedelta(days=7), timedelta(hours=2)
MAX_PAGES, MAX_LOOKUPS = 30, 60            # per sync: log pages per query, targeted reads in all
_POLICY_TYPES = {"OKTA_SIGN_ON", "ACCESS_POLICY", "MFA_ENROLL", "PASSWORD"}
SCAN_TYPES = ("user.mfa.factor.deactivate", "user.mfa.factor.activate", "user.mfa.okta_verify.deny_push",
              "user.lifecycle.deactivate", "zone.update", "zone.create", "policy.rule.deactivate",
              "policy.rule.delete", "policy.lifecycle.deactivate", "policy.lifecycle.delete", "system.api_token.create")
# kind -> (threat type, severity, MITRE technique, title)
KINDS = {
    "spray": ("brute_force", "high", "T1110.003", "Password spray followed by a successful Okta sign-in"),
    "enrolled": ("mfa_bypass", "high", "T1098.005",
                 "New MFA factor enrolled from an unfamiliar session right after someone else removed one"),
    "push": ("mfa_fatigue", "high", "T1621", "Okta Verify push approved right after repeated denials"),
    "deactivated": ("account_takeover", "high", "T1078", "Okta account active after it was deactivated"),
    "zone": ("anomalous_access", "high", "T1556", "Okta network zone widened by a person"),
    "policy_off": ("mfa_bypass", "medium", "T1556", "Okta sign-in policy or rule turned off or deleted"),
    "api_token": ("privilege_escalation", "medium", "T1098.001", "Okta API token created"),
    "revived": ("anomalous_access", "medium", "T1078", "Dormant account signed in to Okta after 90 days or more unused"),
}


def _t(e: dict) -> datetime | None:
    return when(e.get("published"))


def _actor(e: dict) -> dict:
    return e.get("actor") or {}


def _users(e: dict) -> list[dict]:
    return [x for x in e.get("target") or [] if x.get("type") == "User"]


def _ip(e: dict) -> str | None:
    return str((e.get("client") or {}).get("ipAddress") or "")[:45] or None


def _ok(e: dict) -> bool:
    return (e.get("outcome") or {}).get("result") == "SUCCESS"


def _debug(e: dict) -> dict:
    d = (e.get("debugContext") or {}).get("debugData")
    return d if isinstance(d, dict) else {}


def finding(kind: str, key: str, at: datetime, login: str | None, ip: str | None, detail: dict) -> dict:
    """One threat row; the same sequence found again (overlapping reads) keeps the same id."""
    ext = "okta-hunt:" + kind + ":" + hashlib.sha256(key.encode()).hexdigest()[:40]
    return {"kind": kind, "external_id": ext, "detected_at": at, "login": login, "ip": ip, "detail": detail}


def unfamiliar(sign_in: dict) -> list[str]:
    """Okta's own reasons a sign-in is new to the person: high risk, a new country, a new device from a new place."""
    d = _debug(sign_in)
    b, risk = str(d.get("behaviors") or ""), str(d.get("risk") or "")
    why = []
    if "level=HIGH" in risk:
        why.append("Okta rated the sign-in high risk")
    if "New Country=POSITIVE" in b:
        why.append("new country")
    if "New Device=POSITIVE" in b and ("New Geo-Location=POSITIVE" in b or "New ASN=POSITIVE" in b):
        why.append("new device from a new place")
    return why


def spray_candidates(failures: list[dict]) -> dict[str, dict]:
    """Address -> {accounts: failed account ids, first: first failure} where one hour saw SPRAY_ACCOUNTS or more."""
    hours: dict[tuple, set] = defaultdict(set)
    first: dict[str, datetime] = {}
    for e in failures:
        ip, at, who = _ip(e), _t(e), _actor(e).get("id")
        if not (ip and at and who) or (e.get("outcome") or {}).get("reason") != "INVALID_CREDENTIALS":
            continue
        hours[(ip, at.strftime("%Y%m%d%H"))].add(who)
        first[ip] = min(first.get(ip, at), at)
    out: dict[str, dict] = {}
    for (ip, _), who in hours.items():
        if len(who) >= SPRAY_ACCOUNTS:
            c = out.setdefault(ip, {"accounts": set(), "first": first[ip]})
            c["accounts"] |= who
    return out


def spray(ip: str, cand: dict, sign_ins: list[dict]) -> dict | None:
    """A spray from ip followed by a success: few accounts sign in from it, one of them was among the failures."""
    ok = [e for e in sign_ins if _ok(e) and _ip(e) == ip and _t(e)]
    if not ok or len({_actor(e).get("id") for e in ok}) > SPRAY_SHARED:
        return None
    hit = sorted((e for e in ok if _actor(e).get("id") in cand["accounts"] and _t(e) >= cand["first"]), key=_t)
    if not hit:
        return None
    e = hit[0]
    return finding("spray", f"{ip}|{_actor(e).get('id')}", _t(e), _actor(e).get("alternateId"), ip,
                   {"accounts_failed": len(cand["accounts"]), "first_failure": cand["first"].isoformat(),
                    "signed_in": _t(e).isoformat()})


def enroll_candidates(events: list[dict]) -> list[tuple[dict, dict]]:
    """(removal by someone else, the person's next enrollment within ENROLL_WINDOW)."""
    acts: dict[str, list] = defaultdict(list)
    for e in events:
        if e.get("eventType") == "user.mfa.factor.activate" and _ok(e) and _t(e):
            acts[_actor(e).get("id")].append(e)
    out = []
    for e in events:
        if e.get("eventType") != "user.mfa.factor.deactivate" or not _t(e):
            continue
        for u in _users(e):
            if u.get("id") == _actor(e).get("id"):
                continue   # the person removed their own factor
            nxt = sorted((a for a in acts.get(u.get("id"), []) if timedelta(0) <= _t(a) - _t(e) <= ENROLL_WINDOW), key=_t)
            if nxt:
                out.append((e, nxt[0]))
    return out


def enrolled(removed: dict, added: dict, session: list[dict]) -> dict | None:
    """The enrollment's session sign-in, scored by Okta, decides: only an unfamiliar one is a finding."""
    starts = [e for e in session if e.get("eventType") == "user.session.start" and _ok(e)]
    why = sorted({w for e in starts for w in unfamiliar(e)})
    if not why:
        return None
    return finding("enrolled", str(added.get("uuid")), _t(added), _actor(added).get("alternateId"), _ip(added),
                   {"removed_by": _actor(removed).get("alternateId"), "removed": _t(removed).isoformat(),
                    "enrolled": _t(added).isoformat(), "why": why,
                    "country": ((added.get("client") or {}).get("geographicalContext") or {}).get("country")})


def push_candidates(events: list[dict]) -> dict[str, list[datetime]]:
    """Person id -> the times of a run of PUSH_DENIALS or more denials inside PUSH_WINDOW (last denial last)."""
    by: dict[str, list] = defaultdict(list)
    for e in events:
        if e.get("eventType") == "user.mfa.okta_verify.deny_push" and _t(e):
            by[_actor(e).get("id")].append(_t(e))
    out = {}
    for who, ts in by.items():
        ts.sort()
        for i in range(len(ts) - PUSH_DENIALS + 1):
            if ts[i + PUSH_DENIALS - 1] - ts[i] <= PUSH_WINDOW:
                out[who] = ts
                break
    return out


def push(who: str, denials: list[datetime], later: list[dict]) -> dict | None:
    """A push approved within PUSH_WINDOW of a denial run."""
    for e in sorted((e for e in later if e.get("eventType") == "user.authentication.auth_via_mfa" and _ok(e)
                     and _debug(e).get("factor") == "OKTA_VERIFY_PUSH" and _t(e)), key=_t):
        before = [d for d in denials if timedelta(0) < _t(e) - d <= PUSH_WINDOW]
        if len(before) >= PUSH_DENIALS:
            return finding("push", f"{who}|{_t(e).isoformat()}", _t(e), _actor(e).get("alternateId"), _ip(e),
                           {"denied": len(before), "first_denial": min(before).isoformat(), "approved": _t(e).isoformat()})
    return None


REACTIVATED = ("user.lifecycle.activate", "user.lifecycle.reactivate", "user.lifecycle.unsuspend")


def deactivated(gone: dict, later: list[dict], lifecycle: list[dict] = ()) -> dict | None:
    """The deactivated person signing in or opening an app after AFTER_DEACTIVATION and before the account was
    activated again (a rehire or a deactivation reversed: Okta lets nobody sign in while it's deactivated)."""
    u = (_users(gone) or [{}])[0]
    at = _t(gone)
    back = [_t(e) for e in lifecycle if e.get("eventType") in REACTIVATED and _t(e) and _t(e) > at
            and any(x.get("id") == u.get("id") for x in _users(e))]
    until = min(back) if back else None
    act = sorted((e for e in later if _actor(e).get("id") == u.get("id") and _ok(e) and _t(e)
                  and _t(e) - at > AFTER_DEACTIVATION and (until is None or _t(e) < until)
                  and e.get("eventType", "").startswith(("user.session.start", "user.authentication.", "app."))), key=_t)
    if not act:
        return None
    e = act[0]
    return finding("deactivated", str(gone.get("uuid")), _t(e), u.get("alternateId"), _ip(e),
                   {"deactivated": at.isoformat(), "deactivated_by": _actor(gone).get("alternateId"),
                    "first_after": _t(e).isoformat(), "event": e.get("eventType"), "events_after": len(act)})


def _size(value: str) -> int:
    try:
        if "-" in value:
            a, b = value.split("-", 1)
            return int(ipaddress.ip_address(b.strip())) - int(ipaddress.ip_address(a.strip())) + 1
        return ipaddress.ip_network(value.strip(), strict=False).num_addresses
    except ValueError:
        return 0


def zone_ranges(e: dict) -> dict[str, int]:
    """The zone's ranges after this change, as hash -> size (the addresses themselves aren't kept)."""
    try:
        z = json.loads(_debug(e).get("zoneData") or "{}")
    except (TypeError, ValueError):
        return {}
    out = {}
    for g in (z.get("gateways") or []) + (z.get("proxies") or []):
        v = str((g or {}).get("value") or "")
        if v:
            out[hashlib.sha256(v.encode()).hexdigest()[:24]] = _size(v)
    return out


def zone(e: dict, before: dict[str, int] | None) -> dict | None:
    """A person adding a range of AT_LEAST addresses. An update to a zone with no earlier record only records it
    (otherwise the first sync would count every existing range as added); a new zone counts all its ranges."""
    if _actor(e).get("type") != "User" or (before is None and e.get("eventType") != "zone.create"):
        return None
    added = {h: n for h, n in zone_ranges(e).items() if h not in (before or {})}
    big = [n for n in added.values() if n >= AT_LEAST]
    if not big:
        return None
    z = next((x for x in e.get("target") or []), {})
    return finding("zone", str(e.get("uuid")), _t(e), _actor(e).get("alternateId"), _ip(e),
                   {"zone": z.get("displayName"), "change": e.get("eventType"), "largest_added": max(big),
                    "ranges_added": len(added), "zone_seen_before": before is not None})


def policy_off(e: dict) -> dict | None:
    if _actor(e).get("type") != "User":
        return None
    pol = next((x for x in e.get("target") or [] if x.get("type") == "PolicyEntity"), {})
    ptype = (pol.get("detailEntry") or {}).get("policyType")
    if ptype not in _POLICY_TYPES:
        return None
    rule = next((x for x in e.get("target") or [] if x.get("type") == "PolicyRule"), {})
    return finding("policy_off", str(e.get("uuid")), _t(e), _actor(e).get("alternateId"), _ip(e),
                   {"change": e.get("displayMessage"), "policy": pol.get("displayName"), "policy_type": ptype,
                    "rule": rule.get("displayName")})


def api_token(e: dict) -> dict | None:
    tok = next((x for x in e.get("target") or [] if x.get("type") == "Token"), {})
    return finding("api_token", str(e.get("uuid")), _t(e), _actor(e).get("alternateId"), _ip(e),
                   {"token": tok.get("displayName")})


def revived(people) -> list[dict]:
    """Accounts the users read found signed in now after DORMANT without a sign-in (okta_ingest notes them)."""
    out = []
    for oid, v in getattr(people, "revived", {}).items():
        out.append(finding("revived", f"{oid}|{v['now'].isoformat()}", v["now"], v.get("login"), None,
                           {"previous_sign_in": v["before"].isoformat(), "signed_in": v["now"].isoformat(),
                            "days_without": (v["now"] - v["before"]).days, "last_seen_by": v.get("seen_by")}))
    return out


def _when(v) -> str:
    d = when(v) if isinstance(v, str) else v
    return d.strftime("%Y-%m-%d %H:%M UTC") if d else "?"


def describe(kind: str, d: dict) -> str:
    """What was found and what to do, in plain words; people are named masked, as elsewhere on the Identity page."""
    from api.integrations.okta_signals import _mask
    if kind == "spray":
        return (f"{d['accounts_failed']} accounts failed their Okta password from this address within an hour, starting "
                f"{_when(d['first_failure'])}; this account then signed in from it at {_when(d['signed_in'])}. Few accounts "
                "sign in from the address, so it is not an office connection. Reset the password, revoke the account's "
                "sessions and check what it opened.")
    if kind == "enrolled":
        return (f"{_mask(d.get('removed_by')) or 'Someone else'} removed this person's MFA factor at {_when(d['removed'])}; a "
                f"new factor was enrolled at {_when(d['enrolled'])} from a session Okta scored unfamiliar "
                f"({', '.join(d['why'])}){' in ' + d['country'] if d.get('country') else ''}. Confirm with the person, "
                "through a known phone number, that they enrolled it; if not, remove the factor and revoke sessions.")
    if kind == "push":
        return (f"The person denied {d['denied']} Okta Verify pushes from {_when(d['first_denial'])}, then approved one at "
                f"{_when(d['approved'])}. That is how MFA fatigue gets in. Ask the person whether they started that "
                "sign-in; if not, reset the password and revoke sessions.")
    if kind == "deactivated":
        return (f"The account was deactivated at {_when(d['deactivated'])}"
                f"{' by ' + (_mask(d['deactivated_by']) or 'automation') if d.get('deactivated_by') else ''}, but it was "
                f"still active at {_when(d['first_after'])} ({d['events_after']} event(s) after, first {d['event']}). "
                "A session kept going: revoke it in Okta and check what it reached.")
    if kind == "zone":
        return (f"Network zone \"{d.get('zone')}\" ({d['change']}): {d['ranges_added']} range(s) added, the largest "
                f"{d['largest_added']:,} addresses. A wider trusted network lets more sign-ins skip MFA or location rules. "
                "Confirm the change with whoever made it and the change ticket.")
    if kind == "policy_off":
        return (f"{d['change']}: {d.get('rule') or d.get('policy')} in {d.get('policy')} ({d['policy_type']}). Sign-ins it "
                "covered may now skip MFA or other conditions. Confirm the change was planned.")
    if kind == "api_token":
        return (f"API token \"{d.get('token')}\" created. Whoever holds it acts as this admin without signing in. Confirm "
                "who asked for it and that it is stored safely; revoke it if nobody owns it.")
    if kind == "revived":
        return (f"Last seen {_when(d['previous_sign_in'])} by {d.get('last_seen_by') or 'Okta'} ({d['days_without']} days "
                f"without use), then signed in to Okta at {_when(d['signed_in'])}. Confirm the person returned (leave, "
                "rehire); an unused account that wakes up is a common takeover route.")
    return ""


def _f(*parts: str) -> str:
    return quote(" or ".join(parts) if len(parts) > 1 else parts[0])


async def read(conn, client, filt: str, since: datetime, until: datetime | None = None, pages: int = MAX_PAGES) -> list:
    """Log events matching filt since `since`, oldest first, at most `pages` pages."""
    url = (f"/api/v1/logs?since={quote(since.strftime('%Y-%m-%dT%H:%M:%S.000Z'))}"
           + (f"&until={quote(until.strftime('%Y-%m-%dT%H:%M:%S.000Z'))}" if until else "")
           + f"&limit=1000&sortOrder=ASCENDING&filter={filt}")
    out: list = []
    for _ in range(pages):
        body, url = await conn.fetch(url, client)
        batch = [e for e in body if isinstance(e, dict)] if isinstance(body, list) else []
        out += batch
        if not batch or not url:
            break
    return out


async def find(conn, client, since: datetime, now: datetime, zones: dict, people=None) -> list[dict]:
    """Every hunt's findings for events since `since`. zones: zone id -> its ranges, carried between syncs."""
    budget = [MAX_LOOKUPS]

    async def lookup(filt: str, start: datetime, end: datetime | None = None) -> list:
        if budget[0] <= 0:
            return []
        budget[0] -= 1
        return await read(conn, client, quote(filt), start, end, pages=3)

    out: list[dict] = []
    events = await read(conn, client, _f(*(f'eventType eq "{t}"' for t in SCAN_TYPES)), since)
    failures = await read(conn, client, quote('eventType eq "user.session.start" and outcome.result eq "FAILURE"'), since)
    for ip, cand in spray_candidates(failures).items():
        try:
            ip = str(ipaddress.ip_address(ip))   # only an address goes into the filter
        except ValueError:
            continue
        hit = spray(ip, cand, await lookup(f'eventType eq "user.session.start" and client.ipAddress eq "{ip}"', cand["first"]))
        out += [hit] if hit else []
    for removed, added in enroll_candidates(events):
        sid = (added.get("authenticationContext") or {}).get("rootSessionId")
        if sid and str(sid).isalnum():
            hit = enrolled(removed, added, await lookup(f'authenticationContext.rootSessionId eq "{sid}"', _t(added) - ENROLL_WINDOW, now))
            out += [hit] if hit else []
    for who, denials in push_candidates(events).items():
        if str(who).isalnum():
            hit = push(who, denials, await lookup(f'actor.id eq "{who}" and eventType eq "user.authentication.auth_via_mfa"', min(denials)))
            out += [hit] if hit else []
    for e in events:
        et = e.get("eventType", "")
        if et == "user.lifecycle.deactivate" and _t(e) and now - _t(e) <= DEACTIVATED_BACK:
            uid = (_users(e) or [{}])[0].get("id")
            if uid and str(uid).isalnum():
                life = await lookup(f'target.id eq "{uid}" and eventType sw "user.lifecycle."', _t(e))
                hit = deactivated(e, await lookup(f'actor.id eq "{uid}" and outcome.result eq "SUCCESS"', _t(e)), life)
                out += [hit] if hit else []
        elif et.startswith("zone."):
            zid = next((x.get("id") for x in e.get("target") or []), None)
            hit = zone(e, zones.get(zid))
            out += [hit] if hit else []
            if zid:
                zones[zid] = zone_ranges(e)
        elif et.startswith(("policy.rule.", "policy.lifecycle.")):
            hit = policy_off(e)
            out += [hit] if hit else []
        elif et == "system.api_token.create":
            hit = api_token(e)
            out += [hit] if hit else []
    if people is not None:
        out += revived(people)
    return out


async def run(conn, client, db, people) -> int:
    """New findings since the last sync, each saved once as an Identity threat."""
    from api.core.encryption import search_hash
    from api.integrations.base import load_sync_state, save_sync_state
    from api.integrations.okta_signals import SOURCE, _mask
    from api.models.identity import IdentityThreat, ItdrAlertStatus, ItdrThreatType
    from sqlalchemy import select
    now = datetime.now(timezone.utc)
    state = await load_sync_state(db, conn.integration_id)
    since = max((when(state.get("hunts_since")) or now - BACK) - OVERLAP, now - BACK)
    zones = state.get("hunt_zones") if isinstance(state.get("hunt_zones"), dict) else {}
    rows = await find(conn, client, since, now, zones, people)
    ids = [r["external_id"] for r in rows]
    have = {x for (x,) in (await db.execute(select(IdentityThreat.external_id).where(
        IdentityThreat.source == SOURCE, IdentityThreat.external_id.in_(ids)))).all()} if ids else set()
    n = 0
    for r in rows:
        if r["external_id"] in have or r["detected_at"] is None:
            continue
        have.add(r["external_id"])
        ttype, sev, mitre, title = KINDS[r["kind"]]
        t = IdentityThreat(source=SOURCE, external_id=r["external_id"], threat_type=ItdrThreatType(ttype), severity=sev,
                           status=ItdrAlertStatus.active, title=title, mitre_technique_id=mitre, source_ip=r["ip"],
                           detected_at=r["detected_at"], app_name="Okta", raw={"hunt": r["kind"], **r["detail"]},
                           description=describe(r["kind"], r["detail"])[:2000])
        if r["login"]:
            t.user_email_hash, t.user_display = search_hash(r["login"].lower()), (_mask(r["login"]) or "")[:256]
        db.add(t)
        n += 1
    await db.commit()
    await save_sync_state(db, conn.integration_id, {**(await load_sync_state(db, conn.integration_id)),
                                                    "hunts_since": now.isoformat(), "hunt_zones": zones})
    return n
