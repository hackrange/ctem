"""Who an identity alert is about and where it happened, for the hunt and the Identity page.

The person: the directory person behind the alert, by its identity provider user id (a Grip brute-force alert names the
Okta user) or by the keyed hash of their email. The alert keeps only a masked address, so without a person an analyst
can't act on it: a Grip alert that names nobody CTEM can find is left out of hunts (unresolved()).
Where: the sign-in that was guessed (Okta), the apps opened right after it, the IP and location it succeeded from,
and the attempts that failed first, from Okta's System Log when it was read (api/integrations/okta_bruteforce.py),
else from the alert itself."""
from __future__ import annotations

import ipaddress
from collections import Counter

from sqlalchemy import select


def _ips(text) -> list[str]:
    out = []
    for x in str(text or "").split(","):
        try:
            out.append(str(ipaddress.ip_address(x.strip())))
        except ValueError:
            continue
    return out


def _place(s: dict) -> str:
    return ", ".join(x for x in (s.get("city"), s.get("region"), s.get("country")) if x)


def where(t, trusted=()) -> dict:
    """The target, the source and the failures behind one alert; only what's known. trusted: the company's own
    networks (api/core/trusted_networks.py)."""
    raw = t.raw if isinstance(t.raw, dict) else {}
    u = raw.get("uniqueFieldsData") if isinstance(raw.get("uniqueFieldsData"), dict) else {}
    okta = raw.get("okta") if isinstance(raw.get("okta"), dict) else {}
    tries = [s for s in okta.get("sign_ins") or [] if isinstance(s, dict)]
    ok = [s for s in tries if str(s.get("result") or "").upper() == "SUCCESS"]
    bad = [s for s in tries if str(s.get("result") or "").upper() != "SUCCESS"]
    win = ok[-1] if ok else {}
    out = {"target": (f"{t.app_name} sign-in" if t.app_name == "Okta" else t.app_name) or None,
           "apps_after": list(okta.get("apps") or [])[:20],
           "source_ip": win.get("ip") or t.source_ip,
           "location": _place(win) or t.country,
           "device": " on ".join(x for x in (win.get("browser"), win.get("os")) if x) or None,
           "failures": len(bad) or (int(u["failure_count"]) if str(u.get("failure_count") or "").isdigit() else None),
           "first_failure": (bad[0].get("at") if bad else None) or u.get("first_failure_time"),
           "success_at": win.get("at") or u.get("success_login_time")}
    from api.core.trusted_networks import trusted as _ours
    if trusted and _ours(trusted, out["source_ip"]):
        out["trusted_network"] = True
    if bad and win:
        out["assessment"] = assess(bad, win, trusted)   # only a sign-in that succeeded from it reads as the person
    if bad:
        seen = Counter((s.get("ip"), _place(s)) for s in bad)
        out["failed_from"] = [{"ip": ip, "location": loc or None, "attempts": n} for (ip, loc), n in seen.most_common(10)]
        reasons = Counter(s.get("reason") for s in bad if s.get("reason"))
        out["failure_reasons"] = [r for r, _ in reasons.most_common(3)]
    elif u.get("failure_source_ips"):
        out["failed_from"] = [{"ip": ip, "location": None, "attempts": n} for ip, n in Counter(_ips(u["failure_source_ips"])).most_common(10)]
    return {k: v for k, v in out.items() if v not in (None, "", [])}


_PHONE = ("iphone", "ipad", "ios", "android")


def _phone(s: dict) -> bool:
    return any(p in str(s.get("os") or "").lower() for p in _PHONE)


HARMLESS = ("Likely the person mistyping", "Probably the person", "Likely the person: the sign-in succeeded from your company")   # what assess() says when the tries look like theirs


def harmless(assessment: str | None) -> bool:
    """open-ctem judged the failed tries the person's own: mistyped here, from their city, or a phone with an old password."""
    return str(assessment or "").startswith(HARMLESS)


TRUSTED = "Likely the person: the sign-in succeeded from your company's trusted network"


def assess(bad: list[dict], win: dict, trusted=()) -> str:
    """Mistyped or guessed: compare where the failed tries came from with where the sign-in succeeded. A phone on
    mobile data shows another IP and a nearby city, so it isn't read as somewhere else; another country is. A sign-in
    that succeeded from the company's own network (trusted) is the person's."""
    from api.core.trusted_networks import trusted as _ours
    if trusted and _ours(trusted, win.get("ip")) and all(f.get("ip") == win.get("ip") or _ours(trusted, f.get("ip")) for f in bad):
        return TRUSTED   # only when the failed tries came from there too: guesses from elsewhere are still judged below
    if all(f.get("ip") and f.get("ip") == win.get("ip") for f in bad):
        return ("Likely the person mistyping their password: every failed try came from the IP the sign-in then "
                "succeeded from")
    if win.get("country") and any(f.get("country") and f.get("country") != win.get("country") for f in bad):
        return ("Treat as an attack: failed tries came from another country than the successful sign-in; reset the "
                "password and revoke the person's sessions")
    if _place(win) and all(_place(f) == _place(win) for f in bad):
        return ("Probably the person: every failed try came from the same city as the successful sign-in, but from "
                "another IP or device; confirm the device is theirs")
    if all(_phone(f) for f in bad):
        return ("Probably the person's phone: every failed try came from a phone in the same country (a mail or Okta "
                "app with an old saved password, or a mistype); confirm the phone is theirs")
    return ("Check with the person: failed tries came from another part of the country than the successful sign-in, "
            "not from a phone")


async def people(db, threats) -> dict:
    """{threat id: directory person} by the alert's Okta user id, else its email hash."""
    from api.models.user import User
    from api.routes.identity_people import people_for
    by_hash = await people_for(db, {t.user_email_hash for t in threats if t.user_email_hash})
    okta_ids = {}
    for t in threats:
        u = ((t.raw or {}).get("uniqueFieldsData") or {}) if isinstance(t.raw, dict) else {}
        if u.get("actor_api_id"):
            okta_ids[str(t.id)] = str(u["actor_api_id"])[:40]
    by_okta = {}
    ids = sorted(set(okta_ids.values()))
    for i in range(0, len(ids), 500):
        for usr in (await db.execute(select(User).where(User.okta_id.in_(ids[i:i + 500])))).scalars():
            by_okta.setdefault(usr.okta_id, usr)
    return {str(t.id): by_okta.get(okta_ids.get(str(t.id))) or by_hash.get(t.user_email_hash) for t in threats}


# Sources whose identity alerts never feed a hunt or an investigation. Grip's brute-force alert fires on a few failed
# tries followed by a success, which is most often the person mistyping a password, so it reads as an attack when it
# isn't. Its alerts stay on the Identity page; a hunt uses the identity provider's own detections instead.
NOT_FOR_HUNTS = ("grip",)


def unresolved(t, person) -> bool:
    """A Grip alert about someone CTEM can't name: masked, so nobody can act on it."""
    return t.source == "grip" and person is None


def who(person) -> str | None:
    if person is None:
        return None
    from api.routes.identity_people import person_view
    p = person_view(person)
    return f"{p['name']} <{p['email']}>" if p.get("email") else p["name"]
