"""Hosts a HuntStack case says may need containing, laid out for the response team: each affected host as open-ctem
knows it (its EDR, whether it is already contained, when the sensor last checked in) and, with CrowdStrike, two links
into the Falcon console: the hosts not yet contained, for a person to review and contain, and the hosts already
contained, for a person to review and lift. open-ctem NEVER contains or lifts anything itself: there is no call to an
EDR's containment action anywhere (tests/test_huntstack.py fails the build if one appears); the links only list hosts.
Only hosts a result returned (api/hunt/agent_case.py) and the viewer may see (api/auth/device_scope.py) get here, and
only sensor ids open-ctem stored go into a link, never text from the AI or the logs."""
from __future__ import annotations

import re
from urllib.parse import quote, urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

MAX_HOSTS = 100
_AID = re.compile(r"^[0-9a-fA-F]{32}$")
_FALCON = re.compile(r"^falcon(?:\.[a-z0-9-]+)*\.crowdstrike\.com$")
DEFAULT_CONSOLE = "https://falcon.crowdstrike.com"
NOTICE = ("These suggestions were written by an AI model (LLM) from the evidence above and can be wrong. A person must "
          "review each one and decide what to do. open-ctem never contains, lifts containment or takes any other action "
          "on its own: confirm each host in your EDR before you contain it or lift its containment.")


def falcon_link(origin: str, aids: list[str]) -> str | None:
    """The Falcon host list filtered to these sensors (device_id), or None when there are none."""
    ids = [a.lower() for a in aids if _AID.match(a or "")][:MAX_HOSTS]
    if not ids:
        return None
    fql = "device_id:[" + ",".join(f"'{a}'" for a in ids) + "]"
    return f"{origin}/host-management/hosts?filter={quote(fql, safe='')}"


async def console_origin(db: AsyncSession) -> str:
    """The Falcon console this tenant uses, from a link Falcon gave one of its alerts; the US-1 console otherwise."""
    from api.models.settings import AppSetting
    row = (await db.execute(select(AppSetting.value).where(AppSetting.key.like("threat\\_alert\\_%", escape="\\"),
                                                            AppSetting.value.like("%crowdstrike.com/%")).limit(1))).first()
    m = re.search(r"https://falcon(?:\.[a-z0-9-]+)*\.crowdstrike\.com/", row[0]) if row and row[0] else None
    host = urlsplit(m.group(0)).hostname if m else None
    return f"https://{host}" if host and _FALCON.match(host) else DEFAULT_CONSOLE


async def plan(db: AsyncSession, user, hosts: list[str], verdict: str) -> dict | None:
    """For a malicious or suspicious case with affected hosts: each host's containment picture and the console links,
    limited to the devices this person may see (a host they may not see is left out, never named)."""
    from api.auth.device_scope import device_scope
    from api.core.device_match import host_key
    from api.models.device import Device
    from api.models.integration import IntegrationConfig, Vendor
    if verdict not in ("malicious", "suspicious") or not hosts:
        return None
    wanted = {}
    for h in hosts[:MAX_HOSTS]:
        k = host_key(h)
        if k:
            wanted.setdefault(k, h)
    if not wanted:
        return None
    scope = await device_scope(user, db)
    q = select(Device).where(Device.host_key.in_(list(wanted)))
    found = {d.host_key: d for d in (await db.execute(q if scope is None else q.where(scope))).scalars()}
    rows = []
    for k, name in wanted.items():
        d = found.get(k)
        if d is None and scope is not None:   # not in their scope, or not known: someone with less access sees neither
            continue
        aid = d.edr_device_id if d is not None and (d.edr_vendor or "").lower() == "crowdstrike" and _AID.match(d.edr_device_id or "") else None
        rows.append({"hostname": d.hostname if d is not None else name, "device_id": str(d.id) if d is not None else None,
                     "edr": (d.edr_vendor or None) if d is not None else None, "sensor": bool(aid), "_aid": aid,
                     "contained": bool(d.edr_contained) if d is not None else False,
                     "last_seen": d.edr_last_seen.isoformat() if d is not None and d.edr_last_seen else None,
                     "internet_facing": bool(d.is_internet_exposed) if d is not None else False})
    cs_on = bool((await db.execute(select(IntegrationConfig.id).where(IntegrationConfig.vendor == Vendor.crowdstrike,
                                                                      IntegrationConfig.is_enabled == True).limit(1))).first())  # noqa: E712
    if not rows:
        return None
    todo = [r for r in rows if not r["contained"]]
    held = [r for r in rows if r["contained"]]
    origin = await console_origin(db) if cs_on else None

    def link(group, label):
        url = falcon_link(origin, [r["_aid"] for r in group if r["_aid"]]) if origin else None
        return {"label": label, "url": url, "count": sum(1 for r in group if r["_aid"])} if url else None
    out = {"notice": NOTICE, "to_contain": len(todo), "already_contained": len(held),
           "contain_link": link(todo, "Review in CrowdStrike to contain"),
           "lift_link": link(held, "Review in CrowdStrike to lift containment"),
           "without_sensor": [r["hostname"] for r in todo if not r["sensor"]]}
    for r in rows:
        r.pop("_aid")
    out["hosts"] = rows
    return out
