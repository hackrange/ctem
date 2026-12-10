"""Investigate and Close for a Watch finding. Investigate reuses the alert investigation (read-only Splunk searches
around the finding's first host, user and time); Close is team-wide, audited and keeps its classification. A closed
finding stays closed while the Watch keeps seeing it; once it drops out and later comes back, it shows again."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone

from sqlalchemy import select

PREFIX = "hunt_watch:"
KEY = re.compile(r"^[0-9a-f]{16}$")
ID = r"hunt_watch:[0-9a-f]{16}"


async def issue(db, key: str) -> dict | None:
    from api.hunt.watch import load_watch
    if not KEY.match(key or ""):
        return None
    for i in (((await load_watch(db)) or {}).get("result") or {}).get("issues") or []:
        if i.get("key") == key:
            return i
    return None


def _when(i: dict) -> str | None:
    """The earliest time in the finding's timeline, as ISO UTC; the time it was first noticed if none reads."""
    times = []
    for step in i.get("timeline") or []:
        try:
            times.append(datetime.strptime(str(step.get("time") or "")[:16], "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc))
        except ValueError:
            continue
    return min(times).isoformat() if times else i.get("first_noticed")


def as_alert(i: dict) -> dict:
    """The finding shaped like a stored alert, so the alert investigation can search around it. Values are checked
    against their patterns there (api/hunt/alert_investigate.subject), so an odd value is simply left out."""
    who = i.get("involved") or {}
    internal = [ip for ip in who.get("ips") or [] if _private(ip)]
    return {"title": str(i.get("title") or "")[:200], "hostname": (who.get("hosts") or [None])[0],
            "detected_at": _when(i), "raw": {"user": (who.get("users") or [None])[0], "src": (internal or [None])[0]}}


def _private(ip) -> bool:
    """A company-internal address: the person's own machine, not where they went."""
    from api.core.ssrf import INTERNAL_NETS as _INTERNAL
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in _INTERNAL)


async def closures(db) -> dict:
    """Finding key -> who closed it, when, as what and why."""
    from api.models.alert_suppress import AlertClose
    rows = (await db.execute(select(AlertClose).where(AlertClose.alert_key.like(PREFIX + "%")))).scalars()
    return {r.alert_key.removeprefix(PREFIX): {"by": r.created_by, "at": r.created_at.isoformat() if r.created_at else None,
                                               "classification": r.classification, "reason": r.reason} for r in rows}


def still_closed(i: dict, c: dict | None) -> bool:
    """Closed unless the finding came back after it was closed (dropped out of the Watch, then noticed again)."""
    if not c:
        return False
    try:
        seen = datetime.fromisoformat(str(i.get("first_noticed") or ""))
        at = datetime.fromisoformat(str(c["at"]))
    except (KeyError, ValueError):
        return True
    seen = seen.astimezone(timezone.utc).replace(tzinfo=None) if seen.tzinfo else seen
    return seen <= at
