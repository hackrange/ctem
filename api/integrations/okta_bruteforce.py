"""Okta's own account of a brute-force sign-in another ITDR tool flagged (Grip's "Brute Force Login Success"): the alert
names the Okta user and the time of the first failure and of the success, but not where they came from or what was
reached. One System Log read per alert (GET, through the connector's allow-list and rate limit) fills that in:

  sign_ins  every sign-in attempt in the window, failed or not: when, the IP, city, region and country, browser and OS,
            and Okta's reason for a failure
  apps      the apps the person opened through Okta in the 30 minutes after the successful sign-in: what the attacker
            would have reached
The alert's source IP and country become the successful sign-in's, and its app "Okta" (the sign-in that was guessed).
Each alert is read once (kept in its encrypted raw record) and at most MAX_PER_SYNC per sync, newest first."""
from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

log = logging.getLogger("open-ctem.okta")
MAX_PER_SYNC = 60
BEFORE, AFTER = timedelta(minutes=2), timedelta(minutes=30)
LOOKBACK = timedelta(days=89)   # Okta keeps its System Log 90 days
_OKTA_ID = re.compile(r"^[0-9A-Za-z]{20}$")
_EVENTS = ("user.session.start", "user.authentication.sso")


def _txt(v, n: int) -> str | None:
    s = re.sub(r"[\x00-\x1f<>]", "", str(v or "")).strip()
    return s[:n] or None


def _time(v) -> datetime | None:
    try:
        d = datetime.fromisoformat(str(v).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _ip(v) -> str | None:
    import ipaddress
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def window(t) -> tuple[str, datetime, datetime] | None:
    """(Okta user id, start, end) to read for a Grip brute-force alert, or None when it can't be read."""
    u = ((t.raw or {}).get("uniqueFieldsData") or {}) if isinstance(t.raw, dict) else {}
    okta_id = str(u.get("actor_api_id") or "")
    if not _OKTA_ID.match(okta_id):
        return None
    success = _time(u.get("success_login_time")) or t.detected_at
    if success is None:
        return None
    if success.tzinfo is None:
        success = success.replace(tzinfo=timezone.utc)
    first = _time(u.get("first_failure_time")) or success - timedelta(hours=1)
    if success < datetime.now(timezone.utc) - LOOKBACK:
        return None
    return okta_id, min(first, success) - BEFORE, success + AFTER


def trace(events: list, success_at: datetime | None) -> dict:
    """What the System Log says about the window: the sign-in attempts and the apps opened after the success."""
    sign_ins, apps = [], []
    for e in events if isinstance(events, list) else []:
        if not isinstance(e, dict):
            continue
        client = e.get("client") or {}
        geo = client.get("geographicalContext") or {}
        ua = client.get("userAgent") or {}
        at = _time(e.get("published"))
        if e.get("eventType") == "user.session.start":
            out = e.get("outcome") or {}
            sign_ins.append({"at": at.isoformat() if at else None, "result": _txt(out.get("result"), 20),
                             "reason": _txt(out.get("reason"), 120), "ip": _ip(client.get("ipAddress")),
                             "city": _txt(geo.get("city"), 60), "region": _txt(geo.get("state"), 60),
                             "country": _txt(geo.get("country"), 60), "browser": _txt(ua.get("browser"), 40),
                             "os": _txt(ua.get("os"), 40)})
        elif e.get("eventType") == "user.authentication.sso" and (success_at is None or (at and at >= success_at - BEFORE)):
            for tg in e.get("target") or []:
                name = _txt((tg or {}).get("displayName"), 120)
                if (tg or {}).get("type") == "AppInstance" and name and name not in apps:
                    apps.append(name)
    return {"sign_ins": sign_ins[:50], "apps": apps[:20], "read_at": datetime.now(timezone.utc).isoformat()}


async def enrich(conn, client, db: AsyncSession) -> int:
    """Read the System Log for active Grip brute-force alerts not read yet. Returns how many were filled in."""
    from api.models.identity import IdentityThreat, ItdrAlertStatus, ItdrThreatType
    rows = (await db.execute(select(IdentityThreat).where(
        IdentityThreat.source == "grip", IdentityThreat.threat_type == ItdrThreatType.brute_force,
        IdentityThreat.status == ItdrAlertStatus.active).order_by(IdentityThreat.detected_at.desc()))).scalars().all()
    todo = [t for t in rows if isinstance(t.raw, dict) and "okta" not in t.raw][:MAX_PER_SYNC]
    n = 0
    for t in todo:
        w = window(t)
        if w is None:
            t.raw = {**t.raw, "okta": {"unreadable": True}}   # no Okta user id or too old: don't try every sync
            continue
        okta_id, start, end = w
        filt = f'actor.id eq "{okta_id}" and (' + " or ".join(f'eventType eq "{e}"' for e in _EVENTS) + ")"
        url = (f"/api/v1/logs?since={quote(start.strftime('%Y-%m-%dT%H:%M:%S.000Z'))}"
               f"&until={quote(end.strftime('%Y-%m-%dT%H:%M:%S.000Z'))}&limit=200&sortOrder=ASCENDING&filter={quote(filt)}")
        body, _ = await conn.fetch(url, client)
        u = t.raw.get("uniqueFieldsData") or {}
        found = trace(body, _time(u.get("success_login_time")))
        t.raw = {**t.raw, "okta": found}
        ok = [s for s in found["sign_ins"] if (s.get("result") or "").upper() == "SUCCESS"]
        last = ok[-1] if ok else None
        t.source_ip = (last or {}).get("ip") or t.source_ip
        t.country = (last or {}).get("country") or t.country
        t.app_name = "Okta"
        n += 1
    await db.commit()
    if n:
        log.info("Okta: read the sign-ins behind %d brute-force alerts", n)
    return n
