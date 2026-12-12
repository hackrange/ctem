"""Accepted alerts (the allow list), for cyber and admin: list, accept, change and remove. Rules in api/core/alert_allow.py."""
from __future__ import annotations

import ipaddress
import uuid
from datetime import date, datetime, timedelta, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core.db import get_session
from api.models.alert_allow import AlertAllow
from api.models.user import User

router = APIRouter(prefix="/api/v1/threat/allow", tags=["threat"])
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300, pattern=r"^[^\x00-\x1f<>]+$")]
MAX_DAYS = 366
ADMIN_MAX_DAYS = 1096   # an admin may set an end date up to 3 years out


class AllowBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: Text
    source: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]{2,32}$")] | None = None
    hostname: Annotated[str, StringConstraints(strip_whitespace=True, max_length=253, pattern=r"^[A-Za-z0-9._-]+$")] | None = None
    process: Annotated[str, StringConstraints(strip_whitespace=True, max_length=260, pattern=r"^[^\x00-\x1f<>]+$")] | None = None
    parent: Annotated[str, StringConstraints(strip_whitespace=True, max_length=260, pattern=r"^[^\x00-\x1f<>]+$")] | None = None
    file: Annotated[str, StringConstraints(strip_whitespace=True, max_length=400, pattern=r"^[^\x00-\x1f<>]+$")] | None = None
    sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-fA-F]{64}$")] | None = None
    remote_ip: Annotated[str, StringConstraints(strip_whitespace=True, max_length=45, pattern=r"^[0-9A-Fa-f:.]+$")] | None = None
    action: Literal["accept", "suppress", "severity"] = "accept"
    set_severity: Literal["critical", "high", "medium", "low", "informational"] | None = None
    conditions: list[dict] | None = Field(default=None, max_length=10)
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=10, max_length=1000, pattern=r"^[^\x00-\x08\x0b-\x1f<>]+$")]
    expires_on: date

    @field_validator("conditions")
    @classmethod
    def _conds(cls, v):
        from api.core.alert_conditions import Invalid, clean
        try:
            return clean(v) or None
        except Invalid as e:
            raise ValueError(str(e)) from None

    @field_validator("remote_ip")
    @classmethod
    def _ip(cls, v):
        if v is None:
            return v
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            raise ValueError("not an IP address") from None

    @field_validator("title")
    @classmethod
    def _named(cls, v):
        if len(v.replace("*", "").strip(" ()-:,.")) < 3:
            raise ValueError("name the detection, not just a wildcard")
        return v

    @model_validator(mode="after")
    def _address_in_name(self):
        from api.core.alert_allow import addresses
        if self.remote_ip and self.remote_ip not in addresses(self.title):
            raise ValueError("an entry for one address keeps that address in the detection's name, where it appears")
        return self

    @model_validator(mode="after")
    def _severity_given(self):
        if (self.action == "severity") != (self.set_severity is not None):
            raise ValueError("give a severity with the severity action, and only with it")
        return self


class AllowPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    expires_on: date | None = None
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=10, max_length=1000, pattern=r"^[^\x00-\x08\x0b-\x1f<>]+$")] | None = None


def max_days(me: User | None) -> int:
    """How far out this person may set an alert rule's end date: 3 years for an admin, 1 year for everyone else."""
    return ADMIN_MAX_DAYS if me is not None and "admin" in (me.role_names or []) else MAX_DAYS


def _until(d: date, me: User | None = None) -> datetime:
    """An end date within the limit: max_days(me) for alert rules; 1 year when no person is given (posture exceptions)."""
    today = datetime.now(timezone.utc).date()
    limit = max_days(me)
    if d <= today or d > today + timedelta(days=limit):
        raise HTTPException(422, detail=f"The end date must be after today and within {limit} days.")
    return datetime(d.year, d.month, d.day, 23, 59, 59, tzinfo=timezone.utc)


def describe(r: AlertAllow) -> str:
    from api.core.alert_conditions import describe as conds
    what = ", ".join(f"{k} {v}" for k, v in (("host", r.hostname), ("address", getattr(r, "remote_ip", None)),
                                              ("process", r.process), ("parent", r.parent),
                                              ("file", r.file), ("hash", r.sha256)) if v)
    what = "; ".join(x for x in (what, conds(getattr(r, "conditions", None))) if x)
    act = getattr(r, "action", None) or "accept"
    return ", ".join(x for x in (what, act if act != "severity" else f"severity {r.set_severity}") if x)


async def _audit(me: User, action: str, r: AlertAllow, detail: str, db: AsyncSession) -> None:
    from api.routes.admin import _audit as audit
    await audit(me, action, "alert_allow", str(r.id), detail[:500], db)


@router.get("")
async def list_allows(me: User = Depends(require("threat.alerts")), db: AsyncSession = Depends(get_session)):
    from api.core.alert_allow import view
    rows = (await db.execute(select(AlertAllow).order_by(AlertAllow.enabled.desc(), AlertAllow.expires_at.desc()))).scalars()
    now = datetime.now(timezone.utc)
    out = []
    for r in rows:
        v = view(r)
        v["describe"] = describe(r)
        v.update(review(r, now))
        out.append(v)
    counts = {k: sum(1 for v in out if v["state"] == k) for k in ("active", "expiring", "expired", "off")}
    counts["unused"] = sum(1 for v in out if v["unused"])
    return {"allows": out, "counts": counts, "expiring_days": EXPIRING_DAYS, "unused_days": UNUSED_DAYS, "max_days": max_days(me)}


EXPIRING_DAYS, UNUSED_DAYS = 14, 30


def _utc(d):
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


def review(r: AlertAllow, now: datetime) -> dict:
    """{state: active | expiring | expired | off, days_left, unused}: what a reviewer needs to act on. Unused: on for a
    month and matched nothing in the last month, so it may be safe to remove."""
    end, last, made = _utc(r.expires_at), _utc(r.last_hit_at), _utc(r.created_at)
    left = (end - now).days if end else None
    state = "off" if not r.enabled else "expired" if end and end <= now else \
        "expiring" if left is not None and left < EXPIRING_DAYS else "active"
    old = made is not None and (now - made).days >= UNUSED_DAYS
    unused = state in ("active", "expiring") and old and (last is None or (now - last).days >= UNUSED_DAYS)
    return {"state": state, "days_left": max(left, 0) if left is not None else None, "unused": unused}


class PreviewBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: Text
    source: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]{2,32}$")] | None = None
    hostname: Annotated[str, StringConstraints(strip_whitespace=True, max_length=253, pattern=r"^[A-Za-z0-9._-]+$")] | None = None
    process: Annotated[str, StringConstraints(strip_whitespace=True, max_length=260, pattern=r"^[^\x00-\x1f<>]+$")] | None = None
    parent: Annotated[str, StringConstraints(strip_whitespace=True, max_length=260, pattern=r"^[^\x00-\x1f<>]+$")] | None = None
    file: Annotated[str, StringConstraints(strip_whitespace=True, max_length=400, pattern=r"^[^\x00-\x1f<>]+$")] | None = None
    sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-fA-F]{64}$")] | None = None
    remote_ip: Annotated[str, StringConstraints(strip_whitespace=True, max_length=45, pattern=r"^[0-9A-Fa-f:.]+$")] | None = None
    conditions: list[dict] | None = Field(default=None, max_length=10)

    _conds = field_validator("conditions")(AllowBody._conds.__func__)
    _ip = field_validator("remote_ip")(AllowBody._ip.__func__)


PREVIEW_DAYS, PREVIEW_ROWS, PREVIEW_CAP, PREVIEW_PER_HOUR = 30, 25, 500, 300
_preview_counts: dict[str, list[float]] = {}


async def _preview_ok(u: User) -> bool:
    import time

    from api.auth import local
    key = f"alert_preview:{u.id}"
    try:
        r = local._redis()
        try:
            n = await r.incr(key)
            if n == 1:
                await r.expire(key, 3600)
        finally:
            await r.aclose()
        return n <= PREVIEW_PER_HOUR
    except Exception:  # noqa: BLE001 -- Redis down: count in this process
        now = time.monotonic()
        seen = [t for t in _preview_counts.get(key, []) if now - t < 3600] + [now]
        _preview_counts[key] = seen
        return len(seen) <= PREVIEW_PER_HOUR


@router.post("/preview")
async def preview(body: PreviewBody, _: User = Depends(require("threat.alerts")), db: AsyncSession = Depends(get_session)):  # noqa: B008
    """Which alerts of the last 30 days a rule like this would cover, before it is saved: how many, and the newest."""
    from api.core.alert_allow import _hits, keys
    from api.routes.threat import _alerts
    if not await _preview_ok(_):
        raise HTTPException(429, detail="Too many previews this hour. Try again later.")
    cut = (datetime.now(timezone.utc) - timedelta(days=PREVIEW_DAYS)).isoformat()[:10]
    want = body.title.strip().lower()
    recent = [a for a in await _alerts(db) if (a.get("detected_at") or "")[:10] >= cut and want in keys(a)]
    recent = sorted(recent, key=lambda a: a.get("detected_at") or "", reverse=True)[:PREVIEW_CAP]   # caps detail decrypts
    rule = AlertAllow(**body.model_dump(), action="suppress", reason="preview", created_by="preview", enabled=True,
                      expires_at=datetime.now(timezone.utc) + timedelta(days=1))
    hit = await _hits(db, recent, [rule], False)
    rows = sorted((a for a in recent if a["id"] in hit), key=lambda a: a.get("detected_at") or "", reverse=True)
    hosts = {(a.get("hostname") or "").lower() for a in rows} - {""}
    return {"count": len(rows), "hosts": len(hosts), "days": PREVIEW_DAYS,
            "alerts": [{k: a.get(k) for k in ("id", "title", "hostname", "severity", "detected_at", "source")} for a in rows[:PREVIEW_ROWS]]}


@router.get("/suggest")
async def suggest(me: User = Depends(require("threat.alerts")), db: AsyncSession = Depends(get_session),
                  id: str = Query(..., min_length=14, max_length=300, pattern=r"^threat_alert_[^#\s]+(#\d{1,4})?$")):
    """What an entry for this alert would match on: its detection and source, and the host, process, file and hash
    its detail names, for the person to keep or clear."""
    from api.hunt.alert_detail import summarize
    from api.routes.threat import _alerts, _detail
    found = [a for a in await _alerts(db, id.partition("#")[0]) if a["id"] == id]
    if not found:
        raise HTTPException(404, detail="Alert not found")
    a = found[0]
    from api.core.siem_fields import merged
    s = merged(a, summarize(await _detail(db, id.partition("#")[0])) if a.get("has_detail") else {})
    from api.core.alert_allow import addresses, template
    t = template(a.get("title"), a.get("hostname"))
    ips = [x for x in addresses(a.get("title")) if x != a.get("hostname")][:5]
    from api.core.alert_conditions import FIELDS, TESTS, facts
    known = {k: v for k, v in facts(a, s).items() if v and k != "severity"}
    return {"max_days": max_days(me), "keep": {ip: template(a.get("title"), a.get("hostname"), keep=ip) for ip in ips},
            "facts": known, "fields": {k: {"label": v[0], "tests": list(v[1])} for k, v in FIELDS.items()}, "tests": TESTS,
            "title": a.get("title"), "template": t if t != a.get("title") else None, "source": a.get("source"),
            "hostname": a.get("hostname"), "addresses": ips,
            "severity": a.get("severity"), "process": s.get("process"),
            "parent": s.get("parent"), "file": s.get("file"), "sha256": s.get("sha256")}


_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SERIOUS_DAYS = 30   # the longest a high or critical detection can be accepted


async def _guard(body, me: User, db: AsyncSession, until: date | None = None) -> str | None:
    """Accepting hides every future alert that matches, so it's kept narrow: a cyber user names a host, a critical
    detection is accepted only for one host and one process, file or hash, and a high or critical one (or one CTEM has
    no alerts for yet, so its severity is unknown) for at most 30 days. body: the new entry or the stored one.
    Returns the worst severity seen when the entry only raises it, so it is never used later to lower a worse alert."""
    from api.auth.role_grants import can
    from api.core.threat_view import SEVERITY_RANK
    from api.routes.threat import _alerts
    from api.core.alert_allow import keys
    title = body.title.strip().lower()
    sevs = {a.get("severity") for a in await _alerts(db)
            if title in keys(a) and (not body.source or a.get("source") == body.source)}
    worst = max(sevs, key=lambda x: SEVERITY_RANK.get(x or "", 0), default=None)
    admin = can(me, "admin.settings")
    new = getattr(body, "set_severity", None)
    if getattr(body, "action", None) == "severity" and new and SEVERITY_RANK.get(new, 0) >= SEVERITY_RANK.get(worst or "", 0) and worst:
        return worst   # raising a detection's severity hides nothing; it may never lower anything worse than this
    if not body.hostname and not admin:
        raise HTTPException(403, detail="A rule for a detection on more than one host needs an admin. Name the host, "
                                        "or close just this alert instead.")
    from api.core.alert_conditions import narrows_process
    if worst == "critical" and not (body.hostname and (body.process or body.file or body.sha256 or narrows_process(getattr(body, "conditions", None)))):
        raise HTTPException(422, detail="A critical detection can only be accepted for one host and one process, file or hash.")
    serious = worst in ("critical", "high") or (worst is None and not admin)
    if serious and (until or body.expires_on) > datetime.now(timezone.utc).date() + timedelta(days=SERIOUS_DAYS):
        raise HTTPException(422, detail=f"A high or critical detection can be accepted for at most {SERIOUS_DAYS} days.")
    return worst


@router.post("", status_code=201)
async def add_allow(body: AllowBody, me: User = Depends(require("threat.alerts")), db: AsyncSession = Depends(get_session)):
    from api.core.alert_allow import view
    seen = await _guard(body, me, db)
    # a severity entry never lowers an alert worse than the ones it was checked against (none seen: only raises)
    r = AlertAllow(max_seen=(seen if seen in _RANK else body.set_severity) if body.action == "severity" else None, title=body.title, source=body.source, hostname=body.hostname, process=body.process, parent=body.parent, file=body.file,
                   sha256=body.sha256.lower() if body.sha256 else None, remote_ip=body.remote_ip, action=body.action,
                   set_severity=body.set_severity, conditions=body.conditions, reason=body.reason, expires_at=_until(body.expires_on, me),
                   enabled=True, created_by=me.username)
    db.add(r)
    await db.flush()
    scope = describe(r)
    verb = {"suppress": "Suppressed", "severity": "Re-rated"}.get(body.action, "Accepted")
    await _audit(me, "alert_allow.create", r, f"{verb} alert '{r.title}'{f' ({scope})' if scope else ''} until "
                 f"{body.expires_on}: {r.reason}", db)
    return view(r)


@router.put("/{allow_id}")
async def change_allow(allow_id: uuid.UUID, body: AllowPatch, me: User = Depends(require("threat.alerts")),
                       db: AsyncSession = Depends(get_session)):
    from api.core.alert_allow import action, view
    r = (await db.execute(select(AlertAllow).where(AlertAllow.id == str(allow_id)))).scalar_one_or_none()
    if r is None:
        raise HTTPException(404)
    changed = []
    if body.expires_on is not None or body.enabled:   # extending or turning it back on meets the same limits as adding it
        seen = await _guard(r, me, db, until=body.expires_on or r.expires_at.date())
        if seen in _RANK and r.max_seen in _RANK:
            r.max_seen = min(r.max_seen, seen, key=_RANK.get)
    if body.enabled is not None and body.enabled != r.enabled:
        r.enabled = body.enabled
        changed.append("enabled" if body.enabled else "turned off")
    if body.expires_on is not None:
        renewed = body.expires_on > r.expires_at.date()
        r.expires_at = _until(body.expires_on, me)
        changed.append(f"{'renewed ' if renewed else ''}until {body.expires_on}")
        if renewed:
            r.renewed_by, r.renewed_at = me.username, datetime.now(timezone.utc)
    if body.reason is not None:
        r.reason = body.reason
        changed.append("reason")
    verb = {"suppress": "Suppression rule", "severity": "Severity rule"}.get(action(r), "Accepted alert")
    await _audit(me, "alert_allow.update", r, f"{verb} '{r.title}': {', '.join(changed) or 'no change'}", db)
    return view(r)


@router.delete("/{allow_id}")
async def remove_allow(allow_id: uuid.UUID, me: User = Depends(require("threat.alerts")), db: AsyncSession = Depends(get_session)):
    r = (await db.execute(select(AlertAllow).where(AlertAllow.id == str(allow_id)))).scalar_one_or_none()
    if r is None:
        raise HTTPException(404)
    await _audit(me, "alert_allow.delete", r, f"Removed alert rule ({getattr(r, 'action', None) or 'accept'}) '{r.title}'", db)
    await db.delete(r)
    await db.commit()
    return {"ok": True}
