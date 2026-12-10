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
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=10, max_length=1000, pattern=r"^[^\x00-\x08\x0b-\x1f<>]+$")]
    expires_on: date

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


def _until(d: date) -> datetime:
    today = datetime.now(timezone.utc).date()
    if d <= today or d > today + timedelta(days=MAX_DAYS):
        raise HTTPException(422, detail=f"The end date must be after today and within {MAX_DAYS} days.")
    return datetime(d.year, d.month, d.day, 23, 59, 59, tzinfo=timezone.utc)


def describe(r: AlertAllow) -> str:
    what = ", ".join(f"{k} {v}" for k, v in (("host", r.hostname), ("address", getattr(r, "remote_ip", None)),
                                              ("process", r.process), ("parent", r.parent),
                                              ("file", r.file), ("hash", r.sha256)) if v)
    act = getattr(r, "action", None) or "accept"
    return ", ".join(x for x in (what, act if act != "severity" else f"severity {r.set_severity}") if x)


async def _audit(me: User, action: str, r: AlertAllow, detail: str, db: AsyncSession) -> None:
    from api.routes.admin import _audit as audit
    await audit(me, action, "alert_allow", str(r.id), detail[:500], db)


@router.get("")
async def list_allows(_: User = Depends(require("threat.alerts")), db: AsyncSession = Depends(get_session)):
    from api.core.alert_allow import view
    rows = (await db.execute(select(AlertAllow).order_by(AlertAllow.enabled.desc(), AlertAllow.expires_at.desc()))).scalars()
    return {"allows": [view(r) for r in rows]}


@router.get("/suggest")
async def suggest(_: User = Depends(require("threat.alerts")), db: AsyncSession = Depends(get_session),
                  id: str = Query(..., min_length=14, max_length=300, pattern=r"^threat_alert_[^#\s]+(#\d{1,4})?$")):
    """What an entry for this alert would match on: its detection and source, and the host, process, file and hash
    its detail names, for the person to keep or clear."""
    from api.hunt.alert_detail import summarize
    from api.routes.threat import _alerts, _detail
    found = [a for a in await _alerts(db, id.partition("#")[0]) if a["id"] == id]
    if not found:
        raise HTTPException(404, detail="Alert not found")
    a = found[0]
    s = summarize(await _detail(db, id.partition("#")[0])) if a.get("has_detail") else {}
    from api.core.alert_allow import addresses, template
    t = template(a.get("title"), a.get("hostname"))
    ips = [x for x in addresses(a.get("title")) if x != a.get("hostname")][:5]
    return {"keep": {ip: template(a.get("title"), a.get("hostname"), keep=ip) for ip in ips},"title": a.get("title"), "template": t if t != a.get("title") else None, "source": a.get("source"),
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
    if worst == "critical" and not (body.hostname and (body.process or body.file or body.sha256)):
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
                   set_severity=body.set_severity, reason=body.reason, expires_at=_until(body.expires_on),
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
        r.expires_at = _until(body.expires_on)
        changed.append(f"until {body.expires_on}")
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
    await _audit(me, "alert_allow.delete", r, f"Removed accepted alert '{r.title}'", db)
    await db.delete(r)
    await db.commit()
    return {"ok": True}
