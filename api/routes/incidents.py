"""Cyber Incidents (permission incident.work, cyber by default): a case worked through PICERL, with tasks, notes,
findings and files in each phase, an audit trail of every change and an after-action report. Incidents are shared
by the response team; a hunt joins one only when its own owner opens the incident from it. Nothing here acts on any
system: a task records what a person decided and did."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import re
from datetime import date, datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core.db import get_session
from api.models.incident import IncidentEntry, IncidentFile, Incident
from api.models.user import User

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])
log = logging.getLogger("open-ctem.incidents")
_ID = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
Phase = Literal["preparation", "identification", "containment", "eradication", "recovery", "lessons"]
Severity = Literal["critical", "high", "medium", "low"]
MAX_FILE = 8 * 1024 * 1024      # nginx takes 10 MB bodies
MAX_FILES = 50
# Allowed uploads: the extension and, where the format has one, the bytes it must start with
_FILES = {"pdf": (b"%PDF-",), "png": (b"\x89PNG\r\n\x1a\n",), "jpg": (b"\xff\xd8\xff",), "jpeg": (b"\xff\xd8\xff",),
          "docx": (b"PK\x03\x04",), "xlsx": (b"PK\x03\x04",), "pptx": (b"PK\x03\x04",), "txt": (), "csv": (), "log": (),
          "json": (), "md": ()}
_TEXT = {"txt", "csv", "log", "json", "md"}


class IncidentNew(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=3, max_length=200)
    severity: Severity = "medium"
    summary: str | None = Field(None, max_length=4000)
    hunt: str | None = Field(None, pattern=_ID)   # one of your own saved hunts (api/hunt/saved.py)
    issue: int | None = Field(None, ge=0, le=49)   # just this finding of that hunt
    alert: str | None = Field(None, min_length=14, max_length=300, pattern=r"^threat_alert_[^#\s]+(#\d{1,4})?$")   # a Cyber Threats alert


class IncidentPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str | None = Field(None, min_length=3, max_length=200)
    severity: Severity | None = None
    summary: str | None = Field(None, max_length=4000)
    phase: Phase | None = None
    status: Literal["open", "closed"] | None = None


class EntryNew(BaseModel):
    model_config = ConfigDict(extra="forbid")
    phase: Phase
    kind: Literal["task", "note", "finding", "evidence"]
    text: str = Field(min_length=1, max_length=4000)


class UpdateNew(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=3000)
    status: Literal["Investigating", "Contained", "Eradicating", "Recovering", "Monitoring", "Resolved"] | None = None
    ai_drafted: bool = False


class EntryPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str | None = Field(None, min_length=1, max_length=4000)
    state: Literal["open", "done", "skipped"] | None = None
    phase: Phase | None = None


async def _audit(me: User, action: str, inc_id: str, detail: str, db: AsyncSession) -> None:
    from api.routes.admin import _audit as audit
    await audit(me, action, "incident", inc_id, detail[:500], db)


async def _incident(db: AsyncSession, inc_id: str) -> Incident:
    if not re.match(_ID, inc_id or ""):
        raise HTTPException(404)
    inc = (await db.execute(select(Incident).where(Incident.id == inc_id))).scalar_one_or_none()
    if inc is None:
        raise HTTPException(404)
    return inc


def _iso(v: datetime | None) -> str | None:
    return v.isoformat() if v else None


def _view(inc: Incident) -> dict:
    return {"id": inc.id, "title": inc.title, "summary": inc.summary, "severity": inc.severity, "status": inc.status,
            "phase": inc.phase, "created_by": inc.created_by, "created_at": _iso(inc.created_at),
            "updated_at": _iso(inc.updated_at), "closed_at": _iso(inc.closed_at), "from": (inc.origin or {}).get("kind")}


def _entry(e: IncidentEntry) -> dict:
    return {"id": e.id, "phase": e.phase, "kind": e.kind, "text": e.text, "state": e.state, "ai_suggested": e.ai_suggested,
            "author": e.author, "created_at": _iso(e.created_at), "updated_at": _iso(e.updated_at),
            "done_by": e.done_by, "done_at": _iso(e.done_at)}


def _file(f: IncidentFile) -> dict:
    return {"id": f.id, "phase": f.phase, "name": f.name, "size": f.size, "sha256": f.sha256, "note": f.note,
            "author": f.author, "created_at": _iso(f.created_at)}


@router.get("")
async def list_incidents(_: User = Depends(require("incident.work")), db: AsyncSession = Depends(get_session)):
    rows = list((await db.execute(select(Incident).order_by(Incident.status.desc(), Incident.created_at.desc()).limit(500))).scalars())
    counts = dict((await db.execute(select(IncidentEntry.incident_id, func.count()).where(
        IncidentEntry.kind == "task", IncidentEntry.state == "open").group_by(IncidentEntry.incident_id))).all())
    return {"incidents": [{**_view(i), "open_tasks": counts.get(i.id, 0)} for i in rows]}


@router.post("")
async def open_incident(body: IncidentNew, me: User = Depends(require("incident.work")), db: AsyncSession = Depends(get_session)):
    """Open an incident, optionally from one of your own saved hunts: what it found is copied in and its suggestions
    become AI-suggested tasks in their PICERL phases."""
    from api.auth.role_grants import can
    from api.hunt import incident_seed, saved
    snap, hunt_id = None, None
    if body.hunt and body.alert:
        raise HTTPException(400, detail="Open it from a hunt or from an alert, not both")
    if body.hunt:
        sh = await saved.mine(db, body.hunt, str(me.id))
        if sh is None or not isinstance(sh.result, dict):
            raise HTTPException(404, detail="Hunt not found")
        if body.issue is not None and body.issue >= len(sh.result.get("issues") or []):
            raise HTTPException(404, detail="Finding not found")
        snap, hunt_id = incident_seed.snapshot(sh.result, body.issue), sh.id
    elif body.issue is not None:
        raise HTTPException(400, detail="A finding needs its hunt")
    if body.alert:
        from api.routes.threat import _alerts
        if not can(me, "threat.alerts"):   # the alert's own permission, as its page needs
            raise HTTPException(404, detail="Alert not found")
        a = next((x for x in await _alerts(db, body.alert.partition("#")[0]) if x["id"] == body.alert), None)
        if a is None:
            raise HTTPException(404, detail="Alert not found")
        snap = incident_seed.alert_snapshot(a)
    inc = Incident(title=body.title.strip(), severity=body.severity, summary=(body.summary or (snap or {}).get("summary") or None),
                   phase="identification", hunt_id=hunt_id, origin=snap, created_by=me.username)
    db.add(inc)
    await db.flush()
    for s in incident_seed.seeds(snap) if snap else []:
        db.add(IncidentEntry(incident_id=inc.id, phase=s["phase"], kind=s["kind"], text=s["text"],
                             state="open" if s["kind"] == "task" else None, ai_suggested=s["ai_suggested"], author="HuntStack (AI)" if s["ai_suggested"] else me.username))
    await db.commit()
    await _audit(me, "incident.open", inc.id, f"severity {body.severity}" + (f" (from {snap['kind']})" if snap else ""), db)
    return {"id": inc.id}


@router.get("/{inc_id}")
async def get_incident(inc_id: str, me: User = Depends(require("incident.work")), db: AsyncSession = Depends(get_session)):
    from api.models.settings import AuditLog
    inc = await _incident(db, inc_id)
    entries = (await db.execute(select(IncidentEntry).where(IncidentEntry.incident_id == inc.id).order_by(IncidentEntry.created_at))).scalars()
    files = (await db.execute(select(IncidentFile).where(IncidentFile.incident_id == inc.id).order_by(IncidentFile.created_at))).scalars()
    log_rows = (await db.execute(select(AuditLog).where(AuditLog.resource_type == "incident", AuditLog.resource_id == inc.id)
                                 .order_by(AuditLog.created_at.desc()).limit(200))).scalars()
    return {**_view(inc), "can_delete": "admin" in (me.role_names or []), "origin": inc.origin, "entries": [_entry(e) for e in entries], "files": [_file(f) for f in files],
            "activity": [{"when": _iso(a.created_at), "who": a.actor_username, "action": a.action, "detail": a.detail} for a in log_rows]}


@router.patch("/{inc_id}")
async def change_incident(inc_id: str, body: IncidentPatch, me: User = Depends(require("incident.work")),
                          db: AsyncSession = Depends(get_session)):
    inc = await _incident(db, inc_id)
    changed = []
    for k in ("title", "severity", "summary", "phase", "status"):
        v = getattr(body, k)
        if v is not None and v != getattr(inc, k):
            setattr(inc, k, v.strip() if isinstance(v, str) and k in ("title", "summary") else v)
            changed.append(k if k in ("title", "summary") else f"{k} {v}")   # never the words: they are encrypted, the audit log is not
    if body.status is not None:
        inc.closed_at = datetime.now(timezone.utc) if body.status == "closed" else None
    await db.commit()
    if changed:
        await _audit(me, "incident.change", inc.id, ", ".join(changed), db)
    return _view(inc)


@router.delete("/{inc_id}")
async def delete_incident(inc_id: str, me: User = Depends(require("incident.work")), db: AsyncSession = Depends(get_session)):
    """Admins only, and only once it's closed: the incident goes with its entries, files and leadership updates. The
    audit trail stays, so who deleted what and when is still on record."""
    from sqlalchemy import delete
    from api.models.incident import IncidentUpdate
    from api.models.settings import AuditLog
    if "admin" not in (me.role_names or []):   # checked before the lookup, so nobody else learns which ids exist
        raise HTTPException(403, detail="Only an administrator can delete an incident")
    if not re.match(_ID, inc_id or ""):
        raise HTTPException(404)
    inc = (await db.execute(select(Incident).where(Incident.id == inc_id).with_for_update())).scalar_one_or_none()
    if inc is None:
        raise HTTPException(404)
    if inc.status != "closed":
        raise HTTPException(409, detail="Close the incident before deleting it")
    n = {}
    for label, model in (("entries", IncidentEntry), ("files", IncidentFile), ("leadership updates", IncidentUpdate)):
        n[label] = (await db.execute(select(func.count()).select_from(model).where(model.incident_id == inc.id))).scalar_one()
        await db.execute(delete(model).where(model.incident_id == inc.id))
    detail = (f"deleted: severity {inc.severity}, opened {inc.created_at:%Y-%m-%d} by {inc.created_by}, closed "
              f"{inc.closed_at:%Y-%m-%d}" if inc.closed_at else f"deleted: severity {inc.severity}, opened by {inc.created_by}")
    detail += "".join(f", {k}: {v}" for k, v in n.items()) + (f" (from {(inc.origin or {}).get('kind')})" if (inc.origin or {}).get("kind") else "")
    await db.delete(inc)
    # the title stays out: it's encrypted and the audit log isn't
    db.add(AuditLog(actor_user_id=str(me.id), actor_username=me.username, action="incident.delete", resource_type="incident",
                    resource_id=inc.id, detail=detail[:500]))
    await db.commit()
    log.warning("incident %s deleted by %s", inc.id, me.username)
    return {"ok": True}


@router.post("/{inc_id}/entries")
async def add_entry(inc_id: str, body: EntryNew, me: User = Depends(require("incident.work")), db: AsyncSession = Depends(get_session)):
    inc = await _incident(db, inc_id)
    e = IncidentEntry(incident_id=inc.id, phase=body.phase, kind=body.kind, text=body.text.strip(),
                      state="open" if body.kind == "task" else None, author=me.username)
    db.add(e)
    await db.commit()
    await _audit(me, "incident.entry.add", inc.id, f"{body.phase} {body.kind} {e.id}", db)
    return _entry(e)


async def _owned_entry(db: AsyncSession, inc: Incident, entry_id: str) -> IncidentEntry:
    if not re.match(_ID, entry_id or ""):
        raise HTTPException(404)
    e = (await db.execute(select(IncidentEntry).where(IncidentEntry.id == entry_id, IncidentEntry.incident_id == inc.id))).scalar_one_or_none()
    if e is None:
        raise HTTPException(404)
    return e


@router.patch("/{inc_id}/entries/{entry_id}")
async def change_entry(inc_id: str, entry_id: str, body: EntryPatch, me: User = Depends(require("incident.work")),
                       db: AsyncSession = Depends(get_session)):
    inc = await _incident(db, inc_id)
    e = await _owned_entry(db, inc, entry_id)
    what = []
    if body.text is not None and body.text.strip() != e.text:
        if e.author != me.username and "admin" not in (me.role_names or []):
            raise HTTPException(403, detail="Only the person who wrote it or an admin can change its words")
        e.text, e.ai_suggested = body.text.strip(), False   # a person rewrote it: it's theirs now
        what.append("text")
    if body.state is not None and e.kind == "task" and body.state != e.state:
        e.state = body.state
        e.done_by, e.done_at = (me.username, datetime.now(timezone.utc)) if body.state != "open" else (None, None)
        what.append(f"marked {body.state}")
    if body.phase is not None and body.phase != e.phase:
        e.phase = body.phase
        what.append(f"moved to {body.phase}")
    await db.commit()
    if what:
        await _audit(me, "incident.entry.change", inc.id, f"{e.phase} {e.kind} {e.id}: {', '.join(what)}", db)
    return _entry(e)


@router.delete("/{inc_id}/entries/{entry_id}")
async def remove_entry(inc_id: str, entry_id: str, me: User = Depends(require("incident.work")), db: AsyncSession = Depends(get_session)):
    inc = await _incident(db, inc_id)
    e = await _owned_entry(db, inc, entry_id)
    if not (e.ai_suggested or e.author == me.username or "admin" in (me.role_names or [])):
        raise HTTPException(403, detail="Only the person who wrote it or an admin can remove it")
    what = f"{e.phase} {e.kind} {e.id}" + (" (AI-suggested)" if e.ai_suggested else "")
    await db.delete(e)
    await db.commit()
    await _audit(me, "incident.entry.remove", inc.id, what, db)
    return {"ok": True}


def _clean_name(name: str) -> tuple[str, str]:
    """A safe display name and its extension, or a 400."""
    base = re.sub(r"[^A-Za-z0-9._ -]", "_", (name or "").replace("\\", "/").rsplit("/", 1)[-1]).strip(" .")[:150]
    ext = base.rsplit(".", 1)[-1].lower() if "." in base else ""
    if not base or ext not in _FILES:
        raise HTTPException(400, detail=f"That kind of file can't be attached. Allowed: {', '.join(sorted(_FILES))}")
    return base, ext


@router.post("/{inc_id}/files")
async def add_file(inc_id: str, me: User = Depends(require("incident.work")), phase: Phase = Form(...),
                   note: str | None = Form(None, max_length=1000), file: UploadFile = File(...),
                   db: AsyncSession = Depends(get_session)):
    inc = await _incident(db, inc_id)
    name, ext = _clean_name(file.filename or "")
    data = await file.read(MAX_FILE + 1)
    if not data or len(data) > MAX_FILE:
        raise HTTPException(400, detail="Files must be between 1 byte and 8 MB")
    if _FILES[ext] and not any(data.startswith(m) for m in _FILES[ext]):
        raise HTTPException(400, detail="The file's contents don't match its extension")
    if ext in _TEXT:
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            raise HTTPException(400, detail="A text file must be UTF-8 text") from None
    n = (await db.execute(select(func.count()).select_from(IncidentFile).where(IncidentFile.incident_id == inc.id))).scalar_one()
    if n >= MAX_FILES:
        raise HTTPException(400, detail=f"An incident holds at most {MAX_FILES} files")
    f = IncidentFile(incident_id=inc.id, phase=phase, name=name, size=len(data), sha256=hashlib.sha256(data).hexdigest(),
                     data=base64.b64encode(data).decode(), note=(note or "").strip() or None, author=me.username)
    db.add(f)
    await db.commit()
    await _audit(me, "incident.file.add", inc.id, f"{phase} file {f.id} ({len(data)} bytes, sha256 {f.sha256[:16]})", db)
    return _file(f)


async def _owned_file(db: AsyncSession, inc: Incident, file_id: str) -> IncidentFile:
    if not re.match(_ID, file_id or ""):
        raise HTTPException(404)
    f = (await db.execute(select(IncidentFile).where(IncidentFile.id == file_id, IncidentFile.incident_id == inc.id))).scalar_one_or_none()
    if f is None:
        raise HTTPException(404)
    return f


@router.get("/{inc_id}/files/{file_id}", include_in_schema=False)
async def get_file(inc_id: str, file_id: str, me: User = Depends(require("incident.work")), db: AsyncSession = Depends(get_session)):
    """Always a download, never shown in the browser: whatever is inside can't run on this site."""
    inc = await _incident(db, inc_id)
    f = await _owned_file(db, inc, file_id)
    log.info("incident file %s downloaded by %s", f.id, me.username)
    return Response(base64.b64decode(f.data), media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="{f.name}"', "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "sandbox; default-src 'none'", "Cache-Control": "no-store"})


@router.delete("/{inc_id}/files/{file_id}")
async def remove_file(inc_id: str, file_id: str, me: User = Depends(require("incident.work")), db: AsyncSession = Depends(get_session)):
    inc = await _incident(db, inc_id)
    f = await _owned_file(db, inc, file_id)
    if f.author != me.username and "admin" not in (me.role_names or []):
        raise HTTPException(403, detail="Only the person who attached it or an admin can remove it")
    what = f"{f.phase} file {f.id} (sha256 {f.sha256[:16]})"
    await db.delete(f)
    await db.commit()
    await _audit(me, "incident.file.remove", inc.id, what, db)
    return {"ok": True}


def _update(u) -> dict:
    return {"id": u.id, "status": u.status, "text": u.text, "ai_drafted": u.ai_drafted, "author": u.author,
            "created_at": _iso(u.created_at)}


@router.get("/{inc_id}/updates")
async def list_updates(inc_id: str, _: User = Depends(require("incident.work")), db: AsyncSession = Depends(get_session)):
    """Leadership Status: the saved updates, newest first, and whether an AI can draft one."""
    from api.core import incident_update
    inc = await _incident(db, inc_id)
    return {"ai": await incident_update.ai_available(db), "updates": [_update(u) for u in await incident_update.updates(db, inc.id)]}


@router.post("/{inc_id}/updates/draft")
async def draft_update(inc_id: str, me: User = Depends(require("incident.work")), db: AsyncSession = Depends(get_session)):
    """An AI draft of a leadership update from the incident's record; nothing is saved until a person saves it."""
    from api.core import incident_update
    inc = await _incident(db, inc_id)
    entries = list((await db.execute(select(IncidentEntry).where(IncidentEntry.incident_id == inc.id))).scalars())
    out = await incident_update.draft(db, inc, entries)
    if out.get("available") and out.get("text"):
        await _audit(me, "incident.update.draft", inc.id, "AI drafted a leadership update", db)
        await db.commit()
    return out


@router.post("/{inc_id}/updates", status_code=201)
async def add_update(inc_id: str, body: UpdateNew, me: User = Depends(require("incident.work")), db: AsyncSession = Depends(get_session)):
    from api.core.incident_update import house_style
    from api.models.incident import IncidentUpdate
    inc = await _incident(db, inc_id)
    text = house_style(body.text)
    if not text:
        raise HTTPException(422, detail="Write the update first.")
    u = IncidentUpdate(incident_id=inc.id, status=body.status, text=text, ai_drafted=body.ai_drafted, author=me.username)
    db.add(u)
    await _audit(me, "incident.update.add", inc.id, f"Leadership update saved ({body.status or 'no status'}"
                 f"{', AI-drafted' if body.ai_drafted else ''})", db)
    await db.commit()
    return _update(u)


@router.delete("/{inc_id}/updates/{update_id}")
async def remove_update(inc_id: str, update_id: str, me: User = Depends(require("incident.work")), db: AsyncSession = Depends(get_session)):
    """Its author or an administrator may remove an update; anyone else gets the same 404 as for one that isn't there."""
    from api.models.incident import IncidentUpdate
    inc = await _incident(db, inc_id)
    if not re.match(_ID, update_id or ""):
        raise HTTPException(404)
    u = (await db.execute(select(IncidentUpdate).where(IncidentUpdate.id == update_id,
                                                       IncidentUpdate.incident_id == inc.id))).scalar_one_or_none()
    if u is None or (u.author != me.username and "admin" not in (me.role_names or [])):
        raise HTTPException(404)
    await db.delete(u)
    await _audit(me, "incident.update.remove", inc.id, "Leadership update removed", db)
    await db.commit()
    return {"ok": True}


@router.get("/{inc_id}/report/pdf", include_in_schema=False)
async def after_action(inc_id: str, me: User = Depends(require("incident.work")), db: AsyncSession = Depends(get_session)):
    """The after-action report (api/hunt/after_action.py)."""
    from api.hunt.after_action import build
    from api.main import _get_branding
    data = await get_incident(inc_id, me, db)
    brand = await _get_branding(db)
    meta = {"report_id": f"IR-{inc_id[:8]}".upper(), "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "prepared_by": me.username, "app_title": brand.get("title", "open-ctem"), "org_name": brand.get("org_name"),
            "accent_color": brand.get("accent_color", "#f5a623"), "logo_url": brand.get("logo_url"),
            "light_logo_url": brand.get("login_logo_url")}
    pdf = await asyncio.to_thread(build, data, meta)
    await _audit(me, "incident.report", inc_id, "after-action report generated", db)
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="after-action-{meta["report_id"]}-{date.today():%Y%m%d}.pdf"', "Cache-Control": "no-store"})
