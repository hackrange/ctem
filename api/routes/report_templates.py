"""PowerPoint report templates (SLA Report > PowerPoint): admins upload a design and build the deck in the designer
(/vulns/sla/templates); admins and cyber pick a template when they generate a deck (api/routes/sla_report_ppt.py).

Every change is audited. A template file is checked before it is read (api/reports/pptx_safe.py) and only ever served
back to admins as an attachment; its pictures only as PNG, JPEG or GIF, never sniffed."""
from __future__ import annotations

import hashlib
import logging
import re
import time
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.auth.role_grants import can
from api.auth.middleware import get_current_user
from api.core.db import get_session
from api.models.report_template import ReportTemplate
from api.models.settings import AuditLog
from api.models.user import User
from api.reports import deck as dk
from api.reports import pptx_safe, starter

log = logging.getLogger("open-ctem.reports")
router = APIRouter(prefix="/api/v1/report-templates", tags=["reports"])
PPTX = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
_KEY = re.compile(r"[0-9a-f]{16}")
_admin = require("reports.templates")


def _picker(u: User = Depends(get_current_user)) -> User:
    """People who can generate decks see the list of templates to pick from."""
    if not (can(u, "reports.ppt") or can(u, "reports.templates")):
        raise HTTPException(403, detail="Insufficient permissions")
    return u


def _audit(db: AsyncSession, actor: User, action: str, t: ReportTemplate, detail: str) -> None:
    db.add(AuditLog(actor_user_id=str(actor.id), actor_username=actor.username, action=action,
                    resource_type="report_template", resource_id=str(t.id), detail=detail[:500]))


async def _get(db: AsyncSession, tid: str) -> ReportTemplate:
    """The template, or the same 404 for an id that is malformed or doesn't exist."""
    try:
        uid = uuid.UUID(str(tid))
    except ValueError:
        raise HTTPException(404, detail="Not found") from None
    t = (await db.execute(select(ReportTemplate).where(ReportTemplate.id == str(uid)))).scalar_one_or_none()
    if t is None:
        raise HTTPException(404, detail="Not found")
    return t


def _layout(t: ReportTemplate) -> dict:
    return t.layout if t.file and t.layout else starter.LAYOUT


def _slides(t: ReportTemplate) -> list[dict]:
    if t.file and t.slides:
        return t.slides
    return _starter_slides()


_STARTER: dict = {}


def _starter_slides() -> list[dict]:
    if "s" not in _STARTER:
        _STARTER["s"] = pptx_safe.inspect(starter.build())
    return _STARTER["s"]


def _summary(t: ReportTemplate) -> dict:
    return {"id": str(t.id), "name": t.name, "description": t.description or "", "has_file": bool(t.file),
            "file_name": t.file_name or "", "slides": len([s for s in (t.deck or []) if not s.get("hidden")]),
            "kind": t.kind or "report", "version": t.version, "updated_at": t.updated_at.isoformat() if t.updated_at else None, "updated_by": t.updated_by or ""}


def _detail(t: ReportTemplate) -> dict:
    layout = _layout(t)
    return {**_summary(t), "layout": layout, "file_slides": _slides(t), "deck": dk.clean_deck(t.deck or [], layout)}


@router.get("")
async def list_templates(_: User = Depends(_picker), db: AsyncSession = Depends(get_session)):
    rows = (await db.execute(select(ReportTemplate).order_by(ReportTemplate.name))).scalars().all()
    return {"templates": [_summary(t) for t in rows]}


@router.get("/spec")
async def spec(u: User = Depends(_admin), db: AsyncSession = Depends(get_session)):
    """What the designer offers: SLA chart options, dashboard charts that fit a slide, filters and variables."""
    from api.dashboards import catalog as cat
    from api.reports.generate import CVE_FIELDS, VARIABLES
    from api.routes.dashboards import _filter_options
    ctx = await cat.context(db, u)
    metrics = []
    for m in cat.REGISTRY.values():
        if not cat.allowed(m, ctx):
            continue
        vizzes = [v for v in m.vizzes() if m.shape_for(v) in dk.SHAPES]
        if vizzes:
            metrics.append({**m.spec(), "viz": vizzes})
    return {**dk.spec(), "metrics": metrics, "filter_options": await _filter_options(db, ctx.scope is None),
            "variables": VARIABLES, "cve_fields": CVE_FIELDS}


@router.get("/starter.pptx")
async def starter_file(_: User = Depends(_admin)):
    return Response(starter.build(), media_type=PPTX, headers={
        "Content-Disposition": 'attachment; filename="ctem-starter-template.pptx"', "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff"})


class NewTemplate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)
    description: str = Field("", max_length=2000)
    copy_from: str | None = Field(None, max_length=40)


@router.post("")
async def create(body: NewTemplate, actor: User = Depends(_admin), db: AsyncSession = Depends(get_session)):
    name = dk.text(body.name, 120)
    if not name:
        raise HTTPException(422, detail="Give the template a name.")
    if (await db.execute(select(ReportTemplate.id).where(ReportTemplate.name == name))).first():
        return {"ok": False, "error": "A template with that name already exists."}
    if body.copy_from:
        src = await _get(db, body.copy_from)
        t = ReportTemplate(name=name, description=dk.text(body.description, 2000, True) or src.description, file=src.file,
                           file_name=src.file_name, file_sha256=src.file_sha256, layout=src.layout, slides=src.slides,
                           deck=list(src.deck or []), kind=src.kind or "report", created_by=actor.username, updated_by=actor.username)
    else:
        t = ReportTemplate(name=name, description=dk.text(body.description, 2000, True), deck=starter.default_deck(),
                           created_by=actor.username, updated_by=actor.username)
    db.add(t)
    await db.flush()
    _audit(db, actor, "report_template.create", t, f"{name}" + (" (a copy)" if body.copy_from else ""))
    await db.commit()
    return {"ok": True, "template": _detail(t)}


@router.get("/{tid}")
async def get_one(tid: str, _: User = Depends(_admin), db: AsyncSession = Depends(get_session)):
    return _detail(await _get(db, tid))


class SaveTemplate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)
    description: str = Field("", max_length=2000)
    layout: dict | None = None
    deck: list = Field(default_factory=list, max_length=dk.MAX_SLIDES)
    kind: str = Field("report", pattern="^(report|infra|code|web|cloud|all)$")
    version: int | None = None


@router.put("/{tid}")
async def save(tid: str, body: SaveTemplate, actor: User = Depends(_admin), db: AsyncSession = Depends(get_session)):
    t = await _get(db, tid)
    if body.version is not None and body.version != t.version:
        return {"ok": False, "conflict": True, "error": "Someone else saved this template since you opened it. Reload to see their changes."}
    name = dk.text(body.name, 120)
    if not name:
        return {"ok": False, "error": "Give the template a name."}
    if name != t.name and (await db.execute(select(ReportTemplate.id).where(ReportTemplate.name == name))).first():
        return {"ok": False, "error": "A template with that name already exists."}
    layout = _layout(t)
    if t.file and body.layout is not None:
        try:
            layout = dk.clean_layout(body.layout, len(t.slides or []))
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        t.layout = layout
    t.name, t.description, t.kind = name, dk.text(body.description, 2000, True), body.kind
    t.deck = dk.clean_deck(body.deck, layout)
    t.version, t.updated_by = t.version + 1, actor.username
    _audit(db, actor, "report_template.update", t, f"{name}: {len(t.deck)} slides")
    await db.commit()
    return {"ok": True, "template": _detail(t)}


async def _body(request: Request) -> bytes:
    """The uploaded file, read in chunks and stopped past the limit."""
    got = bytearray()
    async for chunk in request.stream():
        got += chunk
        if len(got) > pptx_safe.MAX_BYTES:
            raise HTTPException(413, detail="The file is over 10 MB.")
    return bytes(got)


@router.put("/{tid}/file")
async def upload(tid: str, request: Request, actor: User = Depends(_admin), db: AsyncSession = Depends(get_session)):
    """The template's design: a .pptx sent as the request body (X-File-Name names it)."""
    t = await _get(db, tid)
    return await _store(t, await _body(request), request.headers.get("x-file-name"), actor, db)


PART = 768 * 1024                                   # one part's most; proxies often refuse bodies over 1 MB
_UPLOAD_ID = re.compile(r"[A-Za-z0-9_-]{16,40}")


@router.put("/{tid}/file/part")
async def upload_part(tid: str, request: Request, actor: User = Depends(_admin), db: AsyncSession = Depends(get_session),
                      upload: str = Query(..., max_length=40), n: int = Query(..., ge=0),
                      of: int = Query(..., ge=1, le=-(-pptx_safe.MAX_BYTES // (512 * 1024)))):
    """The design sent in parts of at most 768 KB, in order (n = 0 .. of-1), so an upload passes a proxy that limits
    request size. Parts wait 15 minutes in Redis under this admin and template; the last one joins them, and the
    whole file is checked and stored exactly as a single upload."""
    from api.reports import jobs
    t = await _get(db, tid)
    if not _UPLOAD_ID.fullmatch(upload) or n >= of:
        raise HTTPException(422, detail="Bad upload part.")
    got = bytearray()
    async for chunk in request.stream():
        got += chunk
        if len(got) > PART:
            raise HTTPException(413, detail="An upload part is over 768 KB.")
    r = jobs._redis()
    if r is None:
        return {"ok": False, "error": "Uploading in parts needs Redis; upload the file in one go instead."}
    key = f"pptup:{actor.id}:{t.id}:{upload}"
    try:
        have = await r.llen(key)
        if have != n:
            await r.delete(key)
            return {"ok": False, "error": "The upload was interrupted. Try again."}
        await r.rpush(key, bytes(got))
        await r.expire(key, 900)
        if n < of - 1:
            return {"ok": True, "part": n}
        data = b"".join(await r.lrange(key, 0, -1))
        await r.delete(key)
    except Exception:   # noqa: BLE001
        log.warning("template upload parts: Redis unavailable")
        return {"ok": False, "error": "The upload could not be stored. Try again."}
    finally:
        await r.aclose()
    if len(data) > pptx_safe.MAX_BYTES:
        return {"ok": False, "error": "The file is over 10 MB."}
    return await _store(t, data, request.headers.get("x-file-name"), actor, db)


async def _store(t: ReportTemplate, data: bytes, name: str | None, actor: User, db: AsyncSession) -> dict:
    import asyncio
    try:
        pptx_safe.check(data)
        slides = await asyncio.to_thread(pptx_safe.inspect, data)
    except pptx_safe.TemplateError as e:
        return {"ok": False, "error": str(e)}
    fname = re.sub(r"[^\w .()-]", "_", (name or "template.pptx"))[:200]
    same = t.file and t.slides and len(t.slides) == len(slides)
    layout = t.layout if same else pptx_safe.default_layout(slides)
    try:
        layout = dk.clean_layout(layout, len(slides))
    except ValueError:
        layout = pptx_safe.default_layout(slides)
    t.file, t.file_name, t.file_sha256 = data, fname, hashlib.sha256(data).hexdigest()
    t.slides, t.layout = slides, layout
    t.deck = dk.clean_deck(t.deck or [], layout)
    t.version, t.updated_by = t.version + 1, actor.username
    _audit(db, actor, "report_template.file", t, f"{t.name}: {fname}, {len(slides)} slides, sha256 {t.file_sha256[:16]}")
    await db.commit()
    return {"ok": True, "template": _detail(t)}


@router.delete("/{tid}/file")
async def remove_file(tid: str, actor: User = Depends(_admin), db: AsyncSession = Depends(get_session)):
    """Back to the built-in design (the deck's slides move to its content designs)."""
    t = await _get(db, tid)
    t.file = t.file_name = t.file_sha256 = None
    t.slides = t.layout = None
    t.deck = dk.clean_deck(t.deck or [], starter.LAYOUT)
    t.version, t.updated_by = t.version + 1, actor.username
    _audit(db, actor, "report_template.file", t, f"{t.name}: back to the built-in design")
    await db.commit()
    return {"ok": True, "template": _detail(t)}


@router.get("/{tid}/file")
async def download(tid: str, _: User = Depends(_admin), db: AsyncSession = Depends(get_session)):
    t = await _get(db, tid)
    data = t.file or starter.build()
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", t.file_name or f"{t.name}.pptx")[:120]
    return Response(data, media_type=PPTX, headers={"Content-Disposition": f'attachment; filename="{name}"',
                                                    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@router.delete("/{tid}")
async def delete(tid: str, actor: User = Depends(_admin), db: AsyncSession = Depends(get_session)):
    tpl = await _get(db, tid)
    _audit(db, actor, "report_template.delete", tpl, tpl.name)
    await db.delete(tpl)
    await db.commit()
    return {"ok": True}


# ---------------------------------------------------------------- designer

_CANVAS: dict[str, tuple[float, dict, dict]] = {}   # file hash -> (when, canvas, media); a few per process


async def _canvas(t: ReportTemplate) -> tuple[dict, dict]:
    import asyncio

    from api.reports.pptx_canvas import canvas
    data = t.file or starter.build()
    key = t.file_sha256 or "starter"
    hit = _CANVAS.get(key)
    if hit is None:
        c, media = await asyncio.to_thread(canvas, data)
        if len(_CANVAS) >= 8:
            _CANVAS.pop(min(_CANVAS, key=lambda k: _CANVAS[k][0]))
        hit = _CANVAS[key] = (time.monotonic(), c, media)
    return hit[1], hit[2]


@router.get("/{tid}/canvas")
async def get_canvas(tid: str, _: User = Depends(_admin), db: AsyncSession = Depends(get_session)):
    t = await _get(db, tid)
    c, _m = await _canvas(t)
    return {**c, "file": t.file_sha256 or "starter"}


@router.get("/{tid}/media/{key}")
async def media(tid: str, key: str, _: User = Depends(_admin), db: AsyncSession = Depends(get_session)):
    if not _KEY.fullmatch(key):
        raise HTTPException(404, detail="Not found")
    t = await _get(db, tid)
    _c, m = await _canvas(t)
    got = m.get(key)
    if got is None:
        raise HTTPException(404, detail="Not found")
    blob, ct = got
    return Response(blob, media_type=ct, headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "private, max-age=3600",
                                                  "Content-Disposition": "inline", "Content-Security-Policy": "default-src 'none'"})


class PreviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    block: dict | None = None
    cves: dict | None = None
    start: str = Field(..., alias="from", pattern=r"^\d{4}-\d{2}-\d{2}$")
    end: str = Field(..., alias="to", pattern=r"^\d{4}-\d{2}-\d{2}$")
    kind: str = Field("infra", pattern="^(infra|code|web|cloud|all)$")


@router.post("/preview")
async def preview(body: PreviewIn, u: User = Depends(_admin), db: AsyncSession = Depends(get_session)):
    """One chart's (or CVE list's) data for the designer, for a sample range, as this admin sees it, plus the
    report variables for that range."""
    from datetime import date

    from api.core import sla_report as sr
    from api.reports import generate, sla_blocks
    from api.routes.sla_report import _Filters
    try:
        start, end = date.fromisoformat(body.start), date.fromisoformat(body.end)
    except ValueError:
        raise HTTPException(422, detail="Pick both dates.") from None
    try:
        f = _Filters(start=start, end=end, basis="due", kind=body.kind, source=[], device_type=[], org=None, app=None, repo=None,
                     exec_owner=[], tech_owner=[], category=None, site=None, resource_type=None)
    except HTTPException:
        raise
    filters, key = await f.resolve(u, db)
    ctx = {"lo": f.lo, "hi": f.hi, "sla": f.sla, "filters": filters, "user": u, "key": key}
    rep = await sr.summary(db, f.lo, f.hi, f.basis, f.sla, filters, key=key)
    from api.main import _get_branding
    brand = await _get_branding(db)
    vals = generate.variables(rep, start, end, {"company": brand.get("org_name") or "", "prepared_by": u.username, "template": ""})
    out: dict = {"variables": vals}
    if body.block is not None:
        b = dk.clean_block(body.block)
        if b is None:
            out["data"] = {"kind": "none"}
        else:
            from api.dashboards import catalog as cat
            dash = await cat.context(db, u)
            out["data"] = await generate.block_data(db, ctx, dash, b)
    if body.cves is not None:
        spec_ = dk.clean_cves(body.cves)
        out["cves"] = await sla_blocks.cves(db, ctx, spec_) if spec_ else []
    return out
