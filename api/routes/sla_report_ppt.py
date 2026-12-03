"""SLA Report > PowerPoint: a deck from a report template (api/routes/report_templates.py) for the page's current
selection (the same filters, checked the same way), built in the background (api/reports/jobs.py) for whoever asks,
limited to what they may see. Admins and cyber (reports.ppt), on top of the SLA Report's own access."""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.role_grants import can
from api.core.db import get_session
from api.models.user import User
from api.reports import jobs
from api.routes.report_templates import PPTX, _get
from api.routes.sla_report import _Filters
from api.routes.vuln_dashboard import _viewer

router = APIRouter(prefix="/api/v1/sla-report/ppt", tags=["vulns"])


def _maker(u: User = Depends(_viewer)) -> User:
    if not can(u, "reports.ppt"):
        raise HTTPException(403, detail="Insufficient permissions")
    return u


@router.post("")
async def start(f: _Filters = Depends(), template: str = Query(..., max_length=40), u: User = Depends(_maker),
                db: AsyncSession = Depends(get_session)):
    """Checks the selection and the template now (so a bad one is refused at once), then builds in the background."""
    from api.auth.device_scope import access_key, device_scope
    t = await _get(db, template)
    if t.kind and t.kind != "report":   # the template fixes which vulnerabilities its decks count
        f.kind = t.kind
        if t.kind not in ("infra", "all"):
            f.device_types = []
        if t.kind != "code":
            f.org = f.app = f.repo = None
    await f.resolve(u, db)   # the same 422s as the page
    tid, uid, tname = str(t.id), str(u.id), t.name
    safe = re.sub(r"[^\w.-]+", "-", tname).strip("-")[:60] or "report"
    name = f"{safe}-{f.start}-to-{f.end}.pptx"

    async def work(progress) -> bytes:
        from sqlalchemy import select
        from sqlalchemy.orm import selectinload

        from api.auth.role_grants import attach
        from api.core import db as dbm
        from api.core import sla_report as sr
        from api.main import _get_branding
        from api.models.user import User as U
        from api.reports import generate
        async with dbm._session_factory() as s:
            user = (await s.execute(select(U).options(selectinload(U.roles)).where(U.id == u.id))).scalar_one_or_none()
            if user is None or not user.is_active:
                raise PermissionError("the account is gone")
            await attach(s, user)
            if not can(user, "reports.ppt"):
                raise PermissionError("no longer allowed")
            tpl = await _get(s, tid)
            scope = await device_scope(user, s)
            filters, key = await f.resolve_for(s, scope, await access_key(user, s) if scope is not None else "")
            await sr.tune(s)
            rep = await sr.summary(s, f.lo, f.hi, f.basis, f.sla, filters, key=key)
            brand = await _get_branding(s)
            desc = "; ".join(f"{k.replace('_', ' ')}: {v}" for k, v in f.described().items() if v)
            meta = {"company": brand.get("org_name") or "", "prepared_by": user.username, "filters": desc,
                    "scope": {"infra": "Infrastructure", "code": "Code", "web": "Web apps", "cloud": "Cloud", "all": "All"}[f.kind]}
            ctx = {"lo": f.lo, "hi": f.hi, "sla": f.sla, "filters": filters, "user": user, "key": key}
            return await generate.build(s, user, tpl, ctx, rep, f.start, f.end, meta, progress)
    job = await jobs.start(uid, name, work)
    if job is None:
        raise HTTPException(429, detail="A deck you asked for is still being built, or the server is busy. Try again in a minute.",
                            headers={"Retry-After": "30"})
    return {"job": job, "name": name, "template": tname}


@router.get("/{job}")
async def status(job: str, u: User = Depends(_maker)):
    state, _ = await jobs.get(job[:64], str(u.id))
    if state is None:
        raise HTTPException(404, detail="Not found")
    return {k: state.get(k) for k in ("state", "done", "total", "name", "error", "size")}


@router.get("/{job}/file")
async def file(job: str, u: User = Depends(_maker)):
    state, blob = await jobs.get(job[:64], str(u.id), with_file=True)
    if state is None or state.get("state") != "done" or not blob:
        raise HTTPException(404, detail="Not found")
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", state.get("name") or "report.pptx")
    return Response(blob, media_type=PPTX, headers={"Content-Disposition": f'attachment; filename="{name}"',
                                                    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
