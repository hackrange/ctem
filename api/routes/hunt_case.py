"""A finished HuntStack case (api/hunt/agent.py) for the response team and for leadership: the hosts it says may need
containing, scoped to what the viewer may see, with links into the EDR console for a person to act on, and the
leadership report as a PDF. Your own HuntStack runs only; anything else is a 404. Nothing here changes anything:
open-ctem never contains a host or lifts containment (api/hunt/containment.py)."""
from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core.db import get_session
from api.models.user import User

router = APIRouter(prefix="/api/v1/hunt", tags=["hunt"])
log = logging.getLogger("open-ctem.hunt")
_SOURCE = re.compile(r"^[A-Za-z0-9-]{1,64}$")


async def _case(db: AsyncSession, source: str, user: User) -> dict:
    """The viewer's own finished HuntStack result, or a 404 (the same for absent, another person's or not HuntStack)."""
    from api.hunt.handoff import load_result
    from api.routes.hunt import _owner_of
    if not _SOURCE.match(source) or source == "watch":
        raise HTTPException(404)
    result = await load_result(db, source, _owner_of, str(user.id))
    if not result.get("advanced"):
        raise HTTPException(404)
    return result


async def _plan(db: AsyncSession, result: dict, user: User) -> dict | None:
    from api.hunt.containment import plan
    inv = result.get("investigation") or {}
    return await plan(db, user, list((inv.get("impact") or {}).get("hosts") or []), str(inv.get("verdict") or ""))


@router.get("/containment/{source}")
async def hunt_containment(source: str, me: User = Depends(require("hunt.run")), db: AsyncSession = Depends(get_session)):
    """The case's affected hosts as open-ctem knows them, with links to review them in the EDR console. Read-only."""
    return await _plan(db, await _case(db, source, me), me) or {"hosts": []}


@router.get("/case-report/{source}/pdf", include_in_schema=False)
async def hunt_case_report(source: str, me: User = Depends(require("hunt.run")), db: AsyncSession = Depends(get_session)):
    """The leadership report: executive summary, risk matrix, findings, impact, indicators, recommendations
    (api/hunt/case_report.py)."""
    from api.hunt.case_report import build
    from api.main import _get_branding
    result = await _case(db, source, me)
    brand = await _get_branding(db)
    meta = {"report_id": f"HS-{source[:8]}".upper(), "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "prepared_by": me.username, "app_title": brand.get("title", "open-ctem"), "org_name": brand.get("org_name"),
            "accent_color": brand.get("accent_color", "#f5a623"), "logo_url": brand.get("logo_url"),
            "light_logo_url": brand.get("login_logo_url")}
    pdf = await asyncio.to_thread(build, result, meta, await _plan(db, result, me))   # CPU work off the event loop
    log.info("huntstack report %s by %s", source[:12], me.username)
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="security-report-{meta["report_id"]}.pdf"', "Cache-Control": "no-store"})
