"""A vulnerability's findings report and its RFI as PDFs (api/core/vuln_report_pdf.py). The same permission and asset
scope as the vulnerability's page: someone who can't see it, or sees only some of its resources, gets only those."""
from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core.db import get_session
from api.models.user import User

router = APIRouter(prefix="/api/v1/vulns", tags=["vulns"])


async def _pdf(kind: str, vuln_id: uuid.UUID, me: User, db: AsyncSession, fresh: bool) -> Response:
    from api.core.vuln_report_data import gather
    from api.core.vuln_report_pdf import build_report, build_rfi
    from api.core.vuln_report_text import words
    from api.main import _get_branding
    from api.auth.role_grants import can
    s = await gather(db, me, vuln_id)
    # a fresh AI answer costs a call each time: only someone who may change vulnerabilities can ask for one
    text, how = await words(db, kind, s, fresh=fresh and can(me, "vulns.update"))
    brand = await _get_branding(db)
    meta = {"generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "prepared_by": me.username,
            "app_title": brand.get("title", "open-ctem"), "org_name": brand.get("org_name"),
            "accent_color": brand.get("accent_color", "#f5a623"), "logo_url": brand.get("logo_url"),
            "light_logo_url": brand.get("login_logo_url")}
    pdf = await asyncio.to_thread(build_report if kind == "report" else build_rfi, s, text, how, meta)
    name = "findings-report.pdf" if kind == "report" else "request-for-information.pdf"
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})


@router.get("/{vuln_id}/report.pdf", include_in_schema=False)
async def vuln_report_pdf(vuln_id: uuid.UUID, me: User = Depends(require("vulns.view")),
                          db: AsyncSession = Depends(get_session), fresh: bool = Query(False)):
    """Findings report: executive summary, risk with real-world examples, heat chart, fixes and every resource."""
    return await _pdf("report", vuln_id, me, db, fresh)


@router.get("/{vuln_id}/rfi.pdf", include_in_schema=False)
async def vuln_rfi_pdf(vuln_id: uuid.UUID, me: User = Depends(require("vulns.view")),
                       db: AsyncSession = Depends(get_session), fresh: bool = Query(False)):
    """Request for information: data classification, questions challenging the setup, and the decision sign-off."""
    return await _pdf("rfi", vuln_id, me, db, fresh)
