"""Requests for information sent as links: made, listed, read and withdrawn by people signed in to CTEM.

Making a link needs permission to change vulnerabilities; reading the links and their answers needs the vulnerability's
page (vulns.view and the same asset scope: get_vuln answers 404 when it can't be seen). The key is shown once, when the
link is made, and only its hash is kept. The form a link shows is fixed then (api/core/rfi_form.py)."""
from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core.db import get_session
from api.models.rfi import RfiLink
from api.models.settings import AuditLog
from api.models.user import User

router = APIRouter(tags=["vulns"])
MAX_DAYS, MAX_OPEN = 30, 20   # a link lasts at most 30 days; at most 20 open links per vulnerability


def now() -> datetime:
    return datetime.now(timezone.utc)


def aware(d: datetime | None) -> datetime | None:
    return d.replace(tzinfo=timezone.utc) if d is not None and d.tzinfo is None else d


def key_hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def state(x: RfiLink) -> str:
    if x.submitted_at:
        return "submitted"
    if x.revoked_at:
        return "withdrawn"
    return "expired" if aware(x.expires_at) <= now() else "viewed" if x.views else "sent"


async def _audit(db: AsyncSession, me: User, request: Request, action: str, x: RfiLink, detail: str) -> None:
    from api.core.security import _client_ip
    db.add(AuditLog(actor_user_id=str(me.id), actor_username=me.username, action=action, resource_type="rfi_link",
                    resource_id=x.id, detail=detail[:1000], ip_address=_client_ip(request)))


class NewLink(BaseModel):
    model_config = ConfigDict(extra="forbid")
    recipient: str = Field("", max_length=120, pattern=r"^[^\x00-\x1f<>]*$")
    days: int = Field(14, ge=1, le=MAX_DAYS)
    email_to: str = Field("", max_length=254)   # optional: CTEM emails the link to the owner


def _row(x: RfiLink) -> dict:
    a = x.attestation or {}
    return {"id": x.id, "state": state(x), "recipient": x.recipient or "", "created_by": x.created_by_name,
            "created_at": aware(x.created_at).isoformat(), "expires_at": aware(x.expires_at).isoformat(),
            "views": x.views or 0, "last_saved_at": aware(x.last_saved_at).isoformat() if x.last_saved_at else None,
            "submitted_at": aware(x.submitted_at).isoformat() if x.submitted_at else None,
            "respondent": a.get("full_name"), "ref": ((x.snapshot or {}).get("form") or {}).get("ref"), "emailed_to": x.emailed_to,
            "email_verified": a.get("email_verified")}


@router.post("/api/v1/vulns/{vuln_id}/rfi-links")
async def make_link(vuln_id: uuid.UUID, body: NewLink, request: Request, me: User = Depends(require("vulns.update")),
                    db: AsyncSession = Depends(get_session)):
    """A new link. Its key is in the answer once (as the link's #fragment, which browsers never send to a server)."""
    from api.core import rfi_form
    from api.core.vuln_report_data import gather
    from api.core.vuln_report_text import words
    from api.main import _get_branding
    to = body.email_to.strip()
    if to and not rfi_form.EMAIL.match(to):
        raise HTTPException(400, detail="That email address doesn't look right.")
    s = await gather(db, me, vuln_id)   # 404 unless this person can see it; only the resources they can see
    open_now = (await db.execute(select(RfiLink.id).where(RfiLink.vuln_id == str(vuln_id), RfiLink.submitted_at.is_(None),
                                                          RfiLink.revoked_at.is_(None), RfiLink.expires_at > now()))).all()
    if len(open_now) >= MAX_OPEN:
        raise HTTPException(409, detail=f"This vulnerability already has {MAX_OPEN} open links; withdraw some first.")
    text, how = await words(db, "rfi", s)
    brand = await _get_branding(db)
    t, key = now(), secrets.token_urlsafe(32)
    meta = {"ref": f"RFI-{t:%Y%m%d}-{secrets.token_hex(3).upper()}", "requested_by": me.username, "recipient": body.recipient.strip(),
            "org_name": brand.get("org_name"), "app_title": brand.get("title", "open-ctem"), "accent_color": brand.get("accent_color", "#f5a623")}
    report = {"s": {k: s[k] for k in ("vuln", "resources", "total", "category", "heat", "by_env")}, "text": text, "how": how}
    x = RfiLink(vuln_id=str(vuln_id), key_hash=key_hash(key), recipient=body.recipient.strip() or None, created_by=str(me.id),
                created_by_name=me.username, created_at=t, expires_at=t + timedelta(days=body.days),
                snapshot=json.loads(json.dumps({"form": rfi_form.form(s, text, meta), "report": report}, default=str)), draft={"answers": {}, "edits": {}}, draft_rev=0)
    db.add(x)
    await db.flush()
    emailed, note = False, ""
    if to:
        from api.collector.installer import public_url
        from api.core import rfi_verify
        base = public_url(request)
        if not base or not await rfi_verify.available():
            note = "The link wasn't emailed: email or this server's public address isn't set up. Copy it instead."
        else:
            try:
                emailed = await rfi_verify.email_link(to, f"{base}/rfi/respond#{key}", x.snapshot["form"], x.expires_at, me.username)
            except Exception:   # the link is made either way; say it didn't go
                emailed = False
            if emailed:
                x.emailed_to = to
            else:
                note = "The email couldn't be sent. Copy the link instead."
    await _audit(db, me, request, "rfi_link.create", x, f"{meta['ref']} for {s['vuln'].get('title', '')[:120]}, {body.days} days"
                 + (", emailed to the owner" if emailed else ""))
    await db.commit()
    return {**_row(x), "path": f"/rfi/respond#{key}", "emailed": emailed, "note": note}


async def _mine(db: AsyncSession, me: User, link_id: uuid.UUID) -> RfiLink:
    """The link, if its vulnerability is one this person can see (the same 404 when it isn't, or doesn't exist)."""
    from api.routes.vulns import get_vuln
    x = await db.get(RfiLink, str(link_id))
    if x is None:
        raise HTTPException(404)
    await get_vuln(vuln_id=uuid.UUID(x.vuln_id), current_user=me, db=db, tag=None, _sla=None)
    return x


@router.get("/api/v1/vulns/{vuln_id}/rfi-links")
async def list_links(vuln_id: uuid.UUID, me: User = Depends(require("vulns.view")), db: AsyncSession = Depends(get_session)):
    from api.routes.vulns import get_vuln
    await get_vuln(vuln_id=vuln_id, current_user=me, db=db, tag=None, _sla=None)
    rows = (await db.execute(select(RfiLink).where(RfiLink.vuln_id == str(vuln_id)).order_by(RfiLink.created_at.desc()).limit(100))).scalars().all()
    from api.auth.role_grants import can
    return {"links": [_row(x) for x in rows], "can_send": can(me, "vulns.update")}


def _seal_ok(x: RfiLink) -> bool | None:
    from api.core import rfi_form
    if not x.submitted_at or not x.seal:
        return None
    a = dict(x.attestation or {})
    want = rfi_form.seal(x.id, x.vuln_id, (x.snapshot or {}).get("form") or {}, x.answers or {}, a, aware(x.submitted_at))
    return secrets.compare_digest(want, x.seal)


@router.get("/api/v1/rfi-links/{link_id}")
async def read_link(link_id: uuid.UUID, me: User = Depends(require("vulns.view")), db: AsyncSession = Depends(get_session)):
    """One link: the form, the saved or submitted answers, who edited what, and the attestation with its seal."""
    x = await _mine(db, me, link_id)
    d = x.draft or {}
    return {**_row(x), "form": (x.snapshot or {}).get("form"), "answers": x.answers if x.submitted_at else d.get("answers") or {},
            "edits": d.get("edits") or {}, "attestation": x.attestation, "seal_ok": _seal_ok(x)}


@router.post("/api/v1/rfi-links/{link_id}/withdraw")
async def withdraw(link_id: uuid.UUID, request: Request, me: User = Depends(require("vulns.update")), db: AsyncSession = Depends(get_session)):
    x = await _mine(db, me, link_id)
    if x.submitted_at:
        raise HTTPException(409, detail="It was already answered; the response is kept.")
    if not x.revoked_at:
        x.revoked_at, x.revoked_by = now(), me.username
        await _audit(db, me, request, "rfi_link.withdraw", x, (x.snapshot or {}).get("form", {}).get("ref", ""))
        await db.commit()
    return _row(x)


@router.get("/api/v1/rfi-links/{link_id}/pdf", include_in_schema=False)
async def link_pdf(link_id: uuid.UUID, me: User = Depends(require("vulns.view")), db: AsyncSession = Depends(get_session)):
    """The RFI as a PDF with the answers so far (or as submitted) and, once submitted, the attestation and its seal."""
    from api.core.vuln_report_pdf import build_rfi
    from api.main import _get_branding
    x = await _mine(db, me, link_id)
    snap = x.snapshot or {}
    rep, f = snap.get("report") or {}, snap.get("form") or {}
    answers = x.answers if x.submitted_at else (x.draft or {}).get("answers") or {}
    attest = None
    if x.submitted_at:
        attest = {**(x.attestation or {}), "submitted_at": f"{aware(x.submitted_at):%Y-%m-%d %H:%M:%S} UTC", "seal": x.seal, "seal_ok": _seal_ok(x)}
    brand = await _get_branding(db)
    meta = {"generated": now().strftime("%Y-%m-%d %H:%M UTC"), "prepared_by": x.created_by_name or "", "ref": f.get("ref"),
            "app_title": brand.get("title", "open-ctem"), "org_name": brand.get("org_name"), "accent_color": brand.get("accent_color", "#f5a623"),
            "logo_url": brand.get("logo_url"), "light_logo_url": brand.get("login_logo_url")}
    pdf = await asyncio.to_thread(build_rfi, rep["s"], rep["text"], rep["how"], meta, answers, attest)
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": 'attachment; filename="rfi-response.pdf"', "Cache-Control": "no-store"})
