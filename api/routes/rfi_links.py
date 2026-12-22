"""Requests for information sent as links: made, listed, read and withdrawn by people signed in to CTEM.

Making a link needs permission to change vulnerabilities; reading the links and their answers needs the vulnerability's
page (vulns.view, get_vuln answers 404 when it can't be seen) and, for someone who sees only some assets, every
resource the link covers (broad_exception.readable; the same 404). The key is shown once, when the
link is made; the link is found by the key's hash and the key itself is kept only encrypted, so people who may send
links can send the same one again (emailed or copied, audited) while it is open. The form a link shows is fixed then
(api/core/rfi_form.py). /api/v1/rfi-links lists every link this person may read."""
from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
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
MAX_DAYS, MAX_OPEN, MAX_EMAILS = 30, 20, 10   # a link lasts at most 30 days; 20 open links per vulnerability; 10 emails per link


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
            "email_verified": a.get("email_verified"), "vuln_id": x.vuln_id,
            "emailed_at": aware(x.emailed_at).isoformat() if x.emailed_at else None, "email_count": x.email_count or 0,
            "last_viewed_at": aware(x.last_viewed_at).isoformat() if x.last_viewed_at else None,
            "resendable": bool(x.key_enc) and state(x) in ("sent", "viewed"), "kind": x.kind or "link",
            "vulns": len(x.vuln_ids or [x.vuln_id]), "exceptions": len(x.exception_ids or [])}


def _draft_hidden(x: RfiLink, me: User) -> bool:
    """Someone's unfinished request inside CTEM is theirs (and admin's or cyber's) until it is submitted."""
    from api.auth.role_grants import can
    return (x.kind == "request" and not x.submitted_at and x.owner_id != str(me.id)
            and not (can(me, "exceptions.decide") or can(me, "vulns.update")))


async def _email(request: Request, x: RfiLink, key: str, to: str, me: User) -> tuple[bool, str]:
    """Emails the link; (sent, why not). Records the address, when, and how many times."""
    from api.collector.installer import public_url
    from api.core import rfi_verify
    base = public_url(request)
    if not base or not await rfi_verify.available():
        return False, "The link wasn't emailed: email or this server's public address isn't set up. Copy it instead."
    try:
        sent = await rfi_verify.email_link(to, f"{base}/rfi/respond#{key}", (x.snapshot or {}).get("form") or {}, x.expires_at, me.username)
    except Exception:   # the link stands either way; say it didn't go
        sent = False
    if not sent:
        return False, "The email couldn't be sent. Copy the link instead."
    x.emailed_to, x.emailed_at, x.email_count = to, now(), (x.email_count or 0) + 1
    return True, ""


@router.post("/api/v1/vulns/{vuln_id}/rfi-links")
async def make_link(vuln_id: uuid.UUID, body: NewLink, request: Request, me: User = Depends(require("vulns.update")),
                    db: AsyncSession = Depends(get_session)):
    """A new link. Its key is in the answer once (as the link's #fragment, which browsers never send to a server)."""
    from api.core import broad_exception as be
    from api.core import rfi_form
    to = body.email_to.strip()
    if to and not rfi_form.EMAIL.match(to):
        raise HTTPException(400, detail="That email address doesn't look right.")
    open_now = (await db.execute(select(RfiLink.id).where(RfiLink.vuln_id == str(vuln_id), RfiLink.submitted_at.is_(None),
                                                          RfiLink.revoked_at.is_(None), RfiLink.expires_at > now()))).all()
    if len(open_now) >= MAX_OPEN:
        raise HTTPException(409, detail=f"This vulnerability already has {MAX_OPEN} open links; withdraw some first.")
    x, key = await be.build(db, me, [vuln_id], kind="link", recipient=body.recipient.strip(), days=body.days)
    meta = {"ref": x.snapshot["form"]["ref"]}
    title = x.snapshot["form"].get("title") or ""
    emailed, note = (await _email(request, x, key, to, me)) if to else (False, "")
    await _audit(db, me, request, "rfi_link.create", x, f"{meta['ref']} for {title[:120]}, {body.days} days"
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
    from api.core.broad_exception import readable
    if _draft_hidden(x, me) or x.id not in await readable(db, me, [x]):
        raise HTTPException(404)
    return x


@router.get("/api/v1/vulns/{vuln_id}/rfi-links")
async def list_links(vuln_id: uuid.UUID, me: User = Depends(require("vulns.view")), db: AsyncSession = Depends(get_session)):
    from api.routes.vulns import get_vuln
    await get_vuln(vuln_id=vuln_id, current_user=me, db=db, tag=None, _sla=None)
    rows = (await db.execute(select(RfiLink).where(RfiLink.vuln_id == str(vuln_id)).order_by(RfiLink.created_at.desc()).limit(100))).scalars().all()
    from api.auth.role_grants import can
    from api.core.broad_exception import readable
    ok = await readable(db, me, rows)
    return {"links": [{**_row(x), "mine": x.owner_id == str(me.id)} for x in rows if x.id in ok and not _draft_hidden(x, me)],
            "can_send": can(me, "vulns.update")}


_STATES = ("sent", "viewed", "submitted", "expired", "withdrawn")


@router.get("/api/v1/rfi-links")
async def all_links(me: User = Depends(require("vulns.view")), db: AsyncSession = Depends(get_session),
                    state_: str | None = Query(None, alias="state", pattern="^(open|" + "|".join(_STATES) + ")$"),
                    q: str | None = Query(None, max_length=120, pattern=r"^[^\x00-\x1f<>]*$"),
                    limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0, le=100000)):
    """Every request for information on the vulnerabilities this person can see (the same rule as a vulnerability's page)."""
    from sqlalchemy import or_

    from api.auth.device_scope import device_scope
    from api.auth.role_grants import can
    from api.models.device import Device
    from api.models.vuln import Finding, Vulnerability
    from api.routes.vulns import _PRIVATE_DOMAINS
    stmt = (select(RfiLink, Vulnerability.cve_id, Vulnerability.title).join(Vulnerability, Vulnerability.id == RfiLink.vuln_id)
            .order_by(RfiLink.created_at.desc()))
    access = await device_scope(me, db)
    if access is not None:
        seen = select(Finding.id).join(Device, Device.id == Finding.device_id).where(Finding.vuln_id == Vulnerability.id, access)
        stmt = stmt.where(or_(Vulnerability.domain.not_in(_PRIVATE_DOMAINS), seen.correlate(Vulnerability).exists()))
    rows = (await db.execute(stmt.limit(5000))).all()
    from api.core.broad_exception import readable
    ok = await readable(db, me, [x for x, _, _ in rows])
    needle = (q or "").strip().lower()
    out, counts = [], dict.fromkeys(_STATES, 0)
    for x, cve, title in rows:
        if x.id not in ok or _draft_hidden(x, me):
            continue
        r = {**_row(x), "vuln": " ".join(v for v in (cve, (title or "")[:200]) if v), "mine": x.owner_id == str(me.id)}
        counts[r["state"]] += 1
        if state_ and (r["state"] not in ("sent", "viewed") if state_ == "open" else r["state"] != state_):
            continue
        if needle and not any(needle in str(r.get(k) or "").lower() for k in ("ref", "recipient", "vuln", "created_by", "respondent")):
            continue
        out.append(r)
    return {"links": out[offset:offset + limit], "total": len(out), "counts": counts, "can_send": can(me, "vulns.update")}


class Resend(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email_to: str = Field("", max_length=254)   # empty: just show the link to copy


@router.post("/api/v1/rfi-links/{link_id}/resend")
async def resend(link_id: uuid.UUID, body: Resend, request: Request, me: User = Depends(require("vulns.update")),
                 db: AsyncSession = Depends(get_session)):
    """The same link again, while it is open: emailed to an address, and shown to copy. Audited either way."""
    from api.core import rfi_form
    x = await _mine(db, me, link_id)
    if state(x) not in ("sent", "viewed"):
        raise HTTPException(409, detail="Only a link that is still open can be sent again. Send a new one instead.")
    if not x.key_enc:
        raise HTTPException(409, detail="This link was made before links could be sent again. Send a new one instead.")
    to = body.email_to.strip()
    if to and not rfi_form.EMAIL.match(to):
        raise HTTPException(400, detail="That email address doesn't look right.")
    if to and (x.email_count or 0) >= MAX_EMAILS:
        raise HTTPException(409, detail=f"This link has been emailed {MAX_EMAILS} times. Copy it instead, or send a new one.")
    emailed, note = (await _email(request, x, x.key_enc, to, me)) if to else (False, "")
    ref = ((x.snapshot or {}).get("form") or {}).get("ref", "")
    await _audit(db, me, request, "rfi_link.resend", x, f"{ref} " + ("emailed again" if emailed else "link shown to copy"))
    await db.commit()
    return {**_row(x), "path": f"/rfi/respond#{x.key_enc}", "emailed": emailed, "note": note}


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
        "Content-Disposition": 'attachment; filename="broad-exception-response.pdf"', "Cache-Control": "no-store"})
