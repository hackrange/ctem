"""Broad Exception requests filled in inside CTEM (api/core/broad_exception.py), by people who may request exceptions
(IT users and anyone with exceptions.request; admin and cyber can too, though they usually create exceptions at once).

The request is made for one or more vulnerabilities the person can see, on the devices they can see that have it open
(or the ones they picked on a vulnerability's page). Only its owner edits and submits it; the answers save as they are
typed. Submitting needs every answer and an attestation; the person is signed in, so their account's email is the one
recorded. A submitted request is locked: nobody changes it afterwards, and the exceptions it asked for wait for admin
or cyber. Others who can see the vulnerability, and admin or cyber, can read it. The same 404 for "absent" and "not
yours"."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.middleware import get_current_user
from api.core.db import get_session
from api.models.rfi import RfiLink
from api.models.user import User
from api.routes.vuln_exceptions import _decider, _requester

router = APIRouter(tags=["exceptions"])
API = "/api/v1/exception-requests"
MAX_DRAFTS = 20   # unfinished requests per person


class NewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    vuln_ids: list[uuid.UUID] = Field(min_length=1, max_length=50)
    device_ids: list[uuid.UUID] | None = Field(None, max_length=500)   # only with one vulnerability: the devices picked


@router.post(API)
async def make(body: NewRequest, request: Request, me: User = Depends(_requester), db: AsyncSession = Depends(get_session)):
    from api.core import broad_exception as be
    from api.routes.rfi_links import _audit
    if body.device_ids is not None and len(body.vuln_ids) != 1:
        raise HTTPException(400, detail="Pick devices for one vulnerability at a time.")
    from sqlalchemy import func, select

    from api.core.broad_exception import now
    drafts = (await db.execute(select(func.count()).select_from(RfiLink).where(
        RfiLink.kind == "request", RfiLink.owner_id == str(me.id), RfiLink.submitted_at.is_(None),
        RfiLink.revoked_at.is_(None), RfiLink.expires_at > now()))).scalar_one()
    if drafts >= MAX_DRAFTS:
        raise HTTPException(409, detail=f"You have {MAX_DRAFTS} unfinished requests. Finish or discard some under Exceptions/RFI first.")
    x, _ = await be.build(db, me, body.vuln_ids, kind="request",
                          device_ids=[str(d) for d in body.device_ids] if body.device_ids is not None else None)
    if not any((x.device_map or {}).values()):
        raise HTTPException(409, detail="None of these vulnerabilities is open on an asset you can see, so there's nothing to except.")
    await _audit(db, me, request, "rfi_link.create", x, f"{x.snapshot['form']['ref']} Broad Exception request for {len(x.vuln_ids)} vulnerabilit"
                 + ("y" if len(x.vuln_ids) == 1 else "ies"))
    await db.commit()
    return {"id": x.id, "ref": x.snapshot["form"]["ref"], "url": f"/exceptions/requests/{x.id}"}


async def _get(db: AsyncSession, me: User, req_id: uuid.UUID, edit: bool = False) -> RfiLink:
    """The request if this person may read it (owner, admin or cyber, or someone who can see its vulnerability);
    to edit, only its owner and only while it is open. The same 404 otherwise."""
    from api.core.broad_exception import aware, now
    from api.routes.vulns import get_vuln
    x = await db.get(RfiLink, str(req_id))
    if x is None or x.kind != "request":
        raise HTTPException(404)
    mine = x.owner_id == str(me.id)
    if not mine and not _decider(me):
        if not x.submitted_at:   # someone's unfinished request is theirs (and admin's or cyber's) until it is submitted
            raise HTTPException(404)
        for vid in x.vuln_ids or [x.vuln_id]:
            await get_vuln(vuln_id=uuid.UUID(vid), current_user=me, db=db, tag=None, _sla=None)
        from api.core.broad_exception import readable
        if x.id not in await readable(db, me, [x]):
            raise HTTPException(404)
    if edit:
        if not mine:
            raise HTTPException(404)
        if x.submitted_at:
            raise HTTPException(409, detail="This request was already submitted and attested, so it can't be changed. You can ask to revoke the exception instead.")
        if x.revoked_at or aware(x.expires_at) <= now():
            raise HTTPException(409, detail="This request was discarded or has run out of time. Start a new one.")
    return x


def _state(x: RfiLink) -> str:
    from api.routes.rfi_links import state
    return state(x)


@router.get(f"{API}/{{req_id}}")
async def read(req_id: uuid.UUID, me: User = Depends(_requester), db: AsyncSession = Depends(get_session)):
    """The form in the same shape the link form uses, plus who is signed in and whether they may edit it."""
    from api.core.broad_exception import aware
    from api.core.rfi_form import STATEMENT
    x = await _get(db, me, req_id)
    f = (x.snapshot or {}).get("form") or {}
    st = _state(x)
    d = x.draft or {}
    editable = x.owner_id == str(me.id) and st in ("sent", "viewed")
    return {"state": "submitted" if x.submitted_at else "open" if editable else "closed", "status": st, "form": f,
            "answers": x.answers if x.submitted_at else d.get("answers") or {}, "edits": d.get("edits") or {},
            "rev": x.draft_rev or 0, "expires_at": aware(x.expires_at).isoformat(), "statement": STATEMENT, "email_check": False,
            "editable": editable, "signed_in": {"name": me.display_name or me.username, "email": me.email or ""},
            "ref": f.get("ref"), "title": f.get("title"), "submitted_at": aware(x.submitted_at).isoformat() if x.submitted_at else None,
            "by": (x.attestation or {}).get("full_name"), "seal": x.seal, "exceptions": len(x.exception_ids or []),
            "owner": x.created_by_name}


class Save(BaseModel):
    model_config = ConfigDict(extra="forbid")
    editor: str = Field("", max_length=80, pattern=r"^[^\x00-\x1f<>]*$")
    changes: dict[str, str] = Field(default_factory=dict, max_length=100)


@router.patch(f"{API}/{{req_id}}/draft")
async def save(req_id: uuid.UUID, body: Save, me: User = Depends(_requester), db: AsyncSession = Depends(get_session)):
    from api.core import broad_exception as be
    x = await _get(db, me, req_id, edit=True)
    try:
        out = be.save(x, me.display_name or me.username, body.changes)
    except ValueError as e:
        raise HTTPException(400, detail=str(e)) from None
    await db.commit()
    return out


class Attest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: str = Field(max_length=120)
    job_title: str = Field(max_length=120)
    team: str = Field("", max_length=120)
    email: str = Field("", max_length=254)
    signature: str = Field(max_length=120)
    agree_accurate: bool
    agree_authorized: bool
    code: str = Field("", max_length=12)


class Submit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    editor: str = Field("", max_length=80, pattern=r"^[^\x00-\x1f<>]*$")
    changes: dict[str, str] = Field(default_factory=dict, max_length=100)
    attestation: Attest


@router.post(f"{API}/{{req_id}}/submit")
async def submit(req_id: uuid.UUID, body: Submit, request: Request, me: User = Depends(_requester),
                 db: AsyncSession = Depends(get_session)):
    from api.core import broad_exception as be
    from api.core.security import _client_ip
    x = await _get(db, me, req_id, edit=True)
    a = body.attestation.model_dump()
    a.pop("code", None)
    if me.email:   # signed in: the account's own address is the one on record
        a["email"] = me.email
    try:
        out = await be.submit(db, x, me.display_name or me.username, body.changes, a, ip=_client_ip(request),
                              user_agent=request.headers.get("user-agent") or "", email_verified="signed_in",
                              actor=me.username, requested_by=me.username, requested_by_id=str(me.id))
    except ValueError as e:
        raise HTTPException(400, detail=str(e)) from None
    if "missing" in out:
        raise HTTPException(400, detail={"message": "Some questions still need an answer.", "missing": out["missing"]})
    await db.commit()
    return out


@router.post(f"{API}/{{req_id}}/discard")
async def discard(req_id: uuid.UUID, request: Request, me: User = Depends(_requester), db: AsyncSession = Depends(get_session)):
    """Throws away an unfinished request (it stays listed as withdrawn)."""
    from api.core.broad_exception import now
    from api.routes.rfi_links import _audit
    x = await _get(db, me, req_id, edit=True)
    x.revoked_at, x.revoked_by = now(), me.username
    await _audit(db, me, request, "rfi_link.withdraw", x, f"{(x.snapshot or {}).get('form', {}).get('ref', '')} discarded by its owner")
    await db.commit()
    return {"ok": True}


@router.get("/exceptions/requests/{req_id}", response_class=HTMLResponse, include_in_schema=False)
async def page(req_id: uuid.UUID, me: User = Depends(get_current_user)):
    """The same modern form as the link, for someone signed in (the script reads the id from the page)."""
    from api.core.page_access import can_access_page
    from api.routes.rfi_public import shell
    if not can_access_page("/exceptions", me):
        raise HTTPException(404)
    return shell(request_id=str(req_id))
