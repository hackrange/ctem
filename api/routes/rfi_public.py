"""The request-for-information form for anyone holding its link (no CTEM account).

The link is /rfi/respond#<key>. The page is a fixed shell with no data in it; its script reads the key from the
#fragment (browsers never send that to a server, so it stays out of logs and Referer headers) and sends it in the
X-RFI-Key header. Only the key's hash is stored, so the database alone can't open a form.

Answers are saved on the server as they are typed (field by field, so two people at once don't overwrite each other's
work) and the next person to open the link sees them. Submitting needs every question answered and an attestation
(name, job title, email, both statements agreed, the name typed again as a signature); the server adds the time, the
address and the browser, seals the whole response with an HMAC, and the link then shows only that it was answered.
An unknown, withdrawn or expired key all get the same 404. Each address is rate limited."""
from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.db import get_session
from api.models.rfi import RfiLink
from api.routes.rfi_links import aware, key_hash, now

router = APIRouter(include_in_schema=False)
log = logging.getLogger("open-ctem.rfi")
_KEY = Header(..., alias="X-RFI-Key", min_length=40, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
LIMITS = {"read": (120, 600), "save": (600, 600), "submit": (10, 3600), "code": (10, 3600)}   # (calls, seconds) per address


def _ip(request: Request) -> str:
    from api.core.security import _client_ip
    return _client_ip(request)


async def _limit(request: Request, kind: str) -> None:
    """Per-address limit; Redis down: allowed (the keys can't be guessed, this only curbs abuse)."""
    calls, window = LIMITS[kind]
    try:
        from api.core.ingest_inflight import _redis
        r = _redis()
        k = f"rl:rfi:{kind}:{_ip(request)}"
        n = await r.incr(k)
        if n == 1:
            await r.expire(k, window)
        await r.aclose()
    except Exception:
        return
    if n > calls:
        raise HTTPException(429, detail="Too many requests. Wait a few minutes and try again.")


async def _link(db: AsyncSession, key: str, lock: bool = False) -> RfiLink:
    q = select(RfiLink).where(RfiLink.key_hash == key_hash(key))
    x = (await db.execute(q.with_for_update() if lock else q)).scalar_one_or_none()
    if x is None or x.revoked_at or aware(x.expires_at) <= now():
        raise HTTPException(404, detail="This link isn't valid. It may have expired or been withdrawn; ask whoever sent it for a new one.")
    return x


@router.get("/rfi/respond", response_class=HTMLResponse)
async def page():
    from api.web.assets import static_url
    resp = HTMLResponse(_PAGE.format(css=static_url("css/rfi_respond.css"), js=static_url("js/rfi_respond.js")))
    resp.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'none';")
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# A fixed shell: no data and nothing from the request in it. The script fills it in.
_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><meta name="referrer" content="no-referrer"><title>Request for information</title>
<link rel="stylesheet" href="{css}"></head>
<body><div id="rfi" class="rfi" aria-live="polite"><p class="rfi-muted rfi-loading">Opening the form...</p></div>
<script src="{js}"></script></body></html>"""


@router.get("/api/v1/rfi/s/form")
async def form(request: Request, key: str = _KEY, db: AsyncSession = Depends(get_session)):
    """The form and everything saved so far; after it is submitted, only that it was answered, when and by whom."""
    await _limit(request, "read")
    x = await _link(db, key)
    f = (x.snapshot or {}).get("form") or {}
    if x.submitted_at:
        a = x.attestation or {}
        return {"state": "submitted", "ref": f.get("ref"), "title": f.get("title"), "org": f.get("org"), "app": f.get("app"),
                "accent": f.get("accent"), "submitted_at": aware(x.submitted_at).isoformat(), "by": a.get("full_name"), "seal": x.seal}
    x.views = (x.views or 0) + 1
    x.last_viewed_at = now()
    await db.commit()
    d = x.draft or {}
    from api.core.rfi_verify import available
    return {"state": "open", "form": f, "answers": d.get("answers") or {}, "edits": d.get("edits") or {}, "rev": x.draft_rev or 0,
            "expires_at": aware(x.expires_at).isoformat(), "statement": _statement(), "email_check": await available()}


def _statement() -> str:
    from api.core.rfi_form import STATEMENT
    return STATEMENT


class Save(BaseModel):
    model_config = ConfigDict(extra="forbid")
    editor: str = Field("", max_length=80, pattern=r"^[^\x00-\x1f<>]*$")
    changes: dict[str, str] = Field(default_factory=dict, max_length=100)


@router.patch("/api/v1/rfi/s/draft")
async def save(body: Save, request: Request, key: str = _KEY, db: AsyncSession = Depends(get_session)):
    """Saves only the fields that changed, merged into what is there; returns everything, so others' edits show up."""
    from api.core import rfi_form
    await _limit(request, "save")
    x = await _link(db, key, lock=True)
    if x.submitted_at:
        raise HTTPException(409, detail="This request was already answered.")
    f = (x.snapshot or {}).get("form") or {}
    try:
        changes = rfi_form.clean_changes(f, body.changes)
    except ValueError as e:
        raise HTTPException(400, detail=str(e)) from None
    d = dict(x.draft or {})
    answers, edits = dict(d.get("answers") or {}), dict(d.get("edits") or {})
    t = now().isoformat()
    for k, v in changes.items():
        if answers.get(k, "") != v:
            answers[k] = v
            edits[k] = {"by": body.editor.strip() or "Someone with the link", "at": t}
    if changes:
        x.draft = {"answers": answers, "edits": edits}
        x.draft_rev = (x.draft_rev or 0) + 1
        x.last_saved_at = now()
    await db.commit()
    return {"answers": answers, "edits": edits, "rev": x.draft_rev, "saved_at": t}


class Attest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: str = Field(max_length=120)
    job_title: str = Field(max_length=120)
    team: str = Field("", max_length=120)
    email: str = Field(max_length=254)
    signature: str = Field(max_length=120)
    agree_accurate: bool
    agree_authorized: bool
    code: str = Field("", max_length=12)


class Code(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(max_length=254)


@router.post("/api/v1/rfi/s/code")
async def code(body: Code, request: Request, key: str = _KEY, db: AsyncSession = Depends(get_session)):
    """Emails a 6-digit code to the address being attested with."""
    from api.core import rfi_form, rfi_verify
    await _limit(request, "code")
    x = await _link(db, key, lock=True)
    if x.submitted_at:
        raise HTTPException(409, detail="This request was already answered.")
    if not await rfi_verify.available():
        raise HTTPException(409, detail="Email isn't set up here, so no code is needed.")
    email = body.email.strip()
    if not rfi_form.EMAIL.match(email):
        raise HTTPException(400, detail="Enter a valid email address.")
    try:
        await rfi_verify.send_code(x, email, (x.snapshot or {}).get("form") or {})
    except ValueError as e:
        await db.commit()   # a send that counted stays counted
        raise HTTPException(400, detail=str(e)) from None
    await db.commit()
    return {"sent": True, "minutes": rfi_verify.CODE_MINUTES}


class Submit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    editor: str = Field("", max_length=80, pattern=r"^[^\x00-\x1f<>]*$")
    changes: dict[str, str] = Field(default_factory=dict, max_length=100)
    attestation: Attest


@router.post("/api/v1/rfi/s/submit")
async def submit(body: Submit, request: Request, key: str = _KEY, db: AsyncSession = Depends(get_session)):
    """Locks the response: the saved answers plus any last changes, every question answered, and the attestation."""
    from api.core import rfi_form
    await _limit(request, "submit")
    x = await _link(db, key, lock=True)
    if x.submitted_at:
        raise HTTPException(409, detail="This request was already answered.")
    f = (x.snapshot or {}).get("form") or {}
    try:
        answers = {**((x.draft or {}).get("answers") or {}), **rfi_form.clean_changes(f, body.changes)}
        attest = rfi_form.clean_attestation(body.attestation.model_dump())
    except ValueError as e:
        raise HTTPException(400, detail=str(e)) from None
    need = rfi_form.missing(f, answers)
    if need:
        raise HTTPException(400, detail={"message": "Some questions still need an answer.", "missing": need})
    from api.core import rfi_verify
    checked = await rfi_verify.available()
    if checked:
        try:
            rfi_verify.check_code(x, attest["email"], body.attestation.code)
        except ValueError as e:
            await db.commit()   # a wrong try counts
            raise HTTPException(400, detail={"message": str(e), "field": "code"}) from None
    t = now()
    attest |= {"email_verified": checked, "ip": _ip(request), "user_agent": (request.headers.get("user-agent") or "")[:300]}
    x.answers, x.attestation, x.submitted_at = answers, attest, t
    x.seal = rfi_form.seal(x.id, x.vuln_id, f, answers, attest, t)
    x.draft = {"answers": {}, "edits": {}}   # the submitted copy is the record; no second copy lying around
    from api.models.settings import AuditLog
    db.add(AuditLog(actor_username=f"rfi: {attest['full_name']}"[:255], action="rfi_link.submit", resource_type="rfi_link",
                    resource_id=x.id, detail=f"{f.get('ref')} answered and attested ({'email confirmed' if checked else 'email not confirmed'})",
                    ip_address=attest["ip"]))
    await db.commit()
    log.info("rfi %s answered", x.id)
    await _tell(db, x, f, attest)
    return {"state": "submitted", "ref": f.get("ref"), "submitted_at": t.isoformat(), "by": attest["full_name"], "seal": x.seal}


async def _tell(db: AsyncSession, x: RfiLink, f: dict, attest: dict) -> None:
    """An email to whoever sent the link, when email is set up. Best effort: the response is saved either way."""
    try:
        from api.core.email import configured, get_email_client
        from api.models.user import User
        if not x.created_by or not await configured():
            return
        u = await db.get(User, x.created_by)
        to = getattr(u, "email", None) if u else None
        if not to:
            return
        await get_email_client().send(to=to, subject=f"RFI answered: {f.get('ref')}",   # ref is CTEM's own (RFI-date-hex)
                                      body_text=f"{attest['full_name']} ({attest['job_title']}) answered {f.get('ref')} "
                                                f"about \"{str(f.get('title'))[:150]}\" and attested to it. Open the vulnerability in CTEM to read it.")
    except Exception:
        log.warning("rfi %s: couldn't send the answered email", x.id, exc_info=True)
