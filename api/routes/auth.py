"""Sign-in: password, MFA, OIDC callback, logout. Signed-in self-service lives in api/routes/auth_profile.py."""
from __future__ import annotations

import logging
import re
import secrets
import time
from datetime import datetime, timezone
from typing import Annotated
from urllib.parse import parse_qs, urlsplit

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth import account_seal, local, oidc, sso_config
from api.auth import signin_audit as trail
from api.auth.return_to import SESSION_KEY as RETURN_KEY
from api.auth.return_to import safe_next
from api.auth.middleware import create_access_token
from api.core.accounts import ctem_account, find_login, same_name
from api.core.config import get_settings
from api.core.db import get_session
from api.core.encryption import decrypt, encrypt, search_hash
from api.models.user import User, UserRole
from api.core.branding_image import icon_version as _icon_version

router = APIRouter()
_templates = Jinja2Templates(directory="api/web/templates")
from api.web.assets import install as _install_assets
_install_assets(_templates)
log = logging.getLogger("open-ctem.auth")

_LOGIN_FAILED = "Sign-in failed. Check your credentials or contact your administrator."
# Failed sign-ins answer 200 because the LB eats 4xx bodies, form and all
_PENDING_TTL = 300          # seconds to finish the MFA step
_PW_FAIL_LIMIT = 10         # failed passwords before a cool-off
_PW_LOCK_SECONDS = 900
# Verifying against a throwaway hash keeps "no such user" as slow as "wrong password"
_DUMMY_HASH = local.hash_password(secrets.token_hex(16))


async def _render_login(request: Request, db: AsyncSession, *, error: str | None = None,
                        status: int = 200, totp_step: bool = False, enroll: dict | None = None,
                        notice: str | None = None, pw_change: bool = False) -> HTMLResponse:
    from api.core.security import CSP_STRICT_SCRIPT, generate_csrf_token
    from api.models.settings import AppSetting
    mode, cfg = await sso_config.effective(db)
    if "session_id" not in request.session:
        request.session["session_id"] = secrets.token_hex(16)
    rows = await db.execute(select(AppSetting).where(AppSetting.key.like("brand.%")))
    branding = {s.key.removeprefix("brand."): s.value for s in rows.scalars()}
    return _templates.TemplateResponse(request, "pages/login.html", {
        "request": request,
        "settings": get_settings(),
        "csrf_token": generate_csrf_token(request.session["session_id"]),
        "error": error,
        "notice": notice,
        "auth_mode": mode,
        "sso_label": cfg.button_label if cfg else None,
        "sso_ready": cfg is not None,
        "totp_step": totp_step,
        "pw_change": pw_change,
        "enroll": enroll,
        "app_title": branding.get("title", "open-ctem"),
        "accent_color": branding.get("accent_color", "#f5a623"),
        "logo_url": branding.get("login_logo_url") or branding.get("logo_url"),   # its own logo, else the menu's
        "org_name": branding.get("org_name"),
        "favicon_v": _icon_version(branding.get("favicon_url")),
    }, status_code=status, headers={"Content-Security-Policy": CSP_STRICT_SCRIPT})   # one same-origin file, no inline script


def _csrf_ok(request: Request, token: str | None) -> bool:
    from api.core.security import verify_csrf_token
    return bool(token) and verify_csrf_token(token, request.session.get("session_id", ""))


async def _stale_form(request: Request, db: AsyncSession):
    """Nothing in a stale sign-in form runs; a signed-in person (a double submit) goes on, anyone else signs in again."""
    if request.session.get("user_id") and request.session.get("access_token"):
        q = parse_qs(urlsplit(request.headers.get("referer") or "").query)   # safe_next keeps it on this site
        return RedirectResponse(safe_next((q.get("next") or [None])[0]) or "/", status_code=303)
    return await _render_login(request, db, error="That sign-in form expired. Please sign in again.")


def _remember_next(request: Request) -> None:
    nxt = safe_next(request.query_params.get("next"))
    if nxt:
        request.session[RETURN_KEY] = nxt


def _redirect_uri(request: Request, cfg) -> str:
    """Where the IdP sends people back. Built from PUBLIC_URL, never from a request's Host header alone."""
    from api.collector.installer import public_url
    if cfg.source == "environment" and get_settings().oidc_redirect_uri:
        return get_settings().oidc_redirect_uri
    base = public_url(request)
    if not base:
        raise HTTPException(503, detail="Set PUBLIC_URL before using single sign-on")
    return f"{base}/auth/callback"


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, db: AsyncSession = Depends(get_session)):
    _remember_next(request)
    mode, cfg = await sso_config.effective(db)
    if mode == "oidc_only" and cfg:
        try:
            return RedirectResponse(await oidc.start_flow(request, cfg, _redirect_uri(request, cfg)), status_code=302)
        except HTTPException as exc:
            return await _render_login(request, db, error=str(exc.detail))
    return await _render_login(request, db)


@router.get("/auth/sso")
async def sso_redirect(request: Request, db: AsyncSession = Depends(get_session)):
    _remember_next(request)
    mode, cfg = await sso_config.effective(db)
    if cfg is None or mode == "local_only":
        return RedirectResponse("/login", status_code=302)
    try:
        return RedirectResponse(await oidc.start_flow(request, cfg, _redirect_uri(request, cfg)), status_code=302)
    except HTTPException as exc:
        return await _render_login(request, db, error=str(exc.detail))


@router.get("/auth/callback")
async def oidc_callback(request: Request, code: str | None = None, state: str | None = None,
                        error: str | None = None, db: AsyncSession = Depends(get_session)):
    # Failures render the sign-in page with 200: the load balancer replaces 4xx bodies
    mode, cfg = await sso_config.effective(db)
    if cfg is None or mode == "local_only":
        return RedirectResponse("/login", status_code=302)
    if error or not code or not state:
        log.info("SSO callback without a code (IdP error %s)", (error or "none")[:40])
        return await _render_login(request, db, error="The identity provider didn't complete the sign-in.")
    try:
        user_info = await oidc.handle_callback(request, code, state, cfg, _redirect_uri(request, cfg))
    except HTTPException as exc:
        return await _render_login(request, db, error=str(exc.detail))
    user = await _upsert_oidc_user(user_info, db, cfg)
    if user is None:
        await trail.record(db, request, trail.FAILED, None, "single sign-on: account disabled, locked or changed outside CTEM")
        return await _render_login(request, db, error=_LOGIN_FAILED)
    if user.totp_enabled and user.totp_secret:   # an authenticator enrolled in CTEM is asked for after SSO too
        local.begin_mfa_step(request.session, str(user.id))
        request.session["pending_how"] = "single sign-on + MFA"
        return await _render_login(request, db, totp_step=True)
    return await _create_session(request, user, db, "single sign-on")


@router.post("/auth/login")
async def browser_login(
    request: Request,
    username: Annotated[str, Form(max_length=128)],
    password: Annotated[str, Form(max_length=1024)],
    csrf: Annotated[str | None, Form(alias="_csrf")] = None,
    db: AsyncSession = Depends(get_session),
):
    if not _csrf_ok(request, csrf):
        return await _stale_form(request, db)
    if (await sso_config.effective(db))[0] == "oidc_only":
        raise HTTPException(400, detail="Local auth is disabled")

    if await _pw_locked(username):
        local.verify_password(password, _DUMMY_HASH)
        await trail.record(db, request, trail.FAILED, await find_login(db, username, User.is_local == True),  # noqa: E712
                           "password: refused while locked out after repeated failures")
        return await _render_login(request, db, error=_LOGIN_FAILED)

    user = await find_login(db, username, User.is_local == True)  # noqa: E712
    ok = local.verify_password(password, user.password_hash if user and user.password_hash else _DUMMY_HASH)
    if not ok or user is None or not user.is_active or user.is_locked:
        if not ok:
            await _pw_fail(username)
        why = ("unknown account" if user is None else "wrong password" if not ok
               else "account disabled" if not user.is_active else "account locked")
        await trail.record(db, request, trail.FAILED, user, f"password: {why}")
        return await _render_login(request, db, error=_LOGIN_FAILED)
    await _pw_clear(username)
    if not await account_seal.intact(db, user):   # changed outside CTEM: refused before anything is written
        await trail.record(db, request, trail.FAILED, user, "password: account changed outside CTEM (seal broken)")
        return await _render_login(request, db, error=_LOGIN_FAILED)
    if user.password_change_required:   # an admin-set password: replaced first, and only while it's fresh
        from api.routes.auth_first_password import start
        return await start(request, db, user)
    return await _after_password(request, db, user)


async def _after_password(request: Request, db: AsyncSession, user: User):
    """The MFA step after a good password (or a first password just replaced), else the session."""
    request.session.pop("totp_enroll", None)   # an enrollment secret from an earlier attempt never carries over
    if user.totp_enabled or get_settings().mfa_required:
        local.begin_mfa_step(request.session, str(user.id))
        request.session["pending_how"] = "password + MFA"
        if user.totp_enabled and user.totp_secret:
            return await _render_login(request, db, totp_step=True)
        # MFA is mandatory and this account has none yet: enroll right here
        secret = local.generate_totp_secret()
        request.session["totp_enroll"] = {"uid": str(user.id), "secret": encrypt(secret)}   # bound to this account
        return await _render_login(request, db, totp_step=True, enroll=_enroll_view(secret, user.username))

    return await _create_session(request, user, db, "password")


@router.post("/auth/totp")
async def browser_totp(
    request: Request,
    totp_code: Annotated[str, Form(min_length=6, max_length=8)],
    csrf: Annotated[str | None, Form(alias="_csrf")] = None,
    db: AsyncSession = Depends(get_session),
):
    if not _csrf_ok(request, csrf):
        return await _stale_form(request, db)
    if request.session.get("pw_change"):   # the new password comes first; this step can't be skipped to
        request.session.clear()
        return await _render_login(request, db, error="Sign-in expired. Please start again.")
    uid = request.session.get("pending_user_id")
    started = int(request.session.get("pending_at", 0))
    if not uid or time.time() - started > _PENDING_TTL:
        request.session.pop("pending_user_id", None)
        return await _render_login(request, db, error="Sign-in expired. Please start again.")

    user = (await db.execute(select(User).where(User.id == uid))).scalar_one_or_none()
    roles = await account_seal.verified_roles(db, user) if user is not None else None
    if user is None or not user.is_active or user.is_locked or roles is None:
        await trail.record(db, request, trail.FAILED, user, "MFA: account disabled, locked or changed outside CTEM")
        return await _render_login(request, db, error=_LOGIN_FAILED)
    how = request.session.get("pending_how") if isinstance(request.session.get("pending_how"), str) else "MFA"
    if how != "single sign-on + MFA" and (await sso_config.effective(db))[0] == "oidc_only":
        # a password step passed before sign-in switched to single sign-on only: it can't be finished now
        request.session.clear()
        await trail.record(db, request, trail.FAILED, user, "MFA: password sign-in is off (single sign-on only)")
        return await _render_login(request, db, error="Sign-in expired. Please start again.")
    begun = request.session.get("pending_ms")
    if _predates_cutoff(user, begun if isinstance(begun, int) else started * 1000):
        # the password was changed or reset (or the account signed out everywhere) after this step began
        for k in ("pending_user_id", "pending_at", "pending_ms", "totp_enroll"):
            request.session.pop(k, None)
        await trail.record(db, request, trail.FAILED, user, "MFA: password changed or sessions ended after this sign-in began")
        return await _render_login(request, db, error="Sign-in expired. Please start again.")

    enroll = request.session.get("totp_enroll")
    enrolling = enroll.get("secret") if isinstance(enroll, dict) and enroll.get("uid") == str(user.id) else None
    if enroll is not None and (enrolling is None or user.totp_enabled):
        # issued for another account, in an old shape, or this account already has an authenticator: never enroll
        request.session.clear()
        await trail.record(db, request, trail.FAILED, user, "MFA: enrollment not issued for this account")
        return await _render_login(request, db, error=_LOGIN_FAILED)
    if enrolling:
        import pyotp
        secret = decrypt(enrolling)
        if not pyotp.TOTP(secret).verify(totp_code.strip(), valid_window=1):
            await trail.record(db, request, trail.FAILED, user, "MFA enrollment: code didn't match")
            return await _render_login(request, db, error="That code didn't match. Try the next one.",
                                       totp_step=True, enroll=_enroll_view(secret, user.username))
        local.set_totp(user, secret)   # sealed to this account
        user.totp_enabled = True
        await account_seal.reseal(db, user, roles)
        trail.note(db, request, trail.MFA_ENROLLED, user, "authenticator app enrolled at sign-in")
        return await _create_session(request, user, db, how)

    if not user.totp_secret:
        await trail.record(db, request, trail.FAILED, user, "MFA: no authenticator on the account")
        return await _render_login(request, db, error=_LOGIN_FAILED)
    try:
        await local.verify_totp(user.username, totp_code.strip(), user.totp_secret, str(user.id), user.totp_seal)
    except HTTPException as e:
        await trail.record(db, request, trail.FAILED, user, "MFA: code rejected")
        return await _render_login(request, db, error=str(e.detail), totp_step=True)
    return await _create_session(request, user, db, how)


def _predates_cutoff(user: User, begun_ms: int) -> bool:
    after = user.sessions_valid_after
    if after is None:
        return False
    after = after if after.tzinfo else after.replace(tzinfo=timezone.utc)
    return begun_ms < round(after.timestamp() * 1000)


def _enroll_view(secret: str, username: str) -> dict:
    return {"secret": secret, "qr_png": local.qr_png_b64(local.totp_provisioning_uri(secret, username))}


@router.get("/auth/logout", include_in_schema=False)
async def logout_link():
    """Signing out is a POST (the Sign out button), so a link or image on another site can't sign anyone out."""
    return RedirectResponse("/", status_code=303)


@router.post("/auth/logout")
async def logout(request: Request, db: AsyncSession = Depends(get_session)):
    from api.auth import sessions
    uid = request.session.get("user_id") if request.session.get("access_token") else None
    who = (await db.execute(select(User).where(User.id == uid))).scalar_one_or_none() if isinstance(uid, str) else None
    if who is not None:
        try:   # a replayed cookie of a session already ended is no sign-out to record
            await sessions.check(request, who, db)
        except HTTPException:
            who = None
    await sessions.end(request, db)   # ended on the server too, not just in this browser
    if who is not None:
        await trail.record(db, request, trail.SIGNOUT, who, "signed out")
    # what the browser and the installed app kept for this site goes too (the app keeps only static files)
    return RedirectResponse("/login", status_code=302, headers={"Clear-Site-Data": '"cache"'})


# ── Helpers ───────────────────────────────────────────────────────────────────

async def _create_session(request: Request, user: User, db: AsyncSession, how: str = "password"):
    """Every sign-in path ends here: password, MFA and SSO. Access is decided once, in one place."""
    roles = list((await db.execute(select(UserRole.role_name).where(UserRole.user_id == str(user.id)))).scalars())
    if user.password_change_required or not account_seal._check(user, roles):   # every way in ends here
        request.session.clear()
        await trail.record(db, request, trail.FAILED, user, f"{how}: password change pending or account changed outside CTEM")
        return await _render_login(request, db, error=_LOGIN_FAILED)
    nxt = safe_next(request.session.get(RETURN_KEY))
    # Fresh session on every login so nothing from before sign-in carries over
    request.session.clear()
    user.last_login = datetime.now(timezone.utc)
    if not sso_config.has_access(roles):
        trail.note(db, request, trail.FAILED, user, f"{how}: no role gives access to any page")
        await db.commit()
        log.info("sign-in by %s stopped at no-access", user.id)
        return await _render_login(request, db, notice=await sso_config.no_access_message(db))
    request.session["session_id"] = secrets.token_hex(16)
    request.session["access_token"] = create_access_token(str(user.id), user.username)
    request.session["user_id"] = str(user.id)
    request.session["signed_in_at"] = int(time.time())   # the hard limit on a session counts from here
    from api.auth import sessions
    sessions.started(request)
    trail.note(db, request, trail.SUCCESS, user, how)
    await db.commit()
    return RedirectResponse(nxt or "/", status_code=302)


# When Redis can't be reached the lockout still holds, counted in this process (bounded, so a spray of names can't
# grow it without limit). Each worker counts on its own, which is looser than Redis but never "no limit at all".
_LOCAL_FAILS: dict[str, tuple[int, float]] = {}
_LOCAL_MAX = 10_000


def _lock_name(username: str) -> str:
    """The key the lockout counts under: the account the name signs in to (find_login ignores case and spaces),
    so " admin" and "ADMIN " can't each get their own ten tries."""
    return username.strip().lower()


def _local_fail(name: str) -> None:
    now = time.time()
    count, since = _LOCAL_FAILS.pop(name, (0, now))   # re-added below, so the dict runs oldest-touched first
    if now - since > _PW_LOCK_SECONDS:
        count, since = 0, now
    if len(_LOCAL_FAILS) >= _LOCAL_MAX:   # full: drop an entry that isn't locked, so a spray can't flush a lock
        _LOCAL_FAILS.pop(next((k for k in _LOCAL_FAILS if not _local_locked(k)), next(iter(_LOCAL_FAILS))))
    _LOCAL_FAILS[name] = (count + 1, since)


def _local_locked(name: str) -> bool:
    count, since = _LOCAL_FAILS.get(name, (0, 0.0))
    return count >= _PW_FAIL_LIMIT and time.time() - since <= _PW_LOCK_SECONDS


async def _pw_locked(username: str) -> bool:
    name = _lock_name(username)
    if _local_locked(name):
        return True
    try:
        return bool(await local._redis().exists(f"pw_lock:{name}"))
    except Exception:
        log.warning("login lockout read from this process only (Redis down?)")
        return False


async def _pw_fail(username: str) -> None:
    name = _lock_name(username)
    try:
        r = local._redis()
        key = f"pw_fail:{name}"
        count = await r.incr(key)
        await r.expire(key, _PW_LOCK_SECONDS)
        if count >= _PW_FAIL_LIMIT:
            await r.set(f"pw_lock:{name}", "1", ex=_PW_LOCK_SECONDS)
    except Exception:
        log.warning("failed login counted in this process only (Redis down?)")
        _local_fail(name)


async def _pw_clear(username: str) -> None:
    name = _lock_name(username)
    _LOCAL_FAILS.pop(name, None)
    try:
        await local._redis().delete(f"pw_fail:{name}")
    except Exception:
        log.warning("could not clear failed-login counter (Redis down?)")


async def _upsert_oidc_user(info: dict, db: AsyncSession, cfg) -> User | None:
    """Find the SSO account by its stable subject within the configured issuer. Never attaches to an existing local
    or directory account, nor to one another IdP created (subjects are only unique per issuer). Accounts from before
    issuers were kept are bound to the configured issuer once, at start (sso_config.bind_unbound_subjects), never
    to whichever issuer a sign-in comes through."""
    sub, issuer = info["sub"], (cfg.issuer or "").rstrip("/")
    user = (await db.execute(select(User).where(User.oidc_sub == sub, User.oidc_issuer == issuer)
                             .limit(1))).scalar_one_or_none()
    if user is None:
        base = re.sub(r"[^A-Za-z0-9._@+-]", "", info.get("username") or "")[:100] or f"sso-{sub[:12]}"
        name = base
        while (await db.execute(select(User.id).where(same_name(name), ctem_account()))).first():
            name = f"{base}~{secrets.token_hex(3)}"  # someone else has that name; don't take over their account
        user = User(username=name, oidc_sub=sub, oidc_issuer=issuer, is_local=False, is_active=True, is_locked=False)
        db.add(user)
        await db.flush()
        db.add(UserRole(user_id=user.id, role_name=cfg.default_role))
        await account_seal.reseal(db, user, [cfg.default_role])
        log.info("new SSO account %s created with role %s", user.id, cfg.default_role)
    elif not await account_seal.intact(db, user):   # an SSO account changed outside CTEM signs nobody in
        return None
    if not user.is_active or user.is_locked:
        return None
    if info.get("email"):
        user.email = info["email"]
        user.email_hash = search_hash(info["email"])
    if info.get("display_name"):
        user.display_name = info["display_name"]
    await db.commit()
    return user
