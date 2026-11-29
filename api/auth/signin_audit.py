"""Sign-in trail: who signed in, failed, finished MFA or signed out, when and from where. Never a password or code.

A failed attempt names the account only when one matches; whatever was typed is never stored (people paste
passwords into the username box)."""
from __future__ import annotations

import logging

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

log = logging.getLogger("open-ctem.auth")

SUCCESS, FAILED, MFA_ENROLLED, SIGNOUT = "signin.success", "signin.failed", "signin.mfa_enrolled", "signin.signout"
FIRST_FACTOR_OK = "signin.password_ok"   # a password check with MFA still to come (the shipper installer's first step)
_UA_MAX = 200


def _agent(request: Request | None) -> str:
    raw = (request.headers.get("user-agent") if request is not None else "") or ""
    return "".join(ch for ch in raw if 32 <= ord(ch) < 127)[:_UA_MAX] or "none"


def note(db: AsyncSession, request: Request | None, action: str, user=None, detail: str = "") -> None:
    """Add the entry to db; it commits with whatever the caller commits next."""
    from api.core.security import _client_ip
    from api.models.settings import AuditLog

    db.add(AuditLog(actor_user_id=str(user.id) if user is not None else None,
                    actor_username=user.username if user is not None else None, action=action,
                    resource_type="user", resource_id=str(user.id) if user is not None else None,
                    detail=f"{detail}; agent: {_agent(request)}"[:1000],
                    ip_address=_client_ip(request) if request is not None else None))


async def record(db: AsyncSession, request: Request | None, action: str, user=None, detail: str = "") -> None:
    """note() and commit now: for refusals, where nothing else gets committed."""
    try:
        note(db, request, action, user, detail)
        await db.commit()
    except Exception:  # noqa: BLE001 -- the refusal stands either way; the log keeps the miss
        log.exception("sign-in audit entry not saved (%s)", action)
        await db.rollback()
