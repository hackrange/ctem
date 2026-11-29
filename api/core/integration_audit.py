"""Who added, changed, tested, synced or removed a connector: setting names only, never their values."""
from __future__ import annotations

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

_MAX_KEYS = 40


def changed_keys(old: dict | None, new: dict | None) -> list[str]:
    """Config settings added, changed or removed between two versions (names, sorted)."""
    old, new = old or {}, new or {}
    keys = sorted(str(k) for k in {*old, *new} if old.get(k) != new.get(k))
    return keys[:_MAX_KEYS] + (["..."] if len(keys) > _MAX_KEYS else [])


def label(cfg) -> str:
    vendor = getattr(cfg.vendor, "value", cfg.vendor)
    return f"{vendor} {str(cfg.name or '')[:128]!r}"


def record(db: AsyncSession, request: Request | None, user, action: str, cfg, detail: str = "") -> None:
    """Added to the caller's session, so the entry commits (or rolls back) with the change it describes."""
    from api.core.security import _client_ip
    from api.models.settings import AuditLog

    text = label(cfg) + (f": {detail}" if detail else "")
    db.add(AuditLog(actor_user_id=str(user.id), actor_username=user.username, action=action,
                    resource_type="integration", resource_id=str(cfg.id) if cfg.id else None, detail=text[:1000],
                    ip_address=_client_ip(request) if request is not None else None))
