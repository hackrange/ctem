"""External IP Addresses' web site list: sites an admin adds by name, and Shodan's names under a domain to pick from
(api/core/surface_websites.py). Changing it needs cloud.surface; every change and every Shodan lookup is audited."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core import surface_websites as sw
from api.core.db import get_session
from api.models.settings import AuditLog
from api.models.user import User

log = logging.getLogger("open-ctem.surface")
router = APIRouter(prefix="/api/v1/attack-surface/websites", tags=["attack-surface"])
_LAST: dict[str, datetime] = {}   # per person: one Shodan discovery a minute (each costs query credits)


class SitesBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(..., min_length=1, max_length=100_000)


class DomainBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str = Field(..., min_length=3, max_length=300)


def _audit(db: AsyncSession, u: User, action: str, rid: str, detail: str) -> None:
    db.add(AuditLog(actor_user_id=str(u.id), actor_username=u.username, action=action,
                    resource_type="attack_surface", resource_id=rid[:64], detail=detail[:300]))


@router.get("")
async def list_sites(_: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    return {"sites": await sw.listed(db), "max": sw.MAX_SITES}


@router.post("")
async def add_sites(body: SitesBody, u: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    names, bad = sw.parse(body.text)
    if not names:
        raise HTTPException(400, detail="No web site names found (addresses go in the ranges list)")
    added, already = await sw.add(db, names, u.username)
    if added:
        _audit(db, u, "attack_surface.websites_added", "websites", f"{added} web site(s) added: " + ", ".join(names[:10]))
    await db.commit()
    return {"added": added, "already_listed": already, "not_names": bad[:50]}


@router.delete("/{host}")
async def remove_site(host: str, u: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    name = sw.fqdn(host)
    if not name or not await sw.remove(db, name):
        raise HTTPException(404, detail="Not found")
    _audit(db, u, "attack_surface.website_removed", name, f"web site removed: {name}")
    await db.commit()
    return {"removed": name}


@router.post("/discover")
async def discover(body: DomainBody, u: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    """The names Shodan's DNS data has under one domain, to pick from; nothing is added here."""
    domain = sw.fqdn(body.domain)
    if not domain:
        raise HTTPException(400, detail="Enter a domain name such as example.com")
    now = datetime.now(timezone.utc)
    if _LAST.get(str(u.id)) and now - _LAST[str(u.id)] < timedelta(minutes=1):
        raise HTTPException(429, detail="One Shodan discovery a minute")
    _LAST[str(u.id)] = now
    try:
        found = await sw.discover(db, domain)
    except LookupError as e:
        raise HTTPException(400, detail=str(e))
    except PermissionError as e:
        raise HTTPException(502, detail=str(e))
    except Exception as e:   # noqa: BLE001 -- details to the log only
        log.warning("Shodan discovery failed: %s", type(e).__name__)
        raise HTTPException(502, detail="Shodan didn't answer; try again later")
    _audit(db, u, "attack_surface.websites_discovered", domain, f"Shodan discovery for {domain}: {len(found)} name(s)")
    await db.commit()
    return {"domain": domain, "found": found}
