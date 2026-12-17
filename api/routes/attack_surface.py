"""External Attack Surface API (api/core/attack_surface.py). Reading needs cloud.view (the estate's internet-facing
surface); adding or removing ranges and deciding on shared addresses needs cloud.surface (admins), audited."""
from __future__ import annotations

import re
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core import attack_surface as surf
from api.core.csv_export import csv_paged_response
from api.core.db import get_session
from api.core.encryption import search_hash
from api.models.attack_surface import EgressDecision, SurfaceRange
from api.models.settings import AuditLog
from api.models.user import User

router = APIRouter(prefix="/api/v1/attack-surface", tags=["attack-surface"])
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_HASH = re.compile(r"^[0-9a-f]{64}$")
_SOURCE = Query(None, pattern="^(cloud|range|office|fortigate|site|not_ours|open|nodezero)$")
_TAG = Query(None, pattern="^(CS|ZS|FG|AWS|AZ|OCI|GCP|Added|Web site)$")
_LINK = Query(None, pattern="^(Cellular|Satellite|Wired|Unknown)$")


class RangesBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(..., min_length=1, max_length=200_000)   # one per line, or a firewall export


class DecisionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ours: bool | None   # None: undo the decision (back to counted as an office)


def _audit(db: AsyncSession, u: User, action: str, rid: str, detail: str) -> None:
    db.add(AuditLog(actor_user_id=str(u.id), actor_username=u.username, action=action,
                    resource_type="attack_surface", resource_id=rid[:64], detail=detail[:300]))


def _filter(items: list[dict], show: str | None, q: str | None, tag: str | None = None, only: bool = False,
            link: str | None = None) -> list[dict]:
    if show == "not_ours":
        items = [i for i in items if not i["ours"]]
    else:
        items = [i for i in items if i["ours"]]
        if show == "open":
            items = [i for i in items if i["internet_ports"] or i["admin_access"] or i.get("outside") or i.get("shodan_ports") or i.get("site_ports")]
        elif show == "nodezero":   # exposed, and NodeZero's inventory hasn't picked it up (api/core/nodezero_seen.py)
            items = [i for i in items if i.get("nodezero") == "missing"]
        elif show == "site":   # every address a web site answers on, its own row or one another source has
            items = [i for i in items if i.get("sites")]
        elif show:
            items = [i for i in items if i["source"] == show]
    if tag:
        items = [i for i in items if (i["tags"] == [tag] if only else tag in i["tags"])]
    if link:
        items = [i for i in items if (i.get("link") or "Unknown") == link]
    if q:
        needle = q.strip().lower()
        items = [i for i in items if any(needle in str(i.get(k) or "").lower()
                                         for k in ("address", "hostname", "name", "provider", "account", "region", "owner", "netname", "isp", "sites"))]
    return items


@router.get("")
async def surface_list(u: User = Depends(require("cloud.view")), db: AsyncSession = Depends(get_session),
                       show: str | None = _SOURCE, q: str | None = Query(None, max_length=128),
                       tag: str | None = _TAG, only: bool = False, link: str | None = _LINK,
                       limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0, le=1_000_000)):
    from api.auth.role_grants import can
    from api.core import fortigate
    items = await surf.build(db)
    rows = _filter(items, show, q, tag, only, link)
    return {"summary": {**surf.summary(items), **await fortigate.counts(db)}, "items": rows[offset:offset + limit], "total": len(rows),
            "limit": limit, "offset": offset, "can_manage": can(u, "cloud.surface")}


@router.get("/export")
async def surface_export(_: User = Depends(require("cloud.view")), db: AsyncSession = Depends(get_session),
                         show: str | None = _SOURCE, q: str | None = Query(None, max_length=128),
                         tag: str | None = _TAG, only: bool = False, link: str | None = _LINK):
    rows = _filter(await surf.build(db), show, q, tag, only, link)
    header = ["Address", "Hostname", "Source", "Name", "Provider", "Account", "Region", "Kind", "Open to the internet",
              "People", "Devices", "Ours", "ISP", "ASN", "Link type", "Registered to", "Network name", "Block", "Country", "Last seen (GMT)", "Sources",
              "Admin access on it",
              "Answered the outside check", "Outside check (GMT)", "Shodan open ports", "Shodan CVEs", "Shodan checked (GMT)", "In NodeZero",
              "Web sites", "Web scanner open ports", "Behind a CDN"]

    async def fetch(offset: int, limit: int) -> list[list]:
        return [[i["address"], i["hostname"], i["source"], i["name"], i["provider"], i["account"], i["region"], i["kind"],
                 " ".join(i["internet_ports"]), i["people"], i["devices"], i["ours"], i["isp"], (f"AS{i['asn']}" if i.get("asn") else None), i["link"], i["owner"], i["netname"], i["block"],
                 i["country"], i["seen"], " ".join(i["tags"]), " ".join(i["admin_access"]),
                 " ".join(i["outside"]), i["outside_at"], " ".join(i["shodan_ports"]), " ".join(i["shodan_vulns"]), i["shodan_at"],
                 "Missing" if i.get("nodezero") == "missing" else "", " ".join(i.get("sites") or []),
                 " ".join(i.get("site_ports") or []), "Yes" if i.get("cdn") else ""] for i in rows[offset:offset + limit]]

    return await csv_paged_response("attack-surface", header, fetch)


_HELD = Query("all", pattern="^(all|past|current)$")


def _when(at: str | None):
    """A moment to look up: ISO 8601, with or without a zone (no zone: UTC); 400 when it isn't one."""
    if not at:
        return None
    from datetime import datetime, timezone
    try:
        t = datetime.fromisoformat(at.strip().replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(400, "Give the time as a date and time, such as 2026-12-01T23:00") from None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


@router.get("/history")
async def surface_history_list(_: User = Depends(require("cloud.view")), db: AsyncSession = Depends(get_session),
                               q: str | None = Query(None, max_length=128), at: str | None = Query(None, max_length=40),
                               held: str = _HELD, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0, le=1_000_000)):
    """Who held each of our public addresses, and when: one row per period, for attribution after an address moves on."""
    from api.core import surface_history
    rows = await surface_history.periods(db, q, _when(at), held)
    return {"items": rows[offset:offset + limit], "total": len(rows), "limit": limit, "offset": offset}


@router.get("/history/export")
async def surface_history_export(_: User = Depends(require("cloud.view")), db: AsyncSession = Depends(get_session),
                                 q: str | None = Query(None, max_length=128), at: str | None = Query(None, max_length=40),
                                 held: str = _HELD):
    from api.core import surface_history
    rows = await surface_history.periods(db, q, _when(at), held)
    header = ["Address", "Source", "Held by", "Assigned from (GMT)", "Assigned to (GMT)", "Still ours", "Last seen ours (GMT)", "Hostname",
              "Provider", "Account", "Region", "ISP", "ASN", "Link type", "Registered to", "Network name", "Block", "Country", "People", "Devices", "Sources"]

    async def fetch(offset: int, limit: int) -> list[list]:
        return [[r["address"], r["source"], r["name"], r["assigned_from"], r["assigned_to"], r["current"], r["last_seen"], r["hostname"],
                 r["provider"], r["account"], r["region"], r["isp"], (f"AS{r['asn']}" if r.get("asn") else None), r["link"], r["owner"],
                 r["netname"], r["block"], r["country"], r["people"], r["devices"], " ".join(r["tags"] or [])] for r in rows[offset:offset + limit]]

    return await csv_paged_response("ip-assignment-history", header, fetch)


@router.post("/ranges")
async def add_ranges(body: RangesBody, u: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    found, problems = surf.parse_paste(body.text)
    have = (await db.execute(select(func.count()).select_from(SurfaceRange))).scalar_one()
    known = set((await db.execute(select(SurfaceRange.cidr_hash))).scalars())
    added = 0
    for cidr, label in found:
        h = search_hash(cidr)
        if h in known:
            continue
        if have + added >= surf.MAX_RANGES:
            problems.append(f"stopped at {surf.MAX_RANGES} ranges")
            break
        db.add(SurfaceRange(cidr=cidr, cidr_hash=h, label=label, added_by=u.username[:128]))
        known.add(h)
        added += 1
    if added:
        _audit(db, u, "attack_surface.ranges_added", "ranges", f"{added} range(s) added")
    await db.commit()
    return {"added": added, "already_listed": len(found) - added, "problems": problems[:50]}


@router.delete("/ranges/{range_id}")
async def remove_range(range_id: str, u: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    if not _UUID.match(range_id):
        raise HTTPException(404, detail="Not found")
    row = await db.get(SurfaceRange, range_id)
    if row is None:
        raise HTTPException(404, detail="Not found")
    _audit(db, u, "attack_surface.range_removed", range_id, f"removed {row.cidr}")
    await db.delete(row)
    await db.commit()
    return {"removed": True}


@router.put("/egress/{ip_hash}")
async def decide_egress(ip_hash: str, body: DecisionBody, u: User = Depends(require("cloud.surface")),
                        db: AsyncSession = Depends(get_session)):
    """Mark a shared address ours or not ours; only an address the list shows (3 or more people) can be decided."""
    if not _HASH.match(ip_hash) or not any(i["ref"] == ip_hash for i in await surf.build(db) if i["source"] == "office"):
        raise HTTPException(404, detail="Not found")
    row = (await db.execute(select(EgressDecision).where(EgressDecision.ip_hash == ip_hash))).scalar_one_or_none()
    if body.ours is None:
        if row is not None:
            await db.delete(row)
    elif row is None:
        db.add(EgressDecision(ip_hash=ip_hash, ours=body.ours, decided_by=u.username[:128]))
    else:
        row.ours, row.decided_by = body.ours, u.username[:128]
    _audit(db, u, "attack_surface.egress_decided", ip_hash[:16],
           {True: "marked ours", False: "marked not ours", None: "decision undone"}[body.ours])
    await db.commit()
    return {"ours": True if body.ours is None else body.ours}



class OutsideCheckBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool
    tcp: str = Field("", max_length=600)
    udp: str = Field("", max_length=200)


@router.get("/outside-check")
async def outside_check_get(_: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    from api.core import outside_check as oc
    cfg = await oc.settings(db)
    return {**cfg, "tcp": ",".join(map(str, cfg["tcp"])), "udp": ",".join(map(str, cfg["udp"]))}


@router.put("/outside-check")
async def outside_check_put(body: OutsideCheckBody, u: User = Depends(require("cloud.surface")),
                            db: AsyncSession = Depends(get_session)):
    from api.core import outside_check as oc
    try:
        tcp = oc.parse_ports(body.tcp)
        udp = oc.parse_ports(body.udp, set(oc.UDP_PROBES))
    except ValueError as e:
        raise HTTPException(400, str(e)[:200]) from None
    if body.enabled and not (tcp or udp):
        raise HTTPException(400, "Pick at least one TCP or UDP port")
    await oc.save(db, body.enabled, tcp, udp)
    _audit(db, u, "attack_surface.outside_check", "settings",
           f"{'on' if body.enabled else 'off'}; tcp {','.join(map(str, tcp)) or 'none'}; udp {','.join(map(str, udp)) or 'none'}")
    await db.commit()
    return {"ok": True}


@router.post("/outside-check/run", status_code=202)
async def outside_check_run(u: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    """Queue one check now. At most once every 15 minutes, so a double click can't start two."""
    from datetime import datetime, timedelta, timezone

    from api.models.settings import AppSetting
    key = "outside_check_queued"
    row = (await db.execute(select(AppSetting).where(AppSetting.key == key))).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if row and row.value:
        try:
            if now - datetime.fromisoformat(row.value) < timedelta(minutes=15):
                raise HTTPException(429, "A check was started in the last 15 minutes")
        except ValueError:
            pass
    if row is None:
        db.add(AppSetting(key=key, value=now.isoformat(), is_sensitive=False))
    else:
        row.value = now.isoformat()
    _audit(db, u, "attack_surface.outside_check_run", "run", "outside check started by hand")
    await db.commit()
    from api.core.tasks_surface import outside_check
    outside_check.delay(True)
    return {"queued": True}



class NodeZeroBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool
    every: Literal[0, 6, 12, 24] = 0
    hour: int = Field(5, ge=0, le=23)
    unknown_stale: bool = False
    inventory: bool = False
    groups: list[Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")]] = Field(default_factory=list, max_length=100)


class NodeZeroApply(BaseModel):
    model_config = ConfigDict(extra="forbid")
    remove: list[Annotated[str, StringConstraints(max_length=49, pattern=r"^[0-9a-fA-F:./]+$")]] = Field(default_factory=list, max_length=5000)


def _nz_timer(body) -> str:
    return f"timer every {body.every}h from {body.hour:02d}:00 UTC" if body.enabled and body.every else "timer off (run by hand)"


def _nz_error(e: Exception) -> HTTPException:
    from api.core.nodezero_sync import SyncError, _why
    if isinstance(e, SyncError):
        return HTTPException(400, str(e)[:200])
    import logging
    logging.getLogger(__name__).warning("NodeZero scope sync failed: %s", type(e).__name__)
    return HTTPException(502, _why(e) + "; nothing more was changed")


@router.get("/nodezero")
async def nodezero_get(_: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    """NodeZero settings: offered only while the Horizon3 integration is on."""
    from api.core import nodezero_cleanup as cl
    from api.core import nodezero_sync as nz
    if not await nz.available(db):
        return {"available": False}
    listed, listed_error = None, None
    try:
        listed = await cl.listing(db)
    except Exception as e:   # the saved settings still load, so a form is never shown blank and saved over them
        listed_error = _nz_error(e).detail
    return {"available": True, "settings": await cl.settings(db), "groups": listed, "groups_error": listed_error,
            "last": await nz.last(db),
            "managed": {**await nz.managed_settings(db), "names": nz.SOURCES}, "managed_last": await nz.managed_last(db)}


@router.put("/nodezero")
async def nodezero_put(body: NodeZeroBody, u: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    """The cleanup's settings: on or off, its timer, and whether addresses CTEM has never known count as stale."""
    from api.core import nodezero_cleanup as cl
    from api.core import nodezero_sync as nz
    if not await nz.available(db):
        raise HTTPException(404)
    try:
        names = {g["uuid"]: g["name"] for g in await cl.listing(db)}
    except Exception as e:
        raise _nz_error(e) from None
    if any(g not in names for g in body.groups):
        raise HTTPException(400, "One of those asset groups isn't in NodeZero")
    await cl.save(db, body.enabled, body.every, body.hour, body.unknown_stale, body.groups, body.inventory)
    _audit(db, u, "attack_surface.nodezero_settings", "nodezero",
           (f"NodeZero cleanup {'on' if body.enabled else 'off'}; groups {', '.join(names[g] for g in body.groups) or 'none'}; "
            f"inventory {'on' if body.inventory else 'off'}; never-known counts as stale {'on' if body.unknown_stale else 'off'}; {_nz_timer(body)}")[:300])
    await db.commit()
    return {"ok": True}


class NodeZeroManaged(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool
    sources: list[Literal["fortigate", "cloud", "range", "office", "site"]] = Field(default_factory=list, max_length=5)
    every: Literal[0, 6, 12, 24] = 0
    hour: int = Field(5, ge=0, le=23)
    discovery_hour: int | None = Field(None, ge=0, le=23, strict=True)   # NodeZero's daily discovery of each group; None leaves it as it is


@router.put("/nodezero/groups")
async def nodezero_groups_put(body: NodeZeroManaged, u: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    """CTEM's own NodeZero groups, one per source: which sources, and the timer that keeps them current."""
    from api.core import nodezero_sync as nz
    if not await nz.available(db):
        raise HTTPException(404)
    if body.enabled and not body.sources:
        raise HTTPException(400, "Pick at least one source")
    await nz.save_managed(db, body.enabled, list(body.sources), body.every, body.hour, body.discovery_hour)
    disc = "left as set in NodeZero" if body.discovery_hour is None else f"daily {body.discovery_hour:02d}:00 UTC"
    _audit(db, u, "attack_surface.nodezero_groups_settings", "ctem-groups",
           f"CTEM NodeZero groups {'on' if body.enabled else 'off'}; sources {', '.join(body.sources) or 'none'}; {_nz_timer(body)}; discovery {disc}")
    await db.commit()
    return {"ok": True}


@router.get("/nodezero/groups/preview")
async def nodezero_groups_preview(_: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    from api.core import nodezero_sync as nz
    if not await nz.available(db):
        raise HTTPException(404)
    s = await nz.managed_settings(db)
    if not (s["enabled"] and s["sources"]):
        raise HTTPException(400, "Turn on CTEM's NodeZero groups and pick at least one source first")
    try:
        return await nz.managed_plan(db)
    except Exception as e:
        raise _nz_error(e) from None


@router.post("/nodezero/groups/sync", status_code=202)
async def nodezero_groups_sync(u: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    """Queue the sync (it can run past the proxy's timeout): create any missing CTEM group, set each to its source's
    current addresses and authorize ours. One at a time; the page follows /nodezero/groups/last. Audited when it runs."""
    from api.core import nodezero_sync as nz
    if not await nz.available(db):
        raise HTTPException(404)
    from api.core import nodezero_queue
    if not await nodezero_queue.queue_managed(db):
        raise HTTPException(429, "A sync is already running")
    await db.commit()
    from api.core.tasks_surface import nodezero_groups_now
    nodezero_groups_now.delay(u.username, str(u.id))
    return {"queued": True}


@router.get("/nodezero/groups/last")
async def nodezero_groups_last(_: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    """The last group sync and whether one is queued: what the page polls, without asking NodeZero anything."""
    from api.core import nodezero_queue
    from api.core import nodezero_sync as nz
    return {"last": await nz.managed_last(db), "running": await nodezero_queue.managed_running(db)}


@router.get("/nodezero/preview")
async def nodezero_preview(_: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    """What a cleanup would do, changing nothing: stale addresses, never-known ones, and current ones to authorize."""
    from api.core import nodezero_cleanup as cl
    from api.core import nodezero_sync as nz
    if not await nz.available(db):
        raise HTTPException(404)
    try:
        return await cl.preview(db)
    except Exception as e:
        raise _nz_error(e) from None


@router.post("/nodezero/apply")
async def nodezero_apply(body: NodeZeroApply, u: User = Depends(require("cloud.surface")), db: AsyncSession = Depends(get_session)):
    """Remove stale addresses from NodeZero's scopes, deauthorize and delete them from its inventory (with any never-known
    ones ticked in `remove`), and authorize current ones. Audited."""
    from api.core import nodezero_cleanup as cl
    from api.core import nodezero_sync as nz
    if not await nz.available(db):
        raise HTTPException(404)
    try:
        out = await cl.apply(db, u.username, str(u.id), picks=body.remove)
    except Exception as e:
        await db.rollback()
        raise _nz_error(e) from None
    await db.commit()
    return out


_ROW_KEY = re.compile(r"^[a-z]{2,8}:[A-Za-z0-9:./-]{1,160}$")


@router.get("/rows/{key:path}/devices")
async def surface_row_devices(key: str, u: User = Depends(require("cloud.view")), db: AsyncSession = Depends(get_session)):
    """The devices behind one row's address: computer, who is signed in, private address, and (for people who may
    view identity data) their title and UPN. Only rows the list shows and devices the viewer may see; anything else,
    including a viewer without device access, is the same 404."""
    from api.auth.device_scope import device_scope
    from api.auth.role_grants import can
    from api.core import surface_devices
    from api.core.device_scope_exempt import in_scope
    from api.models.device import HIDDEN_BY_DEFAULT, Device
    if not _ROW_KEY.match(key) or not can(u, "devices.people"):
        raise HTTPException(404)
    item = next((i for i in await surf.build(db) if i["key"] == key and i["ours"]), None)
    if item is None:
        raise HTTPException(404)
    scope = await device_scope(u, db)
    where = [Device.device_type.not_in(HIDDEN_BY_DEFAULT), in_scope()] + ([scope] if scope is not None else [])
    return await surface_devices.devices(db, where, item, can(u, "identity.view"))
