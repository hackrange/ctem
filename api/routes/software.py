"""Software inventory: normalized titles with their version and asset counts, each title's versions and assets, and
the review decision (approved or unauthorized). Counts follow the viewer's access; deciding is for admins and cyber."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import false, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.device_scope import device_scope
from api.auth.rbac import require
from api.core.db import get_session
from api.core.software_ingest import STALE_DAYS
from api.models.device import Device
from api.models.settings import AuditLog
from api.models.software import SoftwareInstall, SoftwareTitle
from api.models.user import User
from api.auth.role_grants import can

router = APIRouter(prefix="/api/v1/software", tags=["software"])
STATUSES = ("unreviewed", "approved", "unauthorized")
_SORTS = {"title": SoftwareTitle.title, "vendor": SoftwareTitle.vendor, "status": SoftwareTitle.status}


def _live():
    return SoftwareInstall.last_seen >= datetime.now(timezone.utc) - timedelta(days=STALE_DAYS)


def _scoped(scope) -> list:
    return [] if scope is None else [SoftwareInstall.device_id.in_(select(Device.id).where(scope))]


async def _who(db, user: str | None) -> list:
    """With a person (a UPN, sAMAccountName or DOMAIN\\name): only the machines they use. Added to the viewer's scope."""
    if user is None or not user.strip():
        return []
    from api.core.person_devices import device_cond
    cond = await device_cond(db, user)
    return [SoftwareInstall.device_id.in_(select(Device.id).where(cond)) if cond is not None else false()]


_WHO = Query(None, max_length=200)


def _deciders(u: User) -> bool:
    return can(u, "software.manage")


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


@router.get("")
async def list_titles(u: User = Depends(require("devices.view")), db: AsyncSession = Depends(get_session),
                      q: str | None = Query(None, max_length=120), user: str | None = _WHO,
                      status: Literal["unreviewed", "approved", "unauthorized"] | None = None,
                      include_system: bool = False,
                      sort: str = Query("assets", max_length=16), order: Literal["asc", "desc"] = "desc",
                      limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=1_000_000)):
    scope = await device_scope(u, db)
    who = await _who(db, user)
    assets = func.count(func.distinct(SoftwareInstall.device_id)).label("assets")
    versions = func.count(func.distinct(SoftwareInstall.version)).label("versions")
    stmt = (select(SoftwareTitle, assets, versions).join(SoftwareInstall, SoftwareInstall.title_id == SoftwareTitle.id)
            .where(_live(), *_scoped(scope), *who).group_by(SoftwareTitle.id))
    if not include_system:
        stmt = stmt.where(SoftwareTitle.system == False)  # noqa: E712
    if status:
        stmt = stmt.where(SoftwareTitle.status == status)
    if q and q.strip():
        like = _like(q.strip())
        stmt = stmt.where(or_(SoftwareTitle.title.ilike(like, escape="\\"), SoftwareTitle.vendor.ilike(like, escape="\\")))
    total = (await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one()
    numeric = {"assets": assets, "versions": versions}
    col = numeric[sort] if sort in numeric else _SORTS.get(sort, assets)
    rows = (await db.execute(stmt.order_by(col.asc() if order == "asc" else col.desc(), SoftwareTitle.title)
                             .limit(limit).offset(offset))).all()
    counts = dict((await db.execute(select(SoftwareTitle.status, func.count(func.distinct(SoftwareTitle.id)))
                                    .join(SoftwareInstall, SoftwareInstall.title_id == SoftwareTitle.id)
                                    .where(_live(), *_scoped(scope), *who,
                                           *([] if include_system else [SoftwareTitle.system == False]))  # noqa: E712
                                    .group_by(SoftwareTitle.status))).all())
    return {"total": total, "scoped": scope is not None, "can_decide": _deciders(u), "user": (user or "").strip()[:200] or None,
            "counts": {s: counts.get(s, 0) for s in STATUSES},
            "titles": [_title(t) | {"assets": a, "versions": v} for t, a, v in rows]}


@router.get("/summary")
async def summary(u: User = Depends(require("devices.view")), db: AsyncSession = Depends(get_session)):
    """How many unauthorized titles are on the viewer's assets now (the navigation bubble). The same count as the
    page's Unauthorized filter: third-party titles, live installs, the viewer's own assets only."""
    scope = await device_scope(u, db)
    n = (await db.execute(select(func.count(func.distinct(SoftwareTitle.id)))
                          .join(SoftwareInstall, SoftwareInstall.title_id == SoftwareTitle.id)
                          .where(SoftwareTitle.status == "unauthorized", SoftwareTitle.system == False,  # noqa: E712
                                 _live(), *_scoped(scope)))).scalar_one()
    return {"unauthorized": n}


def _title(t: SoftwareTitle) -> dict:
    return {"id": str(t.id), "title": t.title, "vendor": t.vendor, "system": t.system, "status": t.status,
            "status_note": t.status_note, "decided_by": t.decided_by,
            "decided_at": t.decided_at.isoformat() if t.decided_at else None,
            "first_seen": t.first_seen.isoformat() if t.first_seen else None}


async def _get_title(db, title_id: uuid.UUID) -> SoftwareTitle:
    t = await db.get(SoftwareTitle, str(title_id))
    if t is None:
        raise HTTPException(404)
    return t


@router.get("/{title_id}")
async def title_detail(title_id: uuid.UUID, u: User = Depends(require("devices.view")),
                       db: AsyncSession = Depends(get_session), user: str | None = _WHO):
    """A title's versions, each with how many assets run it (the viewer's assets), and the names sources used."""
    t = await _get_title(db, title_id)
    scope = await device_scope(u, db)
    who = await _who(db, user)
    rows = (await db.execute(
        select(SoftwareInstall.version, func.count(func.distinct(SoftwareInstall.device_id)), func.max(SoftwareInstall.last_seen))
        .where(SoftwareInstall.title_id == t.id, _live(), *_scoped(scope), *who)
        .group_by(SoftwareInstall.version))).all()
    if scope is not None and not rows:
        raise HTTPException(404)   # nothing of it on this person's assets: the same answer as absent
    names = [n for (n,) in (await db.execute(select(SoftwareInstall.product).where(   # as reported on this person's assets only
        SoftwareInstall.title_id == t.id, SoftwareInstall.product.is_not(None), _live(), *_scoped(scope), *who).distinct().limit(20))).all()]
    return {**_title(t), "can_decide": _deciders(u), "reported_as": sorted(set(names)),
            "versions": sorted([{"version": v or "(unknown)", "raw": v, "assets": n, "last_seen": ls.isoformat() if ls else None}
                                for v, n, ls in rows], key=lambda x: _vkey(x["raw"]), reverse=True)}


def _vkey(v: str | None):
    import re
    return [int(p) if p.isdigit() else -1 for p in re.split(r"[.\-+_ ]", v or "")[:8]] or [-1]


@router.get("/{title_id}/assets")
async def title_assets(title_id: uuid.UUID, u: User = Depends(require("devices.view")),
                       db: AsyncSession = Depends(get_session), version: str | None = Query(None, max_length=128),
                       user: str | None = _WHO, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0, le=1_000_000)):
    t = await _get_title(db, title_id)
    scope = await device_scope(u, db)
    who = await _who(db, user)
    w = [SoftwareInstall.title_id == t.id, _live(), *_scoped(scope), *who]
    if version is not None:
        w.append(SoftwareInstall.version == ("" if version == "(unknown)" else version))
    total = (await db.execute(select(func.count(func.distinct(SoftwareInstall.device_id))).where(*w))).scalar_one()
    # one row per host, whatever versions and sources (or daily reports) it has under this title
    rows = (await db.execute(select(Device.id, Device.hostname, Device.device_type, Device.os, func.max(SoftwareInstall.last_seen))
                             .join(SoftwareInstall, SoftwareInstall.device_id == Device.id).where(*w)
                             .group_by(Device.id, Device.hostname, Device.device_type, Device.os)
                             .order_by(Device.hostname, Device.id).limit(limit).offset(offset))).all()
    seen: dict[str, tuple[set, set]] = {str(r[0]): (set(), set()) for r in rows}
    for d, v, src in (await db.execute(select(SoftwareInstall.device_id, SoftwareInstall.version, SoftwareInstall.source)
                                       .where(*w, SoftwareInstall.device_id.in_(list(seen) or ["-"])))).all():
        seen[str(d)][0].add(v or "(unknown)")
        seen[str(d)][1].add(src)
    from api.core.software_status import effective
    from api.models.software import SoftwareException
    from api.routes import device_query as dq
    excs = {e.device_id: e for e in (await db.execute(select(SoftwareException).where(
        SoftwareException.title_id == t.id, SoftwareException.device_id.in_([str(r[0]) for r in rows] or ["-"])))).scalars()}
    return {"total": total, "assets": [{"id": str(i), "hostname": dq.short_name(h), "device_type": dt.value if dt else None,
                                        "os": (o or "")[:80],
                                        "version": ", ".join(sorted(seen[str(i)][0], key=_vkey, reverse=True)),
                                        "source": ", ".join(sorted(seen[str(i)][1])), "last_seen": ls.isoformat() if ls else None,
                                        "status_here": effective(t.status, excs.get(str(i))), "exception": _exc(excs.get(str(i)))}
                                       for i, h, dt, o, ls in rows]}


EXPORT_HEADER = ["Hostname", "FQDN", "User", "Last logged-in user", "Assigned to", "Version", "Source", "OS", "Type", "MAC address",
                 "Location", "Last reported", "Status here"]


@router.get("/{title_id}/assets/export")
async def export_title_assets(title_id: uuid.UUID, u: User = Depends(require("devices.view")),
                              db: AsyncSession = Depends(get_session), version: str | None = Query(None, max_length=128),
                              user: str | None = _WHO):
    """Every asset with this title (the viewer's assets only, no cap) as CSV, one row per host."""
    import logging

    from api.core.csv_export import asset_location, csv_paged_response
    from api.core.software_status import effective
    from api.models.software import SoftwareException
    from api.routes import device_query as dq
    t = await _get_title(db, title_id)
    scope = await device_scope(u, db)
    who = await _who(db, user)
    w = [SoftwareInstall.title_id == t.id, _live(), *_scoped(scope), *who]
    if version is not None:
        w.append(SoftwareInstall.version == ("" if version == "(unknown)" else version))
    if scope is not None and not (await db.execute(select(SoftwareInstall.id).where(*w).limit(1))).first():
        raise HTTPException(404)   # nothing of it on this person's assets: the same answer as absent
    stmt = dq.with_relations(select(Device).where(Device.id.in_(select(SoftwareInstall.device_id).where(*w)))
                             .order_by(Device.hostname, Device.id))
    status = t.status

    async def fetch(offset: int, limit: int) -> list[list]:
        devs = list((await db.execute(stmt.limit(limit).offset(offset))).scalars().unique())
        ids = [str(d.id) for d in devs] or ["-"]
        seen: dict[str, tuple[set, set, list]] = {i: (set(), set(), []) for i in ids}
        for d, v, src, ls in (await db.execute(select(SoftwareInstall.device_id, SoftwareInstall.version, SoftwareInstall.source,
                                                      SoftwareInstall.last_seen).where(*w, SoftwareInstall.device_id.in_(ids)))).all():
            s = seen[str(d)]
            s[0].add(v or "(unknown)")
            s[1].add(src)
            s[2].append(ls)
        excs = {e.device_id: e for e in (await db.execute(select(SoftwareException).where(
            SoftwareException.title_id == t.id, SoftwareException.device_id.in_(ids)))).scalars()}
        rows = []
        for d in devs:
            s, sm = seen[str(d.id)], dq.summary(d)
            a, last = sm["assigned_user"], max((x for x in s[2] if x), default=None)
            rows.append([sm["hostname"], sm["fqdn"], sm["user"], d.last_login_user, a["username"] if a else None,
                         ", ".join(sorted(s[0], key=_vkey, reverse=True)), ", ".join(sorted(s[1])), sm["os"], sm["device_type"], d.mac_address, asset_location(d),
                         last.isoformat() if last else None, effective(status, excs.get(str(d.id)))])
        db.expunge_all()
        return rows

    resp = await csv_paged_response(f"software-{t.title}{'-' + version if version else ''}", EXPORT_HEADER, fetch)
    logging.getLogger("open-ctem.software").info("software asset export by user %s: %s rows", u.id, resp.headers["X-Export-Rows"])
    return resp


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["unreviewed", "approved", "unauthorized"]
    note: str | None = Field(None, max_length=1000, pattern=r"^[^<>\x00-\x08\x0b-\x1f]*$")


@router.put("/{title_id}/status")
async def decide(title_id: uuid.UUID, body: Decision, u: User = Depends(require("devices.view")),
                 db: AsyncSession = Depends(get_session)):
    """Approve a title or mark it unauthorized (or back to unreviewed). Admins and cyber only; audited."""
    if not _deciders(u):
        raise HTTPException(404)
    t = await _get_title(db, title_id)
    before = t.status
    t.status, t.status_note = body.status, (body.note or "").strip() or None
    t.decided_by = None if body.status == "unreviewed" else u.username
    t.decided_at = None if body.status == "unreviewed" else datetime.now(timezone.utc)
    db.add(AuditLog(actor_user_id=str(u.id), actor_username=u.username, action="software.status", resource_type="software",
                    resource_id=str(t.id), detail=f"{t.title}: {before} to {body.status}"[:300]))
    await db.commit()
    return {"ok": True, "title": _title(t)}


class BulkDecision(Decision):
    ids: list[uuid.UUID] = Field(min_length=1, max_length=500)


@router.put("/bulk-status")
async def decide_many(body: BulkDecision, u: User = Depends(require("devices.view")),
                      db: AsyncSession = Depends(get_session)):
    """The same decision for several titles at once (Software > select > Approve). Admins and cyber; each audited."""
    if not _deciders(u):
        raise HTTPException(404)
    ids = list(dict.fromkeys(str(i) for i in body.ids))
    now, note = datetime.now(timezone.utc), (body.note or "").strip() or None
    done = 0
    for t in (await db.execute(select(SoftwareTitle).where(SoftwareTitle.id.in_(ids)))).scalars():
        before = t.status
        t.status, t.status_note = body.status, note
        t.decided_by = None if body.status == "unreviewed" else u.username
        t.decided_at = None if body.status == "unreviewed" else now
        db.add(AuditLog(actor_user_id=str(u.id), actor_username=u.username, action="software.status", resource_type="software",
                        resource_id=str(t.id), detail=f"{t.title}: {before} to {body.status} (bulk)"[:300]))
        done += 1
    await db.commit()
    return {"ok": True, "updated": done, "not_found": len(ids) - done}


@router.get("/device/{device_id}")
async def device_software(device_id: uuid.UUID, u: User = Depends(require("devices.view")),
                          db: AsyncSession = Depends(get_session), include_system: bool = False):
    """One asset's software: each title once with its versions here, its status on this asset (its own, or this
    asset's exception), and the file details sources sent (publisher, path, SHA-256, MD5)."""
    from api.core.software_status import effective
    from api.models.software import SoftwareException
    from api.routes.devices import _visible_device
    d = await _visible_device(device_id, u, db)   # 404 for absent and not yours alike
    stmt = (select(SoftwareTitle, SoftwareInstall).join(SoftwareInstall, SoftwareInstall.title_id == SoftwareTitle.id)
            .where(SoftwareInstall.device_id == d.id, _live()))
    if not include_system:
        stmt = stmt.where(SoftwareTitle.system == False)  # noqa: E712
    excs = {e.title_id: e for e in (await db.execute(select(SoftwareException).where(SoftwareException.device_id == d.id))).scalars()}
    out: dict[str, dict] = {}
    for t, i in (await db.execute(stmt.order_by(SoftwareTitle.title))).all():
        e = excs.get(t.id)
        row = out.setdefault(str(t.id), {**_title(t), "versions": [], "last_seen": None, "files": [],
                                         "status_here": effective(t.status, e), "exception": _exc(e)})
        if (i.version or "(unknown)") not in row["versions"]:
            row["versions"].append(i.version or "(unknown)")
        ls = i.last_seen.isoformat() if i.last_seen else None
        row["last_seen"] = max(filter(None, [row["last_seen"], ls]), default=None)
        if i.publisher or i.install_path or i.sha256 or i.md5:
            row["files"].append({"version": i.version or "(unknown)", "publisher": i.publisher, "path": i.install_path,
                                 "sha256": i.sha256, "md5": i.md5, "source": i.source})
    return {"software": list(out.values()), "can_decide": _deciders(u)}


def _exc(e) -> dict | None:
    if e is None:
        return None
    from api.core.software_status import effective
    active = effective("unreviewed", e) != "unreviewed"
    return {"decision": e.decision, "reason": e.reason, "expires_at": e.expires_at.isoformat() if e.expires_at else None,
            "decided_by": e.decided_by, "active": active}
