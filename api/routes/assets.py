"""Asset Management: inventory records across the fleet (who has what, shipments, lost and stolen), for admin and
inventory. Every route needs devices.assign and devices.all: the page works on every device at once."""
from __future__ import annotations

import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from api.auth.rbac import require
from api.core import asset_status
from api.core.db import get_session
from api.models.device import Device, DeviceAssignment
from api.models.settings import AuditLog
from api.routes.device_query import display_name
from api.models.user import User

log = logging.getLogger("open-ctem.assets")
router = APIRouter(prefix="/api/v1/assets", tags=["assets"])
View = Literal["all", "shipped", "overdue", "delivered", "lost", "awaiting_return", "pending", "in_stock", "repair",
               "returned", "retired", "in_use", "unassigned"]


def inventory(user: User = Depends(require("devices.assign"))) -> User:
    """Inventory work spans every device, so it also needs devices.all (a custom role may hold one without the other)."""
    from api.auth.role_grants import can
    if not can(user, "devices.all"):
        raise HTTPException(403, detail="Insufficient permissions")
    return user


def audit(db, actor: User, action: str, resource_id: str, detail: str | None) -> None:
    db.add(AuditLog(actor_user_id=str(actor.id), actor_username=actor.username, action=action,
                    resource_type="asset", resource_id=resource_id, detail=(detail or "")[:1000] or None))


def _overdue_cut(days: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=days)


def view_cond(view: str, days: int = asset_status.OVERDUE_DAYS):
    A = DeviceAssignment
    if view == "overdue":
        return and_(A.status == "shipped", A.status_at < _overdue_cut(days))
    if view == "delivered":
        return and_(A.status == "shipped", A.carrier_code == "delivered")
    if view == "lost":
        return A.status.in_(("lost", "stolen"))
    if view == "in_use":
        return A.status.is_(None)
    if view == "unassigned":
        return A.user_id.is_(None)
    if view in asset_status.STATUSES:
        return A.status == view
    return None


def _like(q: str) -> str:
    return "%" + re.sub(r"([%_\\])", r"\\\1", q.lower()) + "%"


def record(a: DeviceAssignment, now: datetime) -> dict:
    d, u = a.device, a.user
    online = max((t for t in (d.last_seen, d.edr_last_seen) if t), default=None) if d is not None else None
    shipped_days = (now - _aware(a.status_at)).days if a.status == "shipped" and a.status_at else None
    return {
        "device_id": str(a.device_id), "hostname": display_name(d) if d is not None else None,   # short name only
        "user": ({"id": str(u.id), "username": u.username, "name": u.display_name or u.username} if u is not None else None),
        "status": a.status, "status_label": asset_status.label(a.status),
        "status_at": a.status_at.isoformat() if a.status_at else None, "status_by": a.status_by,
        "status_note": a.status_note, "carrier": a.carrier, "tracking_number": a.tracking_number,
        "carrier_code": a.carrier_code, "carrier_status": a.carrier_status,
        "carrier_eta": a.carrier_eta.isoformat() if a.carrier_eta else None,
        "carrier_checked_at": a.carrier_checked_at.isoformat() if a.carrier_checked_at else None,
        "delivered_at": a.delivered_at.isoformat() if a.delivered_at else None,
        "received_at": a.received_at.isoformat() if a.received_at else None,
        "shipped_days": shipped_days, "overdue": shipped_days is not None and shipped_days >= asset_status.OVERDUE_DAYS,
        # it checked in after it shipped: somebody has probably got it
        "online_since_shipped": bool(online and a.status == "shipped" and a.status_at and _aware(online) > _aware(a.status_at)),
        "last_online": online.isoformat() if online else None,
        "offline_days": (now - _aware(online)).days if online else None,
        "serial_number": a.serial_number, "asset_model": a.asset_model, "cost_center": a.cost_center,
        "stockroom": a.stockroom, "warranty_expires": a.warranty_expires.isoformat() if a.warranty_expires else None,
        "location": a.location, "detected_location": detected_location(d), "vendor": a.vendor,
        "assigned_by": a.assigned_by, "imported_at": a.imported_at.isoformat() if a.imported_at else None,
    }


def detected_location(d) -> str | None:
    """Where CTEM itself places the device (api/core/location.py): city and state, else office or directory site."""
    if d is None:
        return None
    place = ", ".join(x for x in (d.loc_city, d.loc_state) if x)
    return place or d.loc_office or d.loc_site or None


def _aware(t: datetime) -> datetime:
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _search(q: str):
    from api.core.device_match import normalize_mac
    from api.core.encryption import search_hash
    like = _like(q)
    whole = search_hash(q.strip().lower())
    hashes = {search_hash(q.strip()), whole}
    person = select(User.id).where(or_(func.lower(User.username).like(like, escape="\\"), User.upn_hash == whole,
                                       User.upn_local_hash == whole, User.email_hash.in_(hashes)))
    mac = normalize_mac(q)
    mac = mac if mac and re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac) else None   # a real MAC, any spelling
    return or_(func.lower(Device.hostname).like(like, escape="\\"),
               Device.ip_hash.in_(hashes), Device.public_ip_hash.in_(hashes),
               *([func.lower(Device.mac_address) == mac.lower()] if mac else []),
               DeviceAssignment.user_id.in_(person),
               func.lower(DeviceAssignment.serial_number).like(like, escape="\\"),
               func.lower(DeviceAssignment.tracking_number).like(like, escape="\\"),
               func.lower(DeviceAssignment.location).like(like, escape="\\"),
               func.lower(DeviceAssignment.vendor).like(like, escape="\\"),
               DeviceAssignment.user_id.in_(select(User.id).where(func.lower(User.username).like(like, escape="\\"))))


CarrierPick = Literal["ups", "fedex", "usps", "dhl", "none"]
SortKey = Literal["device", "user", "status", "since", "shipment", "location", "serial", "model", "vendor", "warranty",
                  "last_online"]


def last_online():
    """The later of the scanner's and the EDR's last contact, in SQL (NULLs ignored, on every database)."""
    a, b = Device.last_seen, Device.edr_last_seen
    from sqlalchemy import case
    return case((a.is_(None), b), (b.is_(None), a), (a > b, a), else_=b)


def _order(sort: str, desc: bool):
    """A column to sort the list by, blanks last either way, then by name so pages are stable."""
    A = DeviceAssignment
    col = {"device": func.lower(Device.hostname), "user": func.lower(User.username), "status": A.status,
           "since": A.status_at, "shipment": A.carrier_code, "location": func.lower(A.location),
           "serial": A.serial_number, "model": func.lower(A.asset_model), "vendor": func.lower(A.vendor),
           "warranty": A.warranty_expires, "last_online": last_online()}[sort]
    first = (col.desc() if desc else col.asc()).nulls_last()
    then = [A.status_at.desc().nulls_last()] if sort == "status" else []
    return [first, *then, func.lower(Device.hostname), A.id]
Vendor = Query(None, max_length=128)


def _filters(carrier: str | None, vendor: str | None) -> list:
    """The carrier and vendor picks under the view: exact values, "none" for a record without a carrier."""
    w = []
    if carrier == "none":
        w.append(DeviceAssignment.carrier.is_(None))
    elif carrier:
        w.append(DeviceAssignment.carrier == carrier)
    if vendor and vendor.strip():
        w.append(func.lower(DeviceAssignment.vendor) == vendor.strip().lower())
    return w


@router.get("/summary")
async def summary(current_user: User = Depends(inventory), db: AsyncSession = Depends(get_session)):
    from api.auth.role_grants import can
    A = DeviceAssignment
    by = dict((await db.execute(select(func.coalesce(A.status, "in_use"), func.count()).group_by(A.status))).all())
    overdue = (await db.execute(select(func.count()).where(view_cond("overdue")))).scalar() or 0
    delivered = (await db.execute(select(func.count()).where(view_cond("delivered")))).scalar() or 0
    assigned = (await db.execute(select(func.count()).where(A.user_id.isnot(None)))).scalar() or 0
    # shipments per carrier, and how many of each are past the overdue line
    ship = dict((await db.execute(select(func.coalesce(A.carrier, "none"), func.count()).where(A.status == "shipped")
                                  .group_by(A.carrier))).all())
    late = dict((await db.execute(select(func.coalesce(A.carrier, "none"), func.count()).where(view_cond("overdue"))
                                  .group_by(A.carrier))).all())
    try:
        from api.integrations.carriers import configured
        carriers = sorted(await configured(db))
    except Exception:  # noqa: BLE001 -- no carrier set up is the normal case
        carriers = []
    return {"counts": by, "records": sum(by.values()), "assigned": assigned, "overdue": overdue,
            "delivered_not_received": delivered, "overdue_days": asset_status.OVERDUE_DAYS,
            "offline_days": asset_status.OFFLINE_DAYS,
            "shipped_by_carrier": {k: {"shipped": n, "overdue": late.get(k, 0)} for k, n in ship.items()},
            "statuses": asset_status.STATUSES, "carriers": carriers, "can_truncate": can(current_user, "assets.truncate")}


@router.get("/records")
async def records(
    current_user: User = Depends(inventory), db: AsyncSession = Depends(get_session),
    view: View = "all", q: str | None = Query(None, max_length=100),
    offset: int = Query(0, ge=0, le=1_000_000), limit: int = Query(100, ge=1, le=500),
    carrier: CarrierPick | None = None, vendor: str | None = Vendor,
    sort: SortKey | None = None, dir: Literal["asc", "desc"] = "asc",  # noqa: A002 -- the query parameter's name
):
    stmt = select(DeviceAssignment).join(Device, Device.id == DeviceAssignment.device_id)
    if sort == "user":
        stmt = stmt.outerjoin(User, User.id == DeviceAssignment.user_id)
    cond = view_cond(view)
    if cond is not None:
        stmt = stmt.where(cond)
    for w in _filters(carrier, vendor):
        stmt = stmt.where(w)
    if q and q.strip():
        stmt = stmt.where(_search(q.strip()))
    total = (await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar() or 0
    if sort:
        order = _order(sort, dir == "desc")
    elif view in ("overdue", "shipped", "delivered"):
        order = [DeviceAssignment.status_at.asc().nulls_last(), DeviceAssignment.id]
    else:
        order = [func.lower(Device.hostname), DeviceAssignment.id]
    rows = (await db.execute(stmt.options(selectinload(DeviceAssignment.device), selectinload(DeviceAssignment.user))
                             .order_by(*order).offset(offset).limit(limit))).scalars().all()
    now = datetime.now(timezone.utc)
    return {"total": total, "records": [record(a, now) for a in rows]}


@router.post("/{device_id}/received")
async def mark_received(device_id: uuid.UUID, current_user: User = Depends(inventory),
                        db: AsyncSession = Depends(get_session)):
    """The shipment arrived: back in normal use, and when it arrived is kept."""
    a = (await db.execute(select(DeviceAssignment).where(DeviceAssignment.device_id == str(device_id)))).scalar_one_or_none()
    if a is None or a.status != "shipped":
        raise HTTPException(404, detail="No shipment for this device")
    now = datetime.now(timezone.utc)
    a.status, a.status_note, a.status_by, a.status_at, a.received_at = None, None, current_user.username[:128], now, now
    a.carrier = a.tracking_number = a.carrier_code = a.carrier_status = a.carrier_eta = None
    a.delivered_at = a.carrier_checked_at = None
    audit(db, current_user, "asset.received", str(device_id), "shipment received")
    await db.commit()
    return {"device_id": str(device_id), "status": None, "received_at": now.isoformat()}


@router.post("/{device_id}/track")
async def track_now(device_id: uuid.UUID, current_user: User = Depends(inventory), db: AsyncSession = Depends(get_session)):
    """Ask the carrier now instead of waiting for the next scheduled check."""
    from api.core.asset_tracking import refresh_one
    a = (await db.execute(select(DeviceAssignment).where(DeviceAssignment.device_id == str(device_id)))).scalar_one_or_none()
    if a is None or a.status != "shipped" or not a.tracking_number:
        raise HTTPException(404, detail="No tracked shipment for this device")
    if a.carrier_checked_at and datetime.now(timezone.utc) - _aware(a.carrier_checked_at) < timedelta(seconds=60):
        raise HTTPException(429, detail="Asked the carrier less than a minute ago. Try again shortly.")
    msg = await refresh_one(db, a)
    await db.commit()
    return {"ok": msg is None, "error": msg, "carrier_code": a.carrier_code, "carrier_status": a.carrier_status,
            "delivered_at": a.delivered_at.isoformat() if a.delivered_at else None,
            "carrier_eta": a.carrier_eta.isoformat() if a.carrier_eta else None}


EXPORT_HEADER = ["Name", "Serial number", "Model", "Assigned to", "Username", "UPN", "Inventory status", "Carrier",
                 "Tracking number", "Inventory note", "Cost center", "Stockroom", "Location", "Vendor", "Warranty expiration",
                 "Status since", "Status by", "Carrier status", "Delivered", "Last online", "Detected location", "Asset type",
                 "MAC address"]


@router.get("/export.csv")
async def export_csv(current_user: User = Depends(inventory), db: AsyncSession = Depends(get_session),
                     view: View = "all", carrier: CarrierPick | None = None, vendor: str | None = Vendor):
    """Every record in the view, in the columns the import reads back (the last six are for people, not imports)."""
    from api.core.csv_export import csv_paged_response
    cond = view_cond(view)

    async def fetch(offset: int, limit: int) -> list[list]:
        stmt = (select(DeviceAssignment).join(Device, Device.id == DeviceAssignment.device_id)
                .options(selectinload(DeviceAssignment.device), selectinload(DeviceAssignment.user))
                .order_by(func.lower(Device.hostname), DeviceAssignment.id).offset(offset).limit(limit))
        if cond is not None:
            stmt = stmt.where(cond)
        for w in _filters(carrier, vendor):
            stmt = stmt.where(w)
        out = []
        for a in (await db.execute(stmt)).scalars():
            u, d = a.user, a.device
            online = max((t for t in (d.last_seen, d.edr_last_seen) if t), default=None)
            out.append([display_name(d), a.serial_number, a.asset_model, (u.display_name or u.username) if u else None,
                        u.username if u else None, getattr(u, "upn", None) if u else None,
                        asset_status.label(a.status), a.carrier, a.tracking_number, a.status_note, a.cost_center,
                        a.stockroom, a.location, a.vendor, a.warranty_expires, a.status_at, a.status_by, a.carrier_status,
                        a.delivered_at, online, detected_location(d), d.device_type.value if d.device_type else None,
                        d.mac_address])
        return out

    audit(db, current_user, "asset.export", "all", f"view {view}" + (f", carrier {carrier}" if carrier else "")
          + (", by vendor" if vendor else ""))
    await db.commit()
    return await csv_paged_response("asset-management", EXPORT_HEADER, fetch)
