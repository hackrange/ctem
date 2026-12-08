"""Asset Management by hand: add an asset, and edit a record's details (serial, model, location, cost center,
stockroom, warranty). Who it's assigned to and its status go through the device routes (api/routes/device_assign.py),
so one set of rules guards them. Inventory and admin only, like the rest of the page."""
from __future__ import annotations

import uuid
from datetime import date
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, StringConstraints
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.db import get_session
from api.models.device import Device, DeviceAssignment, DeviceType
from api.models.user import User
from api.routes.assets import audit, inventory

router = APIRouter(prefix="/api/v1/assets", tags=["assets"])

Text = Annotated[str, StringConstraints(strip_whitespace=True, max_length=128, pattern=r"^[^\x00-\x1f<>]*$")]
Serial = Annotated[str, StringConstraints(strip_whitespace=True, to_upper=True, max_length=64,
                                          pattern=r"^([A-Za-z0-9][A-Za-z0-9._/ -]{0,63})?$")]
Host = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=253,
                                        pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")]
# physical things an inventory team hands out; cloud and app assets come from their own feeds
Kind = Literal["workstation", "server", "network_device", "printer", "phone", "storage", "unknown"]
FIELDS = ("serial_number", "asset_model", "cost_center", "stockroom", "location", "vendor", "warranty_expires")


class Details(BaseModel):
    model_config = ConfigDict(extra="forbid")
    serial_number: Serial | None = None
    asset_model: Text | None = None
    cost_center: Text | None = None
    stockroom: Text | None = None
    location: Text | None = None
    vendor: Text | None = None
    warranty_expires: date | None = None


class NewAsset(Details):
    hostname: Host
    device_type: Kind = "workstation"


async def _tidy(db: AsyncSession, body: Details) -> None:
    """Typed values take the spelling the records already use (api/core/asset_spelling.py)."""
    from api.core.asset_spelling import FIELDS as SPELLED, canon, spellings
    want = [f for f in SPELLED if getattr(body, f)]
    if want:
        known = await spellings(db, want)
        for f in want:
            setattr(body, f, canon(known, f, getattr(body, f)))


def _set(rec: DeviceAssignment, body: Details) -> list[str]:
    """Write every field the body has (blank clears); the names of the ones that changed."""
    changed = []
    for f in FIELDS:
        v = getattr(body, f)
        v = v or None
        if getattr(rec, f) != v:
            setattr(rec, f, v)
            changed.append(f)
    return changed


async def _serial_taken(db: AsyncSession, serial: str | None, device_id: str) -> bool:
    if not serial:
        return False
    other = (await db.execute(select(DeviceAssignment.device_id).where(DeviceAssignment.serial_number == serial,
                                                                       DeviceAssignment.device_id != device_id))).first()
    return other is not None


@router.post("", status_code=201)
async def create_asset(body: NewAsset, current_user: User = Depends(inventory), db: AsyncSession = Depends(get_session)):
    """A record for a device CTEM knows by that name, or a new device (source: manual entry) when it doesn't. When a
    tool later reports that name it lands on the same device, the way every source is matched."""
    from api.core.device_match import add_source, find_device
    dev = await find_device(db, body.hostname)
    created = dev is None
    if dev is not None:
        has = (await db.execute(select(DeviceAssignment.id).where(DeviceAssignment.device_id == dev.id))).first()
        if has:
            raise HTTPException(409, detail="That device already has an asset record; edit it instead.")
    else:
        dev = Device(hostname=body.hostname.lower(), device_type=DeviceType(body.device_type), source="manual",
                     type_confidence="high", type_evidence="entered in Asset Management")
        add_source(dev, "manual", seen=False)
        db.add(dev)
        await db.flush()
    if await _serial_taken(db, body.serial_number, dev.id):
        raise HTTPException(409, detail="Another asset already has that serial number.")
    await _tidy(db, body)
    rec = DeviceAssignment(device_id=dev.id)
    db.add(rec)
    _set(rec, body)
    audit(db, current_user, "asset.create", str(dev.id),
          f"{'new device' if created else 'record for existing device'} {body.hostname}")
    await db.commit()
    from api.routes.device_query import display_name
    return {"device_id": str(dev.id), "hostname": display_name(dev), "new_device": created}


CHOICE_FIELDS = ("cost_center", "location", "stockroom", "asset_model", "vendor")
MAX_CHOICES = 500


@router.get("/choices")
async def choices(current_user: User = Depends(inventory), db: AsyncSession = Depends(get_session)) -> dict:
    """The values already in use, most used first, for the editor's pick-or-type fields."""
    from sqlalchemy import func
    out = {}
    for f in CHOICE_FIELDS:
        col = getattr(DeviceAssignment, f)
        rows = await db.execute(select(col).where(col.is_not(None), col != "").group_by(col)
                                .order_by(func.count().desc(), col).limit(MAX_CHOICES))
        out[f] = sorted(rows.scalars(), key=str.lower)
    return out


@router.get("/{device_id}")
async def get_asset(device_id: uuid.UUID, current_user: User = Depends(inventory), db: AsyncSession = Depends(get_session)):
    """One record, for the editor; a device with no record yet comes back empty so it can get one."""
    from datetime import datetime, timezone

    from sqlalchemy.orm import selectinload

    from api.routes.assets import record
    dev = (await db.execute(select(Device).where(Device.id == str(device_id)))).scalar_one_or_none()
    if dev is None:
        raise HTTPException(404, detail="Device not found")
    rec = (await db.execute(select(DeviceAssignment).options(selectinload(DeviceAssignment.device),
                                                              selectinload(DeviceAssignment.user))
                            .where(DeviceAssignment.device_id == str(device_id)))).scalar_one_or_none()
    return record(rec if rec is not None else _Blank(dev), datetime.now(timezone.utc))


class _Blank:
    """A record that isn't there yet, read like one; never added to the session."""
    def __init__(self, dev: Device):
        self.device, self.device_id, self.user = dev, dev.id, None

    def __getattr__(self, name):
        return None


@router.put("/{device_id}")
async def edit_asset(device_id: uuid.UUID, body: Details, current_user: User = Depends(inventory),
                     db: AsyncSession = Depends(get_session)):
    """Replace the record's details: every field is sent, and an empty one clears it."""
    dev = (await db.execute(select(Device.id).where(Device.id == str(device_id)))).first()
    if dev is None:
        raise HTTPException(404, detail="Device not found")
    rec = (await db.execute(select(DeviceAssignment).where(DeviceAssignment.device_id == str(device_id)))).scalar_one_or_none()
    if rec is None:
        rec = DeviceAssignment(device_id=str(device_id))
        db.add(rec)
    if await _serial_taken(db, body.serial_number, str(device_id)):
        raise HTTPException(409, detail="Another asset already has that serial number.")
    await _tidy(db, body)
    changed = _set(rec, body)
    if changed:
        audit(db, current_user, "asset.edit", str(device_id), "changed " + ", ".join(changed))
    await db.commit()
    return {"device_id": str(device_id), "changed": changed}
