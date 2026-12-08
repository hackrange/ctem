"""Undo for Asset Management: before a truncate or an import changes inventory records, the rows it touches are
copied (encrypted) into a snapshot kept 14 days. Restoring puts exactly those devices back the way they were.
Devices themselves are never part of this: only their assignment and inventory record."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from sqlalchemy import Date, DateTime, delete, select
from sqlalchemy.ext.asyncio import AsyncSession

KEEP_DAYS = 14
MAX_KEPT = 30   # oldest go first past this many
_SKIP = {"id", "updated_at"}


def _cols():
    from api.models.device import DeviceAssignment
    return [c for c in DeviceAssignment.__table__.columns if c.name not in _SKIP]


def _dump(row) -> dict:
    out = {}
    for c in _cols():
        v = getattr(row, c.key)
        out[c.key] = v.isoformat() if isinstance(v, (date, datetime)) else v
    return out


def _load(d: dict) -> dict:
    out = {}
    for c in _cols():
        v = d.get(c.key)
        if isinstance(v, str) and v and isinstance(c.type, (DateTime, Date)):
            try:
                v = datetime.fromisoformat(v) if isinstance(c.type, DateTime) else date.fromisoformat(v)
            except ValueError:
                v = None
        out[c.key] = v
    return out


async def take(db: AsyncSession, reason: str, actor: str, device_ids: list[str] | None):
    """Copy the records for these devices (None: every record) into a new snapshot. Caller commits."""
    from api.models.asset import AssetSnapshot
    from api.models.device import DeviceAssignment
    q = select(DeviceAssignment)
    if device_ids is not None:
        q = q.where(DeviceAssignment.device_id.in_(device_ids))
    rows = (await db.execute(q)).scalars().all()
    scope = device_ids if device_ids is not None else [r.device_id for r in rows]
    snap = AssetSnapshot(reason=reason, created_by=actor[:128], row_count=len(rows),
                         rows={"scope": [str(x) for x in scope], "rows": [_dump(r) for r in rows]},
                         expires_at=datetime.now(timezone.utc) + timedelta(days=KEEP_DAYS))
    db.add(snap)
    await db.flush()
    return snap


async def restore(db: AsyncSession, snap, actor: str) -> int:
    """Put every device in the snapshot's scope back as it was. Records for devices since deleted are dropped, and
    people since deleted come back unassigned. Caller commits."""
    from api.core.accounts import directory_person
    from api.models.device import Device, DeviceAssignment
    from api.models.user import User
    data = snap.rows or {}
    scope = [str(x) for x in data.get("scope") or []]
    alive = set()
    for i in range(0, len(scope), 5000):
        part = scope[i:i + 5000]
        alive |= {str(x) for x in (await db.execute(select(Device.id).where(Device.id.in_(part)))).scalars()}
        await db.execute(delete(DeviceAssignment).where(DeviceAssignment.device_id.in_(part)))
    rows = [_load(r) for r in data.get("rows") or [] if str(r.get("device_id")) in alive]
    uids = {r["user_id"] for r in rows if r.get("user_id")}
    known = set()
    for chunk in [list(uids)[i:i + 5000] for i in range(0, len(uids), 5000)]:
        known |= {str(x) for x in (await db.execute(select(User.id).where(User.id.in_(chunk), directory_person()))).scalars()}
    for r in rows:
        if r.get("user_id") and str(r["user_id"]) not in known:
            r["user_id"] = None
        db.add(DeviceAssignment(**r))
    snap.restored_at, snap.restored_by = datetime.now(timezone.utc), actor[:128]
    return len(rows)


async def prune(db: AsyncSession) -> int:
    """Drop expired snapshots and any past the newest MAX_KEPT. Caller commits."""
    from api.models.asset import AssetSnapshot
    now = datetime.now(timezone.utc)
    gone = (await db.execute(delete(AssetSnapshot).where(AssetSnapshot.expires_at < now))).rowcount or 0
    # a truncate's snapshot is the only copy of what it cleared: it goes by age only, never pushed out by imports
    extra = (await db.execute(select(AssetSnapshot.id).where(AssetSnapshot.reason != "truncate")
                              .order_by(AssetSnapshot.created_at.desc()).offset(MAX_KEPT))).scalars().all()
    if extra:
        await db.execute(delete(AssetSnapshot).where(AssetSnapshot.id.in_(extra)))
    return gone + len(extra)
