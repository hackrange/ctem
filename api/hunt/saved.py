"""Finished hunts, kept. A hunt's task result expires after a day (and with it the AI's work), so each finished hunt is
saved once, encrypted, under an unguessable id: its page link (/hunt?h=<id>) opens it again later, and its CSV,
reports and containment list keep working. Only the person who ran it can open it; a team sees what it found through
an incident opened from it (api/routes/incidents.py). Kept KEEP_DAYS, or for as long as an incident uses it."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.models.incident import Incident, SavedHunt

log = logging.getLogger("open-ctem.hunt")
KEEP_DAYS = 180
MINE_SHOWN = 30


async def save(db: AsyncSession, task_id: str, owner_id: str, result: dict) -> str | None:
    """Save a finished hunt once (the first poll that sees it done); its id either way. None if it can't be saved."""
    if not isinstance(result, dict):
        return None
    got = (await db.execute(select(SavedHunt.id, SavedHunt.owner_id).where(SavedHunt.task_id == task_id))).first()
    if got:
        return got[0] if got[1] == owner_id else None
    row = SavedHunt(task_id=task_id, owner_id=owner_id, question=str(result.get("question") or "")[:2000],
                    advanced=bool(result.get("advanced")), result=result)
    db.add(row)
    try:
        await db.commit()
    except Exception:   # noqa: BLE001 -- two polls at once: the other one saved it
        await db.rollback()
        got = (await db.execute(select(SavedHunt.id, SavedHunt.owner_id).where(SavedHunt.task_id == task_id))).first()
        return got[0] if got and got[1] == owner_id else None
    await prune(db)
    return row.id


async def prune(db: AsyncSession) -> None:
    """Hunts older than KEEP_DAYS that no incident uses."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=KEEP_DAYS)
    used = select(Incident.hunt_id).where(Incident.hunt_id.is_not(None))
    await db.execute(delete(SavedHunt).where(SavedHunt.created_at < cutoff, SavedHunt.id.not_in(used)))
    await db.commit()


async def by_task(db: AsyncSession, task_id: str, user_id: str) -> dict | None:
    """The saved result of this person's own hunt by its task id, or None."""
    row = (await db.execute(select(SavedHunt).where(SavedHunt.task_id == task_id, SavedHunt.owner_id == user_id))).scalar_one_or_none()
    return row.result if row is not None and isinstance(row.result, dict) else None


async def mine(db: AsyncSession, saved_id: str, user_id: str) -> SavedHunt | None:
    """This person's own saved hunt, or None (the same for another person's and for none)."""
    return (await db.execute(select(SavedHunt).where(SavedHunt.id == saved_id, SavedHunt.owner_id == user_id))).scalar_one_or_none()


async def recent(db: AsyncSession, user_id: str) -> list[dict]:
    rows = (await db.execute(select(SavedHunt.id, SavedHunt.question, SavedHunt.advanced, SavedHunt.created_at)
                             .where(SavedHunt.owner_id == user_id).order_by(SavedHunt.created_at.desc()).limit(MINE_SHOWN))).all()
    return [{"id": r[0], "question": (r[1] or "")[:200], "advanced": r[2], "created_at": r[3].isoformat() if r[3] else None}
            for r in rows]
