"""One spelling per value in Asset Management's free-text fields: "main office", "Main  Office" and "MAIN OFFICE"
are stored the way the records already spell it (the most used spelling wins), so lists and filters don't split."""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

FIELDS = ("asset_model", "cost_center", "stockroom", "location", "vendor")
MAX_VALUES = 20000


def key(value: str) -> str:
    return " ".join(value.split()).lower()


async def spellings(db: AsyncSession, fields=FIELDS) -> dict[str, dict[str, str]]:
    """field -> {key: the spelling in use}, most used spelling first."""
    from api.models.device import DeviceAssignment
    out: dict[str, dict[str, str]] = {}
    for f in fields:
        col = getattr(DeviceAssignment, f)
        rows = await db.execute(select(col).where(col.is_not(None)).group_by(col)
                                .order_by(func.count().desc(), col).limit(MAX_VALUES))
        known: dict[str, str] = {}
        for v in rows.scalars():
            known.setdefault(key(v), v)
        out[f] = known
    return out


def canon(known: dict[str, dict[str, str]], field: str, value: str | None) -> str | None:
    """The spelling in use for value; a new value is tidied (single spaces) and becomes the spelling from here on."""
    if not value or field not in known:
        return value
    tidy = " ".join(value.split())
    return known[field].setdefault(key(tidy), tidy)
