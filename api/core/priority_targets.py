"""Priority Calculator days: how many days each outcome allows (Act, Out-of-Cycle, Scheduled, Track), one setting
for the whole install. Admins change them on the calculator's How it works tab; the matrix that picks the outcome
never changes. Read on every request (one small row), so a save shows at once in every app process."""
from __future__ import annotations

import json

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.scoring import priority_matrix as pm

KEY = "priority_target_days"
DEFAULTS = pm.DEFAULT_DAYS
LIMITS = (1, 365)


def _ok(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and LIMITS[0] <= v <= LIMITS[1]


def clean(raw) -> dict[str, int]:
    """Whole days within LIMITS for each outcome; anything else keeps its default."""
    out = dict(DEFAULTS)
    if isinstance(raw, dict):
        out |= {k: raw[k] for k in DEFAULTS if _ok(raw.get(k))}
    return out


def validate(values: dict) -> dict[str, int]:
    if not isinstance(values, dict) or set(values) != set(DEFAULTS) or not all(_ok(values[k]) for k in DEFAULTS):
        raise ValueError(f"Each outcome needs a whole number of days from {LIMITS[0]} to {LIMITS[1]}")
    d = [values[n] for n in reversed(pm.LEVELS)]   # Act, Out-of-Cycle, Scheduled, Track
    if d != sorted(d):
        raise ValueError("Each outcome must allow no more days than the next lower one (Act, then Out-of-Cycle, Scheduled, Track)")
    return {k: values[k] for k in DEFAULTS}


async def load(db: AsyncSession) -> dict[str, int]:
    from api.models.settings import AppSetting
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()
    try:
        return clean(json.loads(row.value)) if row and row.value else dict(DEFAULTS)
    except ValueError:
        return dict(DEFAULTS)


async def save(db: AsyncSession, values: dict) -> dict[str, int]:
    from api.models.settings import AppSetting
    good = validate(values)
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()
    if row is None:
        db.add(AppSetting(key=KEY, value=json.dumps(good)))
    else:
        row.value = json.dumps(good)
    await db.flush()
    return dict(good)
