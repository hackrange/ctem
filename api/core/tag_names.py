"""Friendly names for tag values (Admin > Tag mapping): one person or thing spelled several ways across sources, such
as an owner tagged by email by one tool and by name by another, shown and filtered as one. A value read from a tag by
a role (api/core/tag_roles.match) is replaced by its friendly name, wherever CTEM reads roles: lists, dashboards, the
SLA Report, and access rules by role value (so a rule for a name also covers the addresses renamed to it). Tags
themselves are never changed. Matching ignores case. Kept in one setting; admins change it and it is audited.

Suggestions: an email address whose name part ("edward.fritz") matches a name already in use for an owner (same last
name, and a first name one starts the other: Ed, Edward) is offered as that name; otherwise as the address's own
name in title case ("Edward Fritz")."""
from __future__ import annotations

import json
import re
import time

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

KEY = "tag_value_names"
MAX = 1000
_TTL = 60.0
_cache: dict = {"at": 0.0, "map": {}}
_BAD = re.compile(r"[<>\x00-\x1f]")
_EMAIL = re.compile(r"^([A-Za-z0-9._%+'-]{1,64})@[A-Za-z0-9.-]{1,253}$")


def clean(raw) -> list[dict]:
    """[{"from", "to"}], checked: at most 1000, from 1-254 and to 1-128 characters, no < > or control characters,
    one row per from (case ignored), and no chains (a name that is itself renamed). ValueError otherwise."""
    if not isinstance(raw, list) or len(raw) > MAX:
        raise ValueError(f"give at most {MAX} names")
    out, seen = [], set()
    for r in raw:
        if not isinstance(r, dict):
            raise ValueError("each name needs from and to")
        a, b = (r.get("from") or ""), (r.get("to") or "")
        if not isinstance(a, str) or not isinstance(b, str):
            raise ValueError("each name needs from and to")
        a, b = " ".join(a.split()), " ".join(b.split())
        if not a or not b or len(a) > 254 or len(b) > 128 or _BAD.search(a) or _BAD.search(b):
            raise ValueError("each value is 1 to 254 characters and each name 1 to 128, without < or >")
        if a.lower() == b.lower():
            continue
        if a.lower() in seen:
            raise ValueError(f"{a} is listed twice")
        seen.add(a.lower())
        out.append({"from": a, "to": b})
    froms = {r["from"].lower() for r in out}
    for r in out:
        if r["to"].lower() in froms:
            raise ValueError(f"{r['to']} is itself renamed; name {r['from']} straight to the final name")
    return out


def _apply(rows: list[dict]) -> None:
    _cache.update(at=time.monotonic(), map={r["from"].lower(): r["to"] for r in rows}, rows=rows)


def name(value: str) -> str:
    """The friendly name for a value, or the value itself."""
    return _cache["map"].get((value or "").lower(), value) if _cache["map"] else value


def forget() -> None:
    _cache.update(at=0.0)


async def load(db: AsyncSession, fresh: bool = False) -> list[dict]:
    if not fresh and _cache["at"] and time.monotonic() - _cache["at"] < _TTL:
        return _cache.get("rows") or []
    from api.models.settings import AppSetting
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()
    try:
        rows = clean(json.loads(row.value)) if row and row.value else []
    except ValueError:
        rows = []
    _apply(rows)
    return rows


async def save(db: AsyncSession, rows: list) -> list[dict]:
    """Checks and stores the list (the caller commits and audits)."""
    from api.models.settings import AppSetting
    good = clean(rows)
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()
    if row is None:
        db.add(AppSetting(key=KEY, value=json.dumps(good)))
    else:
        row.value = json.dumps(good)
    await db.flush()
    _apply(good)
    return good


def _guess(local: str) -> tuple[str, str] | None:
    parts = [p for p in re.split(r"[._+'-]+", local) if p.isalpha()]
    return (parts[0].lower(), parts[-1].lower()) if len(parts) >= 2 else None


def suggest(raw_values: list[str], names_in_use: list[str], named: set[str]) -> list[dict]:
    """For each email address not yet named: the owner name in use it most likely is, or a name from the address."""
    people: dict[str, list[str]] = {}
    for n in names_in_use:
        w = n.split()
        if len(w) >= 2 and "@" not in n:
            people.setdefault(w[-1].lower(), []).append(n)
    out, seen = [], set()
    for v in sorted(set(raw_values), key=str.lower):
        if v.lower() in seen:   # the same address in two capitals: one suggestion (names ignore case)
            continue
        seen.add(v.lower())
        m = _EMAIL.match(v.strip())
        if not m or v.lower() in named:
            continue
        g = _guess(m.group(1))
        if not g:
            continue
        first, last = g
        hits = sorted({n for n in people.get(last, []) if (f := n.split()[0].lower().rstrip(".")) and
                       (f == first or first.startswith(f) or f.startswith(first))})
        if len(hits) == 1:
            out.append({"from": v, "to": hits[0], "why": "matches an owner name already in use"})
        else:
            out.append({"from": v, "to": f"{first.capitalize()} {last.capitalize()}", "why": "from the address"})
    return out[:200]
