"""Admin > Risk model > Cloud account classification: an admin rates a cloud account High, Medium or Low, and the
Priority Calculator gives its resources that criticality, labeled "your account classification". One setting for the
install, keyed by a keyed hash of the provider's account id (or of the account's name when there is no id), so the
setting and the audit trail never hold an account id in the clear. Account names that look like prod or dev are a
naming habit, not a field, so nothing is ever read from them."""
from __future__ import annotations

import json
import re

from sqlalchemy import exists, select, update
from sqlalchemy.ext.asyncio import AsyncSession

KEY = "cloud_account_classes"
LEVELS = ("High", "Medium", "Low")
MAX_ACCOUNTS = 2000
ACCOUNT = re.compile(r"^[^\x00-\x1f\x7f<>]{1,128}$")
HASH = re.compile(r"^[0-9a-f]{64}$")


def _key(k: str) -> str:
    from api.core.encryption import search_hash
    return k if HASH.match(k) else search_hash(k)


def clean(raw) -> dict[str, str]:
    """Only well-formed accounts with a known level, keyed by hash; a key saved in the clear (before keys were hashed)
    is hashed here, and the next save stores it that way. Anything else is dropped."""
    if not isinstance(raw, dict):
        return {}
    out = {_key(k): v for k, v in raw.items() if isinstance(k, str) and ACCOUNT.match(k) and v in LEVELS}
    return dict(list(out.items())[:MAX_ACCOUNTS])


async def _row(db: AsyncSession):
    from api.models.settings import AppSetting
    return (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()


def _parse(row) -> tuple[dict, bool]:
    """(the classes keyed by hash, whether the stored copy still has a key in the clear)."""
    try:
        raw = json.loads(row.value) if row and row.value else {}
    except ValueError:
        return {}, False
    return clean(raw), isinstance(raw, dict) and any(isinstance(k, str) and not HASH.match(k) for k in raw)


async def load(db: AsyncSession) -> dict[str, str]:
    return _parse(await _row(db))[0]


async def migrate(db: AsyncSession) -> bool:
    """Rewrite a stored copy that still has an account in the clear (the worker calls this). True when it did."""
    row = await _row(db)
    classes, raw = _parse(row)
    if not raw:
        return False
    row.value = json.dumps(classes)
    await db.commit()
    return True


def _current():
    """Accounts with an open cloud finding on a resource right now (older rows wait for the refresh to prune them)."""
    from api.core.priority_refresh import _OPEN
    from api.models.priority import DevicePriority as DP
    from api.models.vuln import Finding
    return exists(select(Finding.id).where(Finding.device_id == DP.device_id, Finding.domain == "cloud",
                                           Finding.status.in_(_OPEN)))


async def known(db: AsyncSession) -> list[dict]:
    """The cloud accounts CTEM sees resources in now (from the derived inputs), most resources first."""
    from api.models.priority import DevicePriority as DP
    out: dict[str, dict] = {}
    rows = await db.execute(select(DP.account_hash, DP.account_id, DP.account, DP.provider)
                            .where(DP.account_hash.isnot(None), _current()))
    for h, aid, name, prov in rows.all():   # the id and name are encrypted, so they are grouped here by their hash
        a = out.setdefault(h, {"key": h, "account_id": aid, "account": name, "provider": prov, "resources": 0})
        a["resources"] += 1
    return sorted(out.values(), key=lambda a: -a["resources"])[:MAX_ACCOUNTS]


def masked(a: dict | None, key: str) -> str:
    """How the audit trail names an account: the last characters of its id (or name) and the start of its key."""
    ident = (a or {}).get("account_id") or (a or {}).get("account") or ""
    tail = f"ending {ident[-4:]}, " if len(ident) > 8 else ""
    return f"{tail}key {key[:12]}"


async def resolve(db: AsyncSession, account: str) -> tuple[str, dict | None]:
    """(the account's key, the account) from its key, id or name. Raises ValueError for an account CTEM hasn't seen
    and that has no classification to clear."""
    from api.core.encryption import search_hash
    accounts = await known(db)
    by_key = {a["key"]: a for a in accounts}
    if account in by_key:
        return account, by_key[account]
    for a in accounts:
        if account in (a["account_id"], a["account"]) or search_hash(account) == a["key"]:
            return a["key"], a
    if HASH.match(account) and account in await load(db):
        return account, None   # classified, but no resource names it any more: it can still be cleared
    raise ValueError("That cloud account isn't one CTEM has seen")


async def save(db: AsyncSession, account: str, level: str | None) -> tuple[str | None, str | None, str, dict | None]:
    """Set (or clear, with None) one account's level, and give its resources that criticality now (one bounded
    UPDATE by the indexed key). Returns (before, after, key, account). Raises ValueError with a sentence."""
    from api.core.priority_inputs import SRC_ACCOUNT
    from api.models.priority import DevicePriority as DP
    from api.models.settings import AppSetting
    if not ACCOUNT.match(account or "") or (level is not None and level not in LEVELS):
        raise ValueError("Pick High, Medium or Low for a known cloud account")
    key, acct = await resolve(db, account)
    if level is not None and acct is None:
        raise ValueError("That cloud account isn't one CTEM has seen")
    classes = await load(db)
    if level is not None and key not in classes and len(classes) >= MAX_ACCOUNTS:
        raise ValueError(f"Classify at most {MAX_ACCOUNTS} accounts")
    before = classes.get(key)
    if level is None:
        classes.pop(key, None)
    else:
        classes[key] = level
    row = await _row(db)
    if row is None:
        db.add(AppSetting(key=KEY, value=json.dumps(classes), is_sensitive=False))
    else:
        row.value = json.dumps(classes)
    if before != level:
        from datetime import datetime, timezone
        await db.execute(update(DP).where(DP.account_hash == key).values(
            criticality=level, source=SRC_ACCOUNT if level else None, updated_at=datetime.now(timezone.utc)))
    await db.flush()
    return before, level, key, acct
