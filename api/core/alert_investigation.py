"""Where an alert's investigation (api/hunt/alert_investigate.py) is kept: one encrypted setting per alert, since it
names the user, their addresses and what they did. Read only by people who work alerts; kept 30 days."""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select

log = logging.getLogger("open-ctem.alert_investigation")
PREFIX = "alert_investigation_"
KEEP_DAYS = 30
STALE_RUN = timedelta(minutes=5)   # a run this old that never finished counts as failed


def key(alert_id: str) -> str:
    return PREFIX + hashlib.sha256(alert_id.encode()).hexdigest()[:40]


async def load(db, alert_id: str) -> dict | None:
    from api.core.encryption import decrypt
    from api.models.settings import AppSetting
    k = key(alert_id)
    row = (await db.execute(select(AppSetting).where(AppSetting.key == k))).scalar_one_or_none()
    if row is None or not row.value:
        return None
    try:
        got = json.loads(decrypt(row.value, kind="alert_investigation", context=k))
    except Exception:  # noqa: BLE001 -- unreadable: treated as never run
        log.warning("investigation unreadable for %s", k)
        return None
    return got if got.get("alert_id") == alert_id else None


async def save(db, alert_id: str, data: dict) -> None:
    from api.core.encryption import encrypt
    from api.models.settings import AppSetting
    k = key(alert_id)
    row = (await db.execute(select(AppSetting).where(AppSetting.key == k))).scalar_one_or_none()
    row = row or AppSetting(key=k, is_sensitive=True)
    row.value = encrypt(json.dumps({**data, "alert_id": alert_id}, default=str), kind="alert_investigation", context=k)
    db.add(row)
    await db.commit()


def running(got: dict | None) -> bool:
    if not got or got.get("status") != "running":
        return False
    try:
        return datetime.now(timezone.utc) - datetime.fromisoformat(got["started"]) < STALE_RUN
    except (KeyError, ValueError):
        return False


async def stored_alert(db, alert_id: str) -> tuple[dict | None, dict]:
    """The stored alert (one item of a list for ids ending #n) and its opened detail; a Watch finding shaped as one."""
    from api.models.settings import AppSetting
    if alert_id.startswith("hunt_watch:"):
        from api.hunt import watch_actions as wa
        found = await wa.issue(db, alert_id.removeprefix("hunt_watch:"))
        return (wa.as_alert(found) if found else None), {}
    base, _, n = alert_id.partition("#")
    row = (await db.execute(select(AppSetting).where(AppSetting.key == base))).scalar_one_or_none()
    try:
        val = json.loads(row.value) if row and row.value else None
    except ValueError:
        return None, {}
    if isinstance(val, list):
        val = val[int(n)] if n.isdigit() and int(n) < len(val) else None
    elif n:
        val = None
    if not isinstance(val, dict):
        return None, {}
    detail = {}
    if val.get("detail_enc"):
        from api.routes.threat import _detail
        detail = await _detail(db, base)
    return val, detail


async def run_and_save(db, alert_id: str) -> None:
    from api.hunt.alert_investigate import run
    item, detail = await stored_alert(db, alert_id)
    started = (await load(db, alert_id) or {}).get("started")
    try:
        out = {"status": "error", "error": "The alert is gone."} if item is None else await run(db, alert_id, item, detail)
    except Exception as exc:  # noqa: BLE001 -- the page shows a short reason; the log has the rest
        log.warning("investigation failed for %s: %s", alert_id[:80], type(exc).__name__)
        out = {"error": "The investigation stopped on an error. Try again, or check the Splunk integration."}
    out = {**out, "status": "error" if out.get("error") else "done", "started": started}
    await save(db, alert_id, out)


async def prune(db) -> int:
    from api.models.settings import AppSetting
    cut = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=KEEP_DAYS)
    res = await db.execute(delete(AppSetting).where(AppSetting.key.like(PREFIX + "%"), AppSetting.updated_at < cut))
    await db.commit()
    return res.rowcount or 0
