"""Scheduled Splunk rules: a Threat Curated Rule of kind splunk with "notable" set to hourly or daily also runs on its
own and turns each row it returns into an alert, so the findings a hunt would surface are waiting without one.
Each rule runs by itself, read-only behind the hunt's SPL gate, and keeps a capped number of rows. A row's id comes
from the rule and the row's words (never its counts or times), so the same finding updates in place."""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select

log = logging.getLogger("open-ctem.hunt")

MAX_ROWS = 50                       # alerts one rule can raise per run
RUN_SECONDS = 120                   # past this, one slow rule gives up and the next one runs
KEEP_PER_RULE = 500                 # alerts one rule keeps; past this its oldest go, so EDR alerts are never crowded out
MAX_RULES = 20                      # per hourly run, so a run always ends before the next; the rest go next hour
WINDOW = {"hourly": ("-65m@m", 1), "daily": ("-24h@h", 24)}   # earliest, and hours between runs
RUNS_KEY = "splunk_notable_runs"
RETENTION_KEY = "splunk_alert_retention_days"
RETENTION_DAYS = 90
_VOLATILE = re.compile(r"time|first|last|seen|count|earliest|latest|^dc|^sum|^avg|^min|^max", re.I)


def row_id(rule_id: str, row: dict) -> str:
    """Stable per finding: the rule plus the row's text fields, leaving out counts, times and Splunk's own fields."""
    parts = []
    for k in sorted(row):
        v = row[k]
        if k.startswith("_") or _VOLATILE.search(k):
            continue
        text = json.dumps(v, sort_keys=True) if isinstance(v, (list, dict)) else str(v)
        try:
            float(text)
            continue   # a number moves between runs
        except ValueError:
            parts.append(f"{k}={text}")
    return hashlib.sha256(f"{rule_id}|{'|'.join(parts)}".encode()).hexdigest()[:32]


def _tidy(row: dict) -> dict:
    out = {}
    for k, v in list(row.items())[:30]:
        if k.startswith("_") and k != "_time":
            continue
        out[str(k)[:60]] = [str(x)[:300] for x in v[:10]] if isinstance(v, list) else str(v)[:500]
    return out


def _host(row: dict):
    for k in ("host", "dest", "ComputerName", "hostname", "src"):
        v = row.get(k)
        if isinstance(v, list):
            v = v[0] if v else None
        if v not in (None, "", "-"):
            return str(v)[:255]
    return None


async def _get(db, key: str):
    from api.models.settings import AppSetting
    return (await db.execute(select(AppSetting).where(AppSetting.key == key))).scalar_one_or_none()


async def _put(db, key: str, value: str, touch: bool = False) -> None:
    """touch: mark it seen now even when nothing changed, so retention counts from the last hit."""
    from api.models.settings import AppSetting
    row = await _get(db, key) or AppSetting(key=key, is_sensitive=False)
    if row.value != value or touch:
        row.value = value
        if touch:
            row.updated_at = datetime.utcnow()
        db.add(row)


def _prefix(rule_id: str) -> str:
    return f"threat_alert_splunk_r{str(rule_id).replace('-', '')[:12]}_"


async def _store(db, rule, rows: list[dict]) -> int:
    from api.models.settings import AppSetting
    n, prefix = 0, _prefix(rule.id)
    for r in rows[:MAX_ROWS]:
        key = f"{prefix}{row_id(str(rule.id), r)}"
        await _put(db, key, json.dumps({
            "source": "splunk", "id": key, "severity": rule.severity, "hostname": _host(r),
            "description": rule.name, "rule_id": str(rule.id), "detected_at": str(r.get("_time") or "")[:40] or None,
            "raw": _tidy(r)}), touch=True)
        n += 1
    await db.flush()
    like = prefix.replace("_", "\\_") + "%"
    old = (await db.execute(select(AppSetting.id).where(AppSetting.key.like(like, escape="\\"))
                            .order_by(AppSetting.updated_at.desc()).offset(KEEP_PER_RULE))).scalars().all()
    if old:
        await db.execute(delete(AppSetting).where(AppSetting.id.in_(old)))
    return n


async def run_due(db, now: datetime | None = None) -> dict:
    """Every scheduled Splunk rule whose turn it is. Returns {rule id: alerts raised or an error word}."""
    from api.hunt.engine import _enabled
    from api.hunt.spl_guard import vet_spl
    from api.integrations.base import get_connector
    from api.models.threat_rule import ThreatRule
    now = now or datetime.now(timezone.utc)
    cfg = (await _enabled(db, ["splunk"], live=True) or [None])[0]
    if cfg is None:
        return {}
    rules = [r for r in (await db.execute(select(ThreatRule).where(ThreatRule.enabled.is_(True),
                                                                    ThreatRule.kind == "splunk"))).scalars()
             if (r.match or {}).get("notable") in WINDOW]
    if not rules:
        return {}
    state_row = await _get(db, RUNS_KEY)
    try:
        runs = json.loads(state_row.value) if state_row and state_row.value else {}
    except ValueError:
        runs = {}
    def due(rule) -> datetime | None:
        """None when it is this rule's turn, else when it last ran."""
        try:
            last = datetime.fromisoformat(runs.get(str(rule.id), ""))
        except ValueError:
            return None
        hours = WINDOW[rule.match["notable"]][1]
        return last if last.tzinfo and now - last < timedelta(hours=hours, minutes=-5) else None   # beat jitter
    splunk = get_connector("splunk", cfg.config)
    out = {}
    for rule in [r for r in rules if due(r) is None][:MAX_RULES]:
        earliest = WINDOW[rule.match["notable"]][0]
        runs[str(rule.id)] = now.isoformat()
        try:
            spl = vet_spl(rule.match["spl"], max_rows=MAX_ROWS)   # checked again: the rule may predate a stricter gate
            rows = await asyncio.wait_for(splunk.run_search(spl, earliest=earliest, latest="now", max_rows=MAX_ROWS),
                                          RUN_SECONDS)
        except Exception as exc:
            log.warning("scheduled Splunk rule %s failed: %s", rule.id, type(exc).__name__)
            out[str(rule.id)] = "failed"
            continue
        if len(rows) < int(rule.match.get("min_rows") or 1):
            out[str(rule.id)] = 0
            continue
        out[str(rule.id)] = await _store(db, rule, rows)
        rule.hits, rule.last_hit_at = (rule.hits or 0) + 1, now
    live = {str(r.id) for r in rules}
    await _put(db, RUNS_KEY, json.dumps({k: v for k, v in runs.items() if k in live}))
    await db.commit()
    return out


async def prune(db, now: datetime | None = None) -> int:
    """Splunk alerts nobody has seen again within the retention (days, AppSetting splunk_alert_retention_days)."""
    from api.models.settings import AppSetting
    row = await _get(db, RETENTION_KEY)
    try:
        days = int(row.value) if row and row.value else RETENTION_DAYS
    except ValueError:
        days = RETENTION_DAYS
    days = max(7, min(days, 3650))
    cutoff = (now or datetime.now(timezone.utc)).replace(tzinfo=None) - timedelta(days=days)
    res = await db.execute(delete(AppSetting).where(AppSetting.key.like("threat\\_alert\\_splunk\\_%", escape="\\"),
                                                    AppSetting.updated_at < cutoff))
    await db.commit()
    return res.rowcount or 0
