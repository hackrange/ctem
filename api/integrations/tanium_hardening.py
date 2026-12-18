"""Configuration benchmark results from Tanium Comply: each endpoint's CIS findings, kept as the device's pass and
fail counts and the rules it fails. Off by default; a full pass once a day (the findings are large). Only CIS
standards are read. A finding Tanium itself excepts is left out; errors and unknowns count as neither pass nor fail."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core import hardening as h

log = logging.getLogger("open-ctem.tanium")

SOURCE = "tanium"
KEY_AT = "tanium.hardening_at"
EVERY_HOURS = 20
STALE_DAYS = 30
_PAGE = 50
_FIELDS = "name compliance { complianceFindings { state standard standardVersion profile rule excepted lastScanDate } }"
MAX_RULES = 2000   # per endpoint, well past any benchmark


def on(config: dict | None) -> bool:
    return (config or {}).get("pull_hardening") is True


def _txt(v, n: int) -> str:
    v = str(v or "").strip()
    return "" if v.startswith("[") else v[:n]


def _when(v) -> datetime | None:
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def result(node: dict) -> dict | None:
    """One endpoint's CIS result: counts, the benchmark it was mostly judged by, and the rules it fails (key: title)."""
    found = [f for f in ((node.get("compliance") or {}).get("complianceFindings") or [])[:MAX_RULES]
             if isinstance(f, dict) and _txt(f.get("standard"), 200).startswith("CIS ") and h.rule_key(_txt(f.get("rule"), 512))]
    if not found:
        return None
    states: dict[str, tuple] = {}   # one verdict per rule: a rule two benchmarks carry fails if either says so
    bench: dict[tuple, int] = {}
    scanned = None
    for f in found:
        if f.get("excepted") is True:
            continue
        state = str(f.get("state") or "").strip().lower()
        if state not in ("pass", "fail"):
            continue
        title = h.clean(_txt(f.get("rule"), 512))
        key = h.rule_key(title)
        b = (_txt(f.get("standard"), 200), _txt(f.get("standardVersion"), 50), _txt(f.get("profile"), 200))
        bench[b] = bench.get(b, 0) + 1
        if state == "fail" or key not in states:
            states[key] = (state, title, b[0])
        at = _when(f.get("lastScanDate"))
        scanned = at if at and (scanned is None or at > scanned) else scanned
    if not states:
        return None
    top = max(bench, key=bench.get)
    failed = {k: t for k, (s, t, _) in states.items() if s == "fail"}
    return {"benchmark": top[0], "version": top[1] or None, "profile": top[2] or None, "total": len(states),
            "passed": len(states) - len(failed), "failed": len(failed), "failed_keys": sorted(failed), "scanned_at": scanned,
            "rules": {k: (t, b, s == "fail") for k, (s, t, b) in states.items()}}


async def due(db: AsyncSession, now: datetime) -> bool:
    from api.models.settings import AppSetting
    raw = (await db.execute(select(AppSetting.value).where(AppSetting.key == KEY_AT))).scalar_one_or_none()
    last = _when(raw) if raw else None
    return last is None or now - last >= timedelta(hours=EVERY_HOURS)


async def sync(gw, db: AsyncSession, config: dict | None, warnings: list[str], force: bool = False) -> int:
    if not on(config):
        return 0
    now = datetime.now(timezone.utc)
    if not force and not await due(db, now):
        return 0
    try:
        return await _pass(gw, db, now)
    except Exception as e:  # noqa: BLE001 -- the rest of the sync stands; the card says why
        await db.rollback()
        log.warning("Tanium benchmark results not read: %s", type(e).__name__)
        warnings.append(f"Tanium didn't return benchmark results ({type(e).__name__}); check that Comply runs a CIS "
                        "benchmark and the API token may read its findings, or turn off Pull configuration benchmarks")
        return 0


async def _pass(gw, db: AsyncSession, now: datetime) -> int:
    from api.core.device_match import find_devices
    from api.models.hardening import DeviceHardening
    rules: dict[str, dict] = {}
    count = 0
    async for page in gw.pages("endpoints", _FIELDS, _PAGE):
        got = {str(p["name"])[:253]: r for p in page if p.get("name") and (r := result(p))}
        if not got:
            continue
        hit = await find_devices(db, list(got))
        ids = {name: str(dev.id) for name, dev in hit.items() if name in got}
        have = {r.device_id: r for r in (await db.execute(select(DeviceHardening).where(
            DeviceHardening.device_id.in_(list(ids.values()) or ["-"])))).scalars()}
        seen: set[str] = set()
        for name, dev_id in ids.items():
            if dev_id in seen:   # two Tanium names for one device: the first answer stands
                continue
            seen.add(dev_id)
            r = got[name]
            row = have.get(dev_id)
            if row is None:
                row = DeviceHardening(device_id=dev_id, source=SOURCE, updated_at=now)
                db.add(row)
            row.source, row.benchmark, row.version, row.profile = SOURCE, r["benchmark"], r["version"], r["profile"]
            row.total, row.passed, row.failed, row.failed_keys = r["total"], r["passed"], r["failed"], r["failed_keys"]
            row.scanned_at, row.updated_at = r["scanned_at"], now
            for key, (title, bench, failing) in r["rules"].items():
                s = rules.setdefault(key, {"title": title, "benchmarks": set(), "assessed": 0, "failing": 0})
                s["assessed"] += 1
                s["failing"] += 1 if failing else 0
                if len(s["benchmarks"]) < 12:
                    s["benchmarks"].add(bench)
            count += 1
        await db.commit()
        db.expunge_all()
    if not count:
        return 0   # nothing read: keep what's there and try again next sync
    await _finish(db, rules, now)
    return count


async def _finish(db: AsyncSession, rules: dict[str, dict], now: datetime) -> None:
    """The rule list with this pass's fleet counts; results and rules nothing has reported for a month go."""
    from api.models.hardening import DeviceHardening, HardeningRule
    from api.models.settings import AppSetting
    have = {r.key: r for r in (await db.execute(select(HardeningRule))).scalars()}
    for key, s in rules.items():
        r = have.get(key)
        if r is None:
            r = HardeningRule(key=key, title=s["title"])
            db.add(r)
        r.title, r.benchmarks, r.assessed, r.failing, r.last_seen = s["title"], sorted(s["benchmarks"]), s["assessed"], s["failing"], now
    for key, r in have.items():
        if key not in rules:
            r.assessed = r.failing = 0
    cut = now - timedelta(days=STALE_DAYS)
    await db.execute(delete(DeviceHardening).where(DeviceHardening.source == SOURCE, DeviceHardening.updated_at < cut)
                     .execution_options(synchronize_session=False))
    await db.execute(delete(HardeningRule).where(HardeningRule.last_seen < cut).execution_options(synchronize_session=False))
    at = (await db.execute(select(AppSetting).where(AppSetting.key == KEY_AT))).scalar_one_or_none()
    if at is None:
        db.add(AppSetting(key=KEY_AT, value=now.isoformat()))
    else:
        at.value = now.isoformat()
    await db.commit()
