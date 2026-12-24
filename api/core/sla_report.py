"""SLA report: how findings did against their SLA in a chosen date range, for reporting breaches.

Which findings: those whose SLA due date (first found + the SLA days for their severity, Vulnerabilities > Change SLAs)
falls in the range, or, by choice, those first found or fixed in it. Each one is:
  met       fixed on or before its due date
  late      fixed after its due date (a breach)
  overdue   still open and past its due date (a breach)
  on_track  still open, due date not reached yet
Findings closed as accepted risk, false positive or merged aren't counted; neither are Contained or Not In Scope
devices (vuln_dashboard._where). A finding is fixed on its last sighting, as everywhere else (api/core/finding_age.py).
The same filters as the Vulnerability dashboard, allow-listed there; scoped viewers get their own assets only."""
from __future__ import annotations

import time
from datetime import date, datetime, time as dtime, timedelta, timezone

from sqlalchemy import Date, and_, case, cast, func, literal_column, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core import vuln_dashboard as vd
from api.models.device import Device
from api.models.vuln import Finding, FindingStatus, Vulnerability

BASES = ("due", "found", "fixed")
OUTCOMES = ("met", "late", "overdue", "on_track")
BREACH = ("late", "overdue")
SEVERITIES = ("critical", "high", "medium", "low")
MAX_DAYS = 1096           # three years in one report
AHEAD_DAYS = 366          # a range may run into the future (what falls due next)
_TTL, _MAX_CACHED = 1200, 64   # seconds a report is kept; the worker rebuilds the common ones every 15 minutes
_cache: dict[str, tuple[float, dict]] = {}   # this process's copy, when Redis can't be reached
WORK_MEM, WORKERS = "256MB", 8   # per SLA query: sorts in memory, 8 parallel workers (more aren't used on this table)


def window(start: date, end: date, today: date | None = None) -> tuple[datetime, datetime]:
    """[start 00:00, end+1 00:00) in UTC; ValueError for a range that's backwards, too long or too far ahead."""
    today = today or datetime.now(timezone.utc).date()
    if end < start:
        raise ValueError("The range ends before it starts.")
    if (end - start).days >= MAX_DAYS:
        raise ValueError("Pick a range of three years or less.")
    if end > today + timedelta(days=AHEAD_DAYS):
        raise ValueError("The range can run at most a year ahead.")
    lo = datetime.combine(start, dtime.min, tzinfo=timezone.utc)
    return lo, datetime.combine(end + timedelta(days=1), dtime.min, tzinfo=timezone.utc)


def _sqlite(db: AsyncSession) -> bool:
    return db.bind.dialect.name == "sqlite"


def _days(db, a, b):
    """Days from a to b (fractional)."""
    if _sqlite(db):
        return func.julianday(b) - func.julianday(a)
    return func.extract("epoch", b - a) / 86400.0


def _sla_days(sla: dict[str, int]):
    sev = vd._sev()
    # inlined integers (from the install's settings, already range-checked): the same expression can then appear in
    # SELECT and GROUP BY without Postgres seeing two different parameters
    return case(*[(sev == s, literal_column(str(int(sla[s])))) for s in SEVERITIES[:3]], else_=literal_column(str(int(sla["low"]))))


def _plus_days(db, col, days):
    if _sqlite(db):
        return func.date(col, func.printf("+%d days", days))
    return cast(col + func.make_interval(0, 0, 0, days), Date)


def _day(db, col):
    return func.date(col) if _sqlite(db) else cast(col, Date)


def base(db: AsyncSession, lo: datetime, hi: datetime, basis: str, sla: dict[str, int], filters: list):
    """One row per counted finding: severity, outcome, report day, days over (or under) its SLA, source, device, vuln."""
    sev, days = vd._sev(), _sla_days(sla)
    now = func.datetime("now") if _sqlite(db) else func.now()
    fixed_at = func.coalesce(Finding.last_seen, Finding.first_detected)
    fixed = Finding.status == FindingStatus.remediated
    took, age = _days(db, Finding.first_detected, fixed_at), _days(db, Finding.first_detected, now)
    outcome = case((and_(fixed, took <= days), "met"), (fixed, "late"), (age > days, "overdue"), else_="on_track")
    over = case((fixed, took - days), else_=age - days)
    if basis == "found":
        when, day = and_(Finding.first_detected >= lo, Finding.first_detected < hi), _day(db, Finding.first_detected)
    elif basis == "fixed":
        when, day = and_(fixed, fixed_at >= lo, fixed_at < hi), _day(db, fixed_at)
    else:   # due in the range: first found in [lo - sla, hi - sla) for its severity
        when = or_(*[and_(sev == s, Finding.first_detected >= lo - timedelta(days=sla[s]),
                          Finding.first_detected < hi - timedelta(days=sla[s])) for s in SEVERITIES])
        day = _plus_days(db, Finding.first_detected, days)
    return (select(sev.label("sev"), outcome.label("outcome"), day.label("day"), over.label("over"), days.label("sla"),
                   Finding.source.label("source"), Finding.device_id.label("device_id"), Finding.vuln_id.label("vuln_id"),
                   Finding.first_detected.label("first"), case((fixed, fixed_at), else_=None).label("fixed_at"))
            .join(Vulnerability, Vulnerability.id == Finding.vuln_id)
            .where(Finding.status.in_((FindingStatus.open, FindingStatus.in_progress, FindingStatus.remediated)),
                   Finding.first_detected.is_not(None), when, *filters)
            .subquery("s"))


def _bucket(d: date, monthly: bool) -> str:
    return d.replace(day=1).isoformat() if monthly else (d - timedelta(days=d.weekday())).isoformat()


def _as_date(v) -> date | None:
    if v is None:
        return None
    if isinstance(v, datetime):
        return v.date()
    if isinstance(v, date):
        return v
    try:
        return date.fromisoformat(str(v)[:10])
    except ValueError:
        return None


def shape(rows, lo: datetime, hi: datetime) -> dict:
    """The page's numbers from (sev, outcome, day, source, count, days over, days taken) rows. Days taken (first found
    to fixed) count only for fixed findings (met or late): MTTR, mean time to remediate, overall and per week or month."""
    monthly = (hi - lo).days > 120
    k = dict.fromkeys(OUTCOMES, 0)
    by_sev = {s: dict.fromkeys(OUTCOMES, 0) for s in SEVERITIES}
    by_src: dict[str, dict] = {}
    buckets: dict[str, dict] = {}
    over_sum = 0.0
    first = lo.date()
    b, last = first, (hi - timedelta(days=1)).date()
    while b <= last:   # every bucket in the range, empty ones too
        buckets.setdefault(_bucket(b, monthly), {**{s: 0 for s in SEVERITIES}, "met": 0, "breached": 0, "fixed": 0, "took": 0.0})
        b += timedelta(days=1)
    fixed_n, took_sum = 0, 0.0
    for sev, outcome, day, src, n, over, took in rows:
        n = int(n or 0)
        sev = sev if sev in by_sev else "low"
        k[outcome] += n
        by_sev[sev][outcome] += n
        s = by_src.setdefault(src or "unknown", dict.fromkeys(OUTCOMES, 0))
        s[outcome] += n
        d = _as_date(day)
        if d is not None:
            bk = buckets.setdefault(_bucket(d, monthly), {**{x: 0 for x in SEVERITIES}, "met": 0, "breached": 0, "fixed": 0, "took": 0.0})
            if outcome in ("met", "late"):
                bk["fixed"] += n
                bk["took"] += float(took or 0)
            if outcome in BREACH:
                bk[sev] += n
                bk["breached"] += n
            elif outcome == "met":
                bk["met"] += n
        if outcome in BREACH:
            over_sum += float(over or 0)
        if outcome in ("met", "late"):
            fixed_n += n
            took_sum += float(took or 0)
    breached = k["late"] + k["overdue"]
    decided = k["met"] + breached   # on track ones aren't decided yet

    def pct(met, br):
        return round(100.0 * met / (met + br), 1) if met + br else None
    return {
        "kpis": {"counted": sum(k.values()), "met": k["met"], "late": k["late"], "overdue": k["overdue"], "on_track": k["on_track"],
                 "breached": breached, "compliance": pct(k["met"], breached),
                 "avg_days_over": round(over_sum / breached, 1) if breached else None, "decided": decided,
                 "mttr": round(took_sum / fixed_n, 1) if fixed_n else None, "fixed": fixed_n},
        "by_severity": [{"severity": s, **v, "breached": v["late"] + v["overdue"], "compliance": pct(v["met"], v["late"] + v["overdue"])}
                        for s, v in by_sev.items()],
        "by_source": sorted(({"source": s, **v, "breached": v["late"] + v["overdue"], "compliance": pct(v["met"], v["late"] + v["overdue"])}
                             for s, v in by_src.items()), key=lambda r: -r["breached"]),
        "buckets": {"unit": "month" if monthly else "week", "keys": sorted(buckets),
                    **{s: [buckets[b][s] for b in sorted(buckets)] for s in (*SEVERITIES, "met", "breached", "fixed")},
                    "mttr": [round(buckets[b]["took"] / buckets[b]["fixed"], 1) if buckets[b]["fixed"] else None for b in sorted(buckets)]},
    }


async def tune(db: AsyncSession) -> None:
    """For this transaction only: more sort memory and parallel workers, so one report uses more of a big host."""
    if not _sqlite(db):
        from sqlalchemy import text
        await db.execute(text(f"SET LOCAL work_mem = '{WORK_MEM}'"))
        await db.execute(text(f"SET LOCAL max_parallel_workers_per_gather = {int(WORKERS)}"))


def _ck(kind: str, key: tuple) -> str:
    import hashlib
    return f"sla:{kind}:" + hashlib.sha256(repr(key).encode()).hexdigest()


_down = {"until": 0.0}   # Redis unreachable: this process's copy only, for a minute, instead of waiting on each call


def _redis():
    if time.monotonic() < _down["until"]:
        return None
    try:
        import redis.asyncio as aioredis

        from api.core.config import get_settings
        return aioredis.from_url(get_settings().redis_url, decode_responses=True, socket_connect_timeout=1, socket_timeout=2)
    except Exception:   # noqa: BLE001 - no Redis: this process's own copy
        return None


async def cache_get(kind: str, key: tuple):
    """A kept answer for this key from any app process (Redis), or this process's own copy."""
    import json
    ck = _ck(kind, key)
    r = _redis()
    if r is not None:
        try:
            raw = await r.get(ck)
            if raw:
                return json.loads(raw)
        except Exception:   # noqa: BLE001
            _down["until"] = time.monotonic() + 60
        finally:
            await r.aclose()
    hit = _cache.get(ck)
    return hit[1] if hit and time.monotonic() - hit[0] < _TTL else None


async def cache_put(kind: str, key: tuple, value) -> None:
    import json
    ck = _ck(kind, key)
    if len(_cache) >= _MAX_CACHED:
        _cache.pop(min(_cache, key=lambda x: _cache[x][0]))
    _cache[ck] = (time.monotonic(), value)
    r = _redis()
    if r is not None:
        try:
            await r.set(ck, json.dumps(value, default=str), ex=_TTL)
        except Exception:   # noqa: BLE001
            _down["until"] = time.monotonic() + 60
        finally:
            await r.aclose()


async def _both(db: AsyncSession, first, second):
    """Runs two queries at the same time, the second in its own session (one after the other on SQLite)."""
    import asyncio

    from api.core import db as dbm
    if _sqlite(db) or dbm._session_factory is None:
        return await first(db), await second(db)
    async with dbm._session_factory() as other:
        await tune(other)
        return await asyncio.gather(first(db), second(other))


async def summary(db: AsyncSession, lo: datetime, hi: datetime, basis: str, sla: dict[str, int], filters: list,
                  key: tuple | None = None, fresh: bool = False) -> dict:
    """Counts, by severity, source and week or month, and the assets with the most breaches. Kept 20 minutes per
    key for every app process; fresh=True builds it again (the worker's refresh)."""
    if key is not None and not fresh:
        hit = await cache_get("sum", key)
        if hit is not None:
            return hit
    await tune(db)

    async def counts(s_db):
        s = base(s_db, lo, hi, basis, sla, filters)
        # days taken = days over + SLA days, for fixed ones (met or late); the open ones' sum is ignored in shape()
        return (await s_db.execute(select(s.c.sev, s.c.outcome, s.c.day, s.c.source, func.count(), func.sum(s.c.over),
                                          func.sum(s.c.over + s.c.sla)).group_by(s.c.sev, s.c.outcome, s.c.day, s.c.source))).all()

    async def worst(s_db):
        s = base(s_db, lo, hi, basis, sla, filters)
        return (await s_db.execute(select(s.c.device_id, func.count().label("n"), func.max(s.c.over),
                                          func.sum(case((s.c.sev == "critical", 1), else_=0)))
                                   .where(s.c.outcome.in_(BREACH)).group_by(s.c.device_id)
                                   .order_by(func.count().desc(), s.c.device_id).limit(15))).all()
    rows, top = await _both(db, counts, worst)
    out = shape(rows, lo, hi)
    names = {}
    if top:
        names = {str(i): (h, t.value if hasattr(t, "value") else str(t)) for i, h, t in (await db.execute(
            select(Device.id, Device.hostname, Device.device_type).where(Device.id.in_([r[0] for r in top])))).all()}
    out["assets"] = [{"device_id": str(d), "name": (names.get(str(d)) or ("?", ""))[0], "type": (names.get(str(d)) or ("", ""))[1],
                      "breached": int(n), "critical": int(c or 0), "max_days_over": round(float(m or 0))} for d, n, m, c in top]
    out["sla_days"] = dict(sla)
    if key is not None:
        await cache_put("sum", key, out)
    return out


SORTS = {"over": "over", "first": "first", "severity": "sla"}


def breaches(db: AsyncSession, lo: datetime, hi: datetime, basis: str, sla: dict[str, int], filters: list,
             severity: str | None = None, outcome: str | None = None, sort: str = "over"):
    """The breached findings (late and still open past due), worst first; the caller pages or streams it."""
    s = base(db, lo, hi, basis, sla, filters)
    cond = [s.c.outcome.in_(BREACH)]
    if severity in SEVERITIES:
        cond.append(s.c.sev == severity)
    if outcome in BREACH:
        cond.append(s.c.outcome == outcome)
    order = {"over": [s.c.over.desc()], "first": [s.c.first.asc()], "severity": [s.c.sla.asc(), s.c.over.desc()]}[sort if sort in SORTS else "over"]
    return (select(s.c.sev, s.c.outcome, s.c.over, s.c.sla, s.c.first, s.c.fixed_at, s.c.source, s.c.device_id, s.c.vuln_id,
                   Device.hostname, Device.device_type, Vulnerability.cve_id, Vulnerability.title,
                   Device.mac_address, Device.loc_city, Device.loc_state, Device.loc_office, Device.loc_site)
            .join(Device, Device.id == s.c.device_id).join(Vulnerability, Vulnerability.id == s.c.vuln_id)
            .where(*cond).order_by(*order, s.c.device_id, s.c.vuln_id))


def row(r) -> dict:
    sev, outcome, over, sla, first, fixed_at, source, did, vid, host, dtype, cve, title, mac, city, state, office, site = r
    first_d = _as_date(first)
    return {"severity": sev, "outcome": outcome, "days_over": max(0, round(float(over or 0))), "sla_days": int(sla or 0),
            "first_found": first_d.isoformat() if first_d else None,
            "due": (first_d + timedelta(days=int(sla or 0))).isoformat() if first_d else None,
            "fixed": (_as_date(fixed_at).isoformat() if _as_date(fixed_at) else None), "source": source,
            "device_id": str(did), "asset": host, "asset_type": dtype.value if hasattr(dtype, "value") else str(dtype or ""),
            "vuln_id": str(vid), "cve": cve, "title": title, "mac_address": mac,
            "location": ", ".join(x for x in (city, state) if x) or office or site or None}
