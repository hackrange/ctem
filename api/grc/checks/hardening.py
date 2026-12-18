"""Configuration benchmark controls (CIS): devices free of critical hardening gaps, and devices that meet most of
their benchmark. Both read the last benchmark pass; a device an exception covers for a rule doesn't fail it."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import and_, or_
from sqlalchemy.ext.asyncio import AsyncSession

from api.grc.checks import BENCHMARKS, Check, Outcome, Threshold, aware, grade_high, now, pct, register
from api.models.device import Device
from api.rules.apply import device_scope

MAX_ROWS = 50000
FRESH_DAYS = 3   # the benchmark pass runs daily; older than this can't be trusted
_ACTIVE = Threshold(30, 1, 365, "a device counts as active if any source saw it within this many days")


async def _devices(db: AsyncSession, days: int) -> tuple[list[dict], str | None]:
    from api.core import hardening_view as hv
    cut = now() - timedelta(days=days)
    rows = await hv.fleet(db, and_(or_(Device.last_seen >= cut, Device.edr_last_seen >= cut, Device.ad_last_logon >= cut), device_scope()))
    if not rows:
        return [], "no benchmark results for active devices"
    newest = max(aware(r["updated_at"]) for r in rows)
    if newest < now() - timedelta(days=FRESH_DAYS):
        return [], f"benchmark results are older than {FRESH_DAYS} days, so the result can't be trusted"
    return rows, None


def _old_scans(rows: list[dict]) -> int:
    """Devices whose own benchmark scan is over a month old: their result is real but may not be current."""
    cut = now() - timedelta(days=30)
    return sum(1 for r in rows if r["scanned_at"] is not None and aware(r["scanned_at"]) < cut)


def _row(r: dict) -> dict:
    return {k: r[k] for k in ("device_id", "hostname", "os", "device_type", "last_seen", "benchmark")}


async def _critical(db: AsyncSession, t: dict, detail: bool) -> Outcome:
    from api.core import hardening_view as hv
    rows, err = await _devices(db, t["active_days"])
    if err:
        return Outcome("error", err)
    bad = [r for r in rows if r["critical"]]
    clean = len(rows) - len(bad)
    p = pct(clean, len(rows))
    by_rule: dict[str, int] = {}
    for r in bad:
        for k in r["critical"]:
            by_rule[k] = by_rule.get(k, 0) + 1
    names = await hv.titles(db, by_rule)
    top = sorted(by_rule.items(), key=lambda x: -x[1])
    out = Outcome(grade_high(p, t["pass_at"], t["warn_at"]),
                  f"{p}% of {len(rows):,} assessed devices fail no critical hardening rule; {len(bad):,} fail at least one",
                  {"assessed": len(rows), "without_critical_gaps": clean, "with_critical_gaps": len(bad), "clean_pct": p,
                   "critical_rules_failing": len(by_rule), "scans_older_than_30_days": _old_scans(rows),
                   "top_rules": [{"rule": hv.check_name(names.get(k, k)), "devices": n} for k, n in top[:10]]})
    if detail:
        out.columns = ["hostname", "os", "device_type", "last_seen", "benchmark", "critical_rules_failed", "rules"]
        out.rows = [{**_row(r), "critical_rules_failed": len(r["critical"]),
                     "rules": "; ".join(hv.check_name(names.get(k, k)) for k in r["critical"][:25])}
                    for r in sorted(bad, key=lambda r: (-len(r["critical"]), r["hostname"] or ""))[:MAX_ROWS]]
    return out


async def _adherence(db: AsyncSession, t: dict, detail: bool) -> Outcome:
    rows, err = await _devices(db, t["active_days"])
    if err:
        return Outcome("error", err)
    low = [r for r in rows if r["pct"] < t["min_pass_pct"]]
    p = pct(len(rows) - len(low), len(rows))
    pcts = sorted(r["pct"] for r in rows)
    out = Outcome(grade_high(p, t["pass_at"], t["warn_at"]),
                  f"{p}% of {len(rows):,} assessed devices pass at least {t['min_pass_pct']}% of their benchmark; "
                  f"the median device passes {pcts[len(pcts) // 2]}%",
                  {"assessed": len(rows), "meeting": len(rows) - len(low), "below": len(low), "meeting_pct": p,
                   "median_pass_pct": pcts[len(pcts) // 2], "lowest_pass_pct": pcts[0],
                   "scans_older_than_30_days": _old_scans(rows)})
    if detail:
        out.columns = ["hostname", "os", "device_type", "last_seen", "benchmark", "rules_passed", "rules_failed", "pass_pct"]
        out.rows = [{**_row(r), "rules_passed": r["passed"], "rules_failed": r["failed"], "pass_pct": r["pct"]}
                    for r in sorted(low, key=lambda r: (r["pct"], r["hostname"] or ""))[:MAX_ROWS]]
    return out


register(Check(
    "ctem_hardening_critical", "Critical hardening rules", "Share of assessed devices that fail none of the critical benchmark rules",
    1, BENCHMARKS, ("CIS 4.1", "CIS 4.2", "NIST CSF PR.PS-01", "ISO 27001 A.8.9", "SOC 2 CC6.1"),
    {"pass_at": Threshold(95, 50, 100, "pass at or above this %"), "warn_at": Threshold(80, 0, 100, "warning at or above this %"),
     "active_days": _ACTIVE}, _critical, device_scoped=True, requires=BENCHMARKS))

register(Check(
    "ctem_benchmark_adherence", "Benchmark adherence", "Share of assessed devices that pass most of their configuration benchmark",
    1, BENCHMARKS, ("CIS 4.1", "NIST CSF PR.PS-01", "ISO 27001 A.8.9", "SOC 2 CC7.1"),
    {"pass_at": Threshold(90, 50, 100, "pass at or above this %"), "warn_at": Threshold(70, 0, 100, "warning at or above this %"),
     "min_pass_pct": Threshold(80, 10, 100, "a device meets its benchmark when it passes at least this % of the rules"),
     "active_days": _ACTIVE}, _adherence, device_scoped=True, requires=BENCHMARKS))
