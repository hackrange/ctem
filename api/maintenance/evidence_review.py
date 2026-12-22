"""Stored GRC check results that were measured at thresholds other than today's (api/grc/evidence.py).
# python -m api.maintenance.evidence_review            lists them, per check
# python -m api.maintenance.evidence_review --delete   removes them from the history

Before 1.134.3 a run with thresholds given in the request was kept as the check's evidence, so anyone who could
view GRC could store a pass or a fail. Those rows are still in the history. A row also shows here when a curated
rule has moved the check's thresholds since it was measured, which is honest history: read the list before
deleting. Results from an earlier version of a check are counted and never removed (its thresholds may have been
different then). The next scheduled run records each check again at its own thresholds either way."""
from __future__ import annotations

import asyncio
import sys

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession


def _own(thresholds: dict | None) -> dict:
    return {k: v for k, v in (thresholds or {}).items() if not k.startswith("_")}


async def run(db: AsyncSession, remove: bool = False) -> dict[str, list[dict]]:
    from api.models.grc import GrcCheckResult
    from api.rules.apply import active_rules, combine
    from api.rules.custom import all_checks
    found: dict[str, list[dict]] = {}
    for name, check in (await all_checks(db)).items():
        try:
            _, moved, _, _ = combine(await active_rules(db, name))
            today = check.parse(moved)
        except ValueError:
            print(f"{name}: skipped, a curated rule sets a threshold the check no longer allows")
            continue
        rows = (await db.execute(select(GrcCheckResult.id, GrcCheckResult.result, GrcCheckResult.thresholds, GrcCheckResult.measured_at,
                                        GrcCheckResult.check_version)
                                 .where(GrcCheckResult.check_type == name).order_by(GrcCheckResult.measured_at))).all()
        odd = [r for r in rows if _own(r.thresholds) != today and r.check_version == check.version]
        older = sum(1 for r in rows if _own(r.thresholds) != today and r.check_version != check.version)
        if older:
            print(f"{name}: {older} result(s) from an earlier version of the check, left alone")
        if not odd:
            continue
        found[name] = [{"at": r.measured_at.isoformat(), "result": r.result, "thresholds": _own(r.thresholds)} for r in odd]
        if remove:
            from api.models.settings import AuditLog
            ids = [r.id for r in odd]
            for i in range(0, len(ids), 1000):
                await db.execute(delete(GrcCheckResult).where(GrcCheckResult.id.in_(ids[i:i + 1000])))
            db.add(AuditLog(actor_username="maintenance", action="grc.evidence_removed", resource_type="grc_check", resource_id=name[:36],
                            detail=f"{len(ids)} stored result(s) measured at other thresholds removed (evidence_review --delete)"))
    if remove:
        await db.commit()
    return found


async def _main(remove: bool) -> None:
    from api.core import db as core_db
    core_db.init_db_worker()
    async with core_db._session_factory() as db:
        found = await run(db, remove)
    for name, rows in found.items():
        print(f"{name}: {len(rows)} result(s) at other thresholds, {rows[0]['at'][:10]} to {rows[-1]['at'][:10]}")
        for r in rows[-5:]:
            print(f"    {r['at'][:16]}  {r['result']:<6} {r['thresholds']}")
    total = sum(len(v) for v in found.values())
    print(f"{total} result(s) {'removed' if remove else 'found; run again with --delete to remove them'}." if total
          else "Every stored result was measured at its check's own thresholds.")


if __name__ == "__main__":
    asyncio.run(_main("--delete" in sys.argv[1:]))
