"""Every finished NodeZero pentest and the attack impacts it proved, kept after they're fixed (api/models/risk.py
PentestRun), so a report can count impacts per month. AttackPath (api/integrations/horizon3_story.py) keeps only
what's real now; this keeps the history: each impact's type and severity, and whether it's still open, judged
again on every sync from NodeZero's open weaknesses by the (host, weakness) pairs it ran through. A fixed impact
keeps only its type, severity and pentest date: its pairs are dropped, like every other fixed pentest result."""
from __future__ import annotations

from sqlalchemy import select

from api.integrations.horizon3_story import _when, is_active

SOURCE = "horizon3"
SEVERITIES = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "low", "informational": "low"}
MAX_IMPACTS = 500   # per pentest


def finished(op: dict) -> bool:
    return str(op.get("state") or "").lower() in ("done", "complete", "completed", "ended")


def _n(v) -> int:
    return v if isinstance(v, int) and 0 <= v < 10_000_000 else 0


def severity(v) -> str:
    return SEVERITIES.get(str(v or "").strip().lower(), "low")


def impacts_of(paths: list[dict]) -> list[dict]:
    """A pentest's attack paths as impacts: type, severity and the pairs that decide whether it's still open."""
    out = []
    for p in paths[:MAX_IMPACTS]:
        pairs = sorted({(str(w.get("ip") or ""), str(w.get("vuln_id") or "")[:200]) for w in p.get("weaknesses") or []
                        if w.get("ip") and w.get("vuln_id")})
        out.append({"id": str(p.get("uuid") or "")[:64], "type": str(p.get("impact_type") or "")[:64] or None,
                    "severity": severity(p.get("severity")), "pairs": [list(x) for x in pairs[:40]], "open": True})
    return out


async def known(db) -> dict:
    """op_id -> PentestRun for every pentest already kept."""
    from api.models.risk import PentestRun
    return {r.op_id: r for r in (await db.execute(select(PentestRun).where(PentestRun.source == SOURCE))).scalars()}


async def record(db, runs: dict, op: dict, paths: list[dict] | None):
    """Keep one finished pentest; paths: its attack paths when they were read this sync, else None (kept as is)."""
    from api.models.risk import PentestRun
    oid = str(op.get("op_id") or "")[:64]
    if not oid or not finished(op):
        return None
    row = runs.get(oid)
    if row is None:
        row = PentestRun(source=SOURCE, op_id=oid, impacts=[])
        db.add(row)
        runs[oid] = row
    row.name = str(op.get("name") or "")[:200] or None
    row.completed_at = _when(op.get("completed_at")) if op.get("completed_at") else None
    row.impacts_count, row.weaknesses_count = _n(op.get("impacts_count")), _n(op.get("weaknesses_count"))
    if paths is not None:
        row.impacts, row.impacts_read = impacts_of(paths), True
    elif not row.impacts_count:
        row.impacts_read = True   # nothing to read
    return row


def needs_paths(runs: dict, op: dict) -> bool:
    """A finished pentest with impacts whose attack paths were never kept: read them once (history back-fill)."""
    row = runs.get(str(op.get("op_id") or ""))
    return finished(op) and bool(op.get("impacts_count")) and (row is None or not row.impacts_read)


def judge(runs: dict, still_open: set | None, recent) -> int:
    """Mark each kept impact open or fixed from NodeZero's open weaknesses now; returns how many are open. With no
    series from the API (still_open None) nothing can be judged, so nothing changes."""
    if still_open is None:
        return sum(1 for r in runs.values() for i in r.impacts or [] if i.get("open"))
    n = 0
    for r in runs.values():
        imps = [dict(i) for i in r.impacts or []]
        changed = False
        for i in imps:
            if i.get("open") is False:   # fixed stays fixed (a new pentest that finds it again proves a new impact)
                continue
            now = is_active([tuple(x) for x in i.get("pairs") or []], r.completed_at.isoformat() if r.completed_at else None,
                            still_open, recent)
            changed |= now != i.get("open")
            i["open"] = now
            if not now:   # a fixed result keeps no hosts or weaknesses (README: fixed pentest results are removed)
                i["pairs"] = []
            n += now
        if changed:
            r.impacts = imps   # a new list, so the encrypted column is written
    return n
