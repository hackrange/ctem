"""Standing hunt for the dashboard: only the issues worth interrupting someone for."""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.models.settings import AppSetting

log = logging.getLogger("open-ctem.hunt")
WATCH_KEY = "hunt_watch"
WATCH_RANGE = "7d"
WATCH_QUESTION = ("What is probably really happening that a security team must act on? Look for "
                  "corroborated attacks across sources, impossible travel, credential theft, persistence, "
                  "new admin rights, data leaving, and exploitable vulnerabilities on reachable machines "
                  "without compensating controls. Ignore isolated signals with innocent explanations.")
MAX_SHOWN = 5
# Read on every run, whatever searches are reused: a check that never looks at the alerts can't say nothing is wrong
ALWAYS = [{"source": "ctem", "table": "alerts", "filters": {}, "limit": 100, "title": "Recent alerts from every connected tool",
           "why": "The newest alerts from the EDR and other tools, so the check always weighs what they raised"}]


def _has_rows(lookups: list[dict], n) -> bool:
    try:
        n = int(n)
    except (TypeError, ValueError):
        return False
    return 1 <= n <= len(lookups) and not lookups[n - 1].get("error") and bool(lookups[n - 1].get("count"))


def worth_showing(issue: dict, lookups: list[dict] | None = None) -> bool:
    """Only probable, corroborated problems reach the dashboard. Low never does.

    With the lookups at hand, only timeline steps that cite a lookup that really
    returned rows count, so a write-up steered by text in the data can't promote
    an issue nothing in the evidence backs.
    """
    steps = issue.get("timeline", [])
    if lookups is not None:
        steps = [t for t in steps if _has_rows(lookups, t.get("lookup"))]
        if not steps:
            return False
        # corroboration is separate searches that each returned rows, never source names the write-up typed itself
        sources = len({int(t["lookup"]) for t in steps})
    else:
        sources = len({t.get("source", "").lower() for t in steps if t.get("source")})
    sev, conf = issue["severity"], issue["confidence"]
    if sev == "critical":
        return conf != "low"
    if sev == "high":
        return conf == "high" or sources >= 2
    return sev == "medium" and conf == "high" and sources >= 2


def _key(issue: dict) -> str:
    who = sorted(h.lower() for h in (issue.get("involved") or {}).get("hosts", []))
    return hashlib.sha256(f"{issue['title'].lower()}|{who}".encode()).hexdigest()[:16]


async def load_watch(db: AsyncSession) -> dict | None:
    row = (await db.execute(select(AppSetting).where(AppSetting.key == WATCH_KEY))).scalar_one_or_none()
    try:
        return json.loads(row.value) if row and row.value else None
    except ValueError:
        return None


async def run_watch(db: AsyncSession) -> dict:
    from api.hunt.engine import investigate
    result = await investigate(db, WATCH_QUESTION, WATCH_RANGE, always=ALWAYS)
    now = datetime.now(timezone.utc).isoformat()
    evidence = result.get("lookups") or []
    seen = {i["key"]: i.get("first_noticed") for i in ((await load_watch(db)) or {}).get("result", {}).get("issues", [])}
    if result.get("mode") != "ai":   # without the AI only the curated rules speak, and they're high fidelity already
        keep = [i for i in result.get("issues", []) if i.get("from_rule") and worth_showing(i, evidence)][:MAX_SHOWN]
        for i in keep:
            i["key"] = _key(i)
            i["first_noticed"] = seen.get(i["key"]) or now
        result.update(issues=keep, summary="")
        note = "" if keep else "AI is off, so only the Threat Curated Rules were checked, and none matched."
    else:
        keep = [i for i in result["issues"] if worth_showing(i, evidence)][:MAX_SHOWN]
        for i in keep:
            i["key"] = _key(i)
            i["first_noticed"] = seen.get(i["key"]) or now
        result["issues"] = keep
        note = ""
    used = {n for i in result["issues"] for n in i.get("lookups", [])}
    # Only keep the evidence the shown issues point at; renumber so the links still line up
    order = sorted(used)
    remap = {old: new for new, old in enumerate(order, 1)}
    result["lookups"] = [result["lookups"][n - 1] for n in order]
    for i in result["issues"]:
        i["lookups"] = [remap[n] for n in i.get("lookups", [])]
        for step in i.get("timeline", []):
            step["lookup"] = remap.get(step.get("lookup"))
    from api.hunt import watch_actions, watch_kept   # what people added by hand stays until someone closes it
    watch_kept.merge(result, watch_kept.live(await watch_kept.load(db), await watch_actions.closures(db)))
    try:   # find out what an unidentified web destination is before anyone reads it (api/hunt/research.py)
        from api.hunt.research import run as research
        await research(db, result)
    except Exception as e:  # noqa: BLE001 -- the Watch still saves without it
        await db.rollback()
        log.warning("Watch research skipped: %s", type(e).__name__)
    watch = {"ran_at": now, "note": note, "result": result}
    row = (await db.execute(select(AppSetting).where(AppSetting.key == WATCH_KEY))).scalar_one_or_none()
    row = row or AppSetting(key=WATCH_KEY, is_sensitive=False)
    row.value = json.dumps(watch)
    db.add(row)
    await db.commit()
    return watch
