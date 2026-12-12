"""Run a hunt end to end: map the data, plan, search, follow leads, write it up."""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Callable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.hunt import ai as hunt_ai
from api.hunt import ctem_data, fallback, memory, question_time, window
from api.hunt.results import ctem_table, evidence_brief, for_ui, splunk_table
from api.hunt.schema import describe, load_schema, refresh_schema
from api.hunt.spl_guard import TIME_RANGES, vet_spl
from api.models.integration import IntegrationConfig, Vendor

log = logging.getLogger("open-ctem.hunt")

TIME_LABELS = {"24h": "the last 24 hours", "7d": "the last 7 days", "30d": "the last 30 days", "all": "all time"}
ALERT_VENDORS = ("crowdstrike", "sentinelone", "msdefender", "cortex_xdr", "guardicore", "fortinet", "paloalto_ngfw")
_STALE = timedelta(minutes=15)
_LABELS = {"crowdstrike": "CrowdStrike", "sentinelone": "SentinelOne", "msdefender": "Microsoft Defender",
           "cortex_xdr": "Cortex XDR", "guardicore": "Guardicore", "fortinet": "Fortinet",
           "paloalto_ngfw": "Palo Alto firewall"}


async def _enabled(db: AsyncSession, vendors, live: bool = False) -> list[IntegrationConfig]:
    rows = (await db.execute(select(IntegrationConfig).where(
        IntegrationConfig.is_enabled == True,  # noqa: E712
        IntegrationConfig.vendor.in_([Vendor(v) for v in vendors])))).scalars().all()
    # live=True means we'll query it directly, which a push-only collector can't answer
    return [c for c in rows if (c.config or {}).get("mode") != "collector"] if live else rows


async def _refresh_alert_tools(db: AsyncSession, tools: list[IntegrationConfig]) -> None:
    """Pull fresh alerts from any tool whose copy is older than 15 minutes."""
    from api.core import db as core_db
    from api.integrations.base import sync_by_id
    now = datetime.now(timezone.utc)
    for t in tools:
        last = t.last_sync_at if not t.last_sync_at or t.last_sync_at.tzinfo else t.last_sync_at.replace(tzinfo=timezone.utc)
        if last and now - last < _STALE:
            continue
        try:
            async with core_db._session_factory() as s:
                await asyncio.wait_for(sync_by_id(s, str(t.id)), timeout=45)
        except Exception:
            log.warning("hunt: could not refresh %s alerts", t.vendor.value, exc_info=True)


def _vet(lookups: list, notes: list[str]) -> list[dict]:
    ok = []
    for lk in lookups[:8]:
        if not isinstance(lk, dict):
            continue
        title = str(lk.get("title") or "Lookup")[:120]
        try:
            if lk.get("source") == "splunk":
                entry = {"source": "splunk", "title": title, "why": str(lk.get("why", ""))[:300],
                         "spl": vet_spl(str(lk.get("spl", "")))}
                span = lk.get("around") if isinstance(lk.get("around"), dict) else {}
                win = window.around([span.get("first"), span.get("last")], span.get("minutes")) if span else None
                if win:
                    entry["around"] = {"first": str(span.get("first"))[:25], "last": str(span.get("last"))[:25]}
                    entry["window"] = list(win)
                    entry["window_label"] = window.label(win)
                ok.append(entry)
            elif lk.get("source") == "ctem":
                filters = ctem_data.validate(str(lk.get("table")), lk.get("filters") or {})
                ok.append({"source": "ctem", "title": title, "why": str(lk.get("why", ""))[:300],
                           "table": lk["table"], "filters": filters, "limit": min(int(lk.get("limit") or 25), 100)})
        except (ValueError, TypeError, KeyError) as exc:
            notes.append(f"Skipped '{title}': {exc}")
    return ok


def _pin(lookups: list[dict], win) -> list[dict]:
    """Every Splunk lookup searches the question's window; a follow-up's own window around what it found stays inside it."""
    if not win:
        return lookups
    out = []
    for lk in lookups:
        if lk.get("source") == "splunk":
            a, b = lk.get("window") or (win.start, win.end)
            a, b = max(int(a), win.start), min(int(b), win.end)
            if a >= b:
                a, b = win.start, win.end
            lk = {**lk, "window": [a, b], "window_label": window.label((a, b))}
        out.append(lk)
    return out


async def _run(db: AsyncSession, splunk, lookups: list[dict], earliest: str, scope=None) -> list[dict]:
    async def one_splunk(lk):
        try:
            if lk.get("window"):
                rows = await splunk.run_search(lk["spl"], earliest=str(lk["window"][0]), latest=str(lk["window"][1]))
            else:
                rows = await splunk.run_search(lk["spl"], earliest=earliest)
            cols, table = splunk_table(rows)
            return {**lk, "source_label": "Splunk", "columns": cols, "rows": table, "count": len(table)}
        except Exception:
            log.warning("hunt search failed: %s", lk["spl"], exc_info=True)
            return {**lk, "source_label": "Splunk", "columns": [], "rows": [], "count": 0,
                    "error": "Splunk could not run this search"}

    jobs = [one_splunk(lk) for lk in lookups if lk["source"] == "splunk" and splunk]
    done = dict(zip([id(lk) for lk in lookups if lk["source"] == "splunk" and splunk], await asyncio.gather(*jobs)))
    out = []
    for lk in lookups:
        if lk["source"] == "splunk":
            if id(lk) in done:
                out.append(done[id(lk)])
            continue
        try:
            keep = scope.alert_source if scope is not None and not scope.everything else None
            cols, table = ctem_table(await ctem_data.lookup(db, lk["table"], lk["filters"], lk["limit"], keep=keep))
            out.append({**lk, "source_label": "open-ctem", "columns": cols, "rows": table, "count": len(table)})
        except Exception:
            await db.rollback()  # one bad lookup must not poison the rest of the session
            log.warning("hunt lookup failed: %s", lk, exc_info=True)
            out.append({**lk, "source_label": "open-ctem", "columns": [], "rows": [], "count": 0,
                        "error": "open-ctem could not run this lookup"})
    return out


async def investigate(db: AsyncSession, question: str, time_range: str = "7d",
                      progress: Callable[[str], None] = lambda s: None, always: list[dict] | None = None,
                      sources: list[str] | None = None) -> dict:
    """always: lookups that run every time, whatever plan is reused (the dashboard watch always reads the alerts).
    sources: the Hunt page's picks (api/hunt/sources.py); None searches everything."""
    from api.hunt.sources import CTEM, SPLUNK, Scope
    scope = Scope(sources)
    time_range = time_range if time_range in TIME_RANGES else "7d"
    earliest, label = TIME_RANGES[time_range], TIME_LABELS[time_range]
    notes: list[str] = []

    progress("Checking which tools are connected")
    splunk_cfg = (await _enabled(db, ["splunk"], live=True) or [None])[0] if scope.has(SPLUNK) else None
    from api.integrations.base import get_connector
    splunk = get_connector("splunk", splunk_cfg.config) if splunk_cfg else None
    tools = [t for t in await _enabled(db, ALERT_VENDORS) if scope.has(t.vendor.value)]
    await _refresh_alert_tools(db, tools)   # only the tools this hunt reads
    sources = (["Splunk (live search)"] if splunk else []) + \
              [f"{_LABELS.get(t.vendor.value, t.vendor.value)} alerts" for t in tools] + \
              (["open-ctem devices, users, vulnerabilities and alerts"] if scope.has(CTEM) else [])
    if not scope.everything:
        notes.append("Searched only the sources picked: " + (", ".join(sources) or "none connected") + ".")

    schema = await load_schema(db)
    if splunk and schema is None:
        progress("Mapping what is in Splunk (first time only)")
        await refresh_schema(splunk, db)
        schema = await load_schema(db)
    splunk_map = describe(schema) if splunk else "(Splunk is not connected.)"
    tables = None if scope.has(CTEM) else ({"alerts"} if scope.any_alerts() else set())
    ctem_map = ctem_data.describe(await ctem_data.row_counts(db), tables) or "(No open-ctem data picked for this hunt.)"
    fp = memory.schema_print(schema)
    ai = await hunt_ai.get_ai(db)
    if ai is not None:
        from api.core.ai_usage import AIBudgetExceeded, guard
        try:
            await guard()
        except AIBudgetExceeded as exc:
            notes.append(str(exc) + " Keyword searches were used instead.")
            ai = None

    # A window the question names ("12/1 11:00 PM to 11:56 PM Eastern") replaces the range picker for every search
    win = None
    if ai is not None and question_time.looks_timed(question):
        progress("Reading the time window in the question")
        win = await question_time.find(ai, question)
        if win:
            label = win.label
            notes.append(f"Searched only {win.label}, the window named in the question.")
        else:
            notes.append(f"No exact time window could be read from the question, so this searched {label}.")
    base = {"question": question, "time_range": time_range, "sources": sources, "notes": notes,
            "window_label": win.label if win else ""}
    if ai is None:
        progress("Searching (AI is off, using keywords and the curated rules)")
        planned = [lk for lk in _vet(fallback.plan(question, schema if splunk else None), notes) if scope.lookup_ok(lk)]
        results = await _run(db, splunk, planned, earliest, scope)
        from api.hunt import curated
        rule_issues, rule_lookups, _ = await curated.run(db, splunk, time_range, first_lookup=len(results) + 1, scope=scope)
        if rule_issues:
            notes.append(f"{len(rule_issues)} Threat Curated Rule{'s' if len(rule_issues) != 1 else ''} matched.")
        from api.hunt import alert_detail
        await alert_detail.enrich(db, results)   # process, command line, file and user from each alert's detail
        return {**base, "mode": "keyword", "summary": "", "issues": rule_issues,
                "lookups": for_ui(results + rule_lookups)}

    saved = await memory.load_plan(db, question, fp)
    broad = True   # a general sweep runs the Threat Curated Rules too; a specific question gets only its own answer
    if saved:
        broad = await memory.plan_scope(db, question)
        skipped = []
        lookups = [lk for lk in _vet(saved, skipped) if scope.lookup_ok(lk)]
        if skipped or not lookups:
            saved = None  # a saved plan that no longer passes the rules gets re-planned
        else:
            notes.append("Reused saved searches for this question, so no AI planning was needed.")
    from_ai = False
    if not saved:
        progress("Deciding where to look")
        meta: dict = {}
        lookups = _vet(await hunt_ai.plan(ai, question, splunk_map, ctem_map, label, meta), notes)
        broad = meta.get("broad", True)
        from_ai = bool(lookups)
        if not lookups:
            notes.append("The AI could not plan searches, so keyword searches were used.")
            lookups = _vet(fallback.plan(question, schema if splunk else None), notes)

    broad = broad or bool(always)   # the hourly check is a sweep
    if always:   # never part of the saved plan, so a reused plan can't drop them
        have = {(lk.get("table"), str(lk.get("filters"))) for lk in lookups}
        lookups = lookups + [lk for lk in _vet(always, notes) if (lk.get("table"), str(lk.get("filters"))) not in have]
    lookups = [lk for lk in lookups if scope.lookup_ok(lk)]   # the picker wins over any plan, saved or new
    progress("Searching every connected source" if scope.everything else "Searching the sources picked")
    results = await _run(db, splunk, _pin(lookups, win), earliest, scope)
    # Curated rules first: what they explain is already an issue, for free, and the AI isn't paid to see it again
    from api.hunt import curated
    rule_first = len(results) + 1
    if broad:
        progress("Running the Threat Curated Rules")
        rule_issues, rule_lookups, explained = await curated.run(db, splunk, time_range, first_lookup=rule_first, scope=scope,
                                                                window=(win.start, win.end) if win else None)
    else:
        rule_issues, rule_lookups, explained = [], [], set()
        notes.append("This question asks about something specific, so only searches that answer it ran (the Threat "
                     "Curated Rules run on general questions like 'anything bad this week?').")
    if explained:
        for r in results:
            if r.get("table") == "alerts" and r.get("rows"):
                r["rows"] = [row for row in r["rows"] if row.get("alert_key") not in explained]
                r["count"] = len(r["rows"])
    if rule_issues:
        notes.append(f"{len(rule_issues)} Threat Curated Rule{'s' if len(rule_issues) != 1 else ''} matched, with no AI tokens spent on them.")

    if not saved:
        progress("Following the leads")
        more = [lk for lk in _vet(await hunt_ai.follow_leads(ai, question, splunk_map, ctem_map, evidence_brief(results)), notes)
                if scope.lookup_ok(lk)]
        if more:
            results += await _run(db, splunk, _pin(more, win), earliest, scope)
        if from_ai and scope.everything:   # a plan made for some sources would starve a later hunt over all of them  # keyword fallbacks are never saved as if the AI had chosen them; the "always" lookups aren't plan
            fixed = {(lk.get("table"), str(lk.get("filters"))) for lk in _vet(always or [], [])}
            await memory.save_plan(db, question, fp, [r for r in results if not r.get("error")
                                                      and (r.get("table"), str(r.get("filters"))) not in fixed], broad)

    evidence = evidence_brief(results)
    key = memory.answer_key(question, time_range, evidence)
    answer = memory.cached_answer(key)
    left = sum(r.get("count") or 0 for r in results if not r.get("error"))
    if answer:
        notes.append("Same evidence as a recent hunt, so the earlier write-up was reused.")
    elif rule_issues and not left:
        notes.append("The curated rules explained everything found, so the AI wasn't needed.")
        answer = {"summary": f"{len(rule_issues)} curated detection{'s' if len(rule_issues) != 1 else ''} matched; "
                             "nothing else needed a closer look.", "issues": []}
    else:
        progress("Writing up what happened")
        raw = await hunt_ai.write_up(ai, question, evidence, label)
        answer = hunt_ai.clean_write_up(raw, len(results), results) if raw else None
        if answer:
            memory.store_answer(key, answer)
    if not answer:
        notes.append("The AI write-up failed, so only the raw results are shown.")
        answer = {"summary": "", "issues": []}
    answer = {**answer, "issues": [dict(i) for i in answer["issues"]]}   # a cached answer stays as it was
    learned = await curated.learn(db, answer["issues"], question, results)
    if learned:
        notes.append(f"Drafted {learned} new Threat Curated Rule{'s' if learned != 1 else ''}; an admin can review and turn "
                     f"{'them' if learned != 1 else 'it'} on so this is caught for free next time.")
    for i in answer["issues"]:
        i.pop("rule_draft", None)
    shift = len(results) + 1 - rule_first   # follow-up lookups landed before the rule evidence
    for i in rule_issues if shift else []:
        i["lookups"] = [n + shift for n in i["lookups"]]
        for step in i["timeline"]:
            step["lookup"] = step["lookup"] + shift if step.get("lookup") else step.get("lookup")
    results += rule_lookups
    answer["issues"] = rule_issues + answer["issues"]

    await place_issues(db, answer["issues"], results)
    return {**base, "mode": "ai", **answer, "lookups": for_ui(results)}


async def place_issues(db: AsyncSession, issues: list[dict], results: list[dict]) -> None:
    """Each issue's time window and the Splunk searches for it, then the process and file behind each step."""
    for issue in issues:
        win = window.around(t["time"] for t in issue["timeline"])
        spls = [results[n - 1]["spl"] for n in issue["lookups"] if results[n - 1].get("spl")]
        issue["splunk"] = [window.for_splunk(s, win) for s in spls] if win else spls
        issue["window"] = list(win) if win else None
        issue["window_label"] = window.label(win) if win else ""
    from api.hunt import alert_detail
    await alert_detail.enrich(db, results)   # after the AI's write-up: the detail never goes into a prompt
    alert_detail.annotate(issues, results)   # and the story names the process and file of each step
