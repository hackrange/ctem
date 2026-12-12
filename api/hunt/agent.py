"""HuntStack: the hunt as a short investigation the AI steers step by step, for people with hunt.advanced.

Each step the AI reads the question, the Splunk map (with live index and sourcetype counts for the chosen time range),
and what every earlier action found, then asks for up to MAX_ACTIONS more actions or gives its answer. Actions run at
the same time: at most SPLUNK_PARALLEL Splunk searches at once, open-ctem lookups one after another on the session.
A step waits for its slowest action at most STRAGGLER_WAIT seconds after the first one lands; the rest keep running
and are folded in when they finish, so one slow search never stalls the investigation.

Every action is read-only and checked here, never trusted from the AI:
  search    AI-written SPL, through api/hunt/spl_guard.vet_spl (read-only commands, named indexes, no subsearches)
  fields    a field summary for one index (and sourcetype): SPL written here, the index checked against Splunk's list
  ctem      open-ctem's own data: the hunt's tables (api/hunt/ctem_data.py) and the EDR telemetry, intel, software,
            IP history, tool coverage, cloud and web gateway tables only HuntStack reads (api/hunt/ctem_more.py)
  correlate rows of one earlier result matched against another on a key, in Python; nothing runs anywhere
The run stops at MAX_STEPS steps, MAX_SEARCHES Splunk searches, DEADLINE seconds or the AI budget, whichever is first,
and then answers from what it has. Log data reaches the AI fenced as data (api/core/untrusted)."""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from typing import Callable

from sqlalchemy.ext.asyncio import AsyncSession

from api.core.untrusted import fence
from api.hunt import ai as hunt_ai
from api.hunt import ctem_data, ctem_more, late_jobs
from api.hunt.agent_case import correlate, investigation, take_clues
from api.hunt.agent_prompts import _ask_step, _final, _live_map, _transcript  # noqa: F401 -- _transcript for tests
from api.hunt.agent_case import done as _done
from api.hunt.results import evidence_brief, for_ui, splunk_table
from api.hunt.agent_narrow import narrowed
from api.hunt.agent_search import UNMEASURED, cut_short, measured, search as job_search
from api.hunt.spl_guard import TIME_RANGES, quote_value
from api.integrations.splunk import SEARCH_MAX_SECONDS

log = logging.getLogger("open-ctem.hunt")

MAX_STEPS = 8            # AI planning steps, the answer not counted (DEADLINE still ends it)
MAX_ACTIONS = 4          # actions per step
MAX_SEARCHES = 15        # Splunk searches per run, discovery and field summaries included
SPLUNK_PARALLEL = 3      # Splunk searches at once: inside a usual per-user search quota
STRAGGLER_WAIT = 45.0    # seconds a step waits for its slowest action once the first has landed
DEADLINE = 420.0         # seconds; then it answers from what it has (the task is killed at 600)
_PRIOR_AI, _PRIOR_SEARCH = 25.0, 20.0   # seconds, until this run has measured its own
_INDEX = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,79}$")
_COL = re.compile(r"^[^\x00-\x1f<>]{1,80}$")
DAYS = {"24h": 1, "7d": 7, "30d": 30, "all": 90}   # how far back the dated open-ctem tables are read


class Run:
    """The live state of one run: its steps, results and timings, and the status the page shows."""

    def __init__(self, progress: Callable[[dict], None]):
        self.started = time.monotonic()
        self.progress = progress
        self.steps: list[dict] = []      # what the page lists, one per action, numbered like the lookups
        self.results: list[dict] = []    # lookup-shaped, in step order (the CSV route and the write-up read these)
        self.thoughts: list[dict] = []   # the AI's one line per step
        self.searches = 0
        self.ai_secs: list[float] = []
        self.search_secs: list[float] = []
        self.step = 0
        self.steps_left = MAX_STEPS
        self.stage = "Starting"
        self.span: tuple[int, int] | None = None   # (start, end) epoch, when the question named its own time window
        self.scope = None                          # the Hunt page's source picks (api/hunt/sources.Scope)
        self.clues: list[dict] = []                # indicators the investigation found, each seen in a result's rows
        self.refused: list[str] = []               # why the last step's actions were not run, shown to the AI next
        self.task_id, self.owner = None, None      # the hunt's task and who ran it, for searches still running at the end
        self.kept, self.kept_at = {}, {}           # result number -> Splunk job still running, job -> when (late_jobs.py)

    def elapsed(self) -> float:
        return time.monotonic() - self.started

    def eta(self) -> int:
        """Seconds left, from this run's own timings and the AI's guess at how many steps it still needs."""
        ai = sum(self.ai_secs) / len(self.ai_secs) if self.ai_secs else _PRIOR_AI
        search = sum(self.search_secs) / len(self.search_secs) if self.search_secs else _PRIOR_SEARCH
        running = [s for s in self.steps if s["status"] == "running"]
        now = time.monotonic()
        current = max([max(0.0, search - (now - s["_t0"])) for s in running] or [0.0])
        left = current + max(0, self.steps_left) * (ai + search) + ai   # the steps, then the answer
        return int(max(5.0, min(left, DEADLINE + 60 - self.elapsed())))

    def publish(self, stage: str | None = None) -> None:
        if stage:
            self.stage = stage
        try:
            self.progress({
                "stage": self.stage, "advanced": True, "at": time.time(), "elapsed": int(self.elapsed()), "eta": self.eta(),
                "step": self.step, "max_steps": MAX_STEPS, "searches": self.searches, "max_searches": MAX_SEARCHES,
                "thinking": self.thoughts[-1]["text"] if self.thoughts else "",
                "clues": self.clues[-12:], "clue_count": len(self.clues),
                "steps": [{k: v for k, v in s.items() if not k.startswith("_")} for s in self.steps][-40:],
            })
        except Exception:   # a status update must never break the run
            log.debug("hunt progress update failed", exc_info=True)


def vet_action(a, run: Run, indexes: set[str], notes: list[str]) -> dict | None:
    """One action the AI asked for, as something safe to run, or None (with a note saying why). Only the sources picked
    on the Hunt page are read, whatever the AI asks for."""
    act = _vet_action(a, run, indexes, notes)
    if act and act["kind"] != "correlate" and run.scope is not None and not run.scope.lookup_ok(act):
        notes.append(f"Skipped '{act['title']}': it reads a source not picked for this hunt.")
        return None
    return act


def _kind(a: dict) -> str:
    """The action's type; when the AI leaves it out (or names the key "kind" or "action"), read it from the action's
    shape. Only picks which validator runs: every one of them still checks the action as before."""
    kind = str(a.get("type") or a.get("kind") or a.get("action") or "").strip().lower()
    if kind:
        return kind
    if a.get("spl"):
        return "search"
    if a.get("left") is not None and a.get("right") is not None:
        return "correlate"
    if a.get("table"):
        return "ctem"
    if a.get("index"):
        return "fields"
    return ""


def _vet_action(a, run: Run, indexes: set[str], notes: list[str]) -> dict | None:
    from api.hunt.engine import _vet
    if not isinstance(a, dict):
        return None
    kind = _kind(a)
    title = str(a.get("title") or kind or "Action")[:120]
    why = str(a.get("why") or "")[:300]
    if kind == "search":
        ok = _vet([{"source": "splunk", "title": title, "why": why, "spl": a.get("spl"), "around": a.get("around")}], notes)
        return {**ok[0], "kind": "search"} if ok else None
    if kind == "ctem" and str(a.get("table")) in ctem_more.TABLES:
        try:
            filters = ctem_more.validate(str(a.get("table")), a.get("filters") if isinstance(a.get("filters"), dict) else {})
            limit = max(1, min(int(a.get("limit") or 50), ctem_more.MAX_ROWS))
        except (ValueError, TypeError) as exc:
            notes.append(f"Skipped '{title}': {exc}")
            return None
        return {"source": "ctem", "kind": "ctem", "more": True, "title": title, "why": why, "table": str(a.get("table")),
                "filters": filters, "limit": limit}
    if kind == "ctem":
        ok = _vet([{"source": "ctem", "title": title, "why": why, "table": a.get("table"),
                    "filters": a.get("filters"), "limit": a.get("limit")}], notes)
        return {**ok[0], "kind": "ctem"} if ok else None
    if kind == "fields":
        index, st = str(a.get("index") or ""), str(a.get("sourcetype") or "")[:100]
        if not _INDEX.match(index) or index not in indexes:
            notes.append(f"Skipped '{title}': index {index[:80]!r} is not one Splunk lists.")
            return None
        where = f"index={index}" + (f" sourcetype={quote_value(st)}" if st else "")
        prior = next((n for n, r in enumerate(run.results, 1) if r.get("kind") == "fields" and r.get("where") == where), 0)
        if prior:
            notes.append(f"Skipped '{title}': the fields of {where} are already in result #{prior}.")
            return None
        return {"source": "splunk", "kind": "fields", "title": title or f"Fields in {where}", "why": why, "where": where,
                "raw_spl": f"search {where} | head 2000 | fieldsummary maxvals=5 | fields field count distinct_count values"}
    if kind == "correlate":
        try:
            ln, rn = int(a.get("left")), int(a.get("right"))
        except (TypeError, ValueError):
            ln = rn = 0
        left, right = _done(run, ln), _done(run, rn)
        lk, rk, mode = str(a.get("left_key") or ""), str(a.get("right_key") or ""), str(a.get("mode") or "both")
        if not left or not right or ln == rn:
            notes.append(f"Skipped '{title}': correlate needs two different finished results.")
            return None
        if lk not in (left.get("columns") or []) or rk not in (right.get("columns") or []) or mode not in ("both", "left_only"):
            notes.append(f"Skipped '{title}': its key columns are not in those results.")
            return None
        return {"source": "correlate", "kind": "correlate", "title": title, "why": why, "left": ln, "right": rn,
                "left_key": lk, "right_key": rk, "mode": mode,
                "where": f"#{ln}.{lk} {'also in' if mode == 'both' else 'not in'} #{rn}.{rk}"}
    notes.append(f"Skipped '{title}': '{kind[:20]}' is not an action this search can take.")
    return None


async def _execute(db, splunk, act: dict, earliest: str, run: Run, splunk_gate: asyncio.Semaphore,
                   db_lock: asyncio.Lock, days: int = 7) -> dict:
    from api.hunt.engine import _run
    from api.hunt.results import ctem_table
    kind = act["kind"]
    if kind == "correlate":
        cols, rows = correlate(run.results[act["left"] - 1], run.results[act["right"] - 1],
                               act["left_key"], act["right_key"], act["mode"])
        return {**act, "source_label": "Correlation", "columns": cols, "rows": rows, "count": len(rows)}
    if kind == "ctem":
        async with db_lock:   # one session: its lookups take turns
            if not act.get("more"):
                return (await _run(db, None, [act], earliest, run.scope))[0]
            try:
                cols, rows = ctem_table(await ctem_more.lookup(db, act["table"], act["filters"], act["limit"], days, run.span))
                return {**act, "source_label": "open-ctem", "columns": cols, "rows": rows, "count": len(rows)}
            except Exception:
                await db.rollback()
                log.warning("huntstack lookup failed: %s", act.get("table"), exc_info=True)
                return {**act, "source_label": "open-ctem", "columns": [], "rows": [], "count": 0,
                        "error": "open-ctem could not run this lookup"}
    async with splunk_gate:
        t0 = time.monotonic()
        try:
            if kind == "fields":
                win = run.span or (earliest, "now")
                rows = await splunk.run_search(act["raw_spl"], earliest=str(win[0]), latest=str(win[1]), max_rows=80)
                out = [{"field": r.get("field"), "count": r.get("count"), "distinct": r.get("distinct_count"),
                        "examples": ", ".join(str(v.get("value"))[:40] for v in _values(r))}
                       for r in rows if r.get("field") and not str(r.get("field")).startswith(("_", "date_"))]
                res = {**act, "source_label": "Splunk fields", "columns": ["field", "count", "distinct", "examples"],
                       "rows": out, "count": len(out)}
            else:
                async def once(e: str) -> dict:
                    if hasattr(splunk, "jobs"):   # a job that may outlast its wait (api/hunt/agent_search.py)
                        return await job_search(splunk, act, e, run)
                    t = time.monotonic()
                    return cut_short((await _run(db, splunk, [act], e))[0], time.monotonic() - t)
                res = await narrowed(await once(earliest), act, earliest, run, once, lambda: run.searches < MAX_SEARCHES
                                     and run.elapsed() + SEARCH_MAX_SECONDS < DEADLINE)
        except Exception:
            log.warning("huntstack action failed: %s", act.get("title"), exc_info=True)
            res = {**act, "source_label": "Splunk", "columns": [], "rows": [], "count": 0, "error": "Splunk could not run this"}
        secs = time.monotonic() - t0
        run.search_secs.append(secs)
        return res if kind == "search" else cut_short(res, secs)   # a search was checked as it ran


def _values(r: dict) -> list[dict]:
    try:
        v = json.loads(r.get("values") or "[]")
        return [x for x in v if isinstance(x, dict)][:5]
    except (ValueError, TypeError):
        return []


async def discover(splunk, indexes: list[str], earliest: str, latest: str = "now") -> dict:
    """Which sourcetypes each index holds in this time range, and how many events: SPL written here, never by the AI."""
    names = [i for i in indexes if _INDEX.match(i)][:60]
    if not names:
        return {}
    where = " OR ".join(f"index={n}" for n in names)
    rows = await splunk.run_search(f"| tstats count where ({where}) by index, sourcetype", earliest=earliest,
                                   latest=latest, max_rows=300)
    out: dict[str, dict[str, int]] = {}
    for r in rows:
        try:
            out.setdefault(str(r.get("index"))[:80], {})[str(r.get("sourcetype"))[:100]] = int(float(r.get("count") or 0))
        except (TypeError, ValueError):
            continue
    return out


async def investigate(db: AsyncSession, question: str, time_range: str = "7d",
                      progress: Callable[[dict], None] = lambda m: None, sources: list[str] | None = None,
                      task_id: str | None = None, owner: str | None = None) -> dict:
    """sources: the Hunt page's picks (api/hunt/sources.py); None reads everything. A time window the question names
    replaces the range picker for every search (api/hunt/question_time.py), as in the standard hunt."""
    from api.hunt import question_time
    from api.hunt.sources import CTEM, SPLUNK, Scope
    from api.core.ai_usage import AIBudgetExceeded, guard
    from api.hunt.engine import ALERT_VENDORS, TIME_LABELS, _LABELS, _enabled, _refresh_alert_tools, place_issues
    from api.hunt.schema import describe, load_schema, refresh_schema
    from api.integrations.base import get_connector

    time_range = time_range if time_range in TIME_RANGES else "7d"
    earliest, label = TIME_RANGES[time_range], TIME_LABELS[time_range]
    run, notes = Run(progress), []
    run.task_id, run.owner = task_id, owner
    scope = run.scope = Scope(sources)
    run.publish("Checking which tools are connected")
    ai = await hunt_ai.get_ai(db)
    if ai is None:
        return {"question": question, "time_range": time_range, "mode": "keyword", "advanced": True, "sources": [],
                "notes": ["HuntStack needs an AI integration. Turn one on, or run a standard hunt."],
                "summary": "", "issues": [], "lookups": []}
    splunk_cfg = (await _enabled(db, ["splunk"], live=True) or [None])[0] if scope.has(SPLUNK) else None
    splunk = get_connector("splunk", splunk_cfg.config) if splunk_cfg else None
    tools = [t for t in await _enabled(db, ALERT_VENDORS) if scope.has(t.vendor.value)]
    sources = (["Splunk (live search)"] if splunk else []) + \
              [f"{_LABELS.get(t.vendor.value, t.vendor.value)} alerts" for t in tools] + \
              (["open-ctem devices, users, vulnerabilities, alerts and EDR telemetry"] if scope.has(CTEM) else [])
    if not scope.everything:
        notes.append("Searched only the sources picked: " + (", ".join(sources) or "none connected") + ".")
    if question_time.looks_timed(question):
        run.publish("Reading the time window in the question")
        win = await question_time.find(ai, question)
        if win:
            run.span, label = (win.start, win.end), win.label
            notes.append(f"Searched only {win.label}, the window named in the question.")
        else:
            notes.append(f"No exact time window could be read from the question, so this searched {label}.")

    schema = await load_schema(db)
    if splunk and schema is None:
        run.publish("Mapping what is in Splunk (first time only)")
        await refresh_schema(splunk, db)
        schema = await load_schema(db)
    indexes = set((schema or {}).get("indexes", {}))
    run.publish("Discovering indexes and sourcetypes for this time range, and refreshing alert tools")
    live: dict = {}
    if splunk:
        try:
            indexes |= {i["name"] for i in await splunk.list_indexes() if i.get("name") and not i["name"].startswith("_")}
        except Exception:
            log.warning("huntstack: could not list Splunk indexes", exc_info=True)
        span = run.span or (earliest, "now")
        found = await asyncio.gather(discover(splunk, sorted(indexes), str(span[0]), str(span[1])), _refresh_alert_tools(db, tools),
                                     return_exceptions=True)
        live = found[0] if isinstance(found[0], dict) else {}
        run.searches += 1
    else:
        await _refresh_alert_tools(db, tools)
    tables = None if scope.has(CTEM) else ({"alerts"} if scope.any_alerts() else set())
    base_map = ctem_data.describe(await ctem_data.row_counts(db), tables) or ""
    more_map = ctem_more.describe(await ctem_more.row_counts(db)) if scope.has(CTEM) else ""
    ctem_map = ("OPEN-CTEM DATA (type ctem; fast, no Splunk search used):\n" + fence(base_map + ("\n" + more_map if more_map else ""))
                if base_map or more_map else "OPEN-CTEM DATA: (none picked for this hunt)")

    def maps_now() -> str:
        return (f"SPLUNK DATA (mapped):\n{fence(describe(schema) if splunk else '(Splunk is not connected.)')}\n\n"
                f"SPLUNK NOW ({label}, events per index and sourcetype):\n{fence(_live_map(live))}\n\n{ctem_map}")
    maps = maps_now()

    splunk_gate, db_lock = asyncio.Semaphore(SPLUNK_PARALLEL), asyncio.Lock()
    pending: dict[asyncio.Task, int] = {}
    final: dict | None = None
    stop_why = ""

    async def settle(wait_all: bool) -> None:
        """Fold in what has finished. Waits for the first to land, then at most STRAGGLER_WAIT for the rest."""
        if not pending:
            return
        first = True
        deadline = None
        while pending:
            timeout = None if first else max(0.0, deadline - time.monotonic())
            if not wait_all and not first and timeout <= 0:
                break
            budget = max(1.0, DEADLINE + 30 - run.elapsed())
            done, _ = await asyncio.wait(list(pending), timeout=min(timeout or budget, budget),
                                         return_when=asyncio.FIRST_COMPLETED)
            if not done:
                break
            for t in done:
                n = pending.pop(t)
                res = t.result() if not t.exception() else {**run.results[n - 1], "columns": [], "rows": [], "count": 0,
                                                           "error": "This action failed"}
                if res.get("_sid"):   # still running in Splunk: its full rows replace these when it finishes
                    run.kept[n] = res.pop("_sid")
                    late_jobs.place(run.kept[n], n, str(res.get("title") or ""))
                run.results[n - 1] = res
                st = run.steps[n - 1]
                st.update(status="failed" if res.get("error") else "done", rows=res.get("count", 0),
                          secs=round(time.monotonic() - st["_t0"], 1), error=res.get("error"))
                run.publish()
            if first:
                first, deadline = False, time.monotonic() + STRAGGLER_WAIT
        if wait_all:
            for t in list(pending):   # past the deadline: what never finished is reported as such
                t.cancel()
                n = pending.pop(t)
                run.steps[n - 1].update(status="failed", error="Stopped: the search ran out of time")
                run.results[n - 1] = {**run.results[n - 1], "columns": [], "rows": [], "count": 0,
                                      "error": "Stopped: the search ran out of time"}

    refusals, pushed = 0, False   # steps in a row whose every action was refused; asked once to measure first
    while run.step < MAX_STEPS:
        if run.elapsed() > DEADLINE:
            stop_why = "the time limit was reached"
            break
        run.step += 1
        run.steps_left = max(0, run.steps_left)
        run.publish("Deciding what to look at next" if run.step > 1 else "Planning the first searches")
        if run.kept and await late_jobs.adopt(run, splunk):
            run.publish("A search that was still running has finished")
        try:
            await guard()
        except AIBudgetExceeded as exc:
            notes.append(str(exc))
            stop_why = "this month's AI limit was reached"
            break
        reply = await _ask_step(ai, question, label, maps, run)
        thinking = str(reply.get("thinking") or "")[:300]
        if thinking:
            run.thoughts.append({"step": run.step, "text": thinking})
        if take_clues(reply.get("clues"), run):
            run.publish()
        if reply.get("done"):
            if not pushed and splunk and run.step < MAX_STEPS and not measured(run):
                pushed = True   # once: an answer before any search measured the logs can only guess
                run.refused = [UNMEASURED]
                continue
            final = reply
            break
        try:
            run.steps_left = max(0, min(int(reply.get("steps_left") or 1), MAX_STEPS - run.step))
        except (TypeError, ValueError):
            run.steps_left = MAX_STEPS - run.step
        seen = len(notes)
        acts = [x for x in (vet_action(a, run, indexes, notes) for a in (reply.get("actions") or [])[:MAX_ACTIONS]) if x]
        run.refused = [x for x in notes[seen:] if x.startswith("Skipped")]
        if not acts and not pending:
            if run.refused and refusals < 2:   # tell it why and let it try again, inside the step limit
                refusals += 1
                continue
            if not reply:
                notes.append("The AI did not reply with a next step.")
            stop_why = "the AI asked for nothing it could run"
            break
        refusals = 0
        for act in acts:
            if act["kind"] == "search" and run.span and not act.get("window"):
                act["window"], act["window_label"] = list(run.span), label
            if act["source"] == "splunk":
                if not splunk:
                    notes.append(f"Skipped '{act['title']}': Splunk is not connected.")
                    continue
                if run.searches >= MAX_SEARCHES:
                    notes.append(f"Skipped '{act['title']}': the {MAX_SEARCHES}-search limit was reached.")
                    continue
                run.searches += 1
            run.results.append({**act, "source_label": "", "columns": [], "rows": [], "count": 0})
            run.steps.append({"n": len(run.results), "step": run.step, "kind": act["kind"], "title": act["title"],
                              "status": "running", "rows": None, "secs": None, "error": None, "_t0": time.monotonic()})
            pending[asyncio.create_task(_execute(db, splunk, act, earliest, run, splunk_gate, db_lock, DAYS[time_range]))] = len(run.results)
        run.publish(f"Step {run.step}: running {len(pending)} action{'s' if len(pending) != 1 else ''} at once")
        await settle(wait_all=False)
    else:
        stop_why = stop_why or f"the {MAX_STEPS}-step limit was reached"

    if pending:
        run.publish("Waiting for the last searches")
        await settle(wait_all=True)
    if run.kept:
        await late_jobs.adopt(run, splunk)
    notes += [f"'{r.get('title')}' is still running in Splunk: this answer used its rows so far, and its full rows will "
              "appear here when it finishes." for r in run.results if r.get("running")]
    notes += [f"'{r.get('title')}' hit Splunk's time limit, so its rows may be incomplete." for r in run.results
              if r.get("partial") and not r.get("running")]
    notes += [f"'{r.get('title')}' covers only {r['narrowed']}: over the whole range it hit Splunk's time limit."
              for r in run.results if r.get("narrowed")]
    if final is None:
        run.steps_left = 0
        run.publish("Writing the answer")
        final = await _final(ai, question, label, maps, run, stop_why or "the investigation ended")
        take_clues(final.get("clues"), run)
        if stop_why:
            notes.append(f"Stopped early because {stop_why}; the answer uses what was found by then.")

    results = run.results
    summary = hunt_ai.defang(str(final.get("summary") or "")[:1500])
    answer_no = None
    try:
        n = int(final.get("answer")) if final.get("answer") is not None else None
    except (TypeError, ValueError):
        n = None
    src = _done(run, n) if n else None
    if src and src.get("kind") == "fields":   # a field inventory is discovery, never the answer
        src = None
    if src and src.get("rows"):
        cols = [c for c in (final.get("columns") or []) if isinstance(c, str) and _COL.match(c) and c in src["columns"]]
        cols = cols or src["columns"]
        rows = [{c: r.get(c, "") for c in cols} for r in src["rows"]]
        results.append({"source": "answer", "kind": "answer", "title": "Answer", "why": f"From result #{n}",
                        "where": f"result #{n}", "source_label": "Answer", "columns": cols, "rows": rows, "count": len(rows)})
        run.steps.append({"n": len(results), "step": run.step, "kind": "answer", "title": "Answer", "status": "done",
                          "rows": len(rows), "secs": 0, "error": None})
        answer_no = len(results)

    issues: list[dict] = []
    if final.get("suspicious") is True and any(r.get("rows") for r in results):
        run.publish("Writing up what looks suspicious")
        try:
            await guard()
            raw = await hunt_ai.write_up(ai, question, evidence_brief(results), label)
            if raw:
                issues = hunt_ai.clean_write_up(raw, len(results), results)["issues"]
                for i in issues:
                    i.pop("rule_draft", None)
        except AIBudgetExceeded as exc:
            notes.append(str(exc))
    await place_issues(db, issues, results)

    if run.kept and task_id and owner:   # the rest of their rows go into the saved hunt as they finish
        from api.core.tasks_hunt import hunt_late
        hunt_late.apply_async((task_id, owner), countdown=late_jobs.CHECK_EVERY)
    log.info("huntstack: %d steps, %d actions, %d Splunk searches, %.0fs", run.step, len(run.steps),
             run.searches, run.elapsed())
    trail = [{k: v for k, v in s.items() if not k.startswith("_")} for s in run.steps]
    return {"question": question, "time_range": time_range, "sources": sources, "notes": notes, "mode": "ai",
            "advanced": True, "time_label": label, "summary": summary, "issues": issues, "answer": answer_no, "thoughts": run.thoughts,
            "investigation": investigation(final, run), "clues": run.clues,
            "trail": trail, "stats": {"steps": run.step, "searches": run.searches, "seconds": int(run.elapsed())},
            "lookups": for_ui(results)}
