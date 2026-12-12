"""What HuntStack (api/hunt/agent.py) tells the AI at each step: the results so far (log data fenced as data), the
investigator's method, the actions it may ask for and the shape of its answer."""
from __future__ import annotations

import json
import time

from api.core.untrusted import fence
from api.hunt import ai as hunt_ai
from api.hunt.agent_case import _ANSWER, _CLUES


def _transcript(run, budget: int = 24000) -> str:
    """What every action so far found, for the AI: finished ones with rows, running ones marked, all trimmed evenly."""
    done = [(n, r) for n, r in enumerate(run.results, 1)]
    per = max(600, budget // max(1, len(done)))
    parts = []
    for n, r in done:
        st = run.steps[n - 1]
        head = f"[{n}] {st['kind']}: {r.get('title')} ({r.get('spl') or r.get('where') or r.get('table')})"
        if st["status"] == "running":
            parts.append(head + "\n    still running; its rows will appear here when it finishes")
            continue
        if r.get("error"):
            parts.append(head + f"\n    failed: {r['error']}")
            continue
        body, used = [f"    {r['count']} rows; columns: {', '.join(r.get('columns') or [])[:400]}"], 0
        for row in (r.get("rows") or [])[:25]:
            line = "    " + json.dumps({k: v for k, v in row.items() if v not in ("", None)})[:300]
            if used + len(line) > per:
                body.append("    ...")
                break
            body.append(line)
            used += len(line)
        parts.append(head + "\n" + "\n".join(body))
    return "\n".join(parts) or "(nothing yet)"


def _live_map(found: dict) -> str:
    if not found:
        return "(no live counts)"
    return "\n".join(f"- index={i}: " + ", ".join(f"{st} ({c})" for st, c in sorted(sts.items(), key=lambda x: -x[1])[:15])
                     for i, sts in found.items())


_ACTIONS = (
    "Actions (up to {n} per step; they run at the same time, so ask for independent ones together):\n"
    '  {{"type": "search", "title": "...", "why": "...", "spl": "search index=<name> ..."}}\n'
    '  {{"type": "fields", "title": "...", "index": "<name>", "sourcetype": "<optional>"}}  what fields an index holds\n'
    '  {{"type": "ctem", "title": "...", "table": "<table>", "filters": {{"field": "value"}}, "limit": 100}}  '
    "any OPEN-CTEM table\n"
    '  {{"type": "correlate", "title": "...", "left": <result number>, "right": <result number>, '
    '"left_key": "<column of left>", "right_key": "<column of right>", "mode": "both|left_only"}}  '
    "rows of left whose host/user/IP is (both) or is not (left_only) in right, in Python, no search\n"
)


async def _ask_step(ai, question: str, label: str, maps: str, run) -> dict:
    from api.hunt.agent import MAX_ACTIONS, MAX_SEARCHES, MAX_STEPS
    from datetime import datetime, timezone
    left_searches = MAX_SEARCHES - run.searches
    when = f"Time range: {label}. Now: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC."
    prompt = (
        f"Question from the analyst: {question[:2000]}\n{when}\n\n{maps}\n\n"
        f"RESULTS SO FAR (numbered):\n{fence(_transcript(run))}\n\n"
        f"You are a senior incident investigator working this case step by step. This is step {run.step} of at most "
        f"{MAX_STEPS}; {left_searches} Splunk searches are left. Work the way an investigator does:\n"
        "1. SCOPE: find the first evidence that answers the question.\n"
        "2. CLUES: pull the indicators out of what you found: hosts, users, IPs, file hashes, domains, processes.\n"
        "3. PIVOT: follow the important clues into the other sources: what that host or person did shortly before and "
        "after, where the same file ran or was blocked elsewhere, who else talked to that IP or domain, whether threat "
        "intel knows it, which alerts other tools raised.\n"
        "4. IMPACT: establish how far it reached and how bad it is: how many machines and people, whether any are "
        "servers, internet-facing or privileged accounts, whether they carry exploitable vulnerabilities, whether the "
        "activity was blocked or succeeded, and any sign of persistence, credential theft, spreading or data leaving.\n"
        "5. Stop when you can answer the question and state the impact.\n"
        "Check the fields of an index before searching it if you are unsure of field names, retry a search that failed "
        "or found nothing with a different index, sourcetype or field, and use correlate to join results. "
        "Splunk is only one source: open-ctem "
        "holds EDR telemetry (which machines ran a process, DNS, network, logons), EDR events, alerts from every tool, "
        "threat intel, installed software, vulnerabilities, devices, users, identity threats, IP history and more, "
        "so use those tables whenever they can answer, alone or alongside Splunk. Stay on the question: only look "
        "at what can answer it. Answer as soon as the results answer the question; do not search just to search.\n"
        + _ACTIONS.format(n=MAX_ACTIONS) + hunt_ai._LOOKUP_RULES + "\n"
        'Reply with JSON, either {"thinking": "one plain sentence: what you know and what you do next", '
        '"steps_left": <how many more steps you expect, 0-' + str(MAX_STEPS) + '>, "clues": ' + _CLUES + ', "actions": [...]} '
        'or, when you can answer, {"thinking": "...", "done": true, "clues": [...], ' + _ANSWER + '}'
    )
    t0 = time.monotonic()
    out = await hunt_ai.ask_json(ai, prompt, max_tokens=3000, timeout=120.0, purpose="hunt")
    run.ai_secs.append(time.monotonic() - t0)
    return out if isinstance(out, dict) else {}


async def _final(ai, question: str, label: str, maps: str, run, why: str) -> dict:
    """An answer from what the run has, when it has to stop before the AI said it was done."""
    prompt = (
        f"Question from the analyst: {question[:2000]}\nTime range: {label}.\n\n{maps}\n\n"
        f"RESULTS (numbered):\n{fence(_transcript(run))}\n\nThe investigation has to stop now ({why}). Answer from these "
        "results only, and say in the summary what is still unknown. Reply with JSON {" + _ANSWER + "}"
    )
    t0 = time.monotonic()
    out = await hunt_ai.ask_json(ai, prompt, max_tokens=1500, timeout=120.0, purpose="hunt")
    run.ai_secs.append(time.monotonic() - t0)
    return out if isinstance(out, dict) else {}
