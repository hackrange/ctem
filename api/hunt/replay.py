"""Replay HuntStack questions several times and score each answer against the facts it must contain, to measure how
consistent the investigation is before a change ships.

    python -m api.hunt.replay cases.json [--runs 3] [--case NAME] [--parallel 1] [--out results.json]

cases.json is a list of cases, kept on the server and never in the repository (it names real hosts and people):
    [{"name": "host-event", "question": "...", "time_range": "7d",
      "expect": [{"fact": "who was signed in", "any": ["adm_\\\\w+"], "all": ["RDP|logon type 10"], "in": "answer"}]}]
A fact holds when every pattern in "all" and at least one in "any" (case-insensitive regular expressions) match: "in"
"answer" reads the summary, impact, affected hosts and accounts; "evidence" reads every row the hunt returned.

Every hunt is read-only and saved nowhere; a search Splunk has not finished after its wait is stopped with its rows so
far (no hunt task to hand it to). Runs one at a time unless --parallel says more (at most 2: each run is minutes of AI
calls and Splunk searches). Author: Tim Rice <tim.j.rice@hackrange.com>"""
from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
import time

MAX_RUNS = 10
MAX_PARALLEL = 2


def _text(out: dict, where: str) -> str:
    if where == "evidence":
        return "\n".join(json.dumps(row) for lk in out.get("lookups") or [] for row in lk.get("rows") or [])
    inv = out.get("investigation") or {}
    imp = inv.get("impact") or {}
    return "\n".join([str(out.get("summary") or ""), str(imp.get("summary") or ""), str(inv.get("verdict") or ""),
                      str(imp.get("severity") or ""), " ".join(map(str, imp.get("hosts") or [])),
                      " ".join(map(str, imp.get("users") or []))])


def holds(out: dict, fact: dict) -> bool:
    text = _text(out, str(fact.get("in") or "answer"))
    every = [p for p in fact.get("all") or [] if isinstance(p, str)]
    some = [p for p in fact.get("any") or [] if isinstance(p, str)]
    try:
        return (all(re.search(p, text, re.I) for p in every)
                and (not some or any(re.search(p, text, re.I) for p in some)))
    except re.error:
        return False


def score(case: dict, outs: list[dict]) -> dict:
    """Per fact: in how many runs it held. consistent: every fact held in every run, or in none."""
    facts = {str(f.get("fact") or f"fact {i}"): [holds(o, f) for o in outs] for i, f in enumerate(case.get("expect") or [], 1)}
    return {"case": case.get("name"), "runs": len(outs),
            "facts": {k: f"{sum(v)}/{len(v)}" for k, v in facts.items()},
            "all_facts": sum(all(v[i] for v in facts.values()) for i in range(len(outs))) if facts else len(outs),
            "consistent": all(len(set(v)) == 1 for v in facts.values()),
            "verdicts": [((o.get("investigation") or {}).get("verdict")) for o in outs],
            "seconds": [((o.get("stats") or {}).get("seconds")) for o in outs]}


async def _one(case: dict) -> dict:
    from api.core.db import session_scope
    from api.hunt.agent import investigate
    async with session_scope() as db:
        return await investigate(db, str(case["question"]), str(case.get("time_range") or "7d"))


async def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m api.hunt.replay")
    ap.add_argument("cases")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--case", action="append", help="only this case (repeatable)")
    ap.add_argument("--parallel", type=int, default=1)
    ap.add_argument("--out", help="write every answer and the scores here as JSON")
    a = ap.parse_args(argv)
    from api.core import db as core_db
    core_db.init_db_worker()
    with open(a.cases, encoding="utf-8") as f:
        cases = [c for c in json.load(f) if isinstance(c, dict) and c.get("question")]
    cases = [c for c in cases if not a.case or c.get("name") in a.case]
    runs, gate = max(1, min(a.runs, MAX_RUNS)), asyncio.Semaphore(max(1, min(a.parallel, MAX_PARALLEL)))
    report, kept = [], []

    async def run(case, n):
        async with gate:
            t = time.monotonic()
            try:
                out = await _one(case)
            except Exception as exc:   # noqa: BLE001 -- one failed run is scored as a run with no answer
                out = {"summary": f"(run failed: {type(exc).__name__})"}
            print(f"[{case['name']} #{n}] {int(time.monotonic() - t)}s "
                  + " ".join(f"{'+' if holds(out, f) else '-'}{f.get('fact')}" for f in case.get("expect") or []), flush=True)
            return out
    for case in cases:
        outs = await asyncio.gather(*(run(case, n) for n in range(1, runs + 1)))
        report.append(score(case, outs))
        kept.append({"case": case.get("name"), "answers": [{k: o.get(k) for k in ("summary", "investigation", "parts", "stats")}
                                                         for o in outs]})
    for r in report:
        print(json.dumps(r))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump({"scores": report, "answers": kept}, f, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
