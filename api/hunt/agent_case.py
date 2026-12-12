"""HuntStack's case work (api/hunt/agent.py): joining results on a host, user or IP; the clues it collects, each one
checked against the rows it came from; and the verdict, impact and recommendations it ends with, in the shape the page
and the leadership report (api/hunt/case_report.py) read. A host or account is named only when a result returned it."""
from __future__ import annotations

import re

from api.hunt import ai as hunt_ai

_IP = re.compile(r"^[0-9.]+$|:")


def _key(v) -> str:
    """How a host, user or IP is compared: case-blind, without the domain (WS-1.corp.local = ws-1, CORP\\bob = bob)."""
    s = str(v or "").strip().lower()
    s = s.rsplit("\\", 1)[-1].split("@", 1)[0]
    return s if _IP.search(s) else s.split(".", 1)[0]


def correlate(left: dict, right: dict, left_key: str, right_key: str, mode: str) -> tuple[list[str], list[dict]]:
    """Rows of left whose key is (both) or is not (left_only) among right's, each with how often right has it."""
    seen: dict[str, int] = {}
    for r in (right.get("rows") or []) + (right.get("more_rows") or []):
        k = _key(r.get(right_key))
        if k:
            seen[k] = seen.get(k, 0) + 1
    cols = list(left.get("columns") or [])
    out = []
    for r in (left.get("rows") or []) + (left.get("more_rows") or []):
        k = _key(r.get(left_key))
        if not k or (k in seen) != (mode == "both"):
            continue
        out.append({**{c: r.get(c, "") for c in cols}, **({"matches": str(seen[k])} if mode == "both" else {})})
    return cols + (["matches"] if mode == "both" else []), out


def done(run, n: int) -> dict | None:
    """An earlier finished result by its number, or None."""
    return run.results[n - 1] if isinstance(n, int) and 1 <= n <= len(run.results) and run.steps[n - 1]["status"] == "done" else None


_CLUES = ('[{"kind": "host|user|ip|hash|domain|process", "value": "exactly as it appears in the rows", '
          '"from": <the result number it came from>, "why": "under 12 words"}] (the new clues this step, or [])')
_ANSWER = ('"summary": "2-5 plain sentences that answer the question, each of its QUESTION PARTS in turn; say something '
           'was not found only when a search measured it, otherwise say it was not checked", '
           '"answer": <the result number whose rows answer it, or null>, "columns": ["the columns of it to show"], '
           '"verdict": "malicious|suspicious|benign|inconclusive", '
           '"impact": {"summary": "1-3 plain sentences: how far it reached and how bad it is", '
           '"severity": "critical|high|medium|low|none", "outcome": "blocked|succeeded|mixed|unknown", '
           '"hosts": ["affected computers, as in the rows"], "users": ["affected accounts, as in the rows"]}, '
           '"recommendations": ["a concrete action for the analyst, most urgent first: contain, eradicate, check, '
           'tune"], "next_questions": ["a follow-up question worth investigating next"], '
           '"suspicious": true if the results show activity a security analyst should look into, else false')
_CLUE_KINDS = ("host", "user", "ip", "hash", "domain", "process")
_VERDICTS = ("malicious", "suspicious", "benign", "inconclusive")
_SEVERITY = ("critical", "high", "medium", "low", "none")
_OUTCOMES = ("blocked", "succeeded", "mixed", "unknown")


def take_clues(raw, run) -> int:
    """Keep the clues the AI named that really appear in the rows of the result it cites. Returns how many were new."""
    have = {(c["kind"], c["value"].lower()) for c in run.clues}
    added = 0
    for c in (raw if isinstance(raw, list) else [])[:15]:
        if not isinstance(c, dict) or len(run.clues) >= 60:
            continue
        kind, value = str(c.get("kind") or "").lower(), str(c.get("value") or "").strip()[:200]
        try:
            n = int(c.get("from"))
        except (TypeError, ValueError):
            continue
        if kind not in _CLUE_KINDS or not value or (kind, value.lower()) in have or not done(run, n):
            continue
        if not hunt_ai._seen([value], [n], run.results):   # text in a log can't plant a clue the rows never held
            continue
        run.clues.append({"kind": kind, "value": value, "from": n, "why": hunt_ai._no_links(str(c.get("why") or "")[:120])})
        have.add((kind, value.lower()))
        added += 1
    return added


def investigation(final: dict, run) -> dict:
    """The verdict, impact, recommendations and next questions, in the shape the page renders. A host or account is
    named as affected only when a finished result returned it."""
    imp = final.get("impact") if isinstance(final.get("impact"), dict) else {}
    finished = [n for n in range(1, len(run.results) + 1) if done(run, n)]

    def seen(items):
        vals = [str(x).strip()[:120] for x in (items if isinstance(items, list) else [])[:30] if str(x).strip()]
        return hunt_ai._seen(vals, finished, run.results)[:20] if finished else []

    def pick(v, allowed, default):
        v = str(v or "").lower()
        return v if v in allowed else default
    return {
        "verdict": pick(final.get("verdict"), _VERDICTS, "inconclusive"),
        "impact": {"summary": hunt_ai.defang(str(imp.get("summary") or "")[:800]),
                   "severity": pick(imp.get("severity"), _SEVERITY, "none"),
                   "outcome": pick(imp.get("outcome"), _OUTCOMES, "unknown"),
                   "hosts": seen(imp.get("hosts")), "users": seen(imp.get("users"))},
        "recommendations": [hunt_ai._no_links(str(x).strip()[:300]) for x in (final.get("recommendations") or [])[:8]
                            if isinstance(x, str) and x.strip()],
        "next_questions": [re.sub(r"[<>\x00-\x1f]", "", str(x)).strip()[:200] for x in (final.get("next_questions") or [])[:4]
                           if isinstance(x, str) and x.strip()],
    }
