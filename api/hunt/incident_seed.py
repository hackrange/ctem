"""An incident opened from a hunt starts with what the hunt found, filed under the PICERL phase each piece belongs to:
the summary and findings under Identification, the hosts that may need containing under Containment, and each
suggested action under the phase its words point to. Everything from the AI is marked ai_suggested, so the page and
the after-action report show it as a suggestion for a person to decide on, never as something done."""
from __future__ import annotations

import re

_PHASE_WORDS = (
    ("containment", r"\b(contain|isolat|quarantin|disable|block|suspend|revoke|lock|disconnect|segment)"),
    ("eradication", r"\b(remov|delet|uninstall|reimag|re-imag|rebuild|clean|eradicat|patch|wipe|kill|purge)"),
    ("recovery", r"\b(restor|re-enable|reenable|recover|monitor|return to|bring back|validate|verify the fix)"),
    ("lessons", r"\b(tune|tuning|lesson|improve|update (the )?(policy|playbook|rule)|train|awareness|detection rule)"),
    ("preparation", r"\b(playbook|runbook|backup plan|prepare)"),
)
MAX_SEEDS = 40


def phase_of(text: str) -> str:
    t = text.lower()
    for phase, words in _PHASE_WORDS:
        if re.search(words, t):
            return phase
    return "identification"


def snapshot(result: dict, issue: int | None = None) -> dict:
    """What the team keeps from the hunt: the question, answer, verdict, impact, clues, findings and suggestions.
    With issue, just that one finding of it (the hunt's question and answer kept for context)."""
    inv = result.get("investigation") or {}
    if issue is not None:
        one = (result.get("issues") or [])[issue]
        who = one.get("involved") or {}
        inv = {"impact": {"hosts": list(who.get("hosts") or [])[:20], "users": list(who.get("users") or [])[:20]}}
        result = {**result, "issues": [one], "clues": []}
    return {"kind": "hunt", "question": str(result.get("question") or "")[:2000], "summary": str(result.get("summary") or "")[:4000],
            "time_label": result.get("time_label"), "sources": list(result.get("sources") or [])[:20],
            "advanced": bool(result.get("advanced")), "investigation": inv, "clues": list(result.get("clues") or [])[:60],
            "issues": [{k: i.get(k) for k in ("title", "severity", "confidence", "what_happened", "why_it_matters", "timeline",
                                              "involved", "what_to_do")} for i in (result.get("issues") or [])[:20]
                       if isinstance(i, dict)]}


def alert_snapshot(a: dict) -> dict:
    """What the team keeps from a Cyber Threats alert: what the tool reported, as it reported it."""
    keep = ("id", "title", "source", "severity", "status", "detected_at", "hostname", "tactic", "technique", "technique_id", "link")
    return {"kind": "alert", "alert": {k: a.get(k) for k in keep}, "fields": a.get("fields") or {}, "ends": a.get("ends") or {}}


def alert_seeds(snap: dict) -> list[dict]:
    a = snap.get("alert") or {}
    f = {**(snap.get("ends") or {}), **(snap.get("fields") or {})}
    detail = "; ".join(f"{k}: {v}" for k, v in f.items() if isinstance(v, str) and v)[:1500]
    out = [{"phase": "identification", "kind": "finding", "ai_suggested": False,
            "text": f"{a.get('source') or 'Tool'} alert ({a.get('severity') or 'unknown'}): {a.get('title') or ''}"
                    f"{' on ' + a['hostname'] if a.get('hostname') else ''} at {a.get('detected_at') or 'an unknown time'}"
                    + (f". MITRE {a['technique_id']} {a.get('technique') or ''}".rstrip() if a.get("technique_id") else "")},
           {"phase": "identification", "kind": "task", "ai_suggested": False,
            "text": "Confirm what happened: is it real, how far did it reach, which other hosts and accounts show the same activity"}]
    if detail:
        out.insert(1, {"phase": "identification", "kind": "evidence", "ai_suggested": False, "text": f"Recorded by the tool: {detail}"})
    if a.get("hostname"):
        out.append({"phase": "containment", "kind": "task", "ai_suggested": False,
                    "text": f"Decide whether to contain {a['hostname']}: confirm it in the EDR console first"})
    out.append({"phase": "lessons", "kind": "task", "ai_suggested": False,
                "text": "Hold the lessons-learned review: what worked, what didn't, what to change"})
    return out


def seeds(snap: dict) -> list[dict]:
    """[{phase, kind, text, ai_suggested}] to start the incident with."""
    if snap.get("kind") == "alert":
        return alert_seeds(snap)
    out = []
    inv = snap.get("investigation") or {}
    imp = inv.get("impact") or {}
    if snap.get("summary"):
        out.append({"phase": "identification", "kind": "finding", "text": f"Hunt answer: {snap['summary']}", "ai_suggested": True})
    if imp.get("summary"):
        out.append({"phase": "identification", "kind": "finding", "ai_suggested": True,
                    "text": f"Impact ({imp.get('severity', 'unknown')}, {imp.get('outcome', 'unknown')}): {imp['summary']}"})
    for i in snap.get("issues") or []:
        out.append({"phase": "identification", "kind": "finding", "ai_suggested": True,
                    "text": f"{i.get('title')} ({i.get('severity')}): {i.get('what_happened') or ''}".strip()})
    for h in imp.get("hosts") or []:
        out.append({"phase": "containment", "kind": "task", "ai_suggested": True,
                    "text": f"Decide whether to contain {h}: confirm it in the EDR console first"})
    for r in inv.get("recommendations") or []:
        out.append({"phase": phase_of(r), "kind": "task", "text": r, "ai_suggested": True})
    for i in snap.get("issues") or []:
        for r in i.get("what_to_do") or []:
            if isinstance(r, str) and r.strip():
                out.append({"phase": phase_of(r), "kind": "task", "text": r, "ai_suggested": True})
    out.append({"phase": "lessons", "kind": "task", "ai_suggested": False,
                "text": "Hold the lessons-learned review: what worked, what didn't, what to change"})
    seen, unique = set(), []
    for s in out:
        key = (s["phase"], s["text"].strip().lower())
        if s["text"].strip() and key not in seen:
            seen.add(key)
            unique.append({**s, "text": s["text"].strip()[:2000]})
    return unique[:MAX_SEEDS]
