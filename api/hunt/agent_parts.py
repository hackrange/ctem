"""HuntStack: the parts of a question, and whether each one was measured before the answer.

The same question should get the same core answer every time. In its first step the AI names what kind of question it
is (a playbook) and writes down each thing the question asks, in the analyst's words. The playbook adds the parts an
analyst always checks for that kind of question, so the basics never depend on how one run happened to go: who was
signed in when something ran on a machine, what wrote a file someone reported, how many bytes left and to where.

Every step the AI sees the parts and which finished results cover each one, and says which results answer which part.
A claim counts only for a finished result that did not fail and is not still running: zero rows from a finished search
is a measurement, an error or a search Splunk is still running is not. When the AI answers with a part nothing has
measured, it is sent back once to measure it, or to say plainly in the answer that it was not checked. The answer
lists every part with the results that cover it, or as not checked. Author: Tim Rice <tim.j.rice@hackrange.com>"""
from __future__ import annotations

import re

MAX_QUESTION_PARTS = 4
_CLEAN = re.compile(r"[\x00-\x1f<>]")

PLAYBOOKS: dict[str, tuple[str, list[str]]] = {
    "host_event": ("something that happened on one machine: who was signed in, what it did before and after", [
        "the event itself: its exact time from the process-start event, the account and the parent process",
        "who was signed in: the logon that started that session, from the machine's logon events over the 4 hours "
        "before the event (\"minutes\": 240): account, logon type and source address",
        "what the person ran before and after: process starts in the window under that account, in time order with "
        "command lines and parents (leave out SYSTEM, the machine's own account and agents such as management or "
        "log-forwarding tools, or their rows bury the person's commands)",
        "network connections and DNS lookups from the machine in that window",
        "changes in that window: autostart entries, services, scheduled tasks, scripts or files written",
    ]),
    "file_or_tool": ("a file, script or program someone reported as malicious", [
        "every machine where the file or program was seen, with path and time (searched with a wildcard)",
        "what wrote or delivered it: its parent process, and that program's downloads in the web gateway or proxy",
        "whether it ran: process starts of it, or of the interpreter that runs it",
        "other machines that fetched the same files or contacted the same destination",
    ]),
    "data_leaving": ("data leaving the network, or beaconing", [
        "bytes sent out per person and machine to outside destinations, largest first",
        "uploads to personal storage or file sharing (POST or PUT), with file names",
        "connections at a near-constant interval, measured per destination: how many machines reach it, how many "
        "connections, the mean gap and its spread (stdev divided by mean); few machines, many connections and a small "
        "spread is the signal",
        "the people and machines behind the largest or most regular flows, and since when",
    ]),
    "account": ("what one account did", [
        "the account's sign-ins: from where, to which machines, successes and failures",
        "what the account ran or changed",
        "how this compares with the account's own usual activity",
    ]),
}

ASK_FIRST = (
    "FIRST STEP ONLY: also name the kind of question, \"playbook\": " + " | ".join(
        f"\"{k}\" ({v[0]})" for k, v in PLAYBOOKS.items()) + " | \"none\", and list each separate thing the question "
    f"asks as \"parts\": [\"...\"] (at most {MAX_QUESTION_PARTS}, in the analyst's words). The playbook's own parts "
    "are added for you; investigate all of them.\n"
)
COVERED = ('"covered": {"<part number>": [<result numbers that measured it>]} (the parts your finished results answer; '
           'a finished search with no rows counts, a failed or still-running one does not)')


def _text(v, n: int = 200) -> str:
    return _CLEAN.sub(" ", str(v or "")).strip()[:n]


def take(reply: dict, run) -> None:
    """The parts (first step) and which results the AI says answer which part (every reply)."""
    if not run.parts and run.step <= 1:
        asked = [_text(p) for p in (reply.get("parts") if isinstance(reply.get("parts"), list) else [])][:MAX_QUESTION_PARTS]
        run.parts = [{"text": p, "from": "question"} for p in asked if p]
        book = str(reply.get("playbook") or "").strip().lower()
        if book in PLAYBOOKS:
            run.playbook = book
            run.parts += [{"text": p, "from": "playbook"} for p in PLAYBOOKS[book][1]]
    covered = reply.get("covered")
    if not isinstance(covered, dict):
        return
    for k, nums in list(covered.items())[:20]:
        try:
            i = int(k)
        except (TypeError, ValueError):
            continue
        if 1 <= i <= len(run.parts) and isinstance(nums, list):
            for n in nums[:10]:
                if isinstance(n, int) and not isinstance(n, bool):
                    run.claims.setdefault(i, set()).add(n)


def counts(run, n: int) -> bool:
    """A result that measured something: finished, not failed, not still running in Splunk."""
    if not 1 <= n <= len(run.results):
        return False
    r, st = run.results[n - 1], run.steps[n - 1]
    return (st.get("status") == "done" and not r.get("error") and not r.get("running")
            and r.get("kind") in ("search", "ctem", "correlate"))


def covered_by(run, i: int) -> list[int]:
    return sorted(n for n in run.claims.get(i, set()) if counts(run, n))


def missing(run) -> list[int]:
    return [i for i in range(1, len(run.parts) + 1) if not covered_by(run, i)]


def block(run) -> str:
    """The parts as the AI sees them each step."""
    if not getattr(run, "parts", None):
        return ""
    lines = []
    for i, p in enumerate(run.parts, 1):
        got = covered_by(run, i)
        lines.append(f"{i}. {p['text']}" + (" [always checked for this kind of question]" if p["from"] == "playbook" else "")
                     + (f" -- answered by {', '.join(f'#{n}' for n in got)}" if got else " -- NOT MEASURED YET"))
    todo = ("Measure the parts NOT MEASURED YET first, several at once in this step, before following other leads.\n"
            if run.step >= 2 and missing(run) else "")
    return ("QUESTION PARTS (measure every one before you answer; in the summary, answer each in turn or say it was "
            "not checked):\n" + "\n".join(lines) + "\n" + todo)


def push(run) -> str:
    """Why an answer goes back once: the parts nothing measured."""
    gaps = "; ".join(f"{i}. {run.parts[i - 1]['text']}" for i in missing(run))
    return ("You tried to answer, but no finished result measures these parts of the question: " + gaps[:900] +
            ". Run the searches that measure them now (say which result covers which part in \"covered\"), or, if they "
            "cannot be measured with this data, answer and say for each one that it was not checked.")


def for_answer(run) -> list[dict]:
    """The parts as the page lists them: each with the results that answer it, or none (not checked)."""
    return [{"text": p["text"], "from": p["from"], "covered_by": covered_by(run, i)} for i, p in enumerate(run.parts, 1)]
