"""What HuntStack (api/hunt/agent.py) tells the AI at each step: the results so far (log data fenced as data), the
investigator's method, the actions it may ask for and the shape of its answer."""
from __future__ import annotations

import json
import time

from api.core.untrusted import fence
from api.hunt import agent_parts
from api.hunt import ai as hunt_ai
from api.hunt.agent_case import _ANSWER, _CLUES


MAX_REFUSED = 8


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
        if r.get("narrowed"):
            head += f"\n    MEASURED OVER {r['narrowed'].upper()} ONLY: the whole range hit the time limit"
        if r.get("running"):
            head += (f"\n    STILL RUNNING IN SPLUNK ({int(100 * float(r['running'].get('progress') or 0))}% scanned): these are "
                     "its rows so far, and its full rows replace them when it finishes; nothing missing here is absent yet")
        elif r.get("partial"):
            head += "\n    STOPPED AT THE TIME LIMIT: these rows may be incomplete; narrow it to get all of them"
        body, used = [f"    {r['count']} rows; columns: {', '.join(r.get('columns') or [])[:400]}"], 0
        for row in (r.get("rows") or [])[:25]:
            line = "    " + json.dumps({k: v for k, v in row.items() if v not in ("", None)})[:300]
            if used + len(line) > per:
                body.append("    ...")
                break
            body.append(line)
            used += len(line)
        parts.append(head + "\n" + "\n".join(body))
    out = "\n".join(parts) or "(nothing yet)"
    if getattr(run, "refused", None):
        out += ("\nFROM THE LAST STEP, NOT RUN (fix these and ask again; every action needs its \"type\"):\n"
                + "\n".join(f"- {x[:300]}" for x in run.refused[:MAX_REFUSED]))
    return out


def _live_map(found: dict) -> str:
    if not found:
        return "(no live counts)"
    return "\n".join(f"- index={i}: " + ", ".join(f"{st} ({c})" for st, c in sorted(sts.items(), key=lambda x: -x[1])[:15])
                     for i, sts in found.items())


_ACTIONS = (
    "Actions (up to {n} per step; they run at the same time, so ask for independent ones together):\n"
    '  {{"type": "search", "title": "...", "why": "...", "spl": "search index=<name> ...", '
    '"around": {{"first": "YYYY-MM-DD HH:MM:SS", "last": "...", "minutes": 15}}}}  around is optional: Splunk then '
    "reads only from that many minutes (default 30) before first to after last, in UTC as the rows show it\n"
    '  {{"type": "fields", "title": "...", "index": "<name>", "sourcetype": "<optional>"}}  what fields an index holds\n'
    '  {{"type": "ctem", "title": "...", "table": "<table>", "filters": {{"field": "value"}}, "limit": 100}}  '
    "any OPEN-CTEM table\n"
    '  {{"type": "correlate", "title": "...", "left": <result number>, "right": <result number>, '
    '"left_key": "<column of left>", "right_key": "<column of right>", "mode": "both|left_only"}}  '
    "rows of left whose host/user/IP is (both) or is not (left_only) in right, in Python, no search\n"
)


async def _ask_step(ai, question: str, label: str, maps: str, run) -> dict:
    from api.hunt.agent import MAX_ACTIONS, MAX_SEARCHES, MAX_STEPS
    from api.integrations.splunk import SEARCH_MAX_SECONDS
    from datetime import datetime, timezone
    left_searches = MAX_SEARCHES - run.searches
    when = f"Time range: {label}. Now: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC."
    prompt = (
        f"Question from the analyst: {question[:2000]}\n{when}\n\n{maps}\n\n"
        f"RESULTS SO FAR (numbered):\n{fence(_transcript(run))}\n\n{agent_parts.block(run)}"
        f"{agent_parts.ASK_FIRST if run.step <= 1 else ''}\n"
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
        "SPLUNK LIMITS: every search is stopped after " + str(SEARCH_MAX_SECONDS) + " seconds. The live counts above "
        "show how many events each index holds in this range. On a busy index (tens of millions of events or more) "
        "name the sourcetype, aggregate with stats or tstats rather than listing events, and narrow the window inside "
        "the SPL (earliest=-4h or earliest=-24h); then say in the summary which window you measured. Never sample "
        "with head before stats: a sample cannot show volume or timing. A search marked as stopped at the time limit "
        "proves nothing either way: narrow it and run it again.\n"
        "METHOD FOR COMMON QUESTIONS: data leaving: sum the bytes SENT, not event counts (fields like bytes_out, "
        "sent_bytes, requestsize, req_size or upload size; on web logs only POST and PUT requests are uploads, and a "
        "file name or file type field usually describes a DOWNLOAD unless its name says upload) by user, host and "
        "destination; then look closer at personal cloud storage, file sharing, webmail, paste and AI sites, named "
        "file uploads and large transfers outside working hours. Beaconing: per host and destination, the gap "
        "between connections (sort by host, destination and time, then streamstats current=f last(_time)) and how "
        "much it varies (stdev divided by the mean gap); many connections at a near-constant gap to a destination "
        "few hosts use is the signal. Then find the machines behind it in the same data (source IP or host fields), "
        "what process makes the connection, and since when. Rule out well-known services by name, and say which "
        "ones you ruled out. Before calling a fixed interval beaconing, check the destination port and protocol and how "
        "many machines share it: time sync (123), DNS (53), SNMP, syslog, NetFlow, backup and vendor monitoring or "
        "call-home traffic, often from many servers to one address, is routine. Flow records repeat every few "
        "seconds for ONE long-lived connection: the same source port each time means one session, not many "
        "connections. Rate severity high, or suggest containing a host, only when the evidence shows something "
        "malicious (threat intel, an EDR detection, an unknown process, data volume), never for timing alone.\n"
        "SEARCHING LIKE AN INVESTIGATOR: names the analyst typed (files, tools, hosts) may be misspelled or partial: "
        "search the distinctive stem with a wildcard (zz991* also finds zz9911_beacon.vbs) and shorten it before "
        "deciding nothing exists. In many indexes the host field is the log forwarder, not the machine: find the "
        "field that names the endpoint (ComputerName, devicehostname, dest, src_host, device) from the fields before "
        "filtering by machine. Before saying something did NOT happen on a machine, show that the search can see "
        "that machine in the window (count its events by that field); zero rows from a search that could not see it "
        "prove nothing, and never call the analyst's report unsupported from zero rows alone. For a file a program "
        "dropped, follow the delivery path too: the program's downloads and destinations in the web gateway or proxy "
        "logs, then search every machine for the same indicator, not only the ones the analyst named.\n"
        "READ THE RAW EVENTS: a sensor event that names the file and the action (a script written to a Startup "
        "folder, a process launched, a file downloaded) IS the evidence: say it was seen, with machine, time and path, "
        "even when open-ctem's own alert and EDR tables hold nothing. Being in the software inventory or installed by "
        "IT does not make a program safe: a trusted updater that writes a script into a Startup folder is the "
        "supply-chain case, and the analyst already said the tool is treated as compromised. When a file the analyst "
        "called malicious is confirmed written to an autostart location on several machines, rate it at least high "
        "even if it has not run yet. Search the web gateway or proxy for the delivering program's destination: which "
        "files it fetched, when each was first served, and which other machines fetched them.\n"
        "AROUND ONE EVENT: when the question asks what happened before and after an event, first find the event's "
        "exact time, then give each search about it \"around\" with that time and the minutes asked for (15 minutes "
        "either side: \"minutes\": 15), so Splunk reads minutes of data, not the whole range. Never narrow time with "
        "| where on _time or an epoch field: Splunk still reads the whole range first, and the search runs out of time. The time a command ran is "
        "its process-start event; a command-history or console-history event is a later snapshot of everything typed "
        "so far, so it repeats earlier commands and is not when they ran. Read who was signed in from logon events "
        "(account, logon type, source address), not from a device's last-user field; the logon that started a "
        "session is often well before the event, so when the window shows none, search that machine's logons over "
        "the hours before it (\"minutes\": 240), or match the session or logon id of the process. A field "
        "with the sensor's own public address (such as aip or an external-IP field) is the machine's own internet "
        "address, the same on all its events: it is not a remote party or a lead.\n"
        "Check the fields of an index before searching it if you are unsure of field names, retry a search that failed "
        "or found nothing with a different index, sourcetype or field, and use correlate to join results. "
        "Splunk is only one source: open-ctem "
        "holds EDR telemetry (which machines ran a process, DNS, network, logons), EDR events, alerts from every tool, "
        "threat intel, installed software, vulnerabilities, devices, users, identity threats, IP history and more, "
        "so use those tables whenever they can answer, alone or alongside Splunk. Stay on the question: only look "
        "at what can answer it. Answer as soon as the results answer the question; do not search just to search.\n"
        + _ACTIONS.format(n=MAX_ACTIONS) + hunt_ai._LOOKUP_RULES + "\n"
        'Reply with JSON, either {"thinking": "one plain sentence: what you know and what you do next", '
        '"steps_left": <how many more steps you expect, 0-' + str(MAX_STEPS) + '>, "clues": ' + _CLUES + ', '
        + agent_parts.COVERED + ', "actions": [...]' + (', "playbook": "...", "parts": [...]' if run.step <= 1 else '') + '} '
        'or, when you can answer, {"thinking": "...", "done": true, "clues": [...], ' + agent_parts.COVERED + ', ' + _ANSWER + '}'
    )
    t0 = time.monotonic()
    out = await hunt_ai.ask_json(ai, prompt, max_tokens=3000, timeout=120.0, purpose="hunt")
    run.ai_secs.append(time.monotonic() - t0)
    return out if isinstance(out, dict) else {}


async def _final(ai, question: str, label: str, maps: str, run, why: str) -> dict:
    """An answer from what the run has, when it has to stop before the AI said it was done."""
    prompt = (
        f"Question from the analyst: {question[:2000]}\nTime range: {label}.\n\n{maps}\n\n"
        f"RESULTS (numbered):\n{fence(_transcript(run))}\n\n{agent_parts.block(run)}\nThe investigation has to stop now "
        f"({why}). Answer from these results only, and say in the summary what is still unknown. Reply with JSON "
        "{" + agent_parts.COVERED + ", " + _ANSWER + "}"
    )
    t0 = time.monotonic()
    out = await hunt_ai.ask_json(ai, prompt, max_tokens=1500, timeout=120.0, purpose="hunt")
    run.ai_secs.append(time.monotonic() - t0)
    return out if isinstance(out, dict) else {}
