"""Investigate: a script that Windows starts from a Startup folder at sign-in (Explorer -> wscript/cscript -> a .vbs
in Start Menu\\Programs\\Startup). Programs such as container or sync tools add one for "start at login", and an
intruder uses the same place to stay on a computer. Read-only searches of the EDR's own events (never the alert's
text) answer seven checks; the runs are routine only when every required one holds:

0. bound       the alert itself is one of these runs (it names the script host, at a run's time): a nearby run never
               explains a different alert
1. children    every program the script started belongs to software Approved in CTEM on this computer, runs from that
               software's install folder, has the same hash and command line every run, is not a program that runs
               whatever it's handed (an interpreter, shell or browser), and when that folder is one the user can write
               to (AppData\\Local\\Programs) the same file is on other computers too
2. quiet       the script host itself did nothing else: no network, no files or registry written, no other programs,
               and no shell or script program started by Explorer or WMI within seconds of a run
3. history     the same script ran at sign-in on at least 3 earlier days
4. launcher    the script host is the Windows program in System32/SysWOW64 with a hash common across the fleet
5. name        the script's name matches the approved software (support only: anyone can pick a name)
6. writer      when the EDR still has it, the program that wrote that exact file is that same software, from its
               install folder (else unknown)
7. content     the script's own text: not in the EDR's events, always "not seen"

Every value put in a search (host, sensor id, process ids, hashes, a file name) is checked against a strict pattern
first and the search passes the hunt's read-only check."""
from __future__ import annotations

import re
from datetime import datetime, timezone

EDR = "crowdstrike:events:sensor"
HISTORY_DAYS, LAUNCHER_FLEET, CHILD_FLEET, MAX_PIDS, LOOKBACK_DAYS = 3, 10, 10, 40, 35   # 35 days: ~5 weekly sign-ins
BIND_SECONDS = 120   # the alert must be one of these runs: a run this close to the alert's own time
# Programs that run whatever they're handed: never proof of anything, whatever folder they're in
_RUNS_ANYTHING = re.compile(r"^(python\d*|pythonw|py|pyw|node|java|javaw|ruby|perl|php|deno|bun|powershell|pwsh|cmd|wscript|"
                            r"cscript|mshta|rundll32|regsvr32|msiexec|chrome|msedge|firefox|brave|opera|iexplore|vivaldi|"
                            r"electron|code|wsl|bash|sh|git-bash|conhost)\.exe$", re.I)
_AID = re.compile(r"^[0-9a-f]{32}$")
_PID = re.compile(r"^\d{1,20}$")
_SHA = re.compile(r"^[0-9a-f]{64}$")
_NAME = re.compile(r"^[A-Za-z0-9][\w .()-]{0,99}\.(vbs|vbe|js|jse|wsf)$", re.I)
_LAUNCH = re.compile(r'^"?(?P<exe>[a-z]:\\windows\\(system32|syswow64)\\(w|c)script\.exe)"?'
                     r'(?:\s+//[a-z:]+)*\s+"?(?P<script>[a-z]:\\[^"*?<>|]+?\.(vbs|vbe|js|jse|wsf))"?\s*$', re.I)
_STARTUP = re.compile(r"\\(users\\[^\\]+\\appdata\\roaming|programdata)\\microsoft\\windows\\start menu\\programs\\startup\\[^\\]+$", re.I)
_HOME = re.compile(r"^(\\device\\harddiskvolume\d+|[a-z]:)\\(program files( \(x86\))?\\(?P<pf>[^\\]+)|"
                   r"users\\(?P<who>[^\\]+)\\appdata\\local\\programs\\(?P<lp>[^\\]+))\\([^\\]+\\)*[^\\]+\.exe$", re.I)
_QUIET_EVENTS = {"EndOfProcess", "ImageHash"}   # anything else the script host did is a concern


def _norm(v) -> str:
    return re.sub(r"[^a-z0-9]", "", str(v or "").lower())


def _ties(a, b) -> bool:
    """One name contains the other, ignoring case, spaces and punctuation, at 4+ letters ("podman-desktop" ~ "Podman Desktop")."""
    x, y = _norm(a), _norm(b)
    return len(x) >= 4 and len(y) >= 4 and (x in y or y in x)


def _leaf(p) -> str:
    return str(p or "").replace("/", "\\").rsplit("\\", 1)[-1]


def _q(v: str) -> str:
    return '"' + v + '"'


def launch(command_line) -> dict | None:
    """{launcher, script} for "wscript.exe <a Startup-folder script>" with no other arguments; None otherwise."""
    m = _LAUNCH.match(str(command_line or "").strip())
    if not m or not _STARTUP.search(m.group("script")):
        return None
    return {"launcher": m.group("exe"), "script": m.group("script")}


def candidate(found: dict) -> dict | None:
    """The first Explorer-started script host event (Investigate's endpoint rows) that runs a Startup-folder script."""
    for e in (found or {}).get("run_dialog") or []:
        if str(e.get("process") or "").lower() in ("wscript.exe", "cscript.exe") and (got := launch(e.get("command_line"))):
            return got
    return None


def without_runs(events: list[dict], script: str) -> list[dict]:
    """Investigate's events minus exactly the proven script's runs: the script host running that one file, nothing else.
    A command that only mentions the path, or a look-alike file next to it, stays."""
    return [e for e in events or [] if not (str(e.get("process") or "").lower() in ("wscript.exe", "cscript.exe")
                                           and (x := launch(e.get("command_line"))) and x["script"].lower() == script.lower())]


async def _software(db, host: str) -> list[dict]:
    """The approved software CTEM's inventory has on this computer now."""
    from sqlalchemy import select

    from api.core.device_match import find_device
    from api.models.software import SoftwareInstall, SoftwareTitle
    from api.routes.software import _live
    dev = await find_device(db, host)
    if dev is None:
        return []
    rows = (await db.execute(select(SoftwareTitle.title, SoftwareTitle.vendor).join(SoftwareInstall, SoftwareInstall.title_id == SoftwareTitle.id)
                             .where(SoftwareInstall.device_id == dev.id, SoftwareTitle.status == "approved", _live()).distinct())).all()
    return [{"title": t, "vendor": v} for t, v in rows]


def _child_ok(path: str, titles: list[dict]) -> dict | None:
    """The approved title this program belongs to: its install folder and file name both tie to the title."""
    m = _HOME.match(str(path or ""))
    if not m:
        return None
    folder = m.group("pf") or m.group("lp")
    fits = [t for t in titles if _ties(folder, t["title"]) and _ties(_leaf(path).rsplit(".", 1)[0], t["title"])]
    # the closest title: the folder's own name first, then the longest ("Podman Desktop" over "Podman")
    return max(fits, key=lambda t: (_norm(t["title"]) == _norm(folder), len(_norm(t["title"]))), default=None)


def _secs(t) -> float | None:
    try:
        x = float(t)
        return x if x == x and abs(x) < 1e11 else None   # no NaN, inf or far-off times
    except (TypeError, ValueError):
        try:
            return datetime.fromisoformat(str(t).replace("Z", "+00:00")).timestamp()
        except (ValueError, OverflowError, OSError):
            return None


def _tail(p) -> str:
    """A path without its drive or volume, lower case: C:\\Users\\x and \\Device\\HarddiskVolume3\\Users\\x compare equal."""
    return re.sub(r"^(\\device\\harddiskvolume\d+|[a-z]:)", "", str(p or "").replace("/", "\\").lower())


_HELPERS = ("powershell", "pwsh", "cmd", "mshta", "rundll32", "regsvr32", "python", "pythonw", "node", "wscript", "cscript",
            "curl", "bitsadmin", "certutil", "msiexec", "schtasks", "reg")
NEAR_SECONDS = 30
_MINE = {"sensor", "runs", "children", "nearby", "activity", "launcher", "child_fleet", "writer", "writer_image"}


def _day(t) -> str | None:
    try:
        return datetime.fromtimestamp(float(t), tz=timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError, OverflowError, OSError):
        try:
            return str(t)[:10] if str(t)[:4].isdigit() else None
        except Exception:  # noqa: BLE001
            return None


async def examine(db, s: dict, idx: list[str], one, seen: dict) -> dict:
    """seen: candidate() for this alert. one(name, spl, earliest, latest) -> (name, rows), failures noted by the caller.
    Returns {expected, title, script, checks: [{key, label, state, detail}], writeup}."""
    host, t = s.get("host"), s.get("when")
    base = "(" + " OR ".join(f"index={i}" for i in idx) + ")"
    script = seen["script"]
    checks: list[dict] = []

    def add(key, label, state, detail=""):
        checks.append({"key": key, "label": label, "state": state, "detail": str(detail)[:400]})

    out = {"expected": False, "title": None, "script": script, "checks": checks}
    aid_rows = (await one("sensor", f"search {base} sourcetype={_q(EDR)} ComputerName={_q(host)} | head 1 | table aid",
                          t - 86400, t + 3600))[1] if host else []
    aid = next((str(r.get("aid") or "").lower() for r in aid_rows if _AID.match(str(r.get("aid") or "").lower())), None)
    if not aid:
        add("sensor", "The computer's EDR events could be found", "unknown", "No EDR events from this computer in that day")
        out["writeup"] = writeup(out, s, [])
        return out
    a = f"aid={aid}"
    runs = (await one("runs", f"search {base} sourcetype={_q(EDR)} {a} event_simpleName=ProcessRollup2 ParentBaseFileName=explorer.exe "
                              f"(ImageFileName={_q('*wscript.exe')} OR ImageFileName={_q('*cscript.exe')}) "
                              f"| table _time TargetProcessId ImageFileName CommandLine SHA256HashData UserName | head 300",
                      t - LOOKBACK_DAYS * 86400, t + 3600))[1]
    mine = [r for r in runs if (x := launch(r.get("CommandLine"))) and x["script"].lower() == script.lower()]
    odd = [r for r in runs if (x := launch(r.get("CommandLine"))) is None and script.lower() in str(r.get("CommandLine") or "").lower()]
    pids = [str(r.get("TargetProcessId")) for r in mine if _PID.match(str(r.get("TargetProcessId") or ""))][:MAX_PIDS]
    days = sorted({d for r in mine if (d := _day(_secs(r.get("_time"))))})   # UTC days, like the alert's
    since = t - LOOKBACK_DAYS * 86400
    try:   # the follow-up searches start at the first run found, not the whole lookback
        since = max(since, int(datetime.fromisoformat(min(str(r.get("_time")) for r in mine).replace("Z", "+00:00")).timestamp()) - 60)
    except (ValueError, TypeError):
        pass
    alert_day = _day(t)
    titles = await _software(db, host)
    by_pid = " OR ".join(f"ParentProcessId={p}" for p in pids)
    ctx = " OR ".join(f"ContextProcessId={p}" for p in pids)
    kids = (await one("children", f"search {base} sourcetype={_q(EDR)} {a} event_simpleName=ProcessRollup2 ({by_pid}) "
                                  f"| table _time ParentProcessId ImageFileName CommandLine SHA256HashData | head 300",
                      since, t + 3600))[1] if pids else []
    helpers = " OR ".join(f"ImageFileName={_q('*' + h + '.exe')}" for h in _HELPERS)
    near = (await one("nearby", f"search {base} sourcetype={_q(EDR)} {a} event_simpleName=ProcessRollup2 "
                                f"(ParentBaseFileName=WmiPrvSE.exe OR (ParentBaseFileName=explorer.exe ({helpers}))) "
                                f"| table _time TargetProcessId ParentBaseFileName ImageFileName | head 300",
                      since, t + 3600))[1] if pids else []
    run_at = [x for r in mine if (x := _secs(r.get("_time"))) is not None]
    near = [r for r in near if str(r.get("TargetProcessId")) not in pids and (x := _secs(r.get("_time"))) is not None
            and any(abs(x - y) <= NEAR_SECONDS for y in run_at)]
    acts = (await one("activity", f"search {base} sourcetype={_q(EDR)} {a} ({ctx}) | stats count values(DomainName) as dns "
                                  f"values(RemoteAddressIP4) as ip values(TargetFileName) as files by event_simpleName",
                      since, t + 3600))[1] if pids else []

    # 1. children
    images = {str(k.get("ImageFileName") or "") for k in kids}
    hashes = {str(k.get("SHA256HashData") or "").lower() for k in kids}
    cmds = {re.sub(r"\s+", " ", str(k.get("CommandLine") or "").strip().lower()) for k in kids}
    owners = {p: _child_ok(p, titles) for p in images}
    owner = next(iter({o["title"] for o in owners.values() if o}), None)
    parents = {str(k.get("ParentProcessId") or "") for k in kids}
    user_dir = any((m := _HOME.match(p)) and m.group("lp") for p in images)
    kid_fleet = 0
    if user_dir and len(hashes) == 1 and _SHA.match(h := next(iter(hashes))):
        rows = (await one("child_fleet", f"search {base} sourcetype={_q(EDR)} event_simpleName=ProcessRollup2 SHA256HashData={_q(h)} aid!={aid} "
                                         f"| stats dc(aid) as hosts", t - 30 * 86400, t + 3600))[1]
        try:
            kid_fleet = int(float((rows or [{}])[0].get("hosts") or 0))
        except (TypeError, ValueError):
            kid_fleet = 0
    label = "Started only approved software from its install folder, same file and command every time"
    if not pids:
        add("children", label, "unknown", "No runs found")
    elif not kids:
        add("children", label, "not_met", "The script started no program, so it does its work itself")
    elif any(_RUNS_ANYTHING.match(_leaf(p)) for p in images):
        add("children", label, "not_met", "It starts a program that runs whatever it's handed: " +
            ", ".join(sorted({_leaf(p) for p in images if _RUNS_ANYTHING.match(_leaf(p))})[:3]))
    elif not all(owners.values()) or len({o["title"] for o in owners.values()}) != 1 or len(hashes) != 1 or "" in hashes:
        bad = [p for p, o in owners.items() if not o]
        add("children", label, "not_met",
            ("Not approved software in its install folder: " + ", ".join(_leaf(p) for p in bad[:3])) if bad else
            f"{len(hashes)} different files ran" if len(hashes) != 1 else "more than one program")
    elif len(cmds) != 1 or re.search(r"https?:|\\\\|\.(vbs|vbe|js|jse|wsf|ps1|bat|cmd|hta|dll)\b", next(iter(cmds))):
        add("children", label, "not_met", f"{len(cmds)} different command lines" if len(cmds) != 1 else
            "Its command line hands it a script, a link or a network path")
    elif len(kids) >= 300 or not set(pids) <= parents:   # a run with no child row: the search came back short, or that run did something else
        add("children", label, "unknown", f"Found what {len(parents & set(pids))} of {len(pids)} runs started, so it may be incomplete")
    elif user_dir and kid_fleet < CHILD_FLEET:
        add("children", label, "unknown", f"{_leaf(next(iter(images)))} is in a folder the user can write to and its file is on "
            f"{kid_fleet} other computer{'s' if kid_fleet != 1 else ''} in 30 days (needs {CHILD_FLEET}), so it can't be told from a copy "
            "named after the software")
    else:
        add("children", label, "met",
            f"{_leaf(next(iter(images)))} ({owner}, approved), {len(kids)} starts, one SHA-256 {next(iter(hashes))[:12]}..., "
            "one command line" + (f", on {kid_fleet} other computers" if user_dir else ""))
    # 2. quiet
    if not pids:
        add("quiet", "The script host did nothing else (no network, files, registry or other programs)", "unknown")
    elif len(mine) > len(pids):
        add("quiet", "The script host did nothing else (no network, files, registry or other programs)", "unknown",
            f"Only the newest {len(pids)} of {len(mine)} runs could be checked")
    else:
        noisy = [r for r in acts if str(r.get("event_simpleName")) not in _QUIET_EVENTS]
        ends = sum(int(float(r.get("count") or 0)) for r in acts if r.get("event_simpleName") == "EndOfProcess")
        if near:
            add("quiet", "The script host did nothing else (no network, files, registry or other programs)", "not_met",
                "Started by Explorer or WMI within seconds of a run: " + ", ".join(sorted({_leaf(r.get("ImageFileName")) for r in near})[:3]))
        elif noisy:
            add("quiet", "The script host did nothing else (no network, files, registry or other programs)", "not_met",
                "; ".join(f"{r.get('event_simpleName')} x{r.get('count')}" for r in noisy[:5]))
        elif ends < len(pids):   # every run ends once: fewer ends means the search came back incomplete
            add("quiet", "The script host did nothing else (no network, files, registry or other programs)", "unknown",
                f"The search returned {ends} of {len(pids)} runs' events, so it may be incomplete")
        else:
            add("quiet", "The script host did nothing else (no network, files, registry or other programs)", "met",
                f"Only {', '.join(sorted({str(r.get('event_simpleName')) for r in acts})) or 'its own start and end'} in {len(pids)} runs")
    # 3. history
    before = [d for d in days if alert_day and d < alert_day]
    add("history", f"The same script ran at sign-in on at least {HISTORY_DAYS} earlier days",
        "met" if len(before) >= HISTORY_DAYS else "not_met",
        f"{len(mine)} runs on {len(days)} days, first {days[0]}" if days else "No earlier runs")
    # 4. launcher
    lhash = {str(r.get("SHA256HashData") or "").lower() for r in mine}
    lpath = {str(r.get("ImageFileName") or "").lower() for r in mine}
    sys_path = all(re.search(r"\\windows\\(system32|syswow64)\\(w|c)script\.exe$", p) for p in lpath) and bool(lpath)
    now_hash = str((mine[0] if mine else {}).get("SHA256HashData") or "").lower()
    fleet = 0
    if _SHA.match(now_hash):
        rows = (await one("launcher", f"search {base} sourcetype={_q(EDR)} event_simpleName=ProcessRollup2 SHA256HashData={_q(now_hash)} "
                                      f"| stats dc(aid) as hosts", t - 30 * 86400, t + 3600))[1]
        try:
            fleet = int(float((rows or [{}])[0].get("hosts") or 0))
        except (TypeError, ValueError):
            fleet = 0
    add("launcher", "The script host is the Windows program, common across the fleet",
        "met" if sys_path and fleet >= LAUNCHER_FLEET else "not_met" if mine else "unknown",
        f"{'System32/SysWOW64' if sys_path else 'not in System32/SysWOW64'}, its file on {fleet} computers in 30 days"
        + (f", {len(lhash)} versions over time (Windows updates change it)" if len(lhash) > 1 else ""))
    # 5. name
    add("name", "The script's name matches the approved software (support only)",
        "met" if owner and _ties(_leaf(script).rsplit(".", 1)[0], owner) else "not_met" if owner else "unknown",
        _leaf(script))
    # 6. writer
    name = _leaf(script)
    writer_state, writer_detail = "unknown", "No record of who wrote the script in the EDR's events (it may be older)"
    if _NAME.match(name):
        w = (await one("writer", f"search {base} sourcetype={_q(EDR)} {a} event_simpleName IN (NewScriptWritten, GenericFileWritten) "
                                 f"TargetFileName={_q('*' + name)} | table _time ContextProcessId TargetFileName | head 50",
                       t - LOOKBACK_DAYS * 86400, t + 3600))[1]
        w = [r for r in w if _tail(r.get("TargetFileName")) == _tail(script)]   # that file, not one with the same name elsewhere
        wpids = [str(r.get("ContextProcessId")) for r in w if _PID.match(str(r.get("ContextProcessId") or ""))][:5]
        if wpids:
            who = (await one("writer_image", f"search {base} sourcetype={_q(EDR)} {a} event_simpleName=ProcessRollup2 "
                                             f"({' OR '.join(f'TargetProcessId={p}' for p in wpids)}) | table ImageFileName | head 5",
                             t - LOOKBACK_DAYS * 86400, t + 3600))[1]
            imgs = [str(r.get("ImageFileName") or "") for r in who]
            if imgs and owner and all((o := _child_ok(i, titles)) and o["title"] == owner for i in imgs):
                writer_state, writer_detail = "met", f"Written by {_leaf(imgs[0])}"
            elif imgs:
                writer_state, writer_detail = "not_met", f"Written by {', '.join(_leaf(i) for i in imgs[:3])}"
    add("writer", "Written by that same software", writer_state, writer_detail)
    add("content", "The script's own text", "unknown", "Not in the EDR's events: open the file to read it")
    if odd:
        add("other_runs", "Never run with extra arguments or another way", "not_met", f"{len(odd)} runs with a different command line")
    names_host = str(s.get("term") or "").lower() in ("wscript.exe", "cscript.exe")
    at = [x for r in mine if (x := _secs(r.get("_time"))) is not None]
    alert_run = names_host and any(abs(x - t) <= BIND_SECONDS for x in at)
    burst = sum(1 for x in at if abs(x - t) <= 1800)
    if not alert_run:
        add("bound", "The alert is one of these runs", "not_met",
            "The alert isn't about the script host" if not names_host else
            f"No run of this script within {BIND_SECONDS // 60} minutes of the alert, so it doesn't explain the alert")
    elif burst > 2:   # a sign-in runs it once; many runs together means something else is starting it
        alert_run = False
        add("bound", "The alert is one of these runs", "not_met", f"{burst} runs within 30 minutes of the alert, not one sign-in")
    required = ("children", "quiet", "history", "launcher", "name")
    out["expected"] = alert_run and all(c["state"] == "met" for c in checks if c["key"] in required) and \
        not any(c["state"] == "not_met" for c in checks if c["key"] in ("writer", "other_runs"))
    out["title"] = owner
    out["runs"], out["days"] = len(mine), days
    out["writeup"] = writeup(out, s, kids)
    return out


async def settle_host(db, s: dict, idx: list[str], one, found: dict, got: dict, limit: int, checks,
                      failed: set | None = None) -> tuple[dict | None, dict]:
    """Investigate's hook: (this check's result or None, its events). A proven script's exact runs leave the Run-dialog
    check, unless Investigate's own search hit its row limit (other starts may be missing)."""
    seen = candidate(found) if s.get("host") else None
    if not seen:
        return None, found
    r = await examine(db, s, idx, one, seen)
    if r["expected"] and (bad := sorted((failed or set()) & _MINE)):   # an empty answer from a failed search proves nothing
        r["expected"] = False
        r["checks"].append({"key": "complete", "label": "Every search finished", "state": "unknown",
                            "detail": "Didn't finish: " + ", ".join(bad)})
        r["writeup"] = writeup(r, s, [])
    if r["expected"]:
        if len(got.get("endpoint", [])) >= limit:
            cut_short(r, s, limit)
        else:
            found = checks(got.get("endpoint", []) + got.get("writes", []), skip=seen["script"])
    return r, found


def cut_short(r: dict, s: dict, limit: int) -> None:
    """Investigate's own search of that hour hit its row limit: other starts may be missing, so nothing is proven."""
    r["expected"] = False
    r["checks"].append({"key": "complete", "label": "Every program start that hour was read", "state": "unknown",
                        "detail": f"The search returned its limit of {limit} rows"})
    r["writeup"] = writeup(r, s, [])


def writeup(r: dict, s: dict, kids: list[dict]) -> dict:
    """The plain-language summary: verdict, what happened, evidence (from the checks only), what couldn't be seen and
    what to check by hand."""
    script, owner = r["script"], r.get("title")
    by = {c["key"]: c for c in r["checks"]}
    if r["expected"]:
        verdict = f"False positive: {owner}'s start-at-sign-in script"
    elif any(c["state"] == "not_met" for c in r["checks"] if c["key"] not in ("name", "content")):
        verdict = "Not proven routine: a script set to run at every sign-in, with something that doesn't fit"
    else:
        verdict = "Can't tell yet: a script set to run at every sign-in, without enough evidence either way"
    happened = (f"When {s.get('user') or 'the user'} signs in to {s.get('host') or 'this computer'}, Windows runs {_leaf(script)} "
                f"from their Startup folder with the Windows script host"
                + (f", and it starts {_leaf(kids[0].get('ImageFileName'))}." if kids else "."))
    evidence = [f"{c['label']}: {c['detail']}" for c in r["checks"] if c["state"] == "met" and c["detail"]]
    concerns = [f"{c['label']}: {c['detail']}" for c in r["checks"] if c["state"] == "not_met"]
    unseen = [f"{c['label']}: {c['detail']}" for c in r["checks"] if c["state"] == "unknown"]
    unseen.append("Not tied to the script in the EDR's events: work it hands to Windows services (scheduled tasks, "
                  "background downloads, other programs' automation) and what the program it starts does afterwards")
    hand = [f"Open {script} on the computer and read it: it should only start {owner or 'the program'}"]
    if not r["expected"]:
        hand.append("Ask the person whether they set the program to start at sign-in")
        hand.append("If nobody expects it, delete the script and look for other ways it starts (Run keys, scheduled tasks)")
    return {"verdict": verdict, "happened": happened, "evidence": evidence, "concerns": concerns, "unseen": unseen,
            "check_by_hand": hand, "by": {k: v["state"] for k, v in by.items()}}
