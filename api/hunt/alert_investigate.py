"""Investigate on an alert's page: read-only Splunk searches around the alert, answered as facts an analyst can act on.

Who and where (user, device owner, internal and public address, location), the original event in full, the sites the
person used 15 minutes either side and the pages that led to the flagged address, and what ran on the host 30 minutes
either side. Then fixed checks (did anything start from the Run dialog or a browser, any Startup or Run key change,
did the same detection hit other people) and a verdict with what to do. No AI: every line comes from a search.

Searches name only the indexes in the Splunk integration's SPL Query, and every value put in one (host, user,
address, threat name) is checked against a strict pattern and quoted; the search then passes the hunt's read-only
check (api/hunt/spl_guard.py)."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone

WEB, FW, EDR = "zscalernss-web", "zscalernss-fw", "crowdstrike:events:sensor"
SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe",
          "msiexec.exe", "curl.exe", "bitsadmin.exe", "certutil.exe", "forfiles.exe", "wmic.exe", "installutil.exe"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "iexplore.exe", "vivaldi.exe", "arc.exe"}
# A Run key value that starts an installed program from where installed software lives (or is cleared: no value) is an
# install or update at work. Judged on the program's own path and every path in its arguments, never on how the text
# starts: anything else (a user, temp or writable Windows folder, a script host, a web address, an unknown place) is not
_RUN_HOME = re.compile(r"^c:\\(program files( \(x86\))?\\[^\\]+\\|windows\\(system32|syswow64)\\|programdata\\microsoft\\)"
                       r"([^\\]+\\)*[^\\]+\.exe$", re.I)
_BURN = re.compile(r"^c:\\programdata\\package cache\\\{[0-9a-f-]{36}\}\\[^\\]+\.exe$", re.I)
_WRITABLE = re.compile(r"\\windows\\((system32|syswow64)\\)?(tasks|tasks_migrated|tracing|temp|spool|debug|fxstmp|"
                       r"registration\\crmlog|com\\dmp|servicing\\sessions|microsoft\\crypto)\\|"
                       r"\\programdata\\microsoft\\(crypto|windows\\wer|diagnosis|network\\downloader)\\", re.I)
_ODD_RUN = re.compile(r"powershell|pwsh|\bcmd(\.exe)?\b|mshta|wscript|cscript|rundll32|regsvr32|msbuild|installutil|regasm|"
                      r"regsvcs|cmstp|conhost|forfiles|bitsadmin|certutil|curl|wmic|schtasks|msiexec|odbcconf|pcalua|"
                      r"mavinject|syncappvpublishingserver|infdefaultinstall|presentationhost|ieexec|msdt|\bhh\.exe|"
                      r"scriptrunner|\bwsl\b|\bbash\b|python|\bnode\.exe|\bmmc(\.exe)?\b|\bcontrol(\.exe)?\b|explorer|regedit|"
                      r"\breg(\.exe)?\b|\bat(\.exe)?\b|https?://|\\\\|"
                      r"\\temp\\|\\appdata\\|\\downloads\\|\\desktop\\|\\users\\", re.I)
_ARG_PATH = re.compile(r"[a-z]:\\[^\"]*?(?=\s+[-/]|\"|$)|%[a-z]+%[^\s\"]*", re.I)


def _run_program(v: str) -> tuple[str, str]:
    """(program path, arguments) of a Run value: a quoted path, else everything up to the first .exe."""
    if v.startswith('"'):
        prog, _, rest = v[1:].partition('"')
        return prog.strip(), rest
    m = re.match(r"(.+?\.exe)(\s.*)?$", v, re.I)
    return (m.group(1).strip(), m.group(2) or "") if m else (v, "")


_ARG_ROOT = re.compile(r"^(c:\\(program files( \(x86\))?|windows|programdata\\microsoft)\\|%(programfiles|windir|systemroot)%\\)", re.I)
_ARG_FILE = re.compile(r"\.(msc|cpl|reg|inf|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd|scr|lnk|xml|rsp|sct|dll|ocx|exe|com|"
                       r"pif|msi|msp|url|jar|py|application|appref-ms)\b", re.I)


def _arg_ok(tok: str) -> bool:
    """One argument of a Run value: a switch with no path in it, or a path where installed software lives."""
    tok = tok.strip().strip('"')
    if not tok:
        return True
    flag = tok[0] in "-/"
    value = tok.split("=", 1)[1] if flag and "=" in tok else (None if flag else tok)
    if flag and value is None:   # "/background", "-silent": no path, no second slash, no file
        return "\\" not in tok and "/" not in tok[1:] and not _ARG_FILE.search(tok)
    value = value.strip('"')
    if "\\" in value or "/" in value or ":" in value or "%" in value:
        return bool(_ARG_ROOT.match(value)) and "/" not in value and not _WRITABLE.search(value)
    return not _ARG_FILE.search(value)   # a bare word, never a file name (it would resolve somewhere unknown)


def routine_run_value(value) -> bool:
    """A Run or RunOnce value an install or update sets (or clears), never one that runs a script or a user's file."""
    v = str(value or "").strip()
    if not v:
        return True
    if ".." in v or "/" in v.split(" ", 1)[0] or _ODD_RUN.search(v) or _WRITABLE.search(v) or "\u2013" in v or "\u2014" in v:
        return False
    prog, args = _run_program(v)
    if _BURN.match(prog):
        return args.strip().lower() == "/burn.runonce"
    if not _RUN_HOME.match(prog):
        return False
    return all(_arg_ok(t) for t in re.findall(r'"[^"]*"|\S+', args))


_SCRIPT = re.compile(r"\.(ps1|psm1|vbs|vbe|js|jse|wsf|hta|bat|cmd|scr|lnk|exe|dll|msi|zip|iso)$", re.I)
SOURCE_FIELDS = ("action", "threatname", "threatcat", "threat_severity", "threat_score", "ipsrulelabel", "rulelabel", "user",
                 "deviceowner", "devicehostname", "locationname", "csip", "cdip", "tsip", "destcountry", "nwapp", "nwsvc",
                 "inbytes", "outbytes", "numsessions", "duration", "url", "urlcategory", "appname", "referer", "useragent",
                 "src", "dest", "dest_ip", "src_ip", "signature", "category", "app")
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}$")
_SHA256 = re.compile(r"^[0-9A-Fa-f]{64}$")
_TERM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:/()-]{1,99}$")
_SITE_RE = re.compile(r"^(?:[a-z][a-z0-9+.-]*://)?([a-z0-9](?:[a-z0-9-]{0,62}\.)+[a-z]{2,63})(?::\d+)?(?:[/?#].*)?$", re.I)
# A tool's threat name alone ("Web threat allowed: suspicious") is a word in thousands of unrelated events: counting it
# says nothing about this alert, so how far it spread is counted by the flagged site instead, or not at all
GENERIC_TERMS = {"suspicious", "malicious", "malware", "phishing", "unknown", "threat", "virus", "spyware", "adware",
                 "botnet", "riskware", "pua", "pup", "blocked", "allowed", "high", "medium", "low", "critical"}
_INDEX = re.compile(r"\bindex\s*=\s*\"?([A-Za-z0-9_][A-Za-z0-9_-]{0,79})\"?", re.I)
MAX_ROWS = 300
IMAGE_ROWS = 250   # file names one file ran under; a list that hits this is not trusted as complete


def _ok(value, pattern) -> str | None:
    v = str(value or "").strip()
    return v if v and pattern.match(v) else None


def _ip(value) -> str | None:
    v = str(value or "").strip()
    if "%" in v:
        return None   # an IPv6 zone id can hold any text, quotes included
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        return None


def indexes(notable_query: str) -> list[str]:
    """The indexes the integration's SPL Query names: the only ones an investigation searches."""
    return sorted({m.lower() for m in _INDEX.findall(notable_query or "") if "*" not in m})[:20]


def subject(item: dict, detail: dict | None = None) -> dict:
    """Who, where and when, from the stored alert: only values that pass their pattern."""
    raw = item.get("raw") if isinstance(item.get("raw"), dict) else {}
    user = (detail or {}).get("user") or {}
    when = None
    try:
        when = int(float(raw["last_seen"])) if raw.get("last_seen") else None
    except (TypeError, ValueError):
        when = None
    if when is None and item.get("detected_at"):
        try:
            when = int(datetime.fromisoformat(str(item["detected_at"]).replace("Z", "+00:00")).timestamp())
        except ValueError:
            when = None
    name = str(raw.get("search_name") or item.get("title") or item.get("description") or "")
    term = name.split(": ", 1)[1] if ": " in name else None
    m = _SITE_RE.match(str(raw.get("description") or raw.get("url") or "").strip())
    from api.core.threat_expected import is_vss
    sha = _ok(((detail or {}).get("process") or {}).get("sha256"), _SHA256) if is_vss(item) else None
    return {"host": _ok(item.get("hostname") or raw.get("dest"), _HOST), "user": _ok(raw.get("user") or user.get("name"), _USER),
            "sha256": sha.lower() if sha else None,
            "src": _ip(raw.get("src")), "when": when, "term": _ok(term, _TERM), "title": name[:200],
            "site": _ok(m.group(1).lower(), _HOST) if m else None}


def _q(v: str) -> str:
    return '"' + v + '"'   # values already match a pattern with no quote, backslash or pipe


def searches(s: dict, idx: list[str]) -> dict:
    """name -> (spl, earliest, latest); only what this alert has the values for."""
    if not idx or not s["when"]:
        return {}
    base, t, out = "(" + " OR ".join(f"index={i}" for i in idx) + ")", s["when"], {}
    who = f"user={_q(s['user'])}" if s["user"] else (f"devicehostname={_q(s['host'])}" if s["host"] else None)
    if s["term"] and (s["host"] or s["user"]):
        near = " OR ".join(x for x in (s["host"] and f"devicehostname={_q(s['host'])}", s["user"] and f"user={_q(s['user'])}",
                                         s["host"] and f"dest={_q(s['host'])}") if x)
        out["source"] = (f"search {base} {_q(s['term'])} ({near}) | head 5 | table _time sourcetype {' '.join(SOURCE_FIELDS)}",
                         t - 600, t + 300)   # a one-shot search returns only the fields it names
    spread = "| stats count dc(user) as users dc(devicehostname) as hosts"
    if s.get("site"):   # how many people reached the flagged site, not how many events share a word
        out["spread"] = (f"search {base} sourcetype={_q(WEB)} (url={_q(s['site'])} OR url={_q(s['site'] + '/*')} OR "
                         f"url={_q('*://' + s['site'] + '/*')}) {spread}", t - 7 * 86400, t + 3600)
    elif s["term"] and s["term"].strip().lower() not in GENERIC_TERMS:
        out["spread"] = (f"search {base} {_q(s['term'])} {spread}", t - 7 * 86400, t + 3600)
    if who:
        site = f"eval site={_SITE.format(f='url')}"
        out["web"] = (f"search {base} sourcetype={_q(WEB)} {who} | {site} | stats count min(_time) as first max(_time) as last "
                      f"values(action) as action values(urlcategory) as category values(threatname) as threat by site "
                      f"| sort - count | head 25", t - 900, t + 900)
    if s["host"]:
        par = " OR ".join(f"ParentBaseFileName={p}" for p in sorted({"explorer.exe", *BROWSERS}))
        img = " OR ".join(f"ImageFileName={_q('*' + x)}" for x in sorted(SHELLS))
        cols = ("| table _time event_simpleName ImageFileName ParentBaseFileName CommandLine TargetFileName RegObjectName "
                f"RegValueName RegStringValue UserName | head {MAX_ROWS}")
        # Two searches, each only what the checks read: a busy host writes hundreds of temp scripts an hour, which
        # must never push a shell started from Explorer or a browser out of the rows
        out["endpoint"] = (f"search {base} sourcetype={_q(EDR)} ComputerName={_q(s['host'])} event_simpleName=ProcessRollup2 "
                           f"({par}) ({img}) {cols}", t - 1800, t + 1800)
        out["writes"] = (f"search {base} sourcetype={_q(EDR)} ComputerName={_q(s['host'])} ((event_simpleName IN (NewScriptWritten, "
                         f"NewExecutableWritten, PeFileWritten) (TargetFileName={_q('*Start Menu*Programs*Startup*')} OR "
                         f"TargetFileName={_q('*Downloads*')})) OR (event_simpleName=AsepValueUpdate RegObjectName={_q('*CurrentVersion*Run*')})) "
                         f"{cols}", t - 1800, t + 1800)
        out["telemetry"] = (f"search {base} sourcetype={_q(EDR)} ComputerName={_q(s['host'])} event_simpleName=ProcessRollup2 "
                            f"| stats count", t - 1800, t + 1800)
    if s.get("sha256") and s["host"]:   # a shadow copy alert: is the file a renamed system tool, and which drive is Windows on
        out["image_names"] = (f"search {base} sourcetype={_q(EDR)} event_simpleName=ProcessRollup2 SHA256HashData={_q(s['sha256'])} "
                              f"| stats count by ImageFileName | head {IMAGE_ROWS}", t - 30 * 86400, t + 86400)
        out["system_volume"] = (f"search {base} sourcetype={_q(EDR)} ComputerName={_q(s['host'])} event_simpleName=ProcessRollup2 "
                                f"ImageFileName={_q('*svchost.exe')} | stats count by ImageFileName | head 10", t - 86400, t + 3600)
    return out


_SITE = 'lower(replace(replace({f},"^[a-zA-Z]+://",""),"[/:?#].*$",""))'


def dest_sites_search(s: dict, idx: list[str], dest: str | None) -> tuple | None:
    """Which sites live on the flagged address: anyone's web requests to it in that hour (the person's own rows may
    not carry the address)."""
    if not (idx and s["when"] and dest):
        return None
    base = "(" + " OR ".join(f"index={i}" for i in idx) + ")"
    return (f"search {base} sourcetype={_q(WEB)} {_q(dest)} | eval site={_SITE.format(f='url')} | stats count by site "
            f"| sort - count | head 10", s["when"] - 3600, s["when"] + 600)


def chain_search(s: dict, idx: list[str], sites: list[str]) -> tuple | None:
    """The pages that led this person to those sites: their requests to them, with the referring site."""
    sites = [x for x in (_ok(v, _HOST) for v in sites) if x][:10]
    if not (idx and s["when"] and s["user"] and sites):
        return None
    base = "(" + " OR ".join(f"index={i}" for i in idx) + ")"
    return (f"search {base} sourcetype={_q(WEB)} user={_q(s['user'])} ({' OR '.join(_q(x) for x in sites)}) "
            f"| eval site={_SITE.format(f='url')}, from={_SITE.format(f='coalesce(referer,refererURL,\"none\")')} "
            f"| stats count min(_time) as first by site from | sort first | head 20", s["when"] - 1800, s["when"] + 300)


def path_to(edges: list[dict], targets: list[str]) -> list[dict]:
    """Only the page-to-page steps that end at the flagged address, each once, earliest first."""
    uniq = list({(e["site"], e["from"]): e for e in edges if e["site"] != e["from"]}.values())
    keep, want, done = [], set(targets), set()
    for _ in range(4):
        first = {}
        for e in sorted(uniq, key=lambda e: e.get("first") or ""):   # how each site was first reached
            if e["site"] in want and e["site"] not in done:
                first.setdefault(e["site"], e)
        new = list(first.values())
        done |= {e["site"] for e in new}
        keep += new
        want = {e["from"] for e in new if e["from"]}
    return sorted(keep, key=lambda e: e.get("first") or "")[:20]


def _leaf(path) -> str:
    return re.split(r"[\\/]", str(path or ""))[-1].lower()


def _n(v) -> int:
    try:
        return int(float(v or 0))
    except (TypeError, ValueError, OverflowError):
        return 0


def _ts(v) -> str | None:
    try:
        return datetime.fromtimestamp(float(v), tz=timezone.utc).strftime("%H:%M:%S")
    except (TypeError, ValueError, OverflowError, OSError):
        return str(v)[11:19] if v else None


def checks(rows: list[dict], skip: str | None = None) -> dict:
    """The endpoint checks, each with the events that answer it."""
    found = {"run_dialog": [], "browser": [], "startup": [], "run_key": [], "run_key_routine": [], "downloads": []}
    for r in rows:
        ev, img, par = r.get("event_simpleName"), _leaf(r.get("ImageFileName")), _leaf(r.get("ParentBaseFileName"))
        line = {"time": _ts(r.get("_time")), "process": img or None, "parent": par or None,
                "command_line": str(r.get("CommandLine") or "")[:300] or None, "file": str(r.get("TargetFileName") or "")[:300] or None}
        if ev == "ProcessRollup2" and img in SHELLS:
            if par == "explorer.exe":
                found["run_dialog"].append(line)
            elif par in BROWSERS:
                found["browser"].append(line)
        elif ev in ("NewScriptWritten", "NewExecutableWritten", "PeFileWritten"):
            path = str(r.get("TargetFileName") or "")
            if "__PSScriptPolicyTest_" in path:
                continue
            if "\\start menu\\programs\\startup\\" in path.lower():
                found["startup"].append(line)
            elif re.search(r"\\users\\[^\\]+\\downloads\\", path, re.I) and _SCRIPT.search(path):   # a person's Downloads
                found["downloads"].append(line)
        elif ev == "AsepValueUpdate":
            key = str(r.get("RegObjectName") or "")
            if re.search(r"\\CurrentVersion\\(Run|RunOnce)(\\|$)", key, re.I):
                value = str(r.get("RegStringValue") or "")
                found["run_key_routine" if routine_run_value(value) else "run_key"].append(
                    {**line, "file": f"{key[-120:]} {r.get('RegValueName') or ''} = {value[:160]}", "value": value[:1000]})
    if skip:   # a proven sign-in script: exactly its runs go, before the list is cut to 20, so nothing else is pushed out
        from api.hunt.startup_script import without_runs
        found["run_dialog"] = without_runs(found["run_dialog"], skip)
    return {k: v[:20] for k, v in found.items()}


CHECKS = (("run_dialog", "A shell or script started from the Run dialog or Explorer (the ClickFix paste)", True),
          ("browser", "A shell or script started by a web browser", True),
          ("startup", "A file written to the Startup folder (runs at sign-in)", True),
          ("run_key", "A Run key set to start something from an unusual place (runs at sign-in)", True),
          ("run_key_routine", "A Run key changed by a software install or update (Program Files, Windows or an installer's cache)", False),
          ("downloads", "A script or program saved to Downloads", False))


NEW_DAYS, RARE_FLEET = 7, 3   # software first seen this close before the alert, on this few computers, is a lead


async def new_software(db, host: str | None, when: int | None) -> list[dict]:
    """Software first seen on the host in the week before the alert (to a day after) that nobody approved in CTEM, with
    how many computers have it: unwanted software is the usual reason a host reaches a site the proxy rates risky."""
    if not host or not when:
        return []
    from datetime import timedelta

    from sqlalchemy import func, select

    from api.core.device_match import host_key
    from api.models.device import Device
    from api.models.software import SoftwareInstall, SoftwareTitle
    dev = (await db.execute(select(Device.id).where(Device.host_key == host_key(host)).limit(1))).scalar_one_or_none()
    if dev is None:
        return []
    at = datetime.fromtimestamp(when, tz=timezone.utc)
    rows = (await db.execute(select(SoftwareTitle.id, SoftwareTitle.vendor, SoftwareTitle.title, SoftwareTitle.status,
                                    func.min(SoftwareInstall.version), func.min(SoftwareInstall.first_seen))
                             .join(SoftwareInstall, SoftwareInstall.title_id == SoftwareTitle.id)
                             .where(SoftwareInstall.device_id == dev, SoftwareTitle.status != "approved",
                                    SoftwareInstall.first_seen >= at - timedelta(days=NEW_DAYS),
                                    SoftwareInstall.first_seen <= at + timedelta(days=1))
                             .group_by(SoftwareTitle.id, SoftwareTitle.vendor, SoftwareTitle.title, SoftwareTitle.status))).all()
    if not rows:
        return []
    fleet = dict((await db.execute(select(SoftwareInstall.title_id, func.count(func.distinct(SoftwareInstall.device_id)))
                                   .where(SoftwareInstall.title_id.in_([r[0] for r in rows]))
                                   .group_by(SoftwareInstall.title_id))).all())
    out = [{"title": t, "vendor": v, "status": st, "version": ver, "first_seen": fs.date().isoformat() if fs else None,
            "computers": fleet.get(tid, 1)} for tid, v, t, st, ver, fs in rows]
    return sorted(out, key=lambda x: (x["status"] != "unauthorized", x["computers"], x["title"] or ""))[:10]


WIDE_USERS, WIDE_HOSTS = 20, 10   # one detection this common in 7 days is an app or site many people use


def verdict(found: dict, telemetry: int | None, source: dict, spread: dict | None, fresh: list[dict] | None = None) -> dict:
    hit = [label for k, label, strong in CHECKS if strong and found.get(k)]
    action = str(source.get("action") or "").lower()
    blocked = any(w in action for w in ("block", "deny", "drop", "reset"))
    others, hosts = _n((spread or {}).get("users")), _n((spread or {}).get("hosts"))
    wide = others >= WIDE_USERS or hosts >= WIDE_HOSTS
    routine = len(found.get("run_key_routine") or [])
    if hit:
        return {"level": "immediate", "label": "Immediate threat",
                "why": "Something ran on the host around the detection: " + "; ".join(hit) + ".",
                "actions": ["Contain the host in your EDR now", "Reset the user's password and sign out their sessions",
                            "Block the destination at the proxy or firewall", "Collect the processes and files listed below",
                            "Look for the same detection on other hosts"]}
    if telemetry is None or telemetry == 0:
        return {"level": "investigate", "label": "Investigate",
                "why": ("CTEM couldn't search this host's endpoint events" if telemetry is None else
                        "No endpoint events from this host reached Splunk for that hour") + ", so it can't tell whether anything ran.",
                "actions": ["Check the host in your EDR console for that hour", "Ask the user what they were doing",
                            "Block the destination if the site has no business use"]}
    why = ("The traffic was blocked and nothing ran on the host." if blocked else
           "The traffic was allowed, but nothing started from the Run dialog or a browser and nothing unusual was set to run at sign-in.")
    if routine:
        why += f" {routine} Run key change{'s' if routine != 1 else ''} came from software installs or updates."
    rare = [x for x in fresh or [] if x["status"] == "unauthorized" or x["computers"] <= RARE_FLEET]
    if rare and not blocked:
        def say(x):
            who = f"{x['title']} ({x['vendor']})" if x.get("vendor") else x["title"]
            n = x["computers"]
            state = "marked unauthorized" if x["status"] == "unauthorized" else "not reviewed"
            return f"{who}, first seen {x['first_seen']}, on {n} computer{'s' if n != 1 else ''}, {state}"
        names = "; ".join(say(x) for x in rare[:3])
        return {"level": "investigate", "label": "Review new software on this host",
                "why": why + f" Software new to this host and not approved in CTEM: {names}. The flagged traffic most "
                             "likely comes from it.",
                "actions": ["Ask the person or IT whether it was meant to be installed",
                            "If it isn't allowed, mark it Unauthorized in Software and remove it through your software management",
                            "Contain the host only if its endpoint shows something running that this software doesn't explain"]}
    if wide:   # one detection across many people is a common site or app, not an attack aimed at this person
        return {"level": "widespread", "label": "Widespread: likely a common app or site",
                "why": why + f" The same detection hit {others} people on {hosts} hosts in 7 days, which points to a common "
                             "app or site, not an attack on this person.",
                "actions": ["Find out once what the app or site is (the address and the pages that led to it below)",
                            "If it's allowed software, settle it with an alert rule (Accept, Suppress or Change severity)",
                            "If it's unwanted software, remove it through your software management, not by containing hosts"]}
    acts = ["Check the pages that led to the address below: a known business site points to a false positive",
            "If the site is legitimate, close the alert and add a triage rule so it settles itself next time"]
    if others > 1:
        why += f" The same detection hit {others} people in 7 days."
        acts.insert(0, "Look at the other people with the same detection: a common business site is likely a false positive")
    return {"level": "low", "label": "Likely benign" if blocked else "Low: nothing ran", "why": why, "actions": acts}


def _clean_source(rows: list[dict], term: str | None = None) -> dict:
    """The original event's useful fields (Zscaler sends JSON, so Splunk splits it into fields): the row that names the
    detection first, then the one with the most fields."""
    t = (term or "").lower()
    rows = sorted(rows, key=lambda r: (t and t in str(r.get("threatname") or r.get("signature") or "").lower(),
                                       sum(1 for k in SOURCE_FIELDS if r.get(k) not in (None, "", "None", "NA"))), reverse=True)
    for r in rows:
        out = {k: str(r[k])[:300] for k in SOURCE_FIELDS if r.get(k) not in (None, "", "None", "NA")}
        if out:
            out["time"] = _ts(r.get("_time"))
            return out
    return {}


_VOLUME = re.compile(r"^\\device\\harddiskvolume(\d+)\\", re.I)


def volume(path) -> str | None:
    m = _VOLUME.match(str(path or "").strip())
    return m.group(1) if m else None


def image_facts(got: dict, failed: set) -> dict:
    """{checked, names, system_volume}: every file name the same file ran under in the fleet (30 days), and the volume
    the host runs Windows from (where its System32 svchost runs)."""
    rows = got.get("image_names") or []
    names = sorted({str(r.get("ImageFileName") or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()
                    for r in rows if r.get("ImageFileName")})
    vols = {volume(r.get("ImageFileName")) for r in got.get("system_volume") or []
            if re.search(r"\\windows\\system32\\svchost\.exe$", str(r.get("ImageFileName") or ""), re.I)} - {None}
    checked = not ({"image_names", "system_volume"} & failed) and "image_names" in got and "system_volume" in got
    from api.core.threat_expected import TOOLS
    return {"checked": checked, "names": names[:20], "tools": sorted(n for n in names if n in TOOLS)[:10],
            "complete": len(rows) < IMAGE_ROWS, "system_volume": vols.pop() if len(vols) == 1 else None}


async def run(db, alert_id: str, item: dict, detail: dict | None = None) -> dict:
    """The whole investigation, or {'error': ...} with a reason a person can act on."""
    import asyncio

    from api.hunt.engine import _enabled
    from api.hunt.spl_guard import vet_spl
    from api.integrations.base import get_connector
    cfg = (await _enabled(db, ["splunk"], live=True) or [None])[0]
    if cfg is None:
        return {"error": "Investigate needs a Splunk integration CTEM can search directly (not one fed by a shipper)."}
    idx = indexes(str(cfg.config.get("notable_query") or ""))
    if not idx:
        return {"error": "Name your indexes in the Splunk integration's SPL Query: Investigate searches only those."}
    s = subject(item, detail)
    if not s["when"]:
        return {"error": "This alert has no time CTEM can search around."}
    splunk = get_connector("splunk", cfg.config)
    notes: list[str] = []
    failed: set[str] = set()

    async def one(name, spl, a, b):
        try:
            return name, await splunk.run_search(vet_spl(spl, max_rows=MAX_ROWS, max_len=4000), earliest=str(a), latest=str(b),
                                                 max_rows=MAX_ROWS, strict=True)
        except Exception as exc:  # noqa: BLE001 -- one failed search leaves a note, never the whole investigation
            notes.append(f"The {name} search didn't finish ({type(exc).__name__}).")
            failed.add(name)
            return name, []
    got = dict(await asyncio.gather(*(one(n, *v) for n, v in searches(s, idx).items())))
    source = _clean_source(got.get("source", []), s["term"])
    dest = _ip(source.get("cdip") or source.get("dest_ip") or source.get("dest"))
    chain, dest_sites = [], []
    if (d := dest_sites_search(s, idx, dest)):
        dest_sites = [r.get("site") for r in (await one("destination", *d))[1] if r.get("site")]
    ask, seen = dest_sites, set()
    for _hop in range(3):   # the flagged site, the page that loaded it, the site the person was on
        seen |= set(ask)
        if not (c := chain_search(s, idx, ask)):
            break
        hop = [{"site": r.get("site"), "from": None if r.get("from") in (None, "", "none") else r.get("from"),
                "count": r.get("count"), "first": _ts(r.get("first"))} for r in (await one("chain", *c))[1]]
        chain = hop + chain
        ask = sorted({h["from"] for h in hop if h["from"] and h["from"] not in seen})
        if not ask:
            break
    chain = path_to(chain, dest_sites)
    tele = got.get("telemetry")
    # None: not searched or the search failed, which is "can't tell", never "no events"
    telemetry = None if "telemetry" not in got or "telemetry" in failed else _n(tele[0].get("count")) if tele else 0
    if {"endpoint", "writes"} & failed or any(len(got.get(k) or []) >= MAX_ROWS for k in ("endpoint", "writes")):
        telemetry = None   # the checks' own searches failed or were cut: "can't tell", never "nothing ran"
    found = checks(got.get("endpoint", []) + got.get("writes", []))
    from api.hunt import startup_script   # Explorer starting a Startup-folder script: sign-in, or a hidden foothold
    startup, found = await startup_script.settle_host(db, s, idx, one, found, got, MAX_ROWS, checks, failed)
    fresh = await new_software(db, s["host"], s["when"])
    spread = (got.get("spread") or [{}])[0] if got.get("spread") else None
    from api.core import authorized_scanners as scan
    from api.core.threat_view import normalize
    if (hit := scan.from_scanner(normalize(alert_id.partition("#")[0], item), await scan.load(db))):   # context only: the verdict still comes from the evidence
        notes.append(f"This alert came from your authorized scanner ({hit['label']}). Confirm the scan was planned.")
    from api.hunt import investigate_settle as settle, ips_events
    ips = await ips_events.examine(db, item, s, idx, one) if not s["host"] else None   # a host alert keeps its own verdict
    web = [{"site": r.get("site"), "count": r.get("count"), "first": _ts(r.get("first")), "last": _ts(r.get("last")),
            "action": r.get("action"), "category": r.get("category"),
            "threat": None if str(r.get("threat") or "None") in ("None", "NA") else r.get("threat")} for r in got.get("web", [])]
    return {"at": datetime.now(timezone.utc).isoformat(), "alert_id": alert_id,
            "window": {"at": _ts(s["when"]), "date": datetime.fromtimestamp(s["when"], tz=timezone.utc).strftime("%Y-%m-%d")},
            "who": {"user": s["user"], "host": s["host"], "owner": source.get("deviceowner"), "internal_ip": source.get("csip") or s["src"],
                    "public_ip": source.get("tsip"), "location": source.get("locationname")},
            "source": source, "web": web, "chain": chain, "dest": dest, "dest_sites": dest_sites[:10], "telemetry": telemetry,
            "checks": [{"key": k, "label": label, "found": bool(found[k]), "events": found[k], "strong": strong} for k, label, strong in CHECKS],
            "spread": {k: (spread or {}).get(k) for k in ("count", "users", "hosts")} if spread else None,
            "new_software": fresh,
            "image": image_facts(got, failed) if s.get("sha256") and s["host"] else None,
            "verdict": settle.firewall(settle.routine(verdict(found, telemetry, source, spread, fresh), startup), ips),
            "startup_script": startup, "ips": ips, "writeup": (startup or ips or {}).get("writeup"), "notes": notes, "indexes": idx}

