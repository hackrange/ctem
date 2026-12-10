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
_SCRIPT = re.compile(r"\.(ps1|psm1|vbs|vbe|js|jse|wsf|hta|bat|cmd|scr|lnk|exe|dll|msi|zip|iso)$", re.I)
SOURCE_FIELDS = ("action", "threatname", "threatcat", "threat_severity", "threat_score", "ipsrulelabel", "rulelabel", "user",
                 "deviceowner", "devicehostname", "locationname", "csip", "cdip", "tsip", "destcountry", "nwapp", "nwsvc",
                 "inbytes", "outbytes", "numsessions", "duration", "url", "urlcategory", "appname", "referer", "useragent",
                 "src", "dest", "dest_ip", "src_ip", "signature", "category", "app")
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}$")
_TERM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:/()-]{1,99}$")
_INDEX = re.compile(r"\bindex\s*=\s*\"?([A-Za-z0-9_][A-Za-z0-9_-]{0,79})\"?", re.I)
MAX_ROWS = 300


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
    return {"host": _ok(item.get("hostname") or raw.get("dest"), _HOST), "user": _ok(raw.get("user") or user.get("name"), _USER),
            "src": _ip(raw.get("src")), "when": when, "term": _ok(term, _TERM), "title": name[:200]}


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
        out["spread"] = (f"search {base} {_q(s['term'])} | stats count dc(user) as users dc(devicehostname) as hosts", t - 7 * 86400, t + 3600)
    if who:
        site = f"eval site={_SITE.format(f='url')}"
        out["web"] = (f"search {base} sourcetype={_q(WEB)} {who} | {site} | stats count min(_time) as first max(_time) as last "
                      f"values(action) as action values(urlcategory) as category values(threatname) as threat by site "
                      f"| sort - count | head 25", t - 900, t + 900)
    if s["host"]:
        par = " OR ".join(f"ParentBaseFileName={p}" for p in sorted({"explorer.exe", *BROWSERS}))
        out["endpoint"] = (f"search {base} sourcetype={_q(EDR)} ComputerName={_q(s['host'])} ((event_simpleName=ProcessRollup2 ({par})) "
                           f"OR event_simpleName IN (NewScriptWritten, NewExecutableWritten, PeFileWritten, AsepValueUpdate)) "
                           f"| table _time event_simpleName ImageFileName ParentBaseFileName CommandLine TargetFileName RegObjectName "
                           f"RegValueName RegStringValue UserName | head {MAX_ROWS}", t - 1800, t + 1800)
        out["telemetry"] = (f"search {base} sourcetype={_q(EDR)} ComputerName={_q(s['host'])} event_simpleName=ProcessRollup2 "
                            f"| stats count", t - 1800, t + 1800)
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


def checks(rows: list[dict]) -> dict:
    """The endpoint checks, each with the events that answer it."""
    found = {"run_dialog": [], "browser": [], "startup": [], "run_key": [], "downloads": []}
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
                found["run_key"].append({**line, "file": f"{key[-120:]} {r.get('RegValueName') or ''} = {str(r.get('RegStringValue') or '')[:160]}"})
    return {k: v[:20] for k, v in found.items()}


CHECKS = (("run_dialog", "A shell or script started from the Run dialog or Explorer (the ClickFix paste)", True),
          ("browser", "A shell or script started by a web browser", True),
          ("startup", "A file written to the Startup folder (runs at sign-in)", True),
          ("run_key", "A Run key changed (runs at sign-in)", True),
          ("downloads", "A script or program saved to Downloads", False))


def verdict(found: dict, telemetry: int | None, source: dict, spread: dict | None) -> dict:
    hit = [label for k, label, strong in CHECKS if strong and found.get(k)]
    action = str(source.get("action") or "").lower()
    blocked = any(w in action for w in ("block", "deny", "drop", "reset"))
    others = _n((spread or {}).get("users"))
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
           "The traffic was allowed, but nothing started from the Run dialog or a browser and nothing was set to run at sign-in.")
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
                                                 max_rows=MAX_ROWS)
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
    found = checks(got.get("endpoint", []))
    spread = (got.get("spread") or [{}])[0] if got.get("spread") else None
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
            "verdict": verdict(found, telemetry, source, spread), "notes": notes, "indexes": idx}
