"""Threat Curated Rules (Admin > Threat Curated Rules): run first, for free; the AI is paid only for what they don't
already explain, and every high-fidelity finding it makes becomes a new rule so the same finding never costs twice.

A rule is generic so it can be reused anywhere: never a host, user, address or account, only what the pattern is.
  alert   matches the alerts CTEM keeps from every tool: MITRE techniques or tactics, title words, the source,
          and optionally "on N or more hosts" or "N or more alerts" in the hunt's time range. For high fidelity it
          can also require the alerting process, its parent or grandparent, and words in its command line, and rule
          out benign ones (the *_none lists); those are checked only on alerts the title or technique already picked,
          from the alert's stored detail, and an alert without detail never matches them
          (api/hunt/rule_framework.json describes every field, for people and for other AI tools)
  splunk  a read-only Splunk search with no host or user in it (the same guard as every hunt search)
Nothing in a rule is ever run as code or SQL."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from sqlalchemy import select

log = logging.getLogger("open-ctem.hunt.curated")
SEVERITIES = ("critical", "high", "medium", "low")
SOURCES = ("crowdstrike", "sentinelone", "msdefender", "cortex_xdr", "guardicore", "fortinet", "paloalto_ngfw", "splunk", "grip")
_TECH = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_TACTIC = re.compile(r"^TA\d{4}$")
_WORD = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()/+:-]{1,58}[A-Za-z0-9)]$")
_PERSONAL = re.compile(r"[\\@]|\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9a-f]{12,}\b", re.I)   # DOMAIN\user, mail, IPs, ids
# A regex escape in a Splunk rule (\s, \., \x40, \\) is not a DOMAIN\user name: taken out before the check, so a backslash
# left over (CORP\jdoe) is still refused; a mailbox or address written with \x40 or \. is checked decoded
_SPL_ESCAPE = re.compile(r"\\x[0-9a-f]{2}|\\[\\\"'.*+?()\[\]{}|^$/sdwbSDWBntr0-9-]")
_IMAGE = re.compile(r"^[a-z0-9][a-z0-9 ._()+-]{0,62}$")   # a process file name (powershell.exe, bash), never a path
_FRAGMENT = re.compile(r"^[\x20-\x7e]{2,80}$")              # a piece of a command line, printable
# Command fragments may hold \ and @ (a WebDAV path is \\host@SSL\...), but never an address, a mailbox or an id
_NOT_GENERIC = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|[\w.+-]+@[\w-]+\.[a-z]{2,}|\b[0-9a-f]{12,}\b", re.I)
IMAGE_KEYS = ("process_any", "process_none", "parent_any", "ancestor_any")
COMMAND_KEYS = (("command_any", 15), ("command_all", 5), ("command_none", 15))
DETAIL_KEYS = (*IMAGE_KEYS, *(k for k, _ in COMMAND_KEYS))
_FILE = re.compile(r"^[a-z0-9][a-z0-9 ._()+-]{2,63}$")   # the start of a file name an installer writes, never a path
UNLESS_KEYS = ("process_any", "files_written_any", "host_new_days")
MAX_DETAIL = 2000   # alerts one rule may open the detail of, per run
DAYS = {"24h": 1, "7d": 7, "30d": 30, "all": 3650}
NOTABLE = ("off", "hourly", "daily")   # a Splunk rule can also run on its own schedule and raise alerts (splunk_notables.py)
MAX_ISSUES = 20
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
_CONF_RANK = {"high": 0, "medium": 1, "low": 2}


def _clean_list(v, pattern, n, upper=False) -> list[str]:
    out = []
    for x in (v if isinstance(v, list) else [])[:n * 2]:
        x = str(x).strip().upper() if upper else str(x).strip()
        if x and pattern.match(x) and x not in out:
            out.append(x)
    return out[:n]


def norm_command(text: str | None) -> str:
    """A command line as rules compare it: lowercase, one space, without cmd's ^ and PowerShell's ` escapes or quotes,
    which change nothing when it runs but hide words from a plain search (p^owe^rshell, i`ex, "iex")."""
    return re.sub(r"\s+", " ", re.sub(r"[\^`\"]", "", str(text or "")).lower()).strip()


def _fragments(v, n: int, names: set[str]) -> list[str]:
    out = []
    for x in (v if isinstance(v, list) else [])[:n]:
        f = norm_command(x)
        if not f:
            continue
        if not _FRAGMENT.match(f) or not re.search(r"[a-z0-9]", f):
            raise ValueError("a command line word is 2 to 80 printable characters")
        if _NOT_GENERIC.search(f) or set(re.findall(r"[a-z0-9][a-z0-9._-]*", f)) & names:
            raise ValueError("a command line word must be generic: no address, mailbox, id, host or user in it")
        if f not in out:
            out.append(f)
    return out


TRIAGE_VERDICTS = ("escalate", "investigate", "benign")
_REASON = re.compile(r"^[^\x00-\x1f<>]{3,300}$")


def _triage(match: dict, names: set[str]) -> dict:
    """A triage rule: one source's exact detection pattern (api/core/threat_group.pattern) and the verdict it always gets."""
    src = str(match.get("source") or "").strip().lower()
    if src not in (*SOURCES, "splunk"):
        raise ValueError("a triage rule names the one tool whose alerts it judges")
    pat = " ".join(str(match.get("pattern") or "").split())
    bare = pat
    for ph in ("<ip>", "<host>", "<name>", "<path>", "<id>"):
        bare = bare.replace(ph, "")
    if not 4 <= len(pat) <= 300 or "<" in bare or ">" in bare:
        raise ValueError("the pattern is the alert title, 4 to 300 characters, with <ip> and <host> for addresses and host names")
    if _PERSONAL.search(bare) or any(len(n) >= 3 and re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", bare, re.I) for n in names):
        raise ValueError("a triage rule must be generic: put <ip> and <host> where an address or host name was")
    verdict, reason = match.get("verdict"), " ".join(str(match.get("reason") or "").split())
    if verdict not in TRIAGE_VERDICTS or not _REASON.match(reason):
        raise ValueError("a triage rule gives a verdict (escalate, investigate or benign) and a reason of 3 to 300 characters")
    out = {"source": src, "pattern": pat, "verdict": verdict, "reason": reason}
    sevs = match.get("severity_any")
    if sevs is not None:
        if not isinstance(sevs, list) or not sevs or any(x not in (*SEVERITIES, "informational") for x in sevs):
            raise ValueError("severity_any lists critical, high, medium, low or informational")
        out["severity_any"] = sorted(set(sevs))
    if "internet_facing" in match:   # refused, never guessed: a dropped condition would widen the rule
        if not isinstance(match["internet_facing"], bool):
            raise ValueError("internet_facing is true or false")
        out["internet_facing"] = match["internet_facing"]
    return out


def validate(kind: str, match: dict, names: set[str] | None = None) -> dict:
    """The rule's match, cleaned to the allow-list and kept generic; raises ValueError if nothing reusable is left."""
    names = names or set()

    def generic(word: str) -> bool:
        w = word.lower()
        if _PERSONAL.search(word) or w in names:
            return False
        try:
            ipaddress.ip_address(word)
            return False
        except ValueError:
            return True
    if not isinstance(match, dict):
        raise ValueError("a rule needs a match")
    if kind == "alert":
        words = lambda k, n: [w for w in _clean_list(match.get(k), _WORD, n) if generic(w)]   # noqa: E731
        out = {"technique_ids": _clean_list(match.get("technique_ids"), _TECH, 10, upper=True),
               "tactic_ids": _clean_list(match.get("tactic_ids"), _TACTIC, 5, upper=True),
               "title_any": words("title_any", 10), "title_all": words("title_all", 5),
               "sources": [s for s in _clean_list(match.get("sources"), re.compile(r"^[a-z_]{2,32}$"), 5) if s in SOURCES],
               "min_hosts": min(max(int(match.get("min_hosts") or 1), 1), 1000),
               "min_alerts": min(max(int(match.get("min_alerts") or 1), 1), 10000)}
        if not (out["technique_ids"] or out["title_any"] or out["title_all"]):
            raise ValueError("an alert rule needs a MITRE technique or title words, not just a source or tactic")
        # Only what's set is kept, so a rule without them keeps the fingerprint it always had
        extra = {"title_none": words("title_none", 10)}
        for k in IMAGE_KEYS:   # refused, never dropped: a dropped condition would widen the rule without a word
            vals = [str(x).strip().lower() for x in (match.get(k) if isinstance(match.get(k), list) else [])[:15]]
            if any(v and (not _IMAGE.match(v) or not generic(v) or v in names) for v in vals):
                raise ValueError("a process is its file name, like powershell.exe or bash: never a path, host or user")
            extra[k] = list(dict.fromkeys(v for v in vals if v))
        for k, n in COMMAND_KEYS:
            extra[k] = _fragments(match.get(k), n, names)
        out.update({k: v for k, v in extra.items() if v})
        unless = _unless(match.get("unless"), names, generic)
        if unless:   # only when set, so a rule without one keeps its fingerprint
            out["unless"] = unless
        return out
    if kind == "triage":
        return _triage(match, names)
    if kind == "splunk":
        from api.hunt.spl_guard import vet_spl
        spl = str(match.get("spl") or "").strip()
        plain = re.sub(r"(?i)\\x40", "@", spl).replace("\\.", ".")   # an escaped mailbox or address is still one
        if not spl or _PERSONAL.search(_SPL_ESCAPE.sub(" ", spl)) or _NOT_GENERIC.search(plain) or any(n and re.search(rf"\b{re.escape(n)}\b", spl, re.I) for n in names):
            raise ValueError("a Splunk rule must be generic: no host, user, account or address in it")
        vet_spl(spl)   # read-only, bounded, or it raises
        out = {"spl": spl[:2000], "min_rows": min(max(int(match.get("min_rows") or 1), 1), 100000)}
        notable = str(match.get("notable") or "off").lower()
        if notable not in NOTABLE:
            raise ValueError("notable is off, hourly or daily")
        if notable != "off":   # left out when off, so existing rules keep the fingerprint they always had
            out["notable"] = notable
        return out
    raise ValueError("a rule is an alert pattern or a Splunk search")


def fingerprint(kind: str, match: dict) -> str:
    """Same pattern, same rule: order and case don't make a new one, and neither does when it raises notables."""
    norm = {k: (sorted(x.lower() for x in v) if isinstance(v, list) else v.lower() if k == "pattern" else v)
            for k, v in match.items() if k not in ("notable", "verdict", "reason")}   # same conditions, same rule
    return hashlib.sha256(json.dumps([kind, norm], sort_keys=True).encode()).hexdigest()


def _unless(u, names: set[str], generic) -> dict | None:
    """A rule's exception: an alert meeting every condition named here doesn't count. Refused, never trimmed, if malformed."""
    if not u:
        return None
    if not isinstance(u, dict) or set(u) - set(UNLESS_KEYS):
        raise ValueError("unless takes process_any, files_written_any and host_new_days")
    out = {}
    for k, rx in (("process_any", _IMAGE), ("files_written_any", _FILE)):
        vals = u.get(k) or []
        if not isinstance(vals, list) or len(vals) > 10:
            raise ValueError(f"unless {k} is a list of up to 10 names")
        vals = [str(v).strip().lower() for v in vals]
        if any(not rx.match(v) or not generic(v) or v in names for v in vals):
            raise ValueError("an exception names processes and file names, like msiexec.exe: never a path, host or user")
        if vals:
            out[k] = list(dict.fromkeys(vals))
    if u.get("host_new_days") not in (None, ""):
        try:
            days = int(u["host_new_days"])
        except (TypeError, ValueError):
            days = 0
        if not 1 <= days <= 30:
            raise ValueError("unless host_new_days is 1 to 30")
        out["host_new_days"] = days
    if len(out) < 2 or not ({"process_any", "files_written_any"} & set(out)):
        raise ValueError("an exception needs two or more conditions, one a process or a file it wrote, so it stays narrow")
    return out


def alert_matches(m: dict, a: dict) -> bool:
    title = f"{a.get('title') or ''} {a.get('technique') or ''}".lower()
    if m["sources"] and (a.get("source") or "") not in m["sources"]:
        return False
    if m["tactic_ids"] and (a.get("tactic_id") or "") not in m["tactic_ids"]:
        return False
    if m["technique_ids"] and not any((a.get("technique_id") or "").upper().startswith(t) for t in m["technique_ids"]):
        return False
    if m["title_any"] and not any(w.lower() in title for w in m["title_any"]):
        return False
    if any(w.lower() in title for w in m.get("title_none") or []):
        return False
    return all(w.lower() in title for w in m["title_all"])


def needs_detail(m: dict) -> bool:
    return any(m.get(k) for k in DETAIL_KEYS)


def detail_matches(m: dict, facts: tuple[str, str, str, str]) -> bool:
    """facts: (process, parent, grandparent, command line), names lowercase, the command line normalized."""
    proc, parent, grand, cmd = facts
    if not (proc or cmd):
        return False   # no detail to judge by: a rule that needs it never matches on a guess
    if m.get("process_any") and proc not in m["process_any"]:
        return False
    if proc and proc in (m.get("process_none") or []):
        return False
    if m.get("parent_any") and parent not in m["parent_any"]:
        return False
    if m.get("ancestor_any") and not ({parent, grand} - {""}) & set(m["ancestor_any"]):
        return False
    if m.get("command_any") and not any(f in cmd for f in m["command_any"]):
        return False
    if not all(f in cmd for f in m.get("command_all") or []):
        return False
    return not any(f in cmd for f in m.get("command_none") or [])


async def _facts(db, alert: dict, cache: dict) -> tuple[str, str, str, str]:
    key = alert["id"].partition("#")[0]
    if key not in cache:
        from api.hunt.alert_detail import _name
        from api.routes.threat import _detail
        d = await _detail(db, key) if alert.get("has_detail") else {}
        name = lambda p: (_name(p) or "").lower()   # noqa: E731
        cache[key] = (name(d.get("process")), name(d.get("parent")), name(d.get("grandparent")),
                      norm_command((d.get("process") or {}).get("cmdline")))
    return cache[key]


async def _written(db, alert: dict, cache: dict) -> list[str]:
    key = "files:" + alert["id"].partition("#")[0]
    if key not in cache:
        from api.routes.threat import _detail
        d = await _detail(db, alert["id"].partition("#")[0]) if alert.get("has_detail") else {}
        cache[key] = [str(f.get("filename") or "").lower() for f in (d.get("files_written") or []) if isinstance(f, dict)]
    return cache[key]


async def _host_age(db, alert: dict, cache: dict) -> timedelta | None:
    """How long CTEM had known the alert's host when the alert fired; None if it doesn't know the host or the time."""
    from api.models.device import Device
    from sqlalchemy import func
    host = str(alert.get("hostname") or "").strip().lower()
    try:
        at = datetime.fromisoformat(str(alert.get("detected_at") or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    if not host:
        return None
    key = "host:" + host
    if key not in cache:
        cache[key] = (await db.execute(select(func.min(Device.created_at)).where(func.lower(Device.hostname) == host))).scalar()
    first = cache[key]
    if first is None:
        return None
    at = at.astimezone(timezone.utc).replace(tzinfo=None) if at.tzinfo else at
    return max(at - first, timedelta(0))   # recorded just after its first alert still counts as new


async def excepted(db, u: dict, alert: dict, cache: dict) -> bool:
    """True when the alert meets every condition of the rule's exception; missing detail never counts as meeting one."""
    if "process_any" in u and (await _facts(db, alert, cache))[0] not in u["process_any"]:
        return False
    if "files_written_any" in u and not any(f.startswith(p) for f in await _written(db, alert, cache) for p in u["files_written_any"]):
        return False
    if "host_new_days" in u:
        age = await _host_age(db, alert, cache)
        if age is None or age > timedelta(days=u["host_new_days"]):
            return False
    return True


async def matching(db, m: dict, alerts: list[dict], cache: dict | None = None) -> list[dict]:
    """The alerts this rule's match picks: title and technique first, then (only for those) process and command line,
    less any its exception covers."""
    hits = [a for a in alerts if alert_matches(m, a)]
    cache = {} if cache is None else cache
    if needs_detail(m):
        hits = [a for a in hits[:MAX_DETAIL] if detail_matches(m, await _facts(db, a, cache))]
    if m.get("unless"):
        hits = [a for a in hits[:MAX_DETAIL] if not await excepted(db, m["unless"], a, cache)]
    return hits


async def known_names(db) -> set[str]:
    """Hosts and people CTEM knows, so a learned rule can't carry one (that would make it about one machine)."""
    from api.models.device import Device
    from api.models.user import User
    hosts = {str(h).lower() for (h,) in (await db.execute(select(Device.host_key).where(Device.host_key.is_not(None)))).all()}
    users = {str(u).lower() for (u,) in (await db.execute(select(User.username))).all()}
    return {n for n in hosts | users if len(n) >= 3}


async def _who_where(db, hits: list[dict]) -> None:
    """Each hit's user, where it came from and what it targeted, from its encrypted detail (the first 50 only)."""
    from api.core.threat_graph import origin
    from api.hunt.alert_detail import summarize
    from api.routes.threat import _detail
    for h in hits[:50]:
        if not h.get("has_detail"):
            continue
        d = await _detail(db, h["id"].partition("#")[0])
        u = d.get("user") or {}
        src = origin(d)
        h["user"] = f"{u['domain']}\\{u['name']}" if u.get("domain") and u.get("name") else u.get("name")
        h["from_ips"], h["from_hosts"], h["accounts"], h["targets"] = src["ips"], src["hosts"], src["accounts"], src["targets"]
        h.update({k: v for k, v in summarize(d).items() if k != "user"})   # process, command line, parent, file, hash


def _line(h: dict) -> str:
    bits = [h.get("title") or ""]
    if h.get("process"):
        proc = h["process"].replace("\\", "/").rsplit("/", 1)[-1]
        bits.append(f"by {proc}" + (f" (started by {h['parent']})" if h.get("parent") else ""))
    if h.get("file"):
        bits.append(f"on {h['file']}")
    if h.get("from_ips") or h.get("from_hosts"):
        bits.append("from " + ", ".join([*h.get("from_ips", []), *h.get("from_hosts", [])][:4]))
    if h.get("targets"):
        bits.append("against " + ", ".join(h["targets"][:4]))
    if h.get("user"):
        bits.append(f"as {h['user']}")
    return " ".join(bits)[:500]


def _issue(rule, hits: list[dict], lookup_no: int) -> dict:
    hosts = sorted({h["hostname"] for h in hits if h.get("hostname")} | {x for h in hits for x in h.get("from_hosts", [])})
    users = sorted({x for h in hits for x in [h.get("user"), *h.get("accounts", []), *h.get("targets", [])] if x})
    ips = sorted({x for h in hits for x in h.get("from_ips", [])})
    when = sorted(hits, key=lambda h: h.get("detected_at") or "")
    return {
        "title": rule.name, "severity": rule.severity, "confidence": "high", "from_rule": str(rule.id),
        "what_happened": (f"{len(hits)} alert{'s' if len(hits) != 1 else ''} on {len(hosts)} host{'s' if len(hosts) != 1 else ''} "
                          f"matched the curated rule \"{rule.name}\".")[:1500],
        "why_it_matters": (rule.description or "")[:600],
        "timeline": [{"time": str(h.get("detected_at") or "")[:16].replace("T", " "), "source": h.get("source") or "",
                      "what": _line(h), "lookup": lookup_no} for h in when[:12]],
        "involved": {"hosts": hosts[:15], "users": users[:15], "ips": ips[:15]},
        "what_to_do": [str(x)[:300] for x in (rule.what_to_do or [])][:8],
        "attack": rule.attack or [], "lookups": [lookup_no],
    }


async def run(db, splunk, time_range: str, first_lookup: int, scope=None,
              window: tuple[int, int] | None = None) -> tuple[list[dict], list[dict], set[str]]:
    """Every enabled rule over the time range. Returns (issues, their evidence as lookups, alert ids they explain).
    scope: the hunt's source picks; alert rules see only picked tools' alerts, Splunk rules need Splunk picked.
    window: (start, end) epoch seconds the question named, in place of the time range."""
    from api.hunt import curated_pack
    from api.models.threat_rule import ThreatRule
    from api.routes.threat import _alerts
    await curated_pack.sync(db)
    rules = (await db.execute(select(ThreatRule).where(ThreatRule.enabled.is_(True)))).scalars().all()
    if not rules:
        return [], [], set()
    since_at = datetime.now(timezone.utc) - timedelta(days=DAYS.get(time_range, 7))
    since = since_at.isoformat()
    every = await _alerts(db) if any(r.kind == "alert" for r in rules) else []   # the history context weighs hits against
    if scope is not None and not scope.everything:
        every = [a for a in every if scope.alert_source(a.get("source"))]
    alerts = [a for a in every if (a.get("detected_at") or "") >= since]
    if window:   # the question's window: compared as times, not strings, since tools write their offsets differently
        from api.hunt.question_time import within
        alerts = [a for a in every if within(a.get("detected_at"), window)]
    if alerts:   # accepted, closed and suppressed alerts never raise a finding
        from api.core.alert_allow import accepted
        from api.core.threat_list import closed, suppressed
        from api.core.threat_triage import CLOSED
        gone = set(await accepted(db, alerts, count=True)) | set(await closed(db)) | set(await suppressed(db))
        alerts = [a for a in alerts if a["id"] not in gone and str(a.get("status") or "").lower() not in CLOSED]
    found_issues, now, opened = [], datetime.now(timezone.utc), {}
    for rule in rules:
        try:
            if rule.kind == "alert":
                hits = await matching(db, rule.match, alerts, opened)
                hosts = {a.get("hostname") for a in hits if a.get("hostname")}
                if not hits or len(hits) < rule.match["min_alerts"] or len(hosts) < rule.match["min_hosts"]:
                    continue
                hits = [dict(a) for a in hits]
                await _who_where(db, hits)
                from api.hunt.alert_detail import console_links
                links = await console_links(db, hits[:100])
                rows = [{"detected": a.get("detected_at"), "host": a.get("hostname"), "user": a.get("user"),
                         "from": ", ".join([*a.get("from_ips", []), *a.get("from_hosts", [])][:6]) or None,
                         "targeted": ", ".join(a.get("targets", [])[:6]) or None, "source": a.get("source"),
                         "alert": a.get("title"), "process": a.get("process"), "command_line": a.get("command_line"),
                         "parent": a.get("parent"), "file": a.get("file"), "sha256": a.get("sha256"), "technique": a.get("technique_id"),
                         "alert_page": f"/threat/alert?id={quote(a['id'], safe='')}", "crowdstrike": links.get(a["id"])}
                        for a in hits[:100]]
            elif rule.kind == "splunk" and splunk is not None:
                from api.hunt.spl_guard import TIME_RANGES, vet_spl
                found = await (splunk.run_search(vet_spl(rule.match["spl"]), earliest=str(window[0]), latest=str(window[1]))
                               if window else splunk.run_search(vet_spl(rule.match["spl"]), earliest=TIME_RANGES.get(time_range, "-7d")))
                if len(found) < rule.match["min_rows"]:
                    continue
                hits = [{"hostname": r.get("host") or r.get("ComputerName") or r.get("dest"), "detected_at": r.get("_time"),
                         "source": "splunk", "title": rule.name} for r in found]
                rows = [{k: v for k, v in r.items() if not k.startswith("_") or k == "_time"} for r in found[:100]]
            else:
                continue
        except Exception:
            log.warning("curated rule %s failed", rule.id, exc_info=True)
            continue
        cols = [c for c in (rows[0].keys() if rows else []) if any(r.get(c) not in (None, "") for r in rows)][:18]
        lookup = {"source": "ctem", "source_label": "Curated rule", "title": f"Curated rule: {rule.name}",
                  "why": "A Threat Curated Rule; no AI tokens spent", "columns": cols,
                  "rows": [{c: r.get(c) for c in cols} for r in rows], "count": len(rows), "table": "curated", "filters": {}}
        issue = _issue(rule, hits, 0)
        if rule.kind == "alert":   # how this time looks against what CTEM already knows (api/hunt/context.py)
            from api.hunt.context import explain, weigh
            ctx = weigh(hits, every, since_at)
            issue["confidence"], issue["context"] = ctx["confidence"], ctx["notes"]
            issue["what_happened"] = (issue["what_happened"] + explain(ctx))[:1500]
        ids = {a["id"] for a in hits} if rule.kind == "alert" else set()
        found_issues.append((issue, lookup, ids, len(hits)))
        rule.hits, rule.last_hit_at = (rule.hits or 0) + 1, now
    # every rule runs; the cap applies to the ranked output so a late high-value rule is never starved
    found_issues.sort(key=lambda f: (_SEV_RANK.get(f[0]["severity"], 9), _CONF_RANK.get(f[0]["confidence"], 9), -f[3]))
    issues, lookups, explained = [], [], set()
    for issue, lookup, ids, _ in found_issues[:MAX_ISSUES]:
        n = first_lookup + len(lookups)
        issue["lookups"] = [n]
        for t in issue["timeline"]:
            t["lookup"] = n
        issues.append(issue)
        lookups.append(lookup)
        explained |= ids
    await db.commit()
    return issues, lookups, explained


async def learn(db, issues: list[dict], question: str, lookups: list[dict] | None = None) -> int:
    """Each high-fidelity AI finding that came with a generic rule becomes a disabled, learned rule for review."""
    from api.hunt.ai import _no_links
    from api.hunt.watch import worth_showing
    from api.models.threat_rule import ThreatRule
    names, n = None, 0
    for i in issues:
        draft = i.pop("rule_draft", None)
        if not isinstance(draft, dict) or i.get("from_rule") or not worth_showing(i, lookups):
            continue
        kind = str(draft.get("kind") or "alert")
        if kind not in ("alert", "splunk"):
            continue   # triage verdicts come from people or alert triage, never a hunt's draft
        names = names if names is not None else await known_names(db)
        # Never the hosts, people or addresses of the very finding it came from (they may not be in CTEM yet)
        inv = i.get("involved") or {}
        own = {str(x).lower() for k in ("hosts", "users", "ips") for x in inv.get(k) or []}
        try:
            match = validate(kind, draft.get("match") or {}, names | own)
        except (ValueError, TypeError):
            continue
        fp = fingerprint(kind, match)
        row = (await db.execute(select(ThreatRule).where(ThreatRule.fingerprint == fp))).scalar_one_or_none()
        if row is not None:
            continue   # already curated: nothing new to learn
        name = str(draft.get("name") or i["title"]).strip()[:120]
        if any(w and w in name.lower() for w in names if len(w) >= 5):
            name = i["title"][:120] if not any(w in i["title"].lower() for w in names if len(w) >= 5) else "Learned detection"
        db.add(ThreatRule(name=name, kind=kind, match=match, fingerprint=fp, severity=i["severity"],
                          description=_no_links(str(draft.get("why") or i.get("why_it_matters") or ""))[:600] or None,
                          what_to_do=[str(x)[:300] for x in (i.get("what_to_do") or [])][:8],
                          attack=[{"id": a["id"], "name": a.get("name", "")} for a in i.get("attack") or []][:6],
                          status="learned", learned_from=question[:500], created_by="ai",
                          enabled=False))   # off until an admin reviews and turns it on (Admin > Threat Curated Rules)
        n += 1
    if n:
        await db.commit()
        log.info("curated rules: learned %d new rule%s", n, "" if n == 1 else "s")
    return n
