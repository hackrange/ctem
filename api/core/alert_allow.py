"""Accepted alerts (the allow list): once cyber or admin accept a detection, matching alerts stop raising hunt and
hourly-check findings, Threat Curated Rule hits and Splunk feed alerts, and show as Accepted in Cyber Threats. Each
entry is the detection's name plus whatever narrows it (host, process, parent process, file, hash), with a reason and an end date
(a year at most), and every change is audited. Alerts stay stored and visible: accepting never deletes anything.

An entry's action: accept (the above), suppress (accept, and hide matching alerts from the Cyber Threats list; they
show under Suppressed with the entry's reason) or severity (nothing is hidden; matching alerts show the severity the
entry sets, with the tool's own beside it). The detection is the alert's name as the tool sent it, or that name with
its addresses and host left open as "*" (template()), so one entry can cover a detection from every address or on every
host; remote_ip narrows it to one address again."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from functools import lru_cache

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.models.alert_allow import AlertAllow


ACCEPTING = ("accept", "suppress")
_IP_LIKE = re.compile(r"(?<![0-9A-Fa-f:.])[0-9A-Fa-f:.]{3,45}(?![0-9A-Fa-f:.])")   # one pass, no backtracking


_LONG = 1024   # a text longer than this is worked out each time, so the kept answers stay small


def addresses(text) -> list[str]:
    """The IP addresses written in a text, in order, each once."""
    t = str(text or "")
    return list(_addresses(t) if len(t) <= _LONG else _find_addresses(t))


def _find_addresses(text: str) -> tuple[str, ...]:
    out = []
    for m in _IP_LIKE.findall(text):
        if "." not in m and ":" not in m:
            continue
        try:
            ip = str(ipaddress.ip_address(m.strip(".:")))
        except ValueError:
            continue
        if ip not in out:
            out.append(ip)
    return tuple(out)


_addresses = lru_cache(maxsize=32768)(_find_addresses)   # the list reads the same names on every load


def _short(host) -> str:
    return str(host or "").strip().lower().split(".", 1)[0]


def template(title, hostname=None, keep=None) -> str:
    """The detection with its addresses and its host left open: "Connection from ... (*) to *". keep: one address left
    in its place, so an entry for one address only matches it where it stood ("from 192.0.2.4 to *", never "to 192.0.2.4")."""
    t = str(title or "")
    for ip in sorted(set(addresses(t)) - {keep}, key=len, reverse=True):
        t = re.sub(rf"(?<![\w.:]){re.escape(ip)}(?![\w:]|\.\d)", "*", t)
    h = str(hostname or "").strip()
    for name in dict.fromkeys(x for x in (h, _short(h)) if len(x) >= 3 and not addresses(x)):
        t = re.sub(rf"(?<![\w.-]){re.escape(name)}(?![\w-]|\.\w)", "*", t, flags=re.IGNORECASE)
    return t


def keys(alert: dict) -> set[str]:
    """What an entry's detection may be, for this alert: its own name or its template."""
    titles = tuple(sorted({(alert.get("title") or "").strip(), (alert.get("title_tool") or "").strip()} - {""}))
    host = str(alert.get("hostname") or "")
    if len(host) + sum(map(len, titles)) > _LONG:
        return set(_find_keys(titles, host))
    return set(_keys(titles, host))


def _find_keys(titles: tuple[str, ...], host: str) -> frozenset[str]:
    out = set()
    for title in titles:
        out |= {title.lower(), template(title, host).strip().lower()}
        out |= {template(title, host, keep=ip).strip().lower() for ip in addresses(title)[:5]}
    return frozenset(out)


_keys = lru_cache(maxsize=16384)(_find_keys)   # same names and host, same answer: worked out once, not per entry


# A threat-intel connection names the address's categories: "Connection from a Known Phishing, Known CNC address (*)
# to *" or "* reached a Known Malware address (*)". An entry for some categories also covers the same detection with
# fewer of them (only "Known Phishing", say); a category the entry doesn't list, such as a named family ("Androxgh0st -
# Malware"), never folds in.
_CATEGORIES = re.compile(r"^(?P<head>connection from an? |.{1,253} reached an? )(?P<cats>[^()]{3,400}) address (?P<tail>\([^()]*\).*)$")


def _categories(text: str):
    m = _CATEGORIES.match(text)
    if not m:
        return None
    cats = {c.strip() for c in m["cats"].split(",") if c.strip()}
    return (m["head"], m["tail"]), cats


def fewer_categories(entry_title: str, alert_keys: set[str]) -> bool:
    """True when one of the alert's names is the entry's detection with a subset of its categories."""
    want = _categories(entry_title.strip().lower())
    if not want:
        return False
    for k in alert_keys:
        got = _categories(k)
        if got and got[0] == want[0] and got[1] and got[1] <= want[1]:
            return True
    return False


def _same_host(a, b) -> bool:
    a, b = str(a or "").strip().lower(), str(b or "").strip().lower()
    return a == b or (bool(a) and bool(b) and ("." not in a or "." not in b) and _short(a) == _short(b))


def _host_matches(alert: dict, wanted) -> bool:
    """A cloud resource is matched by its ID, or by the computer it is linked to (named_by "device"); a name taken from a
    cloud tag is only a label, since anyone who may tag the resource could borrow another host's entries with it."""
    rid = alert.get("resource_id")
    if rid:
        return str(wanted).strip().lower() == str(rid).strip().lower() or (
            alert.get("named_by") == "device" and _same_host(alert.get("hostname"), wanted))
    return _same_host(alert.get("hostname"), wanted)


def action(r) -> str:
    return getattr(r, "action", None) or "accept"


def _base(name) -> str:
    return str(name or "").replace("\\", "/").rsplit("/", 1)[-1].lower()


async def active(db: AsyncSession) -> list[AlertAllow]:
    now = datetime.now(timezone.utc)
    rows = (await db.execute(select(AlertAllow).where(AlertAllow.enabled.is_(True)))).scalars().all()
    return [r for r in rows if (r.expires_at if r.expires_at.tzinfo else r.expires_at.replace(tzinfo=timezone.utc)) > now]


def _needs_detail(r: AlertAllow) -> bool:
    from api.core.alert_conditions import needs_detail
    return bool(r.process or r.parent or r.file or r.sha256) or needs_detail(getattr(r, "conditions", None))


def matches(r: AlertAllow, alert: dict, summary: dict | None = None) -> bool:
    """alert: a normalized alert (api/core/threat_view.py); summary: its detail summary (api/hunt/alert_detail.py)."""
    if r.source and (alert.get("source") or "") != r.source:
        return False
    names = keys(alert)
    if r.title.strip().lower() not in names and not fewer_categories(r.title, names):
        return False
    from api.core.alert_conditions import narrows_process
    if alert.get("severity") == "critical" and not (r.hostname and (r.process or r.file or r.sha256 or narrows_process(getattr(r, "conditions", None)))) \
            and not (action(r) == "severity" and r.set_severity == "critical"):
        return False   # an entry made while the detection looked milder never hides a critical one
    if r.hostname and not _host_matches(alert, r.hostname):
        return False
    if getattr(r, "remote_ip", None) and (r.remote_ip not in addresses(alert.get("title"))
                                          or r.remote_ip not in addresses(r.title)):
        return False   # the address in the detection's own name, in the place the entry names it; never the free text
    from api.core.siem_fields import merged
    s = merged(alert, summary)   # an EDR's detail, else a SIEM notable's own columns
    if r.process and _base(s.get("process")) != _base(r.process):
        return False
    if r.parent and _base(s.get("parent")) != _base(r.parent):
        return False
    if r.file and r.file.lower() not in str(s.get("file") or "").lower():
        return False
    if r.sha256 and (s.get("sha256") or "").lower() != r.sha256.lower():
        return False
    from api.core.alert_conditions import holds
    return holds(getattr(r, "conditions", None), alert, summary)


async def accepted(db: AsyncSession, alerts: list[dict], rules: list[AlertAllow] | None = None, count: bool = False) -> dict:
    """{alert id: the entry that accepts (or suppresses) it} for the normalized alerts given."""
    rules = await active(db) if rules is None else rules
    return await _hits(db, alerts, [r for r in rules if action(r) in ACCEPTING], count)


async def rerated(db: AsyncSession, alerts: list[dict], rules: list[AlertAllow] | None = None) -> dict:
    """{alert id: the entry that sets its severity} for the normalized alerts given."""
    rules = await active(db) if rules is None else rules
    return await _hits(db, alerts, [r for r in rules if action(r) == "severity" and r.set_severity], False)


_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _may_lower(r, alert: dict) -> bool:
    """Lowering a high or critical alert needs what an entry that hides one needs: a host, and for critical a process,
    file or hash too; and never below the severity the entry was checked against when made (r.max_seen)."""
    sev = alert.get("severity")
    from api.core.alert_conditions import narrows_process
    if sev == "critical" and not (r.hostname and (r.process or r.file or r.sha256 or narrows_process(getattr(r, "conditions", None)))):
        return False
    if sev == "high" and not r.hostname:
        return False
    seen = getattr(r, "max_seen", None)
    return seen is None or _RANK.get(sev, 0) <= _RANK.get(seen, 0)


def apply_severity(alerts: list[dict], hits: dict) -> None:
    """Show each re-rated alert at its entry's severity, keeping the tool's own beside it."""
    for a in alerts:
        r = hits.get(a["id"])
        if r is not None and _RANK.get(r.set_severity, 0) < _RANK.get(a.get("severity"), 0) and not _may_lower(r, a):
            continue   # the entry was made to lower milder alerts; a worse one keeps the tool's severity
        if r is not None and r.set_severity != a.get("severity"):
            a["severity_tool"], a["severity"] = a.get("severity"), r.set_severity
            a["severity_rule"] = {"id": str(r.id), "by": r.created_by, "reason": r.reason}


async def _hits(db: AsyncSession, alerts: list[dict], rules: list[AlertAllow], count: bool) -> dict:
    """Opens an alert's detail only when an entry with the same detection needs its process, file or hash."""
    from api.hunt.alert_detail import summarize
    from api.routes.threat import _detail
    if not rules:
        return {}
    by_title: dict[str, list[AlertAllow]] = {}
    for r in rules:
        by_title.setdefault(r.title.strip().lower(), []).append(r)
    out: dict[str, AlertAllow] = {}
    for a in alerts:
        cands = [r for k in keys(a) for r in by_title.get(k, [])]
        if not cands:
            continue
        summary = None
        if any(_needs_detail(r) for r in cands) and a.get("has_detail"):
            summary = summarize(await _detail(db, a["id"].partition("#")[0]))
        hit = next((r for r in cands if matches(r, a, summary)), None)
        if hit:
            out[a["id"]] = hit
    if count and out:
        now = datetime.now(timezone.utc)
        for r in set(out.values()):
            r.hits, r.last_hit_at = (r.hits or 0) + sum(1 for v in out.values() if v is r), now
    return out


async def accepted_keys(db: AsyncSession, rows: list[tuple[str, dict]]) -> set[str]:
    """For callers holding stored rows ((key, raw alert)): the keys of the accepted ones."""
    from api.core.threat_view import normalize
    alerts = [normalize(k, a) for k, a in rows if isinstance(a, dict)]
    return set(await accepted(db, alerts))


def covers_row(rules: list[AlertAllow], row: dict) -> AlertAllow | None:
    """For a hunt finding's evidence row (alert, source, host, process, parent, file, sha256): the entry accepting it."""
    alert = {"title": row.get("alert"), "source": row.get("source"), "hostname": row.get("host")}
    summary = {k: row.get(k) for k in ("process", "parent", "file", "sha256")}
    return next((r for r in rules if action(r) in ACCEPTING and matches(r, alert, summary)), None)


def view(r: AlertAllow) -> dict:
    return {"id": str(r.id), "source": r.source, "title": r.title, "hostname": r.hostname, "process": r.process,
            "parent": r.parent, "file": r.file,
            "sha256": r.sha256, "remote_ip": r.remote_ip, "action": action(r), "set_severity": r.set_severity,
            "conditions": r.conditions or [], "renewed_by": r.renewed_by,
            "renewed_at": r.renewed_at.isoformat() if r.renewed_at else None,
            "reason": r.reason, "expires_at": r.expires_at.isoformat() if r.expires_at else None,
            "enabled": r.enabled, "created_by": r.created_by, "hits": r.hits,
            "last_hit_at": r.last_hit_at.isoformat() if r.last_hit_at else None,
            "created_at": r.created_at.isoformat() if r.created_at else None}


async def severity_keys(db: AsyncSession, rows: list[tuple[str, dict]]) -> dict[str, str]:
    """For callers holding stored rows ((key, raw alert)): {key: the severity an entry sets}."""
    from api.core.threat_view import normalize
    alerts = [normalize(k, a) for k, a in rows if isinstance(a, dict)]
    apply_severity(alerts, await rerated(db, alerts))   # the same limits as the list: an entry never lowers past them
    return {a["id"]: a["severity"] for a in alerts if a.get("severity_rule")}
