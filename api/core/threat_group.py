"""Roll-up on Cyber Threats: alerts with the same source, detection pattern, host, day, status and severity show as one
row that knows its repeats. The pattern is the title with addresses and the alert's own host name taken out, so
"Connection from a known malware address (192.0.2.7) to web01" and the same from 198.51.100.9 are one pattern.
The same pattern is what Threat Curated Rules of kind triage match (api/core/threat_triage.py)."""
from __future__ import annotations

import ipaddress
import re
from functools import lru_cache

MAX_IDS = 500   # repeats one row carries; a bigger roll-up still counts them all
MODES = ("host", "detection")   # repeats on one host and day, or one detection on every host and day
_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_V6 = re.compile(r"(?<![\w:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![\w:])", re.I)
_MAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_PATH = re.compile(r"\S*[\\/]\S*")   # file paths, DOMAIN\user, URLs
_ID = re.compile(r"\b[0-9a-f]{12,}\b", re.I)


def _v6(m):
    try:
        ipaddress.ip_address(m.group(0))
        return "<ip>"
    except ValueError:
        return m.group(0)   # a time such as 10:00:01 stays


def empty(a: dict) -> bool:
    """Nothing to act on: no title, host or description (some tools send bare incident shells)."""
    return not (a.get("title") or "").strip() and not (a.get("hostname") or "").strip() and not (a.get("description") or "").strip()


def pattern(a: dict) -> str:
    return _pattern(str(a.get("title") or ""), str(a.get("hostname") or ""))


@lru_cache(maxsize=65536)
def _pattern(title: str, host: str) -> str:
    title = " ".join(title.split())
    if not title:
        return ""
    out = _ID.sub("<id>", _PATH.sub("<path>", _MAIL.sub("<name>", _V6.sub(_v6, _IP.sub("<ip>", title)))))
    host = host.strip()
    for name in sorted({host, host.split(".")[0]}, key=len, reverse=True) if host else ():   # the full name first
        if len(name) >= 3:
            out = re.sub(rf"(?<![\w-]){re.escape(name)}(?![\w-])", "<host>", out, flags=re.I)
    return out[:300]


def key(a: dict, by: str = "host"):
    p, when = pattern(a), (a.get("detected_at") or "")[:10]
    if not p or len(when) < 10:
        return None   # without a title or a date, alerts that look alike may be different events: never rolled up
    if by == "detection":   # every host and day; an open and a closed one, or two severities, still stay apart
        return (a.get("source") or "", p.lower(), a.get("status") or "", a.get("severity") or "")
    return (a.get("source") or "", p.lower(), (a.get("hostname") or "").strip().lower(), when, a.get("status") or "",
            a.get("severity") or "")


def group(alerts: list[dict], by: str = "host") -> list[dict]:
    """One row per roll-up, in the order given (so the sort holds): the first one stands for the rest. group_hosts is
    how many hosts the row covers (more than one only when rolled up by detection)."""
    first: dict = {}
    hosts: dict = {}
    out = []
    for a in alerts:
        k = key(a, by)
        rep = first.get(k) if k is not None else None
        host = (a.get("hostname") or "").strip().lower()
        if rep is None:
            row = {**a, "group_count": 1, "group_ids": [a["id"]], "group_first": a.get("detected_at"),
                   "group_last": a.get("detected_at"), "group_by": by, "group_hosts": 1 if host else 0}
            if k is not None:
                first[k] = row
                hosts[k] = {host} - {""}
            out.append(row)
            continue
        if host and host not in hosts[k]:
            hosts[k].add(host)
            rep["group_hosts"] = len(hosts[k])
        rep["group_count"] += 1
        if len(rep["group_ids"]) < MAX_IDS:
            rep["group_ids"].append(a["id"])
        when = a.get("detected_at")
        if when:
            rep["group_first"] = min(filter(None, (rep["group_first"], when)))
            rep["group_last"] = max(filter(None, (rep["group_last"], when)))
    return out


def members(alerts: list[dict], alert_id: str, by: str = "host") -> list[dict]:
    """Every alert rolled up with this one (just itself when it has none); empty when it isn't in the list."""
    me = next((a for a in alerts if a["id"] == alert_id), None)
    if me is None:
        return []
    k = key(me, by)
    return [me] if k is None else [a for a in alerts if key(a, by) == k]
