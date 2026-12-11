"""Conditions on an alert rule: field, test and values, all of which must hold. Every field is read from what the
security tool itself recorded about the alert (the address, host or user columns it sends, or the process in the
alert's detail), never from the description, which can carry text an attacker chose. A field the tool didn't record
makes the condition false, so a rule never matches on something unknown (api/core/alert_allow.py)."""
from __future__ import annotations

import ipaddress
import re

# field: (label, tests it allows, needs the alert's detail)
FIELDS = {
    "source_ip": ("Source IP", ("is", "one_of", "in_network"), False),
    "dest_ip": ("Destination IP", ("is", "one_of", "in_network"), False),
    "source_host": ("Source host", ("is", "one_of"), False),
    "dest_host": ("Destination host", ("is", "one_of"), False),
    "user": ("User", ("is", "one_of"), True),
    "process": ("Process", ("is", "one_of"), True),
    "parent": ("Parent process", ("is", "one_of"), True),
    "command_line": ("Command line", ("contains",), True),
    "file": ("File", ("contains",), True),
    "url": ("URL", ("contains",), True),
    "sha256": ("Process hash", ("is",), True),
    "severity": ("Severity (as the tool sent it)", ("is", "one_of"), False),
}
TESTS = {"is": "is", "one_of": "is one of", "contains": "contains", "in_network": "is in network"}
SEVERITIES = ("critical", "high", "medium", "low", "informational")
MAX_CONDITIONS, MAX_VALUES, MAX_LEN = 10, 20, 400
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_SHA = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE = re.compile(r"^[^\x00-\x1f<>]+$")
MIN_CONTAINS = 4   # a "contains" shorter than this matches nearly everything


class Invalid(ValueError):
    pass


def _ip(v):
    if "%" in str(v or ""):
        return None   # no IPv6 zone ids: they can hold any text
    try:
        return ipaddress.ip_address(str(v).strip())
    except ValueError:
        return None


def _net(v):
    try:
        n = ipaddress.ip_network(str(v).strip(), strict=False)
    except ValueError:
        return None
    return n if n.prefixlen >= (16 if n.version == 4 else 48) else None   # wider than a /16 is not a narrowing


def _base(v) -> str:
    return str(v or "").replace("\\", "/").rsplit("/", 1)[-1].strip().lower()


def clean(raw) -> list[dict]:
    """The conditions as stored: each value checked against its field. Raises Invalid with a reason a person can act on."""
    if raw in (None, []):
        return []
    if not isinstance(raw, list) or len(raw) > MAX_CONDITIONS:
        raise Invalid(f"At most {MAX_CONDITIONS} conditions.")
    out = []
    for c in raw:
        if not isinstance(c, dict):
            raise Invalid("Each condition needs a field, a test and a value.")
        field, test = str(c.get("field") or ""), str(c.get("test") or "")
        if field not in FIELDS:
            raise Invalid("Unknown field.")
        label, tests, _ = FIELDS[field]
        if test not in tests:
            raise Invalid(f"{label} can't use the test '{TESTS.get(test, test)}'.")
        vals = c.get("values")
        vals = [vals] if isinstance(vals, str) else vals
        if not isinstance(vals, list) or not vals or len(vals) > MAX_VALUES:
            raise Invalid(f"{label}: give between 1 and {MAX_VALUES} values.")
        if test != "one_of" and len(vals) != 1:
            raise Invalid(f"{label}: '{TESTS[test]}' takes one value.")
        good = []
        for v in vals:
            v = str(v or "").strip()
            if not v or len(v) > MAX_LEN or not _SAFE.match(v):
                raise Invalid(f"{label}: each value is 1 to {MAX_LEN} characters, with no < or >.")
            if field in ("source_ip", "dest_ip"):
                x = _net(v) if test == "in_network" else _ip(v)
                if x is None:
                    raise Invalid(f"{label}: '{v}' isn't " + ("a network of /16 or narrower." if test == "in_network" else "an IP address."))
                v = str(x)
            elif field in ("source_host", "dest_host"):
                if not _HOST.match(v):
                    raise Invalid(f"{label}: '{v}' isn't a host name.")
                v = v.lower()
            elif field == "sha256":
                if not _SHA.match(v):
                    raise Invalid("Process hash: give the 64-character SHA-256.")
                v = v.lower()
            elif field == "severity":
                if v.lower() not in SEVERITIES:
                    raise Invalid("Severity: critical, high, medium, low or informational.")
                v = v.lower()
            elif test == "contains" and len(v) < MIN_CONTAINS:
                raise Invalid(f"{label}: 'contains' needs at least {MIN_CONTAINS} characters.")
            good.append(v)
        out.append({"field": field, "test": test, "values": list(dict.fromkeys(good))})
    return out


def needs_detail(conds) -> bool:
    return any(FIELDS.get(c.get("field"), (None, None, False))[2] for c in conds or [])


def narrows_process(conds) -> bool:
    """A condition that pins one program: one exact process or hash, or a file path that names a folder and a file."""
    def one(c):
        v = c["values"]
        if c["field"] in ("process", "sha256"):
            return c["test"] == "is" and len(v) == 1
        return c["field"] == "file" and len(v[0]) >= 12 and ("\\" in v[0] or "/" in v[0]) and "." in v[0].rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    return any(one(c) for c in conds or [])


def facts(alert: dict, summary: dict | None) -> dict:
    """What the tool recorded about this alert, per field (None: not recorded)."""
    ends = alert.get("ends") if isinstance(alert.get("ends"), dict) else {}
    from api.core.siem_fields import merged
    s = merged(alert, summary)
    out = {}
    for side in ("source", "dest"):
        v = str(ends.get(side) or "").strip()
        ip = _ip(v)
        out[f"{side}_ip"] = str(ip) if ip else None
        out[f"{side}_host"] = v.lower() if v and not ip and _HOST.match(v) else None
    out["user"] = str(ends.get("user") or s.get("user") or "").strip().lower() or None
    out["process"] = _base(s.get("process")) or None
    out["parent"] = _base(s.get("parent")) or None
    out["command_line"] = str(s.get("command_line") or "").lower() or None
    out["file"] = str(s.get("file") or "").lower() or None
    out["sha256"] = str(s.get("sha256") or "").lower() or None
    out["url"] = str(s.get("url") or "").lower() or None
    out["severity"] = alert.get("severity_tool") or alert.get("severity")
    return out


def _one(c: dict, have) -> bool:
    if have is None:
        return False   # the tool didn't record it: never a match
    field, test, vals = c["field"], c["test"], c["values"]
    if test == "in_network":
        ip = _ip(have)
        return bool(ip) and any(ip.version == n.version and ip in n for n in (_net(v) for v in vals) if n)
    if test == "contains":
        return vals[0].lower() in str(have).lower()
    if field in ("process", "parent"):
        return _base(have) in {_base(v) for v in vals}
    if field in ("user", "source_host", "dest_host"):
        h = str(have).lower()
        # the short name only when the tool recorded a short name (never a full name in another domain)
        return any(h == v.lower() or (field != "user" and "." not in h and v.lower().split(".", 1)[0] == h) for v in vals)
    return str(have).lower() in {v.lower() for v in vals}


def holds(conds, alert: dict, summary: dict | None) -> bool:
    if not conds:
        return True
    f = facts(alert, summary)
    return all(_one(c, f.get(c["field"])) for c in conds)


def describe(conds) -> str:
    return "; ".join(f"{FIELDS[c['field']][0].lower()} {TESTS[c['test']]} {', '.join(c['values'])}" for c in conds or [] if c.get("field") in FIELDS)
