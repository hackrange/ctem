"""The process, command line, parent, file, hash and URL a SIEM notable carries in its own columns (Splunk CIM names and the
common EDR add-on names), so alert rule conditions can use them the way they use an EDR alert's detail. Only named
columns count, never the description: that sentence is text a person or an attacker can shape."""
from __future__ import annotations

import re

MAX_LEN = 400
_SHA = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_CTRL = re.compile(r"[\x00-\x1f\x7f]+")

# field: columns to try, first one present wins (CIM `process` is the whole command string, so it comes last there)
COLUMNS = {
    "command_line": ("process_command_line", "command_line", "CommandLine", "cmdline", "process"),
    "process": ("process_path", "process_name", "ImageFileName", "process_exec", "Image"),
    "parent": ("parent_process_path", "parent_process_name", "ParentBaseFileName", "ParentImage"),
    "file": ("file_path", "TargetFileName", "file_name"),
    "sha256": ("process_hash", "SHA256HashData", "sha256", "file_hash", "Hashes"),
    "url": ("url", "http_url", "uri"),
}


def _value(v) -> str | None:
    """The column's value; "" when it is absent or blank; None when it lists more than one value."""
    if isinstance(v, list):
        # A notable that rolled up several events can list several values: one is a fact, more are not, so a rule never
        # matches one of them and hides the others along with it. Compared whole, before the length cap
        vals = {_CTRL.sub(" ", x).strip() if isinstance(x, str) else None for x in v} - {""}
        return vals.pop()[:MAX_LEN] if len(vals) == 1 and None not in vals else (None if vals else "")
    return _CTRL.sub(" ", v).strip()[:MAX_LEN] if isinstance(v, str) else ""


def fields(raw) -> dict:
    """{command_line, process, parent, file, sha256, url} from a notable's own columns; only what it has."""
    if not isinstance(raw, dict):
        return {}
    out = {}
    for field, names in COLUMNS.items():
        for name in names:
            v = _value(raw.get(name))
            if v is None:
                break   # this column lists several values: the field stays unknown, never a later column's value
            if not v:
                continue
            if field == "sha256":
                m = _SHA.search(v)   # Sysmon writes "MD5=...,SHA256=...": keep just the SHA-256
                if not m:
                    continue
                v = m.group(0).lower()
            out[field] = v
            break
    # A CIM `process` with no spaces is just the program, not a command line
    if out.get("command_line") and " " not in out["command_line"] \
            and not any(_value(raw.get(n)) != "" for n in COLUMNS["process"] + COLUMNS["command_line"][:-1]):
        out["process"] = out["command_line"]
    return out


def merged(alert: dict, summary: dict | None) -> dict:
    """The alert's detail summary, with the notable's own columns filling what it lacks (an EDR's detail wins)."""
    return {**(alert.get("fields") or {}), **(summary or {})}
