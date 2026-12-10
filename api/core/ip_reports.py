"""Each tool's last address for a device, so IP history sees a second adapter or VPN that Device.ip doesn't show."""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

# Which tools report a device's own address, and what IP history calls them
TOOLS = {"crowdstrike": "EDR", "tanium": "Endpoint agent", "rapid7_insightvm": "Scanner"}


def clean_ip(v) -> str | None:
    """A real host address in canonical form, or None: tool data is checked, never trusted."""
    if not isinstance(v, str) or not v.strip() or len(v) > 45:
        return None
    try:
        a = ipaddress.ip_address(v.strip())
    except ValueError:
        return None
    if a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast:
        return None
    return str(a)


def _utc(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def note_ip(dev, tool: str, ip, at: datetime | None) -> None:
    """Remember the address `tool` saw the device on, and when the tool itself last heard from it."""
    ip = clean_ip(ip)
    if tool not in TOOLS or ip is None or not isinstance(at, datetime):
        return
    at = min(_utc(at), datetime.now(timezone.utc))   # a clock in the future doesn't keep an address fresh
    cur = dict(dev.ip_reports or {})                 # a new dict, so the encrypted JSON column sees the change
    old = cur.get(tool) or {}
    if old.get("ip") == ip and old.get("at") and old["at"] >= at.isoformat():
        return
    cur[tool] = {"ip": ip, "at": at.isoformat()}
    dev.ip_reports = cur


def fresh(dev, since: datetime) -> dict[str, list[str]]:
    """Address -> the tools that reported it after `since`."""
    out: dict[str, list[str]] = {}
    for tool, r in (dev.ip_reports or {}).items():
        if tool not in TOOLS or not isinstance(r, dict):
            continue
        ip = clean_ip(r.get("ip"))
        try:
            at = _utc(datetime.fromisoformat(str(r.get("at"))))
        except ValueError:
            continue
        if ip and at > since:
            out.setdefault(ip, []).append(tool)
    return out
