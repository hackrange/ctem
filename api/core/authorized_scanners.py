"""Admin > Risk model > Authorized scanners: the vulnerability scanners and pentest hosts allowed to scan the network.
Each is an internal address (one IP, or a range of up to 16) and/or its host name, with a label and a type. A
vulnerability scanner's scans and discovery are filed under Suppressed, marked with the scanner; anything else from it
stays in front of a person, labeled, since an exploit attempt is worth one look. A pentest host's alerts, whatever they
are, are filed under Suppressed the same way: attacking is its job during a test. Matching uses only what the security tool recorded
(the alert's own source field, or the host it fired on for the scanner's own scanning), never alert text. An alert
about anything else on a scanner (malware, a shell, stolen credentials) is never touched: a scanner can be compromised
too. A critical alert (by the tool or by a rule) is never taken out of view, and only a security tool whose source
field is its own observation counts, never a SIEM's."""
from __future__ import annotations

import ipaddress
import json
import re
from functools import lru_cache

from sqlalchemy import select

KEY = "authorized_scanners"
MAX = 50
KINDS = {"scanner": "Vulnerability scanner", "pentest": "Pentest host"}
MIN_PREFIX = {4: 28, 6: 124}   # up to 16 addresses: a scanner, not a subnet
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_LABEL = re.compile(r"^[^\x00-\x1f<>]{1,60}$")
# What a scanner does for a living: scanning and discovery (MITRE Discovery and Reconnaissance)
# Only network scanning: account, group and trust discovery is what an intruder does, not a vulnerability scanner
_DISCOVERY_TECH = re.compile(r"^T(1046|1595|1018)(\.|$)")
_TRUSTED_SOURCE = {"guardicore"}   # tools whose source field is their own observation; a SIEM's src can be shaped by log text


def parse(entries) -> list[dict]:
    """[{address, host, label}] as stored; ValueError names the first bad one."""
    out = []
    for e in entries or []:
        if not isinstance(e, dict):
            raise ValueError("each scanner needs an address or host name, and a label")
        addr, host, label = (str(e.get(k) or "").strip() for k in ("address", "host", "label"))
        kind = str(e.get("kind") or "scanner").strip()
        if kind not in KINDS:
            raise ValueError("each scanner's type is Vulnerability scanner or Pentest host")
        if not addr and not host:
            raise ValueError("each scanner needs an address or a host name")
        if not _LABEL.match(label):
            raise ValueError("give each scanner a label of up to 60 characters, such as Vulnerability scanner")
        if addr:
            try:
                n = ipaddress.ip_network(addr, strict=False)
            except ValueError:
                raise ValueError(f"{addr[:60]} is not an IP address or range") from None
            if n.prefixlen < MIN_PREFIX[n.version]:
                raise ValueError(f"{n} is too wide: a scanner is one address or a range of up to 16 (/{MIN_PREFIX[n.version]})")
            if n.is_loopback or n.is_multicast or n.is_unspecified or n.is_link_local:
                raise ValueError(f"{n} can't be a scanner's address")
            addr = str(n) if n.num_addresses > 1 else str(n.network_address)
        if host:
            if not _HOST.match(host):
                raise ValueError(f"{host[:60]} is not a host name")
            host = host.lower()
        out.append({"address": addr or None, "host": host or None, "label": label, "kind": kind})
    if len(out) > MAX:
        raise ValueError(f"at most {MAX} scanners")
    return out


async def load(db) -> list[dict]:
    from api.models.settings import AppSetting
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()
    try:
        return parse(json.loads(row.value or "[]")) if row else []
    except (ValueError, TypeError):
        return []


async def save(db, entries) -> tuple[list[dict], list[dict]]:
    from api.models.settings import AppSetting
    new = parse(entries)
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()
    before = await load(db)
    if row is None:
        db.add(AppSetting(key=KEY, value=json.dumps(new)))
    else:
        row.value = json.dumps(new)
    return before, new


def _short(h) -> str:
    return str(h or "").strip().lower().split(".", 1)[0]


def _is_ip_in(v, entry) -> bool:
    if not entry.get("address"):
        return False
    if "%" in str(v or ""):
        return False
    a, n = _ip(str(v or "").strip()), _net(str(entry["address"]))
    return a is not None and n is not None and a.version == n.version and a in n


def _ip(text: str):
    return _ip_kept(text) if len(text) <= 64 else None   # no address is that long


@lru_cache(maxsize=8192)
def _ip_kept(text: str):   # the same few thousand sources are checked against every scanner on every load
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


@lru_cache(maxsize=256)
def _net(text: str):
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def hides(alert: dict, scanners: list[dict]) -> dict | None:
    """Filed under Suppressed, marked with the scanner, when the verdict says it's expected from it."""
    reason = verdict(alert, scanners)[0]
    return {"by": "Authorized scanners", "at": None, "reason": reason, "scanner": True} if reason else None


def _is_host(v, entry) -> bool:
    h = str(v or "").strip().lower()
    return bool(entry.get("host") and h) and h == entry["host"]   # exact: a short name can be taken by any host that renames itself


def discovery(alert: dict) -> bool:
    from api.core.threat_expected import is_scan
    return is_scan(alert) or bool(_DISCOVERY_TECH.match(str(alert.get("technique_id") or "").upper()))


def _own_host(alert: dict) -> str | None:
    """The host the alert fired on, as far as rules may trust it: a cloud resource only by its linked device."""
    if alert.get("resource_id") and alert.get("named_by") != "device":
        return None
    return alert.get("hostname")


def from_scanner(alert: dict, scanners: list[dict]) -> dict | None:
    """{label, how} when a listed scanner is behind this alert: the tool recorded it as the alert's source, or the
    alert is the scanner's own network scanning (a port scan alert that fired on the scanner). None otherwise, and always for
    anything else that fired on a scanner."""
    if not scanners:
        return None
    ends = alert.get("ends") if isinstance(alert.get("ends"), dict) else {}
    src = ends.get("source")
    for e in scanners:
        if src and (_is_ip_in(src, e) or _is_host(src, e)):
            return {"label": e["label"], "how": "source", "kind": e.get("kind") or "scanner"}
    from api.core.threat_expected import _INBOUND, _OUTBOUND, is_scan
    text = f"{alert.get('title') or ''} {alert.get('description') or ''}"
    if is_scan(alert) and _OUTBOUND.search(text) and not _INBOUND.search(text):   # the scanner scanning out, never someone scanning it
        host = _own_host(alert)
        for e in scanners:
            if host and _is_host(host, e):
                return {"label": e["label"], "how": "own scanning", "kind": e.get("kind") or "scanner"}
    return None


def _critical(alert: dict) -> bool:
    return "critical" in {str(alert.get(k) or "").lower() for k in ("severity", "severity_tool")}


def verdict(alert: dict, scanners: list[dict]) -> tuple[str | None, str | None]:
    """(expected reason, signal): scanning and discovery from a scanner is expected, and anything from a pentest host;
    anything else from a scanner is a signal only. A critical alert is never expected."""
    hit = from_scanner(alert, scanners)
    if not hit:
        return None, None
    trusted = hit["how"] == "own scanning" or alert.get("source") in _TRUSTED_SOURCE
    if trusted and not _critical(alert):
        if hit["kind"] == "pentest":
            return f"From your authorized pentest host ({hit['label']})", None
        if discovery(alert):
            return f"Scanning or discovery from your authorized scanner ({hit['label']})", None
    return None, f"From your authorized scanner ({hit['label']}): likely its scan, but check this detection"
