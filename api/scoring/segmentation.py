"""Does a segmentation tool block a finding's ports? A per-finding (factor, reason), like the host firewall's.

Only a block from any source counts, on every port the flaw listens on, with no override allow opening any of them.
A block from some sources only, a partial block, or rules older than STALE_DAYS give no discount."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

FACTOR = 0.6
STALE_DAYS = 7


def _covers(rule: dict, port: int, proto: str) -> bool:
    protos = rule.get("protos")
    if protos and proto not in protos and "ANY" not in protos:
        return False
    ranges = rule.get("ports")
    inside = ranges is None or any(lo <= port <= hi for lo, hi in ranges)
    return inside and not any(lo <= port <= hi for lo, hi in rule.get("except") or [])


def verdict(rows: list[tuple[list, datetime]], ports: str | None) -> tuple[float, str] | None:
    """rows: (rules, reported_at) per source for one device. None when segmentation changes nothing here."""
    from api.scoring.edr_controls import _ports
    wanted = _ports(ports or "")
    now = datetime.now(timezone.utc)
    fresh = [r for rules, at in rows if at and (at if at.tzinfo else at.replace(tzinfo=timezone.utc)) > now - timedelta(days=STALE_DAYS)
             for r in rules or [] if isinstance(r, dict)]
    if not wanted or not fresh:
        return None
    why = []
    for port, proto in wanted:
        if any(r.get("kind") == "allow" and _covers(r, port, proto) for r in fresh):
            return None
        block = next((r for r in fresh if r.get("kind") == "block" and _covers(r, port, proto)), None)
        if block is None:
            return None
        why.append(f"{port}/{proto.lower()} (rule \"{str(block.get('name') or 'unnamed')[:60]}\")")
    return FACTOR, "Network segmentation blocks inbound " + "; ".join(why[:4]) + " from any source (-40%)"
