"""A Guardicore incident as a CTEM threat alert. The v3.0 incident list has no description: what happened is in its tags
(a policy rule it broke, or the reputation of the address it reached: known malware, phishing, command and control),
the two sides are assets with a vm name or only an address, and the times are epoch milliseconds."""
from __future__ import annotations

import re
from datetime import datetime, timezone

_KEEP_LABELS = ("App", "Env")
_CTRL = re.compile(r"[\x00-\x1f\x7f]+")
_REPUTATION = re.compile(r"malware|phishing|cnc|c2|botnet|reputation|tor\b|crypto|miner|scanner", re.I)


def _s(v, n: int = 253) -> str | None:
    """Text from Guardicore as one clean line (it is shown to people and searched), or None."""
    if not isinstance(v, (str, int, float)) or isinstance(v, bool):
        return None
    out = _CTRL.sub(" ", str(v)).strip()
    return out[:n] or None


def _side(a) -> dict:
    """{name, ip, inner, country} of one side of a connection; name is the vm's when Guardicore knows the machine."""
    if not isinstance(a, dict):
        return {}
    vm = a.get("vm") if isinstance(a.get("vm"), dict) else {}
    return {"name": _s(vm.get("name")) or _s(a.get("name")), "ip": _s(a.get("ip"), 45),
            "inner": a.get("is_inner") if isinstance(a.get("is_inner"), bool) else None, "country": _s(a.get("country"), 64)}


def _label(side: dict) -> str | None:
    name, ip = side.get("name"), side.get("ip")
    where = None if side.get("inner") is not False else (f"outside, {side['country']}" if side.get("country") else "outside")
    extra = ", ".join(x for x in ((ip if name and ip and ip != name else None), where) if x)
    return f"{name or ip} ({extra})" if (name or ip) and extra else (name or ip)


def _when(ms) -> str | None:
    if not isinstance(ms, (int, float)) or isinstance(ms, bool) or ms <= 0:
        return None
    try:
        return datetime.fromtimestamp(ms / 1000, timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _tags(inc: dict) -> tuple[list[str], list[str], list[str]]:
    """(policy rules it matched, reputation hits, every tag), in Guardicore's order and without repeats."""
    rules, rep, every = [], [], []
    for t in inc.get("concatenated_tags") or []:
        name = _s(t.get("display_name"), 128) if isinstance(t, dict) else None
        if not name or name in every:
            continue
        every.append(name)
        if str(t.get("tag_class") or "").upper() == "POLICY":
            rules.append(name)
        elif _REPUTATION.search(name):
            rep.append(name)
    return rules, rep, every


def alert(inc: dict) -> dict:
    """The cached threat alert for one incident (api/core/threat_view.normalize reads it)."""
    src, dst = _side(inc.get("source_asset")), _side(inc.get("destination_asset"))
    rules, rep, tags = _tags(inc)
    kind = _s(inc.get("incident_type"), 64) or "incident"
    a, b = _label(src), _label(dst)
    inside = src if src.get("inner") is not False else dst   # the host of ours it is about
    host = inside.get("name") or inside.get("ip")
    if rep:   # the flagged address is the outside side: our host reached it, or it reached our host
        bad = dst if src.get("inner") is not False else src
        what = f"a {', '.join(rep)} address ({bad.get('ip') or bad.get('name') or 'unknown'})"
        title = f"{host or 'A host'} reached {what}" if bad is dst else f"Connection from {what} to {host or 'a host'}"
        technique = "Bad reputation"
    elif rules or "Policy Violation" in tags:
        title = f"Policy violation{': ' + ', '.join(rules) if rules else ''}"
        technique = "Policy violation"
    else:
        title, technique = f"Guardicore {kind}", kind
    if a and b and not rep:
        title += f" ({src.get('name') or src.get('ip')} to {dst.get('name') or dst.get('ip')})"
    start, end = _when(inc.get("start_time")), _when(inc.get("end_time"))
    # App and Env say what the host is for; cloud and agent labels (stack ids, cost centers) would bury them
    labels = ", ".join(sorted({n for n in (_s(x.get("name"), 128) for x in inc.get("labels") or [] if isinstance(x, dict)
                                           and str(x.get("key") or "") in _KEEP_LABELS) if n}))[:600]
    lines = [f"{a} connected to {b}." if a and b else None,
             f"Policy rule: {', '.join(rules)}." if rules else None,
             f"Guardicore's reputation data lists the address as: {', '.join(rep)}." if rep else None,
             f"Tags: {', '.join(tags)}." if tags else None,
             f"Labels: {labels}." if labels else None,
             (f"Started {start[:16].replace('T', ' ')} UTC" + (f", ended {end[:16].replace('T', ' ')} UTC." if inc.get("ended") and end
                                                              else ", still going." if inc.get("ended") is False else "."))
             if start else None,
             f"Guardicore {kind} incident {_s(inc.get('id'), 64) or ''}, severity {inc.get('severity')}.".replace("  ", " ")]
    names = [n for n in ((_side(x).get("name") or _side(x).get("ip")) for x in inc.get("affected_assets") or []) if n]
    return {
        "source": "guardicore", "id": _s(inc.get("id"), 64), "severity": inc.get("severity", ""), "type": kind,
        "title": title[:200], "description": " ".join(x for x in lines if x)[:2000], "technique": technique,
        "hostname": host, "source_asset": src.get("name") or src.get("ip"), "destination_asset": dst.get("name") or dst.get("ip"), "detected_at": start, "ended_at": end,
        "policy_rules": rules[:20], "reputation": rep[:20], "tags": tags[:30],
        "affected_assets": names[:50],
    }
