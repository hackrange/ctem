"""Needs attention on Cyber Threats: each rolled-up row gets a rank from what CTEM already knows (no AI), then a verdict
from an enabled Threat Curated Rule of kind triage (free), else a built-in one for routine activity (an installer
clearing restore points, a lone port scan: api/core/threat_expected.py), else a saved AI verdict for its pattern
(api/core/threat_triage_ai.py). Rows nothing settles stay unjudged, ranked by the signals alone."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from api.core.threat_group import pattern

WEIGHT = {"critical": 50, "high": 35, "medium": 15, "low": 5, "informational": 0}
ATTENTION = 35            # rank at which an unjudged row needs a person
RECENT_DAYS = 14          # Needs attention looks this far back
CLOSED = ("closed", "resolved", "dismissed", "false_positive")
AI_KEY = "alert_triage_ai"
AI_DAYS = 14              # a saved AI verdict is reused this long, then the pattern may be judged again


def pkey(row: dict) -> str:
    """What the AI judged: the tool, the pattern and the severity (never the host)."""
    return hashlib.sha256(f"{row.get('source')}|{pattern(row).lower()}|{row.get('severity')}".encode()).hexdigest()[:24]


async def load_ai(db) -> dict:
    from api.models.settings import AppSetting
    row = (await db.execute(select(AppSetting).where(AppSetting.key == AI_KEY))).scalar_one_or_none()
    try:
        saved = json.loads(row.value) if row and row.value else {}
    except ValueError:
        return {}
    cut = (datetime.now(timezone.utc) - timedelta(days=AI_DAYS)).isoformat()
    return {k: v for k, v in saved.items() if isinstance(v, dict) and str(v.get("at") or "") >= cut} if isinstance(saved, dict) else {}


async def triage_rules(db) -> list:
    from api.models.threat_rule import ThreatRule
    return list((await db.execute(select(ThreatRule).where(ThreatRule.enabled.is_(True), ThreatRule.kind == "triage"))).scalars())


def matches(match: dict, row: dict, exposed) -> bool:
    if (row.get("source") or "") != match.get("source") or pattern(row).lower() != str(match.get("pattern") or "").lower():
        return False
    if match.get("severity_any") and (row.get("severity") or "") not in match["severity_any"]:
        return False
    if "internet_facing" in match and exposed is not match["internet_facing"]:
        return False   # unknown exposure never satisfies an exposure condition
    return True


async def exposure(db, rows: list[dict]) -> dict:
    """Host key -> internet-facing (True or False) for the CTEM devices behind these rows."""
    from api.core.device_match import host_key
    from api.models.device import Device
    keys = {host_key(r.get("hostname")) for r in rows if r.get("hostname")} - {None}
    if not keys:
        return {}
    got = await db.execute(select(Device.host_key, Device.is_internet_exposed).where(Device.host_key.in_(list(keys))))
    return {k: bool(v) for k, v in got.all()}


def context(alerts: list[dict]) -> dict:
    """Across every alert: the tools alerting on each host each day, and the hosts each pattern hit each day."""
    tools, spread = {}, {}
    for a in alerts:
        host, day = (a.get("hostname") or "").strip().lower(), (a.get("detected_at") or "")[:10]
        if host and day:
            tools.setdefault((host, day), set()).add(a.get("source") or "")
            p = pattern(a).lower()
            if p:
                spread.setdefault((a.get("source"), p, day), set()).add(host)
    return {"tools": tools, "spread": spread}


async def rank(db, rows: list[dict], alerts: list[dict]) -> None:
    """Sets row["triage"] on each row: {score, signals, verdict, by, reason, rule_id, rule_name}."""
    from api.core.device_match import host_key
    ctx, ai, exposed = context(alerts), await load_ai(db), await exposure(db, rows)
    by_pattern = {}
    for x in await triage_rules(db):   # one look-up per row, not one regex run per rule
        by_pattern.setdefault((x.match.get("source"), str(x.match.get("pattern") or "").lower()), []).append(x)
    from api.core import authorized_scanners as scan
    from api.core import threat_expected as te
    scanners = await scan.load(db)
    members = {i for r in rows for i in (r.get("group_ids") or [r["id"]])}
    installs = await te.judgements(db, [a for a in alerts if a["id"] in members], alerts)   # every alert a row stands for
    on_host, by_id = {}, {a["id"]: a for a in alerts}
    for a in alerts:
        on_host.setdefault(((a.get("hostname") or "").strip().lower(), (a.get("detected_at") or "")[:10]), []).append(a)
    for r in rows:
        host, day = (r.get("hostname") or "").strip().lower(), (r.get("detected_at") or "")[:10]
        ext = exposed.get(host_key(r.get("hostname"))) if r.get("hostname") else None
        score, signals = WEIGHT.get(r.get("severity") or "", 0), []
        others = sorted(t for t in ctx["tools"].get((host, day), set()) if t and t != r.get("source"))
        if others:
            score += 20
            signals.append(f"Also alerted by {', '.join(others)} on this host that day")
        hosts = len(ctx["spread"].get((r.get("source"), pattern(r).lower(), day), ()))
        if hosts >= 3:
            score += 10
            signals.append(f"Same detection on {hosts} hosts that day")
        if ext:
            score += 10
            signals.append("Internet-facing host")
        t = {"score": score, "signals": signals, "verdict": None, "by": None, "reason": None, "internet_facing": ext}
        rule = next((x for x in by_pattern.get((r.get("source"), pattern(r).lower()), ()) if matches(x.match or {}, r, ext)), None)
        mine = set(r.get("group_ids") or [r["id"]])
        expected, j = None, None
        js = [installs.get(i) for i in mine]
        j = next((x for x in js if x and x.get("shape") and not x["expected"]), None) or next((x for x in js if x and x.get("shape")), None)
        if j is not None and not all(x and x.get("expected") for x in js):
            j = {**j, "expected": False}   # one alert in the row that isn't proven keeps the whole row in front of a person
        if j is not None:
            if j["expected"]:
                expected = j["reason"]
            else:   # looks like an install but isn't proven: say what's missing or wrong, and keep it in front of a person
                signals.append(f"Looks like an install, but: {'; '.join(j['concerns'])}" if j["concerns"] else
                               "Looks like an install, but not confirmed: it needs Falcon rating the file common and "
                               "update downloads or a patch that day" + (f" (has: {j['proofs'][0]})" if j["proofs"] else ""))
            expected = expected if rule is None else None
        elif rule is None and te.is_scan(r) and host:   # every alert the row stands for must be a lone scan of this host
            others = [a for a in on_host.get((host, day), []) if a["id"] not in mine]
            each = [te.lone_scan(by_id[i], others) if i in by_id else None for i in mine]
            expected = each[0] if each and all(each) else None
        if expected is None and rule is None and scanners:   # an authorized scanner: every alert in the row must be its scanning
            vs = [scan.verdict(by_id.get(i, r), scanners) for i in mine]
            if vs and all(v[0] for v in vs):
                expected = vs[0][0]
            elif (note := next((v[1] for v in vs if v[1]), None) or next((v[0] for v in vs if v[0]), None)):
                signals.append(note if note.startswith("From your") else f"Partly from your authorized scanner: {note}")
        if rule is not None:
            t.update(verdict=rule.match["verdict"], by="rule", reason=rule.match["reason"], rule_id=str(rule.id), rule_name=rule.name)
        elif expected:
            t.update(verdict="benign", by="expected", reason=expected)
        elif (saved := ai.get(pkey(r))) and saved.get("verdict") in ("escalate", "investigate", "benign"):
            t.update(verdict=saved["verdict"], by="ai", reason=str(saved.get("reason") or "")[:300])
        t["score"] += {"escalate": 40, "investigate": 10,
                       "benign": -40 if t["by"] in ("rule", "expected") else 0 if signals else -15}.get(t["verdict"], 0)
        r["triage"] = t


def needs_attention(row: dict, now: datetime | None = None) -> bool:
    t = row.get("triage") or {}
    if (row.get("status") or "") in CLOSED or row.get("accepted"):
        return False
    if t.get("by") == "expected" and (row.get("severity") or "") == "critical":
        pass   # a built-in check never takes a critical alert out of view; only a person's rule can
    elif t.get("verdict") == "benign" and (t.get("by") in ("rule", "expected") or ((row.get("severity") or "") not in ("critical", "high")
                                                                   and not t.get("signals"))):
        return False   # alert text can try to talk the AI into benign: only a rule a person turned on drops a serious or corroborated row
    cut = ((now or datetime.now(timezone.utc)) - timedelta(days=RECENT_DAYS)).isoformat()[:10]
    if (row.get("group_last") or row.get("detected_at") or "")[:10] < cut:
        return False
    return t.get("verdict") == "escalate" or t.get("score", 0) >= ATTENTION


async def trial(db, match: dict, days: int) -> dict:
    """What a triage rule would settle over the last days of alerts (Test on the rules page)."""
    from api.core.threat_group import empty
    from api.routes.threat import _alerts
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    rows = [a for a in await _alerts(db) if not empty(a) and (a.get("detected_at") or "") >= since]
    exposed = await exposure(db, rows) if "internet_facing" in match else {}
    from api.core.device_match import host_key
    hit = [a for a in rows if matches(match, a, exposed.get(host_key(a.get("hostname"))) if a.get("hostname") else None)]
    return {"supported": True, "days": days, "alerts": len(hit), "hosts": len({(a.get("hostname") or "").lower() for a in hit}),
            "would_fire": bool(hit), "titles": [], "verdict": match.get("verdict")}
