"""The Cyber Threats list: every cached alert minus empty ones, marked accepted (allow list) and suppressed (team-wide, by
hand or by a suppress entry), shown at the severity a severity entry sets,
filtered and sorted, rolled up (api/core/threat_group.py), ranked (api/core/threat_triage.py) and split into the
three views: Needs attention, All alerts and Suppressed."""
from __future__ import annotations

from sqlalchemy import select

VIEWS = ("attention", "all", "suppressed")


async def suppressed(db) -> dict:
    """Alert key -> who suppressed it, when and why."""
    from api.models.alert_suppress import AlertSuppress
    rows = (await db.execute(select(AlertSuppress))).scalars()
    return {r.alert_key: {"by": r.created_by, "at": r.created_at.isoformat() if r.created_at else None, "reason": r.reason}
            for r in rows}


def by_rule(r) -> dict | None:
    """A suppress entry (api/core/alert_allow.py) hides every alert it matches, as one suppressed by hand would be."""
    if r is None or getattr(r, "action", None) != "suppress":
        return None
    return {"by": r.created_by, "at": r.created_at.isoformat() if r.created_at else None, "reason": r.reason,
            "rule": str(r.id)}


async def closed(db) -> dict:
    """Alert key -> who closed it in CTEM, when, as what and why; an EDR close still on its way counts at once."""
    from api.models.alert_action import AlertAction
    from api.models.alert_suppress import AlertClose
    rows = (await db.execute(select(AlertClose))).scalars()
    out = {r.alert_key: {"by": r.created_by, "at": r.created_at.isoformat() if r.created_at else None,
                         "classification": r.classification, "reason": r.reason} for r in rows}
    waiting = (await db.execute(select(AlertAction).where(AlertAction.state.in_(("queued", "sent")))
                                .order_by(AlertAction.created_at))).scalars()
    last = {}
    for a in waiting:   # the newest pending change wins: close then reopen leaves it open
        if (a.params or {}).get("status"):
            last[a.alert_key] = a
    for key, a in last.items():
        if a.params["status"] == "closed" and key not in out:
            out[key] = {"by": a.requested_by_name, "at": a.created_at.isoformat() if a.created_at else None,
                        "classification": a.params.get("classification"), "reason": None, "pending": True}
    return out


def mark(alerts: list[dict], shut: dict) -> None:
    for a in alerts:
        a["closed"] = shut.get(a["id"])
        if a["closed"]:
            a["status"] = "closed"


async def build(db, *, view: str = "attention", q: str | None = None, source: str | None = None, severity: str | None = None,
                status: str | None = None, sort: str = "severity", order: str = "desc", accepted: str = "show",
                group: bool | str = True, same: str | None = None, hide: set | None = None, hidden: str = "hide") -> dict:
    """group: True or "host" rolls up repeats on one host and day, "detection" one detection on every host, False none."""
    from api.core import threat_group as tg
    from api.core import threat_triage as tt
    from api.core.alert_allow import accepted as allow_list
    from api.core.threat_view import SORTS, matches, sort_key
    from api.routes.threat import _alerts

    by = "host" if group is True else group if group in tg.MODES else None
    alerts = [a for a in await _alerts(db) if not tg.empty(a)]
    every = list(alerts)   # the ranking's context: what else happened on each host, whatever the filters
    hide = hide or set()
    for a in alerts:
        a["hidden"] = a["id"] in hide
    hidden_count = sum(a["hidden"] for a in alerts)
    if hidden != "show":   # a person's own hidden list (the API's older per-person hide)
        alerts = [a for a in alerts if a["hidden"] == (hidden == "only")]
    from api.core.alert_allow import active, apply_severity, rerated
    rules = await active(db)
    ok = await allow_list(db, alerts, rules)
    apply_severity(alerts, await rerated(db, alerts, rules))
    off = await suppressed(db)
    mark(alerts, await closed(db))
    from api.core import authorized_scanners as scan
    scanners = await scan.load(db)
    for a in alerts:
        a["accepted"] = a["id"] in ok
        a["suppressed"] = off.get(a["id"]) or by_rule(ok.get(a["id"])) or (scan.hides(a, scanners) if scanners else None)
    if accepted != "show":
        alerts = [a for a in alerts if a["accepted"] == (accepted == "only")]
    sources = sorted({(a["source"], a["source_code"]) for a in alerts if a["source"]}, key=lambda s: s[1])
    statuses = sorted({a["status"] for a in alerts if a["status"]})
    if source:
        s = source.strip().lower()
        alerts = [a for a in alerts if s in ((a["source"] or ""), a["source_code"].lower())]
    if severity:
        alerts = [a for a in alerts if (a["severity"] or "") == severity.strip().lower()]
    if status:
        alerts = [a for a in alerts if (a["status"] or "") == status.strip().lower()]
    if q and q.strip():
        alerts = [a for a in alerts if matches(a, q.strip())]
    alerts.sort(key=sort_key(sort if sort in SORTS else "severity"), reverse=order == "desc")

    off_rows = [a for a in alerts if a["suppressed"]]
    live = [a for a in alerts if not a["suppressed"]]
    pick = off_rows if view == "suppressed" else live
    if same:
        rows = tg.members(pick, same, by or "host")
        for r in rows:
            r.update(group_count=1, group_ids=[r["id"]], group_first=r.get("detected_at"), group_last=r.get("detected_at"))
    else:
        rows = tg.group(pick, by) if by else [{**a, "group_count": 1, "group_ids": [a["id"]], "group_first": a.get("detected_at"),
                                              "group_last": a.get("detected_at")} for a in pick]
    all_rows = rows if view != "suppressed" else None
    await tt.rank(db, rows, every)
    attention = [r for r in rows if tt.needs_attention(r)] if view != "suppressed" else []
    if view == "attention" and not same:
        rows = attention
        if sort == "severity":   # the default sort ranks by need, then the newest
            rows.sort(key=lambda r: (r["triage"]["score"], r.get("group_last") or r.get("detected_at") or ""), reverse=order == "desc")
    counts = {"attention": len(attention), "all": len(all_rows) if all_rows is not None else None,
              "suppressed": len(tg.group(off_rows, by) if by else off_rows)}
    return {"rows": rows, "hidden_count": hidden_count, "counts": counts,
            "sources": [{"source": s, "code": c} for s, c in sources], "statuses": statuses}
