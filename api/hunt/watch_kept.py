"""Serious findings a person adds by hand: an analyst's own finding, with the evidence tables it cites, kept on the
dashboard's Serious findings and Threat Hunt > Watch through every hourly run until someone closes it (Close, as for
any Watch finding); two weeks after it is closed it is dropped. Each one goes through the same clean-up as the AI's
findings (api/hunt/ai.clean_write_up), so only hosts, people and addresses its own evidence rows hold are named.
There is no web route for adding one: an administrator adds it on the server, and the adding is in the Audit Log.
Adding one also raises it as a Cyber Threats alert, closed there on its own like any other alert.

  python -m api.hunt.watch_kept add finding.json --by <admin username>
  python -m api.hunt.watch_kept list
  python -m api.hunt.watch_kept drop <key> --by <admin username>

finding.json: {"issue": {title, severity, confidence, what_happened, why_it_matters, timeline, involved, attack,
what_to_do, lookups}, "lookups": [{title, why, source_label, columns, rows, spl?}, ...]}, the issue's lookup numbers
counting from 1 in its own lookups; optional "alert": {detected_at "YYYY-MM-DD HH:MM" UTC, tactic, tactic_id, src, dest, user} for the Cyber Threats alert
the same command raises (source open-ctem). Author: Tim Rice <tim.j.rice@hackrange.com>"""
from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

KEPT_KEY = "hunt_watch_kept"
MAX_KEPT = 20
MAX_LOOKUPS = 12
MAX_ROWS = 500
DROP_AFTER = timedelta(days=14)


def _lookup(lk: dict) -> dict:
    cols = [str(c)[:80] for c in (lk.get("columns") or [])][:40]
    rows = [{c: str(r.get(c, ""))[:2000] for c in cols} for r in (lk.get("rows") or [])[:MAX_ROWS] if isinstance(r, dict)]
    out = {"source": "splunk" if lk.get("spl") else "ctem", "kind": "kept", "title": str(lk.get("title") or "Evidence")[:160],
           "why": str(lk.get("why") or "")[:300], "source_label": str(lk.get("source_label") or "Evidence")[:40],
           "columns": cols, "rows": rows, "count": len(rows)}
    if lk.get("spl"):
        out["spl"] = str(lk["spl"])[:2000]
    return out


def shape(item: dict, now: str) -> dict:
    """One finding as kept: its evidence cleaned and capped, the write-up cleaned the way the AI's is."""
    from api.hunt.ai import clean_write_up
    from api.hunt.watch import _key
    lookups = [_lookup(lk) for lk in (item.get("lookups") or [])[:MAX_LOOKUPS] if isinstance(lk, dict)]
    issues = clean_write_up({"issues": [item.get("issue") or {}]}, len(lookups), lookups)["issues"]
    if not issues or not issues[0]["title"] or not lookups:
        raise ValueError("a kept finding needs a title and at least one evidence table")
    issue = issues[0]
    issue.pop("rule_draft", None)
    issue["what_happened"] = lines(issue["what_happened"])[:1500]
    issue.update(key=_key(issue), first_noticed=now, kept=True, added_by=str(item.get("added_by") or "")[:64])
    return {"issue": issue, "lookups": lookups}


_LABELS = r"(WHAT|WHEN|WHO|WHERE|HOW|OUTCOME|ALSO|WHY)"


def lines(text: str) -> str:
    """'WHAT: ... WHEN: ...' written in one run becomes one labeled line each (What:, When:, ...)."""
    t = re.sub(rf"\s+(?={_LABELS}: )", "\n", str(text or "").strip())
    return re.sub(rf"(?m)^{_LABELS}: ", lambda m: m.group(1).capitalize() + ": ", t)


def describe(i: dict, cap: int = 2000) -> str:
    """The alert's description: what happened one fact per line, why it matters, then one numbered step per line;
    the hosts, people and addresses only while they fit (the alert keeps 2000 characters)."""
    out = [lines(i["what_happened"])]
    if i.get("why_it_matters"):
        out += ["", "Why it matters: " + i["why_it_matters"]]
    if i.get("what_to_do"):
        out += ["", "Next steps:"] + [f"{n}. {x}" for n, x in enumerate(i["what_to_do"], 1)]
    out += ["", "Full evidence: Threat Hunt > Watch."]
    text = "\n".join(out)
    who = i.get("involved") or {}
    for label, f in (("Hosts", "hosts"), ("People", "users"), ("Addresses", "ips")):
        line = f"{label}: " + ", ".join(who.get(f) or [])
        if who.get(f) and len(text) + len(line) + 1 <= cap:
            text += "\n" + line
    return text[:cap]


def alert(k: dict, extra: dict | None) -> tuple[str, dict]:
    """The finding as a Cyber Threats alert (source open-ctem): the who, what, when, why and how in its description."""
    i, extra = k["issue"], extra if isinstance(extra, dict) else {}
    who = i.get("involved") or {}
    times = sorted(t["time"] for t in i.get("timeline") or [] if len(t.get("time") or "") == 16)
    when = str(extra.get("detected_at") or "")   # when the activity was seen; else the latest step, never the oldest
    when = when if re.match(r"^\d{4}-\d\d-\d\d \d\d:\d\d$", when) else (times[-1] if times else "")
    desc = describe(i)
    tech = (i.get("attack") or [{}])[0]
    key = f"threat_alert_ctem_{i['key']}"
    return key, {"source": "open-ctem", "id": key, "title": i["title"], "severity": i["severity"], "status": "new",
                 "detected_at": when.replace(" ", "T") + ":00Z" if when else i["first_noticed"],
                 "hostname": (who.get("hosts") or [None])[0], "description": desc,
                 "technique": tech.get("name"), "technique_id": tech.get("id"),
                 "tactic": str(extra.get("tactic") or "")[:128] or None, "tactic_id": str(extra.get("tactic_id") or "")[:8] or None,
                 "raw": {x: str(extra[x])[:253] for x in ("src", "dest", "user") if extra.get(x)}}


async def load(db) -> list[dict]:
    from api.models.settings import AppSetting
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEPT_KEY))).scalar_one_or_none()
    try:
        v = json.loads(row.value) if row and row.value else []
    except ValueError:
        return []
    return [x for x in v if isinstance(x, dict) and isinstance(x.get("issue"), dict)] if isinstance(v, list) else []


async def save(db, kept: list[dict]) -> None:
    from api.models.settings import AppSetting
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEPT_KEY))).scalar_one_or_none()
    row = row or AppSetting(key=KEPT_KEY, is_sensitive=False)
    row.value = json.dumps(kept[:MAX_KEPT])
    db.add(row)


def live(kept: list[dict], shut: dict, now: datetime | None = None) -> list[dict]:
    """The kept findings still worth showing: open, or closed less than two weeks ago."""
    now = now or datetime.now(timezone.utc)
    out = []
    for k in kept:
        c = shut.get(k["issue"].get("key"))
        try:
            at = datetime.fromisoformat(str((c or {}).get("at")))
            at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
        except ValueError:
            at = None
        if at is None or now - at < DROP_AFTER:
            out.append(k)
    return out


def merge(result: dict, kept: list[dict]) -> None:
    """Put the kept findings first in a Watch result, their evidence after its own, every lookup number moved along."""
    lookups = result.setdefault("lookups", [])
    mine = []
    for k in kept:
        base = len(lookups)
        lookups.extend(k["lookups"])
        issue = json.loads(json.dumps(k["issue"]))
        issue["lookups"] = [base + n for n in issue.get("lookups") or []]
        for step in issue.get("timeline") or []:
            step["lookup"] = base + step["lookup"] if step.get("lookup") else None
        mine.append(issue)
    result["issues"] = mine + [i for i in result.get("issues") or [] if i.get("key") not in {m["key"] for m in mine}]


async def into_watch(db) -> None:
    """Fold the kept findings into the stored Watch now, without waiting for the next hourly run."""
    from api.hunt import watch_actions as wa
    from api.hunt.watch import WATCH_KEY, load_watch
    from api.models.settings import AppSetting
    w = await load_watch(db) or {"ran_at": None, "note": "", "result": {"issues": [], "lookups": []}}
    result = w.setdefault("result", {})
    result["issues"] = [i for i in result.get("issues") or [] if not i.get("kept")]
    used = sorted({n for i in result["issues"] for n in i.get("lookups") or []})
    remap = {old: new for new, old in enumerate(used, 1)}
    result["lookups"] = [result.get("lookups", [])[n - 1] for n in used if n <= len(result.get("lookups", []))]
    for i in result["issues"]:
        i["lookups"] = [remap[n] for n in i.get("lookups") or [] if n in remap]
        for step in i.get("timeline") or []:
            step["lookup"] = remap.get(step.get("lookup"))
    merge(result, live(await load(db), await wa.closures(db)))
    row = (await db.execute(select(AppSetting).where(AppSetting.key == WATCH_KEY))).scalar_one_or_none()
    row = row or AppSetting(key=WATCH_KEY, is_sensitive=False)
    row.value = json.dumps(w)
    db.add(row)


async def _admin(db, username: str):
    """The administrator doing this: a real, active account with the admin role, or None."""
    from sqlalchemy.orm import selectinload
    from api.models.user import User
    u = (await db.execute(select(User).where(User.username == username).options(selectinload(User.roles)))).scalar_one_or_none()
    return u if u is not None and getattr(u, "is_active", True) and "admin" in (u.role_names or []) else None


async def _audit(db, who, action: str, key: str, detail: str) -> None:
    from api.models.settings import AuditLog
    db.add(AuditLog(actor_user_id=str(who.id), actor_username=who.username, action=action, resource_type="watch_finding",
                    resource_id=key, detail=detail[:500]))


async def _cli(argv: list[str]) -> int:
    from api.core import db as core_db
    p = argparse.ArgumentParser(prog="python -m api.hunt.watch_kept")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add")
    a.add_argument("file")
    a.add_argument("--by", required=True)
    sub.add_parser("list")
    d = sub.add_parser("drop")
    d.add_argument("key")
    d.add_argument("--by", required=True)
    args = p.parse_args(argv)
    core_db.init_db_worker()
    async with core_db.session_scope() as db:
        kept = await load(db)
        who = await _admin(db, args.by) if args.cmd != "list" else None
        if args.cmd != "list" and who is None:
            print("--by must name an active administrator account.", file=sys.stderr)
            return 1
        if args.cmd == "list":
            for k in kept:
                i = k["issue"]
                print(f"{i['key']}  {i['severity']:<8} {i['title']}  (added {i['first_noticed'][:16]} by {i.get('added_by') or '?'})")
            return 0
        if args.cmd == "add":
            with open(args.file, encoding="utf-8") as fh:
                item = {**json.load(fh), "added_by": who.username}
            k = shape(item, datetime.now(timezone.utc).isoformat())
            if any(x["issue"]["key"] == k["issue"]["key"] for x in kept):
                print("A kept finding with this title and these hosts is already there.", file=sys.stderr)
                return 1
            if len(kept) >= MAX_KEPT:
                print(f"At most {MAX_KEPT} kept findings: drop one first.", file=sys.stderr)
                return 1
            kept.append(k)
            await save(db, kept)
            from api.models.settings import AppSetting
            akey, payload = alert(k, item.get("alert"))
            db.add(AppSetting(key=akey, value=json.dumps(payload), is_sensitive=False))
            await _audit(db, who, "watch.finding.add", k["issue"]["key"],
                         f"Serious finding added by hand: {k['issue']['severity']}, {len(k['lookups'])} evidence tables")
            print(k["issue"]["key"])
        else:
            if not any(x["issue"]["key"] == args.key for x in kept):
                print("No kept finding has that key.", file=sys.stderr)
                return 1
            await save(db, [x for x in kept if x["issue"]["key"] != args.key])
            await _audit(db, who, "watch.finding.drop", args.key, "Serious finding added by hand was removed")
        await into_watch(db)
        await db.commit()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(_cli(sys.argv[1:])))
