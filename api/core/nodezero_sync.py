"""NodeZero (External IP Addresses > Edit settings; only while the Horizon3 integration is on): shared helpers, the
timers, and CTEM's own asset groups, one per source, kept equal to that source's current public addresses. The
cleanup of stale addresses across all of NodeZero is api/core/nodezero_cleanup.py. Every write is one of the pinned
ones in api/integrations/horizon3.py, and every run is audited."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.models.settings import AppSetting, AuditLog

log = logging.getLogger(__name__)

KEY = "nodezero_sync"
LAST = "nodezero_sync_last"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
GROUPS_Q = ("query q($page_input: PageInput) { asset_groups_page(page_input: $page_input) "
            "{ asset_groups { uuid name op_series_uuid op_template { uuid schedule_op_form { op_param_max_scope } } } } }")
# NodeZero now keeps a group made through the API (CTEM's own) as an inventory scope, which the older asset group list
# never shows: both are read, so CTEM finds its groups instead of trying to make them again (NodeZero refuses a
# second scope of the same name). Field names confirmed against the live API's own definitions (graphql_def).
SCOPES_Q = ("query q($page_input: PageInput!) { inventory_op_scopes_page(page_input: $page_input) "
            "{ uuid name domain_count ip_count last_ead_scheduled_at ead_schedule { cron_expression is_disabled } "
            "op_template { uuid schedule_op_form { op_param_max_scope } } } }")
# A scope's addresses are its own list, which its scan template's scope string doesn't track (user, 2026-12-16: CTEM's
# table matched itself while NodeZero's lists hadn't changed since the groups were made). Read page by page, every
# scope on the listing page at once.
CIDRS_Q = ("query q($page_input: PageInput!, $cidr_page: PageInput) { inventory_op_scopes_page(page_input: $page_input) "
           "{ uuid scope_cidrs_page(page_input: $cidr_page) { inventory_cidrs { cidr } } } }")
MAX_CIDR_PAGES = 100   # 10,000 addresses a scope
# NodeZero refuses a nested read whose page sizes multiply past 500 ("summation of all page_size limited to 500"):
# 4 scopes a page with 100 addresses each stays at 400
HELD_SCOPES, HELD_CIDRS = 4, 100


EVERY = (0, 6, 12, 24)   # hours between automatic runs; 0 = only when an admin runs it


class SyncError(Exception):
    pass


def schedule(s: dict) -> dict:
    """{every, hour}: off, or every 6, 12 or 24 hours from the given UTC hour. Old settings' daily flag means every 24 at 05:00."""
    every = s.get("every")
    if every not in EVERY:
        every = 24 if s.get("daily") else 0
    hour = s.get("hour")
    return {"every": every, "hour": hour if isinstance(hour, int) and 0 <= hour <= 23 else 5}


def due(sched: dict, hour: int) -> bool:
    return sched["every"] > 0 and hour % sched["every"] == sched["hour"] % sched["every"]


# ── settings ──────────────────────────────────────────────────────────────────
async def _get(db: AsyncSession, key: str) -> dict:
    row = (await db.execute(select(AppSetting).where(AppSetting.key == key))).scalar_one_or_none()
    try:
        return json.loads(row.value) if row and row.value else {}
    except ValueError:
        return {}


async def _put(db: AsyncSession, key: str, value: dict) -> None:
    row = (await db.execute(select(AppSetting).where(AppSetting.key == key))).scalar_one_or_none()
    if row is None:
        db.add(AppSetting(key=key, value=json.dumps(value), is_sensitive=True))
    else:
        row.value = json.dumps(value)


async def _integration(db: AsyncSession):
    from api.models.integration import IntegrationConfig, Vendor
    return (await db.execute(select(IntegrationConfig).where(IntegrationConfig.vendor == Vendor.horizon3,
                                                             IntegrationConfig.is_enabled.is_(True)))).scalars().first()


async def available(db: AsyncSession) -> bool:
    return await _integration(db) is not None


async def _connector(db: AsyncSession):
    from api.integrations.horizon3 import Horizon3Connector
    cfg = await _integration(db)
    if cfg is None:
        raise SyncError("Turn on the Horizon3 integration first")
    return Horizon3Connector(cfg.config)


def _why(e: Exception) -> str:
    """A refusal by NodeZero says what to fix; anything else stays generic (details go to the log only)."""
    text = str(e)
    if "not authorized" in text.lower() or "[403]" in text:
        return "NodeZero refused: the Horizon3 API key isn't allowed to make this change (use a key whose user may manage assets and asset groups)"
    status = getattr(getattr(e, "response", None), "status_code", None)
    if type(e).__name__.endswith("TimeoutException") or status in (502, 503, 504) or "unexpected error" in text.lower():
        return "NodeZero was too slow to answer, even when asked again; the next sync tries again"
    return "NodeZero didn't answer as expected"


# ── reading NodeZero ──────────────────────────────────────────────────────────
def entries(scope: str | None) -> list[str]:
    return [t for t in re.split(r"[,\s]+", scope or "") if t]


def canon(e: str) -> str:
    """One address or range the way CTEM and NodeZero compare it: 192.0.2.1 (never /32), 198.51.100.0/24."""
    n = _net(e)
    return e if n is None else (str(n.network_address) if n.num_addresses == 1 else str(n))


async def _held(conn, client, scopes: int) -> dict[str, list[str]]:
    """Each scope's own address list, by scope uuid (scopes: how many the scope list returned)."""
    out: dict[str, list[str]] = {}
    for page in range(1, -(-scopes // HELD_SCOPES) + 1):
        for i in range(1, MAX_CIDR_PAGES + 1):
            got = (await conn._gql(client, CIDRS_Q, {"page_input": {"page_num": page, "page_size": HELD_SCOPES},
                                                     "cidr_page": {"page_num": i, "page_size": HELD_CIDRS}})).get("inventory_op_scopes_page") or []
            more = False
            for r in got:
                cs = ((r or {}).get("scope_cidrs_page") or {}).get("inventory_cidrs") or []
                out.setdefault(str(r.get("uuid")), []).extend(canon(str(x.get("cidr"))) for x in cs if x.get("cidr"))
                more = more or len(cs) >= HELD_CIDRS
            if not more:
                break
    return out


async def _all(conn, client, older: bool = True) -> dict[str, dict]:
    """Every asset group by uuid, with its scan template and addresses (the single-group lookup is deprecated in
    NodeZero's API and returns nothing for some groups).

    A scope (what NodeZero shows today) carries its own address list, read from the scope itself; a group only the
    older list returns carries its scan template's scope string. Where both name the same template, the scope wins.

    older=False reads only the groups NodeZero shows today (its inventory scopes), read live on every call: the older
    asset group list still returns groups the portal no longer shows, so the cleanup's checkboxes leave it out. A
    refused scope list then raises instead of showing nothing."""
    rows: list[tuple[dict, str]] = []
    held: dict[str, list[str]] = {}
    try:
        for page in range(1, 11):
            got = (await conn._gql(client, SCOPES_Q, {"page_input": {"page_num": page, "page_size": 100}})).get("inventory_op_scopes_page") or []
            rows += [(g, "scope") for g in got]
            if len(got) < 100:
                break
        if rows:
            held = await _held(conn, client, len(rows))
    except ValueError as e:   # an account or key without scopes: the asset groups alone
        if not older:
            raise
        rows = []
        log.info("NodeZero inventory scopes not read: %s", str(e)[:160])
    if older:
        data = await conn._gql(client, GROUPS_Q, {"page_input": {"page_num": 1, "page_size": 100}})
        rows += [(g, "group") for g in (data.get("asset_groups_page") or {}).get("asset_groups") or []]
    out, templates = {}, set()
    for g, kind in rows:
        tpl = (g or {}).get("op_template") or {}
        if not (_UUID.match(str(g.get("uuid") or "")) and _UUID.match(str(tpl.get("uuid") or ""))) or tpl["uuid"] in templates:
            continue   # one entry per scan template: a group and its scope are the same thing
        templates.add(tpl["uuid"])
        item = {"uuid": g["uuid"], "name": str(g.get("name") or "")[:120], "template": tpl["uuid"], "kind": kind}
        if kind == "scope":
            sched = g.get("ead_schedule") or {}
            item.update(scope=list(dict.fromkeys(held.get(g["uuid"], []))), domains=int(g.get("domain_count") or 0),
                        found=g.get("ip_count"), last_discovery=g.get("last_ead_scheduled_at"),
                        discovery=None if not sched or sched.get("is_disabled") else str(sched.get("cron_expression") or "") or None)
        else:
            item["scope"] = entries((tpl.get("schedule_op_form") or {}).get("op_param_max_scope"))
        out[g["uuid"]] = item
    return out


async def put_scope(conn, client, g: dict, scope: list[str]) -> None:
    """Set a group's addresses where NodeZero keeps them: a scope's own list, else an older group's scan template.
    A scope that also holds domains is left alone (its address list alone isn't all of it)."""
    if g.get("kind") == "scope":
        if g.get("domains"):
            raise SyncError(f"{g['name']} also holds domains; change its addresses in NodeZero")
        await conn.update_scope(client, g["uuid"], ", ".join(scope))
    else:
        await conn.write_scope(client, g["template"], ", ".join(scope))


async def _group(conn, client, uuid: str) -> dict:
    g = (await _all(conn, client)).get(uuid)
    if g is None:
        raise SyncError("NodeZero doesn't list that asset group any more")
    return g


# ── deciding ──────────────────────────────────────────────────────────────────
def _net(v: str):
    try:
        return ipaddress.ip_network(str(v).strip(), strict=False)
    except ValueError:
        return None


def _within(n, nets: list) -> bool:
    return any(n.version == m.version and n.subnet_of(m) for m in nets)


def classify(scope: list[str], current: list[str], history: list[dict]) -> dict:
    """Each scope entry: current (in or inside one of ours now), stale (was ours, isn't now), or unknown."""
    cur = [n for n in (_net(a) for a in current) if n is not None]
    hist = [(n, h) for n, h in ((_net(h["ip"]), h) for h in history) if n is not None]
    out = {"current": [], "stale": [], "unknown": []}
    for e in scope:
        n = _net(e)
        if n is None:
            out["unknown"].append({"entry": e, "why": "not an address or range"})
        elif _within(n, cur):
            out["current"].append({"entry": e})
        else:
            h = next((h for m, h in hist if n.version == m.version and n.subnet_of(m)), None)
            if h is not None:
                out["stale"].append({"entry": e, "was": h.get("name") or h.get("source"), "source": h.get("source"),
                                     "last_seen": h.get("last_seen")})
            else:
                out["unknown"].append({"entry": e, "why": "never one of ours in CTEM"})
    return out


async def _state(db: AsyncSession) -> tuple[list[str], list[dict]]:
    from api.core import attack_surface as surf
    from api.core import surface_history
    current = [i["address"] for i in await surf.build(db) if i.get("ours") and i.get("address")]
    history = [{"ip": r.ip, "name": r.name, "source": r.source, "last_seen": r.last_seen.isoformat() if r.last_seen else None}
               for r in await surface_history.seen(db)]
    return current, history


async def scheduled(db: AsyncSession, hour: int) -> None:
    """Called hourly: runs each sync whose timer is due this hour. Failures are logged and kept for the page, never raised."""
    if not await available(db):
        return
    m = await managed_settings(db)
    if m["enabled"] and m["sources"] and due(m, hour):
        try:
            await managed_sync(db, "open-ctem (timer)", daily=True)
        except Exception as e:
            log.warning("NodeZero group sync skipped: %s", type(e).__name__)
        await db.commit()
    from api.core import nodezero_cleanup
    s = await nodezero_cleanup.settings(db)
    if s["enabled"] and due(s, hour):
        try:
            await nodezero_cleanup.apply(db, "open-ctem (timer)", timed=True)
        except Exception as e:   # one bad run must not stop the hourly history job
            log.warning("NodeZero scope sync skipped: %s", type(e).__name__)
            msg = str(e)[:200] if isinstance(e, SyncError) else _why(e)
            await _put(db, LAST, {"at": datetime.now(timezone.utc).isoformat(), "daily": True, "error": msg})
        await db.commit()


async def last(db: AsyncSession) -> dict:
    return await _get(db, LAST)


# ── CTEM's own groups, one per source ─────────────────────────────────────────
# CTEM creates and owns these, by their fixed names: each one's scope is kept equal to that source's current addresses
# (new ones added, ones no longer ours removed), and the addresses NodeZero finds in it are authorized when its rules
# allow. A source with no current addresses (its integration down, say) leaves its group as it is, never emptied.
SOURCES = {"fortigate": "CTEM - FortiGate WANs", "cloud": "CTEM - Cloud", "range": "CTEM - Public ranges", "office": "CTEM - Offices",
           "site": "CTEM - Web sites"}
MANAGED = "nodezero_managed"
LAST_MANAGED = "nodezero_managed_last"
WIDEST = {4: 16, 6: 48}   # NodeZero takes ranges up to /16
# Demo installs only (DEMO_DOC_RANGES_PUBLIC=true in the demo's compose override): an invented company's addresses sit
# in the documentation ranges, which belong to no one, so its NodeZero groups can show without any real host being named.
# Off everywhere else; nothing outside these groups (the outside check, registry lookups) treats them as public.
DOC_RANGES = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))


def _doc_ok(n) -> bool:
    return (os.getenv("DEMO_DOC_RANGES_PUBLIC", "").strip().lower() in ("1", "true", "yes")
            and any(n.version == d.version and n.subnet_of(d) for d in DOC_RANGES))


def _hour(v) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 23 else None


async def managed_settings(db: AsyncSession) -> dict:
    s = await _get(db, MANAGED)
    return {"enabled": bool(s.get("enabled")), "sources": [x for x in s.get("sources") or [] if x in SOURCES], **schedule(s),
            "discovery_hour": _hour(s.get("discovery_hour")),
            "groups": {k: v for k, v in (s.get("groups") or {}).items() if k in SOURCES and _UUID.match(str(v))}}


async def save_managed(db: AsyncSession, enabled: bool, sources: list[str], every: int = 0, hour: int = 5,
                       discovery_hour: int | None = None) -> None:
    """discovery_hour: NodeZero discovers each of CTEM's groups daily at that hour (UTC); None leaves its schedule as it is."""
    cur = await managed_settings(db)
    await _put(db, MANAGED, {"enabled": enabled, "sources": [x for x in SOURCES if x in set(sources)],
                             **schedule({"every": every if enabled else 0, "hour": hour}), "discovery_hour": _hour(discovery_hour),
                             "groups": cur["groups"]})


async def _wanted(db: AsyncSession) -> tuple[dict[str, list[str]], dict]:
    """Each source's current addresses, as NodeZero takes them, and how CTEM's external IP rows come down to them."""
    from api.core import attack_surface as surf
    out: dict[str, list[str]] = {k: [] for k in SOURCES}
    why = {"rows": 0, "no_address": 0, "not_public": 0, "too_wide": 0, "other_source": 0, "cdn": 0}
    sent = 0
    for i in await surf.build(db):
        if not i.get("ours"):
            continue
        why["rows"] += 1
        if not i.get("address"):
            why["no_address"] += 1
            continue
        if i.get("source") not in SOURCES:
            why["other_source"] += 1
            continue
        if i.get("source") == "site" and i.get("cdn"):   # a CDN edge serves other customers too: NodeZero tests the sites by name
            why["cdn"] += 1
            continue
        n = _net(i["address"])
        if n is None or not (n.is_global or _doc_ok(n)):
            why["not_public"] += 1
            continue
        if n.prefixlen < WIDEST[n.version]:
            why["too_wide"] += 1
            continue
        out[i["source"]].append(str(n.network_address) if n.num_addresses == 1 else str(n))
        sent += 1
    out = {k: sorted(set(v), key=lambda x: (_net(x).version, _net(x))) for k, v in out.items()}
    why["addresses"] = sum(len(v) for v in out.values())
    why["shared"] = sent - why["addresses"]   # rows that share an address with another row (an HA pair's link, say)
    return out, why


async def wanted(db: AsyncSession) -> dict[str, list[str]]:
    """Each source's current addresses, as NodeZero takes them: one per address or range, ranges up to /16."""
    return (await _wanted(db))[0]


def _find(s: dict, src: str, listed: dict) -> str | None:
    """The source's group: the one CTEM made while NodeZero still lists it, else one listed under its name."""
    uuid = s["groups"].get(src)
    if uuid in listed:
        return uuid
    s["groups"].pop(src, None)
    return next((u for u, g in listed.items() if g["name"] == SOURCES[src]), None)


def _cron(hour: int | None) -> str | None:
    return None if hour is None else f"0 {hour} * * *"


def _compare(g: dict | None, w: list[str]) -> dict:
    now = [canon(a) for a in (g or {}).get("scope") or []]
    return {"in_group": len(now), "add": [a for a in w if a not in set(now)], "remove": [a for a in now if a not in set(w)]}


async def managed_plan(db: AsyncSession) -> dict:
    """What a sync of CTEM's groups would change, changing nothing: each group against what NodeZero itself holds,
    and how CTEM's external IP rows come down to the addresses sent."""
    from api.core.ssrf import safe_client
    s = await managed_settings(db)
    want, why = await _wanted(db)
    conn = await _connector(db)
    out = []
    async with safe_client(timeout=120) as c:
        listed = await _all(conn, c)
    for src in s["sources"]:
        name = SOURCES[src]
        uuid = _find(s, src, listed)
        g = listed.get(uuid) if uuid else None
        w = want[src]
        out.append({"source": src, "group": name, "exists": bool(uuid), "current": len(w), **_compare(g, w),
                    "found": (g or {}).get("found"), "discovery": (g or {}).get("discovery"), "last_discovery": (g or {}).get("last_discovery"),
                    "skip": "no current addresses from this source; the group is left as it is" if not w else None})
    picked = [g for g in out if not g["skip"]]
    check = {**why, "picked": sum(g["current"] for g in picked), "held": sum(g["in_group"] - len(g["remove"]) for g in picked),
             "missing": sum(len(g["add"]) for g in picked), "extra": sum(len(g["remove"]) for g in picked),
             "unpicked": [SOURCES[k] for k in SOURCES if k not in s["sources"] and want.get(k)],
             "discovery_hour": s["discovery_hour"]}
    return {"groups": out, "check": check}


async def managed_sync(db: AsyncSession, by: str, user_id: str | None = None, daily: bool = False) -> dict:
    from api.core.ssrf import safe_client
    s = await managed_settings(db)
    if not s["enabled"] or not s["sources"]:
        raise SyncError("Turn on CTEM's NodeZero groups and pick at least one source first")
    want = await wanted(db)
    conn = await _connector(db)
    results = []
    async with safe_client(timeout=300) as c:
        listed = await _all(conn, c)
        for src in s["sources"]:
            name, w = SOURCES[src], want[src]
            r = {"source": src, "group": name, "added": 0, "removed": 0}
            try:
                if not w:
                    r["note"] = "no current addresses from this source; left as it is"
                    results.append(r)
                    continue
                uuid = _find(s, src, listed)
                if not uuid:
                    made = ((await conn.create_group(c, name, ", ".join(w))).get("create_asset_group") or {}).get("asset_group") or {}
                    if not _UUID.match(str(made.get("uuid") or "")):
                        raise SyncError("NodeZero didn't return the new group")
                    uuid = made["uuid"]
                    s["groups"][src] = uuid
                    r.update(created=True, added=len(w))
                else:
                    s["groups"][src] = uuid
                    g = listed[uuid]
                    now = [canon(a) for a in g["scope"]]
                    add = [a for a in w if a not in set(now)]
                    rem = [a for a in now if a not in set(w)]
                    if daily and now and len(rem) * 2 > len(now):
                        raise SyncError(f"would remove {len(rem)} of {len(now)}; review it with Preview")
                    if add or rem:
                        await put_scope(conn, c, g, w)
                    r.update(added=len(add), removed=len(rem))
            except SyncError as e:
                r["note"] = str(e)[:200]
            except Exception as e:   # one source failing doesn't stop the others
                log.warning("NodeZero group sync failed for %s: %s", src, type(e).__name__)
                r["note"] = _why(e)
            results.append(r)
        # Read every group back from NodeZero: a sync counts as done only when NodeZero holds exactly what was sent
        try:
            after = await _all(conn, c)
        except Exception as e:
            log.warning("NodeZero read-back failed: %s", type(e).__name__)
            after = None
        cron = _cron(s["discovery_hour"])
        for r in results:
            if after is None or r.get("note"):
                continue
            uuid = _find(s, r["source"], after)
            g = after.get(uuid) if uuid else None
            if uuid:
                s["groups"][r["source"]] = uuid
            cmp = _compare(g, want[r["source"]])
            r.update(verified=bool(g) and not cmp["add"] and not cmp["remove"], held=cmp["in_group"])
            if not r["verified"]:
                r["note"] = f"NodeZero holds {cmp['in_group']}: {len(cmp['add'])} of ours missing, {len(cmp['remove'])} not ours"
            if cron and g and g.get("kind") == "scope" and g.get("discovery") != cron:
                try:
                    await conn.schedule_discovery(c, g["uuid"], s["discovery_hour"])
                    r["discovery"] = cron
                except Exception as e:
                    log.warning("NodeZero discovery schedule failed for %s: %s", r["source"], type(e).__name__)
                    r["note"] = "discovery schedule not set: " + _why(e)
        authorized, auth_note = 0, None
        try:   # the addresses NodeZero has found in them so far, where its rules allow
            from api.core.nodezero_cleanup import authorize_current
            held: list[str] = []
            authorized = await authorize_current(conn, c, [a for src in s["sources"] for a in want[src]], held)
            from api.core.nodezero_seen import remember
            await remember(db, held)
        except Exception as e:   # said on the last-sync line and in the activity log, never a silent 0
            log.warning("NodeZero authorization failed: %s", type(e).__name__)
            auth_note = "authorizing stopped: " + _why(e)
    await _put(db, MANAGED, {**s, "groups": s["groups"]})
    out = {"at": datetime.now(timezone.utc).isoformat(), "by": by, "daily": daily, "groups": results, "authorized": authorized}
    if auth_note:
        out["authorize_note"] = auth_note
    await _put(db, LAST_MANAGED, out)
    detail = "; ".join(f"{x['group']}: +{x['added']} -{x['removed']}" + (" verified" if x.get("verified") else "")
                       + (f", discovery {x['discovery']}" if x.get("discovery") else "")
                       + (f" ({x['note']})" if x.get("note") else "") for x in results) + f"; {authorized} authorized"
    if auth_note:
        detail += f" ({auth_note})"
    db.add(AuditLog(actor_user_id=user_id, actor_username=by, action="attack_surface.nodezero_groups", resource_type="attack_surface",
                    resource_id="ctem-groups", detail=(detail + (" (timer)" if daily else ""))[:300]))
    return out


async def managed_last(db: AsyncSession) -> dict:
    return await _get(db, LAST_MANAGED)

