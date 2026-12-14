"""NodeZero scope sync (External IP Addresses > Edit settings; only while the Horizon3 integration is on).

An admin picks ONE NodeZero asset group. CTEM compares its IP scope with our current public addresses
(api/core/attack_surface.py) and their history (api/core/surface_history.py):

  - current: still one of ours. If NodeZero hasn't authorized it and its own rules allow it, CTEM authorizes it.
  - stale: CTEM's history shows it was ours and it isn't now (it moved on). CTEM removes it from the group's scope.
  - unknown: CTEM never knew it. It stays, unless an admin ticks it in the preview to remove it.

CTEM never adds an address, never deauthorizes, and never touches domains, inventory, schedules, other settings or
other groups. The two writes it may send are pinned in api/integrations/horizon3.py (SCOPE_WRITE, a partial update of
the group's own op template's op_param_max_scope; AUTHORIZE_WRITE). It never sends an empty scope. A timed run removes
only stale addresses, and stops if that would remove more than half the group. Every run is audited."""
from __future__ import annotations

import ipaddress
import json
import logging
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
GROUP_Q = ("query q($uuid: String!) { asset_group(uuid: $uuid) "
           "{ uuid name op_series_uuid op_template { uuid schedule_op_form { op_param_max_scope } } } }")
IPS_Q = ("query q($uuid: String!, $page_input: PageInput) { asset_group(uuid: $uuid) { in_scope_host_tab_xops_page(page_input: $page_input) "
         "{ host_tab_xops { uuid ip is_authorized pentestable_rules { is_allowed } } } } }")
PAGE = 100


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


async def settings(db: AsyncSession) -> dict:
    s = await _get(db, KEY)
    return {"enabled": bool(s.get("enabled")), "group_uuid": s.get("group_uuid"), "group_name": s.get("group_name"), **schedule(s)}


async def save(db: AsyncSession, enabled: bool, group_uuid: str | None, group_name: str | None, every: int = 0, hour: int = 5) -> None:
    if group_uuid is not None and not _UUID.match(group_uuid):
        raise SyncError("Pick a NodeZero asset group")
    sched = schedule({"every": every if enabled else 0, "hour": hour})
    await _put(db, KEY, {"enabled": enabled, "group_uuid": group_uuid, "group_name": (group_name or "")[:120], **sched})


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
        return "NodeZero refused: the Horizon3 API key isn't allowed to change asset groups (use a key whose user may manage them)"
    return "NodeZero didn't answer as expected"


# ── reading NodeZero ──────────────────────────────────────────────────────────
def entries(scope: str | None) -> list[str]:
    return [t for t in re.split(r"[,\s]+", scope or "") if t]


async def groups(db: AsyncSession) -> list[dict]:
    from api.core.ssrf import safe_client
    conn = await _connector(db)
    async with safe_client(timeout=60) as c:
        data = await conn._gql(c, GROUPS_Q, {"page_input": {"page_num": 1, "page_size": 100}})
    out = []
    for g in (data.get("asset_groups_page") or {}).get("asset_groups") or []:
        if isinstance(g, dict) and _UUID.match(str(g.get("uuid") or "")):
            n = len(entries(((g.get("op_template") or {}).get("schedule_op_form") or {}).get("op_param_max_scope")))
            out.append({"uuid": g["uuid"], "name": str(g.get("name") or "")[:120], "ips": n})
    return sorted(out, key=lambda g: g["name"].lower())


async def _group(conn, client, uuid: str) -> dict:
    g = (await conn._gql(client, GROUP_Q, {"uuid": uuid})).get("asset_group")
    tpl = (g or {}).get("op_template") or {}
    if not g or not _UUID.match(str(tpl.get("uuid") or "")):
        raise SyncError("NodeZero didn't return that asset group or its scan template")
    return {"uuid": g["uuid"], "name": str(g.get("name") or "")[:120], "series": str(g.get("op_series_uuid") or ""),
            "template": tpl["uuid"], "scope": entries((tpl.get("schedule_op_form") or {}).get("op_param_max_scope"))}


async def _ips(conn, client, uuid: str) -> list[dict]:
    out = []
    for page in range(1, 51):
        data = await conn._gql(client, IPS_Q, {"uuid": uuid, "page_input": {"page_num": page, "page_size": PAGE}})
        rows = (((data.get("asset_group") or {}).get("in_scope_host_tab_xops_page") or {}).get("host_tab_xops")) or []
        out.extend(r for r in rows if isinstance(r, dict))
        if len(rows) < PAGE:
            break
    return out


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


async def preview(db: AsyncSession, uuid: str) -> dict:
    from api.core.ssrf import safe_client
    if not _UUID.match(uuid or ""):
        raise SyncError("Pick a NodeZero asset group")
    conn = await _connector(db)
    current, history = await _state(db)
    async with safe_client(timeout=60) as c:
        g = await _group(conn, c, uuid)
        ips = await _ips(conn, c, uuid)
    k = classify(g["scope"], current, history)
    cur_ips = {x["entry"] for x in k["current"]}
    cur_nets = [n for n in (_net(a) for a in current) if n is not None]
    to_auth = [r for r in ips if not r.get("is_authorized") and (r.get("pentestable_rules") or {}).get("is_allowed") is not False
               and (r.get("ip") in cur_ips or (_net(r.get("ip") or "") and _within(_net(r["ip"]), cur_nets)))]
    blocked = sum(1 for r in ips if not r.get("is_authorized") and (r.get("pentestable_rules") or {}).get("is_allowed") is False)
    return {"group": {k2: g[k2] for k2 in ("uuid", "name")}, "total": len(g["scope"]), **{x: k[x] for x in k},
            "authorize": sorted(r["ip"] for r in to_auth), "not_allowed": blocked,
            "discovered": len(ips)}


# ── changing ──────────────────────────────────────────────────────────────────
async def apply(db: AsyncSession, uuid: str, remove: list[str] | None, by: str, user_id: str | None = None,
                daily: bool = False) -> dict:
    """Remove the stale entries (and, by hand, any unknown ones ticked in `remove`), then authorize current IPs.
    The scope is read again first: only entries present now can go, and nothing is ever added."""
    from api.core.ssrf import safe_client
    if not _UUID.match(uuid or ""):
        raise SyncError("Pick a NodeZero asset group")
    conn = await _connector(db)
    current, history = await _state(db)
    pick = set(remove or [])
    async with safe_client(timeout=120) as c:
        g = await _group(conn, c, uuid)
        k = classify(g["scope"], current, history)
        stale = {x["entry"] for x in k["stale"]}
        unknown = {x["entry"] for x in k["unknown"]}
        drop = stale if daily else ((stale | unknown) & pick if remove is not None else stale)
        keep = [e for e in g["scope"] if e not in drop]
        removed = [e for e in g["scope"] if e in drop]
        if removed and not keep:
            raise SyncError("That would leave the group with no addresses; nothing was changed")
        if daily and len(removed) * 2 > len(g["scope"]):
            raise SyncError(f"The timed run would remove {len(removed)} of {len(g['scope'])} addresses; review it in the preview")
        verified = True
        if removed:
            await conn.write_scope(c, g["template"], ", ".join(keep))
            after = set((await _group(conn, c, uuid))["scope"])
            verified = after == set(keep)
        pv_ips = await _ips(conn, c, uuid)
        cur_nets = [n for n in (_net(a) for a in current) if n is not None]
        kept = set(keep)
        ids = [r["uuid"] for r in pv_ips if not r.get("is_authorized") and (r.get("pentestable_rules") or {}).get("is_allowed") is not False
               and isinstance(r.get("uuid"), str) and _net(r.get("ip") or "") and _within(_net(r["ip"]), cur_nets)
               and any(_within(_net(r["ip"]), [n]) for n in (_net(e) for e in kept) if n is not None)]
        authorized = 0
        for i in range(0, len(ids), 100):
            res = await conn.authorize(c, ids[i:i + 100])
            authorized += sum(1 for e in ((res.get("authorize_ips") or {}).get("pentestable_entities") or []) if e.get("is_authorized"))
    out = {"group": g["name"], "removed": removed, "kept": len(keep), "authorized": authorized, "verified": verified,
           "at": datetime.now(timezone.utc).isoformat(), "by": by, "daily": daily}
    await _put(db, LAST, out)
    db.add(AuditLog(actor_user_id=user_id, actor_username=by, action="attack_surface.nodezero_sync", resource_type="attack_surface",
                    resource_id=uuid, detail=(f"NodeZero group {g['name']}: removed {len(removed)} stale address(es), authorized "
                                              f"{authorized}, {len(keep)} kept" + ("" if verified else "; NodeZero's list didn't match after the change")
                                              + (" (timer)" if daily else ""))[:300]))
    return out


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
    s = await settings(db)
    if s["enabled"] and s["group_uuid"] and due(s, hour):
        try:
            await apply(db, s["group_uuid"], None, "open-ctem (timer)", daily=True)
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
SOURCES = {"fortigate": "CTEM - FortiGate WANs", "cloud": "CTEM - Cloud", "range": "CTEM - Public ranges", "office": "CTEM - Offices"}
MANAGED = "nodezero_managed"
LAST_MANAGED = "nodezero_managed_last"
WIDEST = {4: 16, 6: 48}   # NodeZero takes ranges up to /16


async def managed_settings(db: AsyncSession) -> dict:
    s = await _get(db, MANAGED)
    return {"enabled": bool(s.get("enabled")), "sources": [x for x in s.get("sources") or [] if x in SOURCES], **schedule(s),
            "groups": {k: v for k, v in (s.get("groups") or {}).items() if k in SOURCES and _UUID.match(str(v))}}


async def save_managed(db: AsyncSession, enabled: bool, sources: list[str], every: int = 0, hour: int = 5) -> None:
    cur = await managed_settings(db)
    await _put(db, MANAGED, {"enabled": enabled, "sources": [x for x in SOURCES if x in set(sources)],
                             **schedule({"every": every if enabled else 0, "hour": hour}), "groups": cur["groups"]})


async def wanted(db: AsyncSession) -> dict[str, list[str]]:
    """Each source's current addresses, as NodeZero takes them: one per address or range, ranges up to /16."""
    from api.core import attack_surface as surf
    out: dict[str, list[str]] = {k: [] for k in SOURCES}
    for i in await surf.build(db):
        if not (i.get("ours") and i.get("address")) or i.get("source") not in SOURCES:
            continue
        n = _net(i["address"])
        if n is None or not n.is_global or n.prefixlen < WIDEST[n.version]:
            continue
        out[i["source"]].append(str(n.network_address) if n.num_addresses == 1 else str(n))
    return {k: sorted(set(v), key=lambda x: (_net(x).version, _net(x))) for k, v in out.items()}


async def _authorize_ours(conn, client, group_uuid: str, ours: list[str]) -> tuple[int, int]:
    """Authorize the IPs NodeZero has found in the group that are ours now and its rules allow. (authorized, waiting)"""
    nets = [n for n in (_net(a) for a in ours) if n is not None]
    rows = await _ips(conn, client, group_uuid)
    ids = [r["uuid"] for r in rows if not r.get("is_authorized") and (r.get("pentestable_rules") or {}).get("is_allowed") is not False
           and isinstance(r.get("uuid"), str) and _net(r.get("ip") or "") and _within(_net(r["ip"]), nets)]
    done = 0
    for i in range(0, min(len(ids), 2000), 100):
        res = await conn.authorize(client, ids[i:i + 100])
        done += sum(1 for e in ((res.get("authorize_ips") or {}).get("pentestable_entities") or []) if e.get("is_authorized"))
    found = {r.get("ip") for r in rows}
    waiting = sum(1 for a in ours if _net(a) and _net(a).num_addresses == 1 and a not in found)   # not discovered by NodeZero yet
    return done, waiting


async def managed_plan(db: AsyncSession) -> dict:
    """What a sync of CTEM's groups would change, changing nothing."""
    from api.core.ssrf import safe_client
    s = await managed_settings(db)
    want = await wanted(db)
    conn = await _connector(db)
    out = []
    async with safe_client(timeout=60) as c:
        existing = {g["name"]: g for g in await groups(db)}
        for src in s["sources"]:
            name = SOURCES[src]
            uuid = s["groups"].get(src) or (existing.get(name) or {}).get("uuid")
            now = (await _group(conn, c, uuid))["scope"] if uuid else []
            w = want[src]
            out.append({"source": src, "group": name, "exists": bool(uuid), "current": len(w), "in_group": len(now),
                        "add": [a for a in w if a not in set(now)], "remove": [a for a in now if a not in set(w)],
                        "skip": "no current addresses from this source; the group is left as it is" if not w else None})
    return {"groups": out}


async def managed_sync(db: AsyncSession, by: str, user_id: str | None = None, daily: bool = False) -> dict:
    from api.core.ssrf import safe_client
    s = await managed_settings(db)
    if not s["enabled"] or not s["sources"]:
        raise SyncError("Turn on CTEM's NodeZero groups and pick at least one source first")
    want = await wanted(db)
    conn = await _connector(db)
    results = []
    async with safe_client(timeout=180) as c:
        existing = {g["name"]: g for g in await groups(db)}
        for src in s["sources"]:
            name, w = SOURCES[src], want[src]
            r = {"source": src, "group": name, "added": 0, "removed": 0, "authorized": 0, "waiting": 0}
            try:
                if not w:
                    r["note"] = "no current addresses from this source; left as it is"
                    results.append(r)
                    continue
                uuid = s["groups"].get(src) or (existing.get(name) or {}).get("uuid")
                if not uuid:
                    made = ((await conn.create_group(c, name, ", ".join(w))).get("create_asset_group") or {}).get("asset_group") or {}
                    if not _UUID.match(str(made.get("uuid") or "")):
                        raise SyncError("NodeZero didn't return the new group")
                    uuid = made["uuid"]
                    s["groups"][src] = uuid
                    r.update(created=True, added=len(w))
                else:
                    s["groups"][src] = uuid
                    g = await _group(conn, c, uuid)
                    now = g["scope"]
                    add = [a for a in w if a not in set(now)]
                    rem = [a for a in now if a not in set(w)]
                    if daily and now and len(rem) * 2 > len(now):
                        raise SyncError(f"would remove {len(rem)} of {len(now)}; review it with Preview")
                    if add or rem:
                        await conn.write_scope(c, g["template"], ", ".join(w))
                        r["verified"] = set((await _group(conn, c, uuid))["scope"]) == set(w)
                    r.update(added=len(add), removed=len(rem))
                r["authorized"], r["waiting"] = await _authorize_ours(conn, c, uuid, w)
            except SyncError as e:
                r["note"] = str(e)[:200]
            except Exception as e:   # one source failing doesn't stop the others
                log.warning("NodeZero group sync failed for %s: %s", src, type(e).__name__)
                r["note"] = _why(e)
            results.append(r)
    await _put(db, MANAGED, {**s, "groups": s["groups"]})
    out = {"at": datetime.now(timezone.utc).isoformat(), "by": by, "daily": daily, "groups": results}
    await _put(db, LAST_MANAGED, out)
    detail = "; ".join(f"{x['group']}: +{x['added']} -{x['removed']} authorized {x['authorized']}" + (f" ({x['note']})" if x.get("note") else "")
                       for x in results)
    db.add(AuditLog(actor_user_id=user_id, actor_username=by, action="attack_surface.nodezero_groups", resource_type="attack_surface",
                    resource_id="ctem-groups", detail=(detail + (" (timer)" if daily else ""))[:300]))
    return out


async def managed_last(db: AsyncSession) -> dict:
    return await _get(db, LAST_MANAGED)
