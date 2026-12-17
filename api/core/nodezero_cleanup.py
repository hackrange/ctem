"""NodeZero cleanup (External IP Addresses > Edit settings > NodeZero; only while the Horizon3 integration is on).

Our public addresses change often, so NodeZero's list of external IPs goes stale. Against NodeZero's whole IP inventory
(Assets > IPs, when ticked) and the IP scope of each asset group an admin ticks, CTEM sorts each address by our current public addresses
(api/core/attack_surface.py) and their history (api/core/surface_history.py):

  - current: one of ours now. Unauthorized in NodeZero and allowed by its rules: CTEM authorizes it.
  - stale: CTEM's history shows it was ours, and it isn't now. CTEM removes it from every group's scope, sets it to
    unauthorized, and deletes it from the inventory (user, 2026-12-14: "removed, unauthorized and removed from the
    external ips and external scopes").
  - unknown: CTEM has never known it. Treated as stale only if an admin turns on "never known counts as stale", or ticks
    it in the preview; an IP NodeZero found through a domain (a website we host elsewhere) is never treated so.

Order: scopes first (so a scan doesn't find it again), then authorization, then the inventory. A group is never left
with an empty scope, CTEM's own per-source groups are left to their own sync, domains are never touched, and nothing
is added. A timed run stops when it would remove more than half of what NodeZero holds. The writes are the pinned ones
in api/integrations/horizon3.py; every run is audited."""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

import httpx

from sqlalchemy.ext.asyncio import AsyncSession

from api.core import nodezero_sync as nz
from api.models.settings import AuditLog

log = logging.getLogger(__name__)
KEY, LAST = nz.KEY, nz.LAST
INV_Q = ("query q($page_input: PageInput!) { inventory_ips_page(page_input: $page_input) "
         "{ uuid ip authorization_status is_authorizable domains { uuid } } }")
# NodeZero's gateway gives up after about 30 seconds, and its inventory pages of 100 ran past that about a quarter of
# the time (2026-12-16, 892 IPs) while pages of 25 never did: read and write the inventory 25 at a time, and try a page
# that times out again before giving up.
INV_PAGE = 25
MAX_PAGES = 800   # 20,000 IPs
TRIES = 3


async def settings(db: AsyncSession) -> dict:
    s = await nz._get(db, KEY)
    picked = s.get("groups")
    if picked is None:   # the earlier one-group setting
        picked = [s["group_uuid"]] if s.get("group_uuid") else []
    return {"enabled": bool(s.get("enabled")), "unknown_stale": bool(s.get("unknown_stale")), "inventory": bool(s.get("inventory")),
            "groups": [g for g in picked if nz._UUID.match(str(g))][:100], **nz.schedule(s)}


async def save(db: AsyncSession, enabled: bool, every: int, hour: int, unknown_stale: bool, groups: list[str] | None = None,
               inventory: bool = False) -> None:
    picked = [g for g in dict.fromkeys(groups or []) if nz._UUID.match(str(g))][:100]
    await nz._put(db, KEY, {"enabled": enabled, "unknown_stale": unknown_stale, "inventory": inventory, "groups": picked,
                            **nz.schedule({"every": every if enabled else 0, "hour": hour})})


async def _retry(call, *args):
    """One NodeZero call, tried again after a timeout or a gateway error; anything else (a refusal) raises at once."""
    for attempt in range(TRIES):
        try:
            return await call(*args)
        except (httpx.TimeoutException, httpx.HTTPStatusError, ValueError) as e:
            status = getattr(getattr(e, "response", None), "status_code", None)
            busy = isinstance(e, httpx.TimeoutException) or status in (502, 503, 504) or "unexpected error" in str(e).lower()
            if not busy or attempt == TRIES - 1:
                raise
            log.info("NodeZero was slow (%s); trying again", status or type(e).__name__)
            await asyncio.sleep(2 * (attempt + 1))


async def inventory(conn, client) -> list[dict]:
    out = []
    for page in range(1, MAX_PAGES + 1):
        rows = (await _retry(conn._gql, client, INV_Q, {"page_input": {"page_num": page, "page_size": INV_PAGE}})).get("inventory_ips_page") or []
        out += [r for r in rows if isinstance(r, dict) and nz._UUID.match(str(r.get("uuid") or "")) and r.get("ip")]
        if len(rows) < INV_PAGE:
            break
    return out


async def all_groups(conn, client) -> list[dict]:
    """Every asset group CTEM may clean: the ones NodeZero shows today, read live, all but CTEM's own (their sync keeps
    them exact). Groups only NodeZero's older list still returns are left out, and a saved tick on one is ignored."""
    return sorted((g for g in (await nz._all(conn, client, older=False)).values() if g["name"] not in nz.SOURCES.values()),
                  key=lambda g: g["name"].lower())


async def listing(db: AsyncSession) -> list[dict]:
    """For the checkboxes: each group's name and how many entries its scope holds."""
    from api.core.ssrf import safe_client
    conn = await nz._connector(db)
    async with safe_client(timeout=60) as c:
        return [{"uuid": g["uuid"], "name": g["name"], "ips": len(g["scope"])} for g in await all_groups(conn, c)]


async def _read(conn, client, s: dict) -> tuple[list[dict], list[dict]]:
    """The ticked groups that have a scope, and the inventory when ticked."""
    picked = set(s["groups"])
    groups = [g for g in await all_groups(conn, client) if g["uuid"] in picked and g["scope"]]
    return (await inventory(conn, client) if s["inventory"] else []), groups


def _decide(inv: list[dict], groups: list[dict], current: list[str], history: list[dict], unknown_stale: bool,
            picks: set[str]) -> dict:
    """Which addresses go, which get authorized, and which stay for a person to decide."""
    every = sorted({r["ip"] for r in inv} | {e for g in groups for e in g["scope"]})
    k = nz.classify(every, current, history)
    via_domain = {r["ip"] for r in inv if r.get("domains")}
    stale = {x["entry"]: x for x in k["stale"]}
    unknown = {x["entry"]: x for x in k["unknown"]}
    drop = set(stale)
    for e in unknown:
        if e not in via_domain and (unknown_stale or e in picks):
            drop.add(e)
    current_set = {x["entry"] for x in k["current"]}
    authorize = [r for r in inv if r["ip"] in current_set and str(r.get("authorization_status") or "").lower() != "authorized"
                 and r.get("is_authorizable") is not False]
    blocked = sum(1 for r in inv if r["ip"] in current_set and str(r.get("authorization_status") or "").lower() != "authorized"
                  and r.get("is_authorizable") is False)
    where = {}
    for g in groups:
        for e in g["scope"]:
            where.setdefault(e, []).append(g["name"])
    in_inv = {r["ip"] for r in inv}

    def row(e, x):
        return {"entry": e, "was": x.get("was"), "last_seen": x.get("last_seen"), "why": x.get("why"),
                "groups": where.get(e, []), "inventory": e in in_inv, "via_domain": e in via_domain}
    return {"drop": drop, "authorize": authorize, "blocked": blocked, "current": len(current_set),
            "stale": [row(e, x) for e, x in sorted(stale.items())],
            "unknown": [row(e, x) for e, x in sorted(unknown.items())], "total": len(every)}


async def preview(db: AsyncSession) -> dict:
    from api.core.ssrf import safe_client
    s = await settings(db)
    conn = await nz._connector(db)
    current, history = await nz._state(db)
    if not s["groups"] and not s["inventory"]:
        raise nz.SyncError("Tick at least one asset group or the IP inventory, and save, first")
    async with safe_client(timeout=120) as c:
        inv, groups = await _read(conn, c, s)
    d = _decide(inv, groups, current, history, s["unknown_stale"], set())
    return {"total": d["total"], "inventory": len(inv), "groups": len(groups), "current": d["current"], "stale": d["stale"],
            "unknown": d["unknown"], "unknown_stale": s["unknown_stale"], "with_inventory": s["inventory"], "authorize": sorted(r["ip"] for r in d["authorize"]),
            "not_allowed": d["blocked"], "will_remove": len(d["drop"])}


async def _batches(fn, client, ids: list[str], *extra) -> int:
    done = 0
    for i in range(0, len(ids), INV_PAGE):
        await _retry(fn, client, ids[i:i + INV_PAGE], *extra)
        done += len(ids[i:i + INV_PAGE])
    return done


async def apply(db: AsyncSession, by: str, user_id: str | None = None, picks: list[str] | None = None, timed: bool = False) -> dict:
    """Remove stale addresses everywhere in NodeZero and authorize current ones. Read again first: only what is there now
    is changed. `picks`: unknown addresses an admin ticked (not on a timed run)."""
    from api.core.ssrf import safe_client
    s = await settings(db)
    conn = await nz._connector(db)
    current, history = await nz._state(db)
    notes = []
    if not s["groups"] and not s["inventory"]:
        raise nz.SyncError("Tick at least one asset group or the IP inventory, and save, first")
    async with safe_client(timeout=300) as c:
        inv, groups = await _read(conn, c, s)
        d = _decide(inv, groups, current, history, s["unknown_stale"], set() if timed else set(picks or []))
        drop = d["drop"]
        if timed and drop and len(drop) * 2 > d["total"]:
            raise nz.SyncError(f"The timed run would remove {len(drop)} of {d['total']} addresses; review it with Preview and run it by hand")
        scoped = 0
        for g in groups:
            keep = [e for e in g["scope"] if e not in drop]
            gone = len(g["scope"]) - len(keep)
            if not gone:
                continue
            if not keep:
                notes.append(f"{g['name']}: every address is stale, left as it is (remove the group in NodeZero)")
                continue
            try:
                await nz.put_scope(conn, c, g, keep)
            except nz.SyncError as e:
                notes.append(str(e)[:160])
                continue
            scoped += gone
        stale_inv = [r for r in inv if r["ip"] in drop]
        deauth = await _batches(conn.set_authorization, c, [r["uuid"] for r in stale_inv
                                                             if str(r.get("authorization_status") or "").lower() == "authorized"], "unauthorized")
        deleted = 0
        for i in range(0, len(stale_inv), INV_PAGE):
            res = await _retry(conn.delete_inventory, c, [r["uuid"] for r in stale_inv[i:i + INV_PAGE]])
            deleted += int(((res or {}).get("delete_inventory_ips") or {}).get("deleted_count") or 0)
        authorized = await _batches(conn.set_authorization, c, [r["uuid"] for r in d["authorize"]], "authorized")
    out = {"at": datetime.now(timezone.utc).isoformat(), "by": by, "timed": timed, "removed_from_scopes": scoped,
           "deauthorized": deauth, "deleted": deleted, "authorized": authorized, "kept_unknown": len(d["unknown"]) - len(drop & {x["entry"] for x in d["unknown"]}),
           "notes": notes[:10]}
    await nz._put(db, LAST, out)
    db.add(AuditLog(actor_user_id=user_id, actor_username=by, action="attack_surface.nodezero_cleanup", resource_type="attack_surface",
                    resource_id="nodezero", detail=(f"NodeZero cleanup: {scoped} stale entries removed from scopes, {deauth} deauthorized, "
                                                    f"{deleted} deleted from the inventory, {authorized} current authorized"
                                                    + (" (timer)" if timed else ""))[:300]))
    return out


async def authorize_current(conn, client, ours: list[str], seen: list | None = None) -> int:
    """For CTEM's own groups' sync: authorize inventory IPs inside `ours` that NodeZero's rules allow. seen: filled
    with every address the inventory held (the Not in NodeZero marker, api/core/nodezero_seen.py)."""
    nets = [n for n in (nz._net(a) for a in ours) if n is not None]
    inv = await inventory(conn, client)
    if seen is not None:
        seen.extend(str(r["ip"]) for r in inv)
    ids = [r["uuid"] for r in inv
           if str(r.get("authorization_status") or "").lower() != "authorized" and r.get("is_authorizable") is not False
           and nz._net(r["ip"]) and nz._within(nz._net(r["ip"]), nets)]
    return await _batches(conn.set_authorization, client, ids, "authorized")
