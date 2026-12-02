"""An asset's Zscaler tab: its Client Connector agents, registration, each service's health (ZIA web protection, ZPA
private access, ZDX digital experience) from the daily export, agent version and ZDX. Anyone who can see the asset sees
it; the Zscaler user, and the live agent details (anti-tamper, policy, hardware, when and why protection was turned
off), only admins and cyber.

Live details are one Client Connector API call, which Zscaler allows 100 times an hour for the whole API: each answer
is cached for six hours and live calls are capped per hour, so opening tabs can't starve the sync. Only the fields
listed in DETAIL are kept: the answer also carries the agent's disable and uninstall one-time passwords, never kept."""
from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Path
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.auth.role_grants import can
from api.core.db import get_session
from api.models.user import User

router = APIRouter(prefix="/api/v1/devices", tags=["devices"])
log = logging.getLogger("open-ctem.zscaler")
DETAILS = "/zcc/papi/public/v1/getDeviceDetails"
CACHE_S, LIVE_PER_HOUR = 6 * 3600, 30
# What the tab shows from the details answer; nothing else is read, kept or returned
DETAIL = {"devicePolicyName": "policy", "agent_version": "agent_version", "expectedZCCVersion": "expected_version",
          "zccUpgradeStatus": "upgrade", "manufacturer": "manufacturer", "internal_model": "model", "serialNumber": "serial",
          "antiTamperingStatus": "anti_tamper", "deviceTrust": "trust", "strictEnforcement": "strict", "vdi": "vdi",
          "rooted": "rooted", "lastLocationSourceUsed": "location_by"}
SERVICES = (("zia", "Internet Access (ZIA)"), ("zpa", "Private Access (ZPA)"), ("zdx", "Digital Experience (ZDX)"),
            ("zd", "Deception (ZD)"))


def _iso(t) -> str | None:
    return t.isoformat() if t else None


def _epoch(v) -> str | None:
    try:
        n = int(str(v))
    except (TypeError, ValueError):
        return None
    return datetime.fromtimestamp(n, timezone.utc).isoformat() if n > 0 else None


def _clip(v, n: int = 120):
    return None if v in (None, "") else str(v)[:n]


def details(raw: dict) -> dict:
    """The allow-listed fields of a getDeviceDetails answer, as the tab shows them."""
    out = {mine: _clip(raw.get(theirs)) for theirs, mine in DETAIL.items()}
    out["registered_at"], out["config_at"] = _epoch(raw.get("registration_time")), _epoch(raw.get("config_download_time"))
    out["services"] = [{"key": k, "label": label, "enabled": _clip(raw.get(f"{k}Enabled"), 20),
                        "health": _clip(raw.get(f"{k}Health"), 20), "seen": _epoch(raw.get(f"{k}LastSeenTime"))}
                       for k, label in SERVICES]
    hist = [h for h in raw.get("serviceDisableReasonList") or [] if isinstance(h, dict)]
    out["turned_off"] = sorted(({"service": _clip(h.get("serviceName"), 20), "reason": _clip(h.get("reason"), 300),
                                 "at": _epoch(h.get("disableTime"))} for h in hist[:50]), key=lambda h: h["at"] or "", reverse=True)
    return out


async def _agents(d, db) -> list:
    from api.models.zscaler import ZscalerDevice
    return list((await db.execute(select(ZscalerDevice).where(ZscalerDevice.device_id == str(d.id))
                                  .order_by(ZscalerDevice.last_seen.desc().nullslast()))).scalars())


@router.get("/{device_id}/zscaler")
async def device_zscaler(device_id: uuid.UUID, u: User = Depends(require("devices.view")),
                         db: AsyncSession = Depends(get_session)):
    from api.routes.devices import _visible_device
    d = await _visible_device(device_id, u, db)   # 404 for absent and not yours alike
    rows = await _agents(d, db)
    if not rows:
        return {"available": False}
    people = can(u, "devices.people")
    return {"available": True, "can_load_details": people, "agents": [{
        "hostname": z.hostname, "registration": z.registration_state, "agent_version": z.agent_version, "os": z.os_version,
        "last_seen": _iso(z.last_seen), "zdx": z.zdx, "user": z.user if people else None, "health_at": _iso(z.health_at),
        "health": [{"key": k, "label": label, "state": getattr(z, f"{k}_health"), "seen": _iso(getattr(z, f"{k}_seen"))}
                   for k, label in SERVICES[:3]]} for z in rows[:5]]}


@router.get("/{device_id}/zscaler/details")
async def device_zscaler_details(device_id: uuid.UUID, u: User = Depends(require("devices.view")),
                                 db: AsyncSession = Depends(get_session)):
    """The newest agent's live details. Admins and cyber; cached six hours; at most LIVE_PER_HOUR live calls an hour."""
    if not can(u, "devices.people"):
        raise HTTPException(404)
    from api.routes.devices import _visible_device
    d = await _visible_device(device_id, u, db)
    rows = await _agents(d, db)
    if not rows:
        raise HTTPException(404)
    udid = rows[0].udid
    import redis.asyncio as aioredis

    from api.core.config import get_settings
    try:
        r = aioredis.from_url(get_settings().redis_url, decode_responses=True)
        cached = await r.get(f"zscaler:detail:{udid}")
        if cached:
            return {"available": True, "cached": True, **json.loads(cached)}
        hour = f"zscaler:live:{datetime.now(timezone.utc):%Y%m%d%H}"
        used = await r.incr(hour)
        await r.expire(hour, 3700)
    except Exception:   # noqa: BLE001 -- without the counter there's no budget: no live call
        log.warning("Zscaler details: Redis unavailable", exc_info=True)
        return {"available": False, "reason": "Live details aren't available right now. Try again later."}
    if used > LIVE_PER_HOUR:
        return {"available": False, "reason": "Live details are paused for this hour to stay inside Zscaler's API limit. Try again later."}
    raw = await _fetch(db, udid)
    if raw is None:
        return {"available": False, "reason": "Zscaler didn't return this agent's details."}
    body = {"fetched_at": datetime.now(timezone.utc).isoformat(), **details(raw)}
    try:
        await r.set(f"zscaler:detail:{udid}", json.dumps(body), ex=CACHE_S)
    except Exception:   # noqa: BLE001 -- served uncached
        log.info("Zscaler details: not cached (Redis)")
    return {"available": True, "cached": False, **body}


async def _fetch(db, udid: str) -> dict | None:
    try:
        conn = await _conn(db)
        got = await conn.get(DETAILS, {"udid": udid}) if conn is not None else None
    except Exception:   # noqa: BLE001 -- the tab says it couldn't; the log has why
        log.warning("Zscaler details failed", exc_info=True)
        return None
    return got if isinstance(got, dict) else None


ZDX_CACHE_S = 300   # troubleshooting wants it fresh: five minutes
# Live ZDX calls an hour, all viewers and per viewer: an overview is 4 calls and an app 4 more
ZDX_PER_HOUR, ZDX_PER_USER = 240, 80
OVERVIEW_CALLS = APP_CALLS = 4
_CONNS: dict = {}   # one connector per integration config, so its sign-in token is reused (it lives four minutes)


async def _conn(db):
    from api.integrations.base import get_connector
    from api.models.integration import IntegrationConfig, Vendor
    cfg = (await db.execute(select(IntegrationConfig).where(IntegrationConfig.vendor == Vendor.zscaler,
                                                            IntegrationConfig.is_enabled.is_(True)).limit(1))).scalar_one_or_none()
    if cfg is None:
        return None
    key = (str(cfg.id), str(cfg.updated_at))   # a changed secret or tenant makes a new one
    conn = _CONNS.get(key)
    if conn is None:
        _CONNS.clear()
        conn = _CONNS[key] = get_connector(cfg.vendor.value, cfg.config or {})
    conn.notes = []
    return conn


async def _cached(key: str):
    import redis.asyncio as aioredis

    from api.core.config import get_settings
    try:
        hit = await aioredis.from_url(get_settings().redis_url, decode_responses=True).get(key)
    except Exception:   # noqa: BLE001 -- no cache: treated as absent
        return None
    return json.loads(hit) if hit else None


async def _zdx_cached(key: str, load, cost: int, who: str):
    """(body, None) from the cache or a live read inside the hourly caps (in calls, for everyone and for this viewer);
    (None, reason) when it can't be had."""
    import redis.asyncio as aioredis

    from api.core.config import get_settings
    try:
        r = aioredis.from_url(get_settings().redis_url, decode_responses=True)
        hit = await r.get(key)
        if hit:
            return json.loads(hit), None
        hour = f"{datetime.now(timezone.utc):%Y%m%d%H}"
        used = await r.incrby(f"zscaler:zdxlive:{hour}", cost)
        mine = await r.incrby(f"zscaler:zdxlive:{hour}:{who}", cost)
        await r.expire(f"zscaler:zdxlive:{hour}", 3700)
        await r.expire(f"zscaler:zdxlive:{hour}:{who}", 3700)
    except Exception:   # noqa: BLE001 -- without the counter there's no budget: no live call
        log.warning("ZDX live: Redis unavailable", exc_info=True)
        return None, "Live ZDX data isn't available right now. Try again later."
    if used > ZDX_PER_HOUR or mine > ZDX_PER_USER:
        return None, "Live ZDX reads are paused for this hour to stay inside Zscaler's API limit. Try again later."
    try:
        body = await load()
    except Exception:   # noqa: BLE001 -- the tab says so; the log has why
        log.warning("ZDX live read failed", exc_info=True)
        body = None
    if body is None:
        return None, "Zscaler didn't return ZDX data for this machine."
    body["fetched_at"] = datetime.now(timezone.utc).isoformat()
    try:
        await r.set(key, json.dumps(body), ex=ZDX_CACHE_S)
    except Exception:   # noqa: BLE001 -- served uncached
        log.info("ZDX live: not cached (Redis)")
    return body, None


async def _zdx_device(device_id, u, db):
    from api.routes.devices import _visible_device
    d = await _visible_device(device_id, u, db)   # 404 for absent and not yours alike
    z = next((z for z in await _agents(d, db) if z.zdx_id), None)
    if z is None:
        raise HTTPException(404)
    return z


@router.get("/{device_id}/zscaler/zdx")
async def device_zdx(device_id: uuid.UUID, u: User = Depends(require("devices.view")), db: AsyncSession = Depends(get_session)):
    """Live ZDX overview for troubleshooting: app scores, health, adapters, events (the last two hours)."""
    from api.core import zdx_live as zl
    z = await _zdx_device(device_id, u, db)
    zid = z.zdx_id

    async def load():
        conn = await _conn(db)
        if conn is None:
            return None
        base, win = f"/zdx/v1/devices/{zid}", zl.window()
        dev = await conn.get(base)
        if dev is None:
            return None
        return {"device": zl.device(dev, people=True), "apps": zl.apps(await conn.get(f"{base}/apps", win)),
                "health": zl.health(await conn.get(f"{base}/health-metrics", win)),
                "events": zl.events(await conn.get(f"{base}/events", win))}
    body, why = await _zdx_cached(f"zscaler:zdx:{zid}", load, OVERVIEW_CALLS, str(u.id))
    if body is None:
        return {"available": False, "reason": why}
    if not can(u, "devices.people"):
        body["device"]["user"] = None   # the person on it: admins and cyber
    return {"available": True, **body}


@router.get("/{device_id}/zscaler/zdx/apps/{app_id}")
async def device_zdx_app(device_id: uuid.UUID, app_id: int = Path(ge=1, le=10**12), u: User = Depends(require("devices.view")),
                         db: AsyncSession = Depends(get_session)):
    """One app on this machine: its web probe timings and the newest cloud path, hop by hop."""
    from api.core import zdx_live as zl
    z = await _zdx_device(device_id, u, db)
    zid = z.zdx_id
    # Only an app the machine's current overview lists: made-up ids can't force live reads
    overview = await _cached(f"zscaler:zdx:{zid}")
    if not overview or str(app_id) not in {str(a.get("id")) for a in overview.get("apps") or []}:
        return {"available": False, "reason": "Fetch live again: this app isn't in the machine's latest ZDX overview."}

    async def load():
        conn = await _conn(db)
        if conn is None:
            return None
        base, win = f"/zdx/v1/devices/{zid}/apps/{app_id}", zl.window()
        web = await conn.get(f"{base}/web-probes", win) or []
        wid = next((str(p.get("id")) for p in web if isinstance(p, dict) and str(p.get("id") or "").isdigit()), None)
        paths = await conn.get(f"{base}/cloudpath-probes", win) or []
        pid = next((str(p.get("id")) for p in paths if isinstance(p, dict) and str(p.get("id") or "").isdigit()), None)
        return zl.probes(web, await conn.get(f"{base}/web-probes/{wid}", win) if wid else None, paths,
                         await conn.get(f"{base}/cloudpath-probes/{pid}/cloudpath", win) if pid else None)
    body, why = await _zdx_cached(f"zscaler:zdx:{zid}:app:{app_id}", load, APP_CALLS, str(u.id))
    return {"available": True, **body} if body is not None else {"available": False, "reason": why}
