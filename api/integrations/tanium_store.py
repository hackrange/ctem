"""Microsoft Store (packaged) apps from Tanium's Installed Store Apps sensor: per-user installs the registry-based
application list never shows. Off by default. "stored" reads what Tanium already collects (the sensor must be
registered for collection there); "live" asks a limited number of online Windows machines each sync, the ones asked
longest ago first, so the fleet fills in over a few days. Windows' own packages are filed as system components."""
from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

log = logging.getLogger("open-ctem.tanium")

SENSOR, SOURCE, KIND = "Installed Store Apps", "tanium_store", "Store app"
DEFAULT_LIMIT, MAX_LIMIT = 200, 1000
ONLINE_MINUTES = 30    # live: only machines Tanium heard from this recently are worth asking
RETRY_HOURS = 6        # live: a machine that didn't answer waits this long before it's asked again
_PAGE = 200
_ASK = 150          # live: machines per question and per save
_NOISE = re.compile(r"^(\[no results\]|\[current result unavailable\]|tse-error|error:|n/a$)", re.I)
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ +-]{0,255}")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
_GUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
# Windows' own packages that don't carry a Microsoft. or Windows. prefix (those are system titles already)
_BUILTIN = {"ncsiuwpapp", "aimgr", "inputapp", "windows.immersivecontrolpanel"}


def mode(config: dict | None) -> str:
    m = str((config or {}).get("pull_store_apps") or "off").strip().lower()
    return m if m in ("live", "stored") else "off"


def limit(config: dict | None) -> int:
    try:
        n = int(str((config or {}).get("store_apps_per_run") or DEFAULT_LIMIT).strip())
    except (TypeError, ValueError):
        return DEFAULT_LIMIT
    return min(max(n, 1), MAX_LIMIT)


def builtin(name: str) -> bool:
    return bool(_GUID.fullmatch(name)) or name.lower() in _BUILTIN


def apps(node: dict) -> list[tuple[str, str]]:
    """(package, version) pairs an endpoint answered with; empty when it didn't answer or answered only errors."""
    cols = {str(c.get("name") or ""): c.get("values") or [] for c in ((node.get("sensorReadings") or {}).get("columns") or [])}
    names, vers = cols.get("Name") or [], cols.get("Version") or []
    out = {}
    for i, raw in enumerate(names[:2000]):
        name = str(raw or "").strip()
        if _NOISE.match(name) or not _NAME.fullmatch(name):
            continue
        ver = str(vers[i] if i < len(vers) else "").strip()
        out[(name, ver if _VERSION.fullmatch(ver) else "")] = None
    return list(out)


def items(answers: dict[str, list[tuple[str, str]]]) -> list[dict]:
    """Software items in the shape the inventory takes, one per package and version with every host that has it."""
    out: dict[tuple, dict] = {}
    for host, pairs in answers.items():
        for name, ver in pairs:
            out.setdefault((name, ver), {"product": name, "version": ver, "hosts": [],
                                         "type": "package" if builtin(name) else KIND})["hosts"].append(host)
    return list(out.values())


def _fields() -> str:
    from api.integrations.tanium_gql import sensor_args
    return f"name sensorReadings(sensors: {sensor_args([SENSOR])}) {{ columns {{ name values }} }}"


async def sync(gw, db: AsyncSession, config: dict | None, warnings: list[str]) -> int:
    m = mode(config)
    if m == "off":
        return 0
    started = datetime.now(timezone.utc)
    try:
        if m == "stored":
            return await _stored(gw, db, started, warnings)
        return await _live(gw, db, limit(config), started)
    except Exception as e:  # noqa: BLE001 -- the rest of the sync stands; the card says why
        await db.rollback()
        log.warning("Tanium store apps not read: %s", type(e).__name__)
        warnings.append(f"Tanium didn't return {SENSOR} ({type(e).__name__}); ask your Tanium administrator for read "
                        "access to that sensor, or set Microsoft Store apps to off")
        return 0


async def _stored(gw, db: AsyncSession, started: datetime, warnings: list[str]) -> int:
    from api.core.software_ingest import prune_run, upsert
    n, cache, answered = 0, {}, 0
    async for page in gw.pages("endpoints", _fields(), _PAGE):
        answers = {str(p["name"])[:253]: a for p in page if p.get("name") and (a := apps(p))}
        answered += len(answers)
        if answers:
            n += await upsert(db, items(answers), SOURCE, cache)
    if not answered:   # Tanium answers an unregistered sensor with empty readings, not an error
        warnings.append(f"Tanium holds no {SENSOR} readings: register that sensor for collection in Tanium, or set "
                        "Microsoft Store apps to live")
        return 0
    await prune_run(db, SOURCE, started)   # a full pass mirrors what Tanium holds
    await db.commit()
    return n


def _aware(d: datetime | None) -> datetime | None:
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


def _seen(v: dict) -> datetime | None:
    try:
        return _aware(datetime.fromisoformat(str(v.get("seen")).replace("Z", "+00:00")))
    except ValueError:
        return None


def pick(devices: list[tuple[str, dict]], asks: dict[str, tuple], n: int, now: datetime) -> list[tuple[str, str]]:
    """(device id, Tanium name) to ask this run: online Windows machines; never asked first, then the ones that stayed
    silent (after RETRY_HOURS), then the ones answered longest ago. asks: {device id: (asked_at, answered_at)}."""
    online, retry = now - timedelta(minutes=ONLINE_MINUTES), now - timedelta(hours=RETRY_HOURS)
    due = []
    for dev_id, v in devices:
        name, seen = str(v.get("name") or ""), _seen(v)
        if not name or "windows" not in str(v.get("platform") or v.get("os") or "").lower() or seen is None or seen < online:
            continue
        asked, got = map(_aware, asks.get(dev_id, (None, None)))
        if asked is None:
            due.append(((0, 0.0), dev_id, name))
        elif got is None or got < asked:
            if asked < retry:
                due.append(((1, asked.timestamp()), dev_id, name))
        else:
            due.append(((2, asked.timestamp()), dev_id, name))
    due.sort(key=lambda x: (x[0], x[1]))
    return [(d, name) for _, d, name in due[:n]]


async def _live(gw, db: AsyncSession, n: int, started: datetime) -> int:
    from api.core.software_ingest import upsert
    from api.models.device import Device
    from api.models.software import SoftwareAsk, SoftwareInstall
    rows = (await db.execute(select(Device.id, Device.tanium).where(Device.sources.like("%,tanium,%")))).all()
    asks = {a.device_id: a for a in (await db.execute(select(SoftwareAsk).where(SoftwareAsk.source == SOURCE))).scalars()}
    chosen = pick([(str(i), v) for i, v in rows if v], {k: (a.asked_at, a.answered_at) for k, a in asks.items()}, n, started)
    count, answered, fields = 0, 0, _fields()
    for i in range(0, len(chosen), _ASK):
        part = chosen[i:i + _ASK]
        by_name = {name: dev for dev, name in part}
        answers = {str(p.get("name")): a for p in await gw.live(list(by_name), fields)
                   if str(p.get("name")) in by_name and (a := apps(p))}   # only the machines asked, whatever comes back
        now = datetime.now(timezone.utc)
        if answers:
            count += await upsert(db, items(answers), SOURCE)
        got = [by_name[name] for name in answers]
        for dev, name in part:
            a = asks.get(dev)
            if a is None:
                a = asks[dev] = SoftwareAsk(device_id=dev, source=SOURCE, asked_at=now)
                db.add(a)
            a.asked_at = now
            if name in answers:
                a.answered_at = now
        if got:   # what a machine no longer lists is uninstalled
            await db.execute(delete(SoftwareInstall).where(SoftwareInstall.source == SOURCE, SoftwareInstall.device_id.in_(got),
                                                           SoftwareInstall.last_seen < started).execution_options(synchronize_session=False))
        await db.commit()
        answered += len(got)
    log.info("Tanium store apps: asked %d machines, %d answered", len(chosen), answered)
    return count
