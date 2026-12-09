"""Works out the Priority Calculator's Code, Web apps and Cloud inputs (api/core/priority_inputs.py) for every open
finding and keeps them in plain columns (api/models/priority.py). Runs on the worker after each sync's pipeline, once a
day and at a set time (api/core/tasks_priority.py). Reads in batches by id and commits per batch, writing only rows
whose values changed, so a large estate never holds a long transaction or a lock on findings. Then drops the rows of
findings that are no longer open and of assets with nothing open left.

One run at a time (api/core/single_flight.py). An admin's cloud account classification updates its resources at once
(api/core/cloud_accounts.py) and asks a running refresh to apply the classifications again before it lets go, so a
run that read the old level never has the last word."""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy import and_, delete, exists, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from api.cloud.public_state import is_public_state
from api.core import cloud_accounts, single_flight
from api.core import priority_inputs as pi
from api.core.encryption import search_hash
from api.models.cloud import CloudAsset
from api.models.device import Device, DeviceTag, DeviceType
from api.models.priority import DevicePriority, FindingPriority
from api.models.tag import Tag
from api.models.vuln import Finding, FindingStatus, Vulnerability

log = logging.getLogger("open-ctem.priority_refresh")
_OPEN = (FindingStatus.open, FindingStatus.in_progress)
DOMAINS = ("code", "web", "cloud")
BATCH = 2000
LOCK = "priority:inputs"
LOCK_TTL = 900   # pushed out again after every batch, so it never runs out while a run is still going
MAX_RERUNS = 3
_FIELDS = ("exposure", "exposure_src", "poc", "poc_src", "not_exploitable", "reach")
_DFIELDS = ("criticality", "source", "account_hash", "account_id", "account", "provider")


async def _sites(db: AsyncSession) -> tuple[dict, dict]:
    """Each site's environment and the repositories its repo: tags link, from the sites' own tags."""
    env, repos = {}, {}
    rows = await db.execute(select(DeviceTag.device_id, Tag.name).join(Tag, Tag.id == DeviceTag.tag_id)
                            .join(Device, Device.id == DeviceTag.device_id)
                            .where(Device.device_type == DeviceType.website,
                                   or_(Tag.name.like("env:%"), Tag.name.like("repo:%"))))
    for did, name in rows.all():
        kind, _, value = str(name).partition(":")
        if kind == "env" and value:
            env.setdefault(did, value)
        elif kind == "repo" and value:
            repos.setdefault(did, set()).add(value)
    return env, repos


async def _repo_ids(db: AsyncSession) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for did, name in (await db.execute(select(Device.id, Device.hostname)
                                       .where(Device.device_type == DeviceType.code_repository))).all():
        out.setdefault(name, []).append(did)
    return out


async def _cloud_public(db: AsyncSession) -> tuple[set, set]:
    """(devices with port evidence, devices with an open public-state check)."""
    ports = set((await db.execute(select(CloudAsset.device_id).where(CloudAsset.internet_exposed.is_(True),
                                                                   CloudAsset.device_id.isnot(None)))).scalars())
    titles = (await db.execute(select(Vulnerability.id, Vulnerability.title).where(Vulnerability.domain == "cloud"))).all()
    public_vulns = [vid for vid, t in titles if is_public_state(t)]
    public: set = set()
    for i in range(0, len(public_vulns), 1000):
        public |= set((await db.execute(select(Finding.device_id).where(
            Finding.vuln_id.in_(public_vulns[i:i + 1000]), Finding.status.in_(_OPEN)).distinct())).scalars())
    return ports, public


def _finding_row(r, ports: set, public: set) -> dict:
    det = r.details if isinstance(r.details, dict) else {}
    if r.domain == "code":
        exp, src = pi.code_exposure(bool(r.exposed), pi.category(r.vsource, r.svid), det, r.is_reachable)
    elif r.domain == "web":
        exp, src = pi.web_exposure(bool(r.exposed))
    else:
        exp, src = pi.cloud_exposure(bool(r.exposed) or r.device_id in ports, r.device_id in public)
    poc = pi.finding_poc(r.domain, det)
    return {"exposure": exp, "exposure_src": src, "poc": poc is not None, "poc_src": poc,
            "not_exploitable": pi.not_exploitable(det), "reach": pi.reach(det, r.is_reachable) if r.domain == "code" else None}


async def _write(db: AsyncSession, model, key: str, fields: tuple, want: dict, now: datetime) -> int:
    """Insert or update only what changed; one commit. A concurrent run that wrote the same rows first wins."""
    if not want:
        return 0
    col = getattr(model, key)
    have = {getattr(x, key): x for x in (await db.execute(select(model).where(col.in_(list(want))))).scalars()}
    n = 0
    for k, vals in want.items():
        row = have.get(k)
        if row is None:
            db.add(model(**{key: k}, **vals, updated_at=now))
            n += 1
        elif any(getattr(row, f) != vals[f] for f in fields):
            for f in fields:
                setattr(row, f, vals[f])
            row.updated_at = now
            n += 1
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        log.info("priority inputs: another run wrote this batch first")
        return 0
    return n


async def refresh(db: AsyncSession, batch: int = BATCH) -> dict | None:
    """One full pass, then the classifications again for each change made meanwhile. None when another run is going
    (it is asked to apply the classifications again before it finishes)."""
    lock = single_flight.acquire(LOCK, LOCK_TTL)
    if lock is None:
        single_flight.request_rerun(LOCK, LOCK_TTL)
        log.info("priority inputs: another refresh is running; it applies any new classification before it ends")
        return None
    try:
        await cloud_accounts.migrate(db)
        got = await _pass(db, batch, lock)
        got["pruned"] = await _prune(db, batch, lock)
        for _ in range(MAX_RERUNS):   # checked after the pass wrote: a change saved before then is seen here
            if not single_flight.take_rerun(LOCK):
                break
            got["changed"] += await reapply(db)
        return got
    finally:
        single_flight.release(lock)


async def reapply(db: AsyncSession) -> int:
    """Every cloud resource's account classification as saved now (a few UPDATEs by the indexed key)."""
    classes = await cloud_accounts.load(db)
    now, n = datetime.now(timezone.utc), 0
    for level in cloud_accounts.LEVELS:
        keys = [k for k, v in classes.items() if v == level]
        if keys:
            n += (await db.execute(update(DevicePriority).where(
                DevicePriority.account_hash.in_(keys),
                or_(DevicePriority.criticality.is_(None), DevicePriority.criticality != level))
                .values(criticality=level, source=pi.SRC_ACCOUNT, updated_at=now))).rowcount or 0
    n += (await db.execute(update(DevicePriority).where(
        DevicePriority.account_hash.isnot(None), DevicePriority.account_hash.notin_(list(classes) or [""]),
        DevicePriority.criticality.isnot(None)).values(criticality=None, source=None, updated_at=now))).rowcount or 0
    await db.commit()
    return n


async def _prune(db: AsyncSession, batch: int, lock) -> int:
    """Rows of findings no longer open in Code, Web apps or Cloud, and of assets with none left (or gone), in batches."""
    gone = 0
    for model, col, link in (
            (FindingPriority, FindingPriority.finding_id, Finding.id == FindingPriority.finding_id),
            (DevicePriority, DevicePriority.device_id, Finding.device_id == DevicePriority.device_id)):
        live = exists(select(Finding.id).where(and_(link, Finding.status.in_(_OPEN), Finding.domain.in_(DOMAINS))))
        last = ""
        while True:
            ids = list((await db.execute(select(col).where(col > last).order_by(col).limit(batch))).scalars())
            if not ids:
                break
            stale = list((await db.execute(select(col).where(col.in_(ids), ~live))).scalars())
            if stale:
                gone += (await db.execute(delete(model).where(col.in_(stale)))).rowcount or 0
            await db.commit()
            single_flight.extend(lock, LOCK_TTL)
            last = ids[-1]
    if gone:
        log.info("priority inputs: dropped %d rows with nothing open left", gone)
    return gone


async def _pass(db: AsyncSession, batch: int, lock) -> dict:
    now = datetime.now(timezone.utc)
    site_env, site_repos = await _sites(db)
    repo_ids = await _repo_ids(db)
    ports, public = await _cloud_public(db)
    held: dict[str, set] = {}
    accounts: dict[str, tuple] = {}
    devices: dict[str, str] = {}   # device id -> domain
    last, seen, changed = "", 0, 0
    while True:
        rows = (await db.execute(
            select(Finding.id, Finding.device_id, Finding.domain, Finding.details, Finding.is_reachable,
                   Vulnerability.source.label("vsource"), Vulnerability.source_vuln_id.label("svid"),
                   Device.is_internet_exposed.label("exposed"))
            .join(Vulnerability, Vulnerability.id == Finding.vuln_id).join(Device, Device.id == Finding.device_id)
            .where(Finding.status.in_(_OPEN), Finding.domain.in_(DOMAINS), Finding.id > last)
            .order_by(Finding.id).limit(batch))).all()
        if not rows:
            break
        want = {}
        for r in rows:
            want[r.id] = _finding_row(r, ports, public)
            devices.setdefault(r.device_id, r.domain)
            if r.domain == "code":
                held.setdefault(r.device_id, set()).update(pi.holds(r.details))
            elif r.domain == "cloud" and r.device_id not in accounts:
                aid, name = pi.account_key(r.details)
                if aid or name:
                    accounts[r.device_id] = (aid, name, str((r.details or {}).get("provider") or "")[:32] or None)
        changed += await _write(db, FindingPriority, "finding_id", _FIELDS, want, now)
        single_flight.extend(lock, LOCK_TTL)
        seen += len(rows)
        last = rows[-1].id

    repo_high = {did for did, h in held.items() if pi.repo_criticality(h, [])[0] == "High"}
    repo_envs: dict[str, list] = {}
    for sid, names in site_repos.items():
        for name in names:
            for rid in repo_ids.get(name, []):
                repo_envs.setdefault(rid, []).append(site_env.get(sid))
    classes = await cloud_accounts.load(db)   # read as late as it can be; a change after this asks for a rerun
    dwant = {}
    for did, domain in devices.items():
        aid = name = prov = None
        if domain == "code":
            crit, src = pi.repo_criticality(held.get(did, set()), repo_envs.get(did, []))
        elif domain == "web":
            linked = [n for n in site_repos.get(did, ()) if any(r in repo_high for r in repo_ids.get(n, []))]
            crit, src = pi.site_criticality(linked, site_env.get(did))
        else:
            aid, name, prov = accounts.get(did, (None, None, None))
        key = search_hash(aid or name) if (aid or name) else None
        if domain == "cloud":
            crit, src = pi.account_criticality(classes, key)
        dwant[did] = {"criticality": crit, "source": src, "account_id": aid, "account": name, "provider": prov,
                      "account_hash": key}
    ids = list(dwant)
    for i in range(0, len(ids), batch):
        changed += await _write(db, DevicePriority, "device_id", _DFIELDS, {k: dwant[k] for k in ids[i:i + batch]}, now)
        single_flight.extend(lock, LOCK_TTL)
    log.info("priority inputs: %d open findings on %d assets, %d rows changed", seen, len(devices), changed)
    return {"findings": seen, "assets": len(devices), "changed": changed}
