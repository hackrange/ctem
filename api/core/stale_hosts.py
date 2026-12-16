"""Daily: a host that's gone loses its vulnerabilities; they're removed, not kept as history (Admin > Data retention).

Gone means both: no tool has seen it in N days (no scan, EDR check-in, directory logon, finding a tool still reports,
cloud inventory row or network probe answer), AND the network probe has found it silent for M days running and is still
trying it (no ping reply, nothing on the common ports; any answer restarts the count). 30 + 7 by default: 37 days at least. Every such host is put on the probe's list (api/core/netprobe.py), so
nothing is removed on a guess: a host the probe hasn't tried, or one with no internal address to try, keeps its
findings. A record a scanner, EDR or directory still lists stays, for the stale-record checks (retire it there); one
only the probe or a pentest ever reported is removed too, since no tool lists it to retire. A scanner reporting the
host again brings its findings back; a pentest result that old doesn't (api/integrations/horizon3_series.py)."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, delete, exists, or_, select, update

log = logging.getLogger("open-ctem.stale_hosts")

# Sources that keep no listing of their own to retire: a confirmed-gone device only they reported is deleted
NO_LISTING = (",netprobe,", ",horizon3,", ",horizon3,netprobe,")


def _quiet(col, cut):
    return or_(col.is_(None), col < cut)


def silent_for(cut, quiet_for):
    """Confirmed not live: silent to the probe since `quiet_for` without a break, and still tried in that time."""
    from api.models.device import Device
    return and_(Device.silent_since.is_not(None), Device.silent_since <= quiet_for,
                Device.probed_at.is_not(None), Device.probed_at >= quiet_for, _quiet(Device.alive_at, cut))


def gone(dev, cut, quiet_for) -> bool:
    """silent_for() for one loaded device."""
    def utc(v):
        return v if v is None or v.tzinfo else v.replace(tzinfo=timezone.utc)
    silent, probed, alive = utc(dev.silent_since), utc(dev.probed_at), utc(dev.alive_at)
    return bool(silent and silent <= quiet_for and probed and probed >= quiet_for and (alive is None or alive < cut))


async def cutoffs(db) -> tuple | None:
    """(unseen cut, probe quiet-for) from Admin > Data retention, or None when cleanup is off."""
    from api.core import retention
    cfg = await retention.load(db)
    if not cfg["enabled"]:
        return None
    now = datetime.now(timezone.utc)
    return now - timedelta(days=cfg["stale_host_days"]), now - timedelta(days=cfg["probe_within_days"])


def unseen(cut):
    """No tool has seen it since `cut`: the first half of "gone" (the probe's silence is the second)."""
    from api.models.cloud import CloudAsset
    from api.models.device import Device, NON_HOST_TYPES
    from api.models.vuln import Finding
    return and_(Device.device_type.not_in(NON_HOST_TYPES),
                *(_quiet(c, cut) for c in (Device.last_seen, Device.edr_last_seen, Device.ad_last_logon, Device.alive_at)),
                ~exists(select(Finding.id).where(Finding.device_id == Device.id, Finding.last_seen >= cut)),
                ~exists(select(CloudAsset.id).where(CloudAsset.device_id == Device.id, CloudAsset.seen_at >= cut,
                                                    CloudAsset.reported.is_not(True))))


async def prune(db, days: int | None = None) -> dict:
    from api.core import retention
    from api.models.device import Device
    from api.models.vuln import Finding
    cfg = await retention.load(db)
    if not cfg["enabled"]:
        return {"hosts": 0, "findings": 0, "probe_only": 0, "disabled": True}
    now = datetime.now(timezone.utc)
    cut = now - timedelta(days=int(days or cfg["stale_host_days"]))
    quiet_for = now - timedelta(days=cfg["probe_within_days"])
    confirmed = silent_for(cut, quiet_for)
    ids = (await db.execute(select(Device.id).where(unseen(cut), confirmed, exists(select(Finding.id).where(Finding.device_id == Device.id)))
                            .limit(100_000))).scalars().all()
    removed = 0
    for i in range(0, len(ids), 500):
        part = ids[i:i + 500]
        from api.scoring.dirty import mark_devices
        await mark_devices(db, part)   # their findings go: score again
        removed += (await db.execute(delete(Finding).where(Finding.device_id.in_(part)))).rowcount or 0
        await db.execute(update(Device).where(Device.id.in_(part)).values(open_findings=0, kev_findings=0, pruned_at=now))
    ghosts = (await db.execute(select(Device.id).where(Device.sources.in_(NO_LISTING), unseen(cut), confirmed)
                               .limit(100_000))).scalars().all()
    from api.models.risk import RiskScore, RiskScoreHistory
    for i in range(0, len(ghosts), 500):
        part = ghosts[i:i + 500]
        for model in (RiskScore, RiskScoreHistory):   # keyed by id, not a foreign key: they'd outlive the device
            await db.execute(delete(model).where(model.entity_type == "device", model.entity_id.in_(part)))
        await db.execute(delete(Device).where(Device.id.in_(part)))
    waiting = (await db.execute(select(Device.id).where(unseen(cut), ~confirmed,
                                                        exists(select(Finding.id).where(Finding.device_id == Device.id))).limit(100_000))).scalars().all()
    await db.commit()
    log.info("stale hosts: %d findings removed from %d hosts confirmed offline; %d devices only the probe or a pentest reported removed; "
             "%d unseen hosts kept until the probe confirms them", removed, len(ids), len(ghosts), len(waiting))
    return {"hosts": len(ids), "findings": removed, "probe_only": len(ghosts), "waiting_for_probe": len(waiting)}


async def candidates(db, limit: int = 20000) -> list[str]:
    """Internal addresses of unseen hosts with findings that the probe should try, so they can be confirmed gone."""
    from api.core import retention
    from api.core.location import subnet_of
    from api.models.device import Device
    from api.models.vuln import Finding
    cfg = await retention.load(db)
    if not cfg["enabled"]:
        return []
    cut = datetime.now(timezone.utc) - timedelta(days=cfg["stale_host_days"])
    rows = (await db.execute(select(Device.ip).where(unseen(cut), Device.subnet_hash.is_not(None),
                                                    exists(select(Finding.id).where(Finding.device_id == Device.id))).limit(limit))).scalars().all()
    return sorted({str(ip).strip() for ip in rows if subnet_of(ip)})
