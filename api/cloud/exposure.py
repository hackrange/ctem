"""Shared cloud-exposure logic: every provider connector reduces its cloud to the same facts, and this module
matches instances to CTEM devices, records what each one exposes, and answers per port for scoring.

Reach per open port, strongest first:
  internet      a public IP and a firewall rule open to any address (0.0.0.0/0 or ::/0)
  any_internal  open to any address, but the instance has no public IP (reachable from the private network)
  restricted    open only to listed sources (CIDRs, other security groups, prefix lists)
A port no rule opens is closed. Only facts the cloud APIs return are used."""
from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

log = logging.getLogger("open-ctem.cloud")
ANY = ("0.0.0.0/0", "::/0", "*", "internet", "any")
RANK = {"internet": 3, "any_internal": 2, "restricted": 1}
_PROTO = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmp", "-1": "all", "all": "all", "*": "all",
          "tcp": "tcp", "udp": "udp", "icmp": "icmp", "icmpv6": "icmp"}


def proto(p) -> str:
    return _PROTO.get(str(p if p is not None else "all").lower(), str(p).lower()[:8])


def is_any(source: str | None) -> bool:
    return str(source or "").strip().lower() in ANY


@dataclass
class Opening:
    """One inbound allow: protocol, port range (None = all ports), and its sources."""
    proto: str
    lo: int | None
    hi: int | None
    sources: list[str]
    via: str


@dataclass
class Instance:
    provider: str
    resource_id: str
    name: str | None = None
    account: str | None = None
    region: str | None = None
    hostname: str | None = None                      # a DNS or host name to match on, when the cloud gives one
    private_ips: list[str] = field(default_factory=list)
    public_ips: list[str] = field(default_factory=list)
    openings: list[Opening] = field(default_factory=list)
    firewalls: list[dict] = field(default_factory=list)   # {"type", "id", "name"} of each attached cloud firewall
    tags: dict = field(default_factory=dict)              # the cloud's own key/value tags, kept as device tags
    # What it is: "instance" (a cloud VM), "server" (a machine elsewhere the cloud manages, like an Azure Arc server),
    # "website" (a web app or API gateway, found by its exact hostname, never a host's) or "resource" (a load balancer)
    kind: str = "instance"
    exposure: bool = True     # whether its openings decide the device's internet exposure (no: an on-prem Arc server)
    public: bool = False      # reachable from the internet by name even without a public IP we know (a web app)
    os: str | None = None     # the OS the cloud reports, for a machine

    def add_firewall(self, kind: str, fid: str | None, name: str | None = None) -> None:
        if fid and not any(f["id"] == fid for f in self.firewalls):
            self.firewalls.append({"type": kind, "id": str(fid)[:200], "name": (str(name)[:120] if name else None)})


def ports(inst: Instance) -> list[dict]:
    """The instance's open ports, each with its reach. Public only with a public IP."""
    out = []
    for o in inst.openings:
        if o.proto == "icmp":
            continue
        anyone = any(is_any(s) for s in o.sources)
        reach = ("internet" if inst.public_ips or inst.public else "any_internal") if anyone else "restricted"
        out.append({"proto": o.proto, "from": o.lo, "to": o.hi, "reach": reach,
                    "sources": sorted(set(o.sources))[:20], "via": o.via[:120]})
    out.sort(key=lambda p: (-RANK[p["reach"]], p["from"] if p["from"] is not None else -1))
    return out[:200]


def reach_of(port_list: list[dict], port: int, pr: str) -> tuple[str, dict | None]:
    """'internet', 'any_internal', 'restricted' or 'closed' for one port, and the rule that decided it."""
    best, why = "closed", None
    for p in port_list or []:
        if p["proto"] not in ("all", pr):
            continue
        lo, hi = p.get("from"), p.get("to")
        if lo is not None and not (lo <= port <= (hi if hi is not None else lo)):
            continue
        if RANK[p["reach"]] > RANK.get(best, 0):
            best, why = p["reach"], p
    return best, why


def describe_port(p: dict) -> str:
    rng = "all ports" if p.get("from") is None else (str(p["from"]) if p["from"] == p.get("to") else f"{p['from']}-{p['to']}")
    return f"{rng}/{p['proto']}"


def _ip_ok(ip) -> str | None:
    try:
        return str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        return None


_CREATE = {"server": "server", "website": "website", "resource": "cloud_resource"}   # else cloud_instance


def _nearest(rows: list, known_id: str | None):
    """One of several rows with the instance's address and name: the one it had, else the one an EDR reports
    on, then the one most feeds know, then the oldest. The same answer on every sync."""
    had = next((d for d in rows if known_id and str(d.id) == str(known_id)), None)
    if had is not None:
        return had
    return min(rows, key=lambda d: (not d.edr_active, -len([s for s in (d.sources or "").split(",") if s]),
                                    d.created_at is None, d.created_at, str(d.id)))


async def _match(db: AsyncSession, inst: Instance, known_id: str | None = None):
    """The CTEM device for an instance: a unique private-IP match, else a hostname or name match. A website or a
    cloud resource is only ever its own row (the one it had, else its exact name), never a host named like it."""
    from api.core.device_match import find_device
    from api.core.encryption import search_hash
    from api.models.device import Device, DeviceType
    from api.routes import device_query as dq
    if inst.kind in ("website", "resource"):
        if known_id and (dev := await db.get(Device, known_id)) is not None:
            return dev
        want = DeviceType.website if inst.kind == "website" else DeviceType.cloud_resource
        name = (inst.hostname or inst.name or "").strip().lower()
        return (await db.execute(select(Device).where(Device.device_type == want, func.lower(Device.hostname) == name)
                                 .order_by(Device.created_at))).scalars().first() if name else None
    hashes = [search_hash(ip) for ip in inst.private_ips if ip]
    if hashes:
        rows = (await db.execute(select(Device).where(Device.ip_hash.in_(hashes)))).scalars().all()
        if len(rows) == 1:
            return rows[0]
        if rows:   # same private IP in several networks: the name decides
            names = {(dq.short_name(n) or "").upper() for n in (inst.hostname, inst.name) if n}
            named = [d for d in rows if (dq.short_name(d.hostname) or "").upper() in names]
            if named:   # never None here: that made a new row for the instance on every sync
                return _nearest(named, known_id)
            # the address is some other machine's now (reused): the name decides
    for n in (inst.hostname, inst.name):
        if n:
            d = await find_device(db, n)
            if d is not None:
                return d
    return None


async def store(db: AsyncSession, integration_id: str, instances: list[Instance], create_devices: bool = True,
                keep_regions: set[str] | frozenset = frozenset()) -> int:
    """Record every instance, match it to a device, set the device's exposure; forget instances that are gone.
    keep_regions: regions this run couldn't read, whose instances weren't seen but aren't gone either."""
    from api.core.device_match import add_source, host_os, type_from_os
    from api.core.encryption import search_hash
    from api.models.cloud import CloudAsset
    from api.models.device import Device, DeviceType
    started, count, tag_cache = datetime.now(timezone.utc), 0, {}
    for inst in instances:
        inst.private_ips = [ip for ip in (_ip_ok(x) for x in inst.private_ips) if ip][:20]
        inst.public_ips = [ip for ip in (_ip_ok(x) for x in inst.public_ips) if ip][:20]
        port_list = ports(inst)
        exposed = any(p["reach"] == "internet" for p in port_list)
        row = (await db.execute(select(CloudAsset).where(CloudAsset.provider == inst.provider,
                                                         CloudAsset.resource_id == inst.resource_id[:512]))).scalar_one_or_none()
        if row is None:
            row = CloudAsset(provider=inst.provider, resource_id=inst.resource_id[:512], integration_id=integration_id,
                             seen_at=started)
            db.add(row)
        dev = await _match(db, inst, row.device_id)
        if dev is None and create_devices and (inst.hostname or inst.name):
            dev = Device(hostname=(inst.hostname or inst.name)[:253], device_type=DeviceType(_CREATE.get(inst.kind, "cloud_instance")),
                         source=inst.provider)
            if inst.private_ips:
                dev.ip, dev.ip_hash = inst.private_ips[0], search_hash(inst.private_ips[0])
            db.add(dev)
            await db.flush()
        if dev is not None:
            add_source(dev, inst.provider)
            if inst.os and not dev.os and inst.kind in ("instance", "server"):   # the EDR's or scanner's OS wins
                dev.os = host_os(None, inst.os[:128])
            if inst.kind in ("instance", "server") and dev.device_type in (DeviceType.workstation, DeviceType.unknown, None) and \
                    type_from_os(dev.os, DeviceType.server) == DeviceType.server:
                dev.device_type = DeviceType.server   # a cloud VM isn't a laptop (a cloud desktop's Windows 11 still says so)
            if inst.exposure:
                dev.is_internet_exposed = exposed
            await _sync_cloud_tags(db, dev, inst, tag_cache)
        row.integration_id, row.account, row.region = integration_id, (inst.account or "")[:128] or None, (inst.region or "")[:64] or None
        row.name = (inst.name or "")[:255] or None
        row.private_ips, row.public_ips, row.ports, row.internet_exposed = inst.private_ips, inst.public_ips, port_list, exposed
        row.firewalls = inst.firewalls[:50]
        row.device_id, row.seen_at = (str(dev.id) if dev is not None else None), started
        mark_seen(row, inst.provider, started, {"tags": _tag_dict(inst)})
        count += 1
        if count % 200 == 0:
            await db.commit()
    keep = [CloudAsset.region.is_(None) | CloudAsset.region.not_in(sorted(keep_regions))] if keep_regions else []
    gone = (await db.execute(select(CloudAsset).where(CloudAsset.integration_id == integration_id,
                                                      CloudAsset.seen_at < started, *keep))).scalars().all()
    for g in gone:   # terminated instances: their device is no longer exposed through this cloud
        if g.device_id:
            dev = await db.get(Device, g.device_id)
            if dev is not None and g.internet_exposed:
                dev.is_internet_exposed = False
    if gone:
        from api.scoring.dirty import mark_devices
        await mark_devices(db, [g.device_id for g in gone])   # its cloud firewall no longer counts
        await db.execute(delete(CloudAsset).where(CloudAsset.id.in_([g.id for g in gone])))
    await db.commit()
    log.info("cloud %s: %d instances, %d gone", integration_id, count, len(gone))
    return count


def _tag_dict(inst: Instance) -> dict:
    """The instance's own tags, for the inventory and an alert's device panel (AWS's reserved aws: keys dropped)."""
    from api.cloud.reported import clean_tags
    return clean_tags(inst.tags)


def mark_seen(row, source: str, when: datetime, details: dict) -> None:
    """A cloud API read it: the row is the API's, this source saw it now, and its facts win over a reporter's."""
    row.reported = False
    row.seen_by = {**(row.seen_by or {}), source: when.isoformat()}
    row.details = {**(row.details or {}), **{k: v for k, v in details.items() if v}}


def tag_names(inst: Instance) -> set[str]:
    """The instance's cloud tags as CTEM tag names, "aws:ITOwner:Jeff Davis", for Tag mapping to read."""
    from api.core.device_tags import clean
    out = set()
    for k, v in list((inst.tags or {}).items())[:60]:
        key, val = clean(str(k)), clean(str(v)) if v not in (None, "") else None
        if not key or key.lower().startswith("aws:"):   # AWS's own reserved keys (CloudFormation ids...) are noise
            continue
        name = clean(f"{inst.provider}:{key}:{val}" if val else f"{inst.provider}:{key}")
        if name:
            out.add(name)
    return out


async def _sync_cloud_tags(db: AsyncSession, dev, inst: Instance, cache: dict) -> None:
    """Make the device's tags under this provider's prefix exactly the instance's current tags."""
    from api.core.device_tags import sync_tags
    await db.flush()
    await sync_tags(db, dev.id, tag_names(inst), (f"{inst.provider}:",), inst.provider, cache)


async def for_device(db: AsyncSession, device_id: str) -> list[dict]:
    """Every cloud record for a device, for the device page and for scoring."""
    from api.models.cloud import CloudAsset
    rows = (await db.execute(select(CloudAsset).where(CloudAsset.device_id == str(device_id),
                                                      CloudAsset.reported.is_not(True)))).scalars().all()
    return [{"provider": r.provider, "account": r.account, "region": r.region, "resource_id": r.resource_id,
             "name": r.name, "private_ips": r.private_ips, "public_ips": r.public_ips, "ports": r.ports,
             "firewalls": r.firewalls or [],
             "internet_exposed": r.internet_exposed, "seen_at": r.seen_at.isoformat() if r.seen_at else None} for r in rows]
