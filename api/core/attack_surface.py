"""External Attack Surface: every public address and internet-facing name the organization has, in one list.

  cloud     the cloud connectors' public addresses and endpoints (cloud_assets): instances, load balancers, NAT
            gateways, gateways, CloudFront, API gateways, web apps. Their internet-open ports come from the cloud's
            own firewall rules where CTEM reads them.
  range     public ranges an admin adds (an office's internet line, a firewall's WAN address), one by one or pasted.
  office    shared egress: a public address that 3 or more people's devices go out from (the EDR reports each
            device's public address). Several people behind one address is an office, so it is listed. The published
            ranges of cloud security proxies (traffic leaving through the proxy's cloud, not an office) are left out,
            and an admin can mark any other address not ours (a hotel, a carrier); that keeps it off the list.
Read-only here: changes come from api/routes/attack_surface.py, audited."""
from __future__ import annotations

import csv
import io
import ipaddress
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

SHARED_MIN = 3          # people behind one public address before it counts as an office
FRESH = timedelta(hours=24)   # public addresses change often: only a device the EDR saw this recently says where it is now
MAX_RANGES = 5000
MAX_PASTE = 2000        # lines in one paste
MIN_PREFIX = {4: 22, 6: 48}   # the widest range accepted: an office or a firewall's, never a provider's block

# Published egress ranges of cloud security proxies: traffic from them is the proxy's cloud, not an office's line
PROXY_RANGES = tuple(ipaddress.ip_network(n) for n in (
    # Zscaler (config.zscaler.com, ZIA and ZPA public service edges)
    "165.225.0.0/16", "136.226.0.0/16", "147.161.0.0/16", "170.85.0.0/16", "104.129.192.0/20", "185.46.212.0/22",
    "199.168.148.0/22", "8.25.203.0/24", "64.215.22.0/24", "137.83.128.0/18", "94.188.131.0/25", "213.52.102.0/24",
    "101.2.192.0/18", "112.137.170.0/24", "124.248.141.0/24", "197.98.201.0/24", "211.144.19.0/24", "220.243.154.0/23",
    "221.122.91.0/24", "185.211.32.0/22", "153.11.0.0/16", "148.64.0.0/16",
    # Netskope (NewEdge)
    "163.116.128.0/17", "162.10.0.0/17",
    # Cloudflare WARP and Zero Trust egress
    "104.28.0.0/16",
))


@dataclass
class Item:
    key: str                         # stable row id: "cloud:<asset id>:<ip>", "range:<id>", "office:<hash>"
    source: str                      # cloud, range, office
    address: str | None = None       # an address or a range
    hostname: str | None = None      # an internet-facing name (a website, an API endpoint)
    name: str | None = None
    provider: str | None = None
    account: str | None = None
    region: str | None = None
    kind: str | None = None          # instance, resource, website, range, office
    internet_ports: list[str] = field(default_factory=list)
    people: int | None = None        # people whose devices go out from it (offices; ranges too when known)
    devices: int | None = None
    ours: bool = True                # False: an admin marked a shared address not ours
    ref: str | None = None           # what a change acts on: the range id, or the egress address hash
    owner: str | None = None         # who the block is registered to (RDAP): the ISP, or the customer it reassigned it to
    netname: str | None = None
    block: str | None = None
    country: str | None = None
    seen: str | None = None          # an office: when the EDR last saw a device behind it (ISO, GMT)


def proxy(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in PROXY_RANGES)


def check_range(text: str) -> str:
    """One public address or range, normalized ("203.0.113.8/29"); ValueError says why it isn't accepted."""
    raw = str(text or "").strip()
    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        raise ValueError(f"{raw[:60]!r} isn't an address or a range") from None
    if not net.is_global or net.is_multicast:
        raise ValueError(f"{net} isn't a public range")
    if net.prefixlen < MIN_PREFIX[net.version]:
        raise ValueError(f"{net} is wider than /{MIN_PREFIX[net.version]}: add an office's or a firewall's own range")
    return str(net)


def parse_paste(text: str) -> tuple[list[tuple[str, str | None]], list[str]]:
    """Ranges from pasted text: one per line, "range[, label]", or a firewall export of
    "device","interface","address","mask" (the interface's own address is added, labeled device and interface).
    Returns (ranges, problems); private and too-wide entries are problems, not errors."""
    out, bad, seen = [], [], set()
    for row in list(csv.reader(io.StringIO(str(text or ""))))[:MAX_PASTE]:
        row = [c.strip() for c in row if c is not None]
        if not row or not any(row) or row[0].startswith("#"):
            continue
        if len(row) >= 4 and _is_ip(row[2]):
            cand, label = row[2], f"{row[0]} {row[1]}".strip()
        else:
            cand, label = row[0], (", ".join(row[1:]) or None)
        try:
            cidr = check_range(cand)
        except ValueError as e:
            bad.append(str(e))
            continue
        if cidr not in seen:
            seen.add(cidr)
            out.append((cidr, (label or None) and label[:120]))
    return out, bad


def first_address(address: str | None) -> str:
    """An address, or a range's first address (what a registration lookup asks about)."""
    try:
        return str(ipaddress.ip_network(str(address), strict=False).network_address)
    except ValueError:
        return ""


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


async def _cloud(db: AsyncSession) -> list[Item]:
    from api.models.cloud import CloudAsset
    from api.models.device import Device
    out = []
    rows = (await db.execute(select(CloudAsset, Device.hostname).outerjoin(Device, Device.id == CloudAsset.device_id))).all()
    for a, host in rows:
        ports = sorted({f"{p.get('from')}/{p.get('proto')}" if p.get("from") == p.get("to") else
                        f"{p.get('from') or 'all'}-{p.get('to') or ''}/{p.get('proto')}"
                        for p in a.ports or [] if p.get("reach") == "internet"})
        base = dict(source="cloud", name=a.name, provider=a.provider, account=a.account, region=a.region,
                    kind=_kind(a), internet_ports=ports)
        for ip in a.public_ips or []:
            out.append(Item(key=f"cloud:{a.id}:{ip}", address=str(ip), **base))
        if not a.public_ips and base["kind"] == "website" and host:
            out.append(Item(key=f"cloud:{a.id}", hostname=str(host)[:253], **base))
    return out


def _kind(a) -> str:
    rid = str(a.resource_id or "").lower()
    if "/cloudfront/" in rid or "/apigateway/" in rid or "microsoft.web/sites" in rid or "microsoft.apimanagement" in rid:
        return "website"
    if rid.startswith(("i-", "ocid1.instance")) or "/virtualmachines/" in rid:
        return "instance"
    return "resource"


async def _ranges(db: AsyncSession) -> list[Item]:
    from api.models.attack_surface import SurfaceRange
    rows = (await db.execute(select(SurfaceRange).order_by(SurfaceRange.created_at))).scalars().all()
    return [Item(key=f"range:{r.id}", source="range", address=r.cidr, name=r.label, kind="range", ref=r.id) for r in rows]


async def _offices(db: AsyncSession) -> list[Item]:
    """Public addresses 3 or more people's devices go out from now (the EDR's view of each device's public address,
    from devices it saw in the last FRESH: an older address may belong to someone else by now)."""
    from api.models.attack_surface import EgressDecision
    from api.models.device import Device
    now_on = (Device.public_ip_hash.is_not(None), Device.edr_last_seen >= datetime.now(timezone.utc) - FRESH)
    groups = (await db.execute(
        select(Device.public_ip_hash, func.count(func.distinct(Device.last_login_user_hash)), func.count(), func.max(Device.edr_last_seen))
        .where(*now_on).group_by(Device.public_ip_hash)
        .having(func.count(func.distinct(Device.last_login_user_hash)) >= SHARED_MIN))).all()
    if not groups:
        return []
    hashes = [g[0] for g in groups]
    ips = dict((await db.execute(select(Device.public_ip_hash, func.min(Device.public_ip))
                                 .where(*now_on, Device.public_ip_hash.in_(hashes)).group_by(Device.public_ip_hash))).all())
    decided = dict((await db.execute(select(EgressDecision.ip_hash, EgressDecision.ours)
                                     .where(EgressDecision.ip_hash.in_(hashes)))).all())
    out = []
    for h, people, devices, seen in groups:
        ip = ips.get(h)
        if not ip or proxy(str(ip)):
            continue
        out.append(Item(key=f"office:{h}", source="office", address=str(ip), name="Shared by people's devices (an office)",
                        kind="office", people=int(people), devices=int(devices), ours=decided.get(h, True), ref=h,
                        seen=seen.isoformat() if seen else None))
    return out


def _merge(cloud: list[Item], ranges: list[Item], offices: list[Item]) -> list[Item]:
    """An office address inside a listed range or cloud address adds its people to that row instead of its own."""
    nets = [(ipaddress.ip_network(r.address, strict=False), r) for r in ranges if r.address]
    by_ip = {c.address: c for c in cloud if c.address}
    out = list(cloud) + list(ranges)
    for o in offices:
        a = ipaddress.ip_address(o.address)
        host = by_ip.get(o.address) or next((r for n, r in nets if a in n), None)
        if host is not None and o.ours:
            host.people, host.devices = (host.people or 0) + (o.people or 0), (host.devices or 0) + (o.devices or 0)
            continue
        out.append(o)
    return out


async def build(db: AsyncSession) -> list[dict]:
    """The whole list, monitored first (most people, then internet-open ports), then what was marked not ours."""
    from api.enrichment import rdap
    items = _merge(await _cloud(db), await _ranges(db), await _offices(db))
    nets = await rdap.known(db)
    for i in items:
        hit = rdap.covering(nets, first_address(i.address)) if i.address else None
        if hit and hit["owner"]:
            i.owner, i.netname, i.block, i.country = hit["owner"], hit["netname"], hit["block"], hit["country"]
    items.sort(key=lambda i: (not i.ours, -(i.people or 0), -len(i.internet_ports), i.source, i.address or i.hostname or ""))
    return [asdict(i) for i in items]


def summary(items: list[dict]) -> dict:
    ours = [i for i in items if i["ours"]]
    return {"total": len(ours), "cloud": sum(1 for i in ours if i["source"] == "cloud"),
            "ranges": sum(1 for i in ours if i["source"] == "range"), "offices": sum(1 for i in ours if i["source"] == "office"),
            "internet_ports": sum(1 for i in ours if i["internet_ports"]), "not_ours": len(items) - len(ours)}
