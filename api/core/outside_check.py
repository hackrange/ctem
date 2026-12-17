"""The outside check: from the CTEM server (outside the network), what answers on our own public addresses.

Targets are only what the External Attack Surface lists as ours right now (live FortiGate WAN links, offices, cloud
addresses, ranges an admin added, up to /28 each): never an address typed in for the check. TCP is a plain connect,
closed at once (nothing sent). UDP sends one harmless, well-formed request per supported service and counts any reply:
a UDP port that doesn't answer may be open or filtered, so only "answered" is reported. SNMP is left out on purpose
(asking needs a community string, which is a password guess). Off until an admin turns it on (cloud.surface), audited."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import struct
from datetime import datetime, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.encryption import search_hash
from api.models.attack_surface import SurfaceExposure
from api.models.settings import AppSetting

log = logging.getLogger("open-ctem.outside-check")
SOURCE = "check"
KEYS = {"enabled": "outside_check_enabled", "tcp": "outside_check_tcp", "udp": "outside_check_udp",
        "last": "outside_check_last"}
DEFAULT_TCP = (21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 541, 1433, 1723, 3306, 3389, 4443, 5432, 5900,
               5985, 6379, 8080, 8443, 9200, 10443)
DEFAULT_UDP = (53, 123, 137, 500, 1900, 4500, 11211)
MAX_TCP, MAX_TARGETS, MAX_RANGE = 64, 4096, 28
CONCURRENCY, TCP_TIMEOUT, UDP_TIMEOUT = 64, 3.0, 2.5


def _ike() -> bytes:
    """An IKEv2 IKE_SA_INIT offer (AES-CBC-128, SHA2-256, DH group 14): any IPsec gateway replies, even to refuse it."""
    def transform(last, ttype, tid, attr=b""):
        return struct.pack("!BBHBBH", 0 if last else 3, 0, 8 + len(attr), ttype, 0, tid) + attr
    tr = (transform(False, 1, 12, struct.pack("!HH", 0x800E, 128)) + transform(False, 2, 5) + transform(False, 3, 12)
          + transform(True, 4, 14))
    prop = struct.pack("!BBHBBBB", 0, 0, 8 + len(tr), 1, 1, 0, 4) + tr
    sa = struct.pack("!BBH", 34, 0, 4 + len(prop)) + prop
    ke_data = os.urandom(256)
    ke = struct.pack("!BBHHH", 40, 0, 8 + len(ke_data), 14, 0) + ke_data
    nonce = os.urandom(32)
    ni = struct.pack("!BBH", 0, 0, 4 + len(nonce)) + nonce
    body = sa + ke + ni
    return os.urandom(8) + b"\x00" * 8 + struct.pack("!BBBBII", 33, 0x20, 34, 0x08, 0, 28 + len(body)) + body


def _dns() -> bytes:   # the root's name servers, no recursion asked
    return os.urandom(2) + struct.pack("!HHHHH", 0, 1, 0, 0, 0) + b"\x00" + struct.pack("!HH", 2, 1)


def _netbios() -> bytes:   # a node status query for "*"
    name = b"\x20" + b"CK" + b"A" * 30 + b"\x00"
    return os.urandom(2) + struct.pack("!HHHHH", 0, 1, 0, 0, 0) + name + struct.pack("!HH", 0x21, 1)


def _ssdp(ip: str) -> bytes:   # a unicast M-SEARCH names its target in HOST (UPnP Device Architecture 1.1)
    return f'M-SEARCH * HTTP/1.1\r\nHOST: {ip}:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n'.encode()


# Each takes the target address and returns the one request sent to it
UDP_PROBES = {
    53: lambda ip: _dns(),
    123: lambda ip: b"\x1b" + b"\x00" * 47,                                     # an NTP client request
    137: lambda ip: _netbios(),
    500: lambda ip: _ike(),
    1900: _ssdp,
    3478: lambda ip: struct.pack("!HHI", 1, 0, 0x2112A442) + os.urandom(12),   # a STUN binding request
    4500: lambda ip: b"\x00\x00\x00\x00" + _ike(),                                 # IKE over NAT-T
    11211: lambda ip: struct.pack("!HHHH", 1, 0, 1, 0) + b"version\r\n",
}


def parse_ports(text: str | None, allowed: set[int] | None = None, cap: int = MAX_TCP) -> list[int]:
    """'22, 80, 443' -> [22, 80, 443]; anything else is a ValueError naming it."""
    out: list[int] = []
    for p in str(text or "").replace(" ", "").split(","):
        if not p:
            continue
        if not p.isdigit() or not 0 < int(p) < 65536:
            raise ValueError(f"'{p[:10]}' isn't a port number")
        if allowed is not None and int(p) not in allowed:
            raise ValueError(f"UDP {p} isn't one of the ports with a safe request: {', '.join(map(str, sorted(allowed)))}")
        if int(p) not in out:
            out.append(int(p))
    if len(out) > cap:
        raise ValueError(f"at most {cap} ports")
    return out


async def settings(db: AsyncSession) -> dict:
    rows = {r.key: r.value for r in (await db.execute(select(AppSetting).where(AppSetting.key.in_(KEYS.values())))).scalars()}
    tcp = rows.get(KEYS["tcp"])
    udp = rows.get(KEYS["udp"])
    return {"enabled": rows.get(KEYS["enabled"]) == "1",
            "tcp": parse_ports(tcp) if tcp is not None else list(DEFAULT_TCP),
            "udp": parse_ports(udp, set(UDP_PROBES)) if udp is not None else list(DEFAULT_UDP),
            "last": rows.get(KEYS["last"]), "udp_supported": sorted(UDP_PROBES)}


async def save(db: AsyncSession, enabled: bool, tcp: list[int], udp: list[int]) -> None:
    want = {KEYS["enabled"]: "1" if enabled else "0", KEYS["tcp"]: ",".join(map(str, tcp)), KEYS["udp"]: ",".join(map(str, udp))}
    have = {r.key: r for r in (await db.execute(select(AppSetting).where(AppSetting.key.in_(want)))).scalars()}
    for k, v in want.items():
        if k in have:
            have[k].value = v
        else:
            db.add(AppSetting(key=k, value=v, is_sensitive=False))


def targets(items: list[dict]) -> list[str]:
    """Our current public addresses from the attack surface list, ranges up to /28 expanded, capped."""
    out: list[str] = []
    for i in items:
        if not i.get("ours") or not i.get("address") or i.get("cdn"):   # a CDN's edge carries other customers' sites too
            continue
        try:
            net = ipaddress.ip_network(i["address"], strict=False)
        except ValueError:
            continue
        if net.version != 4 or net.prefixlen < MAX_RANGE:
            continue
        hosts = [net.network_address] if net.prefixlen == 32 else list(net.hosts())
        out.extend(str(h) for h in hosts if h.is_global)
    return list(dict.fromkeys(out))[:MAX_TARGETS]


async def _tcp(ip: str, port: int) -> bool:
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), TCP_TIMEOUT)
    except (OSError, asyncio.TimeoutError):
        return False
    w.close()
    try:
        await w.wait_closed()
    except OSError:
        pass
    return True


class _Answer(asyncio.DatagramProtocol):
    def __init__(self, ip: str) -> None:
        self.ip, self.got = ip, asyncio.get_running_loop().create_future()

    def datagram_received(self, data, addr) -> None:
        if addr and addr[0] == self.ip and not self.got.done():
            self.got.set_result(True)

    def error_received(self, exc) -> None:
        if not self.got.done():
            self.got.set_result(False)


async def _udp(ip: str, port: int) -> bool:
    loop = asyncio.get_running_loop()
    try:
        transport, proto = await loop.create_datagram_endpoint(lambda: _Answer(ip), remote_addr=(ip, port))
    except OSError:
        return False
    try:
        transport.sendto(UDP_PROBES[port](ip))
        return bool(await asyncio.wait_for(proto.got, UDP_TIMEOUT))
    except (OSError, asyncio.TimeoutError):
        return False
    finally:
        transport.close()


async def probe(addresses: list[str], tcp: list[int], udp: list[int]) -> dict[str, list[str]]:
    """{address: ["tcp/443", "udp/500", ...]} for what answered."""
    sem = asyncio.Semaphore(CONCURRENCY)
    found: dict[str, list[str]] = {a: [] for a in addresses}

    async def one(ip: str, proto: str, port: int) -> None:
        async with sem:
            if await (_tcp(ip, port) if proto == "tcp" else _udp(ip, port)):
                found[ip].append(f"{proto}/{port}")
    jobs = [one(a, "tcp", p) for a in addresses for p in tcp] + [one(a, "udp", p) for a in addresses for p in udp if p in UDP_PROBES]
    await asyncio.gather(*jobs)
    return {a: sorted(v, key=lambda x: (x[:3], int(x[4:]))) for a, v in found.items()}


async def store(db: AsyncSession, source: str, results: dict[str, dict], now: datetime | None = None, prune: bool = True) -> None:
    """Replace a source's rows: one per address checked; addresses no longer checked are dropped (current only)."""
    now = now or datetime.now(timezone.utc)
    have = {r.ip_hash: r for r in (await db.execute(select(SurfaceExposure).where(SurfaceExposure.source == source))).scalars()}
    keep = set()
    for ip, res in results.items():
        h = search_hash(ip)
        keep.add(h)
        row = have.get(h)
        if row is None:
            row = SurfaceExposure(source=source, ip=ip, ip_hash=h, checked_at=now)
            db.add(row)
        row.ports, row.detail, row.checked_at = res.get("ports") or [], res.get("detail"), now
    gone = [h for h in have if h not in keep] if prune else []
    if gone:
        await db.execute(delete(SurfaceExposure).where(SurfaceExposure.source == source, SurfaceExposure.ip_hash.in_(gone)))


async def exposures(db: AsyncSession) -> dict[str, dict]:
    """{address: {"check": row, "shodan": row}} for the attack surface rows."""
    out: dict[str, dict] = {}
    for r in (await db.execute(select(SurfaceExposure))).scalars():
        out.setdefault(r.ip, {})[r.source] = {"ports": r.ports or [], "detail": r.detail or {}, "at": r.checked_at.isoformat()}
    return out


async def run(db: AsyncSession, force: bool = False) -> dict:
    """One outside check of every current public address of ours, when it's on (or an admin ran it now)."""
    from api.core import attack_surface as surf
    cfg = await settings(db)
    if not cfg["enabled"] and not force:
        return {"ran": False}
    addrs = targets(await surf.build(db))
    found = await probe(addrs, cfg["tcp"], cfg["udp"])
    await store(db, SOURCE, {a: {"ports": p} for a, p in found.items()})
    stamp = datetime.now(timezone.utc).isoformat()
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEYS["last"]))).scalar_one_or_none()
    summary = f"{stamp} {len(addrs)} addresses, {sum(1 for p in found.values() if p)} answering"
    if row is None:
        db.add(AppSetting(key=KEYS["last"], value=summary, is_sensitive=False))
    else:
        row.value = summary
    await db.commit()
    log.info("outside check: %s", summary)
    return {"ran": True, "addresses": len(addrs), "answering": sum(1 for p in found.values() if p)}
