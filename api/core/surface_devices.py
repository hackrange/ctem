"""The devices behind one public address on External IP Addresses: computer, who is signed in, its private
(RFC 1918) address, and that person's title and UPN from the directory. Only devices the viewer may see, only devices
the EDR saw behind the address in the last 24 hours (the same rule that counts them), and the directory details only
for people who may view identity data."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

MAX_DEVICES, MAX_ADDRESSES = 500, 1024
_PRIVATE = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))  # nosec - RFC 1918, not an address of ours
_IP = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def private_ips(text: str | None) -> list[str]:
    """The RFC 1918 addresses in a device's address field (it may hold several)."""
    out = []
    for m in _IP.findall(str(text or "")):
        try:
            a = ipaddress.ip_address(m)
        except ValueError:
            continue
        if any(a in n for n in _PRIVATE) and str(a) not in out:
            out.append(str(a))
    return out[:4]


def addresses(address: str | None) -> list[str]:
    """One address, or each address of a range up to MAX_ADDRESSES."""
    try:
        net = ipaddress.ip_network(str(address or ""), strict=False)
    except ValueError:
        return []
    if net.num_addresses == 1:
        return [str(net.network_address)]
    if net.num_addresses > MAX_ADDRESSES:
        return []
    return [str(h) for h in net]


async def people(db: AsyncSession, logins: set[str]) -> dict[str, dict]:
    """{login as the device reports it: {title, upn, name}} from the directory, matched by sAMAccountName or UPN."""
    from api.core.encryption import search_hash
    from api.core.user_match import bare
    from api.models.user import User
    short = {n: bare(n) for n in logins if n and bare(n)}
    if not short:
        return {}
    names = set(short.values())
    hashes = {search_hash(n) for n in names} | {search_hash(n.strip().lower()) for n in short}
    rows = (await db.execute(select(User).where(or_(func.lower(User.username).in_(names), User.upn_local_hash.in_(hashes),
                                                    User.upn_hash.in_(hashes))).limit(MAX_DEVICES * 2))).scalars().all()
    by: dict[str, dict] = {}
    for u in rows:
        info = {"title": u.title, "upn": u.upn, "name": u.display_name}
        for k in filter(None, [bare(u.username), bare(u.upn)]):
            if k not in by or u.title:   # a sAMAccountName shared by a login account and the directory person: the one with a title
                by[k] = info
    return {login: by[s] for login, s in short.items() if s in by}


async def devices(db: AsyncSession, scope: list, item: dict, with_people: bool) -> dict:
    from api.core.attack_surface import FRESH
    from api.core.encryption import search_hash
    from api.models.device import Device
    addrs = addresses(item.get("address"))
    hashes = [search_hash(a) for a in addrs]
    rows = []
    if hashes:
        since = datetime.now(timezone.utc) - FRESH
        rows = (await db.execute(select(Device).where(Device.public_ip_hash.in_(hashes), Device.edr_last_seen >= since, *scope)
                                 .order_by(Device.hostname).limit(MAX_DEVICES + 1))).scalars().all()
    who = await people(db, {d.last_login_user for d in rows if d.last_login_user}) if with_people else {}
    out = []
    for d in rows[:MAX_DEVICES]:
        p = who.get(d.last_login_user or "") or {}
        out.append({"id": str(d.id), "hostname": d.hostname, "user": d.last_login_user, "private_ips": private_ips(d.ip),
                    "public_ip": d.public_ip if len(addrs) > 1 else None,
                    "title": p.get("title"), "upn": p.get("upn"), "person": p.get("name"),
                    "seen": d.edr_last_seen.isoformat() if d.edr_last_seen else None})
    return {"address": item.get("address"), "name": item.get("name"), "isp": item.get("isp"), "asn": item.get("asn"),
            "people": item.get("people"), "counted": item.get("devices"), "devices": out, "more": len(rows) > MAX_DEVICES,
            "people_details": with_people, "zscaler_only": "CS" not in (item.get("tags") or []) and "ZS" in (item.get("tags") or [])}
