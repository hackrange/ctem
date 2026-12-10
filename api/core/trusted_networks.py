"""Admin > Risk model > Trusted networks: the company's own public addresses (office and VPN egress). A sign-in alert
whose sign-in came from one is read as the person's own, and a hunt is told the address is the company's, never an
attacker's. Kept as a list of networks in one setting; nothing outside CTEM is asked."""
from __future__ import annotations

import ipaddress
import json

from sqlalchemy import select

from api.core.ssrf import INTERNAL_NETS

KEY = "trusted_networks"
MAX = 100
MIN_PREFIX = {4: 16, 6: 32}   # no wider than a /16 (IPv4) or a /32 (IPv6): a trusted range that big trusts strangers
_INTERNAL = [*INTERNAL_NETS, ipaddress.ip_network("100.64.0.0/10")]   # the shared internal ranges, plus carrier-grade NAT


def parse(values) -> list[str]:
    """Each entry as a network ("203.0.113.7" becomes "203.0.113.7/32"); ValueError names the first bad one."""
    out = []
    for v in values or []:
        s = str(v or "").strip()
        if not s:
            continue
        try:
            n = ipaddress.ip_network(s, strict=False)
        except ValueError:
            raise ValueError(f"{s[:60]} is not an IP address or network") from None
        if n.prefixlen < MIN_PREFIX[n.version]:
            raise ValueError(f"{n} is too wide: use /{MIN_PREFIX[n.version]} or narrower")
        if any(n.subnet_of(p) for p in _INTERNAL if p.version == n.version) or n.is_loopback or n.is_link_local \
                or n.is_multicast or n.is_unspecified:
            raise ValueError(f"{n} is an internal range; list the public addresses people sign in from")
        if str(n) not in out:
            out.append(str(n))
    if len(out) > MAX:
        raise ValueError(f"at most {MAX} networks")
    return out


async def load(db) -> list:
    from api.models.settings import AppSetting
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()
    try:
        return [ipaddress.ip_network(x) for x in json.loads(row.value or "[]")] if row else []
    except (ValueError, TypeError):
        return []


async def save(db, values) -> tuple[list[str], list[str]]:
    from api.models.settings import AppSetting
    new = parse(values)
    row = (await db.execute(select(AppSetting).where(AppSetting.key == KEY))).scalar_one_or_none()
    before = [str(n) for n in await load(db)]
    if row is None:
        db.add(AppSetting(key=KEY, value=json.dumps(new)))
    else:
        row.value = json.dumps(new)
    return before, new


def trusted(nets, ip) -> bool:
    try:
        a = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in nets)
