"""One device row per host, however each source spells the name."""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

_CHUNK = 500
# Apps and cloud resources, keyed by their own ids; never matched to a host by name
NOT_HOSTS = frozenset({"rapid7_appsec", "rapid7_cloudsec"})


def _is_ip(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def host_key(name: str | None) -> str | None:
    """DESKTOP001, desktop001$ and desktop001.ad.acme.example all become desktop001."""
    name = (name or "").strip().lower()
    if not name:
        return None
    if _is_ip(name):
        return name[:253]
    return name.split(".", 1)[0].rstrip("$")[:253] or None


def _domain(name: str | None) -> str | None:
    name = (name or "").strip().lower().rstrip(".")
    if not name or "." not in name or _is_ip(name):
        return None
    return name.split(".", 1)[1]


def device_domain(dev) -> str | None:
    return _domain(dev.fqdn) or _domain(dev.hostname)


def _dns_name(name: str | None) -> str | None:
    """A DNS domain (ad.acme.example), not a NetBIOS one (ACME) or an address."""
    name = (name or "").strip().lower().rstrip(".")
    return name[:253] if "." in name and not _is_ip(name) else None


def device_domains(dev) -> list[str]:
    """Its name's domain and the EDR's machine domain, which differ when DNS and AD don't match (disjoint namespace)."""
    out = [d for d in (device_domain(dev), _dns_name(getattr(dev, "edr_domain", None))) if d]
    return list(dict.fromkeys(out))


def fits_domain(ours: str | None, dev) -> bool:
    """A name in domain `ours` can be this device: no domain on either side, or one of its domains is related."""
    doms = device_domains(dev)
    return not doms or any(same_domain(ours, d) for d in doms)


def same_domain(a: str | None, b: str | None) -> bool:
    """ad.acme.example and acme.example are one namespace; acme.example and acme.cloud aren't."""
    if a is None or b is None:
        return True
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def _named(name: str | None) -> str | None:
    """A name's domain when it's a DNS one: a single label (WORKGROUP, a NetBIOS domain, or "none", which an
    endpoint tool reports for a machine in no domain) says nothing about where the host lives."""
    dom = _domain(name)
    return dom if dom and "." in dom else None


_ADDRESS_NAME = re.compile(r"ip-\d{1,3}(-\d{1,3}){3}")


def address_named(key: str | None) -> bool:
    """ip-10-0-0-5 (or a bare address) is the address spelled as a name: it's no second witness to the address."""
    return not key or _is_ip(key) or bool(_ADDRESS_NAME.fullmatch(key))


def same_machine(ip_hash: str | None, mac: str | None, other_ip_hash: str | None, other_mac: str | None) -> bool:
    """Two rows of one name are one machine: the same MAC, or the same address with no MAC to say otherwise.
    Two different MACs keep them apart whatever the address (the same private range in two networks)."""
    a, b = normalize_mac(mac), normalize_mac(other_mac)
    if a and b:
        return a == b
    return bool(ip_hash) and ip_hash == other_ip_hash


def _pick(candidates: list, name: str, fqdn: str | None = None, ip_hash: str | None = None, mac: str | None = None):
    """A host row: exact name first, then one whose domain fits ours, AD-joined first, oldest first. With an
    address (ip_hash, mac) and no domain that fits, the row of that name at that address: one machine a scanner
    knows under two unrelated DNS names (its corporate name and its cloud-internal one). A website,
    repository or cloud resource shares a host's short name but is never a host (app.acme.example the site is not
    app.ad.acme.example the server), so one is returned only by its exact name, and only when no host row fits."""
    from api.models.device import DeviceType, NON_HOST_TYPES
    wanted = {n.strip().lower() for n in (name, fqdn) if n}

    def exact(rows):
        return next((d for d in rows if (d.hostname or "").lower() in wanted or (d.fqdn or "").lower() in wanted), None)
    hosts = [d for d in candidates if d.device_type not in NON_HOST_TYPES]
    if (dev := exact(hosts)) is not None:
        return dev
    ours = _named(fqdn) or _named(name)
    fits = [d for d in hosts if fits_domain(ours, d)]
    if fits:
        return min(fits, key=lambda d: (not d.ad_joined, d.created_at is None, d.created_at))
    if (ip_hash or mac) and not address_named(host_key(name) or host_key(fqdn)):
        near = [d for d in hosts if same_machine(ip_hash, mac, d.ip_hash, d.mac_address)]
        if near:
            return min(near, key=lambda d: (not d.ad_joined, d.created_at is None, d.created_at))
    return exact([d for d in candidates if d.device_type == DeviceType.website])


async def find_device(db: AsyncSession, hostname: str | None, fqdn: str | None = None,
                      ip: str | None = None, mac: str | None = None):
    """ip, mac: the address the feed saw the host at, for a name in a domain no row of that name is in."""
    from api.models.device import Device

    key = host_key(hostname) or host_key(fqdn)
    if key is None:
        return None
    rows = list((await db.execute(select(Device).where(Device.host_key == key))).scalars())
    ip_hash = None
    if ip and isinstance(ip, str) and _is_ip(ip.strip()):
        from api.core.encryption import search_hash
        ip_hash = search_hash(ip.strip())
    return _pick(rows, hostname or fqdn, fqdn, ip_hash, mac if isinstance(mac, str) else None)


async def find_devices(db: AsyncSession, items: Iterable) -> dict:
    """Bulk find_device over names or (name, fqdn) pairs: {name: Device} for every match."""
    from api.models.device import Device

    pairs = {}
    for it in items:
        name, fqdn = (it, None) if isinstance(it, str) else it
        if host_key(name):
            pairs.setdefault(name, fqdn)
    keys = list({host_key(n) for n in pairs})
    by_key: dict[str, list] = {}
    for i in range(0, len(keys), _CHUNK):
        for dev in (await db.execute(select(Device).where(Device.host_key.in_(keys[i:i + _CHUNK])))).scalars():
            by_key.setdefault(dev.host_key, []).append(dev)
    out = {}
    for name, fqdn in pairs.items():
        dev = _pick(by_key.get(host_key(name), []), name, fqdn)
        if dev is not None:
            out[name] = dev
    return out


def remember_fqdn(dev, name: str | None) -> None:
    if not dev.fqdn and _domain(name):
        dev.fqdn = name.strip().lower()[:512]


# Short codes for the inventory's Sources column
# Display order too: directory, then scanners, then EDR
SOURCE_SLUG = re.compile(r"[a-z0-9_]{1,64}")   # a feed's name as stored in Device.sources (",a,b,")
SOURCE_CODES = {"ldap": "AD", "rapid7_insightvm": "R7", "crowdstrike": "CS", "qualys": "QL",
                "msdefender": "MDE", "sentinelone": "S1", "cortex_xdr": "XDR", "tanium": "TAN",
                "guardicore": "GC", "zscaler": "ZC", "rapid7_appsec": "R7-APP", "rapid7_cloudsec": "R7-CLOUD",
                "aws": "AWS", "azure": "AZ", "oci": "OCI",
                "github_code_review": "GCR", "okta": "OKTA"}


def source_list(dev) -> list[str]:
    return [s for s in (dev.sources or "").split(",") if s]


def add_source(dev, name: str | None, seen=True) -> None:
    """Remember every feed that reported this device; stored as ",a,b," so filters can LIKE it. seen: when that feed
    last heard from it (True for now, a datetime for the feed's own time, False when nothing reported just now)."""
    have = source_list(dev)
    if name and name not in have:
        dev.sources = "," + ",".join(sorted(have + [name])) + ","
    if name and seen is not False:
        from api.core.source_seen import note
        note(dev, name, seen if isinstance(seen, datetime) else None)


_GUEST_OS = re.compile(r"\b(wsl\s*\d*(\.\d+)*|windows subsystem for linux)\b", re.I)
_CLIENT_OS = re.compile(r"\b(windows\s+(7|8(\.1)?|10|11)|mac\s*os|macos|os x)\b", re.I)


def is_guest_os(os_name: str | None) -> bool:
    """A subsystem a scanner fingerprinted inside the host (WSL), not the host's own OS."""
    return bool(_GUEST_OS.search(os_name or ""))


def host_os(current: str | None, reported: str | None) -> str | None:
    """The OS to keep when a source reports one. A scanner that fingerprints WSL on a Windows machine reports
    'WSL 2.0': that's a subsystem, so the host's own OS (from the EDR or the directory) stays."""
    reported = (reported or "").strip()[:128] or None
    if reported is None:
        return current
    if is_guest_os(reported):
        return current if current and not is_guest_os(current) else "Windows"
    return reported


def type_from_os(os_name: str | None, current):
    """Windows Server, Domain Controller and friends are servers, and Windows 10/11 and macOS are workstations,
    whatever the feed assumed."""
    from api.models.device import DeviceType

    text = (os_name or "").lower()
    if "server" in text or "domain controller" in text:
        return DeviceType.server
    if _CLIENT_OS.search(text) and current in (DeviceType.server, DeviceType.unknown, None):
        return DeviceType.workstation
    return current


_HEX = re.compile(r"[^0-9a-f]")


def normalize_mac(v: str | None) -> str | None:
    """One spelling for a MAC however a feed writes it (A4-BB-6D-52-EC-3B, a4bb.6d52.ec3b, A4:BB:...): lowercase and
    colon-separated. Anything that isn't 12 hex digits is kept as sent (trimmed), so nothing a feed reports is lost."""
    raw = str(v or "").strip()
    if not raw:
        return None
    digits = _HEX.sub("", raw.lower())
    if len(digits) == 12:
        return ":".join(digits[i:i + 2] for i in range(0, 12, 2))
    return raw[:17]


_SERVER_CHASSIS = re.compile(r"rack|server|blade|multi-system|expansion|main system", re.I)
_CLIENT_CHASSIS = re.compile(r"laptop|notebook|desktop|tower|all.in.one|tablet|portable|convertible|detachable|hand ?held|mini pc", re.I)
_DESKTOP_LINUX = re.compile(r"\b(desktop|workstation|mint|elementary|pop!?_?os|manjaro|zorin|chrome ?os|kubuntu|xubuntu)\b", re.I)


def kind_from_inventory(os_name: str | None, platform: str | None, chassis: str | None, virtual: bool | None):
    """An endpoint agent's best guess at what a host is, for a host it sees first (it used to make every one a
    workstation, so a Linux server stayed one for good). The OS name wins, then the chassis, then the platform:
    Linux is a server unless it's a desktop distro or a laptop."""
    from api.models.device import DeviceType
    t = type_from_os(os_name, None)
    if t is not None:
        return t
    if chassis and _SERVER_CHASSIS.search(chassis):
        return DeviceType.server
    if chassis and _CLIENT_CHASSIS.search(chassis):
        return DeviceType.workstation
    plat = (platform or "").lower()
    if "linux" in plat or any(w in (os_name or "").lower() for w in ("linux", "ubuntu", "red hat", "rhel", "centos", "debian", "suse")):
        return DeviceType.workstation if _DESKTOP_LINUX.search(os_name or "") else DeviceType.server
    return DeviceType.workstation


def server_evidence(os_name: str | None, platform: str | None, chassis: str | None, virtual: bool | None) -> bool:
    """Strong enough to change a host already typed workstation: a server chassis, or a Linux VM no client chassis
    or desktop distro speaks against. A client OS (Windows 10/11, macOS) never counts, or feeds would flip it."""
    if _CLIENT_OS.search(os_name or ""):
        return False
    if chassis and _SERVER_CHASSIS.search(chassis):
        return True
    if chassis and _CLIENT_CHASSIS.search(chassis):
        return False
    return bool(virtual) and "linux" in (platform or "").lower() and not _DESKTOP_LINUX.search(os_name or "")



# What firmware says when nobody set a serial: never a match for anything
_JUNK_SERIALS = frozenset({"NONE", "NULL", "N/A", "NA", "DEFAULT STRING", "TO BE FILLED BY O.E.M.", "SYSTEM SERIAL NUMBER",
                           "CHASSIS SERIAL NUMBER", "NOT SPECIFIED", "NOT APPLICABLE", "INVALID", "UNKNOWN", "0123456789",
                           "123456789", "1234567890", "SERIAL", "O.E.M.", "OEM", "DEFAULT"})
_SERIAL_OK = re.compile(r"^[A-Z0-9][A-Z0-9._/ -]{3,63}$")


def clean_serial(value) -> str | None:
    """A hardware serial worth matching on, upper-cased; None for blanks, placeholders and 0000-style fillers."""
    if not isinstance(value, str):
        return None
    v = value.strip().upper()
    if v in _JUNK_SERIALS or not _SERIAL_OK.fullmatch(v) or len(set(v.replace(" ", "").replace("-", ""))) < 2:
        return None
    return v


def note_serial(dev, value) -> None:
    """Keep the serial a tool reports for this device (Asset Management adopts a hand-entered record by it)."""
    v = clean_serial(value)
    if v and dev.serial_number != v:
        dev.serial_number = v
