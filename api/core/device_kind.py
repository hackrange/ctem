"""What a device really is: its type, how sure CTEM is, the evidence, and whether it can run an endpoint agent.

Every feed adds evidence and this decides, strongest first: an agent on the box, strong port signatures, the OS
fingerprint, weak port signatures. A scanner's own asset type ("General") is never enough to make a workstation."""
from __future__ import annotations

import logging
import re
from collections import Counter
from dataclasses import dataclass

from api.models.device import DeviceType

log = logging.getLogger("open-ctem.device_kind")

# Feeds that are an agent running on the host: EDRs and endpoint management
AGENT_SOURCES = ("crowdstrike", "sentinelone", "msdefender", "cortex_xdr", "tanium")
# Types other feeds own outright (cloud APIs, code and web scanners); never reclassified
OWNED = (DeviceType.cloud_instance, DeviceType.cloud_resource, DeviceType.code_repository, DeviceType.website)
HOST = (DeviceType.workstation, DeviceType.server)
NOISE_SHARE = 0.3   # a port open on this share of probed hosts is a middlebox answering for everyone (SIP/SCCP helpers)
_NOISE_MIN_HOSTS = 30

# OS fingerprint families, checked in order: "Cisco IOS" is network gear before "iOS" is a phone
_OS_RULES: tuple[tuple[str, tuple[str, ...], DeviceType, bool | None], ...] = (
    ("network OS", ("cisco", "ios-xe", "nx-os", "fortios", "fortinet", "fortigate", "junos", "juniper", "pan-os",
                    "palo alto", "arista", "mikrotik", "routeros", "sonicwall", "aruba", "meraki", "edgeos"),
     DeviceType.network_device, False),
    ("printer OS", ("printer", "jetdirect", "laserjet", "ricoh", "xerox", "lexmark", "kyocera", "konica", "brother",
                    "canon", "zebra"), DeviceType.printer, False),
    ("storage OS", ("qnap", "qts", "synology", "diskstation", "netapp", "ontap", "isilon", "onefs", "truenas",
                    "freenas", "data domain", "nimble", "purity"), DeviceType.storage, False),
    ("camera OS", ("axis", "hikvision", "dahua", "avigilon", "ip camera", "network camera", "wisenet", "hanwha",
                   "mobotix", "vivotek", "nvr"), DeviceType.camera, False),
    ("phone OS", ("apple ios", "iphone", "ipad", "ipados", "android"), DeviceType.phone, False),
    ("management card", ("ilo", "idrac", "ipmi", "integrated lights", "network management card", "apc "),
     DeviceType.unknown, False),
    ("hypervisor", ("esxi",), DeviceType.server, False),
    ("mainframe OS", ("aix", "z/os", "os/390", "mvs", "z/vm", "os/400", "as/400", "i5/os", "iseries", "ibm i 7", "ibm i v"),
     DeviceType.mainframe, False),
    ("legacy Unix", ("hp-ux", "openvms", "hp vms", "solaris", "sunos"), DeviceType.server, False),
    ("embedded BSD", ("freebsd", "netbsd", "openbsd"), DeviceType.unknown, None),
    ("Windows Server", ("windows server", "windows 2", "domain controller"), DeviceType.server, True),
    ("Windows", ("windows",), DeviceType.workstation, True),
    ("macOS", ("mac os", "macos", "os x", "darwin"), DeviceType.workstation, True),
    ("Linux distribution", ("ubuntu", "red hat", "rhel", "centos", "debian", "suse", "amazon", "oracle linux", "rocky",
                            "alma", "fedora", "linux-gnu", "ol"), DeviceType.server, True),
)
_WINDOWS_ONLY = {135, 3389, 5985, 47001, 5040, 7680}   # RPC, RDP, WinRM, CDP and Delivery Optimization
_SMB = {139, 445}   # printers, NAS and Samba speak it too
_WINDOWS_PORTS = _WINDOWS_ONLY | _SMB
_PRINT_PORTS = {9100, 515}
_IPP = 631
_PHONE_PORTS = {62078}   # Apple's device sync service
_RTSP = 554
_DESKTOP = re.compile(r"\b(desktop|workstation|mint|elementary|pop!?_?os|manjaro|zorin|kubuntu|xubuntu)\b")


@dataclass(frozen=True)
class Kind:
    device_type: DeviceType
    confidence: str          # high, medium, low
    evidence: str
    agent_capable: bool | None


def _os_rule(os_name: str):
    text = f" {os_name.lower()} "
    for label, words, kind, capable in _OS_RULES:
        for w in words:
            # whole words for short tokens ("ol", "ilo", "qts"), substrings for the rest
            if (len(w) <= 4 and re.search(rf"(?<![a-z0-9]){re.escape(w.strip())}(?![a-z0-9])", text)) or \
                    (len(w) > 4 and w in text):
                return label, kind, capable
    return None


def ports_of(pentest: dict | None, alive_ports: str | None) -> set[int]:
    """Open TCP ports a pentest or the network probe saw."""
    out: set[int] = set()
    for s in (pentest or {}).get("open_services") or []:
        p = s.get("port") if isinstance(s, dict) else None
        if isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536:
            out.add(p)
    for tok in (alive_ports or "").split():
        num = tok.split("/", 1)[0]
        if num.isdigit() and 0 < int(num) < 65536:
            out.add(int(num))
    return out


def noise_ports(groups: dict[str, list[set[int]]]) -> set[int]:
    """Ports open on so many hosts of every kind (Windows hosts and printers or network gear alike) that a firewall
    must be answering for them. A port common on Windows hosts only is a Windows port, not noise."""
    shares = []
    for sets in groups.values():
        probed = [p for p in sets if p]
        if len(probed) < _NOISE_MIN_HOSTS:
            return set()
        tally = Counter(p for s in probed for p in s)
        shares.append({p for p, n in tally.items() if n / len(probed) >= NOISE_SHARE})
    return set.intersection(*shares) if len(shares) > 1 else set()


def _host_type(current: DeviceType, os_type: DeviceType | None) -> DeviceType:
    if os_type in HOST:
        return DeviceType.server if current == DeviceType.server else os_type
    return current if current in HOST else DeviceType.workstation


def classify(*, current: DeviceType, os_name: str | None, sources: set[str], edr_vendor: str | None,
             local_findings: bool, ports: set[int], ad_joined: bool = False, agent_tag: str | None = None,
             stale_ports: bool = False) -> Kind | None:
    """None for types another feed owns; otherwise the best-supported kind."""
    if current in OWNED:
        return None
    os_name = (os_name or "").strip()
    rule = _os_rule(os_name) if os_name else None
    os_type = rule[1] if rule else None

    agents = sorted(s for s in sources if s in AGENT_SOURCES)
    if edr_vendor and edr_vendor not in agents:
        agents.insert(0, edr_vendor)
    if agent_tag:
        agents.append(f"tag {agent_tag}")
    if agents:
        why = f"endpoint agent ({', '.join(agents)})"
        kind = _host_type(current, os_type)
        if kind == DeviceType.server and os_name and _DESKTOP.search(os_name.lower()):
            kind = DeviceType.workstation
        return Kind(kind, "high", why, True)

    only = len(ports & _WINDOWS_ONLY)
    windows = only >= 2 if rule and rule[2] is False else (only >= 2 or (135 in ports and bool(ports & _SMB)))
    if windows and stale_ports and rule and rule[2] is False:   # a newer appliance fingerprint: the address changed hands
        windows = False
    if windows:
        why = f"Windows ports open ({', '.join(map(str, sorted(ports & _WINDOWS_PORTS)))})"
        if rule and os_type not in HOST:
            why += f"; the OS fingerprint ({os_name}) disagrees"
        return Kind(_host_type(current, os_type if os_type in HOST else None), "medium", why, True)
    printing = ports & _PRINT_PORTS
    # Switches and Windows print servers answer on 515 too: print ports only beat no fingerprint or a weak one
    # A directory account is a computer: opening a print port must not hide it from EDR coverage
    weak_os = (rule is None or rule[0] in ("phone OS", "embedded BSD")) and not (ad_joined or "ldap" in sources)
    if weak_os and (printing or (_IPP in ports and not ports & ({22} | _WINDOWS_PORTS))):
        shown = sorted(printing or {_IPP})
        return Kind(DeviceType.printer, "high" if printing else "medium",
                    f"print service ports open ({', '.join(map(str, shown))})", False)

    if rule:
        label, kind, capable = rule
        if kind in HOST and current in HOST and kind != current and label not in ("Windows Server", "hypervisor", "legacy Unix"):
            kind = current   # a client OS on a host a feed called a server stays a server, and the reverse
        if local_findings and capable:   # a credentialed scan got in, so the OS is what it says
            return Kind(kind, "high", f"{label}: {os_name}; credentialed scan findings", capable)
        return Kind(kind, "medium" if capable is not None else "low", f"{label}: {os_name}", capable)

    if ports & _PHONE_PORTS:
        return Kind(DeviceType.phone, "medium", "Apple device sync port open (62078)", False)
    if _RTSP in ports and not ports & ({22} | _WINDOWS_PORTS):
        return Kind(DeviceType.camera, "medium", "video streaming port open (554)", False)

    if local_findings and not os_name:   # credentials worked, but on what isn't known (network gear has them too)
        return Kind(current if current in HOST else DeviceType.unknown, "low",
                    "credentialed scan findings, no OS fingerprint", None)
    if ad_joined or "ldap" in sources:
        return Kind(_host_type(current, None), "medium", "directory computer account", True)
    if os_name:
        return Kind(current if current != DeviceType.workstation else DeviceType.unknown, "low",
                    f"unrecognized OS fingerprint: {os_name}", None)
    return Kind(DeviceType.unknown if current == DeviceType.workstation else current, "low",
                "no agent, OS or port evidence", None)


EDR_GROUPS = {"missing": "Missing EDR", "cant_run": "Can't run EDR", "unidentified": "Unidentified",
              "not_deployed": "Not deployed yet"}
_EDR_HOSTS = (*HOST, DeviceType.cloud_instance)


def edr_group():
    """SQL label for a host without EDR: missing (it can run one), cant_run, unidentified (low confidence), or
    not_deployed (Asset Management says it's shipped, in stock, pending or in repair and nothing has heard from it)."""
    from sqlalchemy import and_, case, or_

    from api.core.asset_status import not_deployed
    from api.models.device import Device
    new = Device.type_confidence.is_(None)   # not classified yet: go by its type
    return case((not_deployed(), "not_deployed"),
                (or_(Device.agent_capable.is_(True), and_(new, Device.device_type.in_(_EDR_HOSTS))), "missing"),
                (or_(Device.agent_capable.is_(False),
                     and_(new, Device.device_type.notin_((*_EDR_HOSTS, DeviceType.unknown)))), "cant_run"),
                else_="unidentified")


def _stale_pentest(d) -> bool:
    """Ports only a pentest saw, a week or more before a scanner last saw the address."""
    from datetime import datetime, timedelta
    try:
        tested = datetime.fromisoformat(str((d.pentest or {}).get("tested_at") or ""))
    except ValueError:
        return False
    seen = d.last_seen
    if not seen or d.alive_ports:
        return False
    if seen.tzinfo is None or tested.tzinfo is None:
        seen, tested = seen.replace(tzinfo=None), tested.replace(tzinfo=None)
    return tested < seen - timedelta(days=7)


AGENT_TAGS_KEY = "devices.agent_tags"   # tags a scanner puts on hosts that run its agent (Settings > Devices)


async def agent_tags(db) -> list[str]:
    import json

    from sqlalchemy import select

    from api.models.settings import AppSetting
    raw = (await db.execute(select(AppSetting.value).where(AppSetting.key == AGENT_TAGS_KEY))).scalar_one_or_none()
    try:
        tags = json.loads(raw) if raw else []
    except ValueError:
        return []
    return [t for t in tags if isinstance(t, str) and t.strip()][:50] if isinstance(tags, list) else []


async def _agent_tagged(db) -> dict[str, str]:
    """device id -> the agent tag it carries."""
    from sqlalchemy import select

    from api.models.device import DeviceTag
    from api.models.tag import Tag
    names = await agent_tags(db)
    if not names:
        return {}
    rows = await db.execute(select(DeviceTag.device_id, Tag.name).join(Tag, Tag.id == DeviceTag.tag_id)
                            .where(Tag.name.in_(names)))
    return {str(i): n for i, n in rows.all()}


async def run(db, apply: bool = True, only: list[str] | None = None) -> dict:
    """Classify every device (or only these ids); with apply, store the result (a type change marks it for rescoring)."""
    from sqlalchemy import distinct, select

    from api.core.device_match import source_list
    from api.models.device import Device
    from api.models.vuln import Finding

    local = set((await db.execute(select(distinct(Finding.device_id)).where(Finding.exposure == "local"))).scalars())
    tagged = await _agent_tagged(db)
    rows = list((await db.execute(select(Device).where(Device.device_type.notin_(OWNED)))).scalars())
    seen = {d.id: ports_of(d.pentest, d.alive_ports) for d in rows}
    groups: dict[str, list[set[int]]] = {"windows": [], "appliance": []}
    for d in rows:
        rule = _os_rule(d.os) if d.os else None
        if rule and rule[0] in ("Windows", "Windows Server"):
            groups["windows"].append(seen[d.id])
        elif rule and rule[2] is False:
            groups["appliance"].append(seen[d.id])
    noise = noise_ports(groups)
    changes: Counter = Counter()
    for d in rows:
        if only is not None and d.id not in only:
            continue
        k = classify(current=d.device_type, os_name=d.os, sources=set(source_list(d)), edr_vendor=d.edr_vendor,
                     local_findings=d.id in local, ports=seen[d.id] - noise, ad_joined=bool(d.ad_joined),
                     agent_tag=tagged.get(d.id), stale_ports=_stale_pentest(d))
        if k is None:
            continue
        if k.device_type != d.device_type:
            changes[(d.device_type.value, k.device_type.value)] += 1
        if apply:
            if d.device_type != k.device_type:
                d.device_type = k.device_type
            d.type_confidence, d.type_evidence, d.agent_capable = k.confidence, k.evidence[:300], k.agent_capable
    if apply:
        await db.commit()
    out = {"devices": len(rows), "changed": sum(changes.values()), "noise_ports": sorted(noise),
           "moves": {f"{a} -> {b}": n for (a, b), n in changes.most_common()}}
    log.info("device kinds: %d devices, %d changed type", out["devices"], out["changed"])
    return out


async def run_all() -> None:
    """The post-sync pipeline's step (api/core/tasks.py): a failure leaves types as they were and scoring still runs."""
    from api.core.db import session_scope
    async with session_scope() as db:
        try:
            await run(db)
        except Exception:  # noqa: BLE001
            log.exception("device classification failed")
            await db.rollback()
        try:   # the EDR scope tags follow the types just decided
            from api.core.edr_tags import run as edr_tags
            await edr_tags(db)
        except Exception:  # noqa: BLE001
            log.exception("EDR scope tags failed")
            await db.rollback()
