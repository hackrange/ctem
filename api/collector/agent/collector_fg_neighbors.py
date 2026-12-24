"""FortiManager module, MAC addresses: which MAC sits at which inside address, as each FortiGate sees it right now.

Three FortiGate status pages, read through FortiManager's proxy with action "get" (collector_fortimanager.py holds
the guard): the ARP table, the DHCP leases it hands out, and the devices it has detected. Only an address and MAC a
FortiGate vouches for now are kept: a lease that ran out or a device it last saw days ago is skipped, and so is
anything on a WAN link (that's the provider's router, not ours). Setting "neighbors": "off" skips these reads."""
import ipaddress
import re
import time

ARP = "/api/v2/monitor/network/arp"
DHCP = "/api/v2/monitor/system/dhcp"
DEVICES = "/api/v2/monitor/user/device/query"
PAGES = (("arp", ARP), ("dhcp", DHCP), ("device", DEVICES))
MAX_PER_DEVICE = 4000    # neighbors kept per FortiGate
DEVICE_FRESH = 86400     # a detected device counts when the FortiGate saw it within a day
_HEX = re.compile(r"[^0-9a-f]")
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_IFACE = re.compile(r"^[A-Za-z0-9._:/ -]{1,64}$")


def mac(v):
    """A unicast MAC in one spelling (aa:bb:cc:dd:ee:ff), or None: no all-zero (unanswered ARP), broadcast or multicast."""
    d = _HEX.sub("", str(v or "").lower())
    if len(d) != 12 or d == "0" * 12 or int(d[:2], 16) & 1:
        return None
    return ":".join(d[i:i + 2] for i in range(0, 12, 2))


def ip(v):
    try:
        a = ipaddress.ip_address(str(v or "").strip())
    except ValueError:
        return None
    if a.is_unspecified or a.is_loopback or a.is_link_local or a.is_multicast:
        return None
    return str(a)


def _rows(results):
    """A page's rows: a list, or one list per VDOM."""
    if isinstance(results, dict):
        results = results.get("results") if isinstance(results.get("results"), list) else list(results.values())
    out = []
    for r in results if isinstance(results, list) else []:
        if isinstance(r, list):
            out.extend(x for x in r if isinstance(x, dict))
        elif isinstance(r, dict):
            out.append(r)
    return out


def _first(d, *keys):
    for k in keys:
        if d.get(k) not in (None, ""):
            return d[k]
    return None


def _current(how, r, now):
    if how == "dhcp":
        if str(r.get("status") or "leased").lower() != "leased":
            return False
        exp = r.get("expire_time")
        return not isinstance(exp, (int, float)) or exp <= 0 or exp > now
    if how == "device":
        if r.get("is_online") is True:
            return True
        seen = r.get("last_seen")
        return isinstance(seen, (int, float)) and now - seen <= DEVICE_FRESH
    return True


def parse(pages, skip_ifaces=(), now=None):
    """{"arp": results, "dhcp": results, "device": results} -> [{ip, mac, how, interface, hostname}], one per address
    and MAC. ARP wins as the witness (it's the wire, now); a lease or detected device adds the name."""
    now = now or time.time()
    skip = {str(x) for x in skip_ifaces}
    out = {}
    for how, _ in PAGES:
        for r in _rows(pages.get(how)):
            a = ip(_first(r, "ip", "ipv4_address", "ipv4"))
            m = mac(_first(r, "mac", "mac_addr", "master_mac"))
            if not a or not m or not _current(how, r, now):
                continue
            iface = str(_first(r, "interface", "detected_interface") or "")
            if iface in skip:
                continue
            name = str(_first(r, "hostname", "host") or "").strip()
            have = out.get((a, m))
            if have is None:
                if len(out) >= MAX_PER_DEVICE:
                    continue
                have = out[(a, m)] = {"ip": a, "mac": m, "how": how, "interface": iface if _IFACE.match(iface) else None,
                                      "hostname": None}
            if not have["hostname"] and _HOST.match(name) and not ip(name):
                have["hostname"] = name[:253]
    wire = {a: m for (a, m), n in out.items() if n["how"] == "arp"}
    # a lease or a detection from earlier today can name the last holder of an address: where ARP answers, ARP is right
    return [n for (a, m), n in out.items() if wire.get(a, m) == m or n["how"] == "arp"]


def read(proxy, targets):
    """{device name: {"arp": results, ...}} for the FortiGates that answered each page. A page a FortiGate doesn't
    have, or didn't answer, is just missing: the others still count. proxy(resource, targets) -> {name: (status, results)}."""
    out, errors = {}, {}
    for how, resource in PAGES:
        try:
            ans = proxy(resource, targets)
        except Exception as e:   # one page failing for a whole batch mustn't lose the WAN links
            errors[how] = f"{type(e).__name__}: {str(e)[:160]}"
            continue
        for name, (status, results) in ans.items():
            if status == "ok":
                out.setdefault(name, {})[how] = results
    return out, errors
