"""FortiManager module: every managed FortiGate and the LIVE addresses of its WAN links, for the External Attack
Surface. Read only, with a guard that refuses anything else before it leaves this box:

  - JSON-RPC "get" on the device list, ADOMs, and each device's interface and admin-port settings in FortiManager's
    device database (what each WAN interface allows: HTTPS, SSH, FGFM...);
  - JSON-RPC "get" on each device's BGP neighbors, neighbor groups and dynamic-neighbor ranges, and its local-in
    policies, per VDOM: who the FortiGate expects to route with, and whether anything limits who reaches its BGP port.
    Field by field, never a neighbor's password (setting "routing": "off" skips these reads);
  - one "exec": /sys/proxy/json with action "get", which asks a FortiGate for its own live status through
    FortiManager: its interfaces, and (collector_fg_neighbors.py) its ARP table, DHCP leases and detected devices,
    for the MAC behind each inside address. Only the status pages in MONITOR, never post/put/delete, never any
    other exec (no workspace lock, commit, install or script).

Addresses come from the live answer only: a DHCP, PPPoE, LTE or Starlink link's address changes, and the saved
config doesn't hold it. A FortiGate that doesn't answer is reported offline with no addresses, never its old ones.
Device records are read field by field (FortiManager can hold device passwords and keys: never requested).

Auth: a REST API admin's key (FortiManager 7.2.2+), sent in the Authorization header only. Make the admin read only
(JSON API access: Read), limit it to the ADOMs to read, and set its trusted host to this box."""
import ipaddress
import re

import collector_common as cc
import collector_fg_neighbors as nb

KIND = "fortimanager"
LABEL = "FortiManager (FortiGate WAN links)"
SECRETS = {"api_key": "FortiManager API key"}  # nosec B105 - prompt label
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$")   # ADOM and device names that go into request URLs
SERIAL_RE = re.compile(r"^[A-Za-z0-9-]{4,40}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9._:/ -]{1,64}$")
# The only FortiGate status pages read through FortiManager's proxy
MONITOR = frozenset({"/api/v2/monitor/system/interface", nb.ARP, nb.DHCP, nb.DEVICES})
LIVE_RESOURCE = "/api/v2/monitor/system/interface?include_vlan=true&global=1"
# Get only, on these FortiManager tables
_GET = re.compile(r"^/(?:sys/status|dvmdb/adom|dvmdb/adom/[^/]+/device"
                  r"|pm/config/device/[^/]+/global/system/(?:interface|global)"
                  r"|pm/config/device/[^/]+/vdom/[^/]+/(?:router/bgp/(?:neighbor|neighbor-group|neighbor-range)|firewall/local-in-policy))$")
DEVICE_FIELDS = ["name", "sn", "hostname", "platform_str", "os_ver", "mr", "patch", "build", "conn_status",
                 "ha_mode", "ha_group_name", "latitude", "longitude", "ip"]
IFACE_FIELDS = ["name", "alias", "role", "type", "mode", "vdom", "allowaccess", "status"]
GLOBAL_FIELDS = ["admin-sport", "admin-port", "admin-ssh-port", "admin-https-redirect", "admin-telnet"]
WAN_TYPES = {"fext-wan", "modem", "lte-modem"}
# BGP and local-in fields read: never "password" or any key
BGP_NEIGHBOR_FIELDS = ["ip", "remote-as", "interface", "update-source", "description", "shutdown"]
BGP_GROUP_FIELDS = ["name", "remote-as", "interface", "update-source"]
BGP_RANGE_FIELDS = ["id", "prefix", "neighbor-group", "max-neighbor-num"]
LOCAL_IN_FIELDS = ["policyid", "intf", "srcaddr", "dstaddr", "service", "action", "status", "schedule"]
MAX_VDOMS = 4
NEIGHBOR_PART = 1000   # address and MAC pairs per message to CTEM


class Refused(Exception):
    pass


def allowed(method, url, data=None):
    """The read-only guard: True only for the calls listed in this module's docstring."""
    if method == "get":
        return bool(_GET.match(url))
    if method == "exec" and url == "/sys/proxy/json" and isinstance(data, dict):
        res = str(data.get("resource") or "")
        return (data.get("action") == "get" and res.split("?", 1)[0] in MONITOR
                and set(data) <= {"action", "resource", "target", "timeout"})
    return False


def _rpc(s, secret, method, url, data=None, timeout=60, **params):
    if not allowed(method, url, data):
        raise Refused(f"refused {method} {url}: not a read this shipper makes")
    p = {"url": url, **params}
    if data is not None:
        p["data"] = data
    body = {"id": 1, "method": method, "verbose": 1, "params": [p]}
    out = cc.pinned_json("POST", s["host"], int(s.get("port") or 443), "/jsonrpc", body=body,
                         headers={"Authorization": f"Bearer {secret['api_key']}"},
                         pin=s.get("pin"), cafile=s.get("ca_file"), timeout=timeout, kind=KIND) or {}
    res = (out.get("result") or [{}])[0] if isinstance(out.get("result"), list) else {}
    st = res.get("status") or {}
    code = st.get("code", -1) if isinstance(st, dict) else -1
    if code != 0:
        msg = str((st or {}).get("message") or "no status")[:120] if isinstance(st, dict) else "no status"
        if code == -11:
            msg += " (the API admin's profile or ADOM access doesn't allow this read)"
        raise cc.HttpError(400, {"detail": f"FortiManager {url}: {code} {msg}"})
    return res.get("data")


def test(s, secret):
    _rpc(s, secret, "get", "/sys/status")


def ask_settings():
    cc.say(f"\n== {LABEL} ==")
    host, port = cc.host_port(cc.ask("FortiManager host (host or host:port)", validate=cc.check_host_port), 443)
    adoms = cc.ask("ADOMs to read (comma separated; blank for every ADOM the API admin can see)", default="")
    return {"host": host, "port": port, "adoms": adoms.strip(), "batch_size": 25, "live_timeout": 30}


def probe(settings):
    return {}, cc.tls_probe(settings["host"], settings["port"], "FortiManager")


# ── parsing ───────────────────────────────────────────────────────────────────
def _s(v, n=64):
    if v is None:
        return None
    if isinstance(v, list):
        v = " ".join(str(x) for x in v)
    v = "".join(ch for ch in str(v) if ch.isprintable()).strip()
    return v[:n] or None


def _list(v):
    if isinstance(v, list):
        return [str(x) for x in v]
    return [x for x in str(v or "").replace(",", " ").split() if x]


def addr(ip, mask=None):
    """'a.b.c.d', ['a.b.c.d','m.m.m.m'], 'a.b.c.d m.m.m.m' or 'a.b.c.d/nn' -> (address, prefix) or (None, None)."""
    if isinstance(ip, list):
        ip, mask = (ip + [None, None])[:2]
    text = str(ip or "").strip()
    if " " in text and mask is None:
        text, mask = text.split(None, 1)
    if "/" in text:
        text, mask = text.split("/", 1)
    try:
        a = ipaddress.ip_address(text)
    except ValueError:
        return None, None
    if a.is_unspecified or a.is_loopback or a.is_link_local:
        return None, None
    prefix = None
    if mask not in (None, ""):
        try:
            prefix = ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen if "." in str(mask) else int(mask)
        except ValueError:
            prefix = None
    return str(a), prefix


def live_interfaces(results):
    """A FortiGate's monitor/system/interface results -> {name: {address, prefix, link}}. The answer is a dict keyed by
    interface name, or by VDOM then name, or a list, depending on version and scope: all three are read."""
    out = {}

    def take(name, d):
        if not isinstance(d, dict) or "ip" not in d:
            return False
        name = _s(d.get("name") or name)
        if not name or not IFACE_RE.match(name):
            return True
        a, prefix = addr(d.get("ip"), d.get("mask"))
        if a:
            out[name] = {"address": a, "prefix": prefix, "link": bool(d.get("link")) if "link" in d else None}
        return True

    def walk(node, depth=0):
        if depth > 3:
            return
        if isinstance(node, list):
            for d in node:
                if not take(None, d):
                    walk(d, depth + 1)
        elif isinstance(node, dict):
            for k, d in node.items():
                if not take(k, d):
                    walk(d, depth + 1)
    walk(results)
    return out


def _wan(cfg, live_addr):
    """A WAN link: role wan, a modem or extender WAN, or any interface whose live address is public."""
    if (cfg.get("role") or "") == "wan" or (cfg.get("type") or "") in WAN_TYPES:
        return True
    return ipaddress.ip_address(live_addr).is_global


def device_record(adom, d, cfg_ifaces, admin, live, live_status, live_error=None, route=None):
    ha = []
    for m in (d.get("ha_slave") or [])[:8]:
        if isinstance(m, dict):
            ha.append({"name": _s(m.get("name")), "serial": _s(m.get("sn"), 40), "role": _s(m.get("role"), 16),
                       "status": _s(m.get("status"), 16)})
    links = []
    for name, lv in sorted((live or {}).items()):
        c = cfg_ifaces.get(name, {})
        if not _wan(c, lv["address"]):
            continue
        links.append({"name": name, "alias": _s(c.get("alias")), "role": _s(c.get("role"), 16), "type": _s(c.get("type"), 24),
                      "mode": _s(c.get("mode"), 16), "vdom": _s(c.get("vdom")), "address": lv["address"], "prefix": lv["prefix"],
                      "link": lv["link"], "allowaccess": [_s(x, 24) for x in _list(c.get("allowaccess"))[:20]]})
    return {"serial": d["sn"], "name": _s(d.get("name")), "adom": _s(adom), "hostname": _s(d.get("hostname")),
            "platform": _s(d.get("platform_str")), "os_version": _os(d), "conn_status": _s(d.get("conn_status"), 16),
            "ha_mode": _s(d.get("ha_mode"), 16), "ha_members": ha, "latitude": _s(d.get("latitude"), 24),
            "longitude": _s(d.get("longitude"), 24), "admin_ports": admin, "live": live_status,
            "live_error": _s(live_error, 200), "links": links[:64], **({"routing": route} if route is not None else {})}


def _os(d):
    v, mr, patch, build = d.get("os_ver"), d.get("mr"), d.get("patch"), d.get("build")
    if v in (None, "") or mr in (None, ""):
        return _s(v, 24)
    major = re.sub(r"[^0-9]", "", str(v).split(".")[0]) or str(v)   # os_ver "7.0" is the major release; mr is the minor
    return _s(f"{major}.{mr}.{patch if patch not in (None, '') else 0}" + (f" build {build}" if build else ""), 32)


# ── the pull ──────────────────────────────────────────────────────────────────
def _adoms(s, secret):
    want = [a.strip() for a in str(s.get("adoms") or "").split(",") if a.strip()]
    if want:
        return [a for a in want if NAME_RE.match(a)]
    rows = _rpc(s, secret, "get", "/dvmdb/adom", fields=["name", "restricted_prds"], loadsub=0) or []
    out = []
    for r in rows if isinstance(rows, list) else []:
        name, prds = str(r.get("name") or ""), str(r.get("restricted_prds") or "fos")
        if NAME_RE.match(name) and "fos" in prds.lower():
            out.append(name)
    return out


def _devices(s, secret, adom):
    rows = _rpc(s, secret, "get", f"/dvmdb/adom/{adom}/device", fields=DEVICE_FIELDS) or []
    return [d for d in (rows if isinstance(rows, list) else [])
            if isinstance(d, dict) and NAME_RE.match(str(d.get("name") or "")) and SERIAL_RE.match(str(d.get("sn") or ""))]


def _config(s, secret, name):
    """The device database's interfaces (role, type, mode, admin access) and admin ports. Never addresses."""
    rows = _rpc(s, secret, "get", f"/pm/config/device/{name}/global/system/interface", fields=IFACE_FIELDS, loadsub=0) or []
    ifaces = {str(r.get("name")): r for r in (rows if isinstance(rows, list) else []) if isinstance(r, dict) and r.get("name")}
    g = _rpc(s, secret, "get", f"/pm/config/device/{name}/global/system/global", fields=GLOBAL_FIELDS) or {}
    g = g if isinstance(g, dict) else {}
    admin = {k.replace("-", "_"): _s(g.get(k), 16) for k in GLOBAL_FIELDS if g.get(k) not in (None, "")}
    return ifaces, admin


def _table(s, secret, url, fields):
    """A table that may not exist on this device: FortiManager answers -3 (no such object) or -6 for an empty one."""
    try:
        rows = _rpc(s, secret, "get", url, fields=fields, loadsub=0)
    except cc.HttpError as e:
        if any(f": {c} " in str(e) for c in ("-3", "-6")):
            return []
        raise
    return [r for r in (rows if isinstance(rows, list) else [rows] if isinstance(rows, dict) else []) if isinstance(r, dict)]


def vdoms_of(ifaces):
    """The VDOMs a FortiGate's interfaces sit in. FortiManager gives each interface's vdom as a list (["root"])."""
    out = set()
    for v in ifaces.values():
        for x in _list(v.get("vdom")):
            x = _s(x)
            if x and NAME_RE.match(x):
                out.add(x)
    return sorted(out) or ["root"]


def table_answers(s, secret, name, vdom):
    """For fortimanager-check: what FortiManager answers for each routing table in one VDOM (counts and codes only)."""
    out = {}
    base = f"/pm/config/device/{name}/vdom/{vdom}"
    for label, path, fields in (("BGP neighbors", "router/bgp/neighbor", BGP_NEIGHBOR_FIELDS),
                                ("neighbor groups", "router/bgp/neighbor-group", BGP_GROUP_FIELDS),
                                ("dynamic ranges", "router/bgp/neighbor-range", BGP_RANGE_FIELDS),
                                ("local-in policies", "firewall/local-in-policy", LOCAL_IN_FIELDS)):
        try:
            rows = _rpc(s, secret, "get", f"{base}/{path}", fields=fields, loadsub=0)
            n = len(rows) if isinstance(rows, list) else 1 if isinstance(rows, dict) else 0
            out[label] = f"{n} rows"
        except cc.HttpError as e:
            code = next((c for c in ("-3", "-6", "-11") if f": {c} " in str(e)), None)
            out[label] = {"-3": "doesn't exist (-3)", "-6": "empty (-6)", "-11": "no permission (-11)"}.get(code) or cc.short_error(e)[:80]
    return out


def routing(s, secret, name, vdoms):
    """BGP neighbors, groups and dynamic ranges, and local-in policies, per VDOM. Never a password."""
    out = {"bgp_neighbors": [], "bgp_groups": [], "bgp_ranges": [], "local_in": []}
    for v in [x for x in vdoms if NAME_RE.match(x)][:MAX_VDOMS]:
        base = f"/pm/config/device/{name}/vdom/{v}"
        for r in _table(s, secret, f"{base}/router/bgp/neighbor", BGP_NEIGHBOR_FIELDS)[:64]:
            ip, _ = addr(r.get("ip"))
            if ip:
                out["bgp_neighbors"].append({"vdom": _s(v), "ip": ip, "remote_as": _s(r.get("remote-as"), 16),
                                             "interface": _s(r.get("interface")), "update_source": _s(r.get("update-source")),
                                             "description": _s(r.get("description")), "shutdown": _s(r.get("shutdown"), 8)})
        for r in _table(s, secret, f"{base}/router/bgp/neighbor-group", BGP_GROUP_FIELDS)[:32]:
            out["bgp_groups"].append({"vdom": _s(v), "name": _s(r.get("name")), "remote_as": _s(r.get("remote-as"), 16),
                                      "interface": _s(r.get("interface")), "update_source": _s(r.get("update-source"))})
        for r in _table(s, secret, f"{base}/router/bgp/neighbor-range", BGP_RANGE_FIELDS)[:32]:
            a, p = addr(r.get("prefix"))
            out["bgp_ranges"].append({"vdom": _s(v), "prefix": f"{a}/{p}" if a and p is not None else a,
                                      "group": _s(r.get("neighbor-group")), "max": _s(r.get("max-neighbor-num"), 8)})
        for r in _table(s, secret, f"{base}/firewall/local-in-policy", LOCAL_IN_FIELDS)[:64]:
            out["local_in"].append({"vdom": _s(v), "id": _s(r.get("policyid"), 12),
                                    **{k: [_s(x) for x in _list(r.get(f))[:16]] for k, f in
                                       (("intf", "intf"), ("src", "srcaddr"), ("dst", "dstaddr"), ("service", "service"))},
                                    "action": _s(r.get("action"), 8), "status": _s(r.get("status"), 8)})
    return out


def live(s, secret, targets, resource=LIVE_RESOURCE):
    """{target: (status, results-or-error)} from one proxy call: 'ok', 'offline' (no tunnel) or 'error'."""
    data = _rpc(s, secret, "exec", "/sys/proxy/json", timeout=int(s.get("live_timeout") or 30) + 30,
                data={"action": "get", "resource": resource, "target": targets, "timeout": int(s.get("live_timeout") or 30)})
    out = {}
    for row in data if isinstance(data, list) else []:
        if not isinstance(row, dict):
            continue
        tgt = str(row.get("target") or "")
        st = row.get("status") or {}
        resp = row.get("response") or {}
        if isinstance(st, dict) and st.get("code", 0) != 0:
            msg = str(st.get("message") or "")
            out[tgt] = ("offline" if "tunnel" in msg.lower() else "error", msg[:200])
        else:
            # A FortiGate with VDOMs answers a global request with a list: one response per VDOM, each with its own
            # status and results. One without VDOMs answers with one response.
            parts = resp if isinstance(resp, list) else [resp]
            good = [x.get("results") for x in parts if isinstance(x, dict) and x.get("http_status") in (None, 200)]
            bad = next((x.get("http_status") for x in parts if isinstance(x, dict) and x.get("http_status") not in (None, 200)), None)
            if good:
                out[tgt] = ("ok", good[0] if len(good) == 1 and not isinstance(resp, list) else good)
            else:
                out[tgt] = ("error", f"FortiGate answered HTTP {bad}" if bad is not None else "FortiGate sent no status")
    return out


def _target_key(t):
    # FortiManager may echo a target as "adom/A/device/D" or just the device name: match on the device name
    return t.rsplit("/", 1)[-1]


def _neighbors(s, secret, adom, group, answers, wan, warnings):
    """[{serial, ip, mac, how, interface, hostname}] for the FortiGates of one batch that answered. wan: each one's
    WAN link names, whose neighbors (the provider's router) aren't ours to report."""
    up = [d for d in group if answers.get(d["name"], ("error",))[0] == "ok"]
    if not up or str(s.get("neighbors") or "on") == "off":
        return []
    pages, errors = nb.read(lambda res, tg: {_target_key(k): v for k, v in live(s, secret, tg, res).items()},
                            [f"adom/{adom}/device/{d['name']}" for d in up])
    for how, err in errors.items():
        warnings.append(f"MAC addresses ({how}) in {adom}: {err}"[:300])
    out = []
    for d in up:
        for n in nb.parse(pages.get(d["name"]) or {}, skip_ifaces=wan.get(d["name"], ())):
            out.append({"serial": d["sn"], **n})
    return out


def _chunks(rows, n=NEIGHBOR_PART):
    for i in range(0, len(rows), n):
        yield {"neighbors": rows[i:i + n]}


def collect(s, secret, state):
    batch = min(max(int(s.get("batch_size") or 25), 1), 50)
    out, warnings, seen = [], [], []
    for adom in _adoms(s, secret):
        try:
            devs = _devices(s, secret, adom)
        except (cc.HttpError, OSError) as e:
            warnings.append(f"ADOM {adom}: {cc.short_error(e)}"[:300])
            continue
        for i in range(0, len(devs), batch):
            group = devs[i:i + batch]
            try:
                answers = {_target_key(k): v for k, v in live(s, secret, [f"adom/{adom}/device/{d['name']}" for d in group]).items()}
            except (cc.HttpError, OSError) as e:
                answers, err = {}, cc.short_error(e)
                warnings.append(f"live status in {adom}: {err}"[:300])
            wan = {}
            for d in group:
                st, res = answers.get(d["name"], ("error", "no answer from FortiManager"))
                try:
                    ifaces, admin = _config(s, secret, d["name"])
                except (cc.HttpError, OSError) as e:
                    ifaces, admin = {}, {}
                    warnings.append(f"{d['name']} settings: {cc.short_error(e)}"[:300])
                route = None
                if str(s.get("routing") or "on") != "off":
                    vdoms = vdoms_of(ifaces)
                    try:
                        route = {"read": "ok", **routing(s, secret, d["name"], vdoms)}
                    except (cc.HttpError, OSError) as e:
                        route = {"read": "error"}
                        warnings.append(f"{d['name']} routing: {cc.short_error(e)}"[:300])
                lv = live_interfaces(res) if st == "ok" else {}
                out.append(device_record(adom, d, ifaces, admin, lv, st, None if st == "ok" else res, route))
                wan[d["name"]] = [ln["name"] for ln in out[-1]["links"]]
            seen += _neighbors(s, secret, adom, group, answers, wan, warnings)
            if len(out) >= 100:
                yield {"devices": out, "warnings": warnings[:10]}
                out, warnings = [], []
                yield from _chunks(seen)   # after their FortiGates, so CTEM knows whose they are
                seen = []
    if out or warnings:
        yield {"devices": out, "warnings": warnings[:10]}
    yield from _chunks(seen)


def check(s, secret, say, device=None):
    """`open-ctem-collector fortimanager-check [--device NAME]`: what this API admin can read, shown as shapes and
    counts (never an address or value). Nothing is sent to CTEM. --device checks that FortiGate instead of the first."""
    st = _rpc(s, secret, "get", "/sys/status") or {}
    say(f"  FortiManager {_s(st.get('Version'), 40) or '?'} (platform {_s(st.get('Platform Type'), 40) or '?'})")
    adoms = _adoms(s, secret)
    say(f"  ADOMs readable: {len(adoms)}")
    total, first = 0, None
    for a in adoms:
        devs = _devices(s, secret, a)
        total += len(devs)
        pick = [x for x in devs if x["name"] == device] if device else devs
        first = first or (pick and (a, pick[0]))
    say(f"  FortiGates: {total}")
    if not first:
        if device:
            say("  that FortiGate isn't in any ADOM this API admin can read (names are case-sensitive)")
        return
    a, d = first
    kinds = {"public": 0, "private": 0, "none": 0}
    for a2 in adoms:
        for x in _devices(s, secret, a2):
            ip, _ = addr(x.get("ip"))
            kinds["none" if not ip else "public" if ipaddress.ip_address(ip).is_global else "private"] += 1
    say(f"  device 'ip' field (management/connect address): {kinds}")
    say(f"  device record fields returned: {sorted(k for k in d if k in DEVICE_FIELDS)}")
    ifaces, admin = _config(s, secret, d["name"])
    roles = sorted({str(v.get('role')) for v in ifaces.values()})
    say(f"  one device's interfaces in FortiManager's database: {len(ifaces)} (roles {roles}); admin ports read: {sorted(admin)}")
    ans = live(s, secret, [f"adom/{a}/device/{d['name']}"])
    for tgt, (status, res) in ans.items():
        say(f"  live status through the proxy: {status}" + ("" if status == "ok" else f" ({_s(res, 120)})"))
        if status == "ok":
            shape = type(res).__name__
            sample = next(iter(res.values())) if isinstance(res, dict) and res else (res[0] if isinstance(res, list) and res else None)
            say(f"  answer shape: {shape} of {len(res) if hasattr(res, '__len__') else '?'}; one entry's fields: "
                f"{sorted(sample)[:25] if isinstance(sample, dict) else type(sample).__name__}")
            if isinstance(res, list):
                per = [len(live_interfaces(x)) for x in res]
                say(f"  VDOM responses: {len(res)}; addresses read in each: {per}")
            got = live_interfaces(res)
            pub = sum(1 for v in got.values() if ipaddress.ip_address(v['address']).is_global)
            wan = sum(1 for n, v in got.items() if _wan(ifaces.get(n, {}), v["address"]))
            say(f"  live addresses read: {len(got)} ({pub} public); WAN links that would be reported: {wan}")
    pages, errors = nb.read(lambda res, tg: {_target_key(k): v for k, v in live(s, secret, tg, res).items()},
                            [f"adom/{a}/device/{d['name']}"])
    got = pages.get(d["name"]) or {}
    for how, res in nb.PAGES:
        say(f"  MAC addresses, {how} ({res}): " + (f"{len(nb._rows(got[how]))} rows" if how in got else
                                                 f"no answer{' (' + errors[how] + ')' if how in errors else ''}"))
    say(f"  address and MAC pairs that would be reported: {len(nb.parse(got))}")
    vdoms = vdoms_of(ifaces)
    try:
        r = routing(s, secret, d["name"], vdoms)
        say(f"  routing read: {len(r['bgp_neighbors'])} BGP neighbors, {len(r['bgp_groups'])} neighbor groups, "
            f"{len(r['bgp_ranges'])} dynamic ranges, {len(r['local_in'])} local-in policies (VDOMs: {', '.join(vdoms)})")
        for v in vdoms[:MAX_VDOMS]:
            say(f"  FortiManager's answer, VDOM {v}: " + "; ".join(f"{k} {a}" for k, a in table_answers(s, secret, d["name"], v).items()))
    except (cc.HttpError, OSError) as e:
        say(f"  routing read: refused ({cc.short_error(e)}); the API admin's profile may need read access to router and firewall settings")
