"""Azure beyond VMs (api/cloud/azure.py): Azure Arc servers, public load balancers, App Service web apps and API
Management gateways, all with the Reader role. Read-only; only Azure's management API is called.

  Arc server        a machine outside Azure that Azure manages: matched to its CTEM device by name or address, with
                    its OS. Azure has no firewall for it, so it never changes the device's internet exposure.
  load balancer     only one with a public frontend. A port is open from the internet when, for some backend, the
                    network security groups on its NIC and subnet allow the backend port from any address (no NSG
                    at all allows everything, as for VMs).
  web app, API      a website, found by its exact hostname (a custom domain first). Internet-facing when public
  Management        network access is on; App Service access restrictions that allow only listed sources make it
                    restricted instead. An API Management instance inside a virtual network in Internal mode is not
                    reachable from the internet.
A type a subscription can't be read for (the provider isn't registered, or no permission) is skipped with a warning,
so the rest of the sync still lands."""
from __future__ import annotations

import ipaddress
import logging
from urllib.parse import urlsplit

import httpx

from api.cloud.exposure import Instance, Opening, is_any, proto

log = logging.getLogger("open-ctem.cloud.azure")
API = {"arc": "2024-07-10", "web": "2023-12-01", "apim": "2022-08-01", "network": "2024-05-01"}
_SKIP = (400, 403, 404, 409)


async def optional(api, path: str, version: str, what: str, sub: str, warnings: list[str]) -> list[dict]:
    """A list a subscription may not have (provider not registered, no permission): [] and a warning, not a failure."""
    try:
        return await api.list(path, version)
    except httpx.HTTPStatusError as e:
        if e.response.status_code in _SKIP:
            warnings.append(f"{what} in subscription ...{sub[-4:]} couldn't be read (HTTP {e.response.status_code})")
            return []
        raise


def _private(ip: str | None) -> bool:
    try:
        return ipaddress.ip_address(str(ip)).is_private
    except ValueError:
        return False


async def arc_servers(api, sub: str, warnings: list[str]) -> list[Instance]:
    out = []
    for m in await optional(api, f"/subscriptions/{sub}/providers/Microsoft.HybridCompute/machines", API["arc"],
                            "Azure Arc servers", sub, warnings):
        p = m.get("properties") or {}
        name = p.get("displayName") or m.get("name")
        inst = Instance("azure", m["id"], name=name, account=sub, region=m.get("location"),
                        hostname=p.get("dnsFqdn") or p.get("machineFqdn") or name, tags=dict(m.get("tags") or {}),
                        kind="server", exposure=False, os=p.get("osSku") or p.get("osName"))
        for nic in (p.get("networkProfile") or {}).get("networkInterfaces") or []:
            for ip in nic.get("ipAddresses") or []:
                if _private(ip.get("address")):
                    inst.private_ips.append(ip["address"])
        out.append(inst)
    return out


def _backends(lb: dict, nics: dict, subnet_nsg: dict, nsgs: dict) -> list[tuple]:
    """(NIC NSG, subnet NSG) for every backend NIC of a load balancer that CTEM can see."""
    by_ipc = {}
    for nic in nics.values():
        for ipc in (nic.get("properties") or {}).get("ipConfigurations") or []:
            by_ipc[str(ipc.get("id", "")).lower()] = (nic, ipc)
    out = []
    for pool in (lb.get("properties") or {}).get("backendAddressPools") or []:
        for b in (pool.get("properties") or {}).get("backendIPConfigurations") or []:
            nic, ipc = by_ipc.get(str(b.get("id", "")).lower(), (None, None))
            if nic is None:
                continue
            nic_nsg = nsgs.get(str(((nic.get("properties") or {}).get("networkSecurityGroup") or {}).get("id", "")).lower())
            sn = subnet_nsg.get(str(((ipc.get("properties") or {}).get("subnet") or {}).get("id", "")).lower())
            out.append((nic_nsg, sn))
    return out


def lb_openings(lb: dict, backends: list[tuple]) -> list[Opening]:
    """The frontend ports a public load balancer opens to the internet after its backends' NSGs."""
    from api.cloud.azure import _first, _inbound
    p, name, out = lb.get("properties") or {}, lb.get("name", "load balancer"), []
    rules = [(r, (r.get("properties") or {}).get("frontendPort"), (r.get("properties") or {}).get("backendPort"))
             for r in p.get("loadBalancingRules") or []]
    rules += [(r, (r.get("properties") or {}).get("frontendPort") or (r.get("properties") or {}).get("frontendPortRangeStart"),
               (r.get("properties") or {}).get("backendPort")) for r in p.get("inboundNatRules") or []]
    for r, front, back in rules:
        pr = proto((r.get("properties") or {}).get("protocol"))
        port = int(back) if back not in (None, 0, "0") else None   # 0: HA ports, every port
        allowed = not backends or any(
            all(_first(_inbound(g), pr, port, True) == "Allow" for g in pair if g) for pair in backends)
        if not allowed:
            continue
        lo = int(front) if front not in (None, 0, "0") else None
        via = f"load balancer {name} rule {r.get('name', '')}" + ("" if backends else " (no backend seen: its NSGs unknown)")
        out.append(Opening(pr, lo, lo, ["0.0.0.0/0"], via[:120]))
    return out


async def load_balancers(api, sub: str, warnings: list[str], nics: dict, nsgs: dict, pips: dict, subnet_nsg: dict) -> list[Instance]:
    out = []
    for lb in await optional(api, f"/subscriptions/{sub}/providers/Microsoft.Network/loadBalancers", API["network"],
                             "load balancers", sub, warnings):
        p = lb.get("properties") or {}
        public = [pips[ref]["properties"]["ipAddress"] for f in p.get("frontendIPConfigurations") or []
                  if (ref := str(((f.get("properties") or {}).get("publicIPAddress") or {}).get("id", "")).lower()) in pips
                  and (pips[ref].get("properties") or {}).get("ipAddress")]
        if not public:
            continue   # an internal load balancer: nothing reaches it from the internet
        backends = _backends(lb, nics, subnet_nsg, nsgs)
        inst = Instance("azure", lb["id"], name=lb.get("name"), account=sub, region=lb.get("location"), hostname=lb.get("name"),
                        public_ips=public, tags=dict(lb.get("tags") or {}), kind="resource")
        for pair in backends:
            for g, where in zip(pair, ("network interface", "subnet")):
                if g:
                    inst.add_firewall(f"Azure NSG ({where})", g.get("id"), g.get("name"))
        inst.openings = lb_openings(lb, backends)
        out.append(inst)
    return out


def _restrictions(cfg: dict) -> list[str] | None:
    """The sources App Service access restrictions allow, or None when anyone may connect."""
    rules = [r for r in ((cfg.get("properties") or {}).get("ipSecurityRestrictions") or []) if isinstance(r, dict)]
    allows = [r for r in rules if str(r.get("action") or "Allow").lower() == "allow"]
    if not rules or any(is_any(r.get("ipAddress")) for r in allows):
        return None
    srcs = [str(r.get("ipAddress") or r.get("tag") or str(r.get("vnetSubnetResourceId") or "").rsplit("/", 1)[-1] or "")
            for r in allows]
    return [s for s in srcs if s][:20] or ["(nothing allowed)"]


def _site_host(p: dict) -> str | None:
    names = [h for h in p.get("hostNames") or [] if isinstance(h, str)]
    custom = [h for h in names if not h.lower().endswith((".azurewebsites.net", ".azurewebsites.us"))]
    return (custom or names or [p.get("defaultHostName")])[0]


async def web_apps(api, sub: str, warnings: list[str]) -> list[Instance]:
    out = []
    for site in await optional(api, f"/subscriptions/{sub}/providers/Microsoft.Web/sites", API["web"], "web apps", sub, warnings):
        p = site.get("properties") or {}
        host = _site_host(p)
        if not host:
            continue
        inst = Instance("azure", site["id"], name=site.get("name"), account=sub, region=site.get("location"), hostname=host,
                        tags=dict(site.get("tags") or {}), kind="website")
        public = str(p.get("publicNetworkAccess") or "Enabled").lower() != "disabled" and p.get("state", "Running") == "Running"
        if public:
            srcs = None
            try:
                srcs = _restrictions(await api.get_one(f"{site['id']}/config/web", API["web"]))
            except httpx.HTTPStatusError:   # counted as open to anyone, and said so
                warnings.append(f"access restrictions of a web app in ...{sub[-4:]} couldn't be read; counted as open")
            inst.public = True
            via = "App Service" + (" access restrictions" if srcs else " (public network access on)")
            for port in ([443] if p.get("httpsOnly") else [443, 80]):
                inst.openings.append(Opening("tcp", port, port, srcs or ["0.0.0.0/0"], via))
        out.append(inst)
    return out


async def api_gateways(api, sub: str, warnings: list[str]) -> list[Instance]:
    out = []
    for svc in await optional(api, f"/subscriptions/{sub}/providers/Microsoft.ApiManagement/service", API["apim"],
                              "API Management", sub, warnings):
        p = svc.get("properties") or {}
        custom = [h.get("hostName") for h in p.get("hostnameConfigurations") or []
                  if isinstance(h, dict) and str(h.get("type", "")).lower() == "proxy" and h.get("hostName")]
        host = (custom or [urlsplit(str(p.get("gatewayUrl") or "")).hostname])[0]
        if not host:
            continue
        inst = Instance("azure", svc["id"], name=svc.get("name"), account=sub, region=svc.get("location"), hostname=host,
                        tags=dict(svc.get("tags") or {}), kind="website",
                        public_ips=[ip for ip in p.get("publicIPAddresses") or [] if isinstance(ip, str)])
        internal = str(p.get("virtualNetworkType") or "None").lower() == "internal"
        if not internal and str(p.get("publicNetworkAccess") or "Enabled").lower() != "disabled":
            inst.public = True
            inst.openings.append(Opening("tcp", 443, 443, ["0.0.0.0/0"], "API Management gateway"))
        out.append(inst)
    return out


_OWNER = {"applicationgateways": "Application Gateway", "azurefirewalls": "Azure Firewall", "bastionhosts": "Bastion",
          "virtualnetworkgateways": "VPN or ExpressRoute gateway", "natgateways": "NAT gateway", "frontdoors": "Front Door",
          "publicipprefixes": "Public IP prefix", "virtualhubs": "Virtual WAN hub", "managedclusters": "AKS cluster"}


def other_public_ips(sub: str, pips: dict) -> list[Instance]:
    """Public IP addresses that are in use by something other than a VM's network interface or a load balancer (read
    with them above): gateways, firewalls, Bastion, NAT. From the list the VMs already needed; no new call. Their
    rules aren't read, so no ports are claimed; the outside check says what answers."""
    out = []
    for pid, pip in pips.items():
        p = pip.get("properties") or {}
        ip, cfg = p.get("ipAddress"), str((p.get("ipConfiguration") or {}).get("id") or "").lower()
        if not ip or not cfg or "/networkinterfaces/" in cfg or "/loadbalancers/" in cfg:
            continue
        parts = cfg.split("/providers/")[-1].split("/")
        owner_type = parts[1] if len(parts) > 2 else ""
        owner = parts[2] if len(parts) > 2 else pip.get("name")
        label = _OWNER.get(owner_type, owner_type or "resource")
        out.append(Instance("azure", pip["id"], name=f"{label} {owner}"[:255], account=sub, region=pip.get("location"),
                            public_ips=[ip], tags=dict(pip.get("tags") or {}), kind="resource"))
    return out
