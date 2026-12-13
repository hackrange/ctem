"""Oracle Cloud beyond instances (api/cloud/oci.py), for the External Attack Surface: regional public IPs (reserved
ones, and ephemeral ones a NAT gateway holds) and public load balancers. Read-only, signed GETs on the region's own
oraclecloud.com hosts; the "read all-resources" policy the connector already needs covers them.

Their listeners and rules aren't evaluated, so no ports are claimed for them: the outside check says what answers.
A list a compartment can't be read for (403/404) is skipped with a warning, so the region's instances still land."""
from __future__ import annotations

import logging
from urllib.parse import quote

from api.cloud.exposure import Instance

log = logging.getLogger("open-ctem.cloud.oci")
_SKIP = (401, 403, 404)


async def _optional(api, url: str, what: str, warnings: list[str]) -> list[dict]:
    import httpx
    try:
        return await api.list(url)
    except httpx.HTTPStatusError as e:
        if e.response.status_code in _SKIP:
            msg = f"{what} couldn't be read (Oracle answered {e.response.status_code})"
            if msg not in warnings:
                warnings.append(msg)
            return []
        raise


async def extras(api, tenancy: str, region: str, comps: list[str], known: set[str], warnings: list[str]) -> list[Instance]:
    """Public IPs and load balancers in the region's compartments; `known` addresses (instances') are left out."""
    iaas = f"https://iaas.{region}.oraclecloud.com"
    out: list[Instance] = []
    for comp in comps:
        q = quote(comp)
        for p in await _optional(api, f"{iaas}/20160918/publicIps?scope=REGION&compartmentId={q}", "public IPs", warnings):
            ip = p.get("ipAddress")
            if not ip or ip in known or not p.get("assignedEntityId") or p.get("lifecycleState") not in ("ASSIGNED", "AVAILABLE"):
                continue   # an unassigned reservation reaches nothing
            what = {"NAT_GATEWAY": "NAT gateway"}.get(str(p.get("assignedEntityType") or ""), "Reserved public IP")
            out.append(Instance("oci", str(p.get("id"))[:512], name=f"{what} {p.get('displayName') or ''}".strip()[:255],
                                account=tenancy, region=region, public_ips=[ip], kind="resource"))
            known.add(ip)
        for lb in await _optional(api, f"{iaas}/20170115/loadBalancers?compartmentId={q}", "load balancers", warnings):
            if lb.get("lifecycleState") not in (None, "ACTIVE"):
                continue
            public = [a.get("ipAddress") for a in lb.get("ipAddresses") or [] if a.get("isPublic") and a.get("ipAddress")]
            public = [ip for ip in public if ip not in known]
            if not public:
                continue
            ports = sorted({int(v.get("port")) for v in (lb.get("listeners") or {}).values()
                            if isinstance(v, dict) and str(v.get("port", "")).isdigit()})
            name = f"Load balancer {lb.get('displayName') or ''}".strip()
            if ports:
                name += " (listens on " + ", ".join(str(x) for x in ports[:8]) + ")"
            out.append(Instance("oci", str(lb.get("id"))[:512], name=name[:255], account=tenancy, region=region,
                                public_ips=public, kind="resource"))
            known.update(public)
    return out
