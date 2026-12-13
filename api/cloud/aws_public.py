"""AWS beyond EC2 instances (api/cloud/aws.py), for the External Attack Surface: every other network interface with a
public address (load balancers, NAT gateways, databases, functions, endpoints), CloudFront distributions and API
Gateway APIs. Read-only.

  interfaces     from the DescribeNetworkInterfaces call aws.py already makes: no new permission. A load balancer's
                 interfaces (one per zone) become one resource; its security groups and network ACLs give its
                 openings the same way as an instance's.
  CloudFront     cloudfront:ListDistributions. Each enabled distribution is a website by its first alternate domain
  API Gateway    name (else its cloudfront.net name); each REST, HTTP or WebSocket API that isn't private is a website
                 by its execute-api name (apigateway:GET).
A list the key can't read (AccessDenied) is skipped with a warning naming the permission, so the rest still lands."""
from __future__ import annotations

import logging
import re

from api.cloud.exposure import Instance, Opening

log = logging.getLogger("open-ctem.cloud.aws")
_ELB = re.compile(r"^ELB (?:(app|net|gwy)/)?([\w-]{1,64})(?:/([0-9a-f]{1,32}))?$")
_NAT = re.compile(r"\b(nat-[0-9a-f]{8,32})\b")
_TYPES = {"nat_gateway": "NAT gateway", "lambda": "Lambda function", "vpc_endpoint": "VPC endpoint",
          "network_load_balancer": "Network load balancer", "gateway_load_balancer": "Gateway load balancer",
          "global_accelerator_managed": "Global Accelerator", "api_gateway_managed": "API Gateway (VPC link)",
          "transit_gateway": "Transit gateway", "efa": "EFA interface", "quicksight": "QuickSight"}
_DENIED = ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnrecognizedClientException")


def _public(e: dict) -> bool:
    return any((p.get("Association") or {}).get("PublicIp") for p in e.get("PrivateIpAddresses", []))


def _what(e: dict) -> tuple[str, str]:
    """(key, name): one key for every interface of the same load balancer or NAT gateway, else the interface's own."""
    desc, typ = str(e.get("Description") or "")[:200], str(e.get("InterfaceType") or "")
    m = _ELB.match(desc)
    if m:
        kind = {"app": "Application load balancer", "net": "Network load balancer", "gwy": "Gateway load balancer"}.get(m.group(1) or "",
                                                                                                                  "Classic load balancer")
        return f"elb/{m.group(1) or 'classic'}/{m.group(2)}/{m.group(3) or ''}", f"{kind} {m.group(2)}"
    m = _NAT.search(desc)
    if typ == "nat_gateway" and m:
        return f"nat/{m.group(1)}", f"NAT gateway {m.group(1)}"
    if desc.startswith("RDSNetworkInterface"):
        return f"eni/{e.get('NetworkInterfaceId')}", "Database (RDS)"
    label = _TYPES.get(typ) or (desc[:60] or "Network interface")
    return f"eni/{e.get('NetworkInterfaceId')}", label


def interfaces(enis: list[dict], account: str, region: str, rules) -> list[Instance]:
    """The public interfaces that aren't an instance's, grouped per load balancer or NAT gateway. `rules(inst, eni)`
    adds an interface's addresses, firewalls and openings (aws.eni_rules)."""
    found: dict[str, Instance] = {}
    for e in enis:
        if not _public(e) or not str(e.get("NetworkInterfaceId") or "").startswith("eni-"):
            continue
        key, name = _what(e)
        inst = found.get(key)
        if inst is None:
            inst = found[key] = Instance("aws", f"{account}/{region}/{key}"[:512], name=name[:255], account=account,
                                         region=region, kind="resource")
        rules(inst, e)
    for inst in found.values():
        inst.public_ips = sorted(set(inst.public_ips))
        inst.private_ips = sorted(set(inst.private_ips))
    return list(found.values())


def _denied(e: Exception) -> bool:
    code = str(getattr(e, "response", {}).get("Error", {}).get("Code", ""))
    return code in _DENIED


def distributions(session, account: str, warnings: list[str]) -> list[Instance]:
    out = []
    try:
        cf = session.client("cloudfront", region_name="us-east-1")
        for page in cf.get_paginator("list_distributions").paginate(PaginationConfig={"PageSize": 100}):
            for d in (page.get("DistributionList") or {}).get("Items", []) or []:
                if not d.get("Enabled", True):
                    continue
                aliases = [a for a in ((d.get("Aliases") or {}).get("Items") or []) if isinstance(a, str)]
                host = (aliases or [d.get("DomainName")])[0]
                if not host:
                    continue
                inst = Instance("aws", f"{account}/cloudfront/{d.get('Id')}"[:512], name=(d.get("Comment") or host)[:255],
                                account=account, region="global", hostname=host[:253], kind="website")
                inst.public = True
                inst.openings.append(Opening("tcp", 443, 443, ["0.0.0.0/0"], "CloudFront distribution"))
                if str((d.get("DefaultCacheBehavior") or {}).get("ViewerProtocolPolicy", "")) == "allow-all":
                    inst.openings.append(Opening("tcp", 80, 80, ["0.0.0.0/0"], "CloudFront distribution (HTTP allowed)"))
                out.append(inst)
    except Exception as e:
        if not _denied(e):
            raise
        warnings.append("CloudFront distributions couldn't be read (add cloudfront:ListDistributions to read them)")
    return out


def api_gateways(session, account: str, region: str, warnings: list[str]) -> list[Instance]:
    out = []
    try:
        gw = session.client("apigateway", region_name=region)
        for page in gw.get_paginator("get_rest_apis").paginate(PaginationConfig={"PageSize": 500}):
            for a in page.get("items", []) or []:
                types = (a.get("endpointConfiguration") or {}).get("types") or []
                if "PRIVATE" in types or a.get("disableExecuteApiEndpoint"):
                    continue
                out.append(_api(account, region, str(a.get("id") or ""), a.get("name"),
                                f"{a.get('id')}.execute-api.{region}.amazonaws.com"))
        v2 = session.client("apigatewayv2", region_name=region)
        token = None
        for _ in range(50):
            page = v2.get_apis(**({"NextToken": token} if token else {}), MaxResults="500")
            for a in page.get("Items", []) or []:
                if a.get("DisableExecuteApiEndpoint"):
                    continue
                host = str(a.get("ApiEndpoint") or "").split("://")[-1].split("/")[0]
                out.append(_api(account, region, str(a.get("ApiId") or ""), a.get("Name"), host))
            token = page.get("NextToken")
            if not token:
                break
    except Exception as e:
        if not _denied(e):
            raise
        warnings.append(f"API Gateway in {region} couldn't be read (add apigateway:GET to read it)")
    return [i for i in out if i.hostname]


def _api(account: str, region: str, api_id: str, name, host: str) -> Instance:
    inst = Instance("aws", f"{account}/{region}/apigateway/{api_id}"[:512], name=str(name or api_id)[:255], account=account,
                    region=region, hostname=host[:253] or None, kind="website")
    inst.public = True
    inst.openings.append(Opening("tcp", 443, 443, ["0.0.0.0/0"], "API Gateway endpoint"))
    return inst
