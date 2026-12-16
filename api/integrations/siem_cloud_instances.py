"""Cloud instances the SIEM's cloud alerts describe. AWS GuardDuty findings carry the whole instance: its account,
region, name and other tags, network (VPC, subnet, private and public addresses, security groups), instance type,
image and IAM role. Once every few hours, one read-only search takes the newest finding per instance from the last 30
days, and each instance goes on the cloud inventory (api/cloud/reported.py), so an alert that names only "i-0abc..."
shows the machine people know, and instances no CTEM cloud integration reads still appear in the inventory."""
from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone

from api.cloud.reported import Seen, valid

log = logging.getLogger("open-ctem.splunk")

SOURCE = "guardduty"
EVERY_HOURS = 6
MAX_ROWS = 2000
SPL = ('search index=* sourcetype="aws:cloudwatch:guardduty" '
       '| spath path=resource.instanceDetails.instanceId output=ctem_iid | where isnotnull(ctem_iid) '
       '| dedup ctem_iid | head ' + str(MAX_ROWS) + ' | table _raw')
_ACCOUNT = re.compile(r"^\d{12}$")
_REGION = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-\d{1,2}$")


def parse(raw: str | None) -> Seen | None:
    """One GuardDuty finding (the EventBridge detail, or the event around it) to the instance it describes."""
    try:
        d = json.loads(raw or "")
    except ValueError:
        return None
    if not isinstance(d, dict):
        return None
    d = d.get("detail") if isinstance(d.get("detail"), dict) else d
    inst = ((d.get("resource") or {}).get("instanceDetails") or {}) if isinstance(d.get("resource"), dict) else {}
    iid = str(inst.get("instanceId") or "")
    if not valid("aws", iid):
        return None
    account, region = str(d.get("accountId") or ""), str(d.get("region") or "")
    nics = [n for n in (inst.get("networkInterfaces") or []) if isinstance(n, dict)][:8]
    private, public, groups = [], [], []
    for n in nics:
        private += [n.get("privateIpAddress")] + [p.get("privateIpAddress") for p in n.get("privateIpAddresses") or []
                                                  if isinstance(p, dict)]
        public.append(n.get("publicIp"))
        groups += [g.get("groupName") or g.get("groupId") for g in n.get("securityGroups") or [] if isinstance(g, dict)]
    tags = inst.get("tags") or []
    name = next((t.get("value") for t in tags if isinstance(t, dict) and t.get("key") == "Name"), None)
    role = str(((inst.get("iamInstanceProfile") or {}).get("arn")) or "").rsplit("/", 1)[-1] or None
    return Seen(provider="aws", resource_id=iid, name=name, account=account if _ACCOUNT.match(account) else None,
                region=region if _REGION.match(region) else None,
                private_ips=[p for p in private if p], public_ips=[p for p in public if p],
                details={"tags": tags, "vpc": nics[0].get("vpcId") if nics else None,
                         "subnet": nics[0].get("subnetId") if nics else None,
                         "groups": list(dict.fromkeys(g for g in groups if g)), "type": inst.get("instanceType"),
                         "image": inst.get("imageDescription") or inst.get("imageId"), "role": role,
                         "state": inst.get("instanceState"), "zone": inst.get("availabilityZone"),
                         "launched": inst.get("launchTime")})


async def refresh(splunk, db) -> int:
    """Read the newest GuardDuty finding per instance and put each instance on the cloud inventory. Read-only."""
    from api.cloud import reported
    from api.integrations.splunk import _due
    if not await _due(db, "siem_cloud_instances_at", hours=EVERY_HOURS):
        return 0
    started = datetime.now(timezone.utc)
    rows = await splunk.run_search(SPL, earliest="-30d", latest="now", max_rows=MAX_ROWS, strict=True)
    items = [s for s in (parse(r.get("_raw")) for r in rows) if s is not None]
    iid = getattr(splunk, "integration_id", None)
    n = await reported.record(db, SOURCE, iid, items, started)
    if len(rows) < MAX_ROWS:   # the whole 30 days was read: an instance with no finding in it has left this list
        await reported.forget(db, SOURCE, started)
    return n
