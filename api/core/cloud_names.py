"""Cloud instance IDs to the names people know. A tool that names a host only by its cloud ID (an AWS finding says
"i-0abc...") shows the CTEM device linked to that instance in the cloud inventory, else the instance's own name tag;
the ID is kept beside it (resource_id), and rules written for either still match (api/core/alert_allow.py)."""
from __future__ import annotations

import re

from sqlalchemy import select

CLOUD_ID = re.compile(r"^(i-[0-9a-f]{8,17}|ocid1\.instance\.[a-z0-9.-]{10,200}|/subscriptions/[^\s]{10,400})$", re.IGNORECASE)


def is_cloud_id(v) -> bool:
    return bool(CLOUD_ID.match(str(v or "").strip()))


async def names(db, ids) -> dict[str, tuple[str, str]]:
    """{cloud ID: (device hostname, "device") or (the instance's name tag, "tag")} for the IDs CTEM's cloud inventory
    knows. A tag is a label only: anyone who may tag the instance sets it, so rules never match on it."""
    return {rid: (name, how) for rid, (name, how, _) in (await lookup(db, ids)).items()}


async def lookup(db, ids) -> dict[str, tuple[str, str, str | None]]:
    """names(), plus the CTEM device each instance is linked to (None when it has none)."""
    from api.models.cloud import CloudAsset
    from api.models.device import Device
    want = sorted({str(i).strip() for i in ids if is_cloud_id(i)})
    if not want:
        return {}
    out = {}
    for i in range(0, len(want), 500):
        q = (select(CloudAsset.resource_id, CloudAsset.name, Device.hostname, Device.id)
             .outerjoin(Device, Device.id == CloudAsset.device_id).where(CloudAsset.resource_id.in_(want[i:i + 500])))
        for rid, name, host, dev in (await db.execute(q)).all():
            if host or name:
                out[rid] = ((host, "device") if host else (name, "tag")) + (str(dev) if dev else None,)
    return out


async def rename(db, alerts: list[dict], field: str = "hostname") -> None:
    """Put the known name in each alert's host field and keep the cloud ID as resource_id."""
    found = await lookup(db, {a.get(field) for a in alerts})
    for a in alerts:
        rid = str(a.get(field) or "").strip()
        if rid in found:
            name, how, dev = found[rid]
            a["resource_id"], a[field], a["named_by"] = rid, name, how
            if dev:   # linked by the instance id itself, not by a name that may be shared
                a["cloud_device_id"] = dev
            a.setdefault("title_tool", a.get("title"))   # rules written for the tool's own wording still match
            for k in ("title", "description"):   # "The EC2 instance i-0abc..." reads "The EC2 instance web01 (i-0abc...)"
                if isinstance(a.get(k), str) and rid in a[k]:
                    a[k] = a[k].replace(rid, f"{name} ({rid})")
