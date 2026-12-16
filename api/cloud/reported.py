"""Cloud instances other tools report. A CSPM's findings name an instance, a cloud alert tool (GuardDuty, read from
the SIEM) describes one with its tags and network. Every source lands on the same cloud inventory row, one per
provider and instance id, so an instance is listed once whoever sees it:

  - a row a CTEM cloud integration wrote stays its own: its facts win, and the reporter is only added to Seen by
    (and fills details the API didn't give);
  - an instance no CTEM cloud integration reads gets a row marked reported, so the coverage gap shows. Its open ports
    aren't known, so it never counts toward scoring, exposure or fleet counts (only the cloud APIs' rows do).

Instance ids are checked against each provider's format before anything is stored; nothing here calls a cloud."""
from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

log = logging.getLogger("open-ctem.cloud")

LABELS = {"aws": "AWS", "azure": "Azure", "oci": "OCI", "gcp": "Google Cloud", "rapid7_cloudsec": "InsightCloudSec",
          "guardduty": "GuardDuty"}
IDS = {"aws": re.compile(r"^i-[0-9a-f]{8,17}$"),
       "oci": re.compile(r"^ocid1\.instance\.[a-z0-9.-]{10,200}$"),
       "azure": re.compile(r"^/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[^/\s]{1,90}/providers/"
                           r"Microsoft\.Compute/virtualMachines/[^/\s]{1,80}$", re.IGNORECASE)}
DETAIL_KEYS = ("vpc", "subnet", "groups", "type", "image", "role", "state", "zone", "launched", "account_name")
MAX_TAGS = 40
KEEP_DAYS = 7   # a reported row stays while any source has seen it this recently


@dataclass
class Seen:
    provider: str
    resource_id: str
    name: str | None = None
    account: str | None = None
    region: str | None = None
    private_ips: list[str] = field(default_factory=list)
    public_ips: list[str] = field(default_factory=list)
    device_id: str | None = None        # the reporter's own device for it, if it made one
    details: dict = field(default_factory=dict)


def _text(v, n: int) -> str | None:
    t = re.sub(r"[\x00-\x1f\x7f]", "", str(v if v is not None else "")).strip()
    return t[:n] or None


def valid(provider: str, resource_id: str | None) -> bool:
    rx = IDS.get(provider)
    return bool(rx and resource_id and rx.match(str(resource_id)))


def clean_tags(tags) -> dict:
    """A cloud's key/value tags as plain short strings; AWS's reserved aws: keys dropped except the stack name."""
    if isinstance(tags, list):   # [{"key": .., "value": ..}] as AWS events carry them
        tags = {t.get("key") or t.get("Key"): t.get("value") or t.get("Value") for t in tags if isinstance(t, dict)}
    out = {}
    for k, v in list((tags or {}).items())[:200] if isinstance(tags, dict) else []:
        key = _text(k, 128)
        if not key:
            continue
        if key.lower().startswith("aws:"):
            if key.lower() != "aws:cloudformation:stack-name":
                continue
            key = "Stack"
        out[key] = _text(v, 256) or ""
        if len(out) >= MAX_TAGS:
            break
    return out


def clean_details(d: dict) -> dict:
    out = {}
    tags = clean_tags(d.get("tags"))
    if tags:
        out["tags"] = tags
    for k in DETAIL_KEYS:
        v = d.get(k)
        if isinstance(v, list):
            v = [x for x in (_text(i, 200) for i in v[:20]) if x]
        else:
            v = _text(v, 300)
        if v:
            out[k] = v
    return out


def _ips(values) -> list[str]:
    out = []
    for v in values or []:
        try:
            ip = str(ipaddress.ip_address(str(v).strip()))
        except ValueError:
            continue
        if ip not in out:
            out.append(ip)
    return out[:20]


async def _device_for(db: AsyncSession, it: Seen):
    """The one host CTEM has at its private address, else the reporter's own device. Never by name: a tag like
    "qa.nginx.00" shortens to "qa", which isn't this machine."""
    from api.core.encryption import search_hash
    from api.models.device import Device
    hashes = [search_hash(ip) for ip in _ips(it.private_ips)]
    if hashes:
        ids = (await db.execute(select(Device.id).where(Device.ip_hash.in_(hashes)).limit(2))).scalars().all()
        if len(ids) == 1:
            return str(ids[0])
    return it.device_id


async def record(db: AsyncSession, source: str, integration_id: str | None, items: list[Seen], when: datetime) -> int:
    """Put what a tool reported on the one inventory row per instance. Returns how many instances it reported."""
    from api.models.cloud import CloudAsset
    done: set[tuple[str, str]] = set()
    for it in items:
        key = (it.provider, it.resource_id)
        if key in done or not valid(*key):
            continue
        done.add(key)
        row = (await db.execute(select(CloudAsset).where(CloudAsset.provider == it.provider,
                                                         CloudAsset.resource_id == it.resource_id))).scalar_one_or_none()
        if row is None:
            row = CloudAsset(provider=it.provider, resource_id=it.resource_id, integration_id=str(integration_id or source),
                             reported=True, seen_at=when, private_ips=[], public_ips=[], ports=[], firewalls=[],
                             internet_exposed=False)
            db.add(row)
        row.seen_by = {**(row.seen_by or {}), source: when.isoformat()}
        details = clean_details(it.details)
        if row.reported:   # nobody's API reads it: what the reporters say is all there is
            row.name = _text(it.name, 255) or row.name
            row.account = _text(it.account, 128) or row.account
            row.region = _text(it.region, 64) or row.region
            row.private_ips = _ips(it.private_ips) or row.private_ips or []
            row.public_ips = _ips(it.public_ips) or row.public_ips or []
            row.details = {**(row.details or {}), **details}
            row.seen_at = max(_aware(row.seen_at), when) if row.seen_at else when
        else:              # the API's row: its facts stay; only what it doesn't know is filled in
            have = row.details or {}
            row.details = {**{k: v for k, v in details.items() if k not in have or not have[k]}, **have}
        if not row.device_id:
            row.device_id = await _device_for(db, it)
    await db.flush()
    folded = await fold_twins(db, items)
    await db.commit()
    log.info("cloud inventory: %s reported %d instances (%d duplicate devices folded)", source, len(done), folded)
    return len(done)


async def forget(db: AsyncSession, source: str, before: datetime) -> int:
    """This source's last complete read didn't list these: it no longer sees them. A reported row goes when no other
    source has seen it within KEEP_DAYS either; a cloud API's row never goes from here (its own sync decides)."""
    from api.models.cloud import CloudAsset
    gone, devices, keep_from = [], [], before - timedelta(days=KEEP_DAYS)
    for row in (await db.execute(select(CloudAsset).where(CloudAsset.seen_by.is_not(None)))).scalars():
        seen = dict(row.seen_by or {})
        if _when(seen.get(source)) is None or _when(seen[source]) >= before:
            continue
        seen.pop(source)
        if row.reported and not any((_when(v) or keep_from) > keep_from for v in seen.values()):
            gone.append(row.id)
            devices.append(row.device_id)
        else:
            row.seen_by = seen
    if gone:
        from api.scoring.dirty import mark_devices
        await mark_devices(db, [d for d in devices if d])   # reported rows don't score, but its device is checked again
        await db.execute(delete(CloudAsset).where(CloudAsset.id.in_(gone)))
    await db.commit()
    return len(gone)


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _when(v) -> datetime | None:
    try:
        return _aware(datetime.fromisoformat(str(v)))
    except ValueError:
        return None


async def fold_twins(db: AsyncSession, items: list[Seen]) -> int:
    """A reporter's own device for an instance a cloud API also reads is the same machine: its findings, tags and
    history move to the API's device and the twin goes. Only on the exact provider and instance id, never a name."""
    from api.maintenance.merge_devices import _merge_one
    from api.models.cloud import CloudAsset
    from api.models.device import Device, DeviceType
    n = 0
    for it in items:
        if not it.device_id or not valid(it.provider, it.resource_id):
            continue
        keep_id = (await db.execute(select(CloudAsset.device_id).where(
            CloudAsset.provider == it.provider, CloudAsset.resource_id == it.resource_id,
            CloudAsset.reported.is_not(True)))).scalar_one_or_none()
        if not keep_id or str(keep_id) == str(it.device_id):
            continue
        keep, dup = await db.get(Device, keep_id), await db.get(Device, it.device_id)
        if keep is None or dup is None or dup.device_type != DeviceType.cloud_resource:
            continue   # only a reporter's stand-in record folds, never a real host
        await _merge_one(db, keep, dup)
        it.device_id = str(keep_id)
        n += 1
    return n


def seen_labels(seen_by: dict | None) -> list[str]:
    return [LABELS.get(k, k) for k in sorted(seen_by or {}, key=lambda k: (k not in ("aws", "azure", "oci", "gcp"), k))]
