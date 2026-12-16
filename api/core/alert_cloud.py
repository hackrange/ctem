"""The cloud instance behind an alert, for the alert page's device panel: what it is (its own tags: description,
application, environment, owner), what built it, and, for people who may see cloud exposure (cloud.view), where it
lives and how it's reached: account, region, network, addresses, firewalls, instance type, image and role. Read from
the one cloud inventory row for the instance id the alert names; nothing is fetched from a cloud here."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

# Tags people use for what a machine is and who owns it (first match wins), as AWS, Azure and OCI tags are named
WHAT = {"description": ("Description", "description", "Purpose", "purpose"),
        "application": ("Application", "application", "App", "app", "Service", "service", "Project", "project"),
        "environment": ("Environment", "environment", "Env", "env"),
        "owner": ("ITOwner", "Owner", "owner", "TechnicalOwner", "BusinessOwner", "Contact")}


def _pick(tags: dict, keys: tuple) -> str | None:
    return next((tags[k] for k in keys if tags.get(k)), None)


async def view(db: AsyncSession, me, alert: dict) -> dict | None:
    from api.auth.role_grants import can
    from api.cloud.reported import LABELS, seen_labels
    from api.core.cloud_names import is_cloud_id
    from api.models.cloud import CloudAsset
    rid = str(alert.get("resource_id") or alert.get("hostname") or "").strip()
    if not is_cloud_id(rid):
        return None
    row = (await db.execute(select(CloudAsset).where(CloudAsset.resource_id == rid)
                            .order_by(CloudAsset.reported.is_(True)).limit(1))).scalars().first()
    if row is None:
        return None
    det = row.details or {}
    tags = det.get("tags") or {}
    out = {"resource_id": rid, "name": row.name, "provider": LABELS.get(row.provider, row.provider),
           "what": {k: _pick(tags, keys) for k, keys in WHAT.items()}, "built_by": tags.get("Stack"),
           "seen_by": seen_labels(row.seen_by), "reported": bool(row.reported)}
    if can(me, "cloud.view"):   # where it is and how it's reached: the same facts the Cloud page shows
        out.update({"account": row.account, "account_name": det.get("account_name"), "region": row.region,
                    "vpc": det.get("vpc"), "subnet": det.get("subnet"),
                    "private_ips": row.private_ips or [], "public_ips": row.public_ips or [],
                    "groups": det.get("groups") or [f.get("name") or f.get("id") for f in row.firewalls or []],
                    "type": det.get("type"), "image": det.get("image"), "role": det.get("role"),
                    "internet_exposed": None if row.reported else bool(row.internet_exposed)})
    return out
