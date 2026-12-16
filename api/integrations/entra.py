"""Microsoft Entra ID through Microsoft Graph, for the Azure integration when "Read Microsoft Entra ID" is on: admin
roles and MFA registration (entra_roles), enterprise apps and their permissions (entra_apps) and tenant settings
(entra_tenant), once a day, GET requests only, with the integration's own app registration.

Each area becomes posture findings (source "entra"; a person's findings count toward their identity risk through
api/core/identity_posture.py) and enterprise apps become SaaS app records. An area the app has no permission for is
skipped with a warning naming the permission, and its earlier findings are kept as they were, never resolved by a read
that didn't happen."""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from api.integrations import entra_apps, entra_roles, entra_tenant
from api.integrations.entra_graph import Graph, MissingPermission

log = logging.getLogger("open-ctem.entra")
SOURCE = "entra"
EVERY_HOURS = 24
AREAS = {"roles": ("entra:roles:", "entra:mfa:"), "apps": ("entra:apps:",), "tenant": ("entra:ca:", "entra:tenant:"),
         "federation": ("entra:federation:",)}   # federation needs one more permission: read (and resolved) on its own
_RISK = {"critical": 90.0, "high": 70.0, "medium": 40.0, "low": 10.0}


def enabled(config: dict) -> bool:
    return bool(config.get("read_directory"))


async def run(config: dict, db: AsyncSession, warnings: list[str], client) -> int:
    """Read every area and save it; returns the number of open findings this read made."""
    graph = Graph(config, client)
    await graph.auth()
    now = datetime.now(timezone.utc)
    done, found = set(), []
    for area, step in (("roles", _roles), ("apps", _apps), ("tenant", _tenant)):
        try:
            got = await step(graph, db, config, now)
            found += got.pop("findings")
            done |= {area} | set(got.get("also_done") or ())
            warnings += got.get("warnings") or []
        except MissingPermission as e:
            warnings.append(f"Entra ID {area}: the app registration needs the {e} permission (Microsoft Graph, application)")
        except Exception as e:  # noqa: BLE001 -- one area failing never stops the others
            log.warning("Entra ID %s read failed: %s", area, type(e).__name__)
            warnings.append(f"Entra ID {area}: the read failed this time ({type(e).__name__}); the next sync tries again")
    await save(db, found, done, now)
    from api.core.identity_posture import refresh
    await refresh(db)
    return len(found)


async def _roles(graph, db, config, now) -> dict:
    return {"findings": entra_roles.findings(await entra_roles.collect(graph))}


async def _apps(graph, db, config, now) -> dict:
    rows = entra_apps.apps(await entra_apps.collect(graph), str(config.get("tenant_id") or ""), now)
    await _records(db, rows, now)
    return {"findings": entra_apps.findings(rows)}


async def _tenant(graph, db, config, now) -> dict:
    from api.models.settings import AppSetting
    data = await entra_tenant.collect(graph)
    row = (await db.execute(select(AppSetting).where(AppSetting.key == entra_tenant.FEDERATION_KEY))).scalar_one_or_none()
    try:
        saved = json.loads(row.value) if row and row.value else {}
    except ValueError:
        saved = {}
    if data["federation"] is None:   # not read: its earlier findings stay as they were
        return {"findings": entra_tenant.findings(data),
                "warnings": ["Entra ID federation trust isn't checked: the app registration needs the Domain.Read.All "
                             "permission (Microsoft Graph, application)"]}
    prints, changed = entra_tenant.federation_changes(data["federation"], saved, now)
    row = row or AppSetting(key=entra_tenant.FEDERATION_KEY, is_sensitive=False)
    row.value = json.dumps(prints)
    db.add(row)
    return {"findings": entra_tenant.findings(data) + changed, "also_done": ["federation"]}


async def _records(db: AsyncSession, rows: list[dict], now: datetime) -> None:
    """Enterprise apps that hold a permission or a consent, as SaaS app records; the ones gone are removed."""
    from api.models.identity import SaasAppRecord
    have = {r.external_id: r for r in (await db.execute(select(SaasAppRecord).where(SaasAppRecord.source == SOURCE))).scalars()}
    keep = set()
    for r in rows:
        s = r["sp"]
        app_id = str(s.get("appId") or "")
        if not app_id:
            continue
        rec = have.get(app_id) or SaasAppRecord(source=SOURCE, external_id=app_id)
        level = entra_apps.risk(r)
        scopes = [f"{res}: {p} (app)" for res, p in sorted(r["app_perms"])] + \
                 [f"{res}: {p} (everyone)" for res, p in sorted(r["tenant_scopes"])] + \
                 [f"{res}: {p} (people who consented)" for res, p in sorted(r["user_scopes"])]
        risky = entra_apps.TAKEOVER | entra_apps.DATA | entra_apps.DELEGATED_RISKY
        rec.app_name = str(s.get("displayName") or app_id)[:256]
        rec.app_category = "connected_app"
        pub = (s.get("verifiedPublisher") or {}).get("displayName") or s.get("publisherName")
        rec.vendor = (f"{pub}{'' if r['verified'] else ' (unverified)'}" if pub else ("Your organization" if r["own"] else None))
        rec.risk_level, rec.risk_score, rec.user_count = level, _RISK[level], len(r["users"])
        rec.oauth_scopes = scopes[:200]
        rec.data_access_scopes = [x for x in scopes if x.split(": ", 1)[1].split(" (")[0] in risky][:200]
        rec.last_seen = now
        db.add(rec)
        keep.add(app_id)
    gone = [k for k in have if k not in keep]
    if gone:
        await db.execute(delete(SaasAppRecord).where(SaasAppRecord.source == SOURCE, SaasAppRecord.external_id.in_(gone)))


async def save(db: AsyncSession, found: list, done: set[str], now: datetime) -> None:
    """Upsert this read's findings; findings of an area read this time that weren't found again are resolved."""
    from api.core.encryption import search_hash
    from api.integrations.grip import _mask_email
    from api.models.identity import PostureFinding
    prefixes = tuple(p for a in done for p in AREAS[a])
    have = {p.external_id: p for p in (await db.execute(select(PostureFinding).where(PostureFinding.source == SOURCE))).scalars()}
    keep = set()
    for f in found:
        p = have.get(f.ext) or PostureFinding(source=SOURCE, external_id=f.ext, detected_at=now)
        p.finding_type, p.severity, p.title, p.description = f.kind, f.severity, f.title[:512], f.description[:4000]
        p.affected_count, p.is_resolved, p.resolved_at = max(1, int(f.count or 1)), False, None
        p.app_name, p.app_external_id = (f.app or "Microsoft Entra ID")[:256], (f.app_id or None)
        if f.email:
            p.user_email_hash, p.user_display = search_hash(f.email.strip().lower()), _mask_email(f.email.strip().lower())[:256]
        db.add(p)
        keep.add(f.ext)
    gone = [e for e, p in have.items() if e not in keep and e.startswith(prefixes) and not p.is_resolved] if prefixes else []
    if gone:
        await db.execute(update(PostureFinding).where(PostureFinding.source == SOURCE, PostureFinding.external_id.in_(gone))
                         .values(is_resolved=True, resolved_at=now))
    await db.commit()
