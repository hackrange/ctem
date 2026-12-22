"""Integration CRUD: configure connectors, trigger syncs, view status."""
from __future__ import annotations

import logging
import re
import uuid

from croniter import croniter
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

log = logging.getLogger("open-ctem.integrations")

from api.auth.rbac import require
from api.core import integration_audit as audit
from api.core import vendor_names
from api.core.db import get_session
from api.integrations.base import unscheduled
from api.models.integration import IntegrationConfig, SyncJob, Vendor
from api.models.user import User
from api.auth.role_grants import can


from api.routes.integration_checks import _check_vendor_config, _validate_base_url  # noqa: E402,F401

router = APIRouter(prefix="/api/v1/integrations", tags=["integrations"])


@router.get("")
async def list_integrations(
    u: User = Depends(require("integrations.manage")),
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(select(IntegrationConfig).order_by(IntegrationConfig.vendor))
    owned = await _shipper_owned(db)
    from api.core.cs_spotlight import states
    spot = await states(db)   # a shipper-fed CrowdStrike's Spotlight switch, shown on its card
    return {"integrations": [{**_summary(i), "shipper_managed": str(i.id) in owned,
                              **({"unscheduled": False} if str(i.id) in owned else {}),   # its shipper runs it
                              **({"spotlight": spot[str(i.id)]} if str(i.id) in spot else {})} for i in result.scalars()],
            "can_truncate": can(u, "integrations.truncate")}


async def _shipper_owned(db) -> set[str]:
    """Integration ids a shipper still owns (any of its sources, enabled or not)."""
    from api.models.collector import CollectorProfile
    out = set()
    for prof in (await db.execute(select(CollectorProfile))).scalars():
        out.update(str(m["integration_id"]) for m in (prof.modules or {}).values() if m.get("integration_id"))
    return out


@router.get("/vendors")
async def list_vendors(
    _: User = Depends(require("integrations.manage")),
):
    """All vendor slugs supported by this instance -- for the add-integration modal."""
    return {
        "vendors": [
            {"slug": v.value, "label": vendor_names.MENU.get(v.value) or vendor_names.name(v.value)}
            for v in Vendor if v.value not in vendor_names.HIDDEN
        ]
    }


# Known fallback models per vendor -- shown before fetching live list
_KNOWN_MODELS: dict[str, list[str]] = {
    "anthropic": [
        "claude-opus-5-5",
        "claude-sonnet-5-5",
        "claude-haiku-5-5",
        "claude-fable-5-2",
        "claude-opus-5",
        "claude-sonnet-5",
        "claude-haiku-4-5",
        "claude-sonnet-4-6",
    ],
    "openai": [
        "gpt-4o",
        "gpt-4o-mini",
        "o1",
        "o1-mini",
        "o3-mini",
        "gpt-4-turbo",
        "gpt-3.5-turbo",
    ],
}

_ANTHROPIC_HEADERS = "2023-06-01"


class VendorModelsRequest(BaseModel):
    vendor: str
    api_key: str
    base_url: str = ""


@router.post("/vendor-models")
async def fetch_vendor_models(
    body: VendorModelsRequest,
    _: User = Depends(require("integrations.manage")),
):
    """Fetch available model IDs directly from the AI provider using the supplied key."""
    vendor = body.vendor.lower()
    if vendor not in ("anthropic", "openai", "custom_ai", "ai"):
        return {"models": _KNOWN_MODELS.get(vendor, [])}

    base = (body.base_url or "").rstrip("/")
    if base:
        _validate_base_url(base)
    else:
        base = "https://api.anthropic.com" if vendor in ("anthropic", "ai") else "https://api.openai.com"

    if vendor in ("anthropic", "ai"):
        url = f"{base}/v1/models"
        headers = {
            "x-api-key": body.api_key,
            "anthropic-version": _ANTHROPIC_HEADERS,
        }
    else:
        url = f"{base}/v1/models"
        headers = {"Authorization": f"Bearer {body.api_key}"}

    from api.core.ssrf import safe_client
    try:
        async with safe_client(timeout=10.0) as client:
            resp = await client.get(url, headers=headers)
        if resp.status_code != 200:
            return {"models": _KNOWN_MODELS.get(vendor, []), "error": f"API returned {resp.status_code}"}
        data = resp.json()
        # Anthropic: {"data": [{"id": ...}]} -- OpenAI same shape
        models_raw = data.get("data", [])
        models = sorted(
            m["id"] for m in models_raw if isinstance(m, dict) and m.get("id")
        )
        return {"models": models or _KNOWN_MODELS.get(vendor, [])}
    except Exception as exc:
        log.warning("vendor-models fetch failed for %s: %s", vendor, exc)
        return {"models": _KNOWN_MODELS.get(vendor, []), "error": "Could not reach the provider"}


@router.post("")
async def create_integration(
    body: CreateIntegrationRequest,
    request: Request,
    u: User = Depends(require("integrations.manage")),
    db: AsyncSession = Depends(get_session),
):
    if body.config.get("base_url"):
        _validate_base_url(body.config["base_url"])
    _check_vendor_config(body.vendor, body.config)
    if body.vendor == Vendor.gcr_ai:
        from api.integrations.ai_gcr import gcr_config
        if await gcr_config(db) is None:
            raise HTTPException(400, "Enable a GitHub Code Review integration with an API token first: "
                                     "GitHub Code Review AI asks through it")
    if body.vendor == Vendor.splunk and not body.config.get("ssl_mode"):
        from api.integrations.splunk import new_ssl_mode
        body.config["ssl_mode"] = new_ssl_mode(body.config)   # new ones verify
    if body.vendor == Vendor.ldap:
        from api.integrations.ldap import new_tls_settings
        body.config.update(new_tls_settings(body.config))   # new ones bind over LDAPS or StartTLS, never in the clear
    cfg = IntegrationConfig(
        vendor=body.vendor,
        name=body.name,
        is_enabled=body.is_enabled,
        config=body.config,
        sync_schedule=body.sync_schedule,
    )
    db.add(cfg)
    await db.flush()
    audit.record(db, request, u, "integration.create", cfg,
                 f"enabled={cfg.is_enabled}; schedule={cfg.sync_schedule or 'none'}; settings: {', '.join(sorted(map(str, cfg.config or {}))) or 'none'}")
    await db.commit()
    return _summary(cfg)


@router.get("/{integration_id}")
async def get_integration(
    integration_id: uuid.UUID,
    _: User = Depends(require("integrations.manage")),
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(select(IntegrationConfig).where(IntegrationConfig.id == str(integration_id)))
    cfg = result.scalar_one_or_none()
    if cfg is None:
        raise HTTPException(404)
    return _summary(cfg)


async def _not_shipper_run(db, cfg: IntegrationConfig) -> None:
    """While a shipper owns an integration it is changed and removed on the Shippers tab only (its connection,
    credentials and schedule live on the shipper), so the integration routes refuse to touch it. Once no shipper
    owns it (the shipper or that source was removed), it can be cleaned up here."""
    if str(cfg.id) in await _shipper_owned(db):
        raise HTTPException(409, "Managed by a shipper: change or remove it under Settings > Shippers")


@router.put("/{integration_id}")
async def update_integration(
    integration_id: uuid.UUID,
    body: UpdateIntegrationRequest,
    request: Request,
    u: User = Depends(require("integrations.manage")),
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(select(IntegrationConfig).where(IntegrationConfig.id == str(integration_id)))
    cfg = result.scalar_one_or_none()
    if cfg is None:
        raise HTTPException(404)
    await _not_shipper_run(db, cfg)
    before = {"name": cfg.name, "enabled": cfg.is_enabled, "schedule": cfg.sync_schedule, "config": dict(cfg.config or {})}
    if body.name is not None:
        cfg.name = body.name
    if body.is_enabled is not None:
        cfg.is_enabled = body.is_enabled
    if body.config is not None:
        if body.config.get("base_url"):
            _validate_base_url(body.config["base_url"])
        # Merge: keep existing secret values when the client sends back the redacted sentinel
        existing = dict(cfg.config or {})
        # A saved secret is only reused for the same endpoint, so it can't be pointed at another server. Blank
        # and missing are the same (an empty form field).
        # "false" and "0" typed as text are a change from blank: some settings were once read as on when not empty
        norm = lambda v: "" if v is None or v is False or v == "" else str(v).strip().rstrip("/").lower()  # noqa: E731
        if "start_tls" in existing and "start_tls" not in body.config:   # set at creation, not on the form: an
            body.config["start_tls"] = existing["start_tls"]             # edit must never drop StartTLS
        # Every setting that says where requests (and so the saved secret) go, by name, whether sent, changed or
        # left out: leaving base_url out while setting a fallback "domain" moves the endpoint just the same
        moved = any(norm(body.config.get(k)) != norm(existing.get(k))
                    for k in {*body.config, *existing} if _ENDPOINT_RE.search(k) or _TRANSPORT_RE.search(k))
        if moved and "__REDACTED__" in body.config.values():
            raise HTTPException(400, "Re-enter credentials when changing the endpoint")
        merged = {
            k: existing[k] if v == "__REDACTED__" else v
            for k, v in body.config.items()
            if v not in ("", None) and (v != "__REDACTED__" or existing.get(k) not in ("", None))   # never store the sentinel
        }
        _check_vendor_config(cfg.vendor, merged)
        cfg.config = merged
    if body.sync_schedule is not None:
        cfg.sync_schedule = body.sync_schedule
    what = [k for k, now in (("name", cfg.name), ("enabled", cfg.is_enabled), ("schedule", cfg.sync_schedule))
            if before[k] != now]
    settings = audit.changed_keys(before["config"], cfg.config)
    if before["name"] != cfg.name:
        what[what.index("name")] = f"renamed from {str(before['name'])[:128]!r}"
    if before["enabled"] != cfg.is_enabled:
        what[what.index("enabled")] = f"enabled={cfg.is_enabled}"
    if settings:
        what.append("settings: " + ", ".join(settings))
    audit.record(db, request, u, "integration.update", cfg, "; ".join(what) or "no changes")
    await db.commit()
    return _summary(cfg)


@router.delete("/{integration_id}")
async def delete_integration(
    integration_id: uuid.UUID,
    request: Request,
    u: User = Depends(require("integrations.manage")),
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(select(IntegrationConfig).where(IntegrationConfig.id == str(integration_id)))
    cfg = result.scalar_one_or_none()
    if cfg is None:
        raise HTTPException(404)
    await _not_shipper_run(db, cfg)
    audit.record(db, request, u, "integration.delete", cfg)
    await db.delete(cfg)
    await db.commit()
    return {"deleted": True}


@router.post("/{integration_id}/sync")
async def trigger_sync(
    integration_id: uuid.UUID,
    request: Request,
    u: User = Depends(require("integrations.manage")),
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(select(IntegrationConfig).where(IntegrationConfig.id == str(integration_id), IntegrationConfig.is_enabled == True))  # noqa: E712
    cfg = result.scalar_one_or_none()
    if cfg is None:
        raise HTTPException(404)
    from api.integrations.base import is_collector_fed
    if is_collector_fed(cfg):
        raise HTTPException(409, detail="This integration is fed by an on-prem collector; run open-ctem-collector run-now on that box")
    from api.core import sync_pause
    if await sync_pause.paused(db):
        raise HTTPException(409, detail="Integration syncing is paused; resume it to sync")
    from api.core.tasks import sync_integration
    task = sync_integration.delay(str(integration_id))
    audit.record(db, request, u, "integration.sync_now", cfg, "queued")
    await db.commit()
    return {"task_id": task.id, "status": "queued"}


@router.post("/{integration_id}/test")
async def test_connection(
    integration_id: uuid.UUID,
    request: Request,
    u: User = Depends(require("integrations.manage")),
    db: AsyncSession = Depends(get_session),
):
    from datetime import datetime, timezone

    from api.integrations.base import get_connector
    from api.models.integration import SyncStatus

    result = await db.execute(select(IntegrationConfig).where(IntegrationConfig.id == str(integration_id)))
    cfg = result.scalar_one_or_none()
    if cfg is None:
        raise HTTPException(404)
    connector = None
    try:
        from api.integrations.base import is_collector_fed
        if is_collector_fed(cfg):
            ok = await _collector_recent(cfg, db)
        elif cfg.vendor == Vendor.gcr_ai:   # with the GitHub Code Review integration's address and token
            from api.integrations.ai_gcr import tested
            connector, ok = await tested(db, cfg.config or {})
        else:
            connector = get_connector(cfg.vendor.value, cfg.config or {})
            ok = await connector.test_connection()
    except Exception as exc:
        log.warning("test_connection failed for %s: %s", cfg.vendor.value, exc)
        ok = False
    # A reason the connector chose to give (a fixed phrase, never a vendor's response text)
    why = None if ok else getattr(connector, "test_detail", None)
    # Persist result so the card chip updates
    cfg.last_sync_at = datetime.now(timezone.utc)
    cfg.last_sync_status = SyncStatus.success if ok else SyncStatus.failed
    if why:
        cfg.last_sync_error = f"Test: {why}"[:500]
    elif ok and (cfg.last_sync_error or "").startswith("Test: "):
        cfg.last_sync_error = None
    audit.record(db, request, u, "integration.test", cfg, "connected" if ok else f"not connected{f' ({why})' if why else ''}")
    await db.commit()
    return {"connected": ok, **({"detail": why} if why else {})}


@router.get("/{integration_id}/jobs")
async def list_sync_jobs(
    integration_id: uuid.UUID,
    _: User = Depends(require("integrations.manage")),
    db: AsyncSession = Depends(get_session),
):
    result = await db.execute(
        select(SyncJob)
        .where(SyncJob.integration_id == str(integration_id))
        .order_by(SyncJob.created_at.desc())
        .limit(50)
    )
    jobs = result.scalars().all()
    return {"jobs": [{"id": str(j.id), "status": j.status.value, "started": j.started_at.isoformat() if j.started_at else None, "records": j.records_imported, "error": j.error_message} for j in jobs]}


async def _collector_recent(cfg: IntegrationConfig, db: AsyncSession) -> bool:
    """Collector-fed means 'connected' is 'a collector owning this checked in within a day'."""
    from datetime import datetime, timedelta, timezone

    from api.models.collector import CollectorToken
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    from api.auth.account_seal import collector_intact
    toks = (await db.execute(select(CollectorToken).where(CollectorToken.is_active == True))).scalars()  # noqa: E712
    for t in (t for t in toks if collector_intact(t)):
        seen = t.last_seen
        if seen is not None and seen.tzinfo is None:
            seen = seen.replace(tzinfo=timezone.utc)
        if str(cfg.id) in (t.integration_ids or []) and seen and seen >= cutoff:
            return True
    return False


# extra_headers can carry an Authorization header (the AI connector merges it into requests), so it's a secret too
_SECRET_RE = re.compile(r"(secret|passw|pass$|passphrase|token|api_?key|license_?key|private_?key|credential|headers)", re.I)
# base_url, hec_url, console_host, vanity_domain, domain, instance_url, tenant_id...; not internal_domains (a list)
# platform, fqdn: a vendor's own name for the host to call. Not a region or cloud picked from the vendor's fixed list
# (aws_region, region, azure_cloud): those only ever lead to the vendor's own hosts
_ENDPOINT_RE = re.compile(r"(^|_)(url|host|server|endpoint|domain|instance|tenant_id|platform|fqdn|pod|site)$", re.I)
# ...and how they travel: a saved password must not be reused once it would go in the clear or to another port
_TRANSPORT_RE = re.compile(r"(^|_)(port|security|ssl_mode|no_ssl|use_ssl|use_tls|start_tls|tls_skip_verify|verify|allow_http"
                           r"|auth_mode|auth_style|openai_compat)$")


def _mask_config(config: dict) -> dict:
    """Return config with secret fields replaced by a sentinel."""
    return {
        k: "__REDACTED__" if _SECRET_RE.search(k) and v else v
        for k, v in (config or {}).items()
    }


def _summary(cfg: IntegrationConfig) -> dict:
    return {
        "id": str(cfg.id),
        "vendor": cfg.vendor.value,
        "name": cfg.name,
        "is_enabled": cfg.is_enabled,
        "last_sync_at": cfg.last_sync_at.isoformat() if cfg.last_sync_at else None,
        "last_sync_status": cfg.last_sync_status.value if cfg.last_sync_status else None,
        "last_sync_note": (cfg.last_sync_error or "")[:500] or None,   # a failure, a shipper warning or a truncate
        "sync_schedule": cfg.sync_schedule,
        "unscheduled": unscheduled(cfg),   # runs only by hand: the card says so
        "config": _mask_config(cfg.config),
    }


def _check_cron(v: str | None) -> str | None:
    if v and not croniter.is_valid(v):
        raise ValueError("sync_schedule must be a valid cron expression")
    return v


class CreateIntegrationRequest(BaseModel):
    vendor: Vendor
    name: str = Field(min_length=1, max_length=128)
    config: dict = {}
    is_enabled: bool = True
    sync_schedule: str | None = Field(None, max_length=64)

    _cron = field_validator("sync_schedule")(_check_cron)


class UpdateIntegrationRequest(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=128)
    is_enabled: bool | None = None
    config: dict | None = None
    sync_schedule: str | None = Field(None, max_length=64)

    _cron = field_validator("sync_schedule")(_check_cron)
