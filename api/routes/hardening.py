"""Configuration benchmark results (CIS): the fleet's rules with how many devices fail each, the devices failing one
rule, a device's own result, and which rules count as critical. Lists are limited to the devices the viewer may see;
choosing the critical rules takes the permission that accepts posture checks, and is audited."""
from __future__ import annotations

import json
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path
from pydantic import BaseModel, ConfigDict
from sqlalchemy import String, cast, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.device_scope import device_scope
from api.auth.rbac import require
from api.auth.role_grants import can
from api.core import hardening as h
from api.core import hardening_view as hv
from api.core.db import get_session
from api.models.device import Device
from api.models.hardening import DeviceHardening, HardeningRule
from api.models.user import User

router = APIRouter(prefix="/api/v1/hardening", tags=["devices"])
device_router = APIRouter(prefix="/api/v1/devices", tags=["devices"])
RuleKey = Annotated[str, Path(pattern=r"^[a-f0-9]{12}$")]
MAX_DEVICES = 1000


class CriticalBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    critical: bool


def _scoped(scope) -> list:
    return [] if scope is None else [DeviceHardening.device_id.in_(select(Device.id).where(scope))]


@router.get("")
async def rules(u: User = Depends(require("devices.view")), db: AsyncSession = Depends(get_session)):
    """Every rule with how many of the viewer's devices fail it, the critical ones marked, and the fleet's standing."""
    scope = await device_scope(u, db)
    add, remove = await h.overrides(db)
    devices = await hv.fleet(db, *_scoped(scope))
    catalog = (await db.execute(select(HardeningRule))).scalars().all()
    if scope is None:
        failing = {r.key: r.failing for r in catalog}
        assessed = {r.key: r.assessed for r in catalog}
    else:   # a scoped viewer gets counts for their own devices only, never the fleet's
        failing = {}
        for row in (await db.execute(select(DeviceHardening.failed_keys).where(*_scoped(scope)))).scalars():
            for k in row or []:
                failing[k] = failing.get(k, 0) + 1
        assessed = {}
    out = []
    for r in catalog:
        v = hv.rule_view(r.key, r.title, add, remove)
        n = failing.get(r.key, 0)
        of = assessed.get(r.key, len(devices))
        out.append({**v, "benchmarks": r.benchmarks or [], "failing": n, "assessed": of,
                    "pct": round(n * 100.0 / of, 1) if of else 0.0})
    out.sort(key=lambda x: (not x["critical"], -x["failing"], x["title"].lower()))
    pcts = sorted(d["pct"] for d in devices)
    at = max((d["updated_at"] for d in devices), default=None)
    return {"rules": out, "devices": len(devices), "with_critical": sum(1 for d in devices if d["critical"]),
            "median_pct": pcts[len(pcts) // 2] if pcts else None, "at": at.isoformat() if at else None,
            "can_edit": can(u, "posture.exceptions")}


@router.get("/rules/{key}/devices")
async def rule_devices(key: RuleKey, u: User = Depends(require("devices.view")), db: AsyncSession = Depends(get_session)):
    """The viewer's devices that fail this rule, with whether an exception covers it there."""
    rule = (await db.execute(select(HardeningRule).where(HardeningRule.key == key))).scalar_one_or_none()
    if rule is None:
        raise HTTPException(404)
    scope = await device_scope(u, db)
    rows = (await db.execute(
        select(DeviceHardening.device_id, Device.hostname, Device.device_type, Device.os, DeviceHardening.passed, DeviceHardening.total)
        .join(Device, Device.id == DeviceHardening.device_id)
        .where(cast(DeviceHardening.failed_keys, String).like(f'%"{key}"%'), *_scoped(scope))
        .order_by(Device.hostname).limit(MAX_DEVICES + 1))).all()
    exc, name = await hv.excepted(db), hv.check_name(rule.title).lower()
    add, remove = await h.overrides(db)
    return {"rule": hv.rule_view(rule.key, rule.title, add, remove), "more": len(rows) > MAX_DEVICES,
            "devices": [{"id": str(i), "hostname": hn, "device_type": t.value if t is not None else None, "os": os_,
                         "pct": round(p * 100.0 / n, 1) if n else 0.0,
                         "excepted": name in exc.names(str(i), t.value if t is not None else None)}
                        for i, hn, t, os_, p, n in rows[:MAX_DEVICES]]}


@router.put("/rules/{key}/critical")
async def set_critical(key: RuleKey, body: CriticalBody, me: User = Depends(require("posture.exceptions")),
                       db: AsyncSession = Depends(get_session)):
    from api.models.settings import AppSetting
    from api.routes.admin import _audit
    rule = (await db.execute(select(HardeningRule).where(HardeningRule.key == key))).scalar_one_or_none()
    if rule is None:
        raise HTTPException(404)
    add, remove = await h.overrides(db)
    before = h.is_critical(key, rule.title, add, remove)
    add.discard(key)
    remove.discard(key)
    builtin = h.group_of(rule.title) is not None
    if body.critical and not builtin:
        add.add(key)
    if not body.critical and builtin:
        remove.add(key)
    value = json.dumps({"add": sorted(add), "remove": sorted(remove)})
    row = (await db.execute(select(AppSetting).where(AppSetting.key == h.SETTING))).scalar_one_or_none()
    if row is None:
        db.add(AppSetting(key=h.SETTING, value=value))
    else:
        row.value = value
    if before != body.critical:
        await _audit(me, "hardening.critical", "hardening_rule", key,
                     f"{'Marked' if body.critical else 'Unmarked'} critical: {rule.title}"[:500], db)
    else:
        await db.commit()
    return hv.rule_view(key, rule.title, add, remove)


@device_router.get("/{device_id}/hardening")
async def device_hardening(device_id: uuid.UUID, u: User = Depends(require("devices.view")), db: AsyncSession = Depends(get_session)):
    from api.core.posture_exceptions import apply, for_device
    from api.routes.devices import _visible_device
    d = await _visible_device(device_id, u, db)
    r = (await db.execute(select(DeviceHardening).where(DeviceHardening.device_id == str(d.id)))).scalar_one_or_none()
    if r is None:
        return {"available": False}
    add, remove = await h.overrides(db)
    names = await hv.titles(db, r.failed_keys or [])
    tags = {str(t.tag_id): t.tag.name for t in (d.tags or []) if getattr(t, "tag", None)}
    failing = [{**hv.rule_view(k, names[k], add, remove), "passed": False} for k in (r.failed_keys or []) if k in names]
    failing.sort(key=lambda s: (not s["critical"], s["group"] or "", s["name"].lower()))
    view = apply({"signals": failing}, await for_device(db, d), tags)
    return {"available": True, "source": r.source, "benchmark": r.benchmark, "version": r.version, "profile": r.profile,
            "total": r.total, "passed": r.passed, "failed": r.failed, "pct": round(r.passed * 100.0 / r.total, 1) if r.total else 0.0,
            "scanned_at": r.scanned_at.isoformat() if r.scanned_at else None, "updated_at": r.updated_at.isoformat(),
            "rules": view["signals"], "critical_failing": sum(1 for s in failing if s["critical"] and not s.get("excepted")),
            "can_except": can(u, "posture.exceptions"), "device_type": d.device_type.value if d.device_type else None,
            "tags": [{"id": k, "name": v} for k, v in sorted(tags.items(), key=lambda x: x[1].lower())]}
