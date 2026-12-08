"""The Vulnerabilities list's filters for each type: Code by category (SAST, open-source package, secret,
infrastructure as code), organization, application and repository; Web apps by site; Cloud by resource type.
Infrastructure keeps its own (KEV, pentest, CVSS, location) in api/routes/vulns.py.

Every pick narrows to vulnerabilities with an open finding on a matching asset the viewer may see, so a name the
viewer can't see matches nothing, the same as a name that doesn't exist."""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends, Query
from sqlalchemy import and_, distinct, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.device_scope import device_scope
from api.auth.rbac import require
from api.core.db import get_session
from api.core.device_scope_exempt import in_scope
from api.core.vendor_names import name as vendor_name
from api.models.device import Device, DeviceType
from api.models.user import User
from api.models.vuln import Finding, FindingStatus, Vulnerability

router = APIRouter(prefix="/api/v1/vulns", tags=["vulns"])

_OPEN = (FindingStatus.open, FindingStatus.in_progress)
CATEGORIES = {"sast": "SAST", "package": "Open-source package", "secret": "Secret", "iac": "Infrastructure as code"}
# How code scanners name their findings: GCR "code:", "pkg:", "credential:", "misconfiguration:"; GitHub Advanced
# Security "ghas:code:", "ghas:dep:", "ghas:secret:". Package-only scanners have no prefix.
_PREFIXES = {"sast": ("code:", "ghas:code:"), "package": ("pkg:", "ghas:dep:"),
             "secret": ("credential:", "ghas:secret:"), "iac": ("misconfiguration:",)}
_PACKAGE_SOURCES = ("snyk", "forgerepo")
MAX_OPTIONS = 5000
_RTYPE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


def category_of(source: str | None, key: str | None) -> str | None:
    """A code finding's category label, or None when it isn't one we can tell."""
    k = key or ""
    for cat, prefixes in _PREFIXES.items():
        if k.startswith(prefixes):
            return CATEGORIES[cat]
    if source in _PACKAGE_SOURCES:
        return CATEGORIES["package"]
    return None


def _like_prefix(p: str) -> str:
    return p.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _category_cond(cat: str):
    conds = [Vulnerability.source_vuln_id.like(_like_prefix(p), escape="\\") for p in _PREFIXES[cat]]
    if cat == "package":
        conds.append(Vulnerability.source.in_(_PACKAGE_SOURCES))
    return or_(*conds)


def _place(n: int):
    return Query(None, max_length=n, pattern=r"^[^\x00-\x1f<>]+$")


def type_filters(category: str | None = Query(None, pattern="^(sast|package|secret|iac)$"),
                 org: str | None = _place(200), app: str | None = _place(128), repo: str | None = _place(253),
                 site: str | None = _place(253),
                 resource_type: str | None = Query(None, pattern=_RTYPE.pattern)) -> dict:
    return {"category": category, "org": org, "app": app, "repo": repo, "site": site, "resource_type": resource_type}


def _escape_like(v: str) -> str:
    return v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


async def apply(db: AsyncSession, stmt, scope, vtype: str | None, f: dict):
    """Narrow the list. A pick that doesn't belong to the type shown is ignored (a link left from another tab)."""
    if f.get("category") and vtype in (None, "code"):
        stmt = stmt.where(_category_cond(f["category"]))
    dev: list = []
    if vtype == "code":
        repos = Device.device_type == DeviceType.code_repository
        if f.get("repo"):
            dev += [repos, Device.hostname == f["repo"]]
        if f.get("org"):
            dev += [repos, Device.hostname.like(f"{_escape_like(f['org'])}/%", escape="\\")]
        if f.get("app"):
            from api.core import vuln_dashboard as vd
            opts = await vd.code_filters(db, scope)
            tags = next((a["tags"] for a in opts["apps"] if a["value"] == f["app"]), None)
            if tags is None:
                return stmt.where(Vulnerability.id.is_(None))   # unknown or not visible: nothing
            from api.models.device import DeviceTag
            from api.models.tag import Tag
            dev.append(Device.id.in_(select(DeviceTag.device_id).join(Tag, Tag.id == DeviceTag.tag_id)
                                     .where(Tag.name.in_(tags[:50]))))
    elif vtype == "web" and f.get("site"):
        dev += [Device.device_type == DeviceType.website, Device.hostname == f["site"]]
    elif vtype == "cloud" and f.get("resource_type"):
        dev.append(_rtype_cond(f["resource_type"]))
    if not dev:
        return stmt
    hit = (select(Finding.id).join(Device, Device.id == Finding.device_id)
           .where(Finding.vuln_id == Vulnerability.id, Finding.status.in_(_OPEN), in_scope(), *dev,
                  *([scope] if scope is not None else [])))
    return stmt.where(hit.correlate(Vulnerability).exists())


def _rtype_cond(rt: str):
    """A CSPM tool names its resources "<type>:<account>:<region>:<id>"; cloud instances CTEM already knows are hosts."""
    own = and_(Device.device_type == DeviceType.cloud_resource, Device.source_id.like(_like_prefix(rt + ":"), escape="\\"))
    if rt == "instance":
        return or_(own, Device.device_type.in_((DeviceType.cloud_instance, DeviceType.server)))
    return own


def rtype_label(rt: str) -> str:
    return _RTYPE_LABELS.get(rt, rt)


_RTYPE_LABELS = {
    "instance": "Instance (VM)", "pod": "Kubernetes pod", "storagecontainer": "Storage bucket", "volume": "Volume",
    "resourceaccesslist": "Security group / access list", "resourceaccesslistrule": "Access list rule",
    "messagequeue": "Message queue", "kubernetesclusterrole": "Kubernetes cluster role", "distributedtable": "Database table",
    "loadbalancer": "Load balancer", "containerdeployment": "Container deployment", "workspace": "Workspace",
    "servicealarm": "Alarm", "containerregistry": "Container registry", "kubernetesserviceaccount": "Kubernetes service account",
    "serverlessfunction": "Serverless function", "servicerole": "Role", "buildproject": "Build project",
    "containercluster": "Container cluster", "ecstaskdefinition": "Container task definition",
    "kubernetesdaemonset": "Kubernetes daemon set", "serviceuser": "User", "serviceregion": "Region settings",
    "datastream": "Data stream", "storedparameter": "Stored parameter", "privatenetwork": "Private network (VPC)",
    "dbinstance": "Database instance", "kubernetesmutatingwebhookconfiguration": "Kubernetes mutating webhook",
    "kubernetesvalidatingwebhookconfiguration": "Kubernetes validating webhook",
}


@router.get("/filters")
async def filters(current_user: User = Depends(require("vulns.view")), db: AsyncSession = Depends(get_session),
                  vtype: str = Query(..., alias="type", pattern="^(infra|code|web|cloud|all)$")):
    """The choices for the type shown, limited to assets this person may see."""
    scope = await device_scope(current_user, db)
    scoped = [scope] if scope is not None else []
    q = select(distinct(Vulnerability.source))
    if vtype != "all":
        q = q.where(Vulnerability.domain == vtype)
    srcs = sorted(s for s in (await db.execute(q)).scalars() if s)
    out: dict = {"sources": sorted(({"value": s, "label": vendor_name(s)} for s in srcs), key=lambda x: x["label"].lower())}
    if vtype == "code":
        from api.core import vuln_dashboard as vd
        opts = await vd.code_filters(db, scope)
        out["categories"] = [{"value": k, "label": v} for k, v in CATEGORIES.items()]
        out["orgs"] = opts["orgs"][:MAX_OPTIONS]
        out["apps"] = [a["value"] for a in opts["apps"]][:MAX_OPTIONS]
        out["repos"] = [{"name": r["name"], "org": r["org"], "apps": r["apps"]} for r in opts["repos"]][:MAX_OPTIONS]
    elif vtype == "web":
        rows = await db.execute(select(Device.hostname).where(Device.device_type == DeviceType.website, *scoped)
                                .order_by(Device.hostname).limit(MAX_OPTIONS))
        out["sites"] = [h for h in rows.scalars() if h]
    elif vtype == "cloud":
        rows = await db.execute(select(distinct(Device.source_id)).join(Finding, Finding.device_id == Device.id)
                                .where(Finding.domain == "cloud", Finding.status.in_(_OPEN),
                                       Device.device_type == DeviceType.cloud_resource, *scoped))
        kinds = {str(s).split(":", 1)[0] for s in rows.scalars() if s and ":" in str(s)}
        kinds = {k for k in kinds if _RTYPE.match(k)}
        has_vm = (await db.execute(select(Finding.id).join(Device, Device.id == Finding.device_id).where(
            Finding.domain == "cloud", Finding.status.in_(_OPEN),
            Device.device_type.in_((DeviceType.cloud_instance, DeviceType.server)), *scoped).limit(1))).first()
        if has_vm:
            kinds.add("instance")
        out["resource_types"] = sorted(({"value": k, "label": rtype_label(k)} for k in kinds), key=lambda x: x["label"].lower())
    return out
