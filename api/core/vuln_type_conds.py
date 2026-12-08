"""Conditions and choices for each vulnerability type's own filters, shared by the Vulnerabilities list
(api/routes/vuln_type_filters.py) and the Vulnerability Dashboard: Code by category, Web apps by site, Cloud by
resource type. Choices are limited to what the viewer may see (scope: a Device WHERE clause, or None for all)."""
from __future__ import annotations

import re

from sqlalchemy import and_, distinct, or_, select

from api.models.device import Device, DeviceType
from api.models.vuln import Finding, FindingStatus, Vulnerability

_OPEN = (FindingStatus.open, FindingStatus.in_progress)
# Labels for the list and dashboard ("Secret" is a category name, not a credential)
CATEGORIES = {"sast": "SAST", "package": "Open-source package", "secret": "Secret",  # nosec B105
              "iac": "Infrastructure as code"}
# How code scanners name their findings: GCR "code:", "pkg:", "credential:", "misconfiguration:"; GitHub Advanced
# Security "ghas:code:", "ghas:dep:", "ghas:secret:". Package-only scanners have no prefix.
_PREFIXES = {"sast": ("code:", "ghas:code:"), "package": ("pkg:", "ghas:dep:"),
             "secret": ("credential:", "ghas:secret:"), "iac": ("misconfiguration:",)}
_PACKAGE_SOURCES = ("snyk", "forgerepo")
MAX_OPTIONS = 5000
RTYPE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


def category_of(source: str | None, key: str | None) -> str | None:
    """A code finding's category label, or None when it isn't one we can tell."""
    k = key or ""
    for cat, prefixes in _PREFIXES.items():
        if k.startswith(prefixes):
            return CATEGORIES[cat]
    if source in _PACKAGE_SOURCES:
        return CATEGORIES["package"]
    return None


def like_prefix(p: str) -> str:
    return p.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def category_cond(cat: str):
    conds = [Vulnerability.source_vuln_id.like(like_prefix(p), escape="\\") for p in _PREFIXES[cat]]
    if cat == "package":
        conds.append(Vulnerability.source.in_(_PACKAGE_SOURCES))
    return or_(*conds)


def escape_like(v: str) -> str:
    return v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def rtype_cond(rt: str):
    """A CSPM tool names its resources "<type>:<account>:<region>:<id>"; cloud instances CTEM already knows are hosts."""
    own = and_(Device.device_type == DeviceType.cloud_resource, Device.source_id.like(like_prefix(rt + ":"), escape="\\"))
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


async def sites(db, scope) -> list[str]:
    rows = await db.execute(select(Device.hostname).where(Device.device_type == DeviceType.website,
                                                          *([scope] if scope is not None else []))
                            .order_by(Device.hostname).limit(MAX_OPTIONS))
    return [h for h in rows.scalars() if h]


async def resource_types(db, scope) -> list[dict]:
    scoped = [scope] if scope is not None else []
    rows = await db.execute(select(distinct(Device.source_id)).join(Finding, Finding.device_id == Device.id)
                            .where(Finding.domain == "cloud", Finding.status.in_(_OPEN),
                                   Device.device_type == DeviceType.cloud_resource, *scoped))
    kinds = {str(s).split(":", 1)[0] for s in rows.scalars() if s and ":" in str(s)}
    kinds = {k for k in kinds if RTYPE.match(k)}
    has_vm = (await db.execute(select(Finding.id).join(Device, Device.id == Finding.device_id).where(
        Finding.domain == "cloud", Finding.status.in_(_OPEN),
        Device.device_type.in_((DeviceType.cloud_instance, DeviceType.server)), *scoped).limit(1))).first()
    if has_vm:
        kinds.add("instance")
    return sorted(({"value": k, "label": rtype_label(k)} for k in kinds), key=lambda x: x["label"].lower())


def device_cond(kind: str, picks: dict):
    """Device condition for a Web apps site or a Cloud resource type pick; None when there's none for this kind."""
    if kind == "web" and picks.get("site"):
        return and_(Device.device_type == DeviceType.website, Device.hostname == picks["site"])
    if kind == "cloud" and picks.get("resource_type"):
        return rtype_cond(picks["resource_type"])
    return None


class UnknownPick(ValueError):
    """A pick that isn't on this viewer's own list: missing and out of scope look the same."""


async def checked(db, scope, kind: str, org=None, app=None, repo=None, category=None, site=None, resource_type=None):
    """The tab's picks, checked against what this viewer may see, as (picks for vuln_dashboard._where or None, the
    tab's choices). Picks for another tab are ignored. Raises UnknownPick for a name not on the viewer's list."""
    picks: dict = {}
    if kind == "code":
        from api.core import vuln_dashboard as vd
        opts = await vd.code_filters(db, scope)
        tags = next((a["tags"] for a in opts["apps"] if a["value"] == app), None) if app else None
        if (org and org not in opts["orgs"]) or (repo and repo not in {r["name"] for r in opts["repos"]}) or (app and tags is None):
            raise UnknownPick("unknown organization, application or repository")
        picks = {k: v for k, v in (("org", org), ("repo", repo), ("app_tags", tags), ("category", category)) if v}
        choices = {"code": {"orgs": opts["orgs"], "apps": [a["value"] for a in opts["apps"]],
                            "repos": [{"name": r["name"], "org": r["org"], "apps": r["apps"]} for r in opts["repos"]],
                            "categories": [{"value": k, "label": v} for k, v in CATEGORIES.items()]}}
    elif kind == "web":
        names = await sites(db, scope)
        if site and site not in names:
            raise UnknownPick("unknown site")
        picks, choices = ({"site": site} if site else {}), {"web": {"sites": names}}
    elif kind == "cloud":
        types = await resource_types(db, scope)
        if resource_type and resource_type not in {r["value"] for r in types}:
            raise UnknownPick("unknown resource type")
        picks, choices = ({"resource_type": resource_type} if resource_type else {}), {"cloud": {"resource_types": types}}
    else:
        choices = {}
    return picks or None, choices
