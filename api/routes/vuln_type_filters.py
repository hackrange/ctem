"""The Vulnerabilities list's filters for each type: Code by category (SAST, open-source package, secret,
infrastructure as code), organization, application and repository; Web apps by site; Cloud by resource type.
Infrastructure keeps its own (KEV, pentest, CVSS, location) in api/routes/vulns.py.

Every pick narrows to vulnerabilities with an open finding on a matching asset the viewer may see, so a name the
viewer can't see matches nothing, the same as a name that doesn't exist."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import distinct, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.device_scope import device_scope
from api.auth.rbac import require
from api.core.db import get_session
from api.core.device_scope_exempt import in_scope
from api.core import vuln_type_conds as vt
from api.core.vendor_names import name as vendor_name
from api.models.device import Device, DeviceType
from api.models.user import User
from api.models.vuln import Finding, FindingStatus, Vulnerability

category_of = vt.category_of   # the list and its export label rows with it
_OPEN = (FindingStatus.open, FindingStatus.in_progress)

router = APIRouter(prefix="/api/v1/vulns", tags=["vulns"])


def _place(n: int):
    return Query(None, max_length=n, pattern=r"^[^\x00-\x1f<>]+$")


def type_filters(category: str | None = Query(None, pattern="^(sast|package|secret|iac)$"),
                 org: str | None = _place(200), app: str | None = _place(128), repo: str | None = _place(253),
                 site: str | None = _place(253),
                 resource_type: str | None = Query(None, pattern=vt.RTYPE.pattern)) -> dict:
    return {"category": category, "org": org, "app": app, "repo": repo, "site": site, "resource_type": resource_type}


async def apply(db: AsyncSession, stmt, scope, vtype: str | None, f: dict):
    """Narrow the list. A pick that doesn't belong to the type shown is ignored (a link left from another tab)."""
    if f.get("category") and vtype in (None, "code"):
        stmt = stmt.where(vt.category_cond(f["category"]))
    dev: list = []
    if vtype == "code":
        repos = Device.device_type == DeviceType.code_repository
        if f.get("repo"):
            dev += [repos, Device.hostname == f["repo"]]
        if f.get("org"):
            dev += [repos, Device.hostname.like(f"{vt.escape_like(f['org'])}/%", escape="\\")]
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
    elif vtype in ("web", "cloud") and (c := vt.device_cond(vtype, f)) is not None:
        dev.append(c)
    if not dev:
        return stmt
    hit = (select(Finding.id).join(Device, Device.id == Finding.device_id)
           .where(Finding.vuln_id == Vulnerability.id, Finding.status.in_(_OPEN), in_scope(), *dev,
                  *([scope] if scope is not None else [])))
    return stmt.where(hit.correlate(Vulnerability).exists())


@router.get("/filters")
async def filters(current_user: User = Depends(require("vulns.view")), db: AsyncSession = Depends(get_session),
                  vtype: str = Query(..., alias="type", pattern="^(infra|code|web|cloud|all)$")):
    """The choices for the type shown, limited to assets this person may see."""
    scope = await device_scope(current_user, db)
    q = select(distinct(Vulnerability.source))
    if vtype != "all":
        q = q.where(Vulnerability.domain == vtype)
    srcs = sorted(s for s in (await db.execute(q)).scalars() if s)
    out: dict = {"sources": sorted(({"value": s, "label": vendor_name(s)} for s in srcs), key=lambda x: x["label"].lower())}
    if vtype == "code":
        from api.core import vuln_dashboard as vd
        opts = await vd.code_filters(db, scope)
        out["categories"] = [{"value": k, "label": v} for k, v in vt.CATEGORIES.items()]
        out["orgs"] = opts["orgs"][:vt.MAX_OPTIONS]
        out["apps"] = [a["value"] for a in opts["apps"]][:vt.MAX_OPTIONS]
        out["repos"] = [{"name": r["name"], "org": r["org"], "apps": r["apps"]} for r in opts["repos"]][:vt.MAX_OPTIONS]
    elif vtype == "web":
        out["sites"] = await vt.sites(db, scope)
    elif vtype == "cloud":
        out["resource_types"] = await vt.resource_types(db, scope)
    return out
