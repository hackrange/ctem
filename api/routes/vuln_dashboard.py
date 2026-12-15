"""Vulnerability dashboard API: fleet-wide posture and trends, for the roles that see every device."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.middleware import get_current_user
from api.core import vuln_dashboard as vd
from api.core import vuln_type_conds as vt
from api.core.db import get_session
from api.models.device import DeviceType
from api.models.user import User
from api.auth.role_grants import can

router = APIRouter(prefix="/api/v1/vuln-dashboard", tags=["vulns"])
# The Vulnerabilities page's roles. Anyone who sees only some assets (IT users, scoped read-only) gets numbers for
# those assets alone (device_scope below), never the fleet's


def _viewer(u: User = Depends(get_current_user)) -> User:
    if not can(u, "vulns.dashboard"):
        raise HTTPException(404)
    return u


@router.get("")
async def dashboard(u: User = Depends(_viewer), db: AsyncSession = Depends(get_session),
                    range: str = Query("90d", pattern="^(30d|90d|180d|365d|all)$"),  # noqa: A002
                    source: str | None = Query(None, max_length=64),
                    device_type: str | None = Query(None, max_length=32),
                    kind: str = Query("infra", pattern="^(infra|code|web|cloud)$"),
                    org: str | None = Query(None, max_length=200),
                    app: str | None = Query(None, max_length=128),
                    repo: str | None = Query(None, max_length=253),
                    category: str | None = Query(None, pattern="^(sast|package|secret|iac)$"),
                    site: str | None = Query(None, max_length=253),
                    resource_type: str | None = Query(None, pattern=vt.RTYPE.pattern),
                    tag: list[str] | None = Query(None, max_length=10)):
    if source and source not in vd.SOURCES:
        raise HTTPException(422, detail="unknown source")
    if device_type and device_type not in DeviceType.__members__:
        raise HTTPException(422, detail="unknown device type")
    if kind != "infra":
        device_type = None   # Code is all repositories, Web apps all sites, Cloud all resources; a host type left in a link matches nothing
    from api.auth.device_scope import device_scope
    scope = await device_scope(u, db)   # None for fleet-wide roles; otherwise only the devices this person may see
    # Code picks must be names this person may see; missing and out-of-scope get the same 422
    code, code_opts = None, None
    if kind == "code":
        code_opts = await vd.code_filters(db, scope)
        app_tags = next((a["tags"] for a in code_opts["apps"] if a["value"] == app), None) if app else None
        if (org and org not in code_opts["orgs"]) or (repo and repo not in {r["name"] for r in code_opts["repos"]}) \
                or (app and app_tags is None):
            raise HTTPException(422, detail="unknown organization, application or repository")
        code = {k: v for k, v in (("org", org), ("repo", repo), ("app_tags", app_tags), ("category", category)) if v} or None
    # Web apps: one site; Cloud: one resource type. Each must be on the viewer's own list (missing and out of scope
    # get the same 422)
    pick_opts = None
    if kind == "web":
        pick_opts = {"sites": await vt.sites(db, scope)}
        if site and site not in pick_opts["sites"]:
            raise HTTPException(422, detail="unknown site")
        code = {"site": site} if site else None
    elif kind == "cloud":
        pick_opts = {"resource_types": await vt.resource_types(db, scope)}
        if resource_type and resource_type not in {r["value"] for r in pick_opts["resource_types"]}:
            raise HTTPException(422, detail="unknown resource type")
        code = {"resource_type": resource_type} if resource_type else None
    picked = code   # the tab's own picks; the owner filter row's tags ride along to the build and its cache key
    from api.core.owner_filters import known_tags
    tags = await known_tags(db, tag)
    if tags:
        code = {**(code or {}), "tags": tags}
    kw = {"code": code} if code else {}
    from api.auth.device_scope import access_key
    out = await vd.cached(db, range, source or None, device_type or None, scope=scope, viewer=str(u.id), kind=kind,
                          access=await access_key(u, db) if scope is not None else "", wait=vd.WAIT_SECONDS, **kw)
    if out is None:   # being built (once, however many ask): the page asks again in a few seconds
        from fastapi.responses import JSONResponse
        return JSONResponse({"building": True}, status_code=202, headers={"Retry-After": "3", "Cache-Control": "no-store"})
    # Only sources this install uses: a configured integration, or open findings left from one
    used = set(await vd.configured_sources(db)) | {r["source"] for r in out.get("by_source") or []} | ({source} if source else set())
    from api.core.finding_domain import sources_by_domain
    srcs = [s for s in vd.SOURCES if s in used]
    return {**out, "scoped": scope is not None, "kind": kind,
            "filters": {"sources": srcs, "by_type": sources_by_domain(srcs), "device_types": list(DeviceType.__members__),
                        **({"code": {"orgs": code_opts["orgs"], "repos": code_opts["repos"],
                                     "apps": [a["value"] for a in code_opts["apps"]],
                                     "app_tags": {a["value"]: a["tags"][:10] for a in code_opts["apps"]},
                                     "categories": [{"value": k, "label": v} for k, v in vt.CATEGORIES.items()]}}
                           if code_opts else {}),
                        **({kind: pick_opts} if pick_opts else {})},
            "code_filter": ({"org": org, "app": app, "repo": repo, "category": category} if kind == "code" else
                            {"site": site} if kind == "web" else {"resource_type": resource_type}) if picked else None}


@router.get("/code-filters")
async def code_filters(u: User = Depends(_viewer), db: AsyncSession = Depends(get_session)):
    """The Code tab's organization, application and repository lists, limited to what this person may see."""
    from api.auth.device_scope import device_scope
    opts = await vd.code_filters(db, await device_scope(u, db))
    return {"orgs": opts["orgs"], "repos": opts["repos"], "apps": [a["value"] for a in opts["apps"]],
            "app_tags": {a["value"]: a["tags"][:10] for a in opts["apps"]}}
