"""Exceptions/RFI by type: an exception takes its vulnerability's type (Infrastructure, Code, Web apps, Cloud), and
each type's own picks: Code by category, organization, application and repository; Web apps by site; Cloud by
resource type (api/core/vuln_type_conds.py). An exception shows under a repository, site or resource type when its
vulnerability is found there. Rule exceptions name no vulnerability, so they show only when no type is picked.

Names are checked against what the person may see: someone who can't decide gets only the repositories, sites and
resource types on assets they can see, and a name outside that list is the same 422 as one that doesn't exist."""
from __future__ import annotations

from fastapi import HTTPException, Query
from sqlalchemy import and_, select

from api.core import vuln_type_conds as vt
from api.models.device import Device, DeviceType
from api.models.vuln import Finding, VulnException, Vulnerability


def _name(n: int):
    return Query(None, max_length=n, pattern=r"^[^\x00-\x1f<>]+$")


def type_params(vtype: str | None = Query(None, alias="type", pattern="^(infra|code|web|cloud)$"),
                org: str | None = _name(200), app: str | None = _name(128), repo: str | None = _name(253),
                category: str | None = Query(None, pattern="^(sast|package|secret|iac)$"),
                site: str | None = _name(253), resource_type: str | None = Query(None, pattern=vt.RTYPE.pattern)) -> dict:
    return {"type": vtype, "org": org, "app": app, "repo": repo, "category": category, "site": site,
            "resource_type": resource_type}


def _code_devices(picks: dict) -> list:
    out = []
    repos = Device.device_type == DeviceType.code_repository
    if picks.get("repo"):
        out += [repos, Device.hostname == picks["repo"]]
    if picks.get("org"):
        out += [repos, Device.hostname.like(f"{vt.escape_like(picks['org'])}/%", escape="\\")]
    if picks.get("app_tags"):
        from api.models.device import DeviceTag
        from api.models.tag import Tag
        out.append(Device.id.in_(select(DeviceTag.device_id).join(Tag, Tag.id == DeviceTag.tag_id)
                                 .where(Tag.name.in_(list(picks["app_tags"])[:50]))))
    return out


async def apply(db, stmt, u, sees_all: bool, f: dict):
    """Narrow the list to the type and its picks. Deciders (admin, cyber) choose from everything; anyone else from the
    assets they may see. Returns (statement, the type's choices for the page)."""
    kind = f.get("type")
    if not kind:
        return stmt, {}
    from api.auth.device_scope import device_scope
    scope = None if sees_all else await device_scope(u, db)
    try:
        picks, choices = await vt.checked(db, scope, kind, org=f.get("org"), app=f.get("app"), repo=f.get("repo"),
                                          category=f.get("category"), site=f.get("site"),
                                          resource_type=f.get("resource_type"))
    except vt.UnknownPick as e:
        raise HTTPException(422, detail=str(e)) from None
    stmt = stmt.where(Vulnerability.domain == kind)   # rule exceptions have no vulnerability: not under a type
    picks = picks or {}
    if kind == "code" and picks.get("category"):
        stmt = stmt.where(vt.category_cond(picks["category"]))
    dev = _code_devices(picks) if kind == "code" else [c for c in [vt.device_cond(kind, picks)] if c is not None]
    if dev:
        on = (select(Finding.id).join(Device, Device.id == Finding.device_id)
              .where(Finding.vuln_id == VulnException.vuln_id, and_(*dev), *([scope] if scope is not None else [])))
        stmt = stmt.where(on.correlate(VulnException).exists())
    return stmt, choices
