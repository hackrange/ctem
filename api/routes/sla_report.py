"""SLA report API (api/core/sla_report.py): the Vulnerability dashboard's roles and filters, plus a date range.
Scoped viewers (IT users, scoped read-only) get their own assets only."""
from __future__ import annotations

import asyncio
from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from api.core import sla_report as sr
from api.core import vuln_dashboard as vd
from api.core.db import get_session
from api.models.device import DeviceType
from api.models.user import User
from api.routes.vuln_dashboard import _viewer

router = APIRouter(prefix="/api/v1/sla-report", tags=["vulns"])
_EXPORTS = asyncio.Semaphore(2)   # a full export can be millions of rows: two at a time per process, others told to retry


OWNERS = {"exec_owner": "executive_owner", "tech_owner": "technical_owner"}   # query name: tag role
VDI = "virtual_desktop"   # a marker role (api/core/tag_roles.py): Admin > Tag mapping says which tags mean it
SPLIT = ("workstation", "server")   # these leave out the virtual desktops, which are their own pick


class _Filters:
    """The request's checked filters: date range, basis, the dashboard's own (allow-listed in vd._where), the
    device type (virtual desktops included) and the executive and technical owner (values this person may see)."""

    def __init__(self, start: date = Query(..., alias="from"), end: date = Query(..., alias="to"),
                 basis: str = Query("due", pattern="^(due|found|fixed)$"),
                 kind: str = Query("infra", pattern="^(infra|code|web|cloud|all)$"),
                 source: str | None = Query(None, max_length=64), device_type: str | None = Query(None, max_length=32),
                 org: str | None = Query(None, max_length=200), app: str | None = Query(None, max_length=128),
                 repo: str | None = Query(None, max_length=253),
                 exec_owner: str | None = Query(None, max_length=128), tech_owner: str | None = Query(None, max_length=128)):
        if source and source not in vd.SOURCES:
            raise HTTPException(422, detail="unknown source")
        if device_type and device_type not in DeviceType.__members__ and device_type != VDI:
            raise HTTPException(422, detail="unknown device type")
        try:
            self.lo, self.hi = sr.window(start, end)
        except ValueError as e:
            raise HTTPException(422, detail=str(e)) from None
        self.start, self.end, self.basis, self.kind = start, end, basis, kind
        self.source, self.device_type = source or None, (device_type or None) if kind in ("infra", "all") else None
        self.org, self.app, self.repo = org or None, app or None, repo or None
        self.owners = {k: (v or "").strip() or None for k, v in (("exec_owner", exec_owner), ("tech_owner", tech_owner))}

    async def resolve(self, u: User, db: AsyncSession) -> tuple[list, tuple]:
        """SQL filters for this viewer and a cache key that includes what they may see."""
        from sqlalchemy import select

        from api.auth.device_scope import access_key, device_scope
        from api.core import sla, tag_roles
        from api.models.device import Device, DeviceTag
        from api.models.tag import Tag
        from api.models.vuln import Finding
        scope = await device_scope(u, db)
        code = None
        if self.kind == "code" and (self.org or self.app or self.repo):
            opts = await vd.code_filters(db, scope)   # picks must be names this person may see; else the same 422
            tags = next((a["tags"] for a in opts["apps"] if a["value"] == self.app), None) if self.app else None
            if (self.org and self.org not in opts["orgs"]) or (self.repo and self.repo not in {r["name"] for r in opts["repos"]}) \
                    or (self.app and tags is None):
                raise HTTPException(422, detail="unknown organization, application or repository")
            code = {k: v for k, v in (("org", self.org), ("repo", self.repo), ("app_tags", tags)) if v} or None
        self.sla = await sla.load(db)
        filters = vd._where(self.source, None, self.kind, code) + vd.scoped(scope)
        roles = await tag_roles.ensure(db)
        vdi = await tag_roles.marked_devices(db, VDI, roles)
        self.has_vdi = vdi is not None
        if self.device_type == VDI:
            filters.append(Finding.device_id.in_(vdi) if vdi is not None else Finding.device_id.is_(None))
        elif self.device_type:
            typed = select(Device.id).where(Device.device_type == DeviceType[self.device_type])
            if self.device_type in SPLIT and vdi is not None:
                typed = typed.where(Device.id.not_in(vdi))
            filters.append(Finding.device_id.in_(typed))
        # Owners: the values on the devices this person may see; anything else is the same 422 as a name that doesn't exist
        opts = await tag_roles.options(db, roles, devices=scope)
        self.owner_opts = {q: sorted({o["value"] for o in opts.get(role, [])}, key=str.lower) for q, role in OWNERS.items()}
        for q, role in OWNERS.items():
            want = self.owners[q]
            if not want:
                continue
            names = [o["tag"] for o in opts.get(role, []) if o["value"].lower() == want.lower()]
            if not names:
                raise HTTPException(422, detail="unknown owner")
            filters.append(Finding.device_id.in_(select(DeviceTag.device_id).join(Tag, Tag.id == DeviceTag.tag_id)
                                                 .where(Tag.name.in_(names[:500]))))
        key = (self.start, self.end, self.basis, self.kind, self.source, self.device_type, self.org, self.app, self.repo,
               self.owners["exec_owner"], self.owners["tech_owner"], self.has_vdi, tag_roles.fingerprint(roles),
               tuple(sorted(self.sla.items())), await access_key(u, db) if scope is not None else "")
        return filters, key


@router.get("")
async def report(f: _Filters = Depends(), u: User = Depends(_viewer), db: AsyncSession = Depends(get_session)):
    filters, key = await f.resolve(u, db)
    out = await sr.summary(db, f.lo, f.hi, f.basis, f.sla, filters, key=key)
    used = set(await vd.configured_sources(db)) | {r["source"] for r in out["by_source"]}
    from api.core.finding_domain import sources_by_domain
    srcs = [s for s in vd.SOURCES if s in used]
    return {**out, "from": f.start.isoformat(), "to": f.end.isoformat(), "basis": f.basis, "kind": f.kind,
            "filters": {"sources": srcs, "by_type": sources_by_domain(srcs), "device_types": list(DeviceType.__members__),
                        "virtual_desktops": f.has_vdi, "owners": f.owner_opts}}


@router.get("/breaches")
async def breaches(f: _Filters = Depends(), u: User = Depends(_viewer), db: AsyncSession = Depends(get_session),
                   severity: str | None = Query(None, pattern="^(critical|high|medium|low)$"),
                   outcome: str | None = Query(None, pattern="^(late|overdue)$"),
                   sort: str = Query("over", pattern="^(over|first|severity)$"),
                   limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=1_000_000)):
    filters, _ = await f.resolve(u, db)
    stmt = sr.breaches(db, f.lo, f.hi, f.basis, f.sla, filters, severity, outcome, sort)
    rows = (await db.execute(stmt.limit(limit + 1).offset(offset))).all()
    return {"breaches": [sr.row(r) for r in rows[:limit]], "more": len(rows) > limit, "offset": offset, "limit": limit}


@router.get("/breaches.csv")
async def export(f: _Filters = Depends(), u: User = Depends(_viewer), db: AsyncSession = Depends(get_session),
                 severity: str | None = Query(None, pattern="^(critical|high|medium|low)$"),
                 outcome: str | None = Query(None, pattern="^(late|overdue)$"),
                 sort: str = Query("over", pattern="^(over|first|severity)$")):
    """Every breached finding in the report (no cap), streamed from one query; cells are formula-safe (csv_export)."""
    if _EXPORTS.locked():
        raise HTTPException(429, detail="Other exports are running. Try again in a minute.", headers={"Retry-After": "60"})
    async with _EXPORTS:
        return await _export(f, u, db, severity, outcome, sort)


async def _export(f: _Filters, u: User, db: AsyncSession, severity, outcome, sort):
    from api.core.csv_export import _CHUNK, csv_paged_response
    filters, _ = await f.resolve(u, db)
    result = await db.stream(sr.breaches(db, f.lo, f.hi, f.basis, f.sla, filters, severity, outcome, sort)
                             .execution_options(yield_per=_CHUNK))
    parts = result.partitions(_CHUNK).__aiter__()
    head = ["Severity", "Outcome", "Days over SLA", "SLA days", "First found", "Due", "Fixed", "Source", "Asset", "Asset type",
            "CVE", "Vulnerability"]

    async def fetch(_offset: int, _limit: int) -> list[list]:
        try:
            chunk = await parts.__anext__()
        except StopAsyncIteration:
            return []
        out = []
        for r in chunk:
            x = sr.row(r)
            out.append([x["severity"], "Fixed late" if x["outcome"] == "late" else "Open past due", x["days_over"], x["sla_days"],
                        x["first_found"], x["due"], x["fixed"] or "", x["source"], x["asset"], x["asset_type"], x["cve"] or "", x["title"]])
        return out
    try:
        return await csv_paged_response(f"sla-breaches-{f.start}-to-{f.end}.csv", head, fetch)
    finally:
        await result.close()


@router.get("/report.pdf")
async def report_pdf(f: _Filters = Depends(), u: User = Depends(_viewer), db: AsyncSession = Depends(get_session),
                     severity: str | None = Query(None, pattern="^(critical|high|medium|low)$"),
                     outcome: str | None = Query(None, pattern="^(late|overdue)$"),
                     sort: str = Query("over", pattern="^(over|first|severity)$")):
    """The report as a PDF: the same numbers as the page, and the worst breached findings (the list's own filters)."""
    if _EXPORTS.locked():
        raise HTTPException(429, detail="Other exports are running. Try again in a minute.", headers={"Retry-After": "60"})
    async with _EXPORTS:
        from datetime import datetime, timezone

        from fastapi.responses import Response

        from api.core.sla_report_pdf import MAX_ROWS, build
        from api.main import _get_branding
        filters, key = await f.resolve(u, db)
        rep = await sr.summary(db, f.lo, f.hi, f.basis, f.sla, filters, key=key)
        rows = (await db.execute(sr.breaches(db, f.lo, f.hi, f.basis, f.sla, filters, severity, outcome, sort).limit(MAX_ROWS + 1))).all()
        brand = await _get_branding(db)
        label = {"over": "most days over first", "first": "oldest first found first", "severity": "most severe first"}[sort]
        label = ", ".join(x for x in ({"critical": "critical only", "high": "high only", "medium": "medium only", "low": "low only"}.get(severity or ""),
                                      {"late": "fixed late only", "overdue": "open past due only"}.get(outcome or ""), label) if x)
        meta = {"generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "prepared_by": u.username,
                "app_title": brand.get("title", "open-ctem"), "org_name": brand.get("org_name"),
                "accent_color": brand.get("accent_color", "#f5a623"), "logo_url": brand.get("logo_url"),
                "light_logo_url": brand.get("login_logo_url"), "list_label": label,
                "filters": {k: v or "" for k, v in (("source", f.source), ("device_type", f.device_type), ("org", f.org),
                                                     ("app", f.app), ("repo", f.repo),
                                                     ("exec_owner", f.owners["exec_owner"]), ("tech_owner", f.owners["tech_owner"]))}}
        out = {**rep, "from": f.start.isoformat(), "to": f.end.isoformat(), "basis": f.basis, "kind": f.kind}
        pdf = await asyncio.to_thread(build, out, [sr.row(x) for x in rows[:MAX_ROWS]], len(rows) > MAX_ROWS, meta)
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="sla-report-{f.start}-to-{f.end}.pdf"', "Cache-Control": "no-store"})
