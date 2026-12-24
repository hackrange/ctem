"""SLA report API (api/core/sla_report.py): the Vulnerability dashboard's roles and filters, plus a date range.
Scoped viewers (IT users, scoped read-only) get their own assets only."""
from __future__ import annotations

import asyncio
from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from api.core import sla_report as sr
from api.core import vuln_dashboard as vd
from api.core import vuln_type_conds as vt
from api.core.db import get_session
from api.models.device import DeviceType
from api.models.user import User
from api.auth.role_grants import can
from api.routes.vuln_dashboard import _viewer

router = APIRouter(prefix="/api/v1/sla-report", tags=["vulns"])
_EXPORTS = asyncio.Semaphore(2)   # a full export can be millions of rows: two at a time per process, others told to retry


OWNERS = {"exec_owner": "executive_owner", "tech_owner": "technical_owner"}   # query name: tag role
VDI = "virtual_desktop"   # a marker role (api/core/tag_roles.py): Admin > Tag mapping says which tags mean it
SPLIT = ("workstation", "server")   # these leave out the virtual desktops, which are their own pick


MAX_PICKS = 25   # values per multi-pick filter


def _picks(raw, n: int = 128) -> list[str]:
    """A repeated query parameter as distinct, trimmed values (in order); 422 past MAX_PICKS or n characters."""
    vals = [v.strip() for v in (raw or []) if isinstance(v, str) and v.strip()]
    if len(vals) > MAX_PICKS or any(len(v) > n for v in vals):
        raise HTTPException(422, detail="too many or too long filter values")
    return list(dict.fromkeys(vals))


class _Filters:
    """The request's checked filters: date range, basis, the dashboard's own (allow-listed in vd._where), and,
    each picked several at once (any of them), sources, device types (virtual desktops included) and executive
    and technical owners (values this person may see). Different filters all apply together."""

    def __init__(self, start: date = Query(..., alias="from"), end: date = Query(..., alias="to"),
                 basis: str = Query("due", pattern="^(due|found|fixed)$"),
                 kind: str = Query("infra", pattern="^(infra|code|web|cloud|all)$"),
                 source: list[str] | None = Query(None), device_type: list[str] | None = Query(None),
                 org: str | None = Query(None, max_length=200), app: str | None = Query(None, max_length=128),
                 repo: str | None = Query(None, max_length=253),
                 exec_owner: list[str] | None = Query(None), tech_owner: list[str] | None = Query(None),
                 category: str | None = Query(None, pattern="^(sast|package|secret|iac)$"),
                 site: str | None = Query(None, max_length=253),
                 resource_type: str | None = Query(None, pattern=vt.RTYPE.pattern)):
        source, device_type = _picks(source, 64), _picks(device_type, 32)
        if any(x not in vd.SOURCES for x in source):
            raise HTTPException(422, detail="unknown source")
        if any(x not in DeviceType.__members__ and x != VDI for x in device_type):
            raise HTTPException(422, detail="unknown device type")
        try:
            self.lo, self.hi = sr.window(start, end)
        except ValueError as e:
            raise HTTPException(422, detail=str(e)) from None
        self.start, self.end, self.basis, self.kind = start, end, basis, kind
        self.sources = sorted(source)
        self.device_types = sorted(device_type) if kind in ("infra", "all") else []
        self.org, self.app, self.repo = org or None, app or None, repo or None
        # each tab's own pick (Code: category; Web apps: site; Cloud: resource type); one left from another tab is ignored
        self.category, self.site, self.resource_type = category or None, site or None, resource_type or None
        self.owners = {k: sorted(_picks(v), key=str.lower) for k, v in (("exec_owner", exec_owner), ("tech_owner", tech_owner))}

    def described(self) -> dict:
        """The filters as words, for an export's cover: each multi-pick joined with commas."""
        return {"source": ", ".join(x.replace("_", " ") for x in self.sources), "device_type": ", ".join(self.device_types),
                "org": self.org or "", "app": self.app or "", "repo": self.repo or "",
                "category": vt.CATEGORIES.get(self.category or "", "") if self.kind == "code" else "",
                "site": (self.site or "") if self.kind == "web" else "",
                "resource_type": vt.rtype_label(self.resource_type) if self.kind == "cloud" and self.resource_type else "",
                "exec_owner": ", ".join(self.owners["exec_owner"]), "tech_owner": ", ".join(self.owners["tech_owner"])}

    async def resolve(self, u: User, db: AsyncSession) -> tuple[list, tuple]:
        """SQL filters for this viewer and a cache key that includes what they may see."""
        from api.auth.device_scope import access_key, device_scope
        scope = await device_scope(u, db)
        return await self.resolve_for(db, scope, await access_key(u, db) if scope is not None else "")

    async def resolve_for(self, db: AsyncSession, scope, access: str) -> tuple[list, tuple]:
        """The same for a device scope (None: every device, as the worker's refresh builds it)."""
        from sqlalchemy import false, or_, select

        from api.core import sla, tag_roles
        from api.models.device import Device, DeviceTag
        from api.models.tag import Tag
        from api.models.vuln import Finding
        code = None
        if self.kind == "code" and (self.org or self.app or self.repo):
            opts = await vd.code_filters(db, scope)   # picks must be names this person may see; else the same 422
            tags = next((a["tags"] for a in opts["apps"] if a["value"] == self.app), None) if self.app else None
            if (self.org and self.org not in opts["orgs"]) or (self.repo and self.repo not in {r["name"] for r in opts["repos"]}) \
                    or (self.app and tags is None):
                raise HTTPException(422, detail="unknown organization, application or repository")
            code = {k: v for k, v in (("org", self.org), ("repo", self.repo), ("app_tags", tags)) if v} or None
        # The tab's own choices, limited to what this person may see; a pick not on them is the same 422 as a missing one
        self.pick_opts = {}
        if self.kind == "code":
            self.pick_opts = {"code": {"categories": [{"value": k, "label": v} for k, v in vt.CATEGORIES.items()]}}
            if self.category:
                code = {**(code or {}), "category": self.category}
        elif self.kind == "web":
            self.pick_opts = {"web": {"sites": await vt.sites(db, scope)}}
            if self.site and self.site not in self.pick_opts["web"]["sites"]:
                raise HTTPException(422, detail="unknown site")
            code = {"site": self.site} if self.site else None
        elif self.kind == "cloud":
            self.pick_opts = {"cloud": {"resource_types": await vt.resource_types(db, scope)}}
            if self.resource_type and self.resource_type not in {r["value"] for r in self.pick_opts["cloud"]["resource_types"]}:
                raise HTTPException(422, detail="unknown resource type")
            code = {"resource_type": self.resource_type} if self.resource_type else None
        self.sla = await sla.load(db)
        filters = vd._where(self.sources or None, None, self.kind, code) + vd.scoped(scope)
        roles = await tag_roles.ensure(db)
        vdi = await tag_roles.marked_devices(db, VDI, roles)
        self.has_vdi = vdi is not None
        any_type = []
        for t in self.device_types:
            if t == VDI:
                any_type.append(Finding.device_id.in_(vdi) if vdi is not None else false())
                continue
            typed = select(Device.id).where(Device.device_type == DeviceType[t])
            if t in SPLIT and vdi is not None:
                typed = typed.where(Device.id.not_in(vdi))
            any_type.append(Finding.device_id.in_(typed))
        if any_type:
            filters.append(or_(*any_type))
        # Owners: the values on the devices this person may see; anything else is the same 422 as a name that doesn't exist
        opts = await tag_roles.options(db, roles, devices=scope)
        self.owner_opts = {q: sorted({o["value"] for o in opts.get(role, [])}, key=str.lower) for q, role in OWNERS.items()}
        for q, role in OWNERS.items():
            want = {w.lower() for w in self.owners[q]}
            if not want:
                continue
            names = [o["tag"] for o in opts.get(role, []) if o["value"].lower() in want]
            if len({o["value"].lower() for o in opts.get(role, []) if o["value"].lower() in want}) < len(want):
                raise HTTPException(422, detail="unknown owner")
            filters.append(Finding.device_id.in_(select(DeviceTag.device_id).join(Tag, Tag.id == DeviceTag.tag_id)
                                                 .where(Tag.name.in_(names[:500]))))
        key = (self.start, self.end, self.basis, self.kind, tuple(self.sources), tuple(self.device_types), self.org, self.app, self.repo,
               self.category if self.kind == "code" else None, self.site if self.kind == "web" else None,
               self.resource_type if self.kind == "cloud" else None,
               tuple(self.owners["exec_owner"]), tuple(self.owners["tech_owner"]), self.has_vdi, tag_roles.fingerprint(roles),
               tuple(sorted(self.sla.items())), access)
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
                        "virtual_desktops": f.has_vdi, "owners": f.owner_opts, **f.pick_opts},
            "can": {"ppt": can(u, "reports.ppt"), "templates": can(u, "reports.templates")}}


@router.get("/breaches")
async def breaches(f: _Filters = Depends(), u: User = Depends(_viewer), db: AsyncSession = Depends(get_session),
                   severity: str | None = Query(None, pattern="^(critical|high|medium|low)$"),
                   outcome: str | None = Query(None, pattern="^(late|overdue)$"),
                   sort: str = Query("over", pattern="^(over|first|severity)$"),
                   limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=1_000_000)):
    filters, key = await f.resolve(u, db)
    return await page(db, f, filters, key, severity, outcome, sort, limit, offset)


async def page(db: AsyncSession, f: "_Filters", filters: list, key: tuple, severity, outcome, sort: str, limit: int, offset: int,
               fresh: bool = False) -> dict:
    """One page of breached findings, kept like the report (any app process answers it from the cache)."""
    pk = (*key, severity, outcome, sort, limit, offset)
    if not fresh:
        hit = await sr.cache_get("page", pk)
        if hit is not None:
            return hit
    await sr.tune(db)
    stmt = sr.breaches(db, f.lo, f.hi, f.basis, f.sla, filters, severity, outcome, sort)
    rows = (await db.execute(stmt.limit(limit + 1).offset(offset))).all()
    out = {"breaches": [sr.row(r) for r in rows[:limit]], "more": len(rows) > limit, "offset": offset, "limit": limit}
    await sr.cache_put("page", pk, out)
    return out


def presets(today: date) -> list[tuple[date, date]]:
    """The page's common ranges (in UTC days): last 90 and 30 days, this and last month, this quarter."""
    from datetime import timedelta
    first = today.replace(day=1)
    last_month_end = first - timedelta(days=1)
    q = today.replace(month=(today.month - 1) // 3 * 3 + 1, day=1)
    return [(today - timedelta(days=89), today), (today - timedelta(days=29), today), (first, today),
            (last_month_end.replace(day=1), last_month_end), (q, today)]


async def warm(db: AsyncSession) -> int:
    """Builds the common reports ahead (every device, SLA due date, Infrastructure and All, the preset ranges) and
    the first page of each one's breaches, so opening the page answers from the cache. Returns how many it built."""
    from datetime import datetime, timezone
    n = 0
    for kind in ("infra", "all"):
        for start, end in presets(datetime.now(timezone.utc).date()):
            f = _Filters(start=start, end=end, basis="due", kind=kind, source=[], device_type=[], org=None, app=None,
                         repo=None, exec_owner=[], tech_owner=[], category=None, site=None, resource_type=None)
            filters, key = await f.resolve_for(db, None, "")
            await sr.summary(db, f.lo, f.hi, f.basis, f.sla, filters, key=key, fresh=True)
            await page(db, f, filters, key, None, None, "over", 50, 0, fresh=True)
            await db.rollback()   # ends the transaction (and its SET LOCAL) before the next one
            n += 1
    return n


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
            "MAC address", "Location", "CVE", "Vulnerability"]

    async def fetch(_offset: int, _limit: int) -> list[list]:
        try:
            chunk = await parts.__anext__()
        except StopAsyncIteration:
            return []
        out = []
        for r in chunk:
            x = sr.row(r)
            out.append([x["severity"], "Fixed late" if x["outcome"] == "late" else "Open past due", x["days_over"], x["sla_days"],
                        x["first_found"], x["due"], x["fixed"] or "", x["source"], x["asset"], x["asset_type"], x["mac_address"] or "", x["location"] or "",
                        x["cve"] or "", x["title"]])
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
                "filters": f.described()}
        out = {**rep, "from": f.start.isoformat(), "to": f.end.isoformat(), "basis": f.basis, "kind": f.kind}
        pdf = await asyncio.to_thread(build, out, [sr.row(x) for x in rows[:MAX_ROWS]], len(rows) > MAX_ROWS, meta)
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="sla-report-{f.start}-to-{f.end}.pdf"', "Cache-Control": "no-store"})
