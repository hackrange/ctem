"""Tools: small helpers for admins and cyber (tools.use, the Tools page's policy), 404 for everyone else, the same as
the page. Only admins (tools.targets) change anything: the days each outcome allows. Names and the matching vulnerabilities come only from assets this person may see,
and only to someone who may also read vulnerabilities."""
from __future__ import annotations

import asyncio
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.device_scope import access_key
from api.auth.middleware import get_current_user
from api.core.db import get_session
from api.models.user import User
from api.scoring import priority_matrix as pm

router = APIRouter(prefix="/api/v1/tools", tags=["tools"])


def _tools_user(u: User = Depends(get_current_user)) -> User:
    from api.core.page_access import can_access_page
    if not can_access_page("/tools", u):
        raise HTTPException(404)
    return u


@router.get("/priority-matrix")
async def priority_matrix(u: User = Depends(_tools_user), db: AsyncSession = Depends(get_session)):
    """The base table, remediation targets (this install's days) and input wording the calculator shows."""
    from api.auth.role_grants import can
    from api.core import priority_targets as ptg
    return pm.reference(await ptg.load(db)) | {
        "days": {"defaults": ptg.DEFAULTS, "limits": list(ptg.LIMITS), "can_edit": can(u, "tools.targets")}}


class _Days(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    act: int = Field(alias="Act", strict=True)
    out_of_cycle: int = Field(alias="Out-of-Cycle", strict=True)
    scheduled: int = Field(alias="Scheduled", strict=True)
    track: int = Field(alias="Track", strict=True)


def _days_admin(u: User = Depends(_tools_user)) -> User:
    """Changing the days takes tools.targets (admins) on top of Tools itself; everyone else is refused as absent."""
    from api.auth.role_grants import can
    if not can(u, "tools.targets"):
        raise HTTPException(404)
    return u


@router.put("/priority-matrix/days")
async def set_priority_days(body: _Days, u: User = Depends(_days_admin), db: AsyncSession = Depends(get_session)):
    """This install's days per outcome. Only the days change: which outcome each combination gets never does."""
    from api.core import priority_targets as ptg
    from api.routes.admin import _audit
    before = await ptg.load(db)
    try:
        after = await ptg.save(db, body.model_dump(by_alias=True))
    except ValueError as e:
        raise HTTPException(422, detail=str(e)) from None
    changes = ", ".join(f"{k} {before[k]} to {after[k]}" for k in after if before[k] != after[k]) or "no change"
    await _audit(u, "priority_targets.update", "setting", ptg.KEY, f"Priority Calculator days: {changes}", db)
    await db.commit()
    return {"ok": True, "days": after, "targets": pm.targets(after)}


@router.get("/priority-matrix/assess")
async def priority_assess(
    exploitation: Literal["Active", "Proof of concept", "None"],
    exposure: Literal["External", "Internal"],
    criticality: Literal["High", "Medium", "Low"],
    automatable: Literal["Yes", "No", "Unknown"] = "Unknown",
    impact: Literal["Total", "Partial", "Unknown"] = "Unknown",
    _: User = Depends(_tools_user), db: AsyncSession = Depends(get_session),
):
    """One result with its four-step trace. Every input is checked against its list, so nothing else gets here."""
    from api.core import priority_targets as ptg
    return pm.assess(exploitation, exposure, criticality, automatable, impact).as_dict(await ptg.load(db))


# Infrastructure asset types, in the order the SLA Report lists them. Fixed labels, not tenant data.
ASSET_TYPES = (("workstation", "Workstations"), ("server", "Servers"), ("virtual_desktop", "Virtual desktops"),
               ("network_device", "Network devices"), ("cloud_instance", "Cloud instances"), ("printer", "Printers"),
               ("phone", "Phones"), ("camera", "Cameras"), ("storage", "Storage"), ("mainframe", "Mainframes"),
               ("unknown", "Other devices"))


@router.get("/priority-matrix/scope")
async def priority_scope(u: User = Depends(_tools_user), db: AsyncSession = Depends(get_session),
                         vtype: Literal["infra", "code", "web", "cloud"] = Query(..., alias="type")):
    """What an assessment can be about, per type, as the Vulnerabilities page offers it: names come only from assets
    this person may see. A custom role given Tools without vulnerability access gets the fixed lists (asset types,
    code categories) and no names."""
    from api.auth.role_grants import can
    from api.core import vuln_type_conds as vt
    if vtype == "infra":
        from api.core import tag_roles
        vdi = await tag_roles.marked_devices(db, "virtual_desktop", await tag_roles.ensure(db))
        return {"asset_types": [{"value": k, "label": v} for k, v in ASSET_TYPES if k != "virtual_desktop" or vdi is not None]}
    if not can(u, "vulns.view"):
        return {"categories": [{"value": k, "label": v} for k, v in vt.CATEGORIES.items()]} if vtype == "code" else {}
    from api.routes.vuln_type_filters import filters
    got = await filters(current_user=u, db=db, vtype=vtype)
    got.pop("sources", None)
    return got


_KIND = {"infra": "Infrastructure", "code": "Code", "web": "Web apps", "cloud": "Cloud"}


def _text(n: int):   # one line of plain text, nothing markup-shaped
    return Query(None, max_length=n, pattern=r"^[^\x00-\x1f\x7f<>  ]+$")


async def _about(u: User, db: AsyncSession, vtype: str, picks: dict) -> str:
    """'Infrastructure: Workstations' or 'Code: Secret, repository acme/api'. Every name is checked against what this
    person may pick on the page; an unknown or hidden one is refused the same way (422), like the other reports."""
    picks = {k: v for k, v in picks.items() if v}
    allowed = {"infra": {"asset_type"}, "code": {"category", "org", "app", "repo"}, "web": {"site"}, "cloud": {"resource_type"}}[vtype]
    if set(picks) - allowed:
        raise HTTPException(422, detail="a pick that doesn't belong to this type")
    if not picks:
        return _KIND[vtype]
    opts = await priority_scope(u=u, db=db, vtype=vtype)
    def label(key: str, items, word: str = "") -> str:
        lookup = {(i["value"] if isinstance(i, dict) else i): (i["label"] if isinstance(i, dict) else i) for i in items or []}
        if picks[key] not in lookup:
            raise HTTPException(422, detail="unknown pick")
        return f"{word} {lookup[picks[key]]}".strip()
    parts = []
    if "asset_type" in picks:
        parts.append(label("asset_type", opts.get("asset_types")))
    if "category" in picks:
        parts.append(label("category", opts.get("categories")))
    for key, items, word in (("org", "orgs", "organization"), ("app", "apps", "application"), ("site", "sites", "site")):
        if key in picks:
            parts.append(label(key, opts.get(items), word))
    if "repo" in picks:
        parts.append(label("repo", [x["name"] for x in opts.get("repos") or []], "repository"))
    if "resource_type" in picks:
        parts.append(label("resource_type", opts.get("resource_types")))
    return _KIND[vtype] + (": " + ", ".join(parts) if parts else "")


@router.get("/priority-matrix/report.pdf")
async def priority_report(
    exploitation: Literal["Active", "Proof of concept", "None"],
    exposure: Literal["External", "Internal"],
    criticality: Literal["High", "Medium", "Low"],
    automatable: Literal["Yes", "No", "Unknown"] = "Unknown",
    impact: Literal["Total", "Partial", "Unknown"] = "Unknown",
    vtype: Literal["infra", "code", "web", "cloud"] = Query("infra", alias="type"),
    ref_id: str | None = Query(None, alias="id", max_length=80, pattern=r"^[^\x00-\x1f\x7f<>  ]+$"),
    asset_type: str | None = _text(40), category: str | None = _text(20), org: str | None = _text(200),
    app: str | None = _text(128), repo: str | None = _text(253), site: str | None = _text(253),
    resource_type: str | None = _text(128),
    u: User = Depends(_tools_user), db: AsyncSession = Depends(get_session),
):
    """One assessment as a PDF with an executive summary. The result is worked out here from the inputs, never
    taken from the page."""
    import asyncio
    import re
    from datetime import datetime, timezone

    from fastapi.responses import Response

    from api.core.priority_report_pdf import build
    from api.main import _get_branding
    about = await _about(u, db, vtype, {"asset_type": asset_type, "category": category, "org": org, "app": app,
                                        "repo": repo, "site": site, "resource_type": resource_type})
    inputs = {"exploitation": exploitation, "exposure": exposure, "criticality": criticality,
              "automatable": automatable, "impact": impact}
    a = pm.assess(**inputs)
    brand = await _get_branding(db)
    meta = {"generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "prepared_by": u.username,
            "app_title": brand.get("title", "open-ctem"), "org_name": brand.get("org_name"),
            "accent_color": brand.get("accent_color", "#f5a623"), "logo_url": brand.get("logo_url"),
            "light_logo_url": brand.get("login_logo_url")}
    ref = (ref_id or "").strip()
    from api.auth.role_grants import can
    from api.core import priority_targets as ptg
    from api.core.priority_matches import MAX_ROWS
    matches = None
    if can(u, "vulns.view"):   # the list only for people who may read vulnerabilities, scoped like the page's
        picks = _MatchPicks(exploitation, exposure, criticality, vtype, asset_type, category, org, app, repo, site, resource_type,
                            automatable, impact)
        # same key as the page's list, so usually kept already; waits its turn rather than being refused
        matches = await picks.run(u, db, MAX_ROWS, wait=True)
    pdf = await asyncio.to_thread(build, inputs, a, about, ref, meta, await ptg.load(db), matches, vtype)
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", ref).strip("-.")[:60]
    name = f"priority-assessment-{slug}.pdf" if slug else "priority-assessment.pdf"
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


_CVE_LIVE = asyncio.Semaphore(2)   # a CVE typed into the calculator that CISA hasn't been asked about yet


@router.get("/priority-matrix/cve/{cve}")
async def priority_cve(cve: str = Path(..., max_length=20, pattern=r"^CVE-\d{4}-\d{4,7}$"), u: User = Depends(_tools_user),
                       db: AsyncSession = Depends(get_session)):
    """What the calculator can fill for one CVE, each value with its source. CISA's rating is public and read for
    anyone with Tools (asked for live once when not stored yet); this install's own findings only for someone who
    may read vulnerabilities. Nothing found is the same answer whether or not the CVE is in this install."""
    from api.auth.role_grants import can
    from api.core import priority_signals as sig
    from api.core.config import get_settings
    from api.models.vuln import CveSsvc
    if get_settings().threat_feeds_enabled and await db.get(CveSsvc, cve) is None and not _CVE_LIVE.locked():
        from api.core.ssrf import safe_client
        from api.enrichment import ssvc
        async with _CVE_LIVE, safe_client(timeout=10.0) as client:
            got = await ssvc.fetch_one(client, cve)
        if got is not None:
            await ssvc.save(db, dict([got]))
    return await sig.for_cve(db, cve, include_own=can(u, "vulns.view"))


# The matching list reads the whole estate's open findings: a few at a time per process, others told to retry
_MATCHES = asyncio.Semaphore(4)
CSV_ROWS = 5000


class _MatchPicks:
    """The calculator's required inputs and the type's picks, each checked before any query runs."""

    def __init__(self, exploitation: Literal["Active", "Proof of concept", "None"],
                 exposure: Literal["External", "Internal"], criticality: Literal["High", "Medium", "Low"],
                 vtype: Literal["infra", "code", "web", "cloud"] = Query("infra", alias="type"),
                 asset_type: str | None = _text(40), category: str | None = _text(20), org: str | None = _text(200),
                 app: str | None = _text(128), repo: str | None = _text(253), site: str | None = _text(253),
                 resource_type: str | None = _text(128), automatable: Literal["Yes", "No", "Unknown"] | None = None,
                 impact: Literal["Total", "Partial", "Unknown"] | None = None):
        self.exploitation, self.exposure, self.criticality, self.vtype = exploitation, exposure, criticality, vtype
        # Unknown narrows too (only vulnerabilities with no value); left out, the point isn't asked about
        self.refine = {k: v for k, v in (("automatable", automatable), ("impact", impact)) if v}
        self.asset_type = asset_type
        self.raw = {"category": category, "org": org, "app": app, "repo": repo, "site": site, "resource_type": resource_type}

    async def resolve(self, u: User, db: AsyncSession):
        """The viewer's scope and the type's picks, each checked against what this person may see (422 otherwise)."""
        from api.auth.device_scope import device_scope
        from api.auth.role_grants import can
        from api.core import vuln_type_conds as vt
        if not can(u, "vulns.view"):   # Tools without vulnerability access: the calculator, never the data
            raise HTTPException(404)
        given = {k for k, v in {**self.raw, "asset_type": self.asset_type}.items() if v}
        allowed = {"infra": {"asset_type"}, "code": {"category", "org", "app", "repo"}, "web": {"site"}, "cloud": {"resource_type"}}
        if given - allowed[self.vtype]:
            raise HTTPException(422, detail="a pick that doesn't belong to this type")
        if self.asset_type and self.asset_type not in {a["value"] for a in (await priority_scope(u=u, db=db, vtype="infra"))["asset_types"]}:
            raise HTTPException(422, detail="unknown pick")
        if self.raw["category"] and self.raw["category"] not in vt.CATEGORIES:
            raise HTTPException(422, detail="unknown pick")
        scope = await device_scope(u, db)
        try:
            picks, _ = await vt.checked(db, scope, self.vtype, **self.raw)
        except vt.UnknownPick:
            raise HTTPException(422, detail="unknown pick") from None
        return scope, picks

    async def run(self, u: User, db: AsyncSession, limit: int, wait: bool = False, asset_of: str | None = None) -> dict:
        from api.core import priority_matches as pmx
        scope, picks = await self.resolve(u, db)
        if asset_of:   # one vulnerability's matching assets: a narrow query, never kept
            return await pmx.assets(db, scope, self.vtype, self.exploitation, self.exposure, self.criticality, asset_of,
                                    picks, self.asset_type, refine=self.refine)
        # kept a few minutes: whoever sees everything shares one copy; a scoped viewer's copy is keyed by what they may
        # see, so a change to their tags or assigned devices is a new answer
        from api.core.sla_report import cache_get, cache_put
        who = "all" if scope is None else ("scoped", await access_key(u, db))
        key = (self.vtype, self.exploitation, self.exposure, self.criticality, self.asset_type, limit,
               tuple(sorted(self.refine.items())),
               tuple(sorted((k, str(v)) for k, v in (picks or {}).items())), who)
        if (hit := await cache_get("priority-matches", key)) is not None:
            return hit
        if _MATCHES.locked() and not wait:
            raise HTTPException(429, detail="Other searches are running. Try again in a moment.", headers={"Retry-After": "5"})
        async with _MATCHES:
            got = await pmx.matches(db, scope, self.vtype, self.exploitation, self.exposure, self.criticality,
                                    picks, self.asset_type, limit=limit, refine=self.refine)
        await cache_put("priority-matches", key, got)
        return got


@router.get("/priority-matrix/matches")
async def priority_matches(p: _MatchPicks = Depends(), u: User = Depends(_tools_user), db: AsyncSession = Depends(get_session)):
    """Open vulnerabilities that match the picks on one asset, most affected assets first. Automatable and Technical
    impact narrow it when picked (CISA's rating, else the CVSS vector)."""
    from api.core.priority_matches import MAX_ROWS
    return await p.run(u, db, MAX_ROWS)


@router.get("/priority-matrix/matches/{vuln_id}/assets")
async def priority_match_assets(vuln_id: uuid.UUID, p: _MatchPicks = Depends(), u: User = Depends(_tools_user),
                                db: AsyncSession = Depends(get_session)):
    """The assets one matching vulnerability is open on that meet every pick (the ones its count counts)."""
    return await p.run(u, db, 0, asset_of=str(vuln_id))


@router.get("/priority-matrix/matches.csv")
async def priority_matches_csv(p: _MatchPicks = Depends(), u: User = Depends(_tools_user), db: AsyncSession = Depends(get_session)):
    from api.core.csv_export import csv_response
    got = await p.run(u, db, CSV_ROWS)
    def val(v, key):
        x = v.get(key) or {}
        return x.get("value", ""), x.get("source") or ""
    head = ["Vulnerability", "CVE", "Severity", "CVSS", "KEV", "Pentest exploited", "Exploit available", "Automatable",
            "Automatable from", "Technical impact", "Technical impact from", "Matching assets", "All open assets"]
    rows = [[v["title"], v["cve"], v["severity"], v["cvss"], v["kev"], v["pentest"], v["exploit"],
             *val(v, "automatable"), *val(v, "impact"), v["assets"], v["affected"]] for v in got["vulns"]]
    if "range" in got:   # Code, Web apps, Cloud: assets with no criticality carry their range and its floor
        head += ["Assets with criticality not set", "Their priority", "Their floor", "Tool says not exploitable (findings)",
                 "Unlikely reachable (findings)", "Other listed ids with the same fix"]
        for row, v in zip(rows, got["vulns"]):
            rng = v.get("range") or {}
            row += [v.get("range_assets", 0), rng.get("label", ""), rng.get("low_name", ""), v.get("not_exploitable", 0),
                    v.get("unlikely_reachable", 0), v.get("same_fix", 0)]
    return csv_response("priority-matches", head, rows)


_FACETS = asyncio.Semaphore(4)
_FACET_VALUES = {"exploitation": pm.EXPLOITATION, "exposure": pm.EXPOSURE, "criticality": pm.CRITICALITY,
                 "automatable": pm.AUTOMATABLE, "impact": pm.IMPACT, "type": tuple(_KIND)}


@router.get("/priority-matrix/facets")
async def priority_facets(request: Request, u: User = Depends(_tools_user), db: AsyncSession = Depends(get_session)):
    """How many open vulnerabilities each option would match with every other current pick held, so a person can see
    where the matches are. Same scope and permission as the matching list (no counts without vulnerability access).
    Every value is checked against its allow-list; anything else is a 400."""
    from api.auth.role_grants import can
    from api.core import priority_facets as pf
    if not can(u, "vulns.view"):
        raise HTTPException(404)
    q = request.query_params
    allowed = set(_FACET_VALUES) | {"asset_type", "category", "org", "app", "repo", "site", "resource_type"}
    if set(q) - allowed or any(len(q.getlist(k)) > 1 for k in q):
        raise HTTPException(400, detail="unknown parameter")
    held = {}
    for k, values in _FACET_VALUES.items():
        v = q.get(k)
        if v is not None and v not in values:
            raise HTTPException(400, detail="unknown value")
        if v is not None and k != "type":
            held[k] = v
    vtype = q.get("type") or "infra"
    raw = {k: q.get(k) for k in ("asset_type", "category", "org", "app", "repo", "site", "resource_type")}
    import re
    if any(v is not None and (len(v) > 253 or not re.fullmatch(r"[^\x00-\x1f\x7f<>]+", v)) for v in raw.values()):
        raise HTTPException(400, detail="unknown value")
    p = _MatchPicks("None", "Internal", "High", vtype, raw["asset_type"], raw["category"], raw["org"], raw["app"],
                    raw["repo"], raw["site"], raw["resource_type"])
    try:
        scope, picks = await p.resolve(u, db)
    except HTTPException as e:
        if e.status_code == 422:
            raise HTTPException(400, detail="unknown pick") from None
        raise
    from api.core.sla_report import cache_get, cache_put
    from api.core import infra_facets
    snap = await infra_facets.current(db) if scope is None else None   # a new snapshot is a new answer
    who = "all" if scope is None else ("scoped", await access_key(u, db))   # what they may see, not who they are
    key = ("facets", vtype, raw["asset_type"], tuple(sorted(held.items())), (snap or {}).get("generation"),
           tuple(sorted((k, str(v)) for k, v in (picks or {}).items())), who)
    if (hit := await cache_get("priority-facets", key)) is not None:
        return hit
    if _FACETS.locked():
        raise HTTPException(429, detail="Other searches are running. Try again in a moment.", headers={"Retry-After": "5"})
    async with _FACETS:
        got = await pf.facets(db, scope, vtype, held, picks, raw["asset_type"])
    await cache_put("priority-facets", key, got)
    return got
