"""Sites: where assets are (api/core/location.py), each place with which tools cover it, what only the pentest
knows, its open risk, and its subnets. Admins and cyber, limited to the assets each person may see."""
from __future__ import annotations

from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core.db import get_session
from api.grc.checks import DIRECTORY, SCANNERS
from api.models.device import Device, HIDDEN_BY_DEFAULT
from api.models.user import User

router = APIRouter(prefix="/api/v1/locations", tags=["locations"])
def _PLACE():   # one per parameter: FastAPI binds a shared Query object to the first name it sees
    return Query(None, max_length=128, pattern=r"^[^\x00-\x1f<>]+$")
MAX_SUBNET_ASSETS = 20000


def _has(sources) -> object:
    return or_(*[Device.sources.like(f"%,{s},%") for s in sources])


def _n(cond):
    return func.sum(case((cond, 1), else_=0))


async def _base(u: User, db: AsyncSession) -> list:
    from api.auth.device_scope import device_scope
    from api.core.device_scope_exempt import in_scope
    from api.routes.device_edr import _deciders
    if not _deciders(u):
        raise HTTPException(404)
    scope = await device_scope(u, db)
    return [Device.device_type.not_in(HIDDEN_BY_DEFAULT), in_scope()] + ([scope] if scope is not None else [])


async def _places(u: User, db: AsyncSession) -> list[dict]:
    where = await _base(u, db)
    scanner, edr = _has(SCANNERS), Device.edr_active.is_(True)   # a running EDR, as the score counts it
    directory, pentest = or_(_has(DIRECTORY), Device.ad_joined.is_(True)), Device.sources.like("%,horizon3,%")
    keys = (Device.loc_state, Device.loc_city, Device.loc_office, Device.loc_site)
    rows = (await db.execute(select(*keys, func.count(), _n(scanner), _n(edr), _n(directory), _n(pentest),
                                    _n(pentest & ~scanner), func.coalesce(func.sum(Device.open_findings), 0),
                                    func.coalesce(func.sum(Device.kev_findings), 0), _n(Device.loc_confidence == "high"))
                             .where(*where).group_by(*keys).order_by(func.count().desc()).limit(2000))).all()
    out = [{"state": r[0], "city": r[1], "office": r[2], "site": r[3], "assets": r[4], "scanner": r[5], "edr": r[6],
            "directory": r[7], "pentest": r[8], "pentest_only": r[9], "open_findings": r[10], "kev": r[11], "high_confidence": r[12]}
           for r in rows]
    return out


@router.get("")
async def list_locations(u: User = Depends(require("devices.view")), db: AsyncSession = Depends(get_session)):
    out = await _places(u, db)
    located = [x for x in out if any(x[k] for k in ("state", "city", "office", "site"))]
    unknown = sum(x["assets"] for x in out if x not in located)
    return {"locations": located, "unlocated": unknown,
            "states": sorted({x["state"] for x in located if x["state"]}),
            "cities": sorted({f"{x['city']}|{x['state'] or ''}" for x in located if x["city"]}),
            "offices": sorted({x["office"] for x in located if x["office"]}), "sites": sorted({x["site"] for x in located if x["site"]})}


def _pct(n: int, total: int) -> str:
    return f"{round(n * 100 / total)}%" if total else ""


COVER = ("scanner", "edr", "directory", "pentest")
COVER_HEAD = ["Scanner", "Scanner %", "EDR", "EDR %", "Directory", "Directory %", "Pentest", "Pentest %"]


def _cover(x: dict) -> list:
    return [v for k in COVER for v in (x[k], _pct(x[k], x["assets"]))]


@router.get("/export")
async def export_locations(u: User = Depends(require("devices.view")), db: AsyncSession = Depends(get_session)):
    """Sites as CSV: every place the viewer's assets are in, with coverage; the same scope as the page."""
    from api.core.csv_export import csv_response
    out = await _places(u, db)
    located = [x for x in out if any(x[k] for k in ("state", "city", "office", "site"))]
    rows = [[x["city"] or "", x["state"] or "", x["office"] or "", x["site"] or "", x["assets"], *_cover(x),
             x["pentest_only"], x["open_findings"], x["kev"]] for x in located]
    unknown = sum(x["assets"] for x in out if x not in located)
    if unknown:
        rows.append(["Unlocated", "", "", "", unknown] + [""] * (len(COVER_HEAD) + 3))
    return csv_response("sites", ["City", "State", "Office", "AD site", "Assets", *COVER_HEAD, "Pentest only",
                                  "Open findings", "KEV"], rows)


async def _subnets(u: User, db: AsyncSession, picked: dict) -> list[dict]:
    from api.core.location import subnet_of
    from api.routes.device_context import coverage
    where = await _base(u, db)
    for key, col in (("loc_state", Device.loc_state), ("loc_city", Device.loc_city), ("loc_office", Device.loc_office), ("loc_site", Device.loc_site)):
        where.append(col == picked[key] if picked[key] else col.is_(None))
    nets: dict = defaultdict(lambda: {"assets": 0, "scanner": 0, "edr": 0, "directory": 0, "pentest": 0, "pentest_only": 0, "open_findings": 0})
    rows = (await db.execute(select(Device).where(*where).limit(MAX_SUBNET_ASSETS))).scalars()
    for d in rows:
        net = subnet_of(d.ip) or "no internal address"
        c, s = coverage(d), nets[net]
        s["assets"] += 1
        s["open_findings"] += d.open_findings or 0
        for k in ("scanner", "edr", "directory", "pentest"):
            s[k] += 1 if c[k] else 0
        s["pentest_only"] += 1 if c["pentest"] and not c["scanner"] else 0
    return sorted(({"subnet": k, **v} for k, v in nets.items()), key=lambda x: -x["assets"])[:500]


@router.get("/subnets")
async def location_subnets(u: User = Depends(require("devices.view")), db: AsyncSession = Depends(get_session),
                           loc_state: str | None = _PLACE(), loc_city: str | None = _PLACE(), loc_office: str | None = _PLACE(),
                           loc_site: str | None = _PLACE()):
    """The internal subnets of one place (or of the unlocated assets, with no place given), with coverage."""
    picked = {"loc_state": loc_state, "loc_city": loc_city, "loc_office": loc_office, "loc_site": loc_site}
    return {"subnets": await _subnets(u, db, picked)}


@router.get("/subnets/export")
async def export_subnets(u: User = Depends(require("devices.view")), db: AsyncSession = Depends(get_session),
                         loc_state: str | None = _PLACE(), loc_city: str | None = _PLACE(), loc_office: str | None = _PLACE(),
                         loc_site: str | None = _PLACE()):
    """One place's subnets as CSV, the same scope as the page."""
    from api.core.csv_export import csv_response
    picked = {"loc_state": loc_state, "loc_city": loc_city, "loc_office": loc_office, "loc_site": loc_site}
    rows = [[x["subnet"], x["assets"], *_cover(x), x["pentest_only"], x["open_findings"]] for x in await _subnets(u, db, picked)]
    return csv_response("site-subnets", ["Subnet", "Assets", *COVER_HEAD, "Pentest only", "Open findings"], rows)
