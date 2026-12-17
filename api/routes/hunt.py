"""Threat hunt API. Cyber and admin only; every hunt result belongs to whoever ran it."""
from __future__ import annotations

import json
import logging

import re

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.auth.role_grants import can
from api.core.db import get_session
from api.models.user import User

router = APIRouter(prefix="/api/v1/hunt", tags=["hunt"])
log = logging.getLogger("open-ctem.hunt")
_templates = Jinja2Templates(directory="api/web/templates")
from api.web.assets import install as _install_assets
_install_assets(_templates)

_OWNER_TTL = 86400
_TIME = "^(24h|7d|30d|all)$"


# The Hunt page's source picker: Splunk live, each alert tool, open-ctem's own data (api/hunt/sources.py)
HuntSource = Literal["splunk", "ctem", "crowdstrike", "sentinelone", "msdefender", "cortex_xdr", "guardicore", "fortinet",
                     "paloalto_ngfw"]


class HuntQueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=2000)
    time_range: str = Field("7d", pattern=_TIME)
    sources: list[HuntSource] | None = Field(None, min_length=1, max_length=9)   # left out: every source
    stack: bool = False   # HuntStack: the AI investigates step by step (hunt.advanced)


class HuntSearchRequest(BaseModel):
    spl: str = Field(min_length=1, max_length=2000)
    time_range: str = Field("7d", pattern=_TIME)


def _redis():
    import redis
    from api.core.config import get_settings
    return redis.from_url(get_settings().redis_url, decode_responses=True)


def _remember_owner(task_id: str, user_id: str) -> None:
    _redis().set(f"hunt_owner:{task_id}", user_id, ex=_OWNER_TTL)


def _owner_of(task_id: str) -> str | None:
    try:
        return _redis().get(f"hunt_owner:{task_id}")
    except Exception:
        log.warning("hunt owner lookup failed (Redis down?)")
        return None  # fail closed: nobody gets a result we can't attribute


@router.get("/status")
async def hunt_status(me: User = Depends(require("hunt.run")), db: AsyncSession = Depends(get_session)):
    """Which sources the hunt can use right now, for the page header."""
    from api.hunt.ai import get_ai
    from api.hunt.engine import ALERT_VENDORS, _LABELS, _enabled
    ai = await get_ai(db)
    tools = await _enabled(db, ALERT_VENDORS)
    from api.hunt.handoff import ticket_options
    tickets = await ticket_options(db)
    return {
        "ai": ai is not None,
        "splunk": bool(await _enabled(db, ["splunk"], live=True)),
        "tools": [_LABELS.get(t.vendor.value, t.vendor.value) for t in tools],
        "tool_keys": [{"key": t.vendor.value, "label": _LABELS.get(t.vendor.value, t.vendor.value)} for t in tools],
        "tickets": {"api": tickets["api"], "email": tickets["email"]},
        "stack": ai is not None and can(me, "hunt.advanced"),
        "incidents": can(me, "incident.work"),
    }


@router.post("/query")
async def hunt_query(body: HuntQueryRequest, current_user: User = Depends(require("hunt.run"))):
    """Ask a plain question; poll /result for the story. With stack, HuntStack investigates it step by step."""
    picked = sorted(set(body.sources)) if body.sources is not None else None
    if body.stack:
        return _start_stack(body, picked, current_user)
    from api.core.tasks import hunt_investigate
    task = hunt_investigate.delay(body.query.strip(), body.time_range, picked)
    _remember_owner(task.id, str(current_user.id))
    return {"task_id": task.id}


_STACK_LOCK = "hunt_stack_running:"
STACK_AT_ONCE = 2   # HuntStacks running across everyone, so the interactive worker keeps slots for other clicks


def _start_stack(body: HuntQueryRequest, picked: list[str] | None, user: User) -> dict:
    """One HuntStack per person at a time, and STACK_AT_ONCE in all: each is minutes of AI calls and searches."""
    from api.core.tasks_hunt import hunt_stack
    if not can(user, "hunt.advanced"):
        raise HTTPException(403, detail="Insufficient permissions")
    r = _redis()
    key = _STACK_LOCK + str(user.id)
    if not r.set(key, "starting", nx=True, ex=660):
        raise HTTPException(409, detail="You already have a HuntStack running. Wait for it to finish, then ask again.")
    if sum(1 for _ in r.scan_iter(_STACK_LOCK + "*", count=100)) > STACK_AT_ONCE:
        r.delete(key)
        raise HTTPException(429, detail="Other HuntStacks are running right now. Try again in a few minutes.")
    try:
        task = hunt_stack.delay(body.query.strip(), body.time_range, picked, str(user.id))
    except Exception:
        r.delete(key)
        raise
    r.set(key, task.id, ex=660)
    _remember_owner(task.id, str(user.id))
    log.info("huntstack started by %s", user.username)
    return {"task_id": task.id, "stack": True}


def _stack_finished(task_id: str, user: User) -> None:
    try:
        r = _redis()
        key = _STACK_LOCK + str(user.id)
        if r.get(key) == task_id:
            r.delete(key)
    except Exception:
        log.warning("huntstack lock release failed (Redis down?)")


@router.post("/search")
async def hunt_search(body: HuntSearchRequest, current_user: User = Depends(require("hunt.run"))):
    """Run one catalog or hand-edited SPL search, read-only."""
    from api.core.tasks import hunt_run_search
    from api.hunt.spl_guard import vet_spl
    try:
        vet_spl(body.spl)
    except ValueError as exc:
        raise HTTPException(400, f"That search can't run here: {exc}") from exc
    task = hunt_run_search.delay(body.spl, body.time_range)
    _remember_owner(task.id, str(current_user.id))
    return {"task_id": task.id}


class HuntProfileRequest(BaseModel):
    kind: str = Field(pattern="^(user|host|ip)$")
    value: str = Field(min_length=1, max_length=128)
    time_range: str = Field("7d", pattern=_TIME)
    first: str | None = Field(None, max_length=25)
    last: str | None = Field(None, max_length=25)


@router.post("/profile")
async def hunt_profile(body: HuntProfileRequest, current_user: User = Depends(require("hunt.run")),
                       db: AsyncSession = Depends(get_session)):
    """Everything known about one user, computer, or IP. A person shown by name is looked up by their sign-in name."""
    from api.core.tasks import hunt_profile as task_fn
    from api.hunt.profile import check, sign_in_name
    try:
        value = check(body.kind, await sign_in_name(db, body.value) if body.kind == "user" else body.value)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    around = {"first": body.first, "last": body.last or body.first} if body.first else None
    task = task_fn.delay(body.kind, value, body.time_range, around)
    _remember_owner(task.id, str(current_user.id))
    return {"task_id": task.id, "value": value}


@router.get("/saved")
async def hunt_saved_list(me: User = Depends(require("hunt.run")), db: AsyncSession = Depends(get_session)):
    """Your own recent hunts, newest first, each one's link opens it again (api/hunt/saved.py)."""
    from api.hunt.saved import recent
    return {"hunts": await recent(db, str(me.id))}


@router.get("/saved/{saved_id}")
async def hunt_saved(saved_id: str, me: User = Depends(require("hunt.run")), db: AsyncSession = Depends(get_session)):
    """One of your own saved hunts, as the page shows it; a 404 for anyone else's and for none."""
    from api.hunt.people import named
    from api.hunt.results import public
    from api.hunt.saved import mine
    if not re.match(r"^[0-9a-f-]{36}$", saved_id):
        raise HTTPException(404)
    sh = await mine(db, saved_id, str(me.id))
    if sh is None or not isinstance(sh.result, dict):
        raise HTTPException(404)
    return {"id": sh.id, "task_id": sh.task_id, "question": sh.question, "created_at": sh.created_at.isoformat(),
            "result": await named(db, public(sh.result))}


@router.post("/saved/{saved_id}/reassess", status_code=202)
async def hunt_reassess(saved_id: str, me: User = Depends(require("hunt.run")), db: AsyncSession = Depends(get_session)):
    """Write a saved HuntStack answer again from all its results, once searches still running when it was written have
    finished (api/hunt/reassess.py). Your own hunts only (a 404 otherwise), one at a time per hunt."""
    from api.hunt.reassess import LOCK
    from api.hunt.saved import mine
    if not re.match(r"^[0-9a-f-]{36}$", saved_id):
        raise HTTPException(404)
    if not can(me, "hunt.advanced"):
        raise HTTPException(403, detail="Insufficient permissions")
    sh = await mine(db, saved_id, str(me.id))
    if sh is None or not isinstance(sh.result, dict) or not sh.result.get("advanced"):
        raise HTTPException(404)
    if not (sh.result.get("late") or {}).get("count"):
        raise HTTPException(409, detail="Every search finished before this answer was written, so there is nothing new to read.")
    if not _redis().set(LOCK + saved_id, "1", nx=True, ex=300):
        raise HTTPException(409, detail="This answer is already being re-assessed.")
    from api.core.tasks_hunt import hunt_reassess as task
    task.delay(saved_id, str(me.id))
    log.info("huntstack re-assess asked by %s", me.username)
    return {"status": "started"}


@router.get("/result/{task_id}")
async def hunt_result(task_id: str, current_user: User = Depends(require("hunt.run")), db: AsyncSession = Depends(get_session)):
    if _owner_of(task_id) != str(current_user.id):
        raise HTTPException(404)
    from api.core.tasks import celery_app
    result = celery_app.AsyncResult(task_id)
    if result.state == "SUCCESS":
        from api.hunt.results import public
        from api.hunt.saved import by_task, save
        _stack_finished(task_id, current_user)
        try:
            saved_id = await save(db, task_id, str(current_user.id), result.result)
            kept = await by_task(db, task_id, str(current_user.id)) if saved_id else None   # with rows that came in later
        except Exception:   # noqa: BLE001 -- the answer still shows; only its link won't outlive the task result
            log.exception("hunt save failed")
            saved_id, kept = None, None
        from api.hunt.people import named
        return {"status": "complete", "result": await named(db, public(kept or result.result)), "saved_id": saved_id}
    if result.state == "PROGRESS":
        info = result.info if isinstance(result.info, dict) else {}
        out = {"status": "running", "stage": str(info.get("stage") or "Working")[:200]}
        if info.get("advanced"):   # HuntStack's live status: steps, clues, elapsed and estimated time left
            out["progress"] = {k: info.get(k) for k in ("at", "elapsed", "eta", "step", "max_steps", "searches", "max_searches",
                                                        "thinking", "steps", "clues", "clue_count")}
        return out
    if result.state in ("PENDING", "STARTED", "RETRY", "RECEIVED"):
        return {"status": "pending"}
    _stack_finished(task_id, current_user)
    return {"status": "failed", "error": "Analysis failed"}


class HuntTicketRequest(BaseModel):
    source: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9-]+$")
    issue: int = Field(ge=0, le=20)
    method: str = Field(pattern="^(api|email)$")


@router.post("/ticket")
async def hunt_ticket(body: HuntTicketRequest, current_user: User = Depends(require("hunt.run")),
                      db: AsyncSession = Depends(get_session)):
    """Open a ServiceNow ticket for one issue, by API or by email to the inbound address."""
    from api.hunt.handoff import create_ticket, load_issue
    _, issue = await load_issue(db, body.source, body.issue, _owner_of, str(current_user.id))
    out = await create_ticket(db, issue, body.method)
    log.info("hunt ticket via %s by %s: %s", body.method, current_user.username, issue["title"][:80])
    return out


@router.get("/report/{source}/{index}", response_class=HTMLResponse, include_in_schema=False)
async def hunt_report(source: str, index: int, request: Request,
                      current_user: User = Depends(require("hunt.run")), db: AsyncSession = Depends(get_session)):
    """A printable incident report for one issue."""
    from datetime import datetime, timezone
    from api.hunt.handoff import load_issue
    from api.main import _get_branding
    if not re.match(r"^[A-Za-z0-9-]{1,64}$", source):
        raise HTTPException(404)
    result, issue = await load_issue(db, source, index, _owner_of, str(current_user.id))
    evidence = [(n, result["lookups"][n - 1]) for n in issue.get("lookups", []) if 0 < n <= len(result.get("lookups", []))]
    from collections import Counter
    by_source = Counter(t.get("source") or "Other" for t in issue.get("timeline", [])).most_common()
    brand = await _get_branding(db)
    return _templates.TemplateResponse(request, "pages/hunt_report.html", {
        "issue": issue, "evidence": evidence, "question": result.get("question", ""),
        "by_source": by_source, "by_source_max": max([c for _, c in by_source] or [1]),
        "sources": result.get("sources", []), "report_id": f"{source[:8]}-{index + 1}".upper(),
        "pdf_url": f"/api/v1/hunt/report/{source}/{index}/pdf",
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "prepared_by": current_user.username, "app_title": brand.get("title", "open-ctem"),
        "org_name": brand.get("org_name"), "accent_color": brand.get("accent_color", "#f5a623"),
    })


def _report_meta(source: str, index: int, user: User, brand: dict, issue: dict) -> dict:
    from datetime import datetime, timezone

    from api.hunt.graph import build
    return {"report_id": f"{source[:8]}-{index + 1}".upper(), "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "prepared_by": user.username, "app_title": brand.get("title", "open-ctem"), "org_name": brand.get("org_name"),
            "accent_color": brand.get("accent_color", "#f5a623"), "logo_url": brand.get("logo_url"),
            "light_logo_url": brand.get("login_logo_url"), "graph": build(issue)}


@router.get("/graph/{source}/{index}")
async def hunt_graph(source: str, index: int, current_user: User = Depends(require("hunt.run")),
                     db: AsyncSession = Depends(get_session)):
    """One finding as an attack map with its steps (api/hunt/graph.py)."""
    from api.hunt.graph import build
    from api.hunt.handoff import load_issue
    if not re.match(r"^[A-Za-z0-9-]{1,64}$", source):
        raise HTTPException(404)
    _, issue = await load_issue(db, source, index, _owner_of, str(current_user.id))
    return build(issue)


@router.post("/report/{source}/{index}/narrative", include_in_schema=False)
async def hunt_report_narrative(source: str, index: int, current_user: User = Depends(require("hunt.run")),
                                db: AsyncSession = Depends(get_session)):
    """Write the report's executive summary, risk rating and plan with AI (once per version of the finding; kept),
    before the PDF is made. Says whether AI wrote it; the PDF falls back to the finding's own words either way."""
    from api.hunt.handoff import load_issue
    from api.hunt.report_ai import write
    if not re.match(r"^[A-Za-z0-9-]{1,64}$", source):
        raise HTTPException(404)
    _, issue = await load_issue(db, source, index, _owner_of, str(current_user.id))
    out = await write(db, issue)
    return {"by": out.get("by"), "note": out.get("note")}


@router.get("/report/{source}/{index}/pdf", include_in_schema=False)
async def hunt_report_pdf(source: str, index: int, current_user: User = Depends(require("hunt.run")),
                          db: AsyncSession = Depends(get_session)):
    """The finding report as a PDF (api/hunt/report_pdf.py), with the AI's narrative when Write report made one."""
    import asyncio

    from fastapi.responses import Response

    from api.hunt.handoff import load_issue
    from api.hunt.report_pdf import build
    from api.main import _get_branding
    if not re.match(r"^[A-Za-z0-9-]{1,64}$", source):
        raise HTTPException(404)
    result, issue = await load_issue(db, source, index, _owner_of, str(current_user.id))
    from api.hunt.report_ai import cached
    meta = _report_meta(source, index, current_user, await _get_branding(db), issue)
    narrative = await cached(db, issue)
    pdf = await asyncio.to_thread(build, issue, result, meta, narrative)   # CPU work off the event loop
    name = f"finding-report-{meta['report_id']}.pdf"
    return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{name}"',
                                                                "Cache-Control": "no-store"})


@router.get("/watch")
async def hunt_watch(me: User = Depends(require("hunt.run")), db: AsyncSession = Depends(get_session),
                     show_hidden: bool = False, show_closed: bool = False):
    """What the hourly background hunt found, already filtered down to what matters, less what you hid."""
    from api.core import hidden
    from api.hunt.watch import load_watch
    w = await load_watch(db) or {"ran_at": None, "note": "The first check has not run yet.", "result": {"issues": []}}
    from api.hunt import watch_actions as wa
    gone = (await hidden.load(db, str(me.id)))["watch"]
    shut = await wa.closures(db)
    issues = (w.get("result") or {}).get("issues") or []
    for n, i in enumerate(issues):
        i["index"] = n   # its place in the stored Watch, which the report, map and suppress links address
        i["hidden"] = i.get("key") in gone
        c = shut.get(i.get("key"))
        i["closed"] = c if wa.still_closed(i, c) else None   # came back after it was closed: shows again
        i["closed_before"] = c if c and not i["closed"] else None
    w["hidden_count"] = sum(i["hidden"] for i in issues)
    w["closed_count"] = sum(bool(i["closed"]) for i in issues)
    w["can_close"] = can(me, "threat.alerts")
    if not show_hidden:
        issues = [i for i in issues if not i["hidden"]]
    w["result"]["issues"] = [i for i in issues if show_closed or not i["closed"]]
    from api.hunt.people import named
    from api.hunt.results import public
    w["result"] = await named(db, public(w["result"]))   # the directory's name for each account and SID (api/hunt/people.py)
    return w


@router.get("/csv/{source}/{number}", include_in_schema=False)
async def hunt_lookup_csv(source: str, number: int, current_user: User = Depends(require("hunt.run")),
                          db: AsyncSession = Depends(get_session)):
    """One lookup of a hunt (numbered as on the page, from 1) as a CSV: every row it returned, not only the ones shown.
    Your own hunts or the shared hourly check; anything else is a 404. Cells are made formula-safe (CWE-1236)."""
    from api.core.csv_export import csv_response
    from api.hunt.handoff import load_result
    if not re.match(r"^[A-Za-z0-9-]{1,64}$", source) or not 1 <= number <= 50:
        raise HTTPException(404)
    lookups = (await load_result(db, source, _owner_of, str(current_user.id))).get("lookups") or []
    if number > len(lookups) or not isinstance(lookups[number - 1], dict):
        raise HTTPException(404)
    lk = lookups[number - 1]
    rows = [r for r in (lk.get("rows") or []) + (lk.get("more_rows") or []) if isinstance(r, dict)]
    cols = [str(c) for c in lk.get("columns") or []] or list(dict.fromkeys(str(k) for r in rows for k in r))
    log.info("hunt csv %s #%d (%d rows) by %s", source[:12], number, len(rows), current_user.username)
    return csv_response(f"hunt-{source[:8]}-lookup-{number}", cols, ([r.get(c) for c in cols] for r in rows))


@router.get("/splunk/catalog")
async def get_spl_catalog(_: User = Depends(require("hunt.run")), db: AsyncSession = Depends(get_session)):
    """Ready-made searches plus the ones the AI worked out and saved."""
    from api.hunt.memory import learned_searches
    from api.models.settings import AppSetting
    row = (await db.execute(select(AppSetting).where(AppSetting.key == "splunk_spl_catalog"))).scalar_one_or_none()
    try:
        catalog = json.loads(row.value) if row and row.value else []
    except ValueError:
        catalog = []
    return {"catalog": catalog, "learned": await learned_searches(db),
            "generated_at": row.updated_at.isoformat() if row and row.updated_at else None}
