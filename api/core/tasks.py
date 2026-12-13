"""Celery tasks for async integration syncs, scoring, and AI analysis."""
from __future__ import annotations

import asyncio
import json
import logging

from celery import Celery
from celery.schedules import crontab
from celery.signals import worker_process_init

from api.core.config import get_settings

settings = get_settings()

celery_app = Celery("open-ctem", broker=settings.redis_url, backend=settings.redis_url)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_expires=86400,
    worker_hijack_root_logger=False,
    beat_schedule={
        "check-pending-syncs": {
            "task": "api.core.tasks.check_pending_syncs",
            "schedule": 300.0,
        },
        "recalculate-all-risk-scores": {
            # Full pass daily (offline-days and enrichment drift); syncs rescore what they change
            "task": "api.core.tasks.recalculate_all_risk_scores",
            "schedule": crontab(hour=4, minute=15),   # a fixed time: a 24-hour timer restarts with every deploy
        },
        "enrich-threat-intel": {
            "task": "api.core.tasks.enrich_threat_intel",
            "schedule": 86400.0,
        },
        "hunt-watch": {
            "task": "api.core.tasks.hunt_watch",
            "schedule": crontab(minute=25),
        },
        # Every control check runs once a day so GRC evidence history has no gaps. A fixed 24-hour timer restarts
        # with the scheduler (each deploy), so instead: every 15 minutes, run the checks whose newest result is
        # missing or a day old. New checks run within 15 minutes of being added.
        "grc-checks": {
            "task": "api.core.tasks.run_due_grc_checks",
            "schedule": 900.0,
        },
        # The vulnerability dashboard's unfiltered view takes ~15s to build; keep it ready
        "warm-vuln-dashboard": {
            "task": "api.core.tasks.warm_vuln_dashboard",
            "schedule": 900.0,
        },
        # Admin > Utilization: a row a minute, rolled into hours
        # Stale AD counts for dashboard trends (today's row is overwritten, so hourly keeps it current)
        "record-snapshots": {
            "task": "api.core.tasks.record_snapshots",
            "schedule": crontab(minute=5),
        },
        "record-utilization": {
            "task": "api.core.tasks.record_utilization",
            "schedule": 60.0,
            "options": {"expires": 55},
        },
    },
)

log = logging.getLogger("open-ctem.tasks")


@worker_process_init.connect
def _init_worker(**kwargs):
    from api.core.db import init_db_worker
    init_db_worker()


@celery_app.task(name="api.core.tasks.check_pending_syncs")
def check_pending_syncs():
    asyncio.run(_check_pending_syncs())


async def _check_pending_syncs():
    from api.core.db import session_scope
    from api.integrations.base import run_due_syncs
    async with session_scope() as db:
        await run_due_syncs(db)


@celery_app.task(name="api.core.tasks.recalculate_all_risk_scores")
def recalculate_all_risk_scores():
    """The daily full pass (days offline move with time alone; the backstop for anything a change mark missed),
    through the same one-at-a-time gate as the post-sync runs."""
    post_sync_pipeline.run(None)


@celery_app.task(name="api.core.tasks.warm_vuln_dashboard", time_limit=600, soft_time_limit=540)
def warm_vuln_dashboard():
    asyncio.run(_warm_vuln_dashboard())


async def _warm_vuln_dashboard():
    from api.core.db import session_scope
    from api.core.vuln_dashboard import warm
    async with session_scope() as db:
        await warm(db, _refresh_vuln_view)   # the fleet's views, then each recent scoped viewer's own


@celery_app.task(name="api.core.tasks.refresh_vuln_view", ignore_result=True, time_limit=600, soft_time_limit=540)
def refresh_vuln_view(source, device_type, kind, viewer=None, code=None):
    """Rebuild one out-of-date Vulnerability Dashboard view (a viewer's own when they see only some devices)."""
    asyncio.run(_refresh_vuln_view(source, device_type, kind, viewer, code))


async def _refresh_vuln_view(source, device_type, kind, viewer, code=None):
    from sqlalchemy import select
    from sqlalchemy.orm import selectinload

    from api.auth.device_scope import access_key, device_scope
    from api.core.db import session_scope
    from api.core.vuln_dashboard import cached
    from api.models.user import User
    async with session_scope() as db:
        scope, access = None, ""
        if viewer:
            u = (await db.execute(select(User).options(selectinload(User.roles)).where(User.id == viewer))).scalar_one_or_none()
            if u is None:
                return
            scope, access = await device_scope(u, db), await access_key(u, db)   # the cache key follows their access
        await cached(db, "90d", source, device_type, fresh=True, scope=scope, viewer=viewer, kind=kind, code=code, access=access)


async def _recalculate_all():
    from api.core.db import session_scope
    from api.scoring.engine import recalculate_all
    async with session_scope() as db:
        await recalculate_all(db)


@celery_app.task(name="api.core.tasks.sync_integration")
def sync_integration(integration_id: str):
    asyncio.run(_sync_integration(integration_id))


async def _sync_integration(integration_id: str):
    from datetime import datetime, timezone

    from api.core.db import session_scope
    from api.core.tasks_reap import RUNNER
    from api.integrations.base import sync_by_id
    started = datetime.now(timezone.utc)
    async with session_scope() as db:
        ok = await sync_by_id(db, integration_id, RUNNER)
    if ok:
        # Score what this sync changed now, not on the next daily pass
        post_sync_pipeline.delay(started.isoformat())


@celery_app.task(name="api.core.tasks.enrich_threat_intel")
def enrich_threat_intel():
    asyncio.run(_enrich())


async def _enrich():
    from api.core.config import get_settings
    from api.core.db import session_scope
    from api.enrichment.kev_epss import enrich
    if not get_settings().threat_feeds_enabled:
        return None
    async with session_scope() as db:
        return await enrich(db)


@celery_app.task(name="api.core.tasks.post_sync_pipeline")
def post_sync_pipeline(since: str | None = None):
    """One at a time (api/core/pipeline_gate.py): a run asked for while another is going joins the next round."""
    from api.core import pipeline_gate as gate
    gate.run_gated(since, _pipeline, lambda delay=0: post_sync_pipeline.apply_async((gate.TAKE_UP,), countdown=delay))


def _pipeline(since: str | None) -> None:
    from api.core.device_kind import run_all as classify
    from api.core.pipeline_gate import recalculate_changed
    asyncio.run(_enrich())   # enrichment first so the scores see fresh KEV/EPSS data
    asyncio.run(classify())   # then device types: they change how reachable findings are
    asyncio.run(recalculate_changed(since) if since else _recalculate_all())
    from api.core.vuln_dashboard import forget_cached
    asyncio.run(forget_cached())   # the dashboards cache filtered views for 30 minutes: show what the sync brought
    warm_vuln_dashboard.delay()   # the tabs' main views, rebuilt now rather than by the next visitor
    asyncio.run(_push_exceptions(None))   # exceptions covering findings the sync just brought in
    asyncio.run(tasks_priority.run())   # the Priority Calculator's Code, Web apps and Cloud inputs


@celery_app.task(name="api.core.tasks.truncate_integration", ignore_result=True)
def truncate_integration(integration_id: str, actor: str):
    from api.core.integration_truncate import start
    if "error" not in asyncio.run(start(integration_id, actor)):
        post_sync_pipeline.delay(None)   # rescore and refresh what the truncate removed


@celery_app.task(name="api.core.tasks.rescore_devices", ignore_result=True)
def rescore_devices(device_ids: list[str]):
    """Rescore the devices an exception changed and refresh the affected counts once (they read every finding)."""
    asyncio.run(_rescore_devices(device_ids))


async def _rescore_devices(device_ids):
    from api.core.db import session_scope
    from api.core.vuln_dashboard import forget_cached
    from api.core.vuln_exceptions import rescore
    async with session_scope() as db:
        await rescore(db, list(device_ids)[:5000])
    await forget_cached()


@celery_app.task(name="api.core.tasks.push_exceptions_to_tools", ignore_result=True)
def push_exceptions_to_tools(exception_ids: list[str] | None = None):
    """Mirror CTEM's approved exceptions to the tools the findings came from (GitHub Code Review)."""
    asyncio.run(_push_exceptions(exception_ids))


async def _push_exceptions(exception_ids):
    from api.core.db import session_scope
    from api.integrations.gcr_writeback import push
    async with session_scope() as db:
        try:
            await push(db, exception_ids)
        except Exception:  # noqa: BLE001 -- retried after the next sync
            log.exception("exception write-back failed")


@celery_app.task(name="api.core.tasks.analyze_threat_alerts")
def analyze_threat_alerts(alert_ids: list[str], device_id: str | None = None) -> dict:
    """
    AI-assisted threat analysis. Only called when AI integration is configured.
    Batches alert data into a single LLM call to minimize token usage.
    Result is cached in Redis for 24h so identical queries don't re-run.
    """
    return asyncio.run(_ai_analyze(alert_ids, device_id))


async def _ai_analyze(alert_ids: list[str], device_id: str | None) -> dict:
    cfg = get_settings()
    cache_key = f"ai_analysis:{':'.join(sorted(alert_ids))}"
    # Check Redis cache first
    import redis
    r = redis.from_url(cfg.redis_url)
    cached = r.get(cache_key)
    if cached:
        return json.loads(cached)

    from api.core.db import session_scope
    from api.models.settings import AppSetting
    from sqlalchemy import select

    from api.core.threat_explain import alert_facts
    from api.hunt.ai import get_ai
    alert_data = []
    ai = None
    async with session_scope() as db:
        ai = await get_ai(db)   # whichever AI integration is enabled: Anthropic, Bedrock, OpenAI, custom
        if ai is None:
            return {"error": "AI integration not configured"}
        for aid in alert_ids[:50]:  # cap to avoid runaway tokens
            result = await db.execute(
                select(AppSetting).where(AppSetting.key == f"threat_alert_{aid}")
            )
            row = result.scalar_one_or_none()
            if row and row.value:
                try:
                    a = json.loads(row.value)
                    if isinstance(a, dict):   # an allow-list: the raw event, users and command lines never go
                        alert_data.append(alert_facts(a))
                except ValueError:
                    log.warning("skipping unreadable alert %s", aid)

    if not alert_data:
        return {"findings": [], "message": "No alert data found for given IDs"}

    prompt = _build_ai_prompt(alert_data, device_id)
    result = await _call_ai(ai, prompt)

    # Cache for 24h (not failures, so a retry after fixing the integration works)
    if "error" not in result:
        r.setex(cache_key, 86400, json.dumps(result))
    return result


@celery_app.task(name="api.core.tasks.hunt_investigate", bind=True, time_limit=600, soft_time_limit=540)
def hunt_investigate(self, question: str, time_range: str, sources: list[str] | None = None) -> dict:
    def progress(stage: str):
        self.update_state(state="PROGRESS", meta={"stage": stage})
    return asyncio.run(_hunt(question, time_range, progress, sources))


async def _hunt(question: str, time_range: str, progress, sources: list[str] | None = None) -> dict:
    from api.core.db import session_scope
    from api.hunt.engine import investigate
    async with session_scope() as db:
        return await investigate(db, question, time_range, progress, sources=sources)


@celery_app.task(name="api.core.tasks.hunt_watch", time_limit=900)
def hunt_watch() -> dict:
    return asyncio.run(_watch())


async def _watch() -> dict:
    from api.core.db import session_scope
    from api.hunt.watch import run_watch
    async with session_scope() as db:
        watch = await run_watch(db)
        return {"issues": len(watch["result"]["issues"])}


@celery_app.task(name="api.core.tasks.run_due_grc_checks", time_limit=1800, ignore_result=True)
def run_due_grc_checks() -> dict:
    return asyncio.run(_due_grc_checks())


async def _due_grc_checks() -> dict:
    import redis.asyncio as aioredis

    from api.core.config import get_settings
    from api.core.db import session_scope
    from api.grc.evidence import due_checks, record
    r = aioredis.from_url(get_settings().redis_url)
    mine = False
    try:
        mine = bool(await r.set("grc_checks_running", "1", nx=True, ex=1800))   # one run at a time
        if not mine:
            return {}
        out = {}
        async with session_scope() as db:
            from api.grc.checks import evaluate
            from api.rules.custom import all_checks
            checks = await all_checks(db)
            for t in await due_checks(db):
                try:
                    body, _ = await evaluate(db, checks[t], {})
                    await record(db, body)
                    await db.commit()
                    out[t] = body["result"]
                except Exception:  # noqa: BLE001 -- one broken check doesn't stop the others
                    log.exception("control check %s failed", t)
                    await db.rollback()
            from datetime import datetime, timedelta, timezone

            from sqlalchemy import delete

            from api.grc.evidence import RETENTION_DAYS
            from api.models.grc import GrcCheckResult
            await db.execute(delete(GrcCheckResult).where(
                GrcCheckResult.measured_at < datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)))
            await db.commit()
        if out:
            log.info("control checks run: %s", out)
        return out
    finally:
        if mine:   # only our own lock
            await r.delete("grc_checks_running")
        await r.aclose()


@celery_app.task(name="api.core.tasks.run_grc_checks", time_limit=1800)
def run_grc_checks() -> dict:
    return asyncio.run(_grc_checks())


async def _grc_checks() -> dict:
    from api.core.db import session_scope
    from api.grc.evidence import run_all
    async with session_scope() as db:
        return await run_all(db)


@celery_app.task(name="api.core.tasks.hunt_profile", time_limit=300)
def hunt_profile(kind: str, value: str, time_range: str, around: dict | None = None) -> dict:
    return asyncio.run(_profile(kind, value, time_range, around))


async def _profile(kind: str, value: str, time_range: str, around: dict | None) -> dict:
    from api.core.db import session_scope
    from api.hunt import profile
    from api.hunt.ai import get_ai
    from api.hunt.engine import _enabled
    from api.hunt.schema import load_schema
    from api.hunt.spl_guard import TIME_RANGES
    from api.integrations.base import get_connector
    async with session_scope() as db:
        cfg = (await _enabled(db, ["splunk"], live=True) or [None])[0]
        splunk = get_connector("splunk", cfg.config) if cfg else None
        prof = await profile.build(db, kind, value, TIME_RANGES.get(time_range, "-7d"), around,
                                   splunk, await load_schema(db), await get_ai(db))
        return {"mode": "profile", "profile": prof}


@celery_app.task(name="api.core.tasks.hunt_run_search", time_limit=180)
def hunt_run_search(spl: str, time_range: str) -> dict:
    return asyncio.run(_run_one(spl, time_range))


async def _run_one(spl: str, time_range: str) -> dict:
    from api.core.db import session_scope
    from api.hunt.engine import _enabled, _run
    from api.hunt.results import for_ui
    from api.hunt.spl_guard import TIME_RANGES, vet_spl
    from api.integrations.base import get_connector
    async with session_scope() as db:
        cfg = (await _enabled(db, ["splunk"], live=True) or [None])[0]
        if cfg is None:
            return {"mode": "search", "lookups": [], "notes": ["Splunk is not connected."]}
        lk = {"source": "splunk", "title": "Your search", "why": "", "spl": vet_spl(spl)}
        rows = await _run(db, get_connector("splunk", cfg.config), [lk], TIME_RANGES.get(time_range, "-7d"))
        return {"mode": "search", "lookups": for_ui(rows), "notes": []}


def _build_ai_prompt(alerts: list[dict], device_id: str | None) -> str:
    from api.core.untrusted import NOTE, fence   # alert text is attacker-influenced: fenced as data
    summary = json.dumps(alerts, indent=2)[:8000]  # hard cap on input
    return (
        "You are a threat analyst reviewing security alerts. "
        "Analyze the following alerts and identify: "
        "1. Likely attack techniques (MITRE ATT&CK), "
        "2. Whether these suggest an active compromise, 3. Recommended immediate actions. "
        f"Be concise. Flag critical findings first. {NOTE}\n\n"
        f"Alerts:\n{fence(summary)}"
    )


async def _call_ai(ai, prompt: str) -> dict:
    """One analysis call through the shared connector (rate limit, monthly budget, metering)."""
    from api.core import ai_usage
    try:
        text = await ai.complete(prompt, max_tokens=1024, timeout=60.0, retries=2, purpose="threat_analysis")
    except ai_usage.AIBudgetExceeded as exc:
        return {"error": str(exc)}
    except Exception as exc:  # noqa: BLE001 -- logged; the caller only sees a generic reason
        log.warning("threat analysis AI call failed: %s", type(exc).__name__)
        return {"error": "The AI provider could not complete the analysis"}
    return {"analysis": text, "model": ai.config.get("model") or None}


@celery_app.task(name="api.core.tasks.push_siem_context")
def push_siem_context(integration_id: str, payload: dict):
    asyncio.run(_push_siem(integration_id, payload))


async def _push_siem(integration_id: str, payload: dict):
    from api.core.db import session_scope
    from api.models.integration import IntegrationConfig
    from sqlalchemy import select
    import uuid as _uuid

    async with session_scope() as db:
        result = await db.execute(
            select(IntegrationConfig).where(IntegrationConfig.id == str(integration_id))
        )
        cfg = result.scalar_one_or_none()
        if not cfg or not cfg.config:
            return
        endpoint = (cfg.config or {}).get("webhook_url")
        if not endpoint:
            return
        from api.core.ssrf import safe_client
        async with safe_client() as client:
            await client.post(endpoint, json=payload, timeout=15.0)


@celery_app.task(name="api.core.tasks.record_utilization", ignore_result=True)
def record_utilization():
    asyncio.run(_record_utilization())


async def _record_utilization():
    from api.core.db import session_scope
    from api.core.utilization import record
    async with session_scope() as db:
        await record(db)


@celery_app.task(name="api.core.tasks.record_snapshots", ignore_result=True)
def record_snapshots():
    asyncio.run(_record_snapshots())


async def _record_snapshots():
    from api.core.db import session_scope
    from api.dashboards import snapshots
    from api.dashboards.m_directory import record_snapshots as rec
    async with session_scope() as db:
        from api.core import device_mac, device_ou, finding_domain
        await device_ou.backfill(db)   # OU keys for devices synced before they existed
        await device_mac.backfill(db)  # MACs stored in a feed's own spelling before 1.33.5
        await finding_domain.fill(db)  # Infrastructure / Code / Web app types on rows written before they existed
        await rec(db)
        await snapshots.record(db)
        from api.core.software_ingest import prune
        await prune(db)      # installs no source has reported for 30 days
        from api.maintenance.renormalize_software import if_rules_changed
        await if_rules_changed(db)   # once after the software name rules change
from api.core import self_heal, tasks_assets, tasks_db, tasks_expected, tasks_feed, tasks_history, tasks_ip, tasks_location, tasks_merge, tasks_notables, tasks_reap, tasks_triage, tasks_sla, tasks_ssvc, tasks_surface, tasks_priority, tasks_workers, tasks_hunt  # noqa: E402,F401 -- registers their jobs (tasks_hunt last: it extends tasks_workers' routes)
