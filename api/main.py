"""open-ctem application entry point."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import HTTPException
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from api.core.config import get_settings
from api.core.db import close_db, init_db
from api.core.security import OriginCheckMiddleware, RateLimitMiddleware, SecurityHeadersMiddleware


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    _validate_config(settings)
    await init_db()
    from api.core import db_indexes
    from api.core.db import _engine, _session_factory
    from api.models.base import Base
    db_indexes.start(_engine, Base.metadata)   # big-table indexes, built in the background
    from api.core.seed import run_seed
    async with _session_factory() as db:
        await run_seed(db, settings)
    yield
    await close_db()


_OIDC_ENV = ("oidc_issuer", "oidc_client_id", "oidc_client_secret", "oidc_redirect_uri")


def _validate_config(settings) -> None:
    """Fail loud at startup on a half-set OIDC environment; with none set, SSO comes from the Single sign-on page."""
    if settings.auth_mode not in ("oidc_only", "both"):
        return
    given = [k for k in _OIDC_ENV if str(getattr(settings, k) or "").strip()]
    if given and len(given) < len(_OIDC_ENV):
        missing = [k for k in _OIDC_ENV if k not in given]
        raise RuntimeError(f"OIDC mode requires: {', '.join(missing)}")
    if not given:
        import logging
        log = logging.getLogger("open-ctem")
        if settings.auth_mode == "oidc_only":
            log.warning("AUTH_MODE=oidc_only with no OIDC_* settings: nobody can sign in until SSO is saved and turned on "
                        "in Settings > Single sign-on (AUTH_MODE=local_only is the break-glass)")
        else:
            log.info("AUTH_MODE=both: SSO comes from Settings > Single sign-on; password sign-in stays on until it is set up")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="open-ctem",
        version=settings.app_version,
        # No public API map in production
        # Docs are served by api.routes.api_docs to signed-in admins only
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    # ── Middleware (order matters -- outermost wraps everything) ──────────────
    app.add_middleware(OriginCheckMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RateLimitMiddleware, redis_url=settings.redis_url)
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.secret_key,
        session_cookie="__Host-ctem_session",
        https_only=not settings.debug,
        same_site="lax",
        max_age=settings.access_token_expire_minutes * 60,
    )
    # Outermost: every layer below (rate limits, token IP allow-lists, sessions) sees the real client address
    from api.core.trusted_proxy import TrustedProxyMiddleware
    app.add_middleware(TrustedProxyMiddleware, host=settings.trusted_proxy_host)

    # ── Routers ───────────────────────────────────────────────────────────────
    from api.routes.auth import router as auth_router
    from api.routes.auth_profile import router as auth_profile_router
    from api.routes.auth_first_password import router as first_password_router
    from api.routes.admin_repair import router as admin_repair_router
    from api.routes.risk_model import router as risk_model_router
    from api.routes.cloud_accounts import router as cloud_accounts_router
    from api.routes.trusted_networks import router as trusted_networks_router
    from api.routes.authorized_scanners import router as authorized_scanners_router
    from api.routes.software_info import router as software_info_router
    from api.routes.idv import router as idv_router
    from api.routes.idv_review import router as idv_review_router
    from api.routes.idv_desk import router as idv_desk_router
    from api.routes.sms_test import router as sms_test_router
    from api.routes.desk_embed import router as desk_embed_router
    from api.routes.desk_admin import router as desk_admin_router
    from api.routes.admin_roles import router as admin_roles_router
    from api.routes.persona_templates import router as persona_templates_router
    from api.routes.ip_history import router as ip_history_router
    from api.routes.admin import router as admin_router
    from api.routes.user_access import router as user_access_router
    from api.routes.api_docs import router as api_docs_router
    from api.routes.device_assign import router as device_assign_router
    from api.routes.assets import router as assets_router
    from api.routes.assets_admin import router as assets_admin_router
    from api.routes.assets_import import router as assets_import_router
    from api.routes.assets_edit import router as assets_edit_router
    from api.routes.devices import router as devices_router
    from api.routes.device_trend import router as device_trend_router
    from api.routes.integrations import router as integrations_router
    from api.routes.cmdb import router as cmdb_router
    from api.routes.vulns import router as vulns_router
    from api.routes.vuln_reports import router as vuln_reports_router
    from api.routes.rfi_links import router as rfi_links_router
    from api.routes.rfi_public import router as rfi_public_router
    from api.routes.exception_requests import router as exception_requests_router
    from api.routes.threat import router as threat_router
    from api.routes.grc import router as grc_router
    from api.routes.tokens import router as tokens_router
    from api.routes.hunt import router as hunt_router
    from api.routes.tickets import router as tickets_router
    from api.routes.ticket_assist import router as ticket_assist_router
    from api.routes.ai_usage import router as ai_usage_router
    from api.routes.admin_export import router as admin_export_router
    from api.routes.identity import router as identity_router
    from api.routes.identity_people import router as identity_people_router
    from api.routes.posture_exceptions import router as posture_exceptions_router
    from api.routes.posture_requests import router as posture_requests_router
    from api.routes.attack_paths import router as attack_paths_router
    from api.routes.grc_exceptions import router as grc_exceptions_router
    from api.routes.vuln_exceptions import proof_router as finding_proof_router
    from api.routes.vuln_exceptions import router as vuln_exceptions_router
    from api.routes.exception_rules import router as exception_rules_router
    from api.routes.vuln_dashboard import router as vuln_dashboard_router
    from api.routes.sla_report import router as sla_report_router
    from api.routes.sla_report_ppt import router as sla_report_ppt_router
    from api.routes.report_templates import router as report_templates_router
    from api.routes.fixes import router as fixes_router
    from api.routes.software import router as software_router
    from api.routes.software_exceptions import router as software_exc_router
    from api.routes.integration_truncate import router as truncate_router
    from api.routes.integration_pause import router as sync_pause_router
    from api.routes.integration_spotlight import router as spotlight_router
    from api.routes.ai_inventory import router as ai_inventory_router
    from api.routes.device_edr import router as device_edr_router
    from api.routes.device_context import router as device_context_router
    from api.routes.device_identity import router as device_identity_router
    from api.routes.device_tanium import router as device_tanium_router
    from api.routes.hardening import device_router as device_hardening_router, router as hardening_router
    from api.routes.device_location import router as device_location_router
    from api.routes.device_zscaler import router as device_zscaler_router
    from api.routes.locations import router as locations_router
    from api.routes.retention_settings import router as retention_router
    from api.routes.device_types import router as device_types_router
    from api.routes.me_hidden import router as me_hidden_router
    from api.routes.threat_rules import router as threat_rules_router
    from api.routes.threat_actions import router as threat_actions_router
    from api.routes.alert_allow import router as alert_allow_router
    from api.routes.alert_suppress import router as alert_suppress_router
    from api.routes.alert_investigate import router as alert_investigate_router
    from api.routes.hunt_watch import router as hunt_watch_router
    from api.routes.hunt_suppress import router as hunt_suppress_router
    from api.routes.incidents import router as incidents_router
    from api.routes.hunt_case import router as hunt_case_router
    from api.routes.impersonate import router as impersonate_router
    from api.routes.hunt_data import router as hunt_data_router
    from api.routes.email_test import router as email_test_router
    from api.routes.sla_settings import router as sla_router
    from api.routes.dashboards import fav_router as favorites_router
    from api.routes.dashboards import router as dashboards_router
    from api.routes.tag_roles import router as tag_roles_router
    from api.routes.utilization import router as utilization_router
    from api.routes.cloud import router as cloud_router
    from api.routes.attack_surface import router as attack_surface_router
    from api.routes.attack_surface_sites import router as attack_surface_sites_router
    from api.routes.dashboards_ai import router as dashboards_ai_router
    from api.routes.tags import router as tags_router
    from api.routes.collector_agent import router as collector_agent_router
    from api.routes.collectors_admin import router as collectors_admin_router
    from api.routes.grc_checks import router as grc_checks_router
    from api.routes.grc_data import router as grc_data_router
    from api.routes.grc_tests import router as grc_tests_router
    from api.routes.grc_assess import router as grc_assess_router
    from api.routes.grc_risk_edit import router as grc_risk_edit_router
    from api.routes.curated_rules import router as curated_rules_router
    from api.routes.grc_service_token import router as grc_service_token_router
    from api.routes.directory_users import router as directory_users_router
    from api.routes.admin_sso import router as admin_sso_router
    from api.routes.admin_maintenance import router as maintenance_router
    from api.routes.admin_maintenance_restore import router as maintenance_restore_router

    app.include_router(auth_router)
    app.include_router(auth_profile_router)
    app.include_router(first_password_router)
    app.include_router(admin_repair_router)
    app.include_router(risk_model_router)
    app.include_router(cloud_accounts_router)
    app.include_router(trusted_networks_router)
    app.include_router(authorized_scanners_router)
    app.include_router(software_info_router)
    app.include_router(idv_router)
    app.include_router(idv_review_router)
    app.include_router(idv_desk_router)
    app.include_router(sms_test_router)
    app.include_router(desk_admin_router)
    app.include_router(admin_roles_router)
    app.include_router(persona_templates_router)
    app.include_router(ip_history_router)
    app.include_router(desk_embed_router)
    app.include_router(user_access_router)   # before admin's /users/{id} routes
    app.include_router(admin_router)
    app.include_router(api_docs_router)
    app.include_router(assets_import_router)   # /import/... before assets' /{device_id}/...
    app.include_router(assets_admin_router)
    app.include_router(assets_router)
    app.include_router(assets_edit_router)   # after it: /{device_id} must not shadow /summary
    app.include_router(device_assign_router)  # before devices so /assignable-users never hits /{device_id}
    app.include_router(devices_router)
    app.include_router(device_trend_router)
    app.include_router(sync_pause_router)   # before /{integration_id}, which would take "/sync-pause" as an id
    app.include_router(spotlight_router)
    app.include_router(ai_inventory_router)
    app.include_router(integrations_router)
    app.include_router(cmdb_router)
    from api.routes.vuln_type_filters import router as vuln_type_filters_router
    app.include_router(vuln_type_filters_router)   # before vulns_router: its /{vuln_id} would take /filters
    app.include_router(vulns_router)
    app.include_router(vuln_reports_router)
    app.include_router(rfi_links_router)
    app.include_router(rfi_public_router)
    app.include_router(exception_requests_router)
    app.include_router(threat_router)
    app.include_router(grc_router)
    app.include_router(tokens_router)
    app.include_router(hunt_router)
    app.include_router(ai_usage_router)
    app.include_router(admin_export_router)
    app.include_router(ticket_assist_router)  # before tickets so /ticket-options never hits a {finding_id} route
    app.include_router(tickets_router)
    app.include_router(identity_router)
    app.include_router(identity_people_router)
    app.include_router(posture_exceptions_router)
    app.include_router(posture_requests_router)
    app.include_router(attack_paths_router)
    app.include_router(grc_exceptions_router)
    app.include_router(tags_router)
    app.include_router(collector_agent_router)
    app.include_router(collectors_admin_router)
    app.include_router(grc_checks_router)
    app.include_router(grc_data_router)
    app.include_router(grc_tests_router)
    app.include_router(grc_assess_router)
    app.include_router(grc_risk_edit_router)
    app.include_router(curated_rules_router)
    app.include_router(exception_rules_router)   # before /{exc_id} routes
    app.include_router(vuln_exceptions_router)
    app.include_router(vuln_dashboard_router)
    app.include_router(sla_report_router)
    app.include_router(sla_report_ppt_router)
    app.include_router(report_templates_router)
    app.include_router(fixes_router)
    app.include_router(software_exc_router)
    app.include_router(truncate_router)
    app.include_router(device_edr_router)
    app.include_router(device_context_router)
    app.include_router(device_identity_router)
    app.include_router(device_tanium_router)
    app.include_router(device_hardening_router)
    app.include_router(hardening_router)
    app.include_router(device_location_router)
    app.include_router(device_zscaler_router)
    app.include_router(locations_router)
    app.include_router(retention_router)
    app.include_router(device_types_router)
    app.include_router(me_hidden_router)
    app.include_router(threat_rules_router)
    app.include_router(threat_actions_router)
    app.include_router(alert_allow_router)
    app.include_router(alert_suppress_router)
    app.include_router(alert_investigate_router)
    app.include_router(hunt_watch_router)
    app.include_router(hunt_suppress_router)
    app.include_router(incidents_router)
    app.include_router(hunt_case_router)
    app.include_router(impersonate_router)
    app.include_router(hunt_data_router)
    app.include_router(email_test_router)
    app.include_router(software_router)
    app.include_router(sla_router)
    app.include_router(dashboards_ai_router)
    app.include_router(dashboards_router)
    app.include_router(tag_roles_router)
    app.include_router(utilization_router)
    app.include_router(cloud_router)
    app.include_router(attack_surface_sites_router)   # before /attack-surface's own routes
    app.include_router(attack_surface_router)
    app.include_router(favorites_router)
    app.include_router(finding_proof_router)
    app.include_router(grc_service_token_router)
    app.include_router(directory_users_router)
    from api.routes.tools import router as tools_router
    app.include_router(tools_router)
    app.include_router(admin_sso_router)
    app.include_router(maintenance_router)
    app.include_router(maintenance_restore_router)

    # ── Web UI (must come after API routes) ───────────────────────────────────
    app.mount("/static", StaticFiles(directory="api/web/static"), name="static")
    _register_web_routes(app)

    # ── Health ────────────────────────────────────────────────────────────────
    @app.get("/health", include_in_schema=False)
    @app.get("/healthz", include_in_schema=False)
    async def health():
        return {"status": "ok"}   # no version to the unauthenticated world; signed-in pages and the shipper info have it

    # ── 401: redirect browsers to login, return JSON for API clients ─────────
    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        if exc.status_code == 401:
            accept = request.headers.get("accept", "")
            if "text/html" in accept:
                # Remember the page (e.g. a link from an email) so sign-in lands there
                from api.auth.return_to import login_url_for
                target = login_url_for(request.url.path, request.url.query) if request.method == "GET" else "/login"
                return RedirectResponse(url=target, status_code=302)
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)

    # ── Generic error handler -- never leak internals ─────────────────────────
    @app.exception_handler(Exception)
    async def generic_handler(request: Request, exc: Exception):
        import uuid, logging
        req_id = str(uuid.uuid4())
        logging.getLogger("open-ctem").error("Unhandled error [%s]: %s", req_id, exc, exc_info=True)
        return JSONResponse({"error": "An unexpected error occurred", "request_id": req_id}, status_code=500)

    return app


async def _get_branding(db) -> dict:
    """Fetch branding settings from AppSetting table."""
    from sqlalchemy import select
    from api.models.settings import AppSetting
    result = await db.execute(select(AppSetting).where(AppSetting.key.like("brand.%")))
    return {s.key.removeprefix("brand."): s.value for s in result.scalars()}


def _register_web_routes(app: FastAPI) -> None:
    from fastapi.responses import HTMLResponse
    from fastapi.templating import Jinja2Templates
    from fastapi import Depends
    from api.auth.middleware import get_current_user
    from api.core.page_access import can_access_page
    from api.core.db import get_session

    templates = Jinja2Templates(directory="api/web/templates")

    from api.web.assets import install as _install_assets

    _install_assets(templates)

    # The sidebar shows only the pages this person can open (the same rules that 404 the page itself)
    def _can_see(user, slug: str) -> bool:
        return bool(user) and can_access_page(slug, user)
    templates.env.globals["can_see"] = _can_see
    templates.env.globals["can_see_any"] = lambda user, slugs: any(_can_see(user, s) for s in slugs)

    from api.core.branding_image import icon_bytes, icon_version

    @app.get("/brand/favicon", include_in_schema=False)
    async def brand_favicon(db=Depends(get_session)):
        """The organization's favicon (Admin > Branding). Public, like the sign-in page that shows it; only the
        checked PNG or ICO bytes are ever served, as that type, never sniffed."""
        from fastapi import HTTPException
        from fastapi.responses import Response
        got = icon_bytes((await _get_branding(db)).get("favicon_url"))
        if got is None:
            raise HTTPException(404)
        return Response(got[0], media_type=got[1], headers={"X-Content-Type-Options": "nosniff",
                                                            "Cache-Control": "public, max-age=86400"})

    from api.web import pwa
    pwa.install(app, _get_branding)

    def _render(template: str, slug: str):
        """Return a route handler with tag-aware page access control."""
        async def handler(request: Request, current_user=Depends(get_current_user), db=Depends(get_session)):
            if not can_access_page(slug, current_user):
                from fastapi import HTTPException
                raise HTTPException(status_code=404)
            from api.core.idv_send import approval_enabled
            idv_page = await approval_enabled(db)   # Persona's "Enable IDV approval": the IDV page and its sidebar link
            if slug == "/idv" and not idv_page:
                from fastapi import HTTPException
                raise HTTPException(status_code=404)
            branding = await _get_branding(db)
            ctx = {
                "request": request,
                "user": current_user,
                "app_title": branding.get("title", "open-ctem"),
                "accent_color": branding.get("accent_color", "#f5a623"),
                "logo_url": branding.get("logo_url"),
                "org_name": branding.get("org_name"),
                "favicon_v": icon_version(branding.get("favicon_url")),
                "impersonator": getattr(request.state, "impersonator", None),
                "impersonating_until": getattr(request.state, "impersonating_until", None),
                "idv_page": idv_page,
            }
            return templates.TemplateResponse(request, template, ctx)
        return handler

    from fastapi.responses import PlainTextResponse

    # Public on purpose: crawlers read it before anything else. Everything is disallowed.
    _AI_BOTS = ("GPTBot", "ChatGPT-User", "OAI-SearchBot", "ClaudeBot", "Claude-User", "Claude-SearchBot",
                "anthropic-ai", "Google-Extended", "GoogleOther", "CCBot", "PerplexityBot", "Perplexity-User",
                "Bytespider", "Applebot-Extended", "Meta-ExternalAgent", "Meta-ExternalFetcher", "Amazonbot",
                "cohere-ai", "cohere-training-data-crawler", "Diffbot", "ImagesiftBot", "YouBot", "MistralAI-User")
    _ROBOTS_TXT = "".join(f"User-agent: {b}\nDisallow: /\n\n" for b in _AI_BOTS) + "User-agent: *\nDisallow: /\n"
    app.get("/robots.txt", response_class=PlainTextResponse, include_in_schema=False)(lambda: _ROBOTS_TXT)

    # ── Operations ────────────────────────────────────────────────────────────
    app.get("/", response_class=HTMLResponse, include_in_schema=False)(_render("pages/dashboard.html", "/"))
    app.get("/devices", response_class=HTMLResponse, include_in_schema=False)(_render("pages/devices.html", "/devices"))
    # Detail pages share their list page's access rule; the API re-checks the object itself
    app.get("/devices/{device_id}", response_class=HTMLResponse, include_in_schema=False)(_render("pages/device_detail.html", "/devices"))
    app.get("/users", response_class=HTMLResponse, include_in_schema=False)(_render("pages/users.html", "/users"))
    app.get("/vulns", response_class=HTMLResponse, include_in_schema=False)(_render("pages/vulns.html", "/vulns"))
    # before /vulns/{vuln_id}, which would otherwise take "dashboard" as an id
    app.get("/vulns/dashboard", response_class=HTMLResponse, include_in_schema=False)(_render("pages/vuln_dashboard.html", "/vulns"))
    app.get("/vulns/sla", response_class=HTMLResponse, include_in_schema=False)(_render("pages/sla_report.html", "/vulns"))
    # the PowerPoint template designer: admins only, like the rest of Admin
    app.get("/vulns/sla/templates", response_class=HTMLResponse, include_in_schema=False)(_render("pages/report_templates.html", "/admin"))
    app.get("/vulns/fixes", response_class=HTMLResponse, include_in_schema=False)(_render("pages/fixes.html", "/vulns"))
    # 1.53.2's RFIs page moved into Exceptions/RFI (Incomplete)
    app.get("/vulns/rfis", include_in_schema=False)(lambda: RedirectResponse("/exceptions?tab=incomplete", status_code=307))
    app.get("/software", response_class=HTMLResponse, include_in_schema=False)(_render("pages/software.html", "/software"))
    app.get("/hardening", response_class=HTMLResponse, include_in_schema=False)(_render("pages/hardening.html", "/hardening"))
    app.get("/vulns/{vuln_id}", response_class=HTMLResponse, include_in_schema=False)(_render("pages/vuln_detail.html", "/vulns"))
    app.get("/exceptions", response_class=HTMLResponse, include_in_schema=False)(_render("pages/exceptions.html", "/exceptions"))
    app.get("/idv", response_class=HTMLResponse, include_in_schema=False)(_render("pages/idv.html", "/idv"))

    app.get("/dashboards", response_class=HTMLResponse, include_in_schema=False)(_render("pages/dashboards.html", "/dashboards"))
    app.get("/dashboards/{dash_id}", response_class=HTMLResponse, include_in_schema=False)(_render("pages/dashboard_view.html", "/dashboards"))

    # ── Analysis ──────────────────────────────────────────────────────────────
    app.get("/threat", response_class=HTMLResponse, include_in_schema=False)(_render("pages/threat.html", "/threat"))
    app.get("/threat/alert", response_class=HTMLResponse, include_in_schema=False)(_render("pages/threat_alert.html", "/threat"))
    app.get("/threat/alert/map", response_class=HTMLResponse, include_in_schema=False)(_render("pages/threat_alert_map.html", "/threat"))
    app.get("/threat/alert-rules", response_class=HTMLResponse, include_in_schema=False)(_render("pages/threat_alert_rules.html", "/threat"))
    app.get("/threat/incidents", response_class=HTMLResponse, include_in_schema=False)(_render("pages/threat_incidents.html", "/threat/incidents"))
    app.get("/threat/incidents/{inc_id}", response_class=HTMLResponse, include_in_schema=False)(_render("pages/threat_incidents.html", "/threat/incidents"))
    app.get("/identity", response_class=HTMLResponse, include_in_schema=False)(_render("pages/identity.html", "/identity"))
    app.get("/identity/person", response_class=HTMLResponse, include_in_schema=False)(_render("pages/identity_person.html", "/identity"))
    app.get("/ai", response_class=HTMLResponse, include_in_schema=False)(_render("pages/ai.html", "/ai"))
    app.get("/hunt", response_class=HTMLResponse, include_in_schema=False)(_render("pages/hunt.html", "/hunt"))
    app.get("/hunt/ip-history", response_class=HTMLResponse, include_in_schema=False)(_render("pages/ip_history.html", "/hunt"))
    app.get("/hunt/telemetry", response_class=HTMLResponse, include_in_schema=False)(_render("pages/hunt_telemetry.html", "/hunt/telemetry"))
    app.get("/attack-paths", response_class=HTMLResponse, include_in_schema=False)(_render("pages/attack_paths.html", "/attack-paths"))
    app.get("/assets", response_class=HTMLResponse, include_in_schema=False)(_render("pages/assets.html", "/assets"))
    app.get("/sites", response_class=HTMLResponse, include_in_schema=False)(_render("pages/sites.html", "/sites"))
    app.get("/grc", response_class=HTMLResponse, include_in_schema=False)(_render("pages/grc.html", "/grc"))
    app.get("/grc/checks/{check_type}", response_class=HTMLResponse, include_in_schema=False)(_render("pages/grc_check.html", "/grc"))
    app.get("/grc/assessments/{assessment_id}", response_class=HTMLResponse, include_in_schema=False)(_render("pages/grc_assessment.html", "/grc"))
    app.get("/cmdb", response_class=HTMLResponse, include_in_schema=False)(_render("pages/cmdb.html", "/cmdb"))
    app.get("/cloud", response_class=HTMLResponse, include_in_schema=False)(_render("pages/cloud.html", "/cloud"))
    app.get("/attack-surface", response_class=HTMLResponse, include_in_schema=False)(_render("pages/attack_surface.html", "/attack-surface"))

    # ── Tools ─────────────────────────────────────────────────────────────────
    app.get("/tools", include_in_schema=False)(lambda: RedirectResponse("/tools/priority-calculator", status_code=307))
    app.get("/tools/priority-calculator", response_class=HTMLResponse, include_in_schema=False)(_render("pages/priority_calculator.html", "/tools"))

    # ── Settings ──────────────────────────────────────────────────────────────
    app.get("/settings/integrations", response_class=HTMLResponse, include_in_schema=False)(_render("pages/integrations.html", "/settings/integrations"))
    app.get("/settings/sso", response_class=HTMLResponse, include_in_schema=False)(_render("pages/sso.html", "/settings/sso"))
    app.get("/settings/shippers", response_class=HTMLResponse, include_in_schema=False)(_render("pages/shippers.html", "/settings/shippers"))
    app.get("/settings/device-types", response_class=HTMLResponse, include_in_schema=False)(_render("pages/device_types.html", "/settings/device-types"))
    app.get("/settings/tokens", response_class=HTMLResponse, include_in_schema=False)(_render("pages/tokens.html", "/settings/tokens"))

    # ── Admin ─────────────────────────────────────────────────────────────────
    app.get("/admin", response_class=HTMLResponse, include_in_schema=False)(_render("pages/admin.html", "/admin"))
    app.get("/admin/maintenance", response_class=HTMLResponse, include_in_schema=False)(_render("pages/maintenance.html", "/admin"))
    app.get("/admin/retention", response_class=HTMLResponse, include_in_schema=False)(_render("pages/retention.html", "/admin"))
    app.get("/admin/threat-rules", response_class=HTMLResponse, include_in_schema=False)(_render("pages/threat_rules.html", "/admin"))

    # ── Profile ───────────────────────────────────────────────────────────────
    app.get("/profile", response_class=HTMLResponse, include_in_schema=False)(_render("pages/profile.html", "/"))


app = create_app()
