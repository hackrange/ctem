"""Every AI agent, app, browser extension and installed AI tool in one inventory (the AI page, api/routes/ai_inventory.py),
from what CTEM already holds:

  agents      AI agents people built (Grip: custom Copilot agents and the like), with their owner, whether they're
              shared or reach the internet, and Grip's review state
  apps        AI apps people use (Grip and FairTPRM shadow AI), with users and whether they're sanctioned
  extensions  AI browser extensions (Grip)
  software    AI software installed on assets (the software inventory: InsightVM, Tanium, CrowdStrike Discover)
  running     AI agents seen running on endpoints (Tanium's Running Processes, when the integration's pull is on)

The concerns that make an agent worth a look (concerns()) are shared with the AI agents control check."""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

AGENT_SOURCE = "grip_ai_agent"
APP_SOURCES = ("grip", "fairtprm")
EXT_SOURCE = "grip_extension"
SANCTIONED = ("sanctioned", "approved")
UNSANCTIONED = ("unsanctioned", "blocked", "denied", "rejected")
MAX_ROWS = 2000


def state(rec) -> str:
    """sanctioned | unsanctioned | unreviewed, from Grip's review state (or the sanctioned flag)."""
    s = str((rec.data_access_scopes or {}).get("sanction_state") or "").lower() if isinstance(rec.data_access_scopes, dict) else ""
    if rec.is_sanctioned or s in SANCTIONED:
        return "sanctioned"
    return "unsanctioned" if s in UNSANCTIONED else "unreviewed"


PERSONAL = ("", "personal", "private", "none", "owner", "only me", "self")
_SHARING_KEYS = ("sharedWith", "shared_with", "sharingLevel", "scope", "visibility", "audience", "level", "type")


def sharing_label(v, _depth: int = 0) -> str | None:
    """Grip sends sharingAttributes as an object (e.g. {"sharedWith": "organization"}); rows synced before 1.33.5
    kept it as-is. One short word either way, or None when there's nothing to say."""
    if _depth > 2:   # vendor data: never follow it down forever
        return None
    if isinstance(v, dict):
        for k in _SHARING_KEYS:
            if isinstance(v.get(k), (str, int, float)) and str(v[k]).strip():
                return sharing_label(v[k], _depth + 1)
        for k in ("isShared", "is_shared", "shared", "isPublic", "is_public", "public"):
            if isinstance(v.get(k), bool):
                return ("public" if "ublic" in k else "shared") if v[k] else "personal"
        return None
    if isinstance(v, list):
        parts = [p for p in (sharing_label(x, _depth + 1) for x in v[:5]) if p]
        return ", ".join(dict.fromkeys(parts))[:60] or None
    if isinstance(v, bool):
        return "shared" if v else "personal"
    t = " ".join(str(v or "").split())[:40]
    return t.lower() or None


def is_shared(v) -> bool:
    return (sharing_label(v) or "") not in PERSONAL


def concerns(rec) -> list[str]:
    """What spreads an agent's risk beyond one person who answers for it."""
    d = rec.data_access_scopes if isinstance(rec.data_access_scopes, dict) else {}
    out = []
    if state(rec) == "unsanctioned":
        out.append("marked unsanctioned")
    if is_shared(d.get("sharing")):
        out.append("shared with others")
    if d.get("is_connected_to_internet"):
        out.append("connected to the internet")
    if not d.get("owner_email_hash"):
        out.append("no owner")
    return out


def _when(v):
    return v.isoformat() if v else None


async def agents(db: AsyncSession) -> list[dict]:
    from api.models.identity import IdentityRiskScore, SaasAppRecord
    rows = (await db.execute(select(SaasAppRecord).where(SaasAppRecord.source == AGENT_SOURCE)
                             .order_by(SaasAppRecord.app_name).limit(MAX_ROWS))).scalars().all()
    owners = {(r.data_access_scopes or {}).get("owner_email_hash") for r in rows if isinstance(r.data_access_scopes, dict)} - {None}
    ids = dict((await db.execute(select(IdentityRiskScore.user_email_hash, IdentityRiskScore.id)
                                 .where(IdentityRiskScore.user_email_hash.in_(owners or {""})))).all())
    from api.routes.identity_people import people_for, person_view
    who = await people_for(db, owners)   # the directory person behind each owner's email hash, as on the identity pages
    out = []
    for r in rows:
        d = r.data_access_scopes if isinstance(r.data_access_scopes, dict) else {}
        h = d.get("owner_email_hash")
        p = person_view(who.get(h)) if h else None
        out.append({"id": str(r.id), "name": r.app_name, "platform": d.get("platform"),
                    "owner": (p or {}).get("name") or d.get("owner_display"), "owner_email": (p or {}).get("email"),
                    "owner_masked": d.get("owner_display"), "owner_disabled": bool(p and p.get("disabled")),
                    "owner_identity_id": str(ids[h]) if h in ids else None, "sharing": sharing_label(d.get("sharing")),
                    "internet": bool(d.get("is_connected_to_internet")), "state": state(r), "concerns": concerns(r),
                    "last_seen": _when(r.last_seen), "first_seen": _when(getattr(r, "created_at", None))})
    return out


async def device_agents(db: AsyncSession, people: list) -> list[dict]:
    """AI agents owned by any of these (User, why) people, matched on email or UPN hash."""
    from api.models.identity import SaasAppRecord
    from api.routes.identity_people import person_view
    by_hash = {}
    for p, why in people:
        for h in (p.email_hash, p.upn_hash):
            if h and h not in by_hash:
                by_hash[h] = (p, why)
    if not by_hash:
        return []
    rows = (await db.execute(select(SaasAppRecord).where(SaasAppRecord.source == AGENT_SOURCE)
                             .order_by(SaasAppRecord.app_name).limit(MAX_ROWS))).scalars().all()
    out = []
    for r in rows:   # the owner hash is inside encrypted JSON, so it is matched here, not in SQL
        d = r.data_access_scopes if isinstance(r.data_access_scopes, dict) else {}
        hit = by_hash.get(d.get("owner_email_hash"))
        if hit is None:
            continue
        p, why = hit
        v = person_view(p) or {}
        out.append({"id": str(r.id), "name": r.app_name, "platform": d.get("platform"), "owner": v.get("name"),
                    "owner_id": v.get("id"), "owner_why": why, "sharing": sharing_label(d.get("sharing")),
                    "internet": bool(d.get("is_connected_to_internet")), "state": state(r), "concerns": concerns(r),
                    "last_seen": _when(r.last_seen)})
    return out


async def apps(db: AsyncSession) -> list[dict]:
    from api.models.identity import SaasAppRecord
    rows = (await db.execute(select(SaasAppRecord).where(SaasAppRecord.source.in_(APP_SOURCES), SaasAppRecord.is_shadow_ai == True)  # noqa: E712
                             .order_by(SaasAppRecord.user_count.desc(), SaasAppRecord.app_name).limit(MAX_ROWS))).scalars().all()
    return [{"id": str(r.id), "name": r.app_name, "vendor": r.vendor, "users": r.user_count, "state": state(r),
             "risk": r.risk_level, "source": r.source, "last_seen": _when(r.last_seen)} for r in rows]


async def extensions(db: AsyncSession) -> list[dict]:
    from api.grc.checks.software import AI_NAMES
    from api.models.identity import SaasAppRecord
    rows = (await db.execute(select(SaasAppRecord).where(SaasAppRecord.source == EXT_SOURCE)
                             .order_by(SaasAppRecord.user_count.desc()))).scalars().all()
    return [{"id": str(r.id), "name": r.app_name, "users": r.user_count, "state": state(r), "risk": r.risk_level,
             "last_seen": _when(r.last_seen)} for r in rows if r.is_shadow_ai or AI_NAMES.search(r.app_name or "")][:MAX_ROWS]


async def software(db: AsyncSession) -> list[dict]:
    from datetime import datetime, timedelta, timezone

    from api.core.software_ingest import STALE_DAYS
    from api.grc.checks.software import _ai_titles
    from api.models.software import SoftwareInstall, SoftwareTitle
    ai = list(await _ai_titles(db))
    if not ai:
        return []
    live = SoftwareInstall.last_seen >= datetime.now(timezone.utc) - timedelta(days=STALE_DAYS)
    rows = (await db.execute(select(SoftwareTitle.id, SoftwareTitle.title, SoftwareTitle.vendor, SoftwareTitle.status,
                                    func.count(func.distinct(SoftwareInstall.device_id)), func.max(SoftwareInstall.last_seen))
                             .join(SoftwareInstall, SoftwareInstall.title_id == SoftwareTitle.id)
                             .where(SoftwareTitle.id.in_(ai), live).group_by(SoftwareTitle.id, SoftwareTitle.title, SoftwareTitle.vendor,
                                                                              SoftwareTitle.status)
                             .order_by(func.count(func.distinct(SoftwareInstall.device_id)).desc()))).all()
    return [{"id": str(i), "name": t, "vendor": v, "state": {"approved": "sanctioned", "unauthorized": "unsanctioned"}.get(st, "unreviewed"),
             "assets": n, "last_seen": _when(ls)} for i, t, v, st, n, ls in rows][:MAX_ROWS]


async def running(db: AsyncSession) -> tuple[list[dict], bool]:
    """AI agents seen running on endpoints (Tanium's Running Processes, when that pull is on), and whether it is."""
    from api.integrations import tanium_processes as tp
    from api.models.integration import IntegrationConfig, Vendor
    on = any(tp.on(c) for (c,) in (await db.execute(select(IntegrationConfig.config).where(
        IntegrationConfig.vendor == Vendor.tanium, IntegrationConfig.is_enabled == True))).all())  # noqa: E712
    s = await tp.summary(db) if on else None
    rows = [{"name": p.get("name"), "hosts": int(p.get("hosts") or 0), "devices": (p.get("devices") or [])[:tp.MAX_DEVICES],
             "state": "unreviewed", "last_seen": (s or {}).get("at")} for p in (s or {}).get("processes") or []
            if tp.AI_PROCESS.match(str(p.get("name") or ""))]   # a name since dropped from the pattern goes at once
    return rows[:MAX_ROWS], on


def summary(sec: list[dict], key: str = "state") -> dict:
    out = {"total": len(sec), "sanctioned": 0, "unsanctioned": 0, "unreviewed": 0}
    for r in sec:
        out[r.get(key, "unreviewed")] = out.get(r.get(key, "unreviewed"), 0) + 1
    return out


async def inventory(db: AsyncSession) -> dict:
    run, processes_on = await running(db)
    sections = {"agents": await agents(db), "apps": await apps(db), "extensions": await extensions(db), "software": await software(db),
                "running": run}
    return {"sections": sections, "summary": {k: summary(v) for k, v in sections.items()},
            "agents_with_concerns": sum(1 for a in sections["agents"] if a["concerns"]), "processes_on": processes_on}
