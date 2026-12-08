"""Patch agent controls (Tanium, or any agent that patches and reports patch history): online workstations whose agent
hasn't installed a patch in N days while they carry vulnerabilities a patch would fix, and online workstations the
agent isn't on. Both exist only where a patch agent is integrated."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import and_, exists, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.device_scope_exempt import in_scope
from api.grc.checks import PATCH_AGENTS, Check, Outcome, Threshold, aware, grade_high, now, pct, register
from api.models.agent_seen import DeviceSourceSeen as Seen
from api.models.device import Device, DeviceType
from api.models.vuln import Finding, FindingStatus, Fix, Vulnerability
from api.rules.apply import device_scope

MAX_ROWS = 50000
OPEN = (FindingStatus.open, FindingStatus.in_progress)
PATCH_KINDS = ("patch", "rollup", "upgrade")   # fixes an agent can push; workarounds and config changes aren't
_ONLINE = Threshold(5, 1, 90, "online: reported within this many days")
CONTROLS = ("CIS 7.3", "CIS 7.4", "NIST CSF PR.PS-02", "NIST CSF ID.RA-01", "ISO 27001 A.8.8", "SOC 2 CC7.1")


def _agent_seen(cut):
    return exists().where(Seen.device_id == Device.id, Seen.source.in_(PATCH_AGENTS), Seen.seen_at >= cut)


def _has_agent():
    return or_(*(func.coalesce(Device.sources, "").like(f"%,{a},%") for a in PATCH_AGENTS))


def patchable():
    """Open findings a pushed patch resolves: the source's fix is a patch, rollup or upgrade, or the agent itself found it."""
    kinds = select(Fix.key).where(Fix.kind.in_(PATCH_KINDS))
    return and_(Finding.status.in_(OPEN), or_(Finding.fix_key.in_(kinds), Finding.source.in_(PATCH_AGENTS)))


def _last_patch(d: Device) -> str | None:
    return ((d.tanium or {}).get("patch") or {}).get("last_installed")


async def _stale(db: AsyncSession, t: dict, detail: bool) -> Outcome:
    cut = now() - timedelta(days=t["online_days"])
    patch_cut = (now() - timedelta(days=t["patch_days"])).date().isoformat()
    online = and_(Device.device_type == DeviceType.workstation, _has_agent(), _agent_seen(cut), device_scope(), in_scope())
    total = (await db.execute(select(func.count()).select_from(Device).where(online))).scalar_one()
    if not total:
        return Outcome("error", f"no workstation's patch agent reported in the last {t['online_days']} days")
    counts = (select(Finding.device_id.label("did"), func.count().label("n"),
                     func.count().filter(Vulnerability.is_kev == True).label("kev"))  # noqa: E712
              .join(Vulnerability, Vulnerability.id == Finding.vuln_id).where(patchable())
              .group_by(Finding.device_id).subquery())
    rows = (await db.execute(select(Device, counts.c.n, counts.c.kev).join(counts, counts.c.did == Device.id)
                             .where(online).order_by(counts.c.kev.desc(), counts.c.n.desc(), Device.hostname))).all()
    stale = [(d, n, kev) for d, n, kev in rows if _last_patch(d) and _last_patch(d) < patch_cut]
    unknown = sum(1 for d, _, _ in rows if not _last_patch(d))   # sensors gave no history: unknown, never counted
    p = pct(len(stale), total)
    result = "pass" if not stale else "warning" if p <= t["fail_pct"] else "fail"
    out = Outcome(result, f"{len(stale):,} of {total:,} online workstations ({p}%) have had no patch from their agent in "
                          f"{t['patch_days']} days and carry vulnerabilities a patch fixes; {unknown:,} more have no patch history",
                  {"online_with_agent": total, "with_patchable_vulns": len(rows), "stale": len(stale), "stale_pct": p,
                   "no_patch_history": unknown})
    if detail:
        stale = stale[:MAX_ROWS]
        top = await _top_fix(db, [d.id for d, _, _ in stale])
        seen = await _seen(db, [d.id for d, _, _ in stale])
        out.columns = ["hostname", "os", "agent_last_seen", "last_patch", "days_since_patch", "last_patch_title",
                       "patchable_findings", "kev_findings", "top_fix"]
        today = now().date()
        out.rows = [{"device_id": str(d.id), "hostname": d.hostname, "os": d.os or "", "agent_last_seen": seen.get(str(d.id), ""),
                     "last_patch": _last_patch(d), "days_since_patch": (today - _day(_last_patch(d))).days,
                     "last_patch_title": ((d.tanium or {}).get("patch") or {}).get("last_title") or "",
                     "patchable_findings": n, "kev_findings": kev, "top_fix": top.get(str(d.id), "")} for d, n, kev in stale]
    return out


def _day(iso: str):
    from datetime import date
    return date.fromisoformat(iso)


async def _seen(db: AsyncSession, ids: list) -> dict:
    if not ids:
        return {}
    rows = await db.execute(select(Seen.device_id, func.max(Seen.seen_at)).where(
        Seen.device_id.in_([str(i) for i in ids]), Seen.source.in_(PATCH_AGENTS)).group_by(Seen.device_id))
    return {str(did): aware(at).isoformat() for did, at in rows.all()}


async def _top_fix(db: AsyncSession, ids: list) -> dict:
    """Each device's fix that resolves the most of its open findings."""
    if not ids:
        return {}
    best: dict = {}
    for i in range(0, len(ids), 1000):
        rows = await db.execute(select(Finding.device_id, Fix.title, func.count()).join(Fix, Fix.key == Finding.fix_key)
                                .where(Finding.device_id.in_([str(x) for x in ids[i:i + 1000]]), Finding.status.in_(OPEN), Fix.kind.in_(PATCH_KINDS))
                                .group_by(Finding.device_id, Fix.title))
        for did, title, n in rows.all():
            if did not in best or n > best[did][1]:
                best[did] = (title, n)
    return {str(k): v[0][:200] for k, v in best.items()}


async def _missing(db: AsyncSession, t: dict, detail: bool) -> Outcome:
    cut = now() - timedelta(days=t["online_days"])
    online = and_(Device.device_type == DeviceType.workstation, device_scope(),
                  or_(Device.last_seen >= cut, Device.edr_last_seen >= cut, Device.ad_last_logon >= cut))
    total = (await db.execute(select(func.count()).select_from(Device).where(online))).scalar_one()
    if not total:
        return Outcome("error", f"no workstation was seen by any source in the last {t['online_days']} days")
    gap = and_(online, ~_agent_seen(cut))
    absent = (await db.execute(select(func.count()).select_from(Device).where(gap, ~_has_agent()))).scalar_one()
    silent = (await db.execute(select(func.count()).select_from(Device).where(gap, _has_agent()))).scalar_one()
    p = pct(total - absent - silent, total)
    out = Outcome(grade_high(p, t["pass_at"], t["warn_at"]),
                  f"{p}% of online workstations have a reporting patch agent ({total - absent - silent:,} of {total:,}); "
                  f"{absent:,} have no agent and {silent:,} have one that stopped reporting",
                  {"online_workstations": total, "with_agent": total - absent - silent, "no_agent": absent,
                   "agent_silent": silent, "coverage_pct": p})
    if detail:
        found = (await db.execute(select(Device).where(gap).order_by(Device.hostname).limit(MAX_ROWS))).scalars().all()
        seen = await _seen(db, [d.id for d in found])
        iso = lambda v: aware(v).isoformat() if v else ""  # noqa: E731
        out.columns = ["hostname", "agent_status", "agent_last_seen", "os", "scanner_last_seen", "edr_last_seen",
                       "ad_last_logon", "sources"]
        out.rows = [{"device_id": str(d.id), "hostname": d.hostname,
                     "agent_status": "stopped reporting" if any(f",{a}," in (d.sources or "") for a in PATCH_AGENTS) else "not installed",
                     "agent_last_seen": seen.get(str(d.id), ""), "os": d.os or "", "scanner_last_seen": iso(d.last_seen),
                     "edr_last_seen": iso(d.edr_last_seen), "ad_last_logon": iso(d.ad_last_logon),
                     "sources": (d.sources or "").strip(",")} for d in found]
    return out


register(Check(
    "ctem_patch_agent_stale", "Stale patching with patchable vulnerabilities",
    "Online workstations whose patch agent (e.g. Tanium) installed no patch in N days while they carry open vulnerabilities "
    "a patch, rollup or upgrade fixes", 1, PATCH_AGENTS, CONTROLS,
    {"online_days": _ONLINE, "patch_days": Threshold(30, 7, 365, "no patch installed for this many days counts as stale"),
     "fail_pct": Threshold(2, 0, 100, "fail when more than this % of online workstations are stale")},
    _stale, device_scoped=True, requires=PATCH_AGENTS))

register(Check(
    "ctem_patch_agent_coverage", "Patch agent coverage on workstations",
    "Online workstations with no patch agent (e.g. Tanium), or one that stopped reporting", 1, PATCH_AGENTS,
    ("CIS 1.1", "CIS 2.1", "CIS 7.3", "NIST CSF ID.AM-01", "ISO 27001 A.8.8"),
    {"pass_at": Threshold(98, 50, 100, "pass at or above this %"), "warn_at": Threshold(90, 0, 100, "warning at or above this %"),
     "online_days": _ONLINE}, _missing, device_scoped=True, requires=PATCH_AGENTS))
