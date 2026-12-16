"""The Vulnerabilities list's query: filters, the per-device counts for a scoped view, and the sort orders
(api/routes/vulns.py serves the list and its export from here)."""
from __future__ import annotations

from sqlalchemy import String, any_, case, cast, distinct, func, literal, or_, select, text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.device_scope_exempt import in_scope
from api.models.device import Device
from api.models.vuln import Finding, FindingStatus, Vulnerability
from api.routes import device_query as dq

_OPEN = (FindingStatus.open, FindingStatus.in_progress)


def _scoped_counts(scope, grade=None, vconds=(), vuln_ids=None):
    """Per vuln: visible devices with an open finding and the oldest one, in one pass instead of one per vuln.

    vconds: the list's conditions on the vulnerability itself (search, KEV, CVSS, source, type), applied here as well
    so only the matching vulns are counted: a CVE search over a 10,000-workstation tag counted 3.8 million findings for
    16,706 vulns, sorted on disk, before the search found none (2026-12-16, over 2 minutes)."""
    f = Finding
    if vuln_ids is not None:
        # The matching vulns were looked up first (_matching_ids): their open findings are gathered before any asset
        # is looked at, so the planner can't walk the tag's assets instead (scope and in_scope() are on Device only)
        f = (select(Finding.vuln_id, Finding.device_id, Finding.first_detected, Finding.risk_grade)
             .where(_one_of(vuln_ids), Finding.status.in_(_OPEN))
             .cte("matching_findings").prefix_with("MATERIALIZED")).c
    has_grade = func.max(case((f.risk_grade == grade, 1), else_=0)) if grade else literal(1)
    stmt = (select(f.vuln_id.label("vuln_id"), func.count(distinct(f.device_id)).label("n"),
                   func.min(f.first_detected).label("oldest"), has_grade.label("has_grade"))
            .join(Device, Device.id == f.device_id)
            .where(in_scope(), scope))
    if vuln_ids is None:
        stmt = stmt.where(Finding.status.in_(_OPEN))
        if vconds:
            stmt = stmt.where(Finding.vuln_id.in_(select(Vulnerability.id).where(*vconds)))
    # materialized: otherwise the planner sorts the whole catalog and probes these rows per vuln
    return stmt.group_by(f.vuln_id).cte("scoped_counts").prefix_with("MATERIALIZED")


async def _roomy(db: AsyncSession) -> None:
    """For this transaction only: room to count and sort a big tag's findings in memory rather than on disk."""
    if (await db.connection()).dialect.name == "postgresql":
        await db.execute(text("SET LOCAL work_mem = '256MB'"))


def _vconds(q, is_kev, min_cvss, source, vtype=None, exploited=None) -> list:
    """Conditions on the vulnerability itself, applied to the list and (for a scoped view) before the per-device count."""
    vconds = []
    if q:
        like = dq._like(q.strip()[:200])  # partial, case-insensitive match
        vconds.append(or_(
            Vulnerability.cve_id.ilike(like, escape="\\"),
            Vulnerability.title.ilike(like, escape="\\"),
            Vulnerability.source_vuln_id.ilike(like, escape="\\"),
        ))
    if is_kev is not None:
        vconds.append(Vulnerability.is_kev == is_kev)
    if exploited is not None:   # an autonomous pentest exploited it here, on a finding still open
        vconds.append(Vulnerability.pentest_exploited == exploited)
    if min_cvss is not None:
        vconds.append(Vulnerability.cvss_base >= min_cvss)
    if source:
        vconds.append(Vulnerability.source == source[:64])
    if vtype:
        vconds.append(Vulnerability.domain == vtype)
    return vconds


MAX_MATCHING = 50_000   # of a catalog of about 200,000; past this, walking the assets' findings is as quick


class _Ids(list):
    """Matching vuln ids, and whether they go to Postgres as one array (no limit on how many) or as IN (others)."""
    array = False


def _one_of(ids: _Ids):
    if getattr(ids, "array", False):
        return Finding.vuln_id == any_(cast(literal(list(ids)), ARRAY(String)))
    return Finding.vuln_id.in_(list(ids))


async def _matching_ids(db: AsyncSession, scope, q, is_kev, min_cvss, source, vtype=None, exploited=None) -> _Ids | None:
    """For a scoped view searched or filtered by the vuln itself: the matching vuln ids, read first. Postgres guesses a
    tag's assets from an average (59 for a tag with 10,534), so with only a condition it walks every asset's findings
    and checks each one (3.8 million; 17 seconds for a search that matched nothing, 0.3 with the ids first).
    None (use the condition) for an unscoped view, a type alone (most of the catalog), or a very broad match."""
    if scope is None or (not q and is_kev is None and exploited is None and min_cvss is None and not source):
        return None
    vconds = _vconds(q, is_kev, min_cvss, source, vtype, exploited)
    ids = _Ids((await db.execute(select(Vulnerability.id).where(*vconds).limit(MAX_MATCHING + 1))).scalars().all())
    if len(ids) > MAX_MATCHING:
        return None
    ids.array = (await db.connection()).dialect.name == "postgresql"
    return ids


def _vuln_query(scope, q, is_kev, min_cvss, source, affected_only, vtype=None, min_age_days=None, exploited=None, past_sla=False,
                grade=None, vuln_ids=None, counts_key=None):
    vconds = _vconds(q, is_kev, min_cvss, source, vtype, exploited)
    # Global roles read the stored count and age; tag-scoped users get live ones for only their devices
    if scope is None:
        sc = None
    elif counts_key:   # the scope's saved counts (api/core/vuln_scope_counts.py): the vuln conditions apply below
        from api.core.vuln_scope_counts import counts
        sc = counts(counts_key, grade)
    else:
        sc = _scoped_counts(scope, grade, vconds, vuln_ids)
    affected_expr = Vulnerability.affected_devices if sc is None else func.coalesce(sc.c.n, 0)
    oldest_expr = Vulnerability.first_found if sc is None else sc.c.oldest
    affected, oldest = affected_expr.label("affected"), oldest_expr.label("oldest")
    stmt = select(Vulnerability, affected, oldest)
    if sc is not None:   # affected_only: an inner join keeps just the vulns on this person's devices
        stmt = stmt.join(sc, sc.c.vuln_id == Vulnerability.id, isouter=not affected_only)
    if min_age_days is not None:
        from datetime import datetime, timedelta, timezone
        stmt = stmt.where(oldest_expr <= datetime.now(timezone.utc) - timedelta(days=min_age_days))
    if vconds:
        stmt = stmt.where(*vconds)
    if affected_only and scope is None:
        stmt = stmt.where(Vulnerability.affected_devices > 0)
    if past_sla:   # an open finding older than its severity's SLA (the Security Overview's "past SLA" rows)
        from api.dashboards.m_posture import _past_sla
        if sc is not None:   # some visible finding is past SLA exactly when the oldest one is
            stmt = stmt.where(_past_sla(sc.c.oldest))
        else:
            late = select(Finding.id).join(Device, Device.id == Finding.device_id).where(
                Finding.vuln_id == Vulnerability.id, Finding.status.in_(_OPEN), in_scope(), _past_sla())
            stmt = stmt.where(late.correlate(Vulnerability).exists())
    if grade:   # the dashboard's Risk grade cards: an open finding in the viewer's scope at that grade
        if sc is not None:
            stmt = stmt.where(sc.c.has_grade == 1)
        else:
            at = select(Finding.id).join(Device, Device.id == Finding.device_id).where(
                Finding.vuln_id == Vulnerability.id, Finding.status.in_(_OPEN), Finding.risk_grade == grade, in_scope())
            stmt = stmt.where(at.correlate(Vulnerability).exists())
    return stmt, (affected, oldest)


def _vuln_sorts(affected):
    return {
        "cve_id": Vulnerability.cve_id,
        "title": Vulnerability.title,
        "cvss_base": Vulnerability.cvss_base,
        "epss_score": Vulnerability.epss_score,
        "is_kev": Vulnerability.is_kev,
        "exploit_available": Vulnerability.exploit_available,
        "pentest_exploited": Vulnerability.pentest_exploited,
        "source": Vulnerability.source,
        "affected": affected,
    }


def _sorted_vulns(stmt, cols, sort, order):
    affected, oldest = cols
    asc = (order or "").lower() == "asc"
    if sort == "age":   # oldest first is the highest age
        col, asc = oldest, not asc
    else:
        col = _vuln_sorts(affected).get(sort or "", Vulnerability.cvss_base)
    direction = col.asc() if asc else col.desc()
    then = [Vulnerability.cvss_base.desc().nullslast()] if sort in ("pentest_exploited", "is_kev", "exploit_available") else []
    return stmt.order_by(direction.nullslast(), *then, Vulnerability.title.asc(), Vulnerability.id.asc())
