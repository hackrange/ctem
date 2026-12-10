"""open-ctem's own data, exposed to the hunt as allowlisted, read-only lookups.

The AI never writes SQL. It names a table, a few filters, and a limit; this
module decides what that means. Secrets and contact PII are simply not listed.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from api.core.encryption import search_hash
from api.models.device import NON_HOST_TYPES, Device
from api.models.identity import IdentityThreat
from api.models.risk import AttackPath
from api.models.settings import AppSetting
from api.models.user import User
from api.models.vuln import Finding, Vulnerability

MAX_ROWS = 100

# table -> (what it holds, {field: meaning}, {filterable field: how})
# "eq" exact (case-insensitive), "like" accepts * wildcards, "hash" matches an
# encrypted column through its search hash, "bool" true/false.
TABLES: dict[str, tuple[str, dict[str, str], dict[str, str]]] = {
    "devices": (
        "Every computer and server open-ctem knows about (from AD, EDR, scanners)",
        {"hostname": "computer name", "ip": "current IP", "os": "operating system",
         "device_type": "workstation/server/...", "last_login_user": "last person signed in",
         "ad_joined": "joined to Active Directory",
         "edr_active": "endpoint protection running (computers and servers only; not applicable to code repositories, websites and cloud resources)",
         "edr_vendor": "which EDR", "is_internet_exposed": "reachable from the internet",
         "risk_grade": "A (good) to F (bad)", "risk_score": "0-100", "last_seen": "last check-in"},
        {"hostname": "like", "ip": "hash", "os": "like", "device_type": "eq",
         "risk_grade": "eq", "is_internet_exposed": "bool", "edr_active": "bool"},
    ),
    "users": (
        "Directory accounts (AD/LDAP), not app logins",
        {"username": "account name", "ad_groups": "groups it belongs to",
         "is_service_account": "used by software, not a person", "is_active": "enabled",
         "is_locked": "locked out", "last_login": "last sign-in seen"},
        {"username": "like", "is_service_account": "bool", "is_locked": "bool"},
    ),
    "findings": (
        "Open vulnerabilities on devices, from scanners",
        {"hostname": "device", "cve_id": "CVE", "title": "vulnerability name",
         "cvss": "severity 0-10", "epss": "chance of exploitation 0-1", "is_kev": "known exploited",
         "status": "open/accepted/...", "is_reachable": "attacker can reach it",
         "score": "open-ctem risk 0-100", "first_detected": "first seen"},
        {"hostname": "like", "cve_id": "eq", "is_kev": "bool", "status": "eq"},
    ),
    "alerts": (
        "Latest alerts pulled from every connected security tool (EDR, firewall, segmentation)",
        {"source": "which tool", "severity": "tool's severity", "hostname": "computer involved",
         "description": "what the tool said", "details": "other fields the tool sent",
         "last_seen": "when open-ctem last pulled it"},
        {"source": "eq", "hostname": "like", "text": "like"},
    ),
    "identity_threats": (
        "Identity alerts from the identity provider's own detections (risky sign-ins, brute force, token theft), with the real person. "
        "Sign-ins open-ctem judged the person's own (mistyped, their city or their phone) are left out; the Identity page lists them",
        {"source": "tool", "threat_type": "kind", "severity": "severity", "status": "open/closed",
         "user": "the person (name <email>)", "title": "alert", "target": "the sign-in or app attacked",
         "apps_opened_after": "apps the person reached right after the sign-in", "source_ip": "IP it succeeded from",
         "location": "city, region, country of that IP", "device": "browser and OS", "failed_attempts": "failed tries first",
         "failed_from": "IPs and places of the failed tries",
         "assessment": "open-ctem's check: mistyped by the person, or guessed by someone elsewhere (from where the tries came)",
         "people_from_ip": "different people with sign-in alerts from the same IP in 30 days (many = an office, VPN or proxy)",
         "trusted_network": "true when the sign-in came from the company's own network (an admin listed it); an insider or a compromised VPN account can still use it, so it is context, not a clean bill",
         "detected_at": "when"},
        {"user": "like", "source_ip": "eq", "severity": "eq"},
    ),
    "attack_paths": (
        "Proven or modeled routes an attacker could take between machines",
        {"from_host": "start", "to_host": "target", "path": "how", "impact": "what it reaches",
         "score": "0-100", "confirmed_by": "who proved it"},
        {"from_host": "like", "to_host": "like"},
    ),
}


def describe(counts: dict[str, int], only: set[str] | None = None) -> str:
    """Plain description of the tables for the AI, with how full each one is (only: the tables this hunt may read)."""
    out = []
    for name, (what, fields, filters) in TABLES.items():
        if only is not None and name not in only:
            continue
        out.append(f'- {name} ({counts.get(name, 0)} rows): {what}\n'
                   f'    fields: {", ".join(f"{k} = {v}" for k, v in fields.items())}\n'
                   f'    filter on: {", ".join(f"{k} ({v})" for k, v in filters.items())}')
    return "\n".join(out)


async def row_counts(db: AsyncSession) -> dict[str, int]:
    from api.core.identity_threat_view import NOT_FOR_HUNTS as _NOT_FOR_HUNTS
    q = {
        "devices": select(func.count()).select_from(Device),
        "users": select(func.count()).select_from(User).where(User.is_local == False),  # noqa: E712
        "findings": select(func.count()).select_from(Finding),
        "alerts": select(func.count()).select_from(AppSetting).where(AppSetting.key.like("threat_alert_%")),
        "identity_threats": select(func.count()).select_from(IdentityThreat).where(
            IdentityThreat.source.not_in(_NOT_FOR_HUNTS)),
        "attack_paths": select(func.count()).select_from(AttackPath),
    }
    return {k: (await db.execute(v)).scalar() or 0 for k, v in q.items()}


def validate(table: str, filters: dict) -> dict[str, Any]:
    if table not in TABLES:
        raise ValueError(f"unknown table {table!r}")
    allowed = TABLES[table][2]
    clean = {}
    for k, v in (filters or {}).items():
        if k not in allowed:
            raise ValueError(f"{table} cannot be filtered on {k!r}")
        if allowed[k] == "bool":
            clean[k] = str(v).lower() in ("true", "1", "yes")
        else:
            clean[k] = str(v)[:200]
    return clean


def _match(col, value: str, how: str):
    text = cast(col, String)  # enum columns refuse lower() on Postgres
    if how == "like" and "*" in value:
        return text.ilike(value.replace("%", r"\%").replace("*", "%"))
    return func.lower(text) == value.lower()


async def _people_per_ip(db: AsyncSession, ips: set[str]) -> dict[str, int]:
    """How many different people had sign-in alerts from each IP lately: one address many share is a company network."""
    if not ips:
        return {}
    since = datetime.now(timezone.utc) - timedelta(days=30)
    q = (select(IdentityThreat.source_ip, func.count(func.distinct(IdentityThreat.user_email_hash)))
         .where(IdentityThreat.source_ip.in_(ips), IdentityThreat.detected_at >= since, IdentityThreat.user_email_hash.isnot(None))
         .group_by(IdentityThreat.source_ip))
    return {ip: n for ip, n in (await db.execute(q)).all()}


def _iso(v):
    return v.strftime("%Y-%m-%d %H:%M:%S") if isinstance(v, datetime) else v


async def lookup(db: AsyncSession, table: str, filters: dict, limit: int = 25, keep=None) -> list[dict]:
    """keep: for alerts, which sources' alerts this hunt may read (api/hunt/sources.py); None keeps them all."""
    f = validate(table, filters)
    limit = max(1, min(int(limit or 25), MAX_ROWS))
    how = TABLES[table][2]

    if table == "devices":
        stmt = select(Device)
        for k, v in f.items():
            if k == "ip":
                stmt = stmt.where(Device.ip_hash == search_hash(v))
            elif k == "edr_active":   # EDR runs on computers and servers, never on a repository or a website
                stmt = stmt.where(Device.edr_active == v, or_(Device.device_type.is_(None), Device.device_type.notin_(NON_HOST_TYPES)))
            elif how[k] == "bool":
                stmt = stmt.where(getattr(Device, k) == v)
            else:
                stmt = stmt.where(_match(getattr(Device, k), v, how[k]))
        rows = (await db.execute(stmt.order_by(Device.risk_score.desc().nullslast()).limit(limit))).scalars()
        return [{"hostname": d.hostname, "ip": d.ip, "os": d.os,
                 "device_type": d.device_type.value if d.device_type else None,
                 "last_login_user": d.last_login_user, "ad_joined": d.ad_joined,
                 **({"edr_active": "not applicable"} if d.device_type in NON_HOST_TYPES else
                    {"edr_active": d.edr_active, "edr_vendor": d.edr_vendor}),
                 "is_internet_exposed": d.is_internet_exposed,
                 "risk_grade": d.risk_grade.value if d.risk_grade else None,
                 "risk_score": d.risk_score, "last_seen": _iso(d.last_seen)} for d in rows]

    if table == "users":
        stmt = select(User).where(User.is_local == False)  # noqa: E712
        for k, v in f.items():
            stmt = stmt.where(getattr(User, k) == v) if how[k] == "bool" else stmt.where(_match(User.username, v, how[k]))
        rows = (await db.execute(stmt.limit(limit))).scalars()
        return [{"username": u.username, "ad_groups": [g.split(",")[0].removeprefix("CN=") for g in (u.ad_groups or [])],
                 "is_service_account": u.is_service_account, "is_active": u.is_active,
                 "is_locked": u.is_locked, "last_login": _iso(u.last_login)} for u in rows]

    if table == "findings":
        stmt = select(Finding).join(Device).join(Vulnerability).options(
            selectinload(Finding.device), selectinload(Finding.vuln))
        for k, v in f.items():
            col = {"hostname": Device.hostname, "cve_id": Vulnerability.cve_id,
                   "is_kev": Vulnerability.is_kev, "status": Finding.status}[k]
            stmt = stmt.where(col == v) if how[k] == "bool" else stmt.where(_match(col, v, how[k]))
        rows = (await db.execute(stmt.order_by(Finding.composite_score.desc().nullslast()).limit(limit))).scalars()
        return [{"hostname": x.device.hostname, "cve_id": x.vuln.cve_id, "title": x.vuln.title,
                 "cvss": x.vuln.cvss_base, "epss": x.vuln.epss_score, "is_kev": x.vuln.is_kev,
                 "status": x.status.value, "is_reachable": x.is_reachable,
                 "score": x.composite_score, "first_detected": _iso(x.first_detected)} for x in rows]

    if table == "alerts":
        return await _alerts(db, f, limit, keep)

    if table == "identity_threats":
        from api.core import identity_threat_view as itv
        stmt = select(IdentityThreat).where(IdentityThreat.source.not_in(itv.NOT_FOR_HUNTS))
        for k, v in f.items():
            if k == "user":   # the stored name is masked: match the directory person's email hashes too
                stmt = stmt.where(or_(_match(IdentityThreat.user_display, v, how[k]),
                                      IdentityThreat.user_email_hash.in_(await _person_hashes(db, v))))
                continue
            col = {"source_ip": IdentityThreat.source_ip, "severity": IdentityThreat.severity}[k]
            stmt = stmt.where(_match(col, v, how[k]))
        # Read twice the limit: alerts about someone CTEM can't name are left out (masked, nobody can act on them)
        from api.core.trusted_networks import load as trusted_networks
        ours = await trusted_networks(db)
        rows = (await db.execute(stmt.order_by(IdentityThreat.detected_at.desc()).limit(limit * 2))).scalars().all()
        who = await itv.people(db, rows)
        shared = await _people_per_ip(db, {t.source_ip for t in rows if t.source_ip})
        out = []
        for t in rows:
            person = who.get(str(t.id))
            if itv.unresolved(t, person):
                continue
            w = itv.where(t, ours)
            if itv.harmless(w.get("assessment")):   # the person's own tries: not evidence of an attack
                continue
            out.append({"source": t.source, "threat_type": t.threat_type.value, "severity": t.severity,
                        "status": t.status.value, "user": itv.who(person) or t.user_display, "title": t.title,
                        "target": w.get("target"), "apps_opened_after": ", ".join(w.get("apps_after") or []) or None,
                        "source_ip": w.get("source_ip"), "location": w.get("location"), "device": w.get("device"),
                        "failed_attempts": w.get("failures"), "assessment": w.get("assessment"),
                        "failed_from": "; ".join(f"{f['ip']}" + (f" ({f['location']})" if f.get("location") else "")
                                                 + (f" x{f['attempts']}" if f["attempts"] > 1 else "")
                                                 for f in w.get("failed_from") or []) or None,
                        "people_from_ip": shared.get(t.source_ip), "trusted_network": w.get("trusted_network"), "detected_at": _iso(t.detected_at)})
        return out[:limit]

    stmt = select(AttackPath).where(AttackPath.is_active == True).limit(limit)  # noqa: E712
    paths = (await db.execute(stmt)).scalars().all()
    names = {d.id: d.hostname for d in (await db.execute(select(Device).where(
        Device.id.in_({p.source_device_id for p in paths} | {p.target_device_id for p in paths})))).scalars()}
    out = [{"from_host": names.get(p.source_device_id), "to_host": names.get(p.target_device_id),
            "path": p.path_description, "impact": p.impact_description,
            "score": p.path_score, "confirmed_by": p.confirmed_by} for p in paths]
    for k, v in f.items():
        out = [r for r in out if r.get(k) and str(v).lower().strip("*") in r[k].lower()]
    return out


async def _alerts(db: AsyncSession, f: dict, limit: int, keep=None) -> list[dict]:
    stmt = select(AppSetting).where(AppSetting.key.like("threat_alert_%"))
    if "source" in f:
        stmt = stmt.where(AppSetting.value.ilike(f'%"source": "{f["source"].replace("%", "")}"%'))
    rows = list((await db.execute(stmt.order_by(AppSetting.updated_at.desc()).limit(2000))).scalars())
    from api.core.alert_allow import accepted_keys
    parsed = []
    for row in rows:
        try:
            parsed.append((row.key, json.loads(row.value or "{}")))
        except ValueError:
            continue
    gone = await accepted_keys(db, parsed)   # accepted alerts (the allow list) are not evidence of anything
    from api.core.alert_allow import severity_keys
    from api.core.cloud_names import is_cloud_id
    from api.core.cloud_names import names as cloud_names
    from api.core.threat_expected import expected_keys
    rated = await severity_keys(db, parsed)   # an alert re-rated by an entry is read at that severity
    gone |= await expected_keys(db, parsed, every_tool="source" not in f, rated=rated)   # nor is routine activity (an installer, a lone port scan)
    cloud = await cloud_names(db, {a.get("hostname") or a.get("source_asset") for _, a in parsed if isinstance(a, dict)})
    from api.core import authorized_scanners as scan
    from api.core.threat_view import normalize
    scanners = await scan.load(db)
    from api.core.threat_list import closed, suppressed
    from api.core.threat_triage import CLOSED
    gone |= set(await closed(db)) | set(await suppressed(db))   # nor is what someone closed or suppressed
    gone |= {k for k, a in parsed if isinstance(a, dict) and str(a.get("status") or "").lower() in CLOSED}
    out = []
    for row in rows:
        if row.key in gone:
            continue
        try:
            a = json.loads(row.value or "{}")
        except ValueError:
            continue
        if not isinstance(a, dict) or (keep is not None and not keep(a.get("source"))):
            continue
        a.pop("detail_enc", None)   # encrypted detail stays out of hunting and AI prompts
        host = a.get("hostname") or a.get("source_asset") or ", ".join(a.get("hosts") or [])
        if is_cloud_id(host) and (known := cloud.get(host)):
            host = f"{known[0]} ({host})"   # a host named only by its cloud ID: the name people know, with the ID kept
        blob = json.dumps(a).lower()
        if "hostname" in f and f["hostname"].lower().strip("*") not in str(host).lower():
            continue
        if "text" in f and f["text"].lower().strip("*") not in blob:
            continue
        details = {k: v for k, v in a.items() if k not in ("source", "severity", "hostname", "description", "raw", "id")}
        item = {"source": a.get("source"), "severity": rated.get(row.key) or a.get("severity"), "hostname": host,
                "description": a.get("description"), "details": json.dumps(details)[:400],
                "last_seen": _iso(row.updated_at), "alert_key": row.key}
        if scanners and (hit := scan.from_scanner(normalize(row.key, a), scanners)):   # context only: it stays evidence
            item["authorized_scanner"] = f"from your authorized scanner ({hit['label']}); confirm it was its scan"
        out.append(item)
        if len(out) >= limit:
            break
    return out


async def _person_hashes(db: AsyncSession, value: str) -> list[str]:
    """The email and UPN hashes of the directory people a user filter names (username, UPN or its first half)."""
    from api.models.user import User
    bare = str(value or "").strip("*").split("\\")[-1].strip().lower()[:256]
    if not bare:
        return []
    rows = (await db.execute(select(User.email_hash, User.upn_hash).where(or_(
        func.lower(User.username) == bare, User.upn_hash == search_hash(bare), User.upn_local_hash == search_hash(bare),
        User.email_hash == search_hash(bare))).limit(20))).all()
    return [h for row in rows for h in row if h]
