"""More of open-ctem's own data for HuntStack (api/hunt/agent.py): EDR telemetry stacks and events, threat intel,
installed software, IP history, which tools see each machine, cloud resources and the secure web gateway's devices.

Same rules as api/hunt/ctem_data.py: the AI names a table, filters from the list and a limit; this module builds the
query (bound parameters only) and returns plain rows. Nothing here writes. Encrypted notes and raw secrets are never
listed. Like Threat Hunt > Telemetry, it is for people who may hunt and covers every machine."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import String, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

MAX_ROWS = 200

# table -> (what it holds, {field: meaning}, {filter: how}); how is like (* wildcards), eq, hash or bool
TABLES: dict[str, tuple[str, dict[str, str], dict[str, str]]] = {
    "edr_stacks": (
        "Endpoint telemetry stacked per day: each distinct process (file name and hash), DNS name, network peer "
        "(ip:port) or logon, with how many hosts did it and which. Best for 'which machines ran X'",
        {"kind": "process | dns | network | logon | logon_failed", "value": "the file, domain, ip:port or user",
         "sha256": "file hash", "hosts": "computer names that did it", "host_count": "how many hosts",
         "events": "how many times", "sample": "a sample: command line, parent, user", "intel_hit": "matched threat intel",
         "first_seen": "first time", "last_seen": "last time"},
        {"kind": "eq", "value": "like", "sha256": "eq", "intel_hit": "bool"},
    ),
    "edr_events": (
        "The EDR's real-time event stream: detections, blocks, response sessions, console and API activity",
        {"type": "event type", "at": "when", "hostname": "computer", "user": "account", "severity": "severity",
         "summary": "what happened"},
        {"type": "eq", "hostname": "like", "user": "like", "summary": "like"},
    ),
    "intel": (
        "Threat intelligence indicators from the EDR vendor: bad domains, IPs, hashes and URLs with actors and malware",
        {"type": "domain, ip_address, hash_sha256, url...", "value": "the indicator", "confidence": "how sure",
         "actors": "threat actors", "malware": "malware families", "labels": "tags", "published": "when"},
        {"type": "eq", "value": "like"},
    ),
    "software": (
        "Installed software on each machine (from EDR, inventory and scanners), with publisher, path and hash",
        {"hostname": "computer", "title": "product", "vendor": "vendor", "version": "version",
         "publisher": "code-signing publisher", "install_path": "where", "sha256": "file hash",
         "status": "approved, unauthorized or unreviewed", "source": "which tool reported it",
         "first_seen": "first seen", "last_seen": "last seen"},
        {"hostname": "like", "title": "like", "publisher": "like", "sha256": "eq", "status": "eq"},
    ),
    "ip_history": (
        "Which machine and person had an IP address over time (DHCP, VPN, EDR, sign-ins)",
        {"ip": "address", "hostname": "computer then", "username": "person on it then", "sources": "tools that saw it",
         "first_seen": "first", "last_seen": "last"},
        {"ip": "hash", "hostname": "like"},
    ),
    "tool_coverage": (
        "Which security tools see each machine, and when each last heard from it (EDR, scanner, directory, logs...)",
        {"hostname": "computer", "source": "tool", "seen_at": "last contact"},
        {"hostname": "like", "source": "eq"},
    ),
    "cloud_assets": (
        "Cloud resources (AWS, Azure, OCI) with their IPs, open ports and internet exposure",
        {"provider": "cloud", "account": "account", "region": "region", "name": "name", "resource_id": "id",
         "private_ips": "private IPs", "public_ips": "public IPs", "ports": "open ports",
         "internet_exposed": "reachable from the internet (null: not known, no CTEM cloud integration reads it)",
         "seen_by": "tools that see it", "seen_at": "last seen"},
        {"provider": "eq", "name": "like", "internet_exposed": "bool"},
    ),
    "web_gateway_devices": (
        "Machines enrolled in the secure web gateway, with the person and whether web and private access protection is on",
        {"hostname": "computer", "user": "person", "os_version": "OS", "agent_version": "agent",
         "registration_state": "enrolled or not", "web_protection": "Active/Inactive", "private_access": "Active/Inactive",
         "last_seen": "last seen"},
        {"hostname": "like", "user": "like", "registration_state": "eq"},
    ),
}


def describe(counts: dict[str, int]) -> str:
    return "\n".join(f'- {name} ({counts.get(name, 0)} rows): {what}\n'
                     f'    fields: {", ".join(f"{k} = {v}" for k, v in fields.items())}\n'
                     f'    filter on: {", ".join(f"{k} ({v})" for k, v in filters.items())}'
                     for name, (what, fields, filters) in TABLES.items())


def _models():
    from api.models.agent_seen import DeviceSourceSeen
    from api.models.cloud import CloudAsset
    from api.models.hunt_data import EdrEvent, HuntStack, IntelIndicator
    from api.models.ip_history import IpSighting
    from api.models.software import SoftwareInstall
    from api.models.zscaler import ZscalerDevice
    return {"edr_stacks": HuntStack, "edr_events": EdrEvent, "intel": IntelIndicator, "software": SoftwareInstall,
            "ip_history": IpSighting, "tool_coverage": DeviceSourceSeen, "cloud_assets": CloudAsset,
            "web_gateway_devices": ZscalerDevice}


async def row_counts(db: AsyncSession) -> dict[str, int]:
    out = {}
    for name, model in _models().items():
        try:
            out[name] = (await db.execute(select(func.count()).select_from(model))).scalar() or 0
        except Exception:
            await db.rollback()   # a table an older install does not have yet
            out[name] = 0
    return out


def validate(table: str, filters: dict) -> dict[str, Any]:
    if table not in TABLES:
        raise ValueError(f"unknown table {table!r}")
    allowed = TABLES[table][2]
    clean = {}
    for k, v in (filters or {}).items():
        if k not in allowed:
            raise ValueError(f"{table} cannot be filtered on {k!r}")
        clean[k] = str(v).lower() in ("true", "1", "yes") if allowed[k] == "bool" else str(v)[:200]
    return clean


def _match(col, value: str, how: str):
    text = cast(col, String)
    v = value.strip()
    if how == "like":
        if "*" not in v:
            v = f"*{v}*"   # a plain word matches anywhere in the value
        pattern = v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_").replace("*", "%")
        return text.ilike(pattern, escape="\\")
    return func.lower(text) == v.lower()


def _iso(v):
    return v.strftime("%Y-%m-%d %H:%M:%S") if isinstance(v, datetime) else v


def _list(v, n: int = 10) -> str:
    return ", ".join(str(x) for x in (v or [])[:n]) if isinstance(v, list) else str(v or "")


async def lookup(db: AsyncSession, table: str, filters: dict, limit: int = 50, days: int = 7,
                 span: tuple[int, int] | None = None) -> list[dict]:
    """Rows of one table. The dated tables (EDR stacks and events) are read for the last days, or for span (epoch
    start, end) when the question named its own time range."""
    from api.core.encryption import search_hash
    from api.models.device import Device
    f = validate(table, filters)
    how = TABLES[table][2]
    limit = max(1, min(int(limit or 50), MAX_ROWS))
    model = _models()[table]
    if span:
        since, until = (datetime.fromtimestamp(x, tz=timezone.utc) for x in span)
    else:
        since, until = datetime.now(timezone.utc) - timedelta(days=max(1, min(int(days), 90))), datetime.now(timezone.utc)
    stmt = select(model)

    def where(stmt, cols: dict):
        for k, v in f.items():
            col = cols[k]
            if how[k] == "bool":
                stmt = stmt.where(col == v)
            elif how[k] == "hash":
                stmt = stmt.where(col == search_hash(v.strip()))
            else:
                stmt = stmt.where(_match(col, v, how[k]))
        return stmt

    if table == "edr_stacks":
        stmt = where(stmt.where(model.day >= since.date(), model.day <= until.date()), {"kind": model.kind, "value": model.value,
                                                              "sha256": model.sha256, "intel_hit": model.intel_hit})
        rows = (await db.execute(stmt.order_by(model.host_count.desc(), model.last_seen.desc()).limit(limit))).scalars().all()
        aids = list(dict.fromkeys(a for r in rows for a in (r.hosts or [])))[:2000]
        names = {d.edr_device_id: d.hostname for d in (await db.execute(
            select(Device.edr_device_id, Device.hostname).where(Device.edr_device_id.in_(aids)))).all()} if aids else {}
        return [{"day": str(r.day), "kind": r.kind, "value": r.value, "sha256": r.sha256,
                 "hosts": ", ".join(names.get(a) or f"(EDR id {a[:12]})" for a in (r.hosts or [])[:50]),
                 "host_count": r.host_count, "events": r.events, "intel_hit": r.intel_hit,
                 "sample": json.dumps(r.fields or {})[:300], "first_seen": _iso(r.first_seen), "last_seen": _iso(r.last_seen)}
                for r in rows]
    if table == "edr_events":
        stmt = where(stmt.where(model.at >= since, model.at <= until), {"type": model.type, "hostname": model.hostname,
                                                      "user": model.user, "summary": model.summary})
        rows = (await db.execute(stmt.order_by(model.at.desc()).limit(limit))).scalars().all()
        return [{"at": _iso(e.at), "type": e.type, "hostname": e.hostname, "user": e.user, "severity": e.severity,
                 "summary": e.summary} for e in rows]
    if table == "intel":
        stmt = where(stmt, {"type": model.type, "value": model.value})
        rows = (await db.execute(stmt.order_by(model.updated.desc().nullslast()).limit(limit))).scalars().all()
        return [{"type": i.type, "value": i.value, "confidence": i.confidence, "actors": _list(i.actors),
                 "malware": _list(i.malware), "labels": _list(i.labels), "published": _iso(i.published)} for i in rows]
    if table == "software":
        from api.models.software import SoftwareTitle
        stmt = (select(model, SoftwareTitle, Device.hostname).join(SoftwareTitle, SoftwareTitle.id == model.title_id)
                .join(Device, Device.id == model.device_id))
        stmt = where(stmt, {"hostname": Device.hostname, "title": SoftwareTitle.title, "publisher": model.publisher,
                            "sha256": model.sha256, "status": SoftwareTitle.status})
        rows = (await db.execute(stmt.order_by(model.last_seen.desc()).limit(limit))).all()
        return [{"hostname": h, "title": t.title, "vendor": t.vendor, "version": i.version, "publisher": i.publisher,
                 "install_path": i.install_path, "sha256": i.sha256, "status": t.status, "source": i.source,
                 "first_seen": _iso(i.first_seen), "last_seen": _iso(i.last_seen)} for i, t, h in rows]
    if table == "ip_history":
        stmt = where(stmt, {"ip": model.ip_hash, "hostname": model.hostname})
        rows = (await db.execute(stmt.order_by(model.last_seen.desc()).limit(limit))).scalars().all()
        return [{"ip": s.ip, "hostname": s.hostname, "username": s.username, "sources": s.sources,
                 "first_seen": _iso(s.first_seen), "last_seen": _iso(s.last_seen)} for s in rows]
    if table == "tool_coverage":
        stmt = select(model, Device.hostname).join(Device, Device.id == model.device_id)
        stmt = where(stmt, {"hostname": Device.hostname, "source": model.source})
        rows = (await db.execute(stmt.order_by(model.seen_at.desc()).limit(limit))).all()
        return [{"hostname": h, "source": s.source, "seen_at": _iso(s.seen_at)} for s, h in rows]
    if table == "cloud_assets":
        stmt = where(stmt, {"provider": model.provider, "name": model.name, "internet_exposed": model.internet_exposed})
        rows = (await db.execute(stmt.order_by(model.seen_at.desc()).limit(limit))).scalars().all()
        return [{"provider": c.provider, "account": c.account, "region": c.region, "name": c.name,
                 "resource_id": c.resource_id, "private_ips": _list(c.private_ips), "public_ips": _list(c.public_ips),
                 "ports": _list(c.ports, 30), "internet_exposed": None if c.reported else c.internet_exposed,
                 "seen_by": sorted(c.seen_by or {}), "seen_at": _iso(c.seen_at)} for c in rows]
    stmt = where(stmt, {"hostname": model.hostname, "user": model.user, "registration_state": model.registration_state})
    rows = (await db.execute(stmt.order_by(model.last_seen.desc().nullslast()).limit(limit))).scalars().all()
    return [{"hostname": z.hostname, "user": z.user, "os_version": z.os_version, "agent_version": z.agent_version,
             "registration_state": z.registration_state, "web_protection": z.zia_health, "private_access": z.zpa_health,
             "last_seen": _iso(z.last_seen)} for z in rows]
