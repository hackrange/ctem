"""Rapid7 InsightVM connector -- cloud v4 Integration API or on-prem console v3 API."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from api.core.ssrf import safe_client
from api.integrations import rapid7_common as r7
from api.integrations.base import BaseConnector, load_sync_state, pulls, register, save_sync_state
from api.integrations.rapid7_insightvm_console import ConsoleMixin
from api.models.integration import Vendor
from api.core import fixes
from api.core.ip_reports import note_ip
from api.integrations.rapid7_scan import _aware, mark, may_close, may_open

log = logging.getLogger("open-ctem.rapid7-insightvm")

_SEVERITIES = ("Critical", "Severe", "Moderate")
_ASSET_PAGE = 250
_VULN_BATCH = 100
_OVERLAP = timedelta(hours=1)  # re-ask a little before the bookmark so clock skew can't drop a change
# Time zones the "full sync at" hour may be read in (the form's list; anything else is UTC)
FULL_SYNC_ZONES = ("UTC", "America/New_York", "America/Chicago", "America/Denver", "America/Phoenix",
                   "America/Los_Angeles", "America/Anchorage", "Pacific/Honolulu", "Europe/London", "Europe/Berlin",
                   "Asia/Kolkata", "Asia/Singapore", "Asia/Tokyo", "Australia/Sydney")


def check_full_sync(config: dict) -> None:
    """Full sync settings as the form saves them; raises ValueError with a plain reason."""
    for key, lo, hi, what in (("full_sync_days", 1, 90, "Full sync every (days) must be from 1 to 90"),
                              ("full_sync_hour", 0, 23, "Full sync hour must be from 0 to 23")):
        v = config.get(key)
        if v not in (None, "") and (not str(v).strip().isdigit() or not lo <= int(v) <= hi):
            raise ValueError(what)
    if config.get("full_sync_tz") not in (None, "") and config["full_sync_tz"] not in FULL_SYNC_ZONES:
        raise ValueError("Pick the full sync time zone from the list")


def full_due(last_full: datetime, now: datetime, days: int, hour: int | None, tz_name: str | None) -> bool:
    """Every `days` days; with an hour set, at the first sync on or after that local hour once it's due."""
    if hour is None:
        return now - last_full >= timedelta(days=days)
    from zoneinfo import ZoneInfo
    tz = ZoneInfo(tz_name if tz_name in FULL_SYNC_ZONES else "UTC")
    local = now.astimezone(tz)
    anchor = local.replace(hour=hour, minute=0, second=0, microsecond=0)
    if anchor > local:
        anchor = (anchor - timedelta(days=1)).replace(hour=hour)   # yesterday's, at its own UTC offset
    anchor = anchor.replace(tzinfo=tz) - timedelta(days=days - 1)
    return last_full < anchor


@register(Vendor.rapid7_insightvm)
class InsightVMConnector(ConsoleMixin, BaseConnector):

    @property
    def _cloud(self) -> bool:
        # An Insight Platform key means cloud; username/password means the on-prem console
        mode = self.config.get("mode")
        return mode == "cloud" or (mode != "console" and bool(self.config.get("api_key")))

    @property
    def _v4(self) -> str:
        return f"{r7.platform_base(self.config)}/vm/v4/integration"

    async def test_connection(self) -> bool:
        if not self._cloud:
            return await self._console_test()
        try:
            async with safe_client() as client:
                resp = await client.post(f"{self._v4}/assets", headers=r7.headers(self.config),
                                         params={"size": 1}, json={})
            return resp.status_code == 200
        except Exception as e:
            log.warning("InsightVM test failed: %s", type(e).__name__)
            return False

    async def sync(self, db: AsyncSession) -> int:
        if not self._cloud:
            return await self._console_sync(db)
        started = datetime.now(timezone.utc)
        state = await load_sync_state(db, self.integration_id)
        since = self._incremental_since(state, started)
        self.last_mode = "incremental" if since else "full"
        log.info("InsightVM %s sync%s", self.last_mode, f" since {since.isoformat()}" if since else "")
        # Page by page so 10k+ assets and millions of findings never sit in memory at once
        keep = {s.lower() for s in self._severities()}
        fetched: set[str] = set()  # every vuln id already looked up, kept or trimmed
        vuln_ids: dict[str, str] = {}  # rapid7 vuln id -> our Vulnerability.id
        count, seen_ids = 0, set()

        async def take(page, known_first: bool) -> int:
            if not pulls(self.config, "vulns"):   # Pull vulnerabilities off: assets only
                n = await self._upsert_cloud(page, {}, db)
                db.expunge_all()
                return n
            wanted = {f["vulnerability_id"] for a in page for f in a.get("same", []) + a.get("new", [])
                      + a.get("remediated", []) if r7.safe_id(f.get("vulnerability_id", ""))}
            todo = sorted(wanted - fetched - vuln_ids.keys())
            if known_first:
                # Vulns already stored need no API call (the weekly full sync refreshes them)
                vuln_ids.update(await self._known_vulns(todo, db))
                todo = [v for v in todo if v not in vuln_ids]
            fetched.update(todo)
            fresh = await self._cloud_vulns(client, todo)
            # The v4 API takes the severity filter but still returns every finding per asset, so trim here
            fresh = {k: v for k, v in fresh.items() if (v.get("severity") or "").lower() in keep}
            await self._upsert_vulns(fresh, vuln_ids, db)
            n = await self._upsert_cloud(page, vuln_ids, db)
            db.expunge_all()  # keep the identity map from growing across pages
            return n

        async with safe_client(timeout=120.0) as client:
            async for page in self._cloud_asset_pages(client, since):
                seen_ids.update(str(a["id"]) for a in page if a.get("id"))
                count += await take(page, since is not None)
            if since is not None:
                # A host CTEM had cleaned up as gone that the scanner reports again: its whole finding list, now,
                # not just what's new (an incremental answer leaves out findings it already had)
                count += await self._returned(client, db, seen_ids, take)
        if not self.config.get("max_assets"):  # a capped run is not a complete picture
            await save_sync_state(db, self.integration_id, {
                "last_success": started.isoformat(),
                "last_full": started.isoformat() if since is None else state.get("last_full"),
            })
        return count

    async def _returned(self, client, db, seen_ids: set[str], take) -> int:
        from sqlalchemy import select, update

        from api.models.device import Device
        if not seen_ids:
            return 0
        back = []
        ids = sorted(seen_ids)
        for i in range(0, len(ids), 500):
            back += (await db.execute(select(Device.source_id).where(
                Device.source == "rapid7_insightvm", Device.source_id.in_(ids[i:i + 500]), Device.pruned_at.is_not(None)))).scalars().all()
        back = [b for b in back if r7.safe_id(str(b))]
        if not back:
            return 0
        n, mode = 0, self.last_mode
        self.last_mode = "full"   # a full answer for these hosts: ports and findings as they stand
        try:
            for i in range(0, len(back), 100):
                async for page in self._cloud_asset_pages(client, None, ids=back[i:i + 100]):
                    n += await take(page, True)   # vulns CTEM already has need no catalog call
        finally:
            self.last_mode = mode
        for i in range(0, len(back), 500):
            await db.execute(update(Device).where(Device.source == "rapid7_insightvm", Device.source_id.in_(back[i:i + 500]))
                             .values(pruned_at=None))
        await db.commit()
        log.info("InsightVM: %d host%s back after being cleaned up as gone; read in full", len(back), "" if len(back) == 1 else "s")
        return n

    def _incremental_since(self, state: dict, now: datetime) -> datetime | None:
        """Ask only for changes when the last full sync is recent; otherwise do a full sync."""
        if self.config.get("max_assets") or str(self.config.get("full_sync", "")).lower() in ("1", "true", "yes"):
            return None
        last_ok, last_full = r7.parse_dt(state.get("last_success")), r7.parse_dt(state.get("last_full"))
        days = r7.int_cfg(self.config, "full_sync_days", 7, 1, 90)
        raw = str(self.config.get("full_sync_hour", "")).strip()
        hour = int(raw) if raw.isdigit() and 0 <= int(raw) <= 23 else None
        if not last_ok or not last_full or full_due(last_full, now, days, hour, self.config.get("full_sync_tz")):
            return None
        return last_ok - _OVERLAP

    async def _known_vulns(self, ids: list[str], db: AsyncSession) -> dict[str, str]:
        from sqlalchemy import select

        from api.models.vuln import Vulnerability
        out: dict[str, str] = {}
        for i in range(0, len(ids), 500):
            rows = await db.execute(select(Vulnerability.source_vuln_id, Vulnerability.id).where(
                Vulnerability.source == "rapid7_insightvm", Vulnerability.source_vuln_id.in_(ids[i:i + 500])))
            out.update({r[0]: str(r[1]) for r in rows})
        return out

    def _severities(self) -> tuple[str, ...]:
        floor = str(self.config.get("min_severity", "Severe")).capitalize()
        if floor not in _SEVERITIES:
            floor = "Severe"
        return _SEVERITIES[: _SEVERITIES.index(floor) + 1]

    def _severity_filter(self) -> str:
        return "vulnerability.severity IN [" + ",".join(f"'{s}'" for s in self._severities()) + "]"

    async def _cloud_asset_pages(self, client, since: datetime | None = None, ids: list[str] | None = None):
        cap = r7.int_cfg(self.config, "max_assets", 0, 0, 1_000_000)  # 0 = every asset
        body_filter = {"vulnerability": self._severity_filter()}
        params = {"includeSame": "true"}
        if ids:   # just these assets, everything they have (ids checked by safe_id before they get here)
            body_filter["asset"] = "asset.id IN [" + ",".join(f"'{i}'" for i in ids if r7.safe_id(i)) + "]"
        if since is not None:
            # Only assets scanned since the bookmark, and only their new + remediated findings
            stamp = since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            body_filter["asset"] = f"asset.last_scan_end > {stamp}"
            params = {"includeSame": "false", "comparisonTime": stamp}
        seen, cursor = 0, None
        while not cap or seen < cap:
            page_params = {**params, "size": _ASSET_PAGE if not cap else min(_ASSET_PAGE, cap - seen)}
            if cursor:
                page_params["cursor"] = cursor
            resp = await client.post(f"{self._v4}/assets", headers=r7.headers(self.config),
                                     params=page_params, json=body_filter)
            resp.raise_for_status()
            body = resp.json()
            page = body.get("data", [])
            if page:
                seen += len(page)
                yield page
            cursor = body.get("metadata", {}).get("cursor")
            if not page or not cursor:
                break

    async def _cloud_vulns(self, client, ids: list[str]) -> dict[str, dict]:
        catalog: dict[str, dict] = {}
        for i in range(0, len(ids), _VULN_BATCH):
            chunk = ids[i:i + _VULN_BATCH]
            query = "vulnerability.id IN [" + ",".join(f"'{v}'" for v in chunk) + "]"
            resp = await client.post(f"{self._v4}/vulnerabilities", headers=r7.headers(self.config),
                                     params={"size": len(chunk)}, json={"vulnerability": query})
            resp.raise_for_status()
            for v in resp.json().get("data", []):
                catalog[v["id"]] = v
        return catalog

    async def _upsert_vulns(self, catalog: dict, vuln_ids: dict, db: AsyncSession) -> None:
        from sqlalchemy import select

        from api.models.vuln import Vulnerability

        if not catalog:
            return
        existing = {row.source_vuln_id: row for row in (await db.execute(select(Vulnerability).where(
            Vulnerability.source == "rapid7_insightvm",
            Vulnerability.source_vuln_id.in_(list(catalog))))).scalars()}
        for vid, v in catalog.items():
            vuln = existing.get(vid)
            if vuln is None:
                vuln = Vulnerability(source="rapid7_insightvm", source_vuln_id=vid, title="")
                db.add(vuln)
            cves = [c.strip() for c in (v.get("cves") or "").split(",") if c.strip()]
            vuln.cve_id = cves[0][:32] if cves else None
            vuln.cve_ids = [c[:32] for c in cves[:500]] or None   # all of them, for the cross-tool merge
            vuln.title = (v.get("title") or vid)[:512]
            vuln.description = v.get("description")
            vuln.cvss_base = float(v.get("cvss_v3_score") or v.get("cvss_v2_score") or 0.0)
            vuln.cvss_vector = (v.get("cvss_v3_vector") or v.get("cvss_v2_vector") or "")[:256] or None
            vuln.attack_vector = _attack_vector(v)
            vuln.exploit_available = bool(v.get("exploits"))
            vuln.severity = str(v.get("severity") or "")[:16] or vuln.severity
        await db.flush()
        for row in (await db.execute(select(Vulnerability.source_vuln_id, Vulnerability.id).where(
                Vulnerability.source == "rapid7_insightvm",
                Vulnerability.source_vuln_id.in_(list(catalog))))).all():
            vuln_ids[row[0]] = str(row[1])
        await db.commit()

    async def _upsert_cloud(self, assets: list[dict], vuln_ids: dict, db: AsyncSession) -> int:
        from sqlalchemy import select

        from api.core.device_match import _named, add_source, find_device, fits_domain, host_os, remember_fqdn, type_from_os
        from api.core.device_tags import R7_MANAGED, r7_tags, sync_tags
        from api.core.encryption import search_hash
        from api.core.device_claim import claim_device
        from api.models.device import Device, DeviceType
        from api.models.vuln import Finding, FindingStatus

        count, tag_cache = 0, {}
        for a in assets:
            if not a.get("id"):
                continue
            dev = (await db.execute(select(Device).where(
                Device.source == "rapid7_insightvm", Device.source_id == a["id"]))).scalar_one_or_none()
            hostname = a.get("host_name") or a.get("ip")
            if dev is None and hostname:
                dev = await find_device(db, hostname, ip=a.get("ip"), mac=a.get("mac"))
            if dev is None:
                if not hostname:
                    continue
                dev = await claim_device(db, hostname[:253], device_type=_device_type(a, DeviceType),
                                         source="rapid7_insightvm")
            # a second asset record of a host that has its own, under a name from somewhere else (its cloud-internal
            # one): it adds findings, never takes the tags. A record made again under a new id has the host's name.
            second = (dev.source == "rapid7_insightvm" and bool(dev.source_id) and dev.source_id != a["id"]
                      and not fits_domain(_named(a.get("host_name")), dev))
            remember_fqdn(dev, a.get("host_name"))
            # its last assessment, not now: Rapid7 keeps listing an agent that stopped checking in
            add_source(dev, "rapid7_insightvm", seen=r7.parse_dt(a.get("last_assessed_for_vulnerabilities") or a.get("last_scan_end")) or True)
            dev.source_id = dev.source_id or a["id"]
            if not second or not dev.os:   # a network scan's guess never replaces what the host's own record says
                dev.os = host_os(dev.os, a.get("os_description") or a.get("os_name"))   # WSL is a subsystem, not the host
                dev.device_type = type_from_os(dev.os, dev.device_type)
                dev.os_version = (a.get("os_version") or "")[:128] or dev.os_version
            dev.mac_address = dev.mac_address if second and dev.mac_address else (a.get("mac") or "")[:17] or dev.mac_address
            seen = r7.parse_dt(a.get("last_assessed_for_vulnerabilities") or a.get("last_scan_end"))
            if seen and (dev.last_seen is None or seen > _aware(dev.last_seen)):
                dev.last_seen = seen
            if a.get("ip"):
                dev.ip, dev.ip_hash = a["ip"], search_hash(a["ip"])
            note_ip(dev, "rapid7_insightvm", a.get("ip"), seen)
            if "tags" in a and not second:  # absent means the API didn't say, not "no tags"
                names, crit = r7_tags(a.get("tags"))
                dev.criticality = crit
                await db.flush()
                await sync_tags(db, dev.id, names, R7_MANAGED, "rapid7_insightvm", tag_cache)
            await db.flush()
            pruned = dev.pruned_at if dev.pruned_at is None or dev.pruned_at.tzinfo else dev.pruned_at.replace(tzinfo=timezone.utc)
            if pruned is not None and seen is not None and seen <= pruned:
                continue   # cleaned up as gone and not scanned since: an old scan never brings its findings back

            scan = min(_aware(seen) or datetime.now(timezone.utc), datetime.now(timezone.utc))   # this answer's scan (newest wins)
            existing = {f.vuln_id: f for f in (await db.execute(select(Finding).where(
                Finding.device_id == dev.id, Finding.source == "rapid7_insightvm"))).scalars()}
            seen_now: dict[str, set[str]] = {}   # vuln id -> ports it was found on in this answer
            solutions: dict[str, dict] = {}       # the fixes these findings name (api/core/fixes.py)
            for f in a.get("same", []) + a.get("new", []):
                vuln_id = vuln_ids.get(f.get("vulnerability_id"))
                if vuln_id is None:
                    continue
                port = _port(f)
                ports = seen_now.setdefault(vuln_id, set())
                if port:
                    ports.add(port)
                finding = existing.get(vuln_id)
                if finding is None:
                    finding = Finding(device_id=dev.id, vuln_id=vuln_id, source="rapid7_insightvm",
                                      source_id=f"{a['id']}:{f['vulnerability_id']}"[:256])
                    db.add(finding)
                    existing[vuln_id] = finding
                if finding.status == FindingStatus.remediated:
                    if not may_open(finding, scan):
                        continue   # the console saw a newer scan of this host without it
                    finding.status = FindingStatus.open  # it came back, sadly
                    finding.closed_at = finding.closed_note = None   # whatever closed it, Rapid7 still sees it
                mark(finding, scan)
                finding.first_detected = r7.parse_dt(f.get("first_found"))
                finding.last_seen = r7.parse_dt(f.get("last_found"))
                # Found on a listening port, or by a local check with none tied to it (a fact from this scan)
                if getattr(self, "last_mode", "full") == "incremental" and finding.ports:
                    ports |= set(finding.ports.split())   # an incremental answer has only the new entries
                finding.exposure = "listening" if ports else "local"
                finding.ports = " ".join(sorted(ports, key=_port_key))[:128] or None
                finding.exposure_at = finding.last_seen or datetime.now(timezone.utc)
                fk = fixes.key("rapid7_insightvm", f.get("solution_id"))
                if fk:
                    finding.fix_key = fk
                    if fk not in solutions:
                        steps, links = fixes.plain(f.get("solution_fix"))
                        solutions[fk] = {"source": "rapid7_insightvm", "kind": (str(f.get("solution_type") or "") or None),
                                         "title": str(f.get("solution_summary") or f.get("solution_id"))[:512],
                                         "steps": steps, "links": links}
                count += 1
            for f in a.get("remediated", []):
                vuln_id = vuln_ids.get(f.get("vulnerability_id"))
                if vuln_id is not None and vuln_id in existing and may_close(existing[vuln_id], scan):
                    existing[vuln_id].status = FindingStatus.remediated
                    mark(existing[vuln_id], scan)
            if getattr(self, "last_mode", "full") == "full" and vuln_ids:
                _close_unlisted(a, existing.values(), FindingStatus, scan)
            await fixes.save(db, solutions)
            await db.commit()
        return count


def _close_unlisted(asset: dict, findings, FindingStatus, scan=None) -> None:
    """A full answer lists all Rapid7 still has on the host; whatever it dropped unannounced is gone too."""
    listed = {str(f.get("vulnerability_id")) for f in asset.get("same", []) + asset.get("new", [])}
    now = datetime.now(timezone.utc)
    for row in findings:
        if row.status not in (FindingStatus.open, FindingStatus.in_progress):
            continue
        sid = row.source_id or ""
        aid, _, vid = sid.partition(":")
        if aid == str(asset["id"]) and vid and vid not in listed and len(sid) < 256:   # a cut-off id can't be matched
            if scan is not None and not may_close(row, scan):
                continue   # the console saw a newer scan that still lists it
            row.status, row.closed_at = FindingStatus.remediated, now
            mark(row, scan)
            row.closed_note = "Rapid7 no longer lists it on this host"


def _attack_vector(v: dict) -> str | None:
    """CVSS v3 attack vector, else the v2 access vector (network, adjacent, local, physical)."""
    raw = str(v.get("cvss_v3_attack_vector") or v.get("cvss_v2_access_vector") or "").lower().replace("_", " ")
    if "adjacent" in raw:
        return "adjacent"
    return raw if raw in ("network", "local", "physical") else None


def _port(f: dict) -> str | None:
    """'443/tcp' when Rapid7 found the finding on a network port, else None."""
    port, proto = f.get("port"), str(f.get("protocol") or "").lower()
    if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
        return None
    return f"{port}/{proto}" if proto in ("tcp", "udp") else str(port)


def _port_key(p: str) -> int:
    return int(p.split("/")[0])


def _device_type(asset: dict, DeviceType):
    from api.core.device_match import is_guest_os
    if is_guest_os(asset.get("os_description") or asset.get("os_name")):
        return DeviceType.workstation   # WSL runs on a Windows desktop; the EDR or directory corrects a server
    kind = f"{asset.get('type') or ''} {asset.get('os_type') or ''}".lower()
    if "server" in kind:
        return DeviceType.server
    if "router" in kind or "switch" in kind or "firewall" in kind:
        return DeviceType.network_device
    if "workstation" in kind:
        return DeviceType.workstation
    return DeviceType.unknown   # "General" covers printers and phones too: api/core/device_kind.py decides
