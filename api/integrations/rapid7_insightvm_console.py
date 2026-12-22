"""InsightVM on-prem Security Console (v3 API, basic auth) half of the connector."""
from __future__ import annotations

import logging

from sqlalchemy.ext.asyncio import AsyncSession

from api.core.ssrf import safe_client
from api.core.device_claim import claim_device

log = logging.getLogger("open-ctem.rapid7-insightvm")


def is_cloud_config(config: dict) -> bool:
    """An Insight Platform key means the Cloud API; username/password or a shipper means the console."""
    mode = config.get("mode")
    return mode == "cloud" or (mode not in ("console", "collector") and bool(config.get("api_key")))


async def cloud_feeds_tags(db: AsyncSession) -> bool:
    """True when an enabled InsightVM Cloud integration exists, which then owns Rapid7 tags."""
    from sqlalchemy import select

    from api.models.integration import IntegrationConfig, Vendor
    rows = (await db.execute(select(IntegrationConfig.config).where(
        IntegrationConfig.vendor == Vendor.rapid7_insightvm,
        IntegrationConfig.is_enabled == True))).scalars().all()  # noqa: E712
    return any(is_cloud_config(c or {}) for c in rows)


class ConsoleMixin:
    config: dict

    @property
    def _console_base(self) -> str:
        return f"https://{self.config['host']}:{int(self.config.get('port', 3780))}"

    def _console_auth(self):
        return (self.config["username"], self.config["password"])

    def _console_client(self):
        # Consoles ship with self-signed certs; opt out of verification only when asked
        skip = str(self.config.get("tls_skip_verify") or "").lower() in ("true", "1", "yes", "on")   # "false" is not yes
        return safe_client(verify=not skip)

    async def _console_test(self) -> bool:
        try:
            async with self._console_client() as client:
                resp = await client.get(f"{self._console_base}/api/3/administration/info", auth=self._console_auth())
            return resp.status_code == 200
        except Exception as e:
            log.warning("InsightVM console test failed: %s", type(e).__name__)
            return False

    async def _console_sync(self, db: AsyncSession) -> int:
        assets = await self._console_pages("/api/3/assets")
        vulns = await self._console_pages("/api/3/vulnerabilities")
        return await self._console_upsert_assets(assets, db) + await self._console_upsert_vulns(vulns, db)

    async def _console_pages(self, path: str) -> list[dict]:
        out, page = [], 0
        async with self._console_client() as client:
            while page <= 20:  # safety cap
                resp = await client.get(f"{self._console_base}{path}", auth=self._console_auth(),
                                        params={"page": page, "size": 500})
                resp.raise_for_status()
                data = resp.json()
                out.extend(data.get("resources", []))
                if page >= data.get("page", {}).get("totalPages", 1) - 1:
                    break
                page += 1
        return out

    async def _console_upsert_assets(self, assets: list[dict], db: AsyncSession) -> int:
        from api.core.device_match import add_source, find_device, host_os, remember_fqdn, type_from_os
        from api.core.device_tags import R7_MANAGED, r7_tags, sync_tags
        from api.models.device import Device, DeviceType

        count, tag_cache = 0, {}
        # Both feeds write the same Rapid7 tags, each replacing the device's set. The console's
        # tag API misses most tags the Cloud API returns (owners, apps, criticality), so with a
        # Cloud feed on, the console leaves tags and criticality to it instead of wiping them.
        own_tags = not await cloud_feeds_tags(db)
        for a in assets:
            hostname = a.get("hostName") or a.get("ip")
            if not hostname:
                continue
            dev = await find_device(db, hostname, ip=a.get("ip"), mac=a.get("mac"))
            if dev is None:
                dev = await claim_device(db, hostname[:253], device_type=DeviceType.unknown, source="rapid7_insightvm")
            # the console sends no scan time: with the Cloud feed on, its assessment time stands instead of "now"
            add_source(dev, "rapid7_insightvm", seen=own_tags)
            remember_fqdn(dev, a.get("hostName"))
            reported = (a.get("os") or "") if isinstance(a.get("os"), str) else (a.get("os") or {}).get("name")
            dev.os = host_os(dev.os, reported)   # WSL is a subsystem, not the host
            dev.device_type = type_from_os(dev.os, dev.device_type)
            if own_tags and a.get("tags") is not None:  # older shippers don't send tags; leave what's there
                names, crit = r7_tags(a["tags"])
                dev.criticality = crit
                await db.flush()
                await sync_tags(db, dev.id, names, R7_MANAGED, "rapid7_insightvm", tag_cache)
            count += 1
        await db.commit()
        return count

    async def _console_upsert_vulns(self, vulns: list[dict], db: AsyncSession) -> int:
        from sqlalchemy import select

        from api.models.vuln import Vulnerability

        count = 0
        for v in vulns:
            cves = v.get("cves", [])
            if not cves:
                continue
            if v.get("id") and v.get("severity"):   # the console's own check: its severity, for console findings
                mine = (await db.execute(select(Vulnerability).where(Vulnerability.source == "rapid7_insightvm",
                                                                     Vulnerability.source_vuln_id == v["id"]))).scalars().first()
                if mine is not None:
                    mine.severity = mine.severity or v["severity"]
                    continue
            cve_id = cves[0][:32]
            if (await db.execute(select(Vulnerability).where(Vulnerability.cve_id == cve_id))).scalars().first():
                continue
            cvss = (v.get("cvss") or {}).get("v3", {}).get("score") or (v.get("cvss") or {}).get("v2", {}).get("score") or 0.0
            db.add(Vulnerability(cve_id=cve_id, cvss_base=float(cvss), title=(v.get("title") or cve_id)[:512],
                                 description=(v.get("description") or {}).get("text") if isinstance(v.get("description"), dict) else v.get("description"),
                                 source="rapid7_insightvm", source_vuln_id=v.get("id"), cve_ids=[c[:32] for c in cves[:500]],
                                 severity=v.get("severity")))
            count += 1
        await db.commit()
        return count
