"""Splunk connector. Pulls alerts and pushes enriched risk context."""
from __future__ import annotations

import logging
import re

from sqlalchemy.ext.asyncio import AsyncSession

from api.core.ssrf import safe_client
from api.integrations.base import BaseConnector, register
from api.models.integration import Vendor

log = logging.getLogger("open-ctem.splunk")
SEARCH_MAX_SECONDS = 90   # one hunt search, at most
# Splunk's own words for a search that stopped early: its rows are only part of the answer
_PARTIAL = re.compile(r"auto-?finaliz|finalized|auto-?cancel|results (might|may) be incomplete|ended prematurely", re.I)


def legacy_ssl_mode(config: dict) -> str:
    """What an integration with no ssl_mode gets: http for an http:// URL, otherwise verified HTTPS. A
    self-signed Splunk fails with a clear error until "HTTPS (skip verify)" is picked explicitly."""
    if str(config.get("base_url", "")).startswith("http://") or str(config.get("no_ssl") or "").lower() in ("true", "1", "yes", "on"):
        return "http"
    return "https"


def new_ssl_mode(config: dict) -> str:
    """The SSL mode a new integration that didn't pick one starts with: verify the certificate."""
    return "http" if legacy_ssl_mode(config) == "http" else "https"


async def _due(db: AsyncSession, key: str, hours: int) -> bool:
    """True at most once per period (and records that it ran), so slow-changing work skips most syncs."""
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import select
    from api.models.settings import AppSetting
    row = (await db.execute(select(AppSetting).where(AppSetting.key == key))).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    try:
        last = datetime.fromisoformat(row.value) if row and row.value else None
    except ValueError:
        last = None
    if last and last.tzinfo and now - last < timedelta(hours=hours):
        return False
    row = row or AppSetting(key=key, is_sensitive=False)
    row.value = now.isoformat()
    db.add(row)
    await db.commit()
    return True


@register(Vendor.splunk)
class SplunkConnector(BaseConnector):

    async def test_connection(self) -> bool:
        try:
            async with safe_client(verify=self._verify) as client:
                resp = await client.get(
                    f"{self._base}/services/server/info",
                    auth=(self._username, self._password),
                    params={"output_mode": "json"},
                )
            return resp.status_code == 200
        except Exception as e:
            log.warning("Splunk test failed: %s", e)
            return False

    async def sync(self, db: AsyncSession) -> int:
        self.warnings: list[str] = []
        try:
            alerts = await self._fetch_notable_events()
        except Exception as e:
            if self._verify and "CERTIFICATE_VERIFY_FAILED" in str(e):
                raise RuntimeError("Splunk's TLS certificate could not be verified; give Splunk a trusted "
                                   "certificate, or pick SSL mode \"HTTPS (skip verify)\" on this integration "
                                   "to accept a self-signed one") from None
            raise
        await self._cache_threats(alerts, db)
        try:   # Microsoft 365 role changes in plain words (api/integrations/m365_audit.py); never fails the sync
            from api.integrations.m365_audit import enrich
            await enrich(self, db)
        except Exception as e:  # noqa: BLE001
            log.warning("Microsoft 365 audit lookups skipped: %s", type(e).__name__)
        try:   # cloud instances its GuardDuty findings describe (api/integrations/siem_cloud_instances.py)
            from api.integrations.siem_cloud_instances import refresh as cloud_instances
            await cloud_instances(self, db)
        except Exception as e:  # noqa: BLE001 -- alerts are saved; the inventory waits for the next read
            await db.rollback()
            log.warning("cloud instances from GuardDuty skipped: %s", type(e).__name__)
        # The map and the host list change slowly; a sync every few minutes mustn't re-read all of Splunk each time
        if await _due(db, "splunk_schema_mapped_at", hours=24):
            from api.hunt.schema import refresh_schema
            await refresh_schema(self, db)   # map what lives where first: the catalog is built from that map
            await self._refresh_spl_catalog(db)
        if await _due(db, "splunk_hosts_checked_at", hours=1):
            from api.integrations.splunk_hosts import record_hosts
            await record_hosts(self, db)   # which hosts send logs, for the agent coverage widgets
        return len(alerts)

    async def run_search(self, spl: str, earliest: str = "-7d", latest: str = "now",
                         max_rows: int = 200, strict: bool = False) -> list[dict]:
        """Run one already-vetted SPL search and hand back its result rows. strict: raise when Splunk says the search
        failed or stopped early, for callers that draw conclusions from what's missing (Investigate)."""
        params = {
            "search": spl, "output_mode": "json", "exec_mode": "oneshot",
            "count": max_rows, "earliest_time": earliest, "latest_time": latest,
            # Splunk finalizes the search after this long, the same moment CTEM stops waiting for it: a heavy search
            # (or one steered to "all time") can't keep running on the search head after CTEM has given up. CTEM waits
            # 20 seconds longer than that, so the rows Splunk found by then arrive instead of a timeout with nothing
            "max_time": SEARCH_MAX_SECONDS,
        }
        async with safe_client(verify=self._verify) as client:
            resp = await client.post(
                f"{self._base}/services/search/jobs",
                auth=(self._username, self._password), data=params, timeout=float(SEARCH_MAX_SECONDS + 20),
            )
            resp.raise_for_status()
        body = resp.json()
        for m in (body.get("messages") or []) if strict else []:   # never hand back rows from a search Splunk says failed or cut short
            kind, text = str((m or {}).get("type") or "").upper(), str((m or {}).get("text") or "")
            if kind in ("FATAL", "ERROR") or (kind in ("WARN", "WARNING") and _PARTIAL.search(text)):
                raise RuntimeError("Splunk returned an incomplete result")
        return body.get("results", [])[:max_rows]

    def jobs(self):
        """Hunt searches as Splunk jobs that can outlast one request (api/integrations/splunk_jobs.py)."""
        from api.integrations.splunk_jobs import SplunkJobs
        return SplunkJobs(self)

    async def list_indexes(self) -> list[dict]:
        return await self._list_indexes()

    async def _fetch_notable_events(self) -> list[dict]:
        """Run the configured SPL query with a rolling lookback window."""
        lookback = max(1, min(int(self.config.get("lookback_minutes", 5)), 1440))
        max_events = max(1, min(int(self.config.get("max_events", 500)), 5000))
        query = self.config.get(
            "notable_query",
            "search index=wineventlog OR index=crowdstrike OR index=guardicore | table _time, host, source, _raw",
        )
        # Same read-only gate as every hunt search, with room for one query that covers every source
        from api.hunt.spl_guard import NOTABLE_SPL_LEN, vet_spl
        try:
            query = vet_spl(query, max_rows=max_events, max_len=NOTABLE_SPL_LEN)
        except ValueError as exc:
            raise RuntimeError(f"The SPL Query can't run: {exc}") from None

        job_params: dict = {
            "search": query,
            "output_mode": "json",
            "exec_mode": "oneshot",
            "count": max_events,
            "max_time": 55,   # Splunk stops the search when CTEM stops waiting for it
        }
        # Inject lookback as job-level time range only when the SPL has no inline earliest=
        if "earliest=" not in query and "earliest_time=" not in query:
            job_params["earliest_time"] = f"-{lookback}m@m"
            job_params["latest_time"] = "now"

        async with safe_client(verify=self._verify) as client:
            resp = await client.post(
                f"{self._base}/services/search/jobs",
                auth=(self._username, self._password),
                data=job_params,
                timeout=60.0,
            )
            resp.raise_for_status()
        results = resp.json().get("results", [])
        log.debug("Splunk fetch: lookback=%dm max=%d got=%d", lookback, max_events, len(results))
        return results

    async def _cache_threats(self, events: list[dict], db: AsyncSession) -> None:
        from api.models.settings import AppSetting
        from sqlalchemy import select
        import json

        import hashlib
        # Only real notables become alerts; raw events are searched live by the hunt
        events = [e for e in events if e.get("search_name") or e.get("urgency") or e.get("description")]
        for ev in events[:200]:
            # _serial is just the row number in this search, so hash the event itself
            ident = ev.get("event_id") or hashlib.sha256(
                f"{ev.get('_time')}|{ev.get('host')}|{ev.get('_raw')}".encode()
            ).hexdigest()[:32]
            key = f"threat_alert_splunk_{ident}"
            payload = {
                "source": "splunk",
                "id": key,
                "severity": ev.get("urgency", ""),
                "hostname": ev.get("dest") or ev.get("src") or ev.get("host"),
                "description": ev.get("search_name") or ev.get("description"),
                "raw": {k: v for k, v in ev.items() if not k.startswith("_")},
            }
            result = await db.execute(select(AppSetting).where(AppSetting.key == key))
            setting = result.scalar_one_or_none() or AppSetting(key=key, is_sensitive=False)
            try:   # keep what was looked up for it (api/integrations/m365_audit.py): it's looked up once
                old = json.loads(setting.value) if setting.value else {}
            except ValueError:
                old = {}
            if isinstance(old, dict) and "m365" in old:
                payload["m365"] = old["m365"]
            setting.value = json.dumps(payload)
            db.add(setting)
        await db.commit()

    async def _refresh_spl_catalog(self, db: AsyncSession, indexes: list[dict] | None = None) -> None:
        """
        Introspect Splunk indexes and auto-generate a SOC-ready SPL search catalog.
        Stores the result as 'splunk_spl_catalog' AppSetting (consumed by /hunt/splunk/catalog).
        """
        import json
        if indexes is None:
            indexes = await self._list_indexes()
        from api.hunt.catalog import build_spl_catalog
        from api.hunt.schema import load_schema
        catalog = build_spl_catalog(indexes, await load_schema(db))
        from api.models.settings import AppSetting
        from sqlalchemy import select
        result = await db.execute(select(AppSetting).where(AppSetting.key == "splunk_spl_catalog"))
        setting = result.scalar_one_or_none() or AppSetting(key="splunk_spl_catalog", is_sensitive=False)
        setting.value = json.dumps(catalog)
        db.add(setting)
        await db.commit()
        log.info("SPL catalog rebuilt: %d searches", len(catalog))

    async def _list_indexes(self) -> list[dict]:
        async with safe_client(verify=self._verify) as client:
            resp = await client.get(
                f"{self._base}/services/data/indexes",
                auth=(self._username, self._password),
                params={"output_mode": "json", "count": 100},
            )
        if resp.status_code != 200:
            return []
        entries = resp.json().get("entry", [])
        indexes = []
        for e in entries:
            content = e.get("content", {})
            indexes.append({
                "name": e.get("name"),
                "totalEventCount": content.get("totalEventCount", 0),
                "currentDBSizeMB": content.get("currentDBSizeMB", 0),
                "minTime": content.get("minTime"),
                "maxTime": content.get("maxTime"),
            })
        return indexes

    @property
    def _ssl_mode(self) -> str:
        """
        ssl_mode values:
          'https'          -- HTTPS + verify cert (default for new configs)
          'https_no_verify' -- HTTPS + skip cert check (self-signed certs)
          'http'           -- plain HTTP, no TLS
        Unset: http for an http:// base_url, otherwise https (verify).
        """
        mode = self.config.get("ssl_mode", "")
        if mode in ("https", "https_no_verify", "http"):
            return mode
        return legacy_ssl_mode(self.config)

    @property
    def _verify(self) -> bool:
        return self._ssl_mode == "https"

    @property
    def _base(self) -> str:
        scheme = "http" if self._ssl_mode == "http" else "https"
        # Accept either a full base_url from the UI or host+port separately
        if "base_url" in self.config:
            url = self.config["base_url"].rstrip("/")
            if url.endswith("/services"):
                url = url[:-9]
            # Normalize scheme to match ssl_mode
            if url.startswith("http://") or url.startswith("https://"):
                url = scheme + "://" + url.split("://", 1)[1]
            return url
        host = self.config["host"]
        port = self.config.get("port", 8089)
        return f"{scheme}://{host}:{port}"

    @property
    def _username(self) -> str:
        return self.config.get("username") or self.config.get("user", "admin")

    @property
    def _password(self) -> str:
        return self.config.get("password") or self.config.get("api_key", "")
