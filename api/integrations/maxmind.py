"""MaxMind GeoLite2 ASN: a free, weekly-updated database of which network carries each public address, so the
External Attack Surface names each address's ISP without sending any address out (api/enrichment/asn.py).

What it does: GETs the published SHA-256 of the latest GeoLite2-ASN archive from download.maxmind.com, and only when
that changed, GETs the archive (MaxMind redirects to its storage; the safe client drops the account credentials on a
redirect to another host), checks it against the SHA-256, opens it in memory and stores the .mmdb in CTEM's database.
Nothing is sent but the account ID and license key, to MaxMind only. MaxMind allows 30 GeoLite downloads a day: a
weekly schedule is plenty (it publishes twice a week)."""
from __future__ import annotations

import hashlib
import logging
import re

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.ssrf import safe_client
from api.enrichment import asn
from api.integrations.base import BaseConnector, register
from api.models.integration import Vendor

log = logging.getLogger("open-ctem.maxmind")
URL = f"https://download.maxmind.com/geoip/databases/{asn.EDITION}/download"
STORAGE = ".r2.cloudflarestorage.com"     # where download.maxmind.com redirects a download
MAX_ARCHIVE = 96 * 1024 * 1024
_ACCOUNT = re.compile(r"^[0-9]{1,12}$")
_KEY = re.compile(r"^[A-Za-z0-9_]{16,64}$")
_SHA = re.compile(r"^([0-9a-f]{64})\b")


def check_config(config: dict) -> None:
    """Shape only, before it's saved: a numeric account ID and a license key."""
    if not _ACCOUNT.match(str(config.get("account_id") or "").strip()):
        raise ValueError("The MaxMind account ID is a number (Account > Account Information)")
    key = str(config.get("license_key") or "").strip()
    if key and not _KEY.match(key):
        raise ValueError("The license key should be letters, digits and underscores")


async def _only_maxmind(request: httpx.Request) -> None:
    host = request.url.host or ""
    if request.method != "GET" or request.url.scheme != "https" or not (host == "download.maxmind.com" or host.endswith(STORAGE)):
        raise httpx.RequestError(f"MaxMind download refused a request outside MaxMind: {request.method} {host}")


@register(Vendor.maxmind)
class MaxMindConnector(BaseConnector):
    """Config: account_id, license_key (a GeoLite license key)."""

    def _auth(self) -> httpx.BasicAuth:
        check_config(self.config)
        if not self.config.get("license_key"):
            raise ValueError("Add the MaxMind license key")
        return httpx.BasicAuth(str(self.config["account_id"]).strip(), str(self.config["license_key"]).strip())

    async def _published_sha(self, client: httpx.AsyncClient) -> str:
        r = await client.get(URL, params={"suffix": "tar.gz.sha256"}, auth=self._auth())
        if r.status_code in (401, 403):
            raise RuntimeError("MaxMind refused the account ID or license key")
        if r.status_code != 200 or len(r.content) > 4096:
            raise RuntimeError(f"MaxMind answered HTTP {r.status_code}")
        m = _SHA.match(r.text.strip().lower())
        if not m:
            raise RuntimeError("MaxMind's checksum file wasn't in the expected form")
        return m.group(1)

    async def _archive(self, client: httpx.AsyncClient) -> bytes:
        buf = bytearray()
        async with client.stream("GET", URL, params={"suffix": "tar.gz"}, auth=self._auth()) as r:
            if r.status_code != 200:
                raise RuntimeError(f"MaxMind download answered HTTP {r.status_code}")
            async for chunk in r.aiter_bytes():
                buf += chunk
                if len(buf) > MAX_ARCHIVE:
                    raise RuntimeError("the MaxMind download is larger than expected")
        return bytes(buf)

    def _client(self) -> httpx.AsyncClient:
        return safe_client(timeout=120.0, event_hooks={"request": [_only_maxmind]})

    async def test_connection(self) -> bool:
        try:
            async with self._client() as client:
                return bool(await self._published_sha(client))
        except Exception as e:  # noqa: BLE001 -- the card shows it failed; the log has why
            log.warning("MaxMind test failed: %s", type(e).__name__)
            return False

    async def sync(self, db: AsyncSession) -> int:
        async with self._client() as client:
            want = await self._published_sha(client)
            if want == await asn.stored_sha(db):
                return 0   # already the latest copy: no download counted against the daily limit
            blob = await self._archive(client)
        if hashlib.sha256(blob).hexdigest() != want:
            raise RuntimeError("the MaxMind download didn't match its published SHA-256; kept the copy we had")
        data = asn.extract(blob)
        built = asn.validate(data)
        await asn.store(db, want, data, built)
        log.info("MaxMind %s updated: built %s, %d bytes", asn.EDITION, built.date(), len(data))
        return 1
