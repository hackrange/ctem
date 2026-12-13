"""Shodan: what the internet has already seen on our public addresses (open ports, the CVEs Shodan lists), without
CTEM sending anything to those addresses. Read only: GETs on api.shodan.io, one host lookup per current public
address of ours (the External Attack Surface list), about one a second, which uses no query credits.

Shodan takes the key in the query string, so a filter on the HTTP client's logger blanks it in every log line."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.ssrf import safe_client
from api.integrations.base import BaseConnector, register
from api.models.integration import Vendor

log = logging.getLogger("open-ctem.shodan")
API = "https://api.shodan.io"
PER_RUN, PACE, MAX_BODY = 1000, 1.05, 2 * 1024 * 1024
_KEY = re.compile(r"^[A-Za-z0-9]{20,64}$")
# also a storage link's signature (a download link MaxMind hands out is good for an hour)
_SECRET_QS = re.compile(r"((?:^|[?&])(?:key|api_key|apikey|token|x-amz-signature|x-amz-credential|signature)=)[^&\s\"']+", re.I)
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


class _RedactKey(logging.Filter):
    """The HTTP client logs each request's URL: never with a key in it."""
    def filter(self, record: logging.LogRecord) -> bool:
        if record.args:
            record.args = tuple(_SECRET_QS.sub(r"\1[redacted]", str(a)) if isinstance(a, (str, httpx.URL)) else a
                                for a in (record.args if isinstance(record.args, tuple) else (record.args,)))
        return True


_FILTER = _RedactKey()
if not any(isinstance(f, _RedactKey) for f in logging.getLogger("httpx").filters):
    logging.getLogger("httpx").addFilter(_FILTER)


def check_config(config: dict) -> None:
    key = str(config.get("api_key") or "").strip()
    if key and not _KEY.match(key):
        raise ValueError("A Shodan API key is letters and digits")


async def _only_shodan(request: httpx.Request) -> None:
    if request.method != "GET" or request.url.scheme != "https" or request.url.host != "api.shodan.io":
        raise httpx.RequestError("Shodan lookup refused a request outside Shodan's API")


def summarize(body: dict) -> dict:
    """The parts kept: open ports, CVE ids, when Shodan last saw it. Banners and everything else are dropped."""
    ports = sorted({int(p) for p in (body.get("ports") or []) if isinstance(p, int) and 0 < p < 65536})
    vulns = body.get("vulns") or []
    vulns = sorted({str(v) for v in (vulns if isinstance(vulns, list) else list(vulns)) if _CVE.match(str(v))})[:100]
    return {"ports": [str(p) for p in ports], "detail": {"vulns": vulns, "last_update": str(body.get("last_update") or "")[:32]}}


@register(Vendor.shodan)
class ShodanConnector(BaseConnector):
    """Config: api_key."""

    def _key(self) -> str:
        check_config(self.config)
        key = str(self.config.get("api_key") or "").strip()
        if not key:
            raise ValueError("Add the Shodan API key")
        return key

    def _client(self) -> httpx.AsyncClient:
        return safe_client(timeout=30.0, event_hooks={"request": [_only_shodan]})

    async def _get(self, client: httpx.AsyncClient, path: str, **params) -> httpx.Response:
        return await client.get(API + path, params={"key": self._key(), **params})

    async def test_connection(self) -> bool:
        try:
            async with self._client() as client:
                return (await self._get(client, "/api-info")).status_code == 200
        except Exception as e:  # noqa: BLE001 -- the card shows it failed; the log has why
            log.warning("Shodan test failed: %s", type(e).__name__)
            return False

    async def sync(self, db: AsyncSession) -> int:
        from api.core import attack_surface as surf
        from api.core import outside_check as oc
        addrs = oc.targets(await surf.build(db))[:PER_RUN]
        found: dict[str, dict] = {}
        complete = True
        async with self._client() as client:
            for n, ip in enumerate(addrs):
                if not ipaddress.ip_address(ip).is_global:
                    continue
                if n:
                    await asyncio.sleep(PACE)
                r = await self._get(client, f"/shodan/host/{ip}", minify="true")
                if r.status_code == 404:          # Shodan has nothing on it
                    found[ip] = {"ports": [], "detail": {"vulns": []}}
                    continue
                if r.status_code in (401, 403):
                    raise RuntimeError("Shodan refused the API key")
                if r.status_code == 429 or r.status_code >= 500 or len(r.content) > MAX_BODY:
                    log.warning("Shodan stopped at %d of %d addresses (HTTP %d)", n, len(addrs), r.status_code)
                    complete = False
                    break
                if r.status_code != 200:
                    continue
                try:
                    found[ip] = summarize(r.json())
                except ValueError:
                    continue
        await oc.store(db, "shodan", found, prune=complete and len(addrs) < PER_RUN)
        await db.commit()
        return sum(1 for v in found.values() if v["ports"])
