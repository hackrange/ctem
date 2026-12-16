"""A read-only Microsoft Graph client for the Azure integration's Entra ID reads (api/integrations/entra.py). It signs in
with the integration's own app registration and only ever sends GET requests to Graph, following paging links only on
the same Graph host. Missing permissions are named, never Graph's response text."""
from __future__ import annotations

import asyncio
import logging
from urllib.parse import urlsplit

log = logging.getLogger("open-ctem.entra")

GRAPH = {"public": ("https://login.microsoftonline.com", "https://graph.microsoft.com"),
         "usgov": ("https://login.microsoftonline.us", "https://graph.microsoft.us")}
MAX_PAGES = 200
TRIES = 3


class MissingPermission(Exception):
    """The app registration lacks the Graph permission an area needs (403): that area is skipped, the rest go on."""


class Graph:
    def __init__(self, config: dict, client, sleep=asyncio.sleep):
        self.login, self.base = GRAPH[str(config.get("azure_cloud") or "public")]
        self.config, self.client, self.token, self._sleep = config, client, None, sleep

    async def auth(self) -> None:
        r = await self.client.post(f"{self.login}/{self.config['tenant_id']}/oauth2/v2.0/token", data={
            "grant_type": "client_credentials", "client_id": self.config["client_id"],
            "client_secret": self.config["client_secret"], "scope": f"{self.base}/.default"})
        r.raise_for_status()
        self.token = r.json()["access_token"]

    async def get(self, path_or_url: str, area: str = "") -> dict:
        url = path_or_url if path_or_url.startswith("https://") else f"{self.base}{path_or_url}"
        if urlsplit(url).hostname != urlsplit(self.base).hostname:
            raise ValueError("not a Microsoft Graph address")
        for attempt in range(TRIES):
            r = await self.client.get(url, headers={"Authorization": f"Bearer {self.token}", "ConsistencyLevel": "eventual"})
            if r.status_code == 403:
                raise MissingPermission(area or path_or_url.split("?")[0])
            if r.status_code in (429, 503, 504) and attempt < TRIES - 1:
                try:
                    wait = min(30.0, float(r.headers.get("Retry-After") or 2 ** (attempt + 1)))
                except ValueError:
                    wait = 2.0
                await self._sleep(wait)
                continue
            r.raise_for_status()
            return r.json()
        r.raise_for_status()   # pragma: no cover -- the loop returns or raises
        return {}

    async def all(self, path: str, area: str = "") -> list[dict]:
        """Every row of a list, page by page, on the Graph host only."""
        out, url = [], path
        for _ in range(MAX_PAGES):
            body = await self.get(url, area)
            out += body.get("value") or []
            url = body.get("@odata.nextLink")
            if not url or not str(url).startswith("https://") or urlsplit(url).hostname != urlsplit(self.base).hostname:
                break
        return out
