"""Guardicore (Akamai Guardicore Segmentation) connector: assets with their labels, incidents, and the segmentation
rules that cover each device (api/integrations/guardicore_policy.py). GETs only, after the sign-in POST (a refresh token first, then the password). Each list
tries the v4.0 API first and falls back to v3.0 on an older server."""
from __future__ import annotations

import logging
import re

from sqlalchemy.ext.asyncio import AsyncSession

from api.core.ssrf import safe_client
from api.integrations.base import BaseConnector, register
from api.models.integration import Vendor
from api.core.device_match import add_source, find_device, host_os, type_from_os
from api.core.device_claim import claim_device

log = logging.getLogger("open-ctem.guardicore")
PAGE = 1000
MAX_ASSETS = 200_000   # a runaway answer stops here, with a warning on the card
MAX_PAGES = MAX_ASSETS // PAGE + 10   # and a trickle (one new asset per full page) stops here
# (path, paging style, extra params): v4.0 first, then v3.0
# Powered-on assets only: Guardicore keeps every asset it ever saw, off and deleted ones included
ASSETS = (("/api/v4.0/assets", "start_at", {"expand": "labels", "status": "on"}), ("/api/v3.0/assets", "offset", {"status": "on"}))
RULES = (("/api/v4.0/visibility/policy/rules", "start_at", {}), ("/api/v3.0/visibility/policy/rules", "offset", {}))
LABEL_GROUPS = (("/api/v4.0/label-groups", "offset", {}), ("/api/v3.0/visibility/label-groups", "offset", {}))
# Enforcement mode lives on the agent list, not on the asset
# status is a filter there, not a field: an agent that isn't online isn't listed, so its host can't count as enforcing
AGENTS = (("/api/v4.0/agents", "offset_max",
           {"fields": "asset_id,enforcement_mode,enforcement_operating_mode,alerts", "status": "ONLINE"}),)
INCIDENT_DAYS = 7


def _os(asset: dict) -> str | None:
    """The asset's OS name. Centra versions spell it differently: a plain "os" string or an "os_info" object."""
    info = asset.get("os_info")
    if isinstance(info, dict):
        for k in ("full_name", "os_display_name", "type"):
            if isinstance(info.get(k), str) and info[k].strip():
                return info[k].strip()[:128]
    v = asset.get("os")
    return v.strip()[:128] if isinstance(v, str) and v.strip() else None


def _access_token(resp) -> str | None:
    """The access token from a 200 sign-in answer, else None."""
    if resp.status_code != 200:
        return None
    try:
        tok = resp.json().get("access_token")
    except (ValueError, AttributeError):
        return None
    return tok if isinstance(tok, str) and tok else None


def _reason(resp) -> str:
    """Guardicore's own reason for a refusal ("In order to continue you must set a new password"), cleaned and
    capped, or nothing."""
    try:
        body = resp.json()
    except ValueError:
        return ""
    if not isinstance(body, dict):
        return ""
    text = next((body[k] for k in ("description", "error", "message") if isinstance(body.get(k), str) and body[k].strip()), "")
    text = re.sub(r"[^\x20-\x7e]", " ", text).strip()[:160]
    return f": {text}" if text else ""


@register(Vendor.guardicore)
class GuardicoreConnector(BaseConnector):

    async def test_connection(self) -> bool:
        try:
            token = await self._get_token()
            return bool(token)
        except Exception as e:
            log.warning("Guardicore test failed: %s", e)
            return False

    async def sync(self, db: AsyncSession) -> int:
        import httpx
        self.warnings: list[str] = []
        try:
            token = await self._get_token()
            assets = await self._list_assets(token)
        except httpx.HTTPStatusError as e:   # say why, in Guardicore's words (never the token, never the URL)
            raise RuntimeError(f"Guardicore answered {e.response.status_code}{_reason(e.response)}") from None
        incidents = await self._list_incidents(token)
        count = await self._upsert(assets, db)
        await self._cache_incidents(incidents, db)
        await self._policy(token, assets, db)
        return count

    async def _policy(self, token: str, assets: list[dict], db: AsyncSession) -> None:
        """The rules covering each device. A failure keeps the last rules, which stop counting after a week."""
        import httpx

        from api.integrations import guardicore_policy as gp
        try:
            rules = await self._pages(token, RULES)
            if rules is None:
                self.warnings.append("this Guardicore has no policy rules API, so segmentation can't lower risk scores")
                return
            groups_raw = await self._pages(token, LABEL_GROUPS) or []
            groups = gp.groups_of(groups_raw)
            try:
                agents = gp.agents_of(await self._pages(token, AGENTS) or [])
            except httpx.HTTPStatusError as e:   # without it no host counts as enforcing: no discount, but a listing
                agents = {}
                self.warnings.append(f"couldn't read agents' enforcement mode (Guardicore answered {e.response.status_code}); "
                                     "segmentation won't lower scores")
            for a in assets:
                a["_enforcement"] = agents.get(str(a.get("id") or ""))
            index = gp.Index(rules, groups, members=gp.has_memberships(assets))
            rows, unjudged = gp.per_device(index, assets, getattr(self, "_devices", {}))
            await gp.store(db, rows)
            try:   # the Firewall tab's listing; scoring's rows are already in
                await gp.store_views(db, gp.views(rules, groups_raw, groups, assets, getattr(self, "_devices", {})))
            except Exception:
                await db.rollback()
                log.warning("Guardicore rule listing failed", exc_info=True)
                self.warnings.append("couldn't list the segmentation rules for the Firewall tab; the last listing stays for up to a week")
            if index.skipped:
                self.warnings.append(f"{index.skipped} rule target(s) name label groups that couldn't be read; "
                                     "their blocks don't lower scores")
            if unjudged:
                self.warnings.append(f"{unjudged:,} asset(s) don't report an agent enforcing policy, "
                                     "so their rules don't lower scores")
        except Exception as e:   # the assets are in; keep the last rules, which stop counting after a week
            await db.rollback()
            code = e.response.status_code if isinstance(e, httpx.HTTPStatusError) else None
            log.warning("Guardicore segmentation rules failed: %s", type(e).__name__, exc_info=True)
            self.warnings.append(f"couldn't read segmentation rules{f' (Guardicore answered {code})' if code else ''}; "
                                 "the last ones stay for up to a week")

    async def _get_token(self) -> str:
        """An access token. A refresh token (issued on the management server, revoked there too) comes first: it
        doesn't expire with the account's password. The username and password are the fallback, and the only way in
        when no refresh token is saved."""
        import httpx
        refresh = str(self.config.get("refresh_token") or "").strip()
        has_password = bool(self.config.get("username") and self.config.get("password"))
        if not refresh and not has_password:
            raise ValueError("Guardicore signs in with a refresh token or a username and password: edit the integration and add them")
        if refresh:
            async with safe_client() as client:
                resp = await client.post(f"{self._base}/api/v3.0/authenticate/refresh",
                                         headers={"Authorization": f"Bearer {refresh}"})
            token = _access_token(resp)
            if token:
                return token
            if not has_password:
                raise RuntimeError(f"Guardicore refused the refresh token{_reason(resp)}: issue a new one and save it")
            log.warning("Guardicore refresh token refused (%s); signing in with the password", resp.status_code)
            self.warnings = [*getattr(self, "warnings", []),
                             f"Guardicore refused the refresh token ({resp.status_code}), so CTEM signed in with the "
                             "password; issue a new refresh token"]
        async with safe_client() as client:
            resp = await client.post(
                f"{self._base}/api/v3.0/authenticate",
                json={"username": self.config["username"], "password": self.config["password"]},
            )
        token = _access_token(resp)
        if not token:
            raise httpx.HTTPStatusError(f"Guardicore sign-in answered {resp.status_code}", request=resp.request, response=resp)
        return token

    async def _list_assets(self, token: str) -> list[dict]:
        out = await self._pages(token, ASSETS)
        if out is None:
            raise RuntimeError("Guardicore answered 404 for its assets list on both the v4.0 and v3.0 API")
        # a server that ignores the filter still says each asset's status: off and deleted ones aren't devices
        return [a for a in out if str(a.get("status") or "on").lower() == "on"]

    async def _pages(self, token: str, tries) -> list[dict] | None:
        """Every object from the first of these endpoints the server has (None when it has none of them)."""
        async with safe_client() as client:
            for path, style, extra in tries:
                out = await self._page_through(client, token, path, style, extra)
                if out is not None:
                    return out
        return None

    async def _page_through(self, client, token, path, style, extra) -> list[dict] | None:
        """A page at a time. Ends on a short page, at the reported total, or when a page brings nothing new (a
        server that ignores the offset would otherwise hand back page one forever)."""
        out, seen, at = [], set(), 0
        for _ in range(MAX_PAGES):
            params = {**extra, **({"limit": PAGE, "offset": at} if style == "offset" else
                                  {"max_results": PAGE, "offset": at} if style == "offset_max" else {"max_results": PAGE, "start_at": at})}
            resp = await client.get(f"{self._base}{path}", headers={"Authorization": f"Bearer {token}"}, params=params)
            if resp.status_code == 404 and at == 0:
                return None
            resp.raise_for_status()
            body = resp.json()
            page = [a for a in body.get("objects") or [] if isinstance(a, dict)]
            fresh = [a for a in page if str(a.get("id") or a.get("name")) not in seen]
            seen.update(str(a.get("id") or a.get("name")) for a in fresh)
            out += fresh
            total = body.get("total_count", body.get("total"))
            if len(out) >= MAX_ASSETS:
                self.warnings = [*getattr(self, "warnings", []), f"stopped at {MAX_ASSETS:,} objects from {path}"]
                return out[:MAX_ASSETS]
            if len(page) < PAGE or not fresh or (isinstance(total, int) and len(out) >= total):
                return out
            at += len(page)
        self.warnings = [*getattr(self, "warnings", []), f"stopped after {MAX_PAGES:,} pages of {path}"]
        return out

    async def _list_incidents(self, token: str) -> list[dict]:
        """Recent incidents (the list is v3.0 only, and wants a time window in epoch milliseconds). Optional: a
        refusal is a note on the card, never the end of the sync."""
        import time

        import httpx
        now = int(time.time() * 1000)
        try:
            async with safe_client() as client:
                resp = await client.get(f"{self._base}/api/v3.0/incidents", headers={"Authorization": f"Bearer {token}"},
                                        params={"from_time": now - INCIDENT_DAYS * 86_400_000, "to_time": now, "limit": 500})
            if resp.status_code == 404:
                return []
            resp.raise_for_status()
            body = resp.json()
        except (httpx.HTTPError, ValueError) as e:
            code = e.response.status_code if isinstance(e, httpx.HTTPStatusError) else None
            log.warning("Guardicore incidents failed: %s", type(e).__name__)
            self.warnings = [*getattr(self, "warnings", []),
                             f"couldn't read incidents{f' (Guardicore answered {code})' if code else ''}; assets and rules still synced"]
            return []
        objs = body.get("objects") if isinstance(body, dict) else None
        return [i for i in objs if isinstance(i, dict)] if isinstance(objs, list) else []

    async def _upsert(self, assets: list[dict], db: AsyncSession) -> int:
        from api.models.device import Device, DeviceType
        from api.models.device import DeviceTag
        from sqlalchemy import select

        # Ensure the segmentation tag exists
        from api.core.device_tags import tag_id
        tid = await tag_id(db, "network:guardicore", "guardicore")   # safe when another sync makes it at the same moment

        count = 0
        self._devices: dict[str, str] = {}   # Guardicore asset id: CTEM device id, for the policy step
        for a in assets:
            name = a.get("name") or a.get("id")
            if not name:
                continue
            dev = await find_device(db, name)
            if dev is None:
                # Guardicore protects workstations too: the OS and the device-type evidence decide, not "server"
                dev = await claim_device(db, name[:253], device_type=DeviceType.unknown, source="guardicore")
                await db.flush()
            add_source(dev, "guardicore")
            os_name = _os(a)
            if os_name:
                dev.os = host_os(dev.os, os_name)   # an EDR's or scanner's OS wins; Guardicore fills a gap
                dev.device_type = type_from_os(dev.os, dev.device_type)

            # Mark as network-segmented by Guardicore
            tag_check = await db.execute(
                select(DeviceTag).where(DeviceTag.device_id == dev.id, DeviceTag.tag_id == tid)
            )
            if tag_check.scalar_one_or_none() is None:
                db.add(DeviceTag(device_id=dev.id, tag_id=tid))

            if a.get("id") and dev.id:
                self._devices[str(a["id"])] = str(dev.id)
            count += 1

        await db.commit()
        return count

    async def _cache_incidents(self, incidents: list[dict], db: AsyncSession) -> None:
        from api.models.settings import AppSetting
        from sqlalchemy import select
        import json

        from api.integrations.guardicore_incidents import alert
        for inc in incidents[:200]:
            if not isinstance(inc.get("id"), str) or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", inc["id"]):
                continue   # the id is the alert's key and its page's address
            key = f"threat_alert_guardicore_{inc['id']}"
            payload = alert(inc)
            result = await db.execute(select(AppSetting).where(AppSetting.key == key))
            setting = result.scalar_one_or_none() or AppSetting(key=key, is_sensitive=False)
            setting.value = json.dumps(payload)
            db.add(setting)
        await db.commit()

    @property
    def _base(self) -> str:
        """The management URL (base_url, checked like every other when saved); "host" is how it was set before."""
        from urllib.parse import urlsplit
        url = str(self.config.get("base_url") or "").strip().rstrip("/")
        if url:
            u = urlsplit(url)
            if u.scheme != "https" or not u.hostname or u.username or u.password:
                raise ValueError("Guardicore's management URL must be https://<host>")
            return f"https://{u.netloc}"
        if self.config.get("host"):
            return f"https://{self.config['host']}"
        raise ValueError("Guardicore has no management URL: edit the integration and add it")
