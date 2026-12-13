"""Checking an integration's settings before they're saved (api/routes/integrations.py): its address, and what each
vendor's connector needs, so a bad value is a 400 with the reason instead of a failed sync later."""
from __future__ import annotations

import logging
import re
from urllib.parse import urlparse

from fastapi import HTTPException

from api.models.integration import Vendor

log = logging.getLogger("open-ctem.integrations")
_JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")   # a signed JWT: three base64url parts


def _validate_base_url(url: str) -> None:
    """Reject non-http(s) or SSRF-unsafe destinations. Respects SSRF_BYPASS_HOSTS."""
    if not url:
        return
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http"):
        raise HTTPException(400, "base_url must use http or https")
    from api.core.ssrf import SSRFBlocked, SSRFUnresolvable, _resolve_and_validate
    try:
        _resolve_and_validate(parsed.hostname or "")
    except SSRFUnresolvable:
        pass  # not in DNS yet; safe_client re-checks on every request
    except SSRFBlocked as exc:
        log.warning("rejected base_url: %s", exc)
        raise HTTPException(400, "base_url is not an allowed destination") from exc


def _check_vendor_config(vendor: Vendor, config: dict) -> None:
    """Per-vendor checks before a config is stored. Bedrock and the clouds have no URL at all: the region
    (or cloud name) picks AWS's, Azure's or Oracle's own endpoint."""
    if vendor == Vendor.splunk:
        query = str(config.get("notable_query") or "").strip()
        if query:   # blank keeps the built-in default; anything else must pass the read-only gate it runs behind
            from api.hunt.spl_guard import NOTABLE_SPL_LEN, vet_spl
            try:
                vet_spl(query, max_len=NOTABLE_SPL_LEN)
            except ValueError as exc:
                raise HTTPException(400, f"The SPL Query can't run here: {exc}") from exc
        return
    if vendor == Vendor.guardicore:
        url = str(config.get("base_url") or "")
        if (url and not url.startswith("https://")) or (not url and not config.get("host")):
            raise HTTPException(400, "Guardicore needs its management URL, starting with https://")
        refresh = str(config.get("refresh_token") or "").strip()
        if refresh and refresh != "__REDACTED__" and not _JWT.fullmatch(refresh):
            raise HTTPException(400, "The Guardicore refresh token doesn't look like one: paste the whole token")
        if not refresh and (not config.get("username") or not config.get("password")):
            raise HTTPException(400, "Guardicore signs in with a refresh token, or a username and password (a read-only user is enough)")
        return
    if vendor in (Vendor.aws, Vendor.azure, Vendor.oci):
        from api.cloud import aws, azure, oci
        if config.get("base_url"):
            raise HTTPException(400, "Cloud integrations don't take a base URL")
        checker = {Vendor.aws: aws.check, Vendor.azure: azure.check, Vendor.oci: oci.check}[vendor]
        if any(v == "__REDACTED__" for v in config.values()):
            return   # an edit that keeps a saved secret; checked again when it syncs
        try:
            checker(config)
        except ValueError as exc:
            raise HTTPException(400, str(exc).capitalize()) from exc
        return
    if vendor == Vendor.okta:
        from api.integrations.okta import org_host
        try:
            org_host(config)
            if not str(config.get("base_url") or "").lower().startswith("https://"):
                raise ValueError("the Okta domain must start with https://")
            if config.get("factor_budget") not in (None, "") and not 0 <= int(config["factor_budget"]) <= 20000:
                raise ValueError("MFA lookups per sync must be from 0 to 20000")
            if config.get("app_budget") not in (None, "") and not 0 <= int(config["app_budget"]) <= 20000:
                raise ValueError("App list lookups per sync must be from 0 to 20000")
            if config.get("device_interval_days") not in (None, "") and not 0 <= int(config["device_interval_days"]) <= 90:
                raise ValueError("The device pull interval must be from 0 to 90 days")
        except ValueError as exc:
            raise HTTPException(400, str(exc)[:200]) from exc
        return
    if vendor == Vendor.rapid7_insightvm:
        from api.integrations.rapid7_insightvm import check_full_sync
        try:
            check_full_sync(config)
        except ValueError as exc:
            raise HTTPException(400, str(exc)[:200]) from exc
        return
    if vendor in (Vendor.persona, Vendor.twilio):
        from api.integrations.idv_config import check
        try:
            check(vendor.value, config)
        except ValueError as exc:
            raise HTTPException(400, str(exc)[:200]) from exc
        return
    if vendor == Vendor.shodan:
        from api.integrations.shodan import check_config as check_shodan
        try:
            check_shodan(config)
        except ValueError as exc:
            raise HTTPException(400, str(exc)[:200]) from exc
        return
    if vendor == Vendor.maxmind:
        from api.integrations.maxmind import check_config as check_maxmind
        try:
            check_maxmind(config)
        except ValueError as exc:
            raise HTTPException(400, str(exc)[:200]) from exc
        return
    if vendor in (Vendor.ups, Vendor.fedex, Vendor.usps, Vendor.dhl):
        from api.integrations.carriers import check_config
        try:
            check_config(vendor.value, config)
        except ValueError as exc:
            raise HTTPException(400, str(exc)[:200]) from exc
        return
    if vendor == Vendor.gcr_ai:   # it borrows the GitHub Code Review integration's address and token: nothing else
        from api.integrations.ai_gcr import check_config
        try:
            check_config(config)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return
    if vendor == Vendor.github_code_review:
        from api.integrations.gcr_client import GcrError, base_url
        from api.integrations.github_code_review import tag_map
        try:
            if config.get("base_url"):
                base_url(config)
            tag_map(config.get("tag_map"))
        except (GcrError, ValueError) as exc:
            raise HTTPException(400, f"Tag map or URL: {exc}") from exc
        return
    if vendor != Vendor.bedrock:
        return
    from api.integrations.ai_bedrock import BedrockConfigError, validate_config
    if config.get("base_url"):
        raise HTTPException(400, "Bedrock doesn't take a base URL; pick the AWS region instead")
    try:
        validate_config(config)
    except BedrockConfigError as exc:
        raise HTTPException(400, str(exc)) from exc
