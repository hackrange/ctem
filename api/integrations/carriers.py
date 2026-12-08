"""Shipping carriers (UPS, FedEx, USPS, DHL): read-only package tracking for Asset Management. Every call is on an
allow-list of fixed carrier hosts: a token request and a tracking read per carrier (FedEx reads by POST, the only way
its API offers). Tokens live in this process's memory only and are never stored or logged. Nothing is synced."""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
import uuid
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.ssrf import safe_client
from api.integrations.base import BaseConnector, register
from api.integrations.carriers_parse import NOT_FOUND, PARSERS, TrackResult, normalize, valid_tracking
from api.models.integration import IntegrationConfig, Vendor

__all__ = ["CARRIERS", "CarrierError", "TrackResult", "valid_tracking", "normalize", "configured", "track",
           "allowed", "check_config"]

log = logging.getLogger("open-ctem.carriers")
CARRIERS = ("ups", "fedex", "usps", "dhl")
NAMES = {"ups": "UPS", "fedex": "FedEx", "usps": "USPS", "dhl": "DHL"}
MAX_BYTES = 1_000_000
TIMEOUT = 20.0
_KEPT = "__REDACTED__"
_NUM = r"[0-9A-Z]{1,40}"

UPS, FEDEX, USPS, DHL = "onlinetools.ups.com", "apis.fedex.com", "apis.usps.com", "api-eu.dhl.com"
TOKEN = {"ups": f"https://{UPS}/security/v1/oauth/token", "fedex": f"https://{FEDEX}/oauth/token",
         "usps": f"https://{USPS}/oauth2/v3/token"}
# (method, host, path pattern, the exact query keys allowed)
_ALLOWED = (
    ("POST", UPS, re.compile(r"/security/v1/oauth/token"), set()),
    ("GET", UPS, re.compile(rf"/api/track/v1/details/{_NUM}"), set()),
    ("POST", FEDEX, re.compile(r"/oauth/token"), set()),
    ("POST", FEDEX, re.compile(r"/track/v1/trackingnumbers"), set()),
    ("POST", USPS, re.compile(r"/oauth2/v3/token"), set()),
    ("GET", USPS, re.compile(rf"/tracking/v3/tracking/{_NUM}"), {"expand"}),
    ("GET", DHL, re.compile(r"/track/shipments"), {"trackingNumber"}),
)


class CarrierError(RuntimeError):
    pass


def allowed(method: str, url: str) -> bool:
    try:
        p = urlsplit(url)
        port = p.port
    except ValueError:
        return False
    if p.scheme != "https" or port not in (None, 443) or p.username or p.password or p.fragment:
        return False
    q = parse_qsl(p.query, keep_blank_values=True)
    if any(not re.fullmatch(_NUM, v) for _, v in q) or len({k for k, _ in q}) != len(q):
        return False
    return any(method == m and p.hostname == h and rx.fullmatch(p.path) and {k for k, _ in q} == keys
               for m, h, rx, keys in _ALLOWED)


def _client():
    c = safe_client(timeout=TIMEOUT)
    c.follow_redirects = False
    return c


async def _call(method: str, url: str, **kw: Any) -> tuple[int, Any]:
    """One allow-listed request: the status and the parsed JSON (None when it isn't JSON). Answers over 1 MB are refused."""
    if not allowed(method, url):
        raise CarrierError("CTEM never makes that carrier call")
    try:
        async with _client() as c, c.stream(method, url, **kw) as r:
            buf = bytearray()
            async for chunk in r.aiter_bytes():
                buf += chunk
                if len(buf) > MAX_BYTES:
                    raise CarrierError("the carrier's answer was too large")
            status = r.status_code
    except httpx.HTTPError as e:
        raise CarrierError(f"the carrier didn't answer ({type(e).__name__})") from None
    except (ValueError, OSError) as e:   # the SSRF guard refusing an address, or the network
        raise CarrierError(f"the carrier couldn't be reached ({type(e).__name__})") from None
    try:
        return status, json.loads(bytes(buf)) if buf else None
    except ValueError:
        return status, None


def _fail(status: int, carrier: str) -> CarrierError:
    if status in (401, 403):
        return CarrierError("credentials rejected")
    if status == 429:
        return CarrierError("rate limited")
    return CarrierError(f"{NAMES.get(carrier, 'carrier')} tracking failed (HTTP {status})")


# ── Tokens: process memory only ──────────────────────────────────────────────

_tokens: dict[tuple[str, str], tuple[str, float]] = {}
_locks: dict[tuple[str, str], asyncio.Lock] = {}
_TOKEN_RE = re.compile(r"[!-~]{1,8192}")


def _key(integration_id: str, cfg: dict) -> tuple[str, str]:
    # changing the credentials starts a new token; the hash never leaves memory
    h = hashlib.sha256(f"{cfg.get('client_id')}\0{cfg.get('client_secret')}".encode()).hexdigest()
    return str(integration_id), h


def _creds(cfg: dict) -> tuple[str, str]:
    cid, sec = str(cfg.get("client_id") or ""), str(cfg.get("client_secret") or "")
    if not cid or not sec or sec == _KEPT:
        raise CarrierError("client ID and secret are not set")
    return cid, sec


async def _new_token(carrier: str, cfg: dict) -> tuple[str, float]:
    cid, sec = _creds(cfg)
    grant = {"grant_type": "client_credentials"}
    hdr = {"Accept": "application/json"}
    if carrier == "ups":
        status, body = await _call("POST", TOKEN["ups"], auth=(cid, sec), data=grant, headers=hdr)
    elif carrier == "fedex":
        status, body = await _call("POST", TOKEN["fedex"], data={**grant, "client_id": cid, "client_secret": sec}, headers=hdr)
    else:
        status, body = await _call("POST", TOKEN["usps"], json={**grant, "client_id": cid, "client_secret": sec}, headers=hdr)
    if status in (400, 401, 403):
        raise CarrierError("credentials rejected")
    if status != 200:
        raise _fail(status, carrier)
    tok = body.get("access_token") if isinstance(body, dict) else None
    if not isinstance(tok, str) or not _TOKEN_RE.fullmatch(tok):
        raise CarrierError(f"{NAMES[carrier]} sent no usable token")
    try:
        life = int(float(body.get("expires_in") or 0))
    except (TypeError, ValueError):
        life = 0
    return tok, time.monotonic() + max(0, min(life, 86400) - 60)


async def _token(carrier: str, integration_id: str, cfg: dict) -> tuple[str, bool]:
    """A token and whether it came from the cache."""
    key = _key(integration_id, cfg)
    hit = _tokens.get(key)
    if hit and hit[1] > time.monotonic():
        return hit[0], True
    async with _locks.setdefault(key, asyncio.Lock()):
        hit = _tokens.get(key)
        if hit and hit[1] > time.monotonic():
            return hit[0], True
        tok, until = await _new_token(carrier, cfg)
        for k in [k for k in _tokens if k[0] == key[0]]:
            del _tokens[k]   # old credentials' token
        if until > time.monotonic():
            _tokens[key] = (tok, until)
        return tok, False


def forget(integration_id: str) -> None:
    for k in [k for k in _tokens if k[0] == str(integration_id)]:
        del _tokens[k]


# ── Tracking ─────────────────────────────────────────────────────────────────

async def _read(carrier: str, number: str, token: str | None, cfg: dict) -> tuple[int, Any]:
    if carrier == "ups":
        return await _call("GET", f"https://{UPS}/api/track/v1/details/{number}", headers={
            "Authorization": f"Bearer {token}", "transId": uuid.uuid4().hex, "transactionSrc": "open-ctem",
            "Accept": "application/json"})
    if carrier == "fedex":
        return await _call("POST", f"https://{FEDEX}/track/v1/trackingnumbers", headers={
            "Authorization": f"Bearer {token}", "Accept": "application/json", "X-locale": "en_US"},
            json={"includeDetailedScans": False, "trackingInfo": [{"trackingNumberInfo": {"trackingNumber": number}}]})
    if carrier == "usps":
        return await _call("GET", f"https://{USPS}/tracking/v3/tracking/{number}?expand=SUMMARY", headers={
            "Authorization": f"Bearer {token}", "Accept": "application/json"})
    key = str(cfg.get("api_key") or "")
    if not key or key == _KEPT:
        raise CarrierError("API key is not set")
    return await _call("GET", f"https://{DHL}/track/shipments?trackingNumber={number}", headers={
        "DHL-API-Key": key, "Accept": "application/json"})


async def track_with(carrier: str, integration_id: str, cfg: dict, number: str) -> TrackResult:
    if carrier not in CARRIERS:
        raise CarrierError("not a supported carrier")
    if not valid_tracking(carrier, number):
        raise CarrierError("not a valid tracking number")
    cfg = cfg if isinstance(cfg, dict) else {}
    for attempt in (1, 2):
        token, cached = (await _token(carrier, integration_id, cfg)) if carrier != "dhl" else (None, False)
        status, body = await _read(carrier, number, token, cfg)
        if status == 401 and cached and attempt == 1:
            forget(integration_id)   # revoked or expired early: one more try with a fresh token
            continue
        break
    if status == 404:
        return TrackResult("unknown", NOT_FOUND, None, None)
    if not 200 <= status < 300:
        log.warning("%s tracking failed: HTTP %s", NAMES[carrier], status)
        raise _fail(status, carrier)
    try:
        return PARSERS[carrier](body)
    except Exception as e:  # noqa: BLE001 -- parsers are defensive; this is a last guard
        log.warning("%s tracking answer unreadable: %s", NAMES[carrier], type(e).__name__)
        return TrackResult("unknown", None, None, None)


async def _first_enabled(db: AsyncSession, carrier: str) -> IntegrationConfig | None:
    return (await db.execute(select(IntegrationConfig).where(
        IntegrationConfig.vendor == Vendor(carrier), IntegrationConfig.is_enabled.is_(True))
        .order_by(IntegrationConfig.created_at, IntegrationConfig.id).limit(1))).scalar_one_or_none()


async def configured(db: AsyncSession) -> set[str]:
    rows = await db.execute(select(IntegrationConfig.vendor).where(
        IntegrationConfig.vendor.in_([Vendor(c) for c in CARRIERS]), IntegrationConfig.is_enabled.is_(True)))
    return {v.value for v in rows.scalars()}


async def track(db: AsyncSession, carrier: str, number: str) -> TrackResult | None:
    """Where a package is. None when that carrier has no enabled integration; CarrierError when it can't be read."""
    if carrier not in CARRIERS:
        raise CarrierError("not a supported carrier")
    if not valid_tracking(carrier, number):
        raise CarrierError("not a valid tracking number")
    cfg = await _first_enabled(db, carrier)
    if cfg is None:
        return None
    return await track_with(carrier, str(cfg.id), cfg.config or {}, number)


# ── Settings check and connectors ────────────────────────────────────────────

_CRED = re.compile(r"[!-~]{1,256}")


def check_config(carrier: str, config: dict) -> None:
    """Before a carrier integration is saved: no URL, and credentials that are plain printable text."""
    if config.get("base_url"):
        raise ValueError("Carrier integrations don't take a base URL")
    for key in (("api_key",) if carrier == "dhl" else ("client_id", "client_secret")):
        v = config.get(key)
        if v == _KEPT and key != "client_id":
            continue
        if not isinstance(v, str) or not _CRED.fullmatch(v):
            label = key.replace("_", " ").replace(" id", " ID").replace("api ", "API ")
            raise ValueError(f"The {label} is required: up to 256 characters, no spaces")


class _CarrierConnector(BaseConnector):
    async def test_connection(self) -> bool:
        c = self.vendor.value
        try:
            if c == "dhl":   # a made-up number: 404 or 200 means the key got in, 401 means it didn't
                status, _ = await _read("dhl", "0000000000", None, self.config)
                if status not in (200, 404):
                    raise _fail(status, c)
                return True
            await _new_token(c, self.config)
            return True
        except CarrierError as e:
            self.test_detail = str(e)   # fixed phrases only, never the carrier's response
            return False
        except Exception as e:  # noqa: BLE001 -- the card shows it failed; the log has why
            log.warning("%s test failed: %s", NAMES[c], type(e).__name__)
            return False

    async def sync(self, db: AsyncSession) -> int:
        return 0


@register(Vendor.ups)
class UpsConnector(_CarrierConnector):
    """Config: client_id, client_secret (a UPS app with the Tracking product)."""


@register(Vendor.fedex)
class FedexConnector(_CarrierConnector):
    """Config: client_id, client_secret (a FedEx project with the Track API)."""


@register(Vendor.usps)
class UspsConnector(_CarrierConnector):
    """Config: client_id, client_secret (a USPS app with the Tracking API)."""


@register(Vendor.dhl)
class DhlConnector(_CarrierConnector):
    """Config: api_key (a DHL app with Shipment Tracking - Unified)."""
