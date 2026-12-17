"""GitHub Code Review AI: CTEM's AI features (hunts, alert reads, rule drafting, dashboards) asking the model GitHub
Code Review (GCR) already has, through GCR's POST /api/v1/ai/complete, so CTEM needs no AI key of its own.

Offered only while a GitHub Code Review integration is enabled, and it uses that integration's address and API token.
GCR decides whether to answer: the token must be an administrator's with the ai scope, and GCR's AI page must share
its model with API tokens. The same monthly budget, rate limit and usage metering as every other AI provider apply
here; GCR counts the question on its own AI usage page too, under api:<purpose>. GCR answers errors as plain text, so
a refusal is reported by its status, in a fixed sentence, never by echoing what came back."""
from __future__ import annotations

import asyncio
import logging
import re
import time

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.ssrf import safe_client
from api.integrations.base import BaseConnector, register
from api.models.integration import Vendor

log = logging.getLogger("open-ctem.ai")
VENDOR = "gcr_ai"
_WHY = {401: "GitHub Code Review refused the token: give the GitHub Code Review integration an administrator's API token "
             "with the ai scope",
        403: "The GitHub Code Review token's owner isn't an administrator there any more",
        409: "GitHub Code Review isn't sharing its AI: tick Share with API tokens on its AI page",
        413: "The question was too long for GitHub Code Review",
        429: "GitHub Code Review's per minute limit for API questions was reached",
        502: "GitHub Code Review's AI didn't answer; its AI usage page says why"}


NO_SEARCH = ("GitHub Code Review has no web search set up for its AI (or isn't sharing its AI): set up web search on "
             "its AI page")
NOT_SEARCHED = "GitHub Code Review's web search didn't answer, found nothing or judged the question sensitive"
SEARCH_TEST = "Search the web for the CISA Known Exploited Vulnerabilities catalog and give its https link."
_HTTPS = re.compile(r"^https://[A-Za-z0-9.-]{1,253}(?:[/?#][^\s<>\"']{0,290})?$")


_last_model: dict = {}   # the model GCR last answered with, so the budget check can price the next question


class GcrAiError(RuntimeError):
    def __init__(self, message: str, status: int | None = None, usage: dict | None = None):
        super().__init__(message)
        self.status, self.usage = status, usage


async def gcr_config(db: AsyncSession) -> dict | None:
    """The enabled GitHub Code Review integration's settings (address and token), oldest first, or None."""
    from api.models.integration import IntegrationConfig
    row = (await db.execute(select(IntegrationConfig).where(
        IntegrationConfig.vendor == Vendor.github_code_review, IntegrationConfig.is_enabled.is_(True))
        .order_by(IntegrationConfig.created_at).limit(1))).scalar_one_or_none()
    conf = dict(row.config or {}) if row is not None else {}
    return conf if conf.get("api_token") and conf.get("base_url") else None


def check_config(config: dict) -> None:
    """Its own settings: how many questions a minute CTEM may send (1 to 120) and whether it may ask GitHub Code
    Review's AI to search the web. Raises ValueError."""
    if set(config) - {"rate_limit_rpm", "web_search"}:
        raise ValueError("GitHub Code Review AI takes no address or key of its own: it asks through the GitHub Code "
                         "Review integration, so only questions per minute and Allow web search are set here")
    if config.get("web_search") not in (None, "", True, False, "true", "false", "on", "off", "1", "0", 1, 0):
        raise ValueError("Allow web search is on or off")
    raw = config.get("rate_limit_rpm")
    if raw in (None, ""):
        return
    try:
        rpm = int(str(raw).strip())
    except ValueError:
        raise ValueError("Questions per minute must be a whole number from 1 to 120") from None
    if not 1 <= rpm <= 120:
        raise ValueError("Questions per minute must be from 1 to 120")


def _purpose(p: str) -> str:
    word = re.sub(r"[^a-z0-9_]", "_", str(p or "general").lower())[:28].strip("_") or "general"
    return word if word[0].isalpha() else f"p_{word}"[:28]


async def connector(db: AsyncSession, own: dict | None = None):
    """A GitHub Code Review AI connector with the enabled GCR integration's address and token (never copied into its
    own settings), or None when no GCR integration is enabled. `own` is its own settings (the rate limit)."""
    gcr = await gcr_config(db)
    if gcr is None:
        return None
    conn = GcrAiConnector({**{k: v for k, v in (own or {}).items() if k in ("rate_limit_rpm", "web_search")},
                           "base_url": gcr["base_url"], "api_token": gcr["api_token"]})
    return conn


async def tested(db: AsyncSession, own: dict | None = None):
    """(connector, connected) for the Test button; says why when no GitHub Code Review integration is enabled."""
    conn = await connector(db, own)
    if conn is None:
        conn = GcrAiConnector({})
        conn.test_detail = "No GitHub Code Review integration is enabled to ask"
        return conn, False
    return conn, await conn.test_connection()


@register(Vendor.gcr_ai)
class GcrAiConnector(BaseConnector):
    """Built with the GCR integration's settings (api/hunt/ai.py get_ai passes them)."""
    vendor = Vendor.gcr_ai

    async def test_connection(self) -> bool:
        try:
            await self.complete("Reply with the single word OK.", max_tokens=5, retries=1, timeout=30.0, purpose="test")
            if self.config.get("web_search") in (True, "true", "1", 1, "on"):   # the box is on: say whether it works
                try:
                    await self.search(SEARCH_TEST, timeout=90.0)
                except GcrAiError as e:
                    self.test_detail = f"The AI answers, but web search doesn't: {e}"
                    return False
                self.test_detail = "The AI answers and web search works"
            return True
        except GcrAiError as e:
            self.test_detail = str(e)   # one of the fixed sentences above
            return False
        except Exception as e:
            log.warning("GCR AI test failed: %s", type(e).__name__)
            return False

    async def sync(self, db: AsyncSession) -> int:
        gcr = await gcr_config(db)
        if gcr is None:
            raise GcrAiError("No GitHub Code Review integration is enabled to ask")
        self.config = {**self.config, "base_url": gcr["base_url"], "api_token": gcr["api_token"]}
        return 1 if await self.test_connection() else 0

    async def search(self, question: str, timeout: float = 90.0) -> tuple[str, list[str]]:
        """A web search through GitHub Code Review's AI: (answer, https source links). GCR searches the web first and
        answers only from what it found. Raises GcrAiError when it didn't search, so an answer from memory is never
        taken for research."""
        from api.core import ai_usage
        from api.integrations.ai_connector import _limiter_for
        from api.integrations.gcr_client import base_url
        if not self.config.get("api_token") or not self.config.get("base_url"):
            raise GcrAiError("No GitHub Code Review integration is enabled to ask")
        await ai_usage.guard(VENDOR, _last_model.get("name"))
        await _limiter_for(VENDOR, self.config).acquire()
        started, purpose = time.monotonic(), "web_search"
        try:
            async with safe_client(timeout=timeout) as client:
                r = await client.post(base_url(self.config) + "/api/v1/ai/complete",
                                      headers={"Authorization": f"Bearer {self.config['api_token']}", "Accept": "application/json"},
                                      json={"prompt": question[:2000], "max_tokens": 1200, "purpose": purpose, "web_search": True})
            if r.status_code == 409:
                raise GcrAiError(NO_SEARCH, 409)
            if r.status_code != 200:
                raise GcrAiError(_WHY.get(r.status_code, f"GitHub Code Review answered HTTP {r.status_code}"), r.status_code)
            try:
                data = r.json()
            except ValueError:
                raise GcrAiError("GitHub Code Review's AI answered in a shape CTEM doesn't read", 502) from None
            if not isinstance(data, dict) or data.get("searched") is not True:   # an older GCR, or no search ran
                raise GcrAiError(NOT_SEARCHED, 200)
            text = data.get("text")
            if not isinstance(text, str) or not text.strip():
                raise GcrAiError("GitHub Code Review's AI answered with nothing", 502)
            model_name = str(data.get("model") or "github-code-review")[:80]
            _last_model["name"] = model_name
            await ai_usage.record(purpose, VENDOR, {"input": max(0, int(data.get("input_tokens") or 0)),
                                                    "output": max(0, int(data.get("output_tokens") or 0)),
                                                    "cache_read": 0, "cache_write": 0, "model": model_name,
                                                    "finish": "max_tokens" if data.get("cut_off") else None},
                                  True, int((time.monotonic() - started) * 1000), model_name)
            raw = data.get("sources") if isinstance(data.get("sources"), list) else []
            sources = list(dict.fromkeys(s for s in raw if isinstance(s, str) and _HTTPS.match(s)))[:8]
            return text.strip(), sources
        except Exception:
            await ai_usage.record(purpose, VENDOR, None, False, int((time.monotonic() - started) * 1000),
                                  _last_model.get("name") or "github-code-review")
            raise   # never asked again: a search that ran may already be paid for

    async def complete(self, prompt: str, system: str | None = None, max_tokens: int = 1024, model: str | None = None,
                       retries: int = 3, timeout: float = 60.0, purpose: str = "general") -> str:
        from api.core import ai_usage
        from api.integrations.ai_connector import _limiter_for
        from api.integrations.gcr_client import base_url
        if not self.config.get("api_token") or not self.config.get("base_url"):
            raise GcrAiError("No GitHub Code Review integration is enabled to ask")
        url = base_url(self.config) + "/api/v1/ai/complete"
        headers = {"Authorization": f"Bearer {self.config['api_token']}", "Accept": "application/json"}
        body = {"prompt": prompt, "system": system or "", "max_tokens": max(1, min(int(max_tokens), 32000)),
                "purpose": _purpose(purpose)}
        await ai_usage.guard(VENDOR, _last_model.get("name"))   # this month's AI budget, as for every provider
        limiter = _limiter_for(VENDOR, self.config)
        for attempt in range(max(1, retries)):
            await limiter.acquire()
            started = time.monotonic()
            try:
                async with safe_client(timeout=timeout) as client:
                    r = await client.post(url, headers=headers, json=body)
                if r.status_code != 200:
                    raise GcrAiError(_WHY.get(r.status_code, f"GitHub Code Review answered HTTP {r.status_code}"), r.status_code)
                try:
                    data = r.json()
                except ValueError:
                    raise GcrAiError("GitHub Code Review's AI answered in a shape CTEM doesn't read", 502) from None
                text = data.get("text") if isinstance(data, dict) else None
                if not isinstance(text, str) or not text.strip():
                    raise GcrAiError("GitHub Code Review's AI answered with nothing", 502)
                model_name = str(data.get("model") or "github-code-review")[:80]
                _last_model["name"] = model_name
                usage = {"input": max(0, int(data.get("input_tokens") or 0)), "output": max(0, int(data.get("output_tokens") or 0)),
                         "cache_read": 0, "cache_write": 0, "finish": "max_tokens" if data.get("cut_off") else None,
                         "model": model_name}
                await ai_usage.record(purpose, VENDOR, usage, True, int((time.monotonic() - started) * 1000), model_name)
                return text
            except Exception as e:
                await ai_usage.record(purpose, VENDOR, None, False, int((time.monotonic() - started) * 1000),
                                      _last_model.get("name") or "github-code-review")
                # Only "too many this minute" is asked again: a timeout or a failed answer may still be running (and
                # billed) on GitHub Code Review's side, so asking again could pay for the same question twice
                retryable = isinstance(e, GcrAiError) and e.status == 429
                if attempt < retries - 1 and retryable:
                    wait = 20
                    log.warning("GCR AI attempt %d/%d failed: %s; retrying in %ds", attempt + 1, retries, type(e).__name__, wait)
                    await asyncio.sleep(wait)
                    continue
                raise
        return ""
