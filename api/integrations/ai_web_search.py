"""Web search through the AI integration, when its card's Allow web search switch is on (off by default).

GitHub Code Review AI asks GitHub Code Review to search the web first (its token API's web_search flag, set up on
its AI page) and answer only from what it found; when it didn't search, the lookup fails rather than passing off an
answer from memory. A direct Anthropic integration uses Anthropic's web search server tool on the Messages API. Custom
AI fronts a gateway that searches the web itself when the question asks it to, so the question is plain text
("search https://example.com for cyber threats") and the sources are the links in the answer. Only public names and addresses go into a question; callers never put internal data in one."""
from __future__ import annotations

import re
import time

from api.core.ai_usage import usage_from_response
from api.core.ssrf import safe_client

MAX_USES = 3
MAX_CONTINUES = 2
PURPOSE = "web_search"
_OLDER = re.compile(r"claude-(3|(opus|sonnet|haiku)-4-[0-5]\b|(opus|sonnet|haiku)-4-\d{8})")
_LINK = re.compile(r"https://[A-Za-z0-9.-]+(?:/[^\s<>\"')\]]*)?")


def allowed(ai) -> bool:
    return ai is not None and getattr(ai, "config", {}).get("web_search") in (True, "true", "1", 1, "on")


def links(text: str) -> list[str]:
    return list(dict.fromkeys(u.rstrip(".,;:") for u in _LINK.findall(text or "")))[:8]


def searcher(ai):
    """An async callable question -> (answer, source links), or None when this AI may not search the web."""
    if not allowed(ai):
        return None
    vendor = getattr(getattr(ai, "vendor", None), "value", "")
    if vendor == "anthropic":
        return lambda q: _tool_search(ai, q)
    if vendor == "gcr_ai":
        return lambda q: ai.search(q)

    async def ask(q: str) -> tuple[str, list[str]]:
        text = await ai.complete(prompt=q[:2000], max_tokens=1200, purpose=PURPOSE)
        return str(text or "").strip(), links(text)
    return ask


def tool_for(model: str) -> dict:
    """The dynamic-filtering search tool on current models; the basic one on models older than Claude 4.6."""
    kind = "web_search_20250305" if _OLDER.search(model or "") else "web_search_20260318"
    return {"type": kind, "name": "web_search", "max_uses": MAX_USES}


def _read(content: list) -> tuple[str, list[str]]:
    text, sources = [], []
    for b in content or []:
        if not isinstance(b, dict):
            continue
        if b.get("type") == "text":
            text.append(str(b.get("text") or ""))
        elif b.get("type") == "web_search_tool_result" and isinstance(b.get("content"), list):   # an error is a dict
            sources += [str(r.get("url") or "") for r in b["content"] if isinstance(r, dict) and r.get("url")]
    return "".join(text).strip(), list(dict.fromkeys(s for s in sources if s.startswith("https://")))[:8]


async def _tool_search(conn, question: str, timeout: float = 90.0) -> tuple[str, list[str]]:
    from api.core import ai_usage
    vendor, model = conn.vendor.value, conn.config.get("model") or "claude-haiku-5-5"
    await ai_usage.guard(vendor, model)
    messages = [{"role": "user", "content": question[:2000]}]
    body = {"model": model, "max_tokens": 1200, "messages": messages, "tools": [tool_for(model)]}
    data: dict = {}
    async with safe_client() as client:
        for _ in range(MAX_CONTINUES + 1):
            started = time.monotonic()
            resp = await client.post(f"{conn._base}/v1/messages", headers=conn._headers(), json=body, timeout=timeout)
            ok = resp.status_code == 200
            data = resp.json() if ok else {}
            await ai_usage.record(PURPOSE, vendor, usage_from_response(data, openai_style=False) if ok else None,
                                  ok, int((time.monotonic() - started) * 1000), model)
            resp.raise_for_status()
            if data.get("stop_reason") != "pause_turn":
                break
            messages.append({"role": "assistant", "content": data.get("content") or []})   # pick the paused turn up
    return _read(data.get("content"))
