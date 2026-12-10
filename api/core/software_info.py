"""Software > a title > Get more info: an AI-written profile of a program (what it is, what's in it, key points) with
its privacy and data risks up front: who makes it and under which country's laws, what it sends out (telemetry, cloud,
ads, AI features), known security issues and safer choices. Only when an AI integration is on. The AI is given the
title, vendor and up to three version strings, nothing else: no hosts, people or counts. Kept per title (one setting)
so it's asked once; Refresh asks again."""
from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import datetime, timezone

from sqlalchemy import select

from api.core.untrusted import NOTE, fence

log = logging.getLogger(__name__)
PREFIX = "software_info:"
RISKS = ("low", "medium", "high", "unknown")
_VER = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.\-+_ ]{0,39}$")
_SYSTEM = ("You describe a software product for a security team deciding whether it belongs on company computers. "
           "Be factual and plain (8th-grade English, no marketing words). Say 'unknown' rather than guess; never invent "
           "CVE numbers, dates or laws. The team is most concerned about privacy and data theft, so be specific about "
           "who makes it, which country's laws apply to the maker, and what data the product sends out. " + NOTE + " "
           'Reply with JSON only: {"what_it_is": "<2-3 sentences>", "contents": ["<main part or feature>", ...up to 8], '
           '"key_points": ["<license, cost model, platforms, file formats>", ...up to 6], '
           '"privacy": {"risk": "low|medium|high|unknown", "summary": "<2 sentences on the privacy and data theft risk>", '
           '"maker": "<company and where it is based>", "jurisdiction": "<the laws that can reach its data, such as '
           'national security or data access laws>", "data_sent": ["<telemetry, cloud sync, ads, AI features and what they send>", ...up to 6], '
           '"known_issues": ["<publicly reported security or privacy problems, with the year>", ...up to 6], '
           '"controls": ["<settings or policies that cut the risk if it is kept>", ...up to 5]}, '
           '"alternatives": ["<safer or company-friendly choice and why>", ...up to 4]}')


def _key(title: str, vendor: str) -> str:
    return PREFIX + hashlib.sha256(f"{vendor.strip().lower()}|{title.strip().lower()}".encode()).hexdigest()[:40]


def subject(title: str, vendor: str | None, versions: list[str]) -> dict:
    """All the AI sees. Version strings that don't look like versions are left out (they can carry local text)."""
    vers = [v for v in versions if isinstance(v, str) and _VER.match(v)][:3]
    name = lambda v: re.sub(r"[^\w .,&()+\-']", " ", str(v or ""))[:120].strip()   # name-like characters only
    return {"title": name(title), "vendor": name(vendor) or "unknown", "versions": vers}


def _txt(v, cap: int) -> str | None:
    if not isinstance(v, str):
        return None
    v = re.sub(r"[\x00-\x1f]+", " ", v).strip().replace("\u2014", ", ").replace("\u2013", "-")
    return v[:cap] or None


def _list(v, n: int, cap: int = 300) -> list[str]:
    return [t for t in (_txt(x, cap) for x in (v if isinstance(v, list) else [])[:n]) if t]


def clean(raw) -> dict | None:
    if not isinstance(raw, dict) or not _txt(raw.get("what_it_is"), 800):
        return None
    p = raw.get("privacy") if isinstance(raw.get("privacy"), dict) else {}
    risk = str(p.get("risk") or "").lower()
    return {"what_it_is": _txt(raw.get("what_it_is"), 800), "contents": _list(raw.get("contents"), 8),
            "key_points": _list(raw.get("key_points"), 6),
            "privacy": {"risk": risk if risk in RISKS else "unknown", "summary": _txt(p.get("summary"), 600),
                        "maker": _txt(p.get("maker"), 300), "jurisdiction": _txt(p.get("jurisdiction"), 500),
                        "data_sent": _list(p.get("data_sent"), 6), "known_issues": _list(p.get("known_issues"), 6),
                        "controls": _list(p.get("controls"), 5)},
            "alternatives": _list(raw.get("alternatives"), 4)}


async def cached(db, title: str, vendor: str) -> dict | None:
    from api.models.settings import AppSetting
    row = (await db.execute(select(AppSetting).where(AppSetting.key == _key(title, vendor)))).scalar_one_or_none()
    try:
        got = json.loads(row.value) if row and row.value else None
    except ValueError:
        return None
    return got if isinstance(got, dict) else None


async def ask(db, title: str, vendor: str | None, versions: list[str]) -> dict:
    """{'info': {...}} or {'error': '<a reason a person can act on>'}; {'available': False} without AI."""
    from api.hunt.ai import _extract_json, get_ai
    from api.models.settings import AppSetting
    from api.rules.ai_draft import _why
    ai = await get_ai(db)
    if ai is None:
        return {"available": False}
    s = subject(title, vendor, versions)
    try:
        reply = await ai.complete("Software:\n" + fence(json.dumps(s)), system=_SYSTEM, max_tokens=1500, timeout=90.0,
                                  retries=1, purpose="software_info")
        info = clean(_extract_json(reply))
    except ValueError:
        info = None
    except Exception as exc:  # noqa: BLE001 -- the page shows a short reason; the log has the rest
        log.warning("software info AI call failed: %s", type(exc).__name__)
        return {"available": True, "error": _why(exc)}
    if info is None:
        return {"available": True, "error": "The AI's answer couldn't be read. Try again later."}
    info["at"] = datetime.now(timezone.utc).isoformat()
    info["asked_about"] = s
    key = _key(title, vendor or "")
    row = (await db.execute(select(AppSetting).where(AppSetting.key == key))).scalar_one_or_none()
    row = row or AppSetting(key=key, is_sensitive=False)
    row.value = json.dumps(info)
    db.add(row)
    return {"available": True, "info": info}
