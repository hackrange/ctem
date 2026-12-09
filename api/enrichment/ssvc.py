"""CISA's SSVC ratings (Vulnrichment) for the CVEs behind open findings: Exploitation, Automatable and Technical
Impact, read by GET from CISA's public repository, one small file per CVE. Only public CVE IDs leave the install.

A CVE is asked about when it has no row yet or its row is older than REFRESH_DAYS (CISA adds and revises ratings);
a CVE CISA hasn't rated keeps an empty row so it isn't asked again every night. Each run asks at most MAX_PER_RUN,
oldest first, and stops at the first sign of refusal (rate limit or outage); the rest go on the next run."""
from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.ssrf import safe_client
from api.models.vuln import CveSsvc, Finding, FindingStatus, Vulnerability

log = logging.getLogger("open-ctem.enrichment")

# Fixed public source; the path is built only from a CVE ID that matched _CVE
BASE = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop"
_CVE = re.compile(r"^CVE-(\d{4})-(\d{4,7})$")
_MAX_BYTES = 2 * 1024 * 1024
REFRESH_DAYS = 14
MAX_PER_RUN = 20000
_CONCURRENCY = 8
_VALUES = {"Exploitation": ("none", "poc", "active"), "Automatable": ("yes", "no"), "Technical Impact": ("partial", "total")}


def url(cve: str) -> str | None:
    m = _CVE.match(cve)
    return f"{BASE}/{m.group(1)}/{int(m.group(2)) // 1000}xxx/{cve}.json" if m else None


def parse(body) -> dict[str, str]:
    """The three decision points from CISA's ADP container; anything unexpected is dropped, never guessed."""
    out: dict[str, str] = {}
    if not isinstance(body, dict):
        return out
    adp = (body.get("containers") or {}).get("adp") if isinstance(body.get("containers"), dict) else None
    for a in adp if isinstance(adp, list) else []:
        for m in (a.get("metrics") if isinstance(a, dict) else None) or []:
            other = m.get("other") if isinstance(m, dict) else None
            if not isinstance(other, dict) or other.get("type") != "ssvc" or not isinstance(other.get("content"), dict):
                continue
            for opt in other["content"].get("options") or []:
                if not isinstance(opt, dict):
                    continue
                for k, v in opt.items():
                    if k in _VALUES and isinstance(v, str) and v.strip().lower() in _VALUES[k]:
                        out[k] = v.strip().lower()
    return out


async def _due(db: AsyncSession, limit: int) -> list[str]:
    """CVEs on open findings with no row or a row older than REFRESH_DAYS, never-asked first, then oldest."""
    stale = datetime.now(timezone.utc) - timedelta(days=REFRESH_DAYS)
    open_cves = (select(func.upper(func.trim(Vulnerability.cve_id)).label("cve"))
                 .where(Vulnerability.cve_id.isnot(None),
                        Vulnerability.id.in_(select(Finding.vuln_id).where(Finding.status.in_((FindingStatus.open, FindingStatus.in_progress)))))
                 .distinct().subquery())
    q = (select(open_cves.c.cve, CveSsvc.fetched_at).outerjoin(CveSsvc, CveSsvc.cve_id == open_cves.c.cve)
         .where((CveSsvc.fetched_at.is_(None)) | (CveSsvc.fetched_at < stale))
         .order_by(CveSsvc.fetched_at.asc().nulls_first()).limit(limit * 2))
    return [c for c, _ in (await db.execute(q)).all() if c and _CVE.match(c)][:limit]


async def fetch_one(client, cve: str):
    """(cve, ratings) when CISA answered or has no file (404: not rated); None when refused or failed."""
    try:
        r = await client.get(url(cve), headers={"Accept": "application/json"})
    except Exception:  # noqa: BLE001 -- timeout or connection: stop, ask on the next run
        return None
    if r.status_code == 404:
        return cve, {}
    if r.status_code != 200 or len(r.content) > _MAX_BYTES:
        return None
    try:
        return cve, parse(r.json())
    except ValueError:
        return cve, {}


async def save(db: AsyncSession, got: dict[str, dict[str, str]]) -> None:
    now = datetime.now(timezone.utc)
    have = {r.cve_id: r for r in (await db.execute(select(CveSsvc).where(CveSsvc.cve_id.in_(list(got))))).scalars()}
    for cve, v in got.items():
        row = have.get(cve) or CveSsvc(cve_id=cve)
        row.exploitation, row.automatable = v.get("Exploitation"), v.get("Automatable")
        row.technical_impact, row.fetched_at = v.get("Technical Impact"), now
        if cve not in have:
            db.add(row)
    await db.commit()


async def enrich(db: AsyncSession, limit: int = MAX_PER_RUN) -> dict:
    due = await _due(db, limit)
    result = {"due": len(due), "rated": 0, "unrated": 0, "stopped": False}
    if not due:
        return result
    sem = asyncio.Semaphore(_CONCURRENCY)
    stop = asyncio.Event()

    async def one(client, cve):
        if stop.is_set():
            return None
        async with sem:
            if stop.is_set():
                return None
            got = await fetch_one(client, cve)
            if got is None:
                stop.set()   # refused, rate-limited or down: the rest wait for the next run
            return got

    async with safe_client(timeout=20.0) as client:
        for i in range(0, len(due), 500):   # saved in steps, so a stop keeps what was read
            got = {c: v for c, v in (x for x in await asyncio.gather(*(one(client, c) for c in due[i:i + 500])) if x)}
            if got:
                await save(db, got)
                result["rated"] += sum(1 for v in got.values() if v)
                result["unrated"] += sum(1 for v in got.values() if not v)
            if stop.is_set():
                result["stopped"] = True
                break
    log.info("ssvc enrichment: %s", result)
    return result
