"""Paging through Grip's lists, and saying so when Grip won't answer.

A refused token, a wrong Base URL or a web page instead of JSON used to end the list quietly, so the sync finished
"Active" with zero records. Now the card says why. A 403 or 404 after Grip has answered something is one module this
tenant or token doesn't have: a warning on the card, and the rest of the sync goes on."""
from __future__ import annotations

import hashlib
import json
import logging

log = logging.getLogger("open-ctem.grip")
_PAGE = 200
_MAX_PAGES = 1000


def safe_client(**kw):
    """The connector module's SSRF-safe client (one seam to stub in tests)."""
    from api.integrations import grip
    return grip.safe_client(**kw)


class GripError(RuntimeError):
    """Shown on the integration card as the reason the sync failed."""


async def _core_answers(conn) -> bool:
    """The SaaS app list every tenant has (the one Test uses): does it answer with data?"""
    async with safe_client() as client:
        resp = await client.get(conn._saas_url(), headers=conn._headers(), params={"limit": 1, "offset": 0})
    ok = resp.status_code == 200 and "json" in resp.headers.get("content-type", "")
    if ok:
        conn._read = getattr(conn, "_read", 0) + 1
    return ok


async def _missing(conn, what: str, code: int) -> None:
    # Nothing has worked yet and even the app list won't answer: it's the token or the address, not a module
    if not getattr(conn, "_read", 0) and not await _core_answers(conn):
        if code == 404:
            raise GripError("Grip has nothing at this address (HTTP 404): check the Base URL is your tenant's API URL.")
        raise GripError(f"Grip refused the API token (HTTP {code}): check the token and its permissions.")
    conn.__dict__.setdefault("_missing", []).append(f"{what} (HTTP {code})")


async def paginate(conn, url: str) -> list[dict]:
    seen_hashes: set[str] = set()
    results: list[dict] = []
    offset = 0
    what = url.rsplit("/public", 1)[-1][:60]
    for _ in range(_MAX_PAGES):
        async with safe_client() as client:
            resp = await client.get(url, headers=conn._headers(), params={"limit": _PAGE, "offset": offset})
        if resp.status_code == 401:
            raise GripError("Grip refused the API token (HTTP 401): check the token in this integration.")
        if resp.status_code in (403, 404) and offset == 0:
            await _missing(conn, what, resp.status_code)
            break
        if resp.status_code != 200:
            if offset == 0:   # nothing read: a 5xx is worth a retry, and an empty "success" would hide it
                raise GripError(f"Grip answered HTTP {resp.status_code} for {what}.")
            log.warning("Grip %s returned %d", what, resp.status_code)
            conn.__dict__.setdefault("warnings", []).append(f"Grip stopped answering {what} after {offset} records (HTTP {resp.status_code})")
            break
        if "json" not in resp.headers.get("content-type", ""):
            raise GripError("Grip answered with a web page, not data: check the Base URL is your tenant's API address.")
        conn._read = getattr(conn, "_read", 0) + 1
        page = resp.json()
        # Response is either a list or {"items": [...]} or {"data": [...]}
        items = page if isinstance(page, list) else (page.get("items") or page.get("data") or [])
        if not items:
            break  # empty page = done (short page != end of data per Grip docs)
        page_hash = hashlib.sha256(json.dumps(items, sort_keys=True).encode()).hexdigest()
        if page_hash in seen_hashes:
            log.warning("Grip pagination loop detected at offset %d, stopping", offset)
            break
        seen_hashes.add(page_hash)
        results.extend(items)
        offset += len(items)
    return results


def finish(conn, total: int) -> None:
    """After a sync: what this tenant didn't have goes on the card as a warning."""
    gone = list(dict.fromkeys(getattr(conn, "_missing", None) or []))
    if gone:
        more = f" and {len(gone) - 4} more" if len(gone) > 4 else ""
        conn.__dict__.setdefault("warnings", []).append("Grip didn't have " + ", ".join(gone[:4]) + more)
