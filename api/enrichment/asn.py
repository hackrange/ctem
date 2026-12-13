"""ISP names for public addresses from a local IP-to-network database (MaxMind GeoLite2 ASN): the network that
carries each address and its number. Looked up in memory: no address leaves CTEM. The database is downloaded by the
MaxMind integration (api/integrations/maxmind.py) and kept in geo_databases, so the app and workers share one copy."""
from __future__ import annotations

import io
import ipaddress
import logging
import tarfile
import time
from datetime import datetime, timezone

import maxminddb
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.models.attack_surface import GeoDatabase

log = logging.getLogger("open-ctem.asn")
EDITION = "GeoLite2-ASN"
MAX_MMDB = 64 * 1024 * 1024     # the ASN edition is about 10 MB
RECHECK = 300                   # seconds between checks for a newer copy
_cache: dict = {"sha": None, "reader": None, "checked": 0.0}


def extract(archive: bytes) -> bytes:
    """The .mmdb file from MaxMind's tar.gz, read in memory (nothing is written to disk, so no path in the archive
    matters): the one regular file named <edition>.mmdb, size-capped."""
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for m in tar:
            if m.isfile() and m.name.rsplit("/", 1)[-1] == f"{EDITION}.mmdb":
                if m.size > MAX_MMDB:
                    raise ValueError("the database in the download is larger than expected")
                f = tar.extractfile(m)
                return f.read(MAX_MMDB + 1) if f else b""
    raise ValueError(f"the download has no {EDITION}.mmdb")


def open_reader(data: bytes):
    return maxminddb.open_database(io.BytesIO(data), maxminddb.MODE_FD)


def validate(data: bytes) -> datetime:
    """Opens it and checks it is the ASN edition; its build time."""
    if not data or len(data) > MAX_MMDB:
        raise ValueError("the database is empty or too large")
    r = open_reader(data)
    try:
        meta = r.metadata()
        if "ASN" not in str(meta.database_type):
            raise ValueError(f"expected an ASN database, got {str(meta.database_type)[:40]}")
        return datetime.fromtimestamp(int(meta.build_epoch), tz=timezone.utc)
    finally:
        r.close()


async def stored_sha(db: AsyncSession) -> str | None:
    return (await db.execute(select(GeoDatabase.source_sha256).where(GeoDatabase.edition == EDITION))).scalar_one_or_none()


async def store(db: AsyncSession, sha: str, data: bytes, built_at: datetime) -> None:
    row = (await db.execute(select(GeoDatabase).where(GeoDatabase.edition == EDITION))).scalar_one_or_none()
    if row is None:
        row = GeoDatabase(edition=EDITION, source_sha256=sha, data=data, size=len(data), built_at=built_at)
        db.add(row)
    else:
        row.source_sha256, row.data, row.size, row.built_at = sha, data, len(data), built_at
    await db.commit()
    _cache["checked"] = 0.0   # this process picks it up at its next lookup


async def reader(db: AsyncSession):
    """The current database, opened once per process and reopened when a newer copy is stored; None if there isn't
    one (no MaxMind integration yet)."""
    now = time.monotonic()
    if _cache["checked"] and now - _cache["checked"] < RECHECK:
        return _cache["reader"]
    _cache["checked"] = now
    try:
        sha = await stored_sha(db)
        if sha != _cache["sha"]:
            data = (await db.execute(select(GeoDatabase.data).where(GeoDatabase.edition == EDITION))).scalar_one_or_none()
            old, _cache["reader"], _cache["sha"] = _cache["reader"], (open_reader(data) if data else None), sha
            if old is not None:
                old.close()
    except Exception as e:   # a bad copy never breaks the page: ISP names just fall back to the registries
        log.warning("ASN database unavailable: %s", type(e).__name__)
        _cache["reader"], _cache["sha"] = None, None
    return _cache["reader"]


def lookup(r, address: str | None) -> tuple[int | None, str | None] | None:
    """(AS number, network name) for a public address, or None."""
    if r is None or not address:
        return None
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    if not ip.is_global:
        return None
    try:
        rec = r.get(str(ip))
    except (ValueError, maxminddb.InvalidDatabaseError):
        return None
    if not isinstance(rec, dict):
        return None
    num = rec.get("autonomous_system_number")
    org = str(rec.get("autonomous_system_organization") or "").strip()[:200] or None
    if num is None and org is None:
        return None
    return (int(num) if isinstance(num, int) else None), org
