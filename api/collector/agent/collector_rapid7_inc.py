"""Rapid7 console, between the whole passes: only hosts whose details changed, and software and findings only for
hosts scanned since the last pass; the catalog's newest additions only. Every call is a GET."""
import hashlib
import json
import re
import time
from datetime import datetime, timedelta, timezone

import collector_common as cc

OVERLAP = 3600              # re-read a little before the last pass, so a scan finishing mid-pass isn't missed
HOSTS_FULL_HOURS = 24       # every host is sent once a day whatever changed, so CTEM never drifts
FINDINGS_CHUNK = 25         # hosts per upload
_SCAN_TYPES = {"SCAN", "AGENT-IMPORT", "ASSET-IMPORT"}
_VID = re.compile(r"^[A-Za-z0-9._:+-]+$")


_DATE = re.compile(r"^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}:\d{2})(?:\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$")


def _when(v):
    """A console date (2026-12-01T10:22:31.1234567Z, with an offset, or a bare 2026-12-01) as UTC, or None."""
    m = _DATE.match(str(v or "").strip())
    if not m:
        return None
    try:
        d = datetime.strptime(f"{m.group(1)} {m.group(2) or '00:00:00'}", "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    off = m.group(3)
    if off and off != "Z":
        sign = -1 if off[0] == "-" else 1
        hh, mm = int(off[1:3]), int(off[-2:])
        d -= sign * timedelta(hours=hh, minutes=mm)
    return d.replace(tzinfo=timezone.utc)


def last_scan(raw):
    """The host's latest scan or agent assessment, from the asset's history (None when the console says nothing)."""
    dates = [_when(h.get("date")) for h in raw.get("history") or []
             if isinstance(h, dict) and str(h.get("type") or "").upper() in _SCAN_TYPES]
    dates = [d for d in dates if d]
    return max(dates) if dates else None


def fingerprint(asset):
    return hashlib.sha256(json.dumps(asset, sort_keys=True, default=str).encode()).hexdigest()[:16]


def scanned_since(scans, names, since):
    """Console asset ids (with their host) scanned after `since` (epoch seconds), less the overlap."""
    cut = datetime.fromtimestamp(max(0.0, since - OVERLAP), timezone.utc)
    return {aid: names[aid] for aid, when in scans.items() if when and when > cut and aid in names}


def _finding(v):
    vid = str(v.get("id") or "")[:256]
    if not _VID.match(vid):
        return None   # CTEM would refuse the whole batch for one odd id
    ports = sorted({r["port"] for r in v.get("results") or [] if isinstance(r, dict)
                    and isinstance(r.get("port"), int) and 0 < r["port"] <= 65535})[:64]
    since = _when(v.get("since"))
    return {"id": vid, "since": since.isoformat() if since else None, "ports": ports}


def findings(s, secret, pages, targets, scans):
    """Each target host's whole finding list as the console has it now; a string is a warning for CTEM."""
    chunk, done = [], 0
    for aid, host in targets.items():
        try:
            items = [f for rows in pages(s, secret, f"/api/3/assets/{aid}/vulnerabilities") for f in map(_finding, rows) if f]
        except cc.HttpError as e:
            if e.status in (401, 403):
                msg = "the console account can't read asset vulnerabilities, so findings were skipped"
                cc.say(f"  Rapid7: {msg}")
                yield msg
                return
            if e.status == 404:
                continue   # the asset went away since the asset pass
            raise
        when = scans.get(aid)
        chunk.append({"asset_id": aid, "host": host, "scanned_at": when.isoformat() if when else None,
                      "findings": items[:5000]})
        done += 1
        if done % 1000 == 0:
            cc.say(f"  Rapid7: findings, {done:,} of {len(targets):,} hosts read")
        if len(chunk) >= FINDINGS_CHUNK:
            yield {"host_findings": chunk}
            chunk = []
    if chunk:
        yield {"host_findings": chunk}


def findings_due(s, state, host_key):
    """('full' | 'since' | None, since): every host every findings_full_hours, else hosts scanned since the last pass."""
    hours = float(s.get("findings_hours", 0) or 0)
    if hours <= 0:
        return None, 0.0
    now = time.time()
    if now - float(state.get(f"rapid7_findings_full_at:{host_key}", 0)) >= float(s.get("findings_full_hours", 24) or 24) * 3600:
        return "full", 0.0
    last = float(state.get(f"rapid7_findings_at:{host_key}", 0))
    return ("since", last) if now - last >= hours * 3600 else (None, 0.0)


def catalog_since(s, secret, pages, vuln, day):
    """Catalog entries added on or after `day` (YYYY-MM-DD), newest first; stops at the first older one. Yields
    lists of entries, or a warning string if the console ignored the order (then the daily whole read covers it)."""
    prev = None
    for rows in pages(s, secret, "/api/3/vulnerabilities", "sort=added,DESC"):
        out = []
        for r in rows:
            added = str(r.get("added") or "")[:10]
            if prev is not None and added > prev:
                yield "the console didn't sort the vulnerability catalog by date; new checks wait for the daily read"
                return
            prev = added
            if added < day:
                if out:
                    yield [v for v in map(vuln, out) if v]
                return
            out.append(r)
        if out:
            yield [v for v in map(vuln, out) if v]
