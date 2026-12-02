"""Newest scan wins: InsightVM's cloud feed and the console (through a shipper) report the same findings, the cloud a
few hours behind. A finding only opens or closes on a scan at least as new as the one that last set its state."""
from __future__ import annotations

from datetime import datetime, timezone


def _aware(d: datetime | None) -> datetime | None:
    return None if d is None else (d if d.tzinfo else d.replace(tzinfo=timezone.utc))


def may_open(finding, scan: datetime | None) -> bool:
    last = _aware(finding.scan_at)
    return last is None or (scan is not None and _aware(scan) >= last)


def may_close(finding, scan: datetime | None) -> bool:
    last = _aware(finding.scan_at)
    return scan is not None and (last is None or _aware(scan) >= last)


def mark(finding, scan: datetime | None) -> None:
    scan, last = _aware(scan), _aware(finding.scan_at)
    if scan is not None and (last is None or scan > last):
        finding.scan_at = scan
