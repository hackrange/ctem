"""Where a device is, from the Windows location service as Tanium's GPS Location sensor reports it. Off by default:
an organization turns it on only under a policy that allows it. Kept to about 100 m, encrypted, latest reading only."""
from __future__ import annotations

from datetime import datetime, timezone

SENSOR = "GPS Location"


def on(config: dict | None) -> bool:
    return (config or {}).get("pull_location") is True


def _num(v, lo: float, hi: float) -> float | None:
    try:
        f = float(str(v).strip())
    except (TypeError, ValueError):
        return None
    return f if lo <= f <= hi else None


def position(rows: list[dict], virtual, chassis=None) -> dict | None:
    """The reading when the service is ready and allowed, never for a virtual machine (its host's place, not its own)."""
    if virtual is True:
        return None
    for r in rows:
        if str(r.get("Status") or "").strip().lower() != "ready" or str(r.get("Permission") or "").strip().lower() != "granted":
            continue
        if str(r.get("IsUnknown") or "").strip().lower() in ("true", "1", "yes"):
            continue
        lat, lon = _num(r.get("Latitude"), -90, 90), _num(r.get("Longitude"), -180, 180)
        if lat is None or lon is None or (abs(lat) < 0.01 and abs(lon) < 0.01):   # 0,0 is a blank reading, not the sea
            continue
        return {"lat": round(lat, 3), "lon": round(lon, 3), "at": datetime.now(timezone.utc).isoformat(), "source": "tanium",
                "fixed": str(chassis or "").strip().lower() == "desktop"}   # a desktop stays put: it can mark its office
    return None
