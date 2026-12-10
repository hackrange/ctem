"""Nearest town and nearest office for a position, from data shipped with open-ctem: nothing about where a device is
leaves the server. Towns: GeoNames (CC BY 4.0), places of 5,000 people or more in the US and Canada."""
from __future__ import annotations

import csv
import math
import statistics
from functools import lru_cache
from pathlib import Path

_TOWNS = Path(__file__).with_name("geodata") / "us_ca_towns.csv"
AT_OFFICE_KM = 1.0
MIN_DESKTOPS = 3     # an office's point needs this many desktops placed there
MAX_SPREAD_KM = 25   # desktops of one office further apart than this are not one building


def km(a: tuple[float, float], b: tuple[float, float]) -> float:
    la1, lo1, la2, lo2 = map(math.radians, (*a, *b))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 6371.0 * 2 * math.asin(min(1.0, math.sqrt(h)))


@lru_cache(maxsize=1)
def _towns() -> list[tuple[str, str, str, float, float]]:
    with _TOWNS.open(encoding="utf-8", newline="") as fh:
        return [(r["name"], r["state"], r["country"], float(r["lat"]), float(r["lon"])) for r in csv.DictReader(fh)]


def nearest_town(lat: float, lon: float) -> dict | None:
    """The closest listed town, or None far from any (another country, or at sea)."""
    best, d = None, 1e9
    for t in _towns():
        if abs(t[3] - lat) > 1.5 or abs(t[4] - lon) > 2.5:   # cheap box first
            continue
        k = km((lat, lon), (t[3], t[4]))
        if k < d:
            best, d = t, k
    if best is None or d > 80:
        return None
    return {"city": best[0], "state": best[1], "country": best[2], "km": round(d, 1)}


def anchors(points: dict[tuple[str, str], list[tuple[float, float]]]) -> list[dict]:
    """An office's point: the median of its desktops' positions, when there are enough of them close together."""
    out = []
    for (city, state), pts in points.items():
        if len(pts) < MIN_DESKTOPS:
            continue
        mid = (statistics.median(p[0] for p in pts), statistics.median(p[1] for p in pts))
        near = [p for p in pts if km(p, mid) <= MAX_SPREAD_KM]
        if len(near) < MIN_DESKTOPS:
            continue
        mid = (round(statistics.median(p[0] for p in near), 3), round(statistics.median(p[1] for p in near), 3))
        out.append({"city": city, "state": state, "lat": mid[0], "lon": mid[1], "desktops": len(near)})
    return out


def nearest_office(lat: float, lon: float, offices: list[dict]) -> dict | None:
    if not offices:
        return None
    o = min(offices, key=lambda o: km((lat, lon), (o["lat"], o["lon"])))
    d = km((lat, lon), (o["lat"], o["lon"]))
    return {"city": o["city"], "state": o["state"], "lat": o["lat"], "lon": o["lon"], "km": round(d, 1), "at_office": d <= AT_OFFICE_KM}
