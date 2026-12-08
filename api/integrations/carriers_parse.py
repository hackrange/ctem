"""Shipping carrier tracking: tracking number formats and the parsers that turn each carrier's answer into one
status (api/integrations/carriers.py makes the calls). Every parser is defensive: a missing or odd field gives
"unknown", never an exception."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, time, timezone
from typing import Any

CODES = ("label_created", "in_transit", "out_for_delivery", "delivered", "exception", "returned", "unknown")
NOT_FOUND = "Not found at carrier"

# Uppercase letters and digits only; anything else (paths, spaces, query characters) never reaches a URL
_FORMATS = {
    "ups": re.compile(r"1Z[0-9A-Z]{16}|T[0-9]{10}|[0-9]{9}|[0-9]{12}|[0-9]{18}|9[0-9]{21,25}"),
    "fedex": re.compile(r"[0-9]{12}|[0-9]{15}|[0-9]{20}|[0-9]{22}|[0-9]{34}"),
    "usps": re.compile(r"[0-9]{20,22}|[0-9]{26}|[0-9]{30}|[0-9]{34}|[A-Z]{2}[0-9]{9}[A-Z]{2}|82[0-9]{8}"),
    "dhl": re.compile(r"[0-9]{10,11}|(?=[0-9A-Z]*[0-9])[0-9A-Z]{12,39}"),
}
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]")


@dataclass(frozen=True)
class TrackResult:
    code: str
    description: str | None
    delivered_at: datetime | None
    eta: date | None


def valid_tracking(carrier: str, number: str) -> bool:
    fmt = _FORMATS.get(carrier) if isinstance(carrier, str) else None
    return bool(fmt and isinstance(number, str) and len(number) <= 40 and fmt.fullmatch(number))


def normalize(number: str) -> str:
    """What a person typed, as carriers want it: spaces and dashes dropped, uppercased."""
    return re.sub(r"[\s\-]", "", str(number or "")).upper()


def clean(v: Any) -> str | None:
    if not isinstance(v, str):
        return None
    s = " ".join(_CTRL.sub(" ", v).split())[:200]
    return s or None


def _dig(d: Any, *keys: str) -> Any:
    for k in keys:
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def _first(v: Any) -> dict:
    return v[0] if isinstance(v, list) and v and isinstance(v[0], dict) else {}


def _list(v: Any) -> list[dict]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _iso(v: Any) -> datetime | None:
    """An ISO 8601 time in UTC; one without an offset is taken as UTC."""
    if not isinstance(v, str) or not v.strip():
        return None
    try:
        d = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
    except ValueError:
        try:
            d = datetime.combine(date.fromisoformat(v.strip()[:10]), time())
        except ValueError:
            return None
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def _day(v: Any) -> date | None:
    d = _iso(v)
    return d.date() if d else None


def _ymd(v: Any, hms: Any = None) -> datetime | None:
    """UPS dates are YYYYMMDD and times HHMMSS or HH:MM:SS."""
    if not isinstance(v, str) or not re.fullmatch(r"[0-9]{8}", v):
        return None
    t = re.sub(r"[^0-9]", "", hms) if isinstance(hms, str) else ""
    t = t if re.fullmatch(r"[0-9]{6}", t) else "000000"
    try:
        return datetime.strptime(v + t, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _done(code: str, description: str | None, delivered_at: datetime | None, eta: date | None) -> TrackResult:
    code = code if code in CODES else "unknown"
    return TrackResult(code, description, delivered_at if code == "delivered" else None,
                       None if code == "delivered" else eta)


_UPS = {"D": "delivered", "I": "in_transit", "O": "out_for_delivery", "X": "exception", "M": "label_created",
        "P": "label_created", "MV": "label_created", "RS": "returned"}


def parse_ups(body: Any) -> TrackResult:
    ship = _first(_dig(body, "trackResponse", "shipment"))
    pkg = _first(ship.get("package"))
    if not pkg:
        return TrackResult("unknown", NOT_FOUND, None, None)
    cur = pkg.get("currentStatus") if isinstance(pkg.get("currentStatus"), dict) else {}
    act = _first(pkg.get("activity"))
    st = act.get("status") if isinstance(act.get("status"), dict) else {}
    kind = next((str(k).upper() for k in (st.get("type"), cur.get("type"), cur.get("code"))
                 if isinstance(k, str) and k.upper() in _UPS), "")
    code = _UPS.get(kind, "unknown")
    desc = clean(cur.get("description")) or clean(cur.get("simplifiedTextDescription")) or clean(st.get("description"))
    dates = {str(d.get("type") or "").upper(): d.get("date") for d in _list(pkg.get("deliveryDate"))}
    end = _dig(pkg, "deliveryTime", "endTime")
    delivered = None
    if code == "delivered":
        gmt = _ymd(act.get("gmtDate"), act.get("gmtTime")) if str(st.get("type") or "").upper() == "D" else None
        delivered = gmt or _ymd(dates.get("DEL"), end)   # DEL is local time with no offset: taken as UTC
    eta = _ymd(dates.get("RDD")) or _ymd(dates.get("SDD"))
    return _done(code, desc, delivered, eta.date() if eta else None)


_FEDEX = {"DL": "delivered", "OD": "out_for_delivery", "IT": "in_transit", "AR": "in_transit", "DP": "in_transit",
          "PU": "in_transit", "IN": "in_transit", "AF": "in_transit", "OC": "label_created", "PX": "label_created",
          "DE": "exception", "CA": "exception", "SE": "exception", "RS": "returned"}


def parse_fedex(body: Any) -> TrackResult:
    tr = _first(_first(_dig(body, "output", "completeTrackResults")).get("trackResults"))
    err = tr.get("error") if isinstance(tr.get("error"), dict) else {}
    lsd = tr.get("latestStatusDetail") if isinstance(tr.get("latestStatusDetail"), dict) else {}
    if not tr or ("NOTFOUND" in str(err.get("code") or "").upper().replace(".", "") and not lsd):
        return TrackResult("unknown", NOT_FOUND, None, None)
    raw = next((str(k).upper() for k in (lsd.get("code"), lsd.get("derivedCode"))
                if isinstance(k, str) and k.upper() in _FEDEX), "")
    times = {str(d.get("type") or "").upper(): d.get("dateTime") for d in _list(tr.get("dateAndTimes"))}
    eta = _day(times.get("ESTIMATED_DELIVERY")) or _day(_dig(tr, "estimatedDeliveryTimeWindow", "window", "ends"))
    desc = clean(lsd.get("description")) or clean(lsd.get("statusByLocale"))
    return _done(_FEDEX.get(raw, "unknown"), desc, _iso(times.get("ACTUAL_DELIVERY")), eta)


_USPS = {"pre-shipment": "label_created", "accepted": "in_transit", "in transit": "in_transit",
         "out for delivery": "out_for_delivery", "delivered": "delivered", "alert": "exception",
         "available for pickup": "in_transit", "return to sender": "returned"}


def parse_usps(body: Any) -> TrackResult:
    if not isinstance(body, dict) or not body:
        return TrackResult("unknown", NOT_FOUND, None, None)
    cat = " ".join(str(body.get("statusCategory") or "").lower().split())
    code = _USPS.get(cat, "unknown")
    desc = clean(body.get("status")) or clean(body.get("statusSummary"))
    delivered = None
    if code == "delivered":
        for ev in _list(body.get("trackingEvents")):
            if "delivered" in str(ev.get("eventType") or "").lower():
                delivered = _iso(ev.get("eventTimestamp"))
                if delivered:
                    break
    return _done(code, desc, delivered, _day(body.get("expectedDeliveryDate")))


_DHL = {"pre-transit": "label_created", "transit": "in_transit", "delivered": "delivered", "failure": "exception",
        "unknown": "unknown"}


def parse_dhl(body: Any) -> TrackResult:
    ship = _first(_dig(body, "shipments"))
    if not ship:
        return TrackResult("unknown", NOT_FOUND, None, None)
    st = ship.get("status") if isinstance(ship.get("status"), dict) else {}
    code = _DHL.get(str(st.get("statusCode") or "").lower(), "unknown")
    desc = clean(st.get("description")) or clean(st.get("status"))
    return _done(code, desc, _iso(st.get("timestamp")), _day(ship.get("estimatedTimeOfDelivery")))


PARSERS = {"ups": parse_ups, "fedex": parse_fedex, "usps": parse_usps, "dhl": parse_dhl}
