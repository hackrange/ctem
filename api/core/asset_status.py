"""Inventory statuses for Asset Management: one word per state, a label, and the spellings imports may use."""
from __future__ import annotations

import re

# None means "in use"; everything else is a reason the asset isn't simply with its person
STATUSES: dict[str, str] = {
    "shipped": "Shipped",
    "awaiting_return": "Awaiting return",
    "pending": "Pending fulfillment",
    "in_stock": "In stock",
    "repair": "In repair",
    "returned": "Returned",
    "retired": "Retired",
    "lost": "Lost",
    "stolen": "Stolen",
}
OVERDUE_DAYS = 10
OFFLINE_DAYS = 21   # Asset Management marks a device not heard from in longer than this   # shipped this long ago and nobody has confirmed it arrived

# how other inventory tools spell them; compared after lowercasing and squashing punctuation
_ALIASES = {
    "inuse": None, "active": None, "deployed": None, "assigned": None, "received": None, "delivered": None,
    "shipped": "shipped", "intransit": "shipped", "shipping": "shipped",
    "awaitingreturn": "awaiting_return", "pendingreturn": "awaiting_return", "returnrequested": "awaiting_return",
    "pending": "pending", "pendingfulfillment": "pending", "pendingfulfilment": "pending", "onorder": "pending",
    "instock": "in_stock", "stock": "in_stock", "available": "in_stock", "spare": "in_stock",
    "repair": "repair", "inrepair": "repair", "inmaintenance": "repair", "maintenance": "repair", "rma": "repair",
    "returned": "returned",
    "retired": "retired", "disposed": "retired", "decommissioned": "retired", "eol": "retired",
    "lost": "lost", "missing": "lost", "stolen": "stolen",
}
_UNKNOWN = object()


def parse(value: str | None):
    """A typed status to its key; None for in use; _UNKNOWN when nothing fits (the import reports it)."""
    squashed = re.sub(r"[^a-z]", "", (value or "").lower())
    if not squashed:
        return None
    if squashed in STATUSES:
        return squashed
    return _ALIASES.get(squashed, _UNKNOWN)


def is_unknown(v) -> bool:
    return v is _UNKNOWN


def label(status: str | None) -> str:
    return STATUSES.get(status or "", "In use")


def record_view(a) -> dict | None:
    """A device's inventory record for its page and lists; None when there's nothing to show."""
    if a is None or not (a.status or a.serial_number or a.asset_model or a.warranty_expires or a.received_at or a.location
                         or a.vendor):
        return None
    iso = lambda t: t.isoformat() if t else None  # noqa: E731
    return {"status": a.status, "label": label(a.status), "by": a.status_by, "at": iso(a.status_at),
            "note": a.status_note, "carrier": a.carrier, "tracking_number": a.tracking_number,
            "carrier_code": a.carrier_code, "carrier_status": a.carrier_status, "carrier_eta": iso(a.carrier_eta),
            "delivered_at": iso(a.delivered_at), "received_at": iso(a.received_at),
            "serial_number": a.serial_number, "asset_model": a.asset_model, "cost_center": a.cost_center,
            "stockroom": a.stockroom, "location": a.location, "vendor": a.vendor, "warranty_expires": iso(a.warranty_expires)}


# Not in anyone's hands yet: until a tool hears from it, coverage and control checks leave it out
NOT_DEPLOYED = ("shipped", "in_stock", "pending", "repair")


def not_deployed():
    """SQL on Device: its asset record says shipped, in stock, pending or in repair, and no tool (EDR, scanner,
    directory sign-in, network probe) has heard from it since that status was set."""
    from sqlalchemy import and_, exists, or_, select

    from api.models.device import Device, DeviceAssignment as A

    def since(col):
        return and_(col.is_not(None), or_(A.status_at.is_(None), col >= A.status_at))
    heard = or_(since(Device.last_seen), since(Device.edr_last_seen), since(Device.ad_last_logon), since(Device.alive_at))
    return exists(select(A.id).where(A.device_id == Device.id, A.status.in_(NOT_DEPLOYED), ~heard))
