"""Asset Management import: map a file's columns, find each row's device and person, and work out what would change.
Smart on purpose: a blank cell changes nothing, a row that matches what's stored is left alone, and a few things are
never overwritten by a file: a device marked lost or stolen, and anything a person changed in CTEM in the last week."""
from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core import asset_status
from api.core.asset_people import People

PROTECT_DAYS = 7
IMPORT_MARK = " (import)"
# field -> header spellings, compared lowercased with everything but letters and digits removed
COLUMNS: dict[str, tuple[str, ...]] = {
    "hostname": ("name", "hostname", "computername", "devicename", "assetname", "computer", "device", "host"),
    "serial_number": ("serialnumber", "serial", "serialno", "servicetag", "sn"),
    "asset_model": ("model", "modelname", "devicemodel"),
    "assigned_name": ("assignedto", "assignedtoname", "assignee", "owner", "employee", "displayname", "user"),
    "username": ("samaccountname", "username", "assignedtousername", "assignedtosamaccountname", "userid", "login", "accountname"),
    "upn": ("upn", "userprincipalname", "assignedtoupn", "assignedtoemail", "email", "mail"),
    "logon": ("lastloggedinuser", "lastloggedonuser", "lastlogonuser", "lastuser", "lastsignin"),
    "status": ("inventorystatus", "assetstatus", "substate", "status", "state"),
    "carrier": ("carrier", "shippingcarrier", "shipper"),
    "tracking_number": ("trackingnumber", "tracking", "trackingno", "trackingid"),
    "cost_center": ("costcenter", "costcentre", "department"),
    "location": ("location", "physicalnetworklocation", "physicallocation", "networklocation", "site", "sitename",
                 "assetlocation", "branch"),
    "stockroom": ("stockroom", "warehouse", "depot"),
    "vendor": ("vendor", "supplier", "vendorname", "suppliername", "purchasedfrom", "reseller", "seller"),
    "warranty_expires": ("warrantyexpiration", "warrantyexpires", "warrantyend", "warranty", "warrantyenddate"),
    "status_note": ("inventorynote", "notes", "note", "comments"),
}
TEXT_FIELDS = ("asset_model", "cost_center", "stockroom", "location", "vendor")
# the only record fields an import may write, whatever a plan says
WRITABLE = frozenset({*TEXT_FIELDS, "serial_number", "warranty_expires", "status", "carrier", "tracking_number",
                      "status_note", "user_id"})
_CARRIERS = {"ups": "ups", "unitedparcelservice": "ups", "fedex": "fedex", "federalexpress": "fedex",
             "usps": "usps", "uspostalservice": "usps", "unitedstatespostalservice": "usps", "dhl": "dhl"}
_TRACK = re.compile(r"^[A-Z0-9]{6,40}$")
_SERIAL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/ -]{0,63}$")


def _squash(h: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (h or "").lower())


def map_columns(header: list[str]) -> dict[str, list[int]]:
    """field -> column indexes in priority order (Substate before State, so "Awaiting Return" beats "In use")."""
    names = [_squash(h) for h in header]
    out: dict[str, list[int]] = {}
    for field, spellings in COLUMNS.items():
        idx = [names.index(s) for s in spellings if s in names]
        if idx:
            out[field] = list(dict.fromkeys(idx))
    return out


def _get(row: list[str], cols: dict[str, list[int]], field: str) -> str:
    for i in cols.get(field, ()):
        if i < len(row) and row[i]:
            return row[i]
    return ""


def _when(v: str) -> date | None:
    v = v.strip()
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%m/%d/%y", "%Y/%m/%d", "%d-%b-%Y", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(v[:19], fmt).date()
        except ValueError:
            continue
    if re.fullmatch(r"\d{4,5}(\.\d+)?", v):
        from api.core.asset_file import excel_date
        return excel_date(float(v))
    return None


def parse_row(row: list[str], cols: dict[str, list[int]]) -> tuple[dict, list[str]]:
    """What the row asks for (only fields it fills in) and anything wrong with it."""
    want, issues = {}, []
    for f in TEXT_FIELDS:
        v = _get(row, cols, f)
        if v:
            want[f] = v[:128]
    serial = _get(row, cols, "serial_number")
    if serial:
        if _SERIAL.fullmatch(serial):
            want["serial_number"] = serial.upper()
        else:
            issues.append("serial number has characters it can't")
    w = _get(row, cols, "warranty_expires")
    if w:
        d = _when(w)
        if d:
            want["warranty_expires"] = d.isoformat()
        else:
            issues.append("warranty date not understood")
    st = _get(row, cols, "status")
    if st:
        key = asset_status.parse(st)
        if asset_status.is_unknown(key):
            issues.append(f"status \"{st[:40]}\" not understood")
        else:
            want["status"] = key
    carrier = _get(row, cols, "carrier")
    if carrier:
        c = _CARRIERS.get(_squash(carrier))
        if c:
            want["carrier"] = c
        else:
            issues.append("carrier not one of UPS, FedEx, USPS, DHL")
    tn = re.sub(r"[\s-]", "", _get(row, cols, "tracking_number")).upper()
    if tn:
        if _TRACK.fullmatch(tn):
            want["tracking_number"] = tn
            if "carrier" not in want and tn.startswith("1Z"):
                want["carrier"] = "ups"
        else:
            issues.append("tracking number not valid")
    note = _get(row, cols, "status_note")
    if note:
        want["status_note"] = note[:256]
    return want, issues


async def _devices(db: AsyncSession, hosts: set[str], serials: set[str]) -> tuple[dict, dict, set]:
    """host key -> device id (unique ones), serial -> device id (the asset record's, else the one a tool reported),
    and host keys more than one device has."""
    from api.core.device_match import host_key
    from api.models.device import Device, DeviceAssignment
    keys = {host_key(h) for h in hosts if h} - {None}
    by_host: dict[str, str] = {}
    dup: set[str] = set()
    kl = list(keys)
    for i in range(0, len(kl), 5000):
        for did, hk in (await db.execute(select(Device.id, Device.host_key).where(Device.host_key.in_(kl[i:i + 5000])))).all():
            if hk in by_host and by_host[hk] != str(did):
                dup.add(hk)
            by_host[hk] = str(did)
    for hk in dup:
        by_host.pop(hk, None)
    by_serial: dict[str, str] = {}
    sl = list(serials)
    for i in range(0, len(sl), 5000):
        for did, sn in (await db.execute(select(DeviceAssignment.device_id, DeviceAssignment.serial_number)
                                         .where(DeviceAssignment.serial_number.in_(sl[i:i + 5000])))).all():
            by_serial[sn] = str(did)
    # then the serial a tool reports for a device, when exactly one device has it
    told: dict[str, set] = {}
    for i in range(0, len(sl), 5000):
        for did, sn in (await db.execute(select(Device.id, Device.serial_number)
                                         .where(Device.serial_number.in_(sl[i:i + 5000])))).all():
            told.setdefault(sn, set()).add(str(did))
    for sn, ids in told.items():
        if sn not in by_serial and len(ids) == 1:
            by_serial[sn] = next(iter(ids))
    return by_host, by_serial, dup


async def build_plan(db: AsyncSession, header: list[str], rows: list[list[str]]) -> dict:
    """Every row's device, person and wanted values. Stored between preview and apply; apply re-checks it all."""
    from api.core.device_match import host_key
    cols = map_columns(header)
    if "hostname" not in cols and "serial_number" not in cols:
        raise ValueError("The file needs a device name or serial number column.")
    people = await People.load(db) if {"assigned_name", "username", "upn"} & cols.keys() else None
    hosts = {_get(r, cols, "hostname") for r in rows}
    serials = {_get(r, cols, "serial_number").upper() for r in rows} - {""}
    by_host, by_serial, dup = await _devices(db, hosts, serials)
    from api.core.asset_spelling import canon, spellings
    known = await spellings(db, [f for f in TEXT_FIELDS if f in cols])
    out, seen = [], {}
    for n, r in enumerate(rows, start=2):
        host = _get(r, cols, "hostname")
        want, issues = parse_row(r, cols)
        for f in known:   # the spelling the records already use
            if want.get(f):
                want[f] = canon(known, f, want[f])
        hk = host_key(host) if host else None
        did = by_host.get(hk) if hk else None
        if not did and want.get("serial_number"):
            did = by_serial.get(want["serial_number"])
        if not did:
            issues.append("more than one device has this name" if hk in dup else "no device with this name or serial")
        if people is not None:
            uid, how = people.resolve(_get(r, cols, "assigned_name"), _get(r, cols, "username"),
                                      _get(r, cols, "upn"), _get(r, cols, "logon"))
            if uid:
                want["user_id"] = uid
            elif how == "ambiguous":
                issues.append("more than one person has this name")
            elif how == "not_found":
                issues.append("no directory person matches the assignee")
        else:
            how = "blank"
        if did and did in seen:
            out[seen[did]]["issues"].append(f"replaced by row {n} for the same device")
            out[seen[did]]["device_id"] = None
        if did:
            seen[did] = len(out)
        out.append({"row": n, "host": (host or want.get("serial_number") or "")[:253], "device_id": did,
                    "who": how, "want": want, "issues": issues,
                    "person": (people.label.get(want["user_id"]) if people and want.get("user_id") else None)})
    return {"columns": {f: [header[i] for i in ix] for f, ix in cols.items()}, "rows": out}


def changes(rec, want: dict, now: datetime) -> tuple[dict, list[str]]:
    """field -> (old, new) the row would change on this record (None: no record yet), and what was kept on purpose."""
    kept: list[str] = []
    want = {f: v for f, v in want.items() if f in WRITABLE and (v is None or isinstance(v, str))}
    if "status" in want and want["status"] is not None and want["status"] not in asset_status.STATUSES:
        want.pop("status")
    cur = {f: getattr(rec, f, None) if rec is not None else None
           for f in ("user_id", "status", "carrier", "tracking_number", "status_note", "serial_number", *TEXT_FIELDS,
                     "warranty_expires")}
    if isinstance(cur["warranty_expires"], date):
        cur["warranty_expires"] = cur["warranty_expires"].isoformat()
    recent = now - timedelta(days=PROTECT_DAYS)

    def manual_since(at, by) -> bool:
        return bool(at and by and not by.endswith(IMPORT_MARK) and _aware(at) > recent)

    out = {}
    for f, v in want.items():
        if f in ("status", "carrier", "tracking_number", "status_note", "user_id"):
            continue
        if cur.get(f) != v:
            out[f] = (cur.get(f), v)
    if "user_id" in want and str(cur["user_id"] or "") != want["user_id"]:
        if rec is not None and manual_since(rec.updated_at if rec.assigned_by else None, rec.assigned_by):
            kept.append("assignment changed in CTEM this week")
        else:
            out["user_id"] = (cur["user_id"], want["user_id"])
    if "status" in want and want["status"] != cur["status"]:
        if cur["status"] in ("lost", "stolen"):
            kept.append(f"marked {cur['status']}: change that on the device")
        elif rec is not None and manual_since(rec.status_at, rec.status_by):
            kept.append("status changed in CTEM this week")
        else:
            out["status"] = (cur["status"], want["status"])
    status_after = out["status"][1] if "status" in out else cur["status"]
    for f in ("carrier", "tracking_number"):
        if f in want and want[f] != cur[f]:
            if status_after == "shipped":
                out[f] = (cur[f], want[f])
            else:
                kept.append("tracking only applies to shipped")
    if "status_note" in want and want["status_note"] != cur["status_note"] and status_after:
        out["status_note"] = (cur["status_note"], want["status_note"])
    return out, list(dict.fromkeys(kept))


def _aware(t: datetime) -> datetime:
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def apply_changes(rec, ch: dict, actor: str, now: datetime) -> None:
    """Write one record's changes the way the device page would."""
    by = (actor[: 128 - len(IMPORT_MARK)] + IMPORT_MARK)
    ch = {f: v for f, v in ch.items() if f in WRITABLE}
    for f, (_, new) in ch.items():
        if f == "warranty_expires":
            rec.warranty_expires = date.fromisoformat(new) if new else None
        elif f not in ("status", "user_id"):
            setattr(rec, f, new)
    if "user_id" in ch:
        rec.user_id, rec.assigned_by = ch["user_id"][1], by
    if "status" in ch:
        old, new = ch["status"]
        rec.status, rec.status_by, rec.status_at = new, by, now
        if old == "shipped" and new != "shipped":
            rec.received_at = now if new is None else rec.received_at
            if "carrier" not in ch:
                rec.carrier = rec.tracking_number = None
            rec.delivered_at = rec.carrier_code = rec.carrier_status = rec.carrier_eta = rec.carrier_checked_at = None
        if new is None:
            rec.status_note = None
    rec.imported_at = now
