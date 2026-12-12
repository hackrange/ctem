"""When a device was last really online, by any tool: the newest contact a tool itself reported (an agent's check-in,
an EDR heartbeat, a scan, a directory logon). A sync that merely listed the device again is not a
contact, so stamps that only say "this sync saw it in the list" never count. Nor does a network probe: it answers for
an address, and after DHCP hands the address to another machine an old record would look online."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import exists, or_, select

from api.models.agent_seen import DeviceSourceSeen as Seen
from api.models.device import Device

# Feeds whose device_source_seen stamp is the device's own last contact (api/core/source_seen.py callers that pass seen)
OWN_CONTACT = ("tanium", "zscaler", "rapid7_insightvm")


def _aware(v: datetime | None) -> datetime | None:
    return None if v is None else v if v.tzinfo else v.replace(tzinfo=timezone.utc)


def online_since(cut):
    """SQL: some tool reported its own contact with the device at or after cut."""
    return or_(Device.last_seen >= cut, Device.edr_last_seen >= cut, Device.ad_last_logon >= cut,
               exists().where(Seen.device_id == Device.id, Seen.source.in_(OWN_CONTACT), Seen.seen_at >= cut))


async def contacts(db, devices: list) -> dict[str, list[tuple[str, datetime]]]:
    """{device id: [(tool, when), ...] newest first} from each tool's own contact."""
    from api.core.vendor_names import name
    ids = [str(d.id) for d in devices]
    stamps: dict[str, dict[str, datetime]] = {i: {} for i in ids}
    for i in range(0, len(ids), 1000):
        rows = await db.execute(select(Seen.device_id, Seen.source, Seen.seen_at).where(
            Seen.device_id.in_(ids[i:i + 1000]), Seen.source.in_(OWN_CONTACT)))
        for did, src, at in rows.all():
            stamps[str(did)][name(src)] = _aware(at)
    out = {}
    for d in devices:
        got = dict(stamps[str(d.id)])
        if d.edr_last_seen:   # a record hidden in the EDR console is usually a reimage's old copy: say so
            edr = name(d.edr_vendor) if d.edr_vendor else "EDR"
            got[f"{edr} (hidden record)" if d.edr_hidden else edr] = _aware(d.edr_last_seen)
        if d.ad_last_logon:
            got["AD logon"] = _aware(d.ad_last_logon)
        last = _aware(d.last_seen)   # a scan or agent report; named above when its tool stamps its own contact
        if last and not any(abs((v - last).total_seconds()) < 1 for v in got.values()):
            got["scanner"] = last
        out[str(d.id)] = sorted(got.items(), key=lambda kv: kv[1], reverse=True)
    return out


def describe(seen: list[tuple[str, datetime]]) -> str:
    return "; ".join(f"{tool} {at.strftime('%Y-%m-%d %H:%M')}" for tool, at in seen)
