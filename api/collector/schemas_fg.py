"""Shipper batches from FortiManager (api/collector/agent/collector_fortimanager.py): FortiGates, their live WAN links,
and the MAC each one sees behind an inside address (collector_fg_neighbors.py)."""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, StringConstraints, field_validator

from api.collector.schemas import MAX_BATCH, _Batch, _Lax

FgText = Annotated[str, StringConstraints(strip_whitespace=True, max_length=64, pattern=r"^[^<>\x00-\x1f]*$")]
FgShort = Annotated[str, StringConstraints(strip_whitespace=True, max_length=24, pattern=r"^[^<>\x00-\x1f]*$")]


class FgLink(_Lax):
    """One WAN interface and the address the FortiGate reported for it just now."""
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._:/ -]+$")]
    alias: FgText | None = None
    role: FgShort | None = None
    type: FgShort | None = None
    mode: FgShort | None = None
    vdom: FgText | None = None
    address: Annotated[str, StringConstraints(max_length=45)]
    prefix: int | None = Field(None, ge=0, le=128)
    link: bool | None = None
    allowaccess: list[FgShort] = Field(default_factory=list, max_length=20)

    @field_validator("address")
    @classmethod
    def _ip(cls, v):
        import ipaddress
        return str(ipaddress.ip_address(v.strip()))


class FgMember(_Lax):
    name: FgText | None = None
    serial: FgText | None = None
    role: FgShort | None = None
    status: FgShort | None = None


Cidr = Annotated[str, StringConstraints(max_length=49, pattern=r"^[0-9a-fA-F:.]+(?:/\d{1,3})?$")]


class FgBgpNeighbor(_Lax):
    vdom: FgText | None = None
    ip: Annotated[str, StringConstraints(max_length=45)]
    remote_as: FgShort | None = None
    interface: FgText | None = None
    update_source: FgText | None = None
    description: FgText | None = None
    shutdown: FgShort | None = None

    @field_validator("ip")
    @classmethod
    def _ip(cls, v):
        import ipaddress
        return str(ipaddress.ip_address(v.strip()))


class FgBgpGroup(_Lax):
    vdom: FgText | None = None
    name: FgText | None = None
    remote_as: FgShort | None = None
    interface: FgText | None = None
    update_source: FgText | None = None


class FgBgpRange(_Lax):
    vdom: FgText | None = None
    prefix: Cidr | None = None
    group: FgText | None = None
    max: FgShort | None = None


class FgLocalIn(_Lax):
    vdom: FgText | None = None
    id: FgShort | None = None
    intf: list[FgText] = Field(default_factory=list, max_length=16)
    src: list[FgText] = Field(default_factory=list, max_length=16)
    dst: list[FgText] = Field(default_factory=list, max_length=16)
    service: list[FgText] = Field(default_factory=list, max_length=16)
    action: FgShort | None = None
    status: FgShort | None = None


class FgRouting(_Lax):
    read: Literal["ok", "error"]
    bgp_neighbors: list[FgBgpNeighbor] = Field(default_factory=list, max_length=256)
    bgp_groups: list[FgBgpGroup] = Field(default_factory=list, max_length=128)
    bgp_ranges: list[FgBgpRange] = Field(default_factory=list, max_length=128)
    local_in: list[FgLocalIn] = Field(default_factory=list, max_length=256)


class FgDevice(_Lax):
    serial: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9-]{4,40}$")]
    name: FgText | None = None
    adom: FgText | None = None
    hostname: FgText | None = None
    platform: FgText | None = None
    os_version: Annotated[str, StringConstraints(max_length=32, pattern=r"^[^<>\x00-\x1f]*$")] | None = None
    conn_status: FgShort | None = None
    ha_mode: FgShort | None = None
    ha_members: list[FgMember] = Field(default_factory=list, max_length=8)
    latitude: FgShort | None = None
    longitude: FgShort | None = None
    admin_ports: dict[Annotated[str, StringConstraints(pattern=r"^[a-z_]{1,32}$")], FgShort | None] = Field(default_factory=dict, max_length=8)
    live: Literal["ok", "offline", "error"]
    live_error: Annotated[str, StringConstraints(max_length=200, pattern=r"^[^<>\x00-\x1f]*$")] | None = None
    links: list[FgLink] = Field(default_factory=list, max_length=64)
    routing: FgRouting | None = None   # shipper 1.11.0+


class FgNeighbor(_Lax):
    """One inside address and the MAC a FortiGate saw at it just now (shipper 1.13.0+)."""
    serial: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9-]{4,40}$")]
    ip: Annotated[str, StringConstraints(max_length=45)]
    mac: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")]
    how: Literal["arp", "dhcp", "device"]
    interface: Annotated[str, StringConstraints(max_length=64, pattern=r"^[A-Za-z0-9._:/ -]*$")] | None = None
    hostname: Annotated[str, StringConstraints(max_length=253, pattern=r"^[A-Za-z0-9._-]*$")] | None = None

    @field_validator("ip")
    @classmethod
    def _ip(cls, v):
        import ipaddress
        a = ipaddress.ip_address(v.strip())
        if a.is_unspecified or a.is_loopback or a.is_link_local or a.is_multicast:
            raise ValueError("not a host address")
        return str(a)

    @field_validator("mac")
    @classmethod
    def _unicast(cls, v):
        if v == "00:00:00:00:00:00" or int(v[:2], 16) & 1:
            raise ValueError("not a unicast MAC")
        return v


class FortiManagerBatch(_Batch):
    kind: Literal["fortimanager"]
    devices: list[FgDevice] = Field(default_factory=list, max_length=MAX_BATCH)
    neighbors: list[FgNeighbor] = Field(default_factory=list, max_length=MAX_BATCH)
