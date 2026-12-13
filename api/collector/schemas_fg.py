"""Shipper batches from FortiManager (api/collector/agent/collector_fortimanager.py): FortiGates and their live WAN links."""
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


class FortiManagerBatch(_Batch):
    kind: Literal["fortimanager"]
    devices: list[FgDevice] = Field(default_factory=list, max_length=MAX_BATCH)
