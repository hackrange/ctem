"""FortiGates, their live WAN links and the MACs they see behind inside addresses, from FortiManager through the
shipper (api/core/fortigate.py, api/core/fortigate_mac.py).

Live only: a link row is what a FortiGate reported in the latest finished run, and a run's end deletes every link it
didn't report (a DHCP, LTE or Starlink address that moved on may be someone else's now). A FortiGate that didn't
answer keeps its row, marked offline or in error, with no links."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from api.core.encryption import EncryptedString
from api.models.base import Base, TimestampMixin, UUIDPrimaryKey


class FortiGate(Base, UUIDPrimaryKey, TimestampMixin):
    __tablename__ = "fortigates"

    integration_id: Mapped[str] = mapped_column(ForeignKey("integration_configs.id", ondelete="CASCADE"), nullable=False, index=True)
    serial: Mapped[str] = mapped_column(String(40), nullable=False)
    name: Mapped[str | None] = mapped_column(String(64), index=True)
    adom: Mapped[str | None] = mapped_column(String(64))
    hostname: Mapped[str | None] = mapped_column(String(64))
    platform: Mapped[str | None] = mapped_column(String(64))
    os_version: Mapped[str | None] = mapped_column(String(32))
    conn_status: Mapped[str | None] = mapped_column(String(24))      # FortiManager's tunnel to it: up, down
    ha_mode: Mapped[str | None] = mapped_column(String(24))
    ha_members: Mapped[list | None] = mapped_column(JSON)
    latitude: Mapped[str | None] = mapped_column(String(24))
    longitude: Mapped[str | None] = mapped_column(String(24))
    admin_ports: Mapped[dict | None] = mapped_column(JSON)            # admin_sport, admin_ssh_port, ... from its settings
    live: Mapped[str] = mapped_column(String(8), nullable=False)      # ok | offline | error, in the latest run
    live_error: Mapped[str | None] = mapped_column(String(200))
    live_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))   # when it last answered
    routing: Mapped[dict | None] = mapped_column(JSON)   # BGP neighbors, groups, ranges and local-in policies (shipper 1.11.0+)
    routing_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    run_id: Mapped[str] = mapped_column(String(36), nullable=False)
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (Index("ux_fortigates_integration_serial", "integration_id", "serial", unique=True),)


class FortiGateLink(Base, UUIDPrimaryKey):
    __tablename__ = "fortigate_links"

    integration_id: Mapped[str] = mapped_column(ForeignKey("integration_configs.id", ondelete="CASCADE"), nullable=False, index=True)
    fortigate_id: Mapped[str] = mapped_column(ForeignKey("fortigates.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)    # the interface: wan1, port2, lte1...
    alias: Mapped[str | None] = mapped_column(String(64))
    role: Mapped[str | None] = mapped_column(String(24))
    type: Mapped[str | None] = mapped_column(String(24))
    mode: Mapped[str | None] = mapped_column(String(24))             # static, dhcp, pppoe
    vdom: Mapped[str | None] = mapped_column(String(64))
    address: Mapped[str] = mapped_column(EncryptedString, nullable=False)
    address_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)   # search_hash of the address
    prefix: Mapped[int | None] = mapped_column(Integer)
    public: Mapped[bool] = mapped_column(Boolean, nullable=False)
    link_up: Mapped[bool | None] = mapped_column(Boolean)
    allowaccess: Mapped[list | None] = mapped_column(JSON)            # https, ssh, fgfm, ping... allowed on it
    run_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class FortiGateNeighbor(Base, UUIDPrimaryKey):
    """An inside address and the MAC one FortiGate saw at it in the latest finished run (its ARP table, a DHCP lease
    it gave, or a device it detected). device_id: the asset whose missing MAC this row filled in."""
    __tablename__ = "fortigate_neighbors"

    integration_id: Mapped[str] = mapped_column(ForeignKey("integration_configs.id", ondelete="CASCADE"), nullable=False, index=True)
    fortigate_id: Mapped[str] = mapped_column(ForeignKey("fortigates.id", ondelete="CASCADE"), nullable=False)
    ip: Mapped[str] = mapped_column(EncryptedString, nullable=False)
    ip_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)   # search_hash of the address
    mac: Mapped[str] = mapped_column(String(17), nullable=False)
    how: Mapped[str] = mapped_column(String(8), nullable=False)        # arp | dhcp | device
    interface: Mapped[str | None] = mapped_column(String(64))
    hostname: Mapped[str | None] = mapped_column(String(253))         # the name on the lease or detected device
    device_id: Mapped[str | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), index=True)
    run_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (UniqueConstraint("fortigate_id", "ip_hash", "mac", name="ux_fortigate_neighbors_where"),)
