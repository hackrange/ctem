from __future__ import annotations

import enum
import uuid
from datetime import date, datetime

from sqlalchemy import JSON, Boolean, Date, DateTime, Enum, Float, ForeignKey, Index, Integer, String, Text, event
from sqlalchemy.orm import Mapped, mapped_column, relationship

from api.core.device_match import NOT_HOSTS, add_source, host_key, normalize_mac
from api.core.encryption import EncryptedJSON, EncryptedString
from api.models.base import Base, TimestampMixin, UUIDPrimaryKey


class DeviceType(str, enum.Enum):
    workstation = "workstation"
    server = "server"
    network_device = "network_device"
    cloud_instance = "cloud_instance"
    code_repository = "code_repository"   # a source repository a SAST tool scans
    website = "website"                   # an external site a DAST tool scans
    cloud_resource = "cloud_resource"     # a bucket, role, security group... a CSPM tool checks
    printer = "printer"
    phone = "phone"                       # a handset or tablet: iOS, iPadOS, Android
    camera = "camera"                     # an IP camera or video recorder
    storage = "storage"                   # a NAS or SAN appliance
    mainframe = "mainframe"               # IBM big iron: z/OS, IBM i (AS/400) and AIX on Power
    unknown = "unknown"


# Not hosts: kept out of host views and host counts
NON_HOST_TYPES = (DeviceType.code_repository, DeviceType.website, DeviceType.cloud_resource)
# So many of these that lists and counts leave them out unless someone asks for them by type
HIDDEN_BY_DEFAULT = (DeviceType.cloud_resource,)


class RiskGrade(str, enum.Enum):
    A = "A"
    B = "B"
    C = "C"
    D = "D"
    F = "F"


class Device(Base, UUIDPrimaryKey, TimestampMixin):
    __tablename__ = "devices"
    # A person's detected machines (risk rescoring reads them for every person); built CONCURRENTLY after start-up
    __table_args__ = (Index("ix_devices_owner_user_id", "owner_user_id", info={"concurrent": True}),)

    hostname: Mapped[str] = mapped_column(String(253), nullable=False, index=True)
    fqdn: Mapped[str | None] = mapped_column(String(512))
    host_key: Mapped[str | None] = mapped_column(String(253), index=True)  # see api.core.device_match
    ip: Mapped[str | None] = mapped_column(EncryptedString)
    ip_hash: Mapped[str | None] = mapped_column(String(64), index=True)  # HMAC for search
    ip_reports: Mapped[dict | None] = mapped_column(EncryptedJSON)   # each tool's last address for it (api/core/ip_reports.py)
    mac_address: Mapped[str | None] = mapped_column(String(17))
    serial_number: Mapped[str | None] = mapped_column(String(64), index=True)   # as a tool reported it (note_serial)
    os: Mapped[str | None] = mapped_column(String(128))
    os_version: Mapped[str | None] = mapped_column(String(128))
    device_type: Mapped[DeviceType] = mapped_column(Enum(DeviceType), default=DeviceType.unknown, nullable=False)
    # Why CTEM thinks it's that type, and whether it can run an endpoint agent (api/core/device_kind.py)
    type_confidence: Mapped[str | None] = mapped_column(String(8))
    type_evidence: Mapped[str | None] = mapped_column(String(300))
    agent_capable: Mapped[bool | None] = mapped_column(Boolean)

    # Active Directory
    ad_dn: Mapped[str | None] = mapped_column(EncryptedString)
    ad_ou_keys: Mapped[str | None] = mapped_column(Text)   # keyed hashes of the DN's OU names (api.core.device_ou)
    ad_joined: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    ad_last_logon: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Last activity
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    last_login_user: Mapped[str | None] = mapped_column(EncryptedString)
    last_login_user_hash: Mapped[str | None] = mapped_column(String(64), index=True)
    recent_logins: Mapped[list | None] = mapped_column(EncryptedJSON)   # newest first, from the EDR's login history

    # Endpoint protection
    edr_vendor: Mapped[str | None] = mapped_column(String(64))  # crowdstrike, sentinelone, defender, none
    edr_active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    edr_last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    edr_contained: Mapped[bool | None] = mapped_column(Boolean)  # network-isolated by the EDR
    edr_hidden: Mapped[bool | None] = mapped_column(Boolean)     # hidden in the EDR console (Falcon "hide host")
    edr_device_id: Mapped[str | None] = mapped_column(String(64))  # the EDR's own host id (Falcon aid)
    # Where the EDR says the host is: its AD site, OUs and domain, and the public address it reaches the internet from
    edr_site: Mapped[str | None] = mapped_column(String(128))
    edr_ou: Mapped[str | None] = mapped_column(String(1024))
    edr_domain: Mapped[str | None] = mapped_column(String(253))
    public_ip: Mapped[str | None] = mapped_column(EncryptedString)
    public_ip_hash: Mapped[str | None] = mapped_column(String(64), index=True)  # HMAC, to group hosts sharing one
    # Where CTEM thinks it is (api/core/location.py): plain so lists can filter by it; the evidence is encrypted
    subnet_hash: Mapped[str | None] = mapped_column(String(64), index=True)     # HMAC of its /24, to find neighbors
    loc_site: Mapped[str | None] = mapped_column(String(128))
    loc_office: Mapped[str | None] = mapped_column(String(128))
    loc_city: Mapped[str | None] = mapped_column(String(128), index=True)
    loc_state: Mapped[str | None] = mapped_column(String(64), index=True)
    loc_confidence: Mapped[str | None] = mapped_column(String(8))               # high, medium, low
    loc_evidence: Mapped[list | None] = mapped_column(EncryptedJSON)
    loc_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    position: Mapped[dict | None] = mapped_column(EncryptedJSON)   # reported lat/lon to ~100 m (api/integrations/tanium_location.py)
    # The shipper's network probe (ping and a TCP connect to common ports): when it last answered, and on what
    probed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    alive_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    alive_ports: Mapped[str | None] = mapped_column(String(256))   # "22/tcp 445/tcp", or "icmp" when only ping answered
    silent_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))   # first unanswered probe; cleared by any answer
    pruned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))      # its findings were removed as gone (stale_hosts)
    raw_risk_score: Mapped[float | None] = mapped_column(Float)  # score before the containment discount
    raw_risk_grade: Mapped[str | None] = mapped_column(String(1))
    # From the EDR's policies; None means the feed couldn't tell us
    firewall_enabled: Mapped[bool | None] = mapped_column(Boolean)
    usb_storage_blocked: Mapped[bool | None] = mapped_column(Boolean)
    # The EDR policies in effect on this host (api/models/edr_policy.py), for the Firewall and USB tabs and scoring
    edr_prevention_policy: Mapped[str | None] = mapped_column(String(64))
    edr_firewall_policy: Mapped[str | None] = mapped_column(String(64))
    edr_usb_policy: Mapped[str | None] = mapped_column(String(64))
    edr_posture: Mapped[dict | None] = mapped_column(JSON)   # the EDR's posture checks (Falcon Zero Trust Assessment)
    pentest: Mapped[dict | None] = mapped_column(JSON)       # the newest autonomous pentest's view of it (NodeZero)
    # No longer written: rescore marks go to device_score_marks (api/scoring/dirty.py)
    score_inputs_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    idp_login_keys: Mapped[str | None] = mapped_column(Text)   # ",hash,hash,": who the identity provider saw sign in, for search
    idp_device: Mapped[dict | None] = mapped_column(EncryptedJSON)   # the identity provider's device record (Okta): users, posture
    tanium: Mapped[dict | None] = mapped_column(EncryptedJSON)   # Tanium's view: users, encryption, patches (api/integrations/tanium.py)
    patch_last_installed: Mapped[date | None] = mapped_column(Date)   # newest patch the patch agent saw installed, for filters

    # Network exposure
    is_internet_exposed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # Risk
    risk_score: Mapped[float | None] = mapped_column(Float)
    risk_grade: Mapped[RiskGrade | None] = mapped_column(Enum(RiskGrade))
    # Rolled up by the scoring engine so lists can sort on them cheaply
    open_findings: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    kev_findings: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)

    # Not In Scope: set by admin or cyber with a justification and an end date. While it runs, nothing on
    # the device counts against it (risk 0, no open findings, left out of vuln counts and GRC checks).
    scope_exempt_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    scope_exempt_reason: Mapped[str | None] = mapped_column(EncryptedString)
    scope_exempt_by: Mapped[str | None] = mapped_column(String(128))
    scope_exempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Business criticality from the scanner (Rapid7: Very High ... Very Low); weights risk scoring
    criticality: Mapped[str | None] = mapped_column(String(16))

    # Source tracking
    source: Mapped[str | None] = mapped_column(String(64))  # ldap, qualys, crowdstrike...
    source_id: Mapped[str | None] = mapped_column(String(256))
    sources: Mapped[str | None] = mapped_column(String(512))  # every feed that saw it: ",crowdstrike,ldap,"

    # Owner
    owner_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    tags: Mapped[list[DeviceTag]] = relationship(back_populates="device", cascade="all, delete-orphan")
    findings: Mapped[list] = relationship("Finding", back_populates="device")
    owner: Mapped[object | None] = relationship("User", foreign_keys=[owner_user_id])  # detected from sign-ins
    assignment: Mapped[DeviceAssignment | None] = relationship(back_populates="device", uselist=False,
                                                               cascade="all, delete-orphan")


@event.listens_for(Device, "before_insert")
@event.listens_for(Device, "before_update")
def _set_host_key(_mapper, _conn, dev: Device) -> None:
    dev.host_key = None if dev.source in NOT_HOSTS else host_key(dev.hostname)
    add_source(dev, dev.source, seen=False)   # any save runs this: only a feed's own add_source says it reported
    if dev.mac_address:   # one spelling, so the same NIC from two feeds matches (api/core/device_mac.py fixes old rows)
        dev.mac_address = normalize_mac(dev.mac_address)


class DeviceAssignment(Base, UUIDPrimaryKey, TimestampMixin):
    """Who is supposed to use a device, and where it is. Set by people (admin/inventory), never by a sync."""
    __tablename__ = "device_assignments"

    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, unique=True)
    user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    assigned_by: Mapped[str | None] = mapped_column(String(128))
    note: Mapped[str | None] = mapped_column(EncryptedString)
    # shipped | lost | stolen | returned; None = in normal use
    status: Mapped[str | None] = mapped_column(String(16), index=True)
    status_by: Mapped[str | None] = mapped_column(String(128))
    status_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status_note: Mapped[str | None] = mapped_column(EncryptedString)
    carrier: Mapped[str | None] = mapped_column(String(8))           # ups | fedex | usps | dhl, only while shipped
    tracking_number: Mapped[str | None] = mapped_column(String(40))
    # Asset Management (api/core/asset_status.py): what the asset is, and the carrier's word on a shipment
    serial_number: Mapped[str | None] = mapped_column(String(64), index=True)
    asset_model: Mapped[str | None] = mapped_column(String(128))
    cost_center: Mapped[str | None] = mapped_column(String(128))
    location: Mapped[str | None] = mapped_column(String(128), index=True)   # site as the inventory names it
    vendor: Mapped[str | None] = mapped_column(String(128), index=True)     # who supplied or shipped it (not the carrier)
    stockroom: Mapped[str | None] = mapped_column(String(128))
    warranty_expires: Mapped[date | None] = mapped_column(Date)
    received_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))   # last shipment confirmed received
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # the carrier says it got there
    carrier_code: Mapped[str | None] = mapped_column(String(20))       # in_transit, delivered... (carriers.TrackResult)
    carrier_status: Mapped[str | None] = mapped_column(String(200))
    carrier_eta: Mapped[date | None] = mapped_column(Date)
    carrier_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    imported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))   # last changed by an import

    device: Mapped[Device] = relationship(back_populates="assignment")
    user: Mapped[object] = relationship("User", foreign_keys=[user_id])


class DeviceTag(Base):
    __tablename__ = "device_tags"
    # Tag-scoped access looks devices up by tag; the primary key leads with device_id, so that was a full scan
    __table_args__ = (Index("ix_device_tags_tag_id", "tag_id", info={"concurrent": True}),)

    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True)
    tag_id: Mapped[str] = mapped_column(ForeignKey("tags.id", ondelete="CASCADE"), primary_key=True)

    device: Mapped[Device] = relationship(back_populates="tags")
    tag: Mapped[object] = relationship("Tag")


class DeviceScoreMark(Base):
    """A device whose score inputs changed at `at` (api/scoring/dirty.py). Insert-only and without a foreign key, so
    marking never locks a device row: a mark can't deadlock with a sync that is updating the same devices."""
    __tablename__ = "device_score_marks"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(String(36), nullable=False)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


from api.models import agent_seen as _agent_seen  # noqa: E402,F401 -- its tables travel with Device's
from api.models import segmentation as _segmentation  # noqa: E402,F401
from api.core import source_seen as _source_seen  # noqa: E402
_source_seen.install()
