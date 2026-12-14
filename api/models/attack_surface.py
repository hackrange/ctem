"""External Attack Surface (api/core/attack_surface.py): the public address ranges an admin says are the
organization's (an office's internet line, a firewall's WAN address), and the decisions on shared egress
addresses (an address 3 or more people's devices go out from: an office, unless someone marks it not ours)."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Integer, LargeBinary, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from api.core.encryption import EncryptedString
from api.models.base import Base, TimestampMixin, UUIDPrimaryKey


class SurfaceRange(Base, UUIDPrimaryKey, TimestampMixin):
    __tablename__ = "surface_ranges"

    cidr: Mapped[str] = mapped_column(EncryptedString, nullable=False)        # "203.0.113.8/29" or one address "/32"
    cidr_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)   # one row per range
    label: Mapped[str | None] = mapped_column(String(120))                   # "Dallas office, wan1"
    added_by: Mapped[str] = mapped_column(String(128), nullable=False)


class EgressDecision(Base, UUIDPrimaryKey, TimestampMixin):
    __tablename__ = "surface_egress_decisions"

    ip_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)   # search_hash of the address
    ours: Mapped[bool] = mapped_column(nullable=False)                        # False: not ours (a hotel, a carrier, a proxy)
    decided_by: Mapped[str] = mapped_column(String(128), nullable=False)


class SurfaceNetwork(Base, UUIDPrimaryKey):
    """A network block's registration (api/enrichment/rdap.py): who holds it. A failed lookup is kept as a one-address
    row without an owner, so it isn't retried for a week."""
    __tablename__ = "surface_networks"

    first: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    last: Mapped[str] = mapped_column(String(45), nullable=False)
    netname: Mapped[str | None] = mapped_column(String(120))
    owner: Mapped[str | None] = mapped_column(String(200))      # the ISP, or the customer it reassigned the block to
    country: Mapped[str | None] = mapped_column(String(8))
    registry: Mapped[str | None] = mapped_column(String(8))     # ARIN, RIPE, APNIC, LACNIC, AFRINIC
    net_type: Mapped[str | None] = mapped_column(String(40))    # the registry's type: REASSIGNED, ALLOCATED PA, ...
    isp: Mapped[str | None] = mapped_column(String(200))        # the ISP: the holder, or the holder of the block above
    from_up: Mapped[bool | None] = mapped_column(Boolean)       # fetched walking up for an ISP, not for an address of ours
    looked_up_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


class SharedEgress(Base, UUIDPrimaryKey):
    """A real client ISP address 3 or more people used in the last 24 hours, from a source other than the EDR
    (api/core/surface_sources.py): Zscaler's client public address. Replaced on every run: current only."""
    __tablename__ = "surface_shared_egress"

    source: Mapped[str] = mapped_column(String(8), nullable=False, index=True)     # ZS
    ip: Mapped[str] = mapped_column(EncryptedString, nullable=False)
    ip_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)    # search_hash, to match the EDR's
    people: Mapped[int] = mapped_column(nullable=False)
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class GeoDatabase(Base, UUIDPrimaryKey, TimestampMixin):
    """A downloaded IP-to-network database (MaxMind GeoLite2 ASN, api/enrichment/asn.py): one row per edition, kept in
    the database so the app and the workers read the same copy. Public data: no addresses of ours are in it."""
    __tablename__ = "geo_databases"

    edition: Mapped[str] = mapped_column(String(40), nullable=False, unique=True)       # GeoLite2-ASN
    source_sha256: Mapped[str] = mapped_column(String(64), nullable=False)               # the archive's published SHA-256
    built_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))           # the database's own build time
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    data: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)                     # the .mmdb file


class SurfaceExposure(Base, UUIDPrimaryKey, TimestampMixin):
    """What answers on one of our public addresses from the internet: CTEM's own outside check (source "check",
    api/core/outside_check.py) or what Shodan has seen (source "shodan", api/integrations/shodan.py). Current only:
    an address that leaves the attack surface loses its row at the next run."""
    __tablename__ = "surface_exposures"
    __table_args__ = (UniqueConstraint("source", "ip_hash", name="uq_surface_exposure_source_ip"),)

    source: Mapped[str] = mapped_column(String(8), nullable=False, index=True)
    ip: Mapped[str] = mapped_column(EncryptedString, nullable=False)
    ip_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    ports: Mapped[list | None] = mapped_column(JSON)          # ["tcp/443", "udp/500"]
    detail: Mapped[dict | None] = mapped_column(JSON)         # Shodan: vulns, products, last_update
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class SurfaceSeen(Base, UUIDPrimaryKey):
    """Every public address or range that has been ours, and when: kept after it leaves the attack surface, so CTEM can
    tell an address that moved away (stale) from one it never knew (api/core/surface_history.py). Kept two years."""
    __tablename__ = "surface_seen"
    __table_args__ = (UniqueConstraint("ip_hash", name="uq_surface_seen_ip"),)

    ip: Mapped[str] = mapped_column(EncryptedString, nullable=False)          # an address, or a range as listed
    ip_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    source: Mapped[str] = mapped_column(String(12), nullable=False)          # fortigate, cloud, range, office
    name: Mapped[str | None] = mapped_column(EncryptedString)                 # what it was: "US4114-FG01 wan1"
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


class SurfaceAssignment(Base, UUIDPrimaryKey):
    """Who held one of our public addresses, and when (api/core/surface_history.py): one row per period. A new period
    starts when an address becomes ours or changes holder (another FortiGate or interface, office, cloud resource or
    range); it ends (assigned_to) at the last hour it was seen ours. Open while it is still ours (assigned_to empty).
    Evidence for attribution after the address moves on; kept two years after it ends."""
    __tablename__ = "surface_assignments"

    ip: Mapped[str] = mapped_column(EncryptedString, nullable=False)
    ip_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(12), nullable=False)          # fortigate, cloud, range, office
    name: Mapped[str | None] = mapped_column(EncryptedString)                 # the holder: "US4114-FG01 wan1", an instance
    detail: Mapped[str | None] = mapped_column(EncryptedString)               # JSON: account, region, ISP, link, registry, people...
    assigned_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    assigned_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
