from __future__ import annotations

import enum
import uuid
from datetime import date, datetime

from sqlalchemy import Boolean, event, Date, DateTime, Enum, Float, ForeignKey, Index, Integer, JSON, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from api.core.encryption import EncryptedJSON, EncryptedString
from api.models.base import Base, TimestampMixin, UUIDPrimaryKey


class FindingStatus(str, enum.Enum):
    open = "open"
    in_progress = "in_progress"
    remediated = "remediated"
    risk_accepted = "risk_accepted"
    false_positive = "false_positive"
    merged = "merged"   # a duplicate of another tool's finding for that CVE on that host (pentest_merge, scanner_merge)


class Vulnerability(Base, UUIDPrimaryKey, TimestampMixin):
    """Normalized vulnerability definition (CVE or scanner-specific)."""
    __tablename__ = "vulnerabilities"
    # Connectors look up their own catalog rows by (source, source_vuln_id); built CONCURRENTLY (api/core/db_indexes.py)
    __table_args__ = (Index("ix_vulnerabilities_source_svid", "source", "source_vuln_id", info={"concurrent": True}),)

    cve_id: Mapped[str | None] = mapped_column(String(32), index=True)         # CVE-YYYY-NNNNN
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    cvss_base: Mapped[float | None] = mapped_column(Float)
    cvss_vector: Mapped[str | None] = mapped_column(String(256))
    epss_score: Mapped[float | None] = mapped_column(Float)                     # 0.0-1.0
    epss_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    score_inputs_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)   # api/scoring/dirty.py
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    kev_added_date: Mapped[date | None] = mapped_column(Date)
    attack_vector: Mapped[str | None] = mapped_column(String(32))               # network, adjacent, local, physical
    exploit_available: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    exploit_maturity: Mapped[str | None] = mapped_column(String(32))            # poc, functional, weaponized
    # An autonomous pentest exploited it here, on a finding still open (this CVE from any source)
    pentest_exploited: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    threat_actors: Mapped[list | None] = mapped_column(JSON)    # adversaries known to exploit it (EDR threat intel)
    exprt_rating: Mapped[str | None] = mapped_column(String(16))   # the EDR's own exploit prediction (Falcon ExPRT)
    source: Mapped[str] = mapped_column(String(64), nullable=False)             # qualys, rapid7, defender...
    # infra (hosts, network, cloud) | code (SAST, packages, secrets, IaC) | web (DAST): see api.core.finding_domain
    domain: Mapped[str] = mapped_column(String(8), nullable=False, default="infra", server_default=text("'infra'"), index=True)
    source_vuln_id: Mapped[str | None] = mapped_column(String(256))
    severity: Mapped[str | None] = mapped_column(String(16))   # the scanner's own word for it (Rapid7: Critical, Severe...)
    cve_ids: Mapped[list | None] = mapped_column(JSON)   # every CVE a scanner check covers (cve_id is the first)
    # Devices with an open finding, refreshed by each scoring run (global view only)
    affected_devices: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False, index=True)
    # When its oldest open finding was first found (kept with affected_devices), so lists sort and filter by age
    first_found: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)

    findings: Mapped[list[Finding]] = relationship(back_populates="vuln")
    chains: Mapped[list[CVEChainMember]] = relationship(back_populates="vuln")


class Finding(Base, UUIDPrimaryKey, TimestampMixin):
    """A specific vulnerability instance on a specific device."""
    __tablename__ = "findings"
    # Every connector upserts by (source, source_id): without this each incoming row scanned the whole table.
    # Open findings by asset: a tag-scoped view counts these per asset, and without it every asset's closed findings
    # (about three in four) were read and thrown away. Both built CONCURRENTLY after start-up (api/core/db_indexes.py)
    __table_args__ = (Index("ix_findings_source_sid", "source", "source_id", info={"concurrent": True}),
                      Index("ix_findings_open_device", "device_id", "vuln_id", "first_detected",
                            postgresql_where=text("status IN ('open', 'in_progress')"), info={"concurrent": True}))

    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    vuln_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    source_id: Mapped[str | None] = mapped_column(String(256))
    # The integration that reported it, so a reconciliation pass only ever closes its own findings (null: before 1.11.2)
    integration_id: Mapped[str | None] = mapped_column(String(36), index=True)
    domain: Mapped[str] = mapped_column(String(8), nullable=False, default="infra", server_default=text("'infra'"), index=True)
    # Where and how, by type (code: repository, branch, file, line, rule, package and fixed version; web: URL,
    # parameter, CWE, evidence), plus the fix and a link back to the tool. Encrypted: it can hold paths and names.
    details: Mapped[dict | None] = mapped_column(EncryptedJSON)
    # The fix the source recommends (fixes.key), shared by every finding one patch or upgrade resolves
    fix_key: Mapped[str | None] = mapped_column(String(160), index=True)
    status: Mapped[FindingStatus] = mapped_column(Enum(FindingStatus), default=FindingStatus.open, nullable=False)
    first_detected: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))   # when a source stopped reporting it
    # When the scan behind its current open/closed state ran: an older scan from another feed never flips it back
    scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_note: Mapped[str | None] = mapped_column(String(200))   # why CTEM closed it (api/integrations/scanner_merge.py)

    # Composite risk (recalculated by scoring engine)
    composite_score: Mapped[float | None] = mapped_column(Float)
    risk_grade: Mapped[str | None] = mapped_column(String(1))
    # What it would score with no containment discount, so the UI can show both
    raw_score: Mapped[float | None] = mapped_column(Float)
    raw_grade: Mapped[str | None] = mapped_column(String(1))

    # Reachability (populated by NodeZero or manual review)
    is_reachable: Mapped[bool | None] = mapped_column(Boolean)                  # None = not yet validated
    reachability_source: Mapped[str | None] = mapped_column(String(64))
    reachability_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Where the scanner found it: "listening" = on a network service (ports below), "local" = by a local or
    # authenticated check with no listening service tied to it. None = the scanner didn't say.
    exposure: Mapped[str | None] = mapped_column(String(16))
    ports: Mapped[str | None] = mapped_column(String(128))                       # "443/tcp 8443/tcp"
    exposure_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    in_attack_chain: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Set while an approved exception covers this finding (status is then risk_accepted)
    exception_id: Mapped[str | None] = mapped_column(ForeignKey("vuln_exceptions.id", ondelete="SET NULL"), index=True)

    device: Mapped[object] = relationship("Device", back_populates="findings")
    vuln: Mapped[Vulnerability] = relationship(back_populates="findings")


class TicketRef(Base, UUIDPrimaryKey, TimestampMixin):
    """
    Tracks tickets (ServiceNow incidents) created from findings.
    One finding can have multiple tickets over its lifecycle.
    """
    __tablename__ = "ticket_refs"

    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    ticket_number: Mapped[str] = mapped_column(String(64), nullable=False)       # INC0001234 or "pending"
    ticket_url: Mapped[str | None] = mapped_column(String(512))
    ticket_system: Mapped[str] = mapped_column(String(32), default="servicenow", nullable=False)
    method: Mapped[str] = mapped_column(String(16), default="api", nullable=False)  # api | email
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    finding: Mapped[Finding] = relationship()


class CVEChain(Base, UUIDPrimaryKey, TimestampMixin):
    """A detected chain of CVEs that together form an exploit path."""
    __tablename__ = "cve_chains"

    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    chain_score: Mapped[float] = mapped_column(Float, nullable=False)
    mitre_techniques: Mapped[str | None] = mapped_column(Text)                  # comma-separated T-codes
    confirmed_by_pentest: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    description: Mapped[str | None] = mapped_column(Text)

    members: Mapped[list[CVEChainMember]] = relationship(back_populates="chain", cascade="all, delete-orphan")


class CVEChainMember(Base):
    __tablename__ = "cve_chain_members"

    chain_id: Mapped[str] = mapped_column(ForeignKey("cve_chains.id", ondelete="CASCADE"), primary_key=True)
    vuln_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), primary_key=True)
    sequence: Mapped[int] = mapped_column(nullable=False)                       # order in the chain

    chain: Mapped[CVEChain] = relationship(back_populates="members")
    vuln: Mapped[Vulnerability] = relationship(back_populates="chains")


class ExceptionStatus(str, enum.Enum):
    pending = "pending"        # an IT user asked; waiting for admin or cyber
    approved = "approved"      # in effect until expires_at
    rejected = "rejected"
    revoked = "revoked"        # ended early by admin or cyber
    expired = "expired"
    cancelled = "cancelled"    # withdrawn by the requester before a decision


class ExceptionScope(str, enum.Enum):
    finding = "finding"        # one vulnerability on one device
    devices = "devices"        # one vulnerability on chosen devices
    all = "all"                # one vulnerability everywhere, including devices found later
    tag = "tag"                # one vulnerability on every device with a tag, including ones tagged later
    rule = "rule"              # a rule: which devices and which vulnerabilities (api/core/exception_rules.py)


class VulnException(Base, UUIDPrimaryKey, TimestampMixin):
    """A time-boxed exception for a vulnerability. While approved, matching findings are risk_accepted,
    so they don't count toward risk, open counts, SLA or the GRC checks."""
    __tablename__ = "vuln_exceptions"

    # None for a rule exception, which can cover many vulnerabilities
    vuln_id: Mapped[str | None] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=True, index=True)
    scope: Mapped[ExceptionScope] = mapped_column(Enum(ExceptionScope), nullable=False)
    # exception: the risk is accepted until expires_at | false_positive: it isn't real (re-checked on expires_at)
    kind: Mapped[str] = mapped_column(String(16), nullable=False, default="exception", server_default=text("'exception'"))
    name: Mapped[str | None] = mapped_column(String(120))            # rule exceptions
    rule: Mapped[dict | None] = mapped_column(JSON)                  # open-ctem/exception-rule@1
    device_ids: Mapped[list | None] = mapped_column(JSON)            # finding / devices scopes
    tag_id: Mapped[str | None] = mapped_column(ForeignKey("tags.id", ondelete="SET NULL"))
    reason: Mapped[str] = mapped_column(EncryptedString, nullable=False)
    compensating_controls: Mapped[str | None] = mapped_column(EncryptedString)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    status: Mapped[ExceptionStatus] = mapped_column(Enum(ExceptionStatus), nullable=False, index=True)
    requested_by_id: Mapped[str | None] = mapped_column(String(36), index=True)
    requested_by: Mapped[str] = mapped_column(String(255), nullable=False)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    decided_by: Mapped[str | None] = mapped_column(String(255))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_note: Mapped[str | None] = mapped_column(EncryptedString)
    findings_covered: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    # The Broad Exception request whose attested answers asked for it (rfi_links.id), and a request to end it early
    # from someone who can't revoke (admin or cyber decide it)
    request_id: Mapped[str | None] = mapped_column(String(36), index=True)
    revoke_asked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoke_asked_by: Mapped[str | None] = mapped_column(String(255))
    revoke_asked_by_id: Mapped[str | None] = mapped_column(String(36))
    revoke_reason: Mapped[str | None] = mapped_column(EncryptedString)

    vuln: Mapped[Vulnerability] = relationship()


class Fix(Base, UUIDPrimaryKey, TimestampMixin):
    """One fix a source recommends (a patch, an upgrade, a rollup that supersedes older patches), so the findings it
    resolves can be counted and worked as one. Keyed "<source>:<the source's solution id>"."""
    __tablename__ = "fixes"

    key: Mapped[str] = mapped_column(String(160), nullable=False, unique=True, index=True)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    kind: Mapped[str | None] = mapped_column(String(32))          # rollup, patch, workaround, upgrade...
    steps: Mapped[str | None] = mapped_column(Text)               # plain text, never the source's HTML
    links: Mapped[list | None] = mapped_column(JSON)              # http(s) links from the source's steps


@event.listens_for(Finding, "before_insert")
@event.listens_for(Vulnerability, "before_insert")
def _set_domain(mapper, connection, target):  # noqa: ARG001 -- SQLAlchemy listener signature
    """Every finding and vulnerability gets a type (infra, code or web) when it is written."""
    from api.core.finding_domain import set_default
    set_default(target)


@event.listens_for(Finding, "before_insert")
def _first_found(mapper, connection, target):  # noqa: ARG001 -- SQLAlchemy listener signature
    """A source that sends no first-found date: the finding ages from when CTEM first stored it."""
    if target.first_detected is None:
        from datetime import timezone
        target.first_detected = datetime.now(timezone.utc)


# Score-input changes mark devices for the next rescore (api/scoring/dirty.py); installed with the models
from api.scoring import dirty as _dirty  # noqa: E402

_dirty.install()

from api.models import priority as _priority  # noqa: E402,F401 -- the calculator's derived inputs travel with findings


class CveSsvc(Base):
    """CISA's SSVC decision points for one CVE (Vulnrichment, public): Exploitation none/poc/active, Automatable
    yes/no, Technical Impact partial/total. A CVE CISA hasn't rated keeps a row with no values, so it isn't asked
    about again until the row is due (api/enrichment/ssvc.py)."""
    __tablename__ = "cve_ssvc"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    exploitation: Mapped[str | None] = mapped_column(String(8))
    automatable: Mapped[str | None] = mapped_column(String(8))
    technical_impact: Mapped[str | None] = mapped_column(String(8))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
