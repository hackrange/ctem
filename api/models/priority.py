"""The Priority Calculator's derived inputs for Code, Web apps and Cloud (api/core/priority_inputs.py), kept in plain
columns because the facts behind them sit in encrypted finding details. Short enums and fixed source labels only:
nothing here repeats what a finding's details say. Filled by api/core/priority_refresh.py on the worker; new tables,
so adding them never locks the findings or devices tables."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from api.core.encryption import EncryptedString
from api.models.base import Base


class FindingPriority(Base):
    """One open Code, Web apps or Cloud finding's exposure and its own exploit evidence."""
    __tablename__ = "finding_priority"

    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True)
    exposure: Mapped[str | None] = mapped_column(String(8))          # External | Internal
    exposure_src: Mapped[str | None] = mapped_column(String(80))
    poc: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)   # a live secret, a carried-out attack
    poc_src: Mapped[str | None] = mapped_column(String(80))
    not_exploitable: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)   # annotation only
    reach: Mapped[str | None] = mapped_column(String(12))            # reachable | unlikely | unknown
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DevicePriority(Base):
    """A repository's, site's or cloud resource's derived criticality, with its source. An admin's Device.criticality
    always wins over it. The cloud account it belongs to is kept so admins can classify accounts: encrypted like the
    finding details it came from, with a keyed hash to group by."""
    __tablename__ = "device_priority"

    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True)
    criticality: Mapped[str | None] = mapped_column(String(8))       # High | Medium | Low, or None (unknown)
    source: Mapped[str | None] = mapped_column(String(80))
    account_hash: Mapped[str | None] = mapped_column(String(64), index=True)  # search_hash of the id, else the name
    account_id: Mapped[str | None] = mapped_column(EncryptedString)            # the provider's account id
    account: Mapped[str | None] = mapped_column(EncryptedString)               # the account's name
    provider: Mapped[str | None] = mapped_column(String(32))
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class InfraFacetRow(Base):
    """The Priority Calculator's Infrastructure facet snapshot (api/core/infra_facets.py): one row per vulnerability
    and the facet options it falls under on some asset (counts of distinct vulnerabilities need the id). Rows of one
    generation are written in full before the pointer swaps to it, so readers never see a half snapshot."""
    __tablename__ = "infra_facet_rows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    generation: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    vuln_id: Mapped[str] = mapped_column(String(36), nullable=False)
    exploitation: Mapped[str | None] = mapped_column(String(20))
    exposure: Mapped[str | None] = mapped_column(String(8))
    criticality: Mapped[str | None] = mapped_column(String(8))     # High | Medium | Low; None is not assessable
    automatable: Mapped[str | None] = mapped_column(String(8))
    impact: Mapped[str | None] = mapped_column(String(8))
    device_type: Mapped[str | None] = mapped_column(String(32))
    vdi: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)   # marked a virtual desktop
