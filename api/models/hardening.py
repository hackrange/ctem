"""Configuration benchmark results (CIS): the rules a benchmark tool checks, and each device's last result."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from api.models.base import Base, TimestampMixin, UUIDPrimaryKey


class HardeningRule(Base, UUIDPrimaryKey, TimestampMixin):
    """One benchmark rule, whatever benchmark version words it (api/core/hardening.py), with the last pass's fleet counts."""
    __tablename__ = "hardening_rules"

    key: Mapped[str] = mapped_column(String(16), nullable=False, unique=True, index=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    benchmarks: Mapped[list | None] = mapped_column(JSON)        # the benchmarks that carry it
    assessed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failing: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)


class DeviceHardening(Base, UUIDPrimaryKey):
    """A device's last benchmark result: counts, and the keys of the rules it fails."""
    __tablename__ = "device_hardening"

    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    source: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    benchmark: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    version: Mapped[str | None] = mapped_column(String(50))
    profile: Mapped[str | None] = mapped_column(String(200))
    total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    passed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_keys: Mapped[list | None] = mapped_column(JSON)
    scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
