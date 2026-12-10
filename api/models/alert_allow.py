"""Accepted alerts (the allow list): a detection people have looked at and accepted, so it stops raising hunt findings,
hourly-check findings and Splunk feed alerts. Suppress also hides matching alerts from the Cyber Threats list, and severity
keeps them but shows another severity. Narrowed by host, address, process, parent process, file or hash; the detection
can be the alert's own name or that name with its addresses and host left open (a "*"). Always with a reason and an end
date (api/core/alert_allow.py)."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from api.models.base import Base, TimestampMixin, UUIDPrimaryKey


class AlertAllow(Base, UUIDPrimaryKey, TimestampMixin):
    __tablename__ = "alert_allows"

    source: Mapped[str | None] = mapped_column(String(32))                    # crowdstrike, sentinelone ... (None: any)
    title: Mapped[str] = mapped_column(String(300), nullable=False, index=True)   # the detection, compared ignoring case
    hostname: Mapped[str | None] = mapped_column(String(253))                 # only on this host
    process: Mapped[str | None] = mapped_column(String(260))                  # only this process (file name)
    parent: Mapped[str | None] = mapped_column(String(260))                   # only when started by this process (file name)
    file: Mapped[str | None] = mapped_column(String(400))                     # only when the file it went after contains this
    sha256: Mapped[str | None] = mapped_column(String(64))                    # only this exact process hash
    remote_ip: Mapped[str | None] = mapped_column(String(45))                 # only when the alert names this address
    action: Mapped[str] = mapped_column(String(10), default="accept", nullable=False)   # accept | suppress | severity
    set_severity: Mapped[str | None] = mapped_column(String(13))              # action severity: the severity to show
    max_seen: Mapped[str | None] = mapped_column(String(13))   # a severity entry that passed only as a raise: the worst it may lower
    conditions: Mapped[list | None] = mapped_column(JSON)   # [{field, test, values}], all must hold (api/core/alert_conditions.py)
    renewed_by: Mapped[str | None] = mapped_column(String(128))
    renewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    hits: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_hit_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
