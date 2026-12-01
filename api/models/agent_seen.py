"""When each tool last reported a device (api/core/source_seen.py), and the hosts a log platform holds events from
(api/integrations/splunk_hosts.py). The agent coverage widgets read both."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from api.models.base import Base, UUIDPrimaryKey


class DeviceSourceSeen(Base):
    """No foreign key, like device_score_marks: stamping must never lock a device row a sync is updating. Rows of
    deleted devices are swept nightly (api/core/source_seen.py sweep)."""
    __tablename__ = "device_source_seen"

    device_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    source: Mapped[str] = mapped_column(String(64), primary_key=True)
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


class LogHost(Base, UUIDPrimaryKey):
    __tablename__ = "log_hosts"
    __table_args__ = (UniqueConstraint("source", "host_key", name="uq_log_host"),)

    source: Mapped[str] = mapped_column(String(32), nullable=False)               # splunk
    host_key: Mapped[str] = mapped_column(String(253), nullable=False, index=True)   # api.core.device_match.host_key
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
