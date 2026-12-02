"""Zscaler Client Connector devices as the last sync saw them, matched to CTEM's devices by host name
(api/integrations/zscaler_posture.py)."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, String
from sqlalchemy.orm import Mapped, mapped_column

from api.models.base import Base, TimestampMixin, UUIDPrimaryKey


class ZscalerDevice(Base, UUIDPrimaryKey, TimestampMixin):
    __tablename__ = "zscaler_devices"

    udid: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    host_key: Mapped[str | None] = mapped_column(String(253), index=True)
    hostname: Mapped[str | None] = mapped_column(String(253))
    device_id: Mapped[str | None] = mapped_column(String(36), index=True)   # CTEM's device, when the name matches one
    user: Mapped[str | None] = mapped_column(String(256))
    os_version: Mapped[str | None] = mapped_column(String(128))
    agent_version: Mapped[str | None] = mapped_column(String(64))
    registration_state: Mapped[str | None] = mapped_column(String(32), index=True)
    tunnel_status: Mapped[str | None] = mapped_column(String(64))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    zdx: Mapped[bool] = mapped_column(default=False, nullable=False)          # reports to ZDX (digital experience)
    zdx_id: Mapped[str | None] = mapped_column(String(32))   # ZDX's id for it, for live telemetry on the asset's Zscaler tab
    # Each service's state from the daily service-status export (api/integrations/zscaler_health.py)
    zia_health: Mapped[str | None] = mapped_column(String(16))   # Active / Inactive: web protection
    zpa_health: Mapped[str | None] = mapped_column(String(16))   # private access
    zdx_health: Mapped[str | None] = mapped_column(String(16))   # digital experience
    zia_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    zpa_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    zdx_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    health_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))   # when that export was read
