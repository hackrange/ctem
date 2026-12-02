"""The segmentation rules that cover a device, as its segmentation tool last reported them (api/integrations/
guardicore_policy.py). Scoring reads them per finding (api/scoring/segmentation.py)."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, DateTime, String
from sqlalchemy.orm import Mapped, mapped_column

from api.models.base import Base


class DeviceSegmentation(Base):
    """No foreign key, like device_score_marks: a sync writing these must never lock a device row."""
    __tablename__ = "device_segmentation"

    device_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    source: Mapped[str] = mapped_column(String(32), primary_key=True)       # guardicore
    # [{"name", "kind": "block"|"allow", "protos": [...]|None, "ports": [[lo, hi]...]|None, "except": [[lo, hi]...]}]
    rules: Mapped[list] = mapped_column(JSON, nullable=False)
    reported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


class DeviceRuleView(Base):
    """The rules a segmentation tool applies to a device, as shown on its Firewall tab (api/core/firewall_view.py).
    Display only: scoring never reads it. No foreign key, for the same reason as above."""
    __tablename__ = "device_rule_view"

    device_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    source: Mapped[str] = mapped_column(String(32), primary_key=True)       # guardicore
    # {"state": "Enforced"|..., "rules": [{"action", "direction", "protocol", "ports", "remote", "program", "name"}]}
    body: Mapped[dict] = mapped_column(JSON, nullable=False)
    reported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
