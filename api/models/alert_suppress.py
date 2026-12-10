"""Suppressed alerts on Cyber Threats: hidden for the whole team, with who and when (and why, if given). Unlike an
accepted alert (the allow list), it matches one alert, never future ones. Every change is audited
(api/routes/alert_suppress.py)."""
from __future__ import annotations

from sqlalchemy import String, Text
from sqlalchemy.orm import Mapped, mapped_column

from api.models.base import Base, TimestampMixin, UUIDPrimaryKey


class AlertSuppress(Base, UUIDPrimaryKey, TimestampMixin):
    __tablename__ = "alert_suppressions"

    alert_key: Mapped[str] = mapped_column(String(300), nullable=False, unique=True, index=True)   # threat_alert_...
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text)


class AlertClose(Base, UUIDPrimaryKey, TimestampMixin):
    """An alert closed in CTEM: for tools CTEM only reads from (CrowdStrike alerts close in CrowdStrike instead).
    One alert, never future ones, and Reopen undoes it."""
    __tablename__ = "alert_closures"

    alert_key: Mapped[str] = mapped_column(String(300), nullable=False, unique=True, index=True)
    classification: Mapped[str | None] = mapped_column(String(20))   # true_positive | false_positive | benign
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text)
