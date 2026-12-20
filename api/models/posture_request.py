"""A request to except a failing posture check (EDR posture or a configuration benchmark rule) on one device or every
device with a tag. It changes nothing until someone who may accept posture checks approves it; approval creates the
exception (api/models/posture_exception.py)."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from api.core.encryption import EncryptedString
from api.models.base import Base, TimestampMixin, UUIDPrimaryKey

STATES = ("pending", "approved", "rejected", "withdrawn")


class PostureExceptionRequest(Base, UUIDPrimaryKey, TimestampMixin):
    __tablename__ = "posture_exception_requests"

    check: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    scope: Mapped[str] = mapped_column(String(8), nullable=False)                       # device | tag, never wider
    device_id: Mapped[str | None] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    tag_id: Mapped[str | None] = mapped_column(ForeignKey("tags.id", ondelete="CASCADE"), index=True)
    reason: Mapped[str] = mapped_column(EncryptedString, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    requested_by_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    requested_by: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(10), nullable=False, default="pending", index=True)
    decided_by: Mapped[str | None] = mapped_column(String(128))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    note: Mapped[str | None] = mapped_column(EncryptedString)                           # the decider's note
    exception_id: Mapped[str | None] = mapped_column(String(36))                        # the exception approval created
