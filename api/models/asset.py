"""Asset Management snapshots: what the inventory records were before a truncate or an import, so either can be undone."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from api.core.encryption import EncryptedJSON
from api.models.base import Base, TimestampMixin, UUIDPrimaryKey


class AssetSnapshot(Base, UUIDPrimaryKey, TimestampMixin):
    __tablename__ = "asset_snapshots"

    reason: Mapped[str] = mapped_column(String(16), nullable=False)        # truncate | import
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    row_count: Mapped[int] = mapped_column(Integer, nullable=False)
    rows: Mapped[list | None] = mapped_column(EncryptedJSON("asset_snapshots.rows"))   # names and notes inside: encrypted
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    restored_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    restored_by: Mapped[str | None] = mapped_column(String(128))
