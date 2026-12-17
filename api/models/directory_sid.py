"""Directory SIDs: which user or group each Active Directory security identifier names (api/core/directory_sids.py).
Windows events often name an account only by its SID (a member added to a group, a permission change); the directory
read keeps each object's SID so CTEM can put the name next to it."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from api.core.encryption import EncryptedJSON, EncryptedString
from api.models.base import Base


class DirectorySid(Base):
    __tablename__ = "directory_sids"

    sid: Mapped[str] = mapped_column(String(184), primary_key=True)          # S-1-5-21-...-1234, upper case
    kind: Mapped[str] = mapped_column(String(16), nullable=False)            # user, group
    name: Mapped[str] = mapped_column(String(256), nullable=False)           # sAMAccountName
    display_name: Mapped[str | None] = mapped_column(String(256))
    dn: Mapped[str | None] = mapped_column(EncryptedString)                  # distinguished name, encrypted like users.ad_dn
    user_id: Mapped[str | None] = mapped_column(String(36), index=True)      # the directory person, for a user
    members: Mapped[list | None] = mapped_column(EncryptedJSON)               # a group's first member DNs, encrypted
    member_count: Mapped[int | None] = mapped_column(Integer)
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
