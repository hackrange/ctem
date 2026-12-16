"""Saved per-vulnerability counts for a scoped Vulnerabilities list (api/core/vuln_scope_counts.py)."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from api.models.base import Base


class VulnScopeCount(Base):
    """One vulnerability's open findings on one scope's assets: how many assets, the oldest, the risk grades seen."""
    __tablename__ = "vuln_scope_counts"

    scope_key: Mapped[str] = mapped_column(String(40), primary_key=True)
    vuln_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), primary_key=True)
    n: Mapped[int] = mapped_column(Integer, nullable=False)
    oldest: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    grades: Mapped[str | None] = mapped_column(String(16))


class VulnScopeBuild(Base):
    """When a scope's counts were built and last opened, and how to build them again (viewer id, tags, place, type;
    never the counts' content)."""
    __tablename__ = "vuln_scope_builds"

    scope_key: Mapped[str] = mapped_column(String(40), primary_key=True)
    built_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    recipe: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
