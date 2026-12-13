"""Saved hunts and incident response.

A finished hunt is saved under an unguessable id, encrypted, so its page link keeps working after the task result
expires and the AI's work is never lost (api/hunt/saved.py). An incident is the response team's record of one case,
worked through PICERL: Preparation, Identification, Containment, Eradication, Recovery and Lessons learned. Each phase
holds tasks, notes, findings and files that cyber members log (api/routes/incidents.py), and the after-action report is
built from them (api/hunt/after_action.py). What people write and upload is encrypted at rest."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from api.core.encryption import EncryptedJSON, EncryptedString
from api.models.base import Base, UUIDPrimaryKey

PHASES = ("preparation", "identification", "containment", "eradication", "recovery", "lessons")
KINDS = ("task", "note", "finding", "evidence")
ENTRY_STATES = ("open", "done", "skipped")
INCIDENT_STATES = ("open", "closed")
SEVERITIES = ("critical", "high", "medium", "low")


def _now() -> datetime:
    return datetime.now(timezone.utc)


class SavedHunt(Base, UUIDPrimaryKey):
    __tablename__ = "saved_hunts"

    task_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    owner_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    question: Mapped[str | None] = mapped_column(EncryptedString("saved_hunts.question"))
    advanced: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    result: Mapped[dict | None] = mapped_column(EncryptedJSON("saved_hunts.result"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False, index=True)


class Incident(Base, UUIDPrimaryKey):
    __tablename__ = "incidents"

    title: Mapped[str] = mapped_column(EncryptedString("incidents.title"), nullable=False)
    summary: Mapped[str | None] = mapped_column(EncryptedString("incidents.summary"))
    severity: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="open", nullable=False, index=True)
    phase: Mapped[str] = mapped_column(String(16), default="identification", nullable=False)
    hunt_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("saved_hunts.id", ondelete="SET NULL"))
    origin: Mapped[dict | None] = mapped_column(EncryptedJSON("incidents.origin"))   # the hunt or alert it came from, copied in
    created_by: Mapped[str] = mapped_column(String(150), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now, nullable=False)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class IncidentEntry(Base, UUIDPrimaryKey):
    __tablename__ = "incident_entries"

    incident_id: Mapped[str] = mapped_column(String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    phase: Mapped[str] = mapped_column(String(16), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    text: Mapped[str] = mapped_column(EncryptedString("incident_entries.text"), nullable=False)
    state: Mapped[str | None] = mapped_column(String(16))      # tasks only: open, done, skipped
    ai_suggested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    author: Mapped[str] = mapped_column(String(150), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now, nullable=False)
    done_by: Mapped[str | None] = mapped_column(String(150))
    done_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class IncidentUpdate(Base, UUIDPrimaryKey):
    """A Leadership Status update: what an executive is told, as saved by a person (api/core/incident_update.py)."""
    __tablename__ = "incident_updates"

    incident_id: Mapped[str] = mapped_column(String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    status: Mapped[str | None] = mapped_column(String(16))       # Investigating, Contained, ... Resolved
    text: Mapped[str] = mapped_column(EncryptedString("incident_updates.text"), nullable=False)
    ai_drafted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    author: Mapped[str] = mapped_column(String(150), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False, index=True)


class IncidentFile(Base, UUIDPrimaryKey):
    __tablename__ = "incident_files"

    incident_id: Mapped[str] = mapped_column(String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    phase: Mapped[str] = mapped_column(String(16), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    data: Mapped[str] = mapped_column(EncryptedString("incident_files.data"), nullable=False)   # base64 of the bytes
    note: Mapped[str | None] = mapped_column(EncryptedString("incident_files.note"))
    author: Mapped[str] = mapped_column(String(150), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)
