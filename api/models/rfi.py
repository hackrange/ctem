"""A request for information sent as a link (api/routes/rfi_links.py, api/routes/rfi_public.py).

Anyone holding the link can open the form, save answers (shared, so the next person sees them) and submit it once with
an attestation. The link is found by a hash of its key; the key itself is kept only encrypted (key_enc), so people who
may send links can send the same one again while it is open (links made before 1.53.2 have none and can't be resent). The form is fixed when the link is made (snapshot), so answers
always match the questions asked. Answers, drafts and the attestation are encrypted at rest. `seal` is an HMAC over the
submitted response, so a later change to the stored answers shows up as a broken seal. When email is set up, the
attestation also needs a code sent to the attester's email address."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from api.core.encryption import EncryptedJSON, EncryptedString
from api.models.base import Base, UUIDPrimaryKey


class RfiLink(UUIDPrimaryKey, Base):
    __tablename__ = "rfi_links"

    vuln_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    recipient: Mapped[str | None] = mapped_column(String(120))          # who it is for, as the sender wrote it
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_by_name: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str | None] = mapped_column(String(128))
    snapshot: Mapped[dict | None] = mapped_column(EncryptedJSON)      # {"form": what the link shows, "report": for the PDF}
    draft: Mapped[dict | None] = mapped_column(EncryptedJSON)         # {"answers": {...}, "edits": {field: {by, at}}}
    draft_rev: Mapped[int] = mapped_column(Integer, default=0)
    views: Mapped[int] = mapped_column(Integer, default=0)
    last_viewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_saved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    answers: Mapped[dict | None] = mapped_column(EncryptedJSON)       # the submitted answers
    attestation: Mapped[dict | None] = mapped_column(EncryptedJSON)   # who attested, the statement, address and browser
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    seal: Mapped[str | None] = mapped_column(String(64))
    emailed_to: Mapped[str | None] = mapped_column(EncryptedString)   # the last address CTEM emailed the link to
    emailed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    email_count: Mapped[int] = mapped_column(Integer, default=0)
    key_enc: Mapped[str | None] = mapped_column(EncryptedString)       # the key, so the same link can be sent again
    # Email check for the attestation: a 6-digit code sent to the address being attested with (hash only, 10 minutes,
    # 5 tries; at most 5 codes an hour per link)
    verify_email: Mapped[str | None] = mapped_column(EncryptedString)
    verify_code_hash: Mapped[str | None] = mapped_column(String(64))
    verify_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verify_attempts: Mapped[int] = mapped_column(Integer, default=0)
    verify_sends: Mapped[int] = mapped_column(Integer, default=0)
    verify_window_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
