"""A Broad Exception request: sent as a link to an owner (kind "link"), or filled in inside CTEM by a signed-in person
(kind "request"); the table keeps its first name, rfi_links. Earlier text calls it a request for information sent as a link (api/routes/rfi_links.py, api/routes/rfi_public.py).

Anyone holding the link can open the form, save answers (shared, so the next person sees them) and submit it once with
an attestation. The link is found by a hash of its key; the key itself is kept only encrypted (key_enc), so people who
may send links can send the same one again while it is open (links made before 1.53.2 have none and can't be resent). The form is fixed when the link is made (snapshot), so answers
always match the questions asked. Answers, drafts and the attestation are encrypted at rest. `seal` is an HMAC over the
submitted response, so a later change to the stored answers shows up as a broken seal. When email is set up, the
attestation also needs a code sent to the attester's email address."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, text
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
    # A request filled in inside CTEM: who fills it, every vulnerability it covers (vuln_id is the first), the devices
    # each covers (open findings the person could see when it was made), and the pending exceptions a submission made
    kind: Mapped[str] = mapped_column(String(8), default="link", server_default=text("'link'"))
    owner_id: Mapped[str | None] = mapped_column(String(36), index=True)
    vuln_ids: Mapped[list | None] = mapped_column(JSON)
    device_map: Mapped[dict | None] = mapped_column(JSON)
    exception_ids: Mapped[list | None] = mapped_column(JSON)
    # Email check for the attestation: a 6-digit code sent to the address being attested with (hash only, 10 minutes,
    # 5 tries; at most 5 codes an hour per link)
    verify_email: Mapped[str | None] = mapped_column(EncryptedString)
    verify_code_hash: Mapped[str | None] = mapped_column(String(64))
    verify_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verify_attempts: Mapped[int] = mapped_column(Integer, default=0)
    verify_sends: Mapped[int] = mapped_column(Integer, default=0)
    verify_window_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
