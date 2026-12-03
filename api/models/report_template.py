"""PowerPoint report templates (SLA Report > PowerPoint): an admin's .pptx design (a first page, content page
designs and a final page, with {{variables}}) and the deck built from it: the slides, in order, each a content design
plus the charts, tables and text to put in it. Nothing here is a query: every chart is an allow-listed spec
(api/reports/deck.py), computed for whoever generates the deck, limited to what they may see."""
from __future__ import annotations

from sqlalchemy import JSON, Integer, LargeBinary, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from api.models.base import Base, TimestampMixin, UUIDPrimaryKey


class ReportTemplate(Base, UUIDPrimaryKey, TimestampMixin):
    __tablename__ = "report_templates"

    name: Mapped[str] = mapped_column(String(120), nullable=False, unique=True)
    description: Mapped[str | None] = mapped_column(Text)
    # The uploaded .pptx (checked by api/reports/pptx_safe.py); None: CTEM's built-in plain design
    file: Mapped[bytes | None] = mapped_column(LargeBinary)
    file_name: Mapped[str | None] = mapped_column(String(200))
    file_sha256: Mapped[str | None] = mapped_column(String(64))
    # What the file's slides are: {"first": i, "final": i, "content": [i, ...]} (0-based) and what each holds
    layout: Mapped[dict | None] = mapped_column(JSON)
    slides: Mapped[list | None] = mapped_column(JSON)   # api/reports/pptx_safe.inspect, per slide of the file
    deck: Mapped[list] = mapped_column(JSON, nullable=False, default=list)   # the content slides, in order
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    # Which vulnerabilities its decks count: "report" follows the SLA Report's tab; infra, code, web, cloud or all
    # fixes it, so a device deck made while the report shows Code isn't empty
    kind: Mapped[str] = mapped_column(String(10), nullable=False, default="report", server_default=text("'report'"))
    created_by: Mapped[str | None] = mapped_column(String(150))
    updated_by: Mapped[str | None] = mapped_column(String(150))
