"""The shared PDF engine of the reports (alert, case, after-action, vulnerability, SLA, priority): fonts, the logo,
page bands and styles. A finding's own report is api/hunt/finding_report.py. ReportLab only: nothing is
fetched (the logo is the stored branding image), and every piece of text is escaped before it becomes markup."""
from __future__ import annotations

import base64
import html
import io
import os

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, Table  # noqa: F401 -- Table: the class the reports' width tests watch


PAGE_W, PAGE_H = letter
MARGIN = 0.65 * inch
FRAME_W = PAGE_W - 2 * MARGIN - 12   # the frame keeps 6 points of padding on each side
BAND_H = 1.05 * inch
INK, MUTED, LINE, SOFT = colors.HexColor("#1d2330"), colors.HexColor("#5f6b7a"), colors.HexColor("#e3e7ee"), colors.HexColor("#f6f8fb")
SEV = {"critical": "#c62828", "high": "#e8711a", "medium": "#d6a100", "low": "#2e7d32"}
ROWS_SHOWN, CELL_MAX = 5, 500
_DEJAVU = "/usr/share/fonts/truetype/dejavu/"


def _fonts() -> tuple[str, str, str, bool]:
    """DejaVu when the image has it (any character prints), else the built-in fonts (Latin-1 only)."""
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    try:
        for name, f in (("Dv", "DejaVuSans.ttf"), ("DvB", "DejaVuSans-Bold.ttf"), ("DvM", "DejaVuSansMono.ttf")):
            if name not in pdfmetrics.getRegisteredFontNames():
                pdfmetrics.registerFont(TTFont(name, os.path.join(_DEJAVU, f)))
        return "Dv", "DvB", "DvM", True
    except Exception:  # noqa: BLE001 -- no font files: the built-in fonts still make a readable report
        return "Helvetica", "Helvetica-Bold", "Courier", False


class _Report:
    def __init__(self, unicode_ok: bool, fonts: tuple[str, str, str]):
        self.uni = unicode_ok
        self.font, self.bold, self.mono = fonts
        base = dict(fontName=self.font, textColor=INK, alignment=TA_LEFT)
        st = lambda name, **kw: ParagraphStyle(name, **{**base, **kw})   # noqa: E731
        self.s = {
            "title": st("title", fontName=self.bold, fontSize=19, leading=24, spaceAfter=6),
            "meta": st("meta", fontSize=9, leading=13, textColor=MUTED),
            "h2": st("h2", fontName=self.bold, fontSize=10, leading=13, textColor=MUTED, spaceBefore=16, spaceAfter=6),
            "body": st("body", fontSize=10, leading=15),
            "small": st("small", fontSize=8.5, leading=11.5, textColor=MUTED),
            "cell": st("cell", fontSize=8.5, leading=11, wordWrap="CJK"),
            "mono": st("mono", fontName=self.mono, fontSize=7.8, leading=10, wordWrap="CJK"),
            "kpi": st("kpi", fontName=self.bold, fontSize=15, leading=18),
        }

    def plain(self, v) -> str:
        """Text in characters the fonts can print (canvas text, not markup)."""
        s = str(v if v is not None else "")
        return s if self.uni else s.encode("latin-1", "replace").decode("latin-1")

    def t(self, v, cap: int = 4000) -> str:
        """Text as safe Paragraph markup, cut to `cap`."""
        return html.escape(self.plain(" ".join(str(v if v is not None else "").split())[:cap]), quote=False)

    def p(self, v, style="body", cap=4000) -> Paragraph:
        return Paragraph(self.t(v, cap), self.s[style])


def _logo(data_url: str | None):
    """The stored branding logo (a checked data: image) as something ReportLab can draw, or None."""
    from reportlab.lib.utils import ImageReader

    from api.core.branding_image import real_image
    if not data_url or not data_url.startswith("data:") or not real_image(data_url):
        return None
    try:
        from PIL import Image
        img = Image.open(io.BytesIO(base64.b64decode(data_url.split(",", 1)[1])))
        img.load()
        out = io.BytesIO()
        img.convert("RGBA").save(out, "PNG")
        out.seek(0)
        return ImageReader(out), img.width / max(img.height, 1)
    except Exception:  # noqa: BLE001 -- a logo that won't open leaves the report without one
        return None


def _pages(logo, light_logo, label: str, accent: str, footer: str, font: str, bold: str):
    """The first page's dark band with the logo, and the later pages' slim header with the logo made for light
    backgrounds (the sign-in page's, when there is one); a footer on every page."""
    def foot(c, doc):
        c.setFont(font, 7.5)
        c.setFillColor(MUTED)
        c.drawString(MARGIN, 0.42 * inch, footer[:120])
        c.drawRightString(PAGE_W - MARGIN, 0.42 * inch, f"Page {doc.page}")

    def first(c, doc):
        c.saveState()
        c.setFillColor(colors.HexColor("#141a26"))
        c.rect(0, PAGE_H - BAND_H, PAGE_W, BAND_H, fill=1, stroke=0)
        c.setFillColor(colors.HexColor(accent))
        c.rect(0, PAGE_H - BAND_H - 4, PAGE_W, 4, fill=1, stroke=0)
        x = MARGIN
        if logo:
            w = min(0.5 * inch * logo[1], 2.6 * inch)
            c.drawImage(logo[0], x, PAGE_H - BAND_H / 2 - (w / logo[1]) / 2, width=w, height=w / logo[1], mask="auto")
            x += w + 0.25 * inch
        c.setFillColor(colors.white)
        c.setFont(bold, 9)
        c.drawString(x, PAGE_H - BAND_H / 2 - 3, label.upper()[:90])
        foot(c, doc)
        c.restoreState()

    def later(c, doc):
        c.saveState()
        c.setStrokeColor(LINE)
        c.line(MARGIN, PAGE_H - 0.5 * inch, PAGE_W - MARGIN, PAGE_H - 0.5 * inch)
        small = light_logo or logo
        if small:
            w = min(0.24 * inch * small[1], 1.4 * inch)
            c.drawImage(small[0], MARGIN, PAGE_H - 0.47 * inch, width=w, height=w / small[1], mask="auto")
        c.setFont(font, 8)
        c.setFillColor(MUTED)
        c.drawRightString(PAGE_W - MARGIN, PAGE_H - 0.42 * inch, label[:100])
        foot(c, doc)
        c.restoreState()
    return first, later


def build(issue: dict, result: dict, meta: dict, narrative: dict | None = None) -> bytes:
    """A finding's report: the formal finding report (api/hunt/finding_report.py). This module keeps the shared
    fonts, logo, page bands and styles the alert, case, vulnerability and SLA reports use."""
    from api.hunt.finding_report import build as finding
    return finding(issue, result, meta, narrative)
