"""A Threat Hunt finding as a formal cyber security finding report (PDF): a cover with the document's details and
handling marking; an executive summary with the risk rating and risk map; the attack path across a landscape page;
the finding's details and timeline; affected assets; MITRE ATT&CK mapping; the proof (evidence tables); a remediation
plan with priorities, timeframes and owners; methodology; and a review and approval block.

The narrative (summary, key points, ratings, business impact, plan) comes from api/hunt/report_ai.py: written by the
AI once per finding when an AI integration is on, otherwise from the finding's own words. ReportLab only: nothing is
fetched (the logo is the stored branding image), and every piece of text is escaped before it becomes markup."""
from __future__ import annotations

import html
import io

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import landscape, letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas as rl_canvas
from api.hunt.report_pdf import _fonts, _logo
from reportlab.platypus import BaseDocTemplate, Frame, NextPageTemplate, PageBreak, PageTemplate, Paragraph, Spacer, Table, TableStyle

PAGE_W, PAGE_H = letter
MARGIN = 0.7 * inch
FRAME_W = PAGE_W - 2 * MARGIN - 12   # the frame keeps 6 points of padding on each side
LAND_W, LAND_H = landscape(letter)
INK, MUTED, LINE, SOFT = colors.HexColor("#1d2330"), colors.HexColor("#5f6b7a"), colors.HexColor("#d5dbe5"), colors.HexColor("#f4f6fa")
NAVY = colors.HexColor("#141a26")
SEV = {"critical": "#c62828", "high": "#e8711a", "medium": "#d6a100", "low": "#2e7d32"}
BAND = {"Critical": "#8e0000", "High": "#c62828", "Medium": "#e8a100", "Low": "#2e7d32"}


class _Report:
    def __init__(self, unicode_ok: bool, fonts: tuple[str, str, str]):
        self.uni = unicode_ok
        self.font, self.bold, self.mono = fonts
        base = dict(fontName=self.font, textColor=INK, alignment=TA_LEFT)
        st = lambda name, **kw: ParagraphStyle(name, **{**base, **kw})   # noqa: E731
        self.s = {
            "title": st("title", fontName=self.bold, fontSize=22, leading=28, spaceAfter=8),
            "h1": st("h1", fontName=self.bold, fontSize=15, leading=19, spaceBefore=4, spaceAfter=10),
            "h2": st("h2", fontName=self.bold, fontSize=10.5, leading=14, spaceBefore=14, spaceAfter=6),
            "meta": st("meta", fontSize=9, leading=13, textColor=MUTED),
            "body": st("body", fontSize=10, leading=15),
            "small": st("small", fontSize=8.5, leading=11.5, textColor=MUTED),
            "cell": st("cell", fontSize=8.5, leading=11, wordWrap="CJK"),
            "cellb": st("cellb", fontName=self.bold, fontSize=8.5, leading=11),
            "head": st("head", fontName=self.bold, fontSize=8, leading=10, textColor=colors.white),
            "mono": st("mono", fontName=self.mono, fontSize=7.5, leading=9.5, wordWrap="CJK"),
            "kpi": st("kpi", fontName=self.bold, fontSize=14, leading=17),
            "bullet": st("bullet", fontSize=10, leading=14.5, leftIndent=14, firstLineIndent=-10, spaceAfter=3),
        }
        self.dot = "  ·  " if unicode_ok else " | "

    def plain(self, v) -> str:
        """Text in characters the fonts can print (canvas text, not markup)."""
        s = str(v if v is not None else "")
        return s if self.uni else s.encode("latin-1", "replace").decode("latin-1")

    def t(self, v, cap: int = 4000) -> str:
        """Text as safe Paragraph markup, cut to `cap`."""
        return html.escape(self.plain(" ".join(str(v if v is not None else "").split())[:cap]), quote=False)

    def p(self, v, style="body", cap=4000) -> Paragraph:
        return Paragraph(self.t(v, cap), self.s[style])

    def table(self, rows: list, widths: list, head: bool = True, zebra: bool = True) -> Table:
        """A report table: navy header row, light rules, alternating rows."""
        t = Table(rows, colWidths=widths, repeatRows=1 if head else 0)
        st = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
              ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 5), ("BOX", (0, 0), (-1, -1), 0.6, LINE)]
        if head:
            st.append(("BACKGROUND", (0, 0), (-1, 0), NAVY))
        if zebra:
            st += [("BACKGROUND", (0, i), (-1, i), SOFT) for i in range(2 if head else 1, len(rows), 2)]
        t.setStyle(TableStyle(st))
        return t


def _numbered(marking: str, font: str):
    """A canvas that writes "Page N of M" once it knows M."""
    class Numbered(rl_canvas.Canvas):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            self._saved = []

        def showPage(self):
            self._saved.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total = len(self._saved)
            for state in self._saved:
                self.__dict__.update(state)
                if self._pageNumber > 1:
                    w = self._pagesize[0]
                    self.setFont(font, 7.5)
                    self.setFillColor(MUTED)
                    self.drawRightString(w - MARGIN, 0.42 * inch, f"Page {self._pageNumber} of {total}")
                super().showPage()
            super().save()
    return Numbered


def _templates(r: _Report, meta: dict, marking: str, label: str):
    logo, light = _logo(meta.get("logo_url")), _logo(meta.get("light_logo_url"))
    accent = colors.HexColor(meta["accent_color"])
    footer = r.plain(f"Report {meta['report_id']}")

    def chrome(c, w, h):
        c.saveState()
        c.setFillColor(accent)
        c.rect(0, h - 6, w, 6, fill=1, stroke=0)
        small = light or logo
        if small:
            lw = min(0.26 * inch * small[1], 1.5 * inch)
            c.drawImage(small[0], MARGIN, h - 0.52 * inch, width=lw, height=lw / small[1], mask="auto")
        c.setFont(r.font, 8)
        c.setFillColor(MUTED)
        c.drawRightString(w - MARGIN, h - 0.42 * inch, r.plain(label)[:90])
        c.setStrokeColor(LINE)
        c.line(MARGIN, h - 0.6 * inch, w - MARGIN, h - 0.6 * inch)
        c.line(MARGIN, 0.6 * inch, w - MARGIN, 0.6 * inch)
        c.setFont(r.font, 7.5)
        c.drawString(MARGIN, 0.42 * inch, footer[:140])
        c.setFont(r.bold, 7.5)
        c.setFillColor(colors.HexColor(BAND["High"]))
        c.drawCentredString(w / 2, 0.42 * inch, marking.upper())
        c.restoreState()

    def cover(c, doc):
        c.saveState()
        c.setFillColor(NAVY)
        c.rect(0, PAGE_H - 3.1 * inch, PAGE_W, 3.1 * inch, fill=1, stroke=0)
        c.setFillColor(accent)
        c.rect(0, PAGE_H - 3.1 * inch - 6, PAGE_W, 6, fill=1, stroke=0)
        if logo:
            lw = min(0.7 * inch * logo[1], 3.2 * inch)
            c.drawImage(logo[0], MARGIN, PAGE_H - 1.25 * inch, width=lw, height=lw / logo[1], mask="auto")
        c.setFillColor(colors.white)
        c.setFont(r.bold, 24)
        c.drawString(MARGIN, PAGE_H - 2.05 * inch, "Cyber Security Finding Report")
        c.setFont(r.font, 11)
        c.setFillColor(colors.HexColor("#c9d1de"))
        c.drawString(MARGIN, PAGE_H - 2.4 * inch, r.plain(r.dot.join(x for x in (meta.get("org_name"), "Threat Hunt", f"Report {meta['report_id']}") if x))[:110])
        c.setFont(r.font, 8)
        c.setFillColor(MUTED)
        for i, line in enumerate(("This report contains sensitive security information about the organization's systems. Share it only",
                                  "with people who need it to act on the finding, and do not keep it in shared or public locations.")):
            c.drawString(MARGIN, 1.42 * inch - i * 11, line)
        c.setFillColor(colors.HexColor(BAND["High"]))
        c.rect(0, 0.75 * inch, PAGE_W, 0.34 * inch, fill=1, stroke=0)
        c.setFillColor(colors.white)
        c.setFont(r.bold, 9.5)
        c.drawCentredString(PAGE_W / 2, 0.87 * inch, marking.upper())
        c.restoreState()

    port = Frame(MARGIN, 0.75 * inch, PAGE_W - 2 * MARGIN, PAGE_H - 1.55 * inch, id="p")
    land = Frame(MARGIN, 0.75 * inch, LAND_W - 2 * MARGIN, LAND_H - 1.55 * inch, id="l")
    first = Frame(MARGIN, 1.6 * inch, PAGE_W - 2 * MARGIN, PAGE_H - 3.4 * inch - 1.6 * inch, id="c")
    return [PageTemplate("cover", [first], onPage=cover, pagesize=letter),
            PageTemplate("portrait", [port], onPage=lambda c, d: chrome(c, PAGE_W, PAGE_H), pagesize=letter),
            PageTemplate("landscape", [land], onPage=lambda c, d: chrome(c, LAND_W, LAND_H), pagesize=landscape(letter))]


def build(issue: dict, result: dict, meta: dict, narrative: dict | None = None) -> bytes:
    """meta: report_id, generated, prepared_by, app_title, org_name, accent_color, logo_url (cover), light_logo_url
    (page headers). narrative: api/hunt/report_ai (the finding's own words when None)."""
    from api.hunt import report_ai, report_sections as sec
    font, bold, mono, uni = _fonts()
    r = _Report(uni, (font, bold, mono))
    n = narrative or report_ai.fallback(issue)
    marking = "Confidential: internal use only"
    label = "Cyber security finding report" + (r.dot + meta["org_name"] if meta.get("org_name") else "")
    story = sec.cover(r, issue, meta, n)
    story += [NextPageTemplate("portrait"), PageBreak()]
    story += sec.executive(r, issue, n, meta)
    story += [NextPageTemplate("landscape"), PageBreak()]
    story += sec.attack_path(r, issue, LAND_W - 2 * MARGIN - 12, LAND_H - 1.55 * inch - 12)
    story += [NextPageTemplate("portrait"), PageBreak()]
    story += sec.details(r, issue, meta)
    story += sec.assets(r, issue)
    story += sec.attack(r, issue)
    story += sec.proof(r, issue, result)
    story += sec.plan(r, n)
    story += sec.method(r, issue, result, n, meta)
    story += sec.approval(r, meta)
    out = io.BytesIO()
    doc = BaseDocTemplate(out, pagesize=letter, title=f"Cyber security finding report {meta['report_id']}",
                          author=r.plain(meta["app_title"]), subject=r.plain(str(issue.get("title") or "")[:200]), creator="open-ctem")
    doc.addPageTemplates(_templates(r, meta, marking, label))
    doc.build(story, canvasmaker=_numbered(marking, font))
    return out.getvalue()


def spacer(h: float = 8) -> Spacer:
    return Spacer(1, h)
