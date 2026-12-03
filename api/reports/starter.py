"""CTEM's built-in deck design: used by a template with no file of its own, and offered as a download to start a
design from (each part is an ordinary PowerPoint shape holding {{variables}}, so it can be restyled freely).

Slides: 0 first page, 1 one chart, 2 two charts, 3 text and a chart, 4 a CVE list, 5 final page."""
from __future__ import annotations

import io
from functools import lru_cache

LAYOUT = {"first": 0, "final": 5, "content": [1, 2, 3, 4]}
NAVY, ACCENT, GREY = "1F2A44", "F5A623", "5B6475"


def _box(slide, x, y, w, h, text, size=18, bold=False, color="222222", lines=None):
    from pptx.dml.color import RGBColor
    from pptx.util import Inches, Pt
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    for i, (t, sz, b, lvl) in enumerate(lines or [(text, size, bold, 0)]):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.level = lvl
        r = p.add_run()
        r.text = t
        r.font.size, r.font.bold = Pt(sz), b
        r.font.color.rgb = RGBColor.from_string(color)
    return tb


def _bar(slide, x, y, w, h, color):
    from pptx.dml.color import RGBColor
    from pptx.enum.shapes import MSO_SHAPE
    from pptx.util import Inches
    s = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    s.fill.solid()
    s.fill.fore_color.rgb = RGBColor.from_string(color)
    s.line.fill.background()
    return s


def _content(prs, title_var="{{slide.title}}"):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    _box(s, 0.5, 0.3, 12.3, 0.8, title_var, 28, True, NAVY)
    _bar(s, 0.5, 1.05, 1.2, 0.07, ACCENT)
    _box(s, 0.5, 7.0, 9, 0.35, "{{company}}  ·  {{period}}", 10, False, GREY)
    _box(s, 12.2, 7.0, 0.8, 0.35, "{{slide.number}}", 10, False, GREY)
    return s


@lru_cache(maxsize=1)
def build() -> bytes:
    from pptx import Presentation
    from pptx.util import Inches
    prs = Presentation()
    prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
    s = prs.slides.add_slide(prs.slide_layouts[6])
    _bar(s, 0, 0, 13.333, 7.5, NAVY)
    _bar(s, 0.8, 3.55, 2.0, 0.08, ACCENT)
    _box(s, 0.8, 2.2, 11.5, 1.3, "{{template}}", 44, True, "FFFFFF")
    _box(s, 0.8, 3.8, 11.5, 1.2, "", lines=[("{{period}}", 24, False, 0), ("Data collected: {{data_collected}}", 16, False, 0)], color="FFFFFF")
    _box(s, 0.8, 6.6, 11.5, 0.5, "{{company}}", 14, False, "C9CED8")
    s = _content(prs)   # 1: one chart
    _box(s, 0.6, 1.35, 12.1, 5.5, "{{chart}}", 14, False, GREY)
    s = _content(prs)   # 2: two charts
    _box(s, 0.6, 1.35, 5.95, 5.5, "{{chart}}", 14, False, GREY)
    _box(s, 6.75, 1.35, 5.95, 5.5, "{{chart}}", 14, False, GREY)
    s = _content(prs)   # 3: text and a chart
    _box(s, 0.6, 1.45, 4.6, 5.4, "{{text}}", 18, False, "222222")
    _box(s, 5.4, 1.35, 7.3, 5.5, "{{chart}}", 14, False, GREY)
    s = _content(prs)   # 4: a CVE list
    _box(s, 0.6, 1.45, 12.1, 5.4, "", lines=[("{{#cves}}", 20, True, 0), ("{{cves.name}} ({{cves.id}}) - {{cves.status}}", 22, True, 0),
                                               ("Initial exposure: {{cves.initial}} {{cves.noun}}", 16, False, 1),
                                               ("{{cves.met_pct}}% remediated within the {{cves.sla}}-day SLA", 16, False, 1),
                                               ("Current exposure: {{cves.current}} {{cves.noun}}", 16, False, 1),
                                               ("{{/cves}}", 20, True, 0)], color="222222")
    s = prs.slides.add_slide(prs.slide_layouts[6])   # 5: final page
    _bar(s, 0, 0, 13.333, 7.5, NAVY)
    _box(s, 0.8, 2.8, 11.5, 1.2, "Questions?", 48, True, "FFFFFF")
    _bar(s, 0.8, 4.0, 2.0, 0.08, ACCENT)
    _box(s, 0.8, 4.3, 11.5, 0.6, "{{company}}", 18, False, "C9CED8")
    buf = io.BytesIO()
    prs.save(buf)
    return buf.getvalue()


def default_deck() -> list[dict]:
    """A working deck for the starter design: the SLA picture of the period, by severity, by owner, the assets
    and vulnerabilities behind the breaches, and the newly exploited CVEs."""
    met = {"m": "met", "label": "Met", "color": "#2E7D32"}
    br = {"m": "breached", "label": "Breached", "color": "#C62828"}
    return [
        {"layout": 1, "title": "SLA met and breached", "blocks": [{"type": "sla", "chart": "column", "measures": [met, br], "x": "period"}]},
        {"layout": 2, "title": "Breaches by severity and source", "blocks": [
            {"type": "sla", "chart": "doughnut", "title": "By severity", "measures": [br], "x": "group", "group": "severity"},
            {"type": "sla", "chart": "bar", "title": "By source", "measures": [br, met], "x": "group", "group": "source"}]},
        {"layout": 1, "title": "Open past due by executive owner", "blocks": [
            {"type": "sla", "chart": "stacked", "measures": [{"m": "overdue", "label": "Open past due", "color": "#C62828"},
                                                              {"m": "on_track", "label": "Open, not due yet", "color": "#F5A623"}],
             "x": "group", "group": "role:executive_owner", "top": 8}]},
        {"layout": 3, "title": "Mean time to remediate",
         "texts": ["{{kpi.fixed}} findings fixed in the period, in {{kpi.mttr}} days on average.\n{{kpi.compliance}} were fixed by their SLA due date."],
         "blocks": [{"type": "sla", "chart": "line", "measures": [{"m": "mttr", "label": "MTTR (days)", "color": "#1F2A44"}], "x": "period"}]},
        {"layout": 1, "title": "Vulnerabilities behind the most breaches", "blocks": [
            {"type": "sla", "chart": "bar", "measures": [br], "x": "group", "group": "vulnerability", "top": 10}]},
        {"layout": 4, "title": "Newly exploited vulnerabilities", "cves": {"mode": "auto", "top": 3, "noun": "devices"}},
    ]
