"""The SLA report as a PDF (api/core/sla_report.py's numbers), on the same engine as the findings report
(api/core/vuln_report_pdf.py): the branded first page, tables inside the margins, every piece of text escaped before it
becomes markup. The charts are ReportLab's own drawings; no AI text, every sentence is built from the counts."""
from __future__ import annotations

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.charts.legends import Legend
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.platypus import Paragraph, Spacer

from api.core.vuln_report_pdf import _callout, _doc, _grid, _kpis, _section
from api.hunt.report_pdf import FRAME_W, _fonts, _Report

MAX_ROWS = 200
SEV = ("critical", "high", "medium", "low")
BREACHED, MET = "#c62828", "#2e7d32"
SEV_COLOR = {"critical": "#c62828", "high": "#e8711a", "medium": "#d4a106", "low": "#2e7d32"}
KIND = {"infra": "Infrastructure", "code": "Code", "web": "Web apps", "cloud": "Cloud", "all": "All vulnerability types"}
BASIS = {"due": "fell due", "found": "were first found", "fixed": "were fixed"}
BASIS_LABEL = {"due": "SLA due date", "found": "First found", "fixed": "Fixed"}
TYPE_LABEL = {"virtual_desktop": "Virtual desktops", "workstation": "Workstations (not virtual desktops)",
              "server": "Servers (not virtual desktops)", "code_repository": "Code repositories", "website": "Web apps"}
OUTCOME = {"late": "Fixed late", "overdue": "Open past due"}


def _n(v) -> str:
    return "-" if v is None else f"{v:,}" if isinstance(v, int) else str(v)


def _pct(v) -> str:
    return "-" if v is None else f"{v}%"


def summary_text(k: dict, basis: str, start: str, end: str) -> str:
    """One paragraph, from the counts only."""
    if not k["counted"]:
        return f"No findings {BASIS[basis]} between {start} and {end} with these filters."
    out = (f"{k['counted']:,} findings {BASIS[basis]} between {start} and {end}. ")
    if k["decided"]:
        out += (f"{_pct(k['compliance'])} of those decided were fixed by their SLA due date ({k['met']:,} met). "
                f"{k['breached']:,} breached their SLA: {k['late']:,} fixed late and {k['overdue']:,} still open past due")
        out += f", on average {k['avg_days_over']} days over. " if k["avg_days_over"] is not None else ". "
    if k.get("mttr") is not None:
        out += f"Mean Time to Remediate (MTTR) for the {k['fixed']:,} fixed was {k['mttr']} days. "
    if k["on_track"]:
        out += f"{k['on_track']:,} are still open but not due yet."
    return out.strip()


def _chart(b: dict) -> Drawing | None:
    keys = b["keys"]
    if not keys or not (any(b["breached"]) or any(b["met"])):
        return None
    h = 205
    d = Drawing(FRAME_W, h)
    c = VerticalBarChart()
    c.x, c.y, c.width, c.height = 36, 56, FRAME_W - 50, h - 84
    c.data = [b["breached"], b["met"]]   # side by side for each period: the bad, then the good
    mttr = b.get("mttr") or [None] * len(keys)   # under each date: MTTR (Mean Time to Remediate) in days
    c.categoryAxis.categoryNames = [f"{k[:7] if b['unit'] == 'month' else k[5:]}\n{'-' if m is None else f'{round(m)}d'}"
                                    for k, m in zip(keys, mttr)]
    c.categoryAxis.labels.fontSize = 6.5
    c.categoryAxis.labels.angle = 45 if len(keys) > 14 else 0
    c.categoryAxis.labels.boxAnchor = "ne" if len(keys) > 14 else "n"
    c.valueAxis.valueMin = 0
    c.valueAxis.labels.fontSize = 7
    c.valueAxis.labelTextFormat = lambda v: f"{v / 1e6:g}M" if v >= 1e6 else f"{v / 1e3:g}k" if v >= 1e3 else f"{v:g}"
    c.valueAxis.gridStrokeColor = colors.HexColor("#e5e7eb")
    c.valueAxis.visibleGrid = True
    c.barSpacing, c.groupSpacing = 1, 5
    for i, col in enumerate((BREACHED, MET)):
        c.bars[i].fillColor = colors.HexColor(col)
        c.bars[i].strokeColor = None
    d.add(c)
    lg = Legend()
    lg.x, lg.y, lg.fontSize, lg.dx, lg.dy, lg.columnMaximum, lg.deltax = 40, h - 8, 7.5, 7, 7, 1, 70
    lg.alignment = "right"
    lg.colorNamePairs = [(colors.HexColor(BREACHED), "Breached"), (colors.HexColor(MET), "Met")]
    d.add(lg)
    return d


def build(rep: dict, rows: list[dict], more: bool, meta: dict) -> bytes:
    font, bold, mono, uni = _fonts()
    r = _Report(uni, (font, bold, mono))
    k, sla, basis = rep["kpis"], rep["sla_days"], rep["basis"]
    sep = " &nbsp;·&nbsp; " if r.uni else " | "
    f = meta.get("filters") or {}
    facts = [KIND.get(rep["kind"], ""), f"Date by: {BASIS_LABEL[basis]}"] + [r.plain(v) for v in (
        f.get("source", "").replace("_", " "),
        ", ".join(TYPE_LABEL.get(t, t.replace("_", " ")) for t in f.get("device_type", "").split(", ") if t),
        f.get("org"), f.get("app"), f.get("repo"), f.get("category"), f.get("site"), f.get("resource_type"),
        f"Executive owner{'s' if ', ' in f.get('exec_owner', '') else ''}: {f['exec_owner']}" if f.get("exec_owner") else "",
        f"Technical owner{'s' if ', ' in f.get('tech_owner', '') else ''}: {f['tech_owner']}" if f.get("tech_owner") else "") if v]
    story = [Spacer(1, 0.7 * 72), r.p("SLA REPORT", "small"), r.p(f"SLA report: {rep['from']} to {rep['to']}", "title", 200),
             Paragraph(sep.join(r.t(x) for x in [*facts, "Confidential"] if x), r.s["meta"]), Spacer(1, 8),
             _kpis(r, [("SLA met", _pct(k["compliance"])), ("Breached", _n(k["breached"])), ("Fixed late", _n(k["late"])),
                       ("Open past due", _n(k["overdue"]))]), Spacer(1, 4),
             _kpis(r, [("Met", _n(k["met"])), ("Not due yet", _n(k["on_track"])), ("Avg days over", _n(k["avg_days_over"])),
                       ("MTTR (days)", _n(k.get("mttr"))), ("Findings counted", _n(k["counted"]))])]
    story += [r.p("SUMMARY", "h2"), _callout(r, [r.p(summary_text(k, basis, rep["from"], rep["to"]))], meta["accent_color"])]

    b = rep["buckets"]
    chart = _chart(b)
    unit = b["unit"]
    head = [r.p(x, "small") for x in (unit.capitalize() + (" starting" if unit == "week" else ""), "Critical", "High", "Medium", "Low",
                                      "Breached", "Met", "% met", "MTTR (days)")]
    trows = [head]
    for i, key in enumerate(b["keys"]):
        met, br = b["met"][i], b["breached"][i]
        trows.append([r.p(key[:7] if unit == "month" else key, "cell")] + [r.p(_n(b[s][i]), "cell") for s in SEV]
                     + [r.p(_n(br), "cell"), r.p(_n(met), "cell"), r.p(_pct(round(100 * met / (met + br), 1) if met + br else None), "cell"),
                        r.p(_n((b.get("mttr") or [None] * len(b["keys"]))[i]), "cell")])
    w = FRAME_W / 9
    story += _section(r, f"SLA MET AND BREACHED BY {unit.upper()}", *([chart, r.p(
        f"Under each date: MTTR (Mean Time to Remediate), the average days from first found to fixed for the findings fixed in that {unit}.",
        "small")] if chart else []))
    story += [_grid(trows, [w * 1.3] + [w * 0.9625] * 8)]

    srows = [[r.p(x, "small") for x in ("Severity", "SLA (days)", "Met", "Fixed late", "Open past due", "Not due yet", "% met")]]
    srows += [[r.p(x["severity"].capitalize(), "cell"), r.p(_n(sla.get(x["severity"])), "cell"), r.p(_n(x["met"]), "cell"),
               r.p(_n(x["late"]), "cell"), r.p(_n(x["overdue"]), "cell"), r.p(_n(x["on_track"]), "cell"), r.p(_pct(x["compliance"]), "cell")]
              for x in rep["by_severity"]]
    story += _section(r, "BY SEVERITY", _grid(srows, [FRAME_W / 7] * 7))

    src = [x for x in rep["by_source"] if x["breached"] or x["met"] or x["on_track"]]
    if src:
        rows_ = [[r.p(x, "small") for x in ("Source", "Met", "Fixed late", "Open past due", "Breached", "% met")]]
        rows_ += [[r.p(x["source"].replace("_", " "), "cell"), r.p(_n(x["met"]), "cell"), r.p(_n(x["late"]), "cell"),
                   r.p(_n(x["overdue"]), "cell"), r.p(_n(x["breached"]), "cell"), r.p(_pct(x["compliance"]), "cell")] for x in src]
        story += _section(r, "BY SOURCE", _grid(rows_, [FRAME_W * 0.3] + [FRAME_W * 0.14] * 5))

    if rep["assets"]:
        rows_ = [[r.p(x, "small") for x in ("Asset", "Type", "Breaches", "Critical", "Most days over")]]
        rows_ += [[r.p(a["name"], "cell", 200), r.p((a["type"] or "").replace("_", " "), "cell"), r.p(_n(a["breached"]), "cell"),
                   r.p(_n(a["critical"]), "cell"), r.p(_n(a["max_days_over"]), "cell")] for a in rep["assets"]]
        story += _section(r, "ASSETS WITH THE MOST BREACHES", _grid(rows_, [FRAME_W * 0.4, FRAME_W * 0.18, FRAME_W * 0.14, FRAME_W * 0.12, FRAME_W * 0.16]))

    listed = meta.get("list_label") or "worst first"
    rows_ = [[r.p(x, "small") for x in ("Vulnerability", "Severity", "Asset", "Due", "Fixed", "Days over")]]
    rows_ += [[r.p(f"{x['title'] or 'Vulnerability'}" + (f" ({x['cve']})" if x.get("cve") and x["cve"] not in (x["title"] or "") else ""), "cell", 300),
               r.p(x["severity"].capitalize(), "cell"), r.p(x["asset"] or "?", "cell", 200), r.p(x["due"] or "", "cell"),
               r.p(x["fixed"] or "Still open", "cell"), r.p(_n(x["days_over"]), "cell")] for x in rows]
    if len(rows_) == 1:
        rows_.append([r.p("No breaches in this report.", "cell")] + [r.p("", "cell")] * 5)
    story += [r.p(f"BREACHED FINDINGS ({listed})", "h2"),
              _grid(rows_, [FRAME_W * w for w in (0.28, 0.11, 0.22, 0.145, 0.145, 0.10)])]
    if more:
        story.append(r.p(f"The first {MAX_ROWS:,} of {k['breached']:,} breaches are listed; the page's CSV export has them all.", "small"))
    story += [Spacer(1, 10), r.p(
        "How this is counted: a finding's SLA due date is its first-found date plus the SLA days for its severity "
        f"(critical {sla['critical']}, high {sla['high']}, medium {sla['medium']}, low {sla['low']}). Met means fixed on or "
        "before that date; a finding counts as fixed on the last day a scanner reported it. Findings closed as accepted risk, "
        "false positive or merged, and Contained or Not In Scope assets, are not counted.", "small", 1000)]
    return _doc(story, meta, r, "SLA report", f"SLA report {rep['from']} to {rep['to']}", font, bold)
