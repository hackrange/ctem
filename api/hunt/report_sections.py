"""The sections of a finding's PDF report (api/hunt/finding_report.py), in order. Each returns a list of flowables."""
from __future__ import annotations

from collections import Counter

from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.platypus import CondPageBreak, KeepTogether, Paragraph, Spacer, Table, TableStyle

from api.hunt import report_ai
from api.hunt.report_path import drawing as path_drawing, facts
from api.hunt.finding_report import BAND, FRAME_W, INK, LINE, MUTED, SEV, SOFT

ROWS_SHOWN, CELL_MAX, TABLE_COLS = 8, 400, 6
PRIORITY = {"Immediate": "#c62828", "Short term": "#e8711a", "Medium term": "#d6a100", "Long term": "#2e7d32"}


def _who(issue: dict) -> dict:
    return issue.get("involved") or {}


def _risk(n: dict) -> tuple[int, int, int, str]:
    li, im = n.get("likelihood") or 3, n.get("impact") or 3
    score, band = report_ai.rating(li, im)
    return li, im, score, band


def _badge(r, text: str, color: str) -> Table:
    from reportlab.pdfbase.pdfmetrics import stringWidth
    t = Table([[Paragraph(f"<b>{r.t(text.upper())}</b>", r.s["head"])]], colWidths=[stringWidth(text.upper(), r.bold, 8) + 18])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(color)), ("LEFTPADDING", (0, 0), (-1, -1), 8),
                           ("RIGHTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
    return t


def window(issue: dict) -> str:
    """The finding's own window, else first to last step time."""
    if issue.get("window_label"):
        return str(issue["window_label"])
    times = sorted(str(t.get("time")) for t in issue.get("timeline") or [] if isinstance(t, dict) and t.get("time"))
    if not times:
        return "Not stated"
    return f"{times[0]} to {times[-1]} UTC" if times[0] != times[-1] else f"{times[0]} UTC"


def cover(r, issue: dict, meta: dict, n: dict) -> list:
    sev = (issue.get("severity") or "medium").lower()
    li, im, score, band = _risk(n)
    who = _who(issue)
    rows = [("Report ID", meta["report_id"]), ("Finding", issue.get("title")), ("Severity", sev.capitalize()),
            ("Risk rating", f"{band} ({score} of 25: likelihood {li}, impact {im})"),
            ("Confidence", str(issue.get("confidence") or "").capitalize() or "Not stated"),
            ("Detection window", window(issue)),
            ("Scope", f"{len(who.get('hosts') or [])} systems, {len(who.get('users') or [])} accounts, {len(who.get('ips') or [])} addresses"),
            ("Status", "Open"), ("Date issued", meta["generated"]), ("Prepared by", meta["prepared_by"]),
            ("Prepared for", "Security and IT leadership"),
            ("Classification", "Confidential: internal use only")]
    t = Table([[r.p(k, "small"), r.p(v, "cellb" if k in ("Finding", "Risk rating") else "cell", 300)] for k, v in rows],
              colWidths=[1.6 * inch, FRAME_W - 1.6 * inch])
    t.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
    from reportlab.pdfbase.pdfmetrics import stringWidth
    labels = [f"{sev} severity", f"{band} risk"]
    badges = Table([[_badge(r, labels[0], SEV.get(sev, "#5f6b7a")), _badge(r, labels[1], BAND[band])]], hAlign="LEFT",
                   colWidths=[stringWidth(x.upper(), r.bold, 8) + 26 for x in labels])
    badges.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 8)]))
    return [r.p(issue.get("title"), "title", 300), badges,
            Spacer(1, 12), t]


def heat_map(r, li: int, im: int, size: float = 2.1 * inch) -> Drawing:
    """5 by 5 risk map, likelihood up, impact across, the finding's cell marked."""
    cell = (size - 30) / 5
    d = Drawing(size, size)
    for x in range(1, 6):
        for y in range(1, 6):
            band = report_ai.rating(y, x)[1]
            col = colors.HexColor({"Critical": "#b71c1c", "High": "#ef6c00", "Medium": "#fbc02d", "Low": "#66bb6a"}[band])
            d.add(Rect(30 + (x - 1) * cell, 30 + (y - 1) * cell, cell, cell, fillColor=col, strokeColor=colors.white, strokeWidth=1.5))
            if (x, y) == (im, li):
                d.add(Rect(30 + (x - 1) * cell + 3, 30 + (y - 1) * cell + 3, cell - 6, cell - 6, fillColor=colors.white,
                           strokeColor=INK, strokeWidth=2))
                d.add(String(30 + (x - 0.5) * cell, 30 + (y - 0.5) * cell - 4, str(x * y), fontName=r.bold, fontSize=11,
                             fillColor=INK, textAnchor="middle"))
    for i in range(1, 6):
        d.add(String(30 + (i - 0.5) * cell, 18, str(i), fontName=r.font, fontSize=8, fillColor=MUTED, textAnchor="middle"))
        d.add(String(22, 30 + (i - 0.5) * cell - 3, str(i), fontName=r.font, fontSize=8, fillColor=MUTED, textAnchor="middle"))
    d.add(String(30 + 2.5 * cell, 4, "Impact", fontName=r.bold, fontSize=8, fillColor=MUTED, textAnchor="middle"))
    lbl = String(0, 0, "Likelihood", fontName=r.bold, fontSize=8, fillColor=MUTED, textAnchor="middle")
    from reportlab.graphics.shapes import Group
    g = Group(lbl)
    g.transform = (0, 1, -1, 0, 9, 30 + 2.5 * cell)
    d.add(g)
    return d


def executive(r, issue: dict, n: dict, meta: dict) -> list:
    li, im, score, band = _risk(n)
    s = r.s
    box = Table([[r.p(n.get("executive_summary"))]], colWidths=[FRAME_W])
    box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), SOFT), ("LINEBEFORE", (0, 0), (0, -1), 4, colors.HexColor(BAND[band])),
                             ("LEFTPADDING", (0, 0), (-1, -1), 12), ("TOPPADDING", (0, 0), (-1, -1), 9), ("BOTTOMPADDING", (0, 0), (-1, -1), 11)]))
    out = [r.p("1. Executive summary", "h1"), box]
    if n.get("key_points"):
        out += [r.p("Key points", "h2")] + [Paragraph(f"•&nbsp; {r.t(x)}" if r.uni else f"- {r.t(x)}", s["bullet"]) for x in n["key_points"]]
    rating = [[r.p("OVERALL RISK", "small")], [Paragraph(f'<font color="{BAND[band]}"><b>{r.t(band.upper())}</b></font>', s["kpi"])],
              [r.p(f"Score {score} of 25", "cellb")], [Spacer(1, 6)],
              [Paragraph(f"<b>Likelihood {li} ({r.t(report_ai.LEVELS[li])}).</b> {r.t(n.get('likelihood_reason'))}", s["cell"])], [Spacer(1, 4)],
              [Paragraph(f"<b>Impact {im} ({r.t(report_ai.LEVELS[im])}).</b> {r.t(n.get('impact_reason'))}", s["cell"])]]
    left = Table(rating, colWidths=[FRAME_W - 2.3 * inch - 20])   # inside the cell and its padding
    left.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 1), ("BOTTOMPADDING", (0, 0), (-1, -1), 1)]))
    grid = Table([[left, heat_map(r, li, im)]], colWidths=[FRAME_W - 2.3 * inch, 2.3 * inch])
    grid.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("BOX", (0, 0), (-1, -1), 0.6, LINE),
                              ("LEFTPADDING", (0, 0), (0, 0), 12), ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
    out += [KeepTogether([r.p("Risk rating", "h2"), grid])]
    if n.get("business_impact"):
        out += [r.p("Business impact", "h2"), r.p(n["business_impact"])]
    acts = (n.get("actions") or [])[:3]
    if acts:
        rows = [[Paragraph("Priority action", s["head"]), Paragraph("Priority", s["head"]), Paragraph("Timeframe", s["head"])]]
        rows += [[r.p(a["action"], "cell"), _prio(r, a["priority"]), r.p(a.get("timeframe") or report_ai.TIMEFRAME.get(a.get("priority"), ""), "cell")] for a in acts]
        out += [CondPageBreak(1.3 * inch), r.p("Priority actions", "h2"), r.table(rows, [FRAME_W - 2.5 * inch, 1.2 * inch, 1.3 * inch])]
    if n.get("by") == "ai":
        out.append(Spacer(1, 8))
        out.append(r.p("The summary, ratings and plan were drafted with AI from the finding's record. Check them against the "
                       "evidence in sections 3 to 6 before distribution.", "small"))
    elif n.get("note"):
        out += [Spacer(1, 8), r.p(n["note"], "small")]
    return out


def _prio(r, p: str) -> Paragraph:
    return Paragraph(f'<font color="{PRIORITY.get(p, "#5f6b7a")}"><b>{r.t(p)}</b></font>', r.s["cell"])


def attack_path(r, issue: dict, width: float, height: float) -> list:
    head = [r.p("2. Attack path", "h1"),
            r.p("How the activity moved, left to right: where it came from, what it reached, each step in the order it was "
                "seen, and the outcome. Step times are from the evidence in section 6.", "small"), Spacer(1, 10)]
    return head + [path_drawing(issue, width, height - 62, r.font, r.bold)]


def details(r, issue: dict, meta: dict) -> list:
    s = r.s
    out = [r.p("3. Finding details", "h1")]
    f = facts(issue.get("what_happened"))
    if f:
        rows = [[r.p(k, "cellb"), r.p(v, "cell", 1200)] for k, v in f]
        t = Table(rows, colWidths=[1.1 * inch, FRAME_W - 1.1 * inch])
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
                               ("BACKGROUND", (0, 0), (0, -1), SOFT), ("BOX", (0, 0), (-1, -1), 0.6, LINE),
                               ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
        out += [r.p("Description", "h2"), t]
    else:
        out += [r.p("Description", "h2"), r.p(issue.get("what_happened"))]
    if issue.get("why_it_matters"):
        out += [r.p("Why it matters", "h2"), r.p(issue["why_it_matters"])]
    tl = [t for t in issue.get("timeline") or [] if isinstance(t, dict)]
    if tl:
        rows = [[Paragraph(x, s["head"]) for x in ("#", "Time (UTC)", "Source", "Event", "Ref")]]
        rows += [[r.p(i, "cell"), r.p(t.get("time") or "Unknown", "cell"), r.p(t.get("source"), "cell", 60), r.p(t.get("what"), "cell", 600),
                  r.p(f"#{t['lookup']}" if t.get("lookup") else "", "cell")] for i, t in enumerate(tl, 1)]
        out += [CondPageBreak(1.5 * inch), r.p("Timeline of events", "h2"),
                r.table(rows, [0.3 * inch, 1.15 * inch, 1.1 * inch, FRAME_W - 3.1 * inch, 0.55 * inch])]
    return out


def assets(r, issue: dict) -> list:
    who = _who(issue)
    rows = [[Paragraph(x, r.s["head"]) for x in ("Type", "Count", "Names")]]
    for label, k in (("Systems", "hosts"), ("Accounts", "users"), ("Addresses", "ips")):
        items = [str(x) for x in who.get(k) or []]
        rows.append([r.p(label, "cellb"), r.p(len(items), "cell"), r.p(", ".join(items) or "None", "cell", 2500)])
    return [CondPageBreak(1.6 * inch), r.p("4. Affected assets", "h1"), r.table(rows, [1.0 * inch, 0.6 * inch, FRAME_W - 1.6 * inch])]


def attack(r, issue: dict) -> list:
    tech = [a for a in issue.get("attack") or [] if isinstance(a, dict)]
    if not tech:
        return []
    rows = [[Paragraph(x, r.s["head"]) for x in ("ID", "Technique", "What it means here")]]
    rows += [[r.p(a.get("id"), "cellb"), r.p(a.get("name"), "cell"), r.p(a.get("plain"), "cell", 400)] for a in tech]
    return [CondPageBreak(1.4 * inch), r.p("5. MITRE ATT&CK mapping", "h1"), r.table(rows, [0.9 * inch, 2.0 * inch, FRAME_W - 2.9 * inch])]


def proof(r, issue: dict, result: dict) -> list:
    """Each evidence search: what it was, the search, and its first rows as a table (or field cards when wide)."""
    lookups = result.get("lookups") or []
    picked = [(n, lookups[n - 1]) for n in issue.get("lookups") or [] if isinstance(n, int) and 0 < n <= len(lookups)]
    if not picked:
        return []
    out = [CondPageBreak(2 * inch), r.p("6. Proof", "h1"),
           r.p("The searches behind this finding and the first rows each returned. Numbers match the timeline's evidence column.", "small")]
    for n, lk in picked:
        window = f"{r.dot}{lk['window_label']}" if lk.get("window_label") else ""
        head = [r.p(f"Evidence #{n}: {lk.get('title') or ''}", "h2", 200),
                r.p(f"{lk.get('source_label') or ''}{r.dot}{lk.get('count', 0)} rows{window}", "small")]
        if lk.get("why"):
            head.append(r.p(lk["why"], "cell", 500))
        if lk.get("spl"):
            q = Table([[Paragraph(r.t(lk["spl"], 2000), r.s["mono"])]], colWidths=[FRAME_W])
            q.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), SOFT), ("BOX", (0, 0), (-1, -1), 0.4, LINE)]))
            head += [Spacer(1, 4), q]
        cols = [str(c) for c in lk.get("columns") or [] if c != "alert_page"]   # a link only works in CTEM
        rows = [x for x in (lk.get("rows") or [])[:ROWS_SHOWN] if isinstance(x, dict)]
        body = []
        if rows and len(cols) <= TABLE_COLS:
            data = [[Paragraph(r.t(c, 40), r.s["head"]) for c in cols]]
            data += [[r.p(row.get(c), "cell", CELL_MAX) for c in cols] for row in rows]
            body.append(r.table(data, [FRAME_W / len(cols)] * len(cols)))
        else:
            for row in rows:
                pairs = [[r.p(c, "small", 60), r.p(row.get(c), "cell", CELL_MAX)] for c in cols if row.get(c) not in (None, "")]
                if pairs:
                    card = Table(pairs, colWidths=[1.45 * inch, FRAME_W - 1.45 * inch])
                    card.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, LINE), ("BACKGROUND", (0, 0), (0, -1), SOFT),
                                              ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
                    body += [card, Spacer(1, 4)]
        if (lk.get("count") or 0) > len(rows):
            body.append(r.p(f"First {len(rows)} of {lk['count']} rows; the full set is in CTEM.", "small"))
        out += [KeepTogether(head + [Spacer(1, 6)] + body[:1])] + body[1:] + [Spacer(1, 6)]
    return out


def plan(r, n: dict) -> list:
    acts = n.get("actions") or []
    if not acts:
        return []
    box = "☐" if r.uni else "[ ]"
    rows = [[Paragraph(x, r.s["head"]) for x in ("#", "Action", "Priority", "Timeframe", "Suggested owner", "Done")]]
    rows += [[r.p(i, "cell"), r.p(a["action"], "cell", 300), _prio(r, a["priority"]), r.p(a.get("timeframe") or report_ai.TIMEFRAME.get(a.get("priority"), ""), "cell"), r.p(a.get("owner") or "To be assigned", "cell"),
              r.p(box, "cell")] for i, a in enumerate(acts, 1)]
    return [CondPageBreak(2 * inch), r.p("7. Remediation plan", "h1"),
            r.table(rows, [0.3 * inch, FRAME_W - 4.45 * inch, 0.95 * inch, 1.0 * inch, 1.6 * inch, 0.6 * inch])]


def method(r, issue: dict, result: dict, n: dict, meta: dict) -> list:
    tl = [t for t in issue.get("timeline") or [] if isinstance(t, dict)]
    srcs = [s for s, _ in Counter(str(t.get("source") or "Other") for t in tl).most_common()]
    looked = len(result.get("lookups") or [])
    text = (f"This finding came from {meta['app_title']}'s Threat Hunt, which searches the organization's security data on a "
            f"schedule and on request, and keeps only findings that several facts support. It rests on {len(issue.get('lookups') or [])} "
            f"evidence searches (of {looked} run in that hunt)" + (f" from {', '.join(srcs)}" if srcs else "") +
            f". Confidence is {str(issue.get('confidence') or 'not stated').lower()}: how strongly the evidence supports the finding. "
            "Likelihood and impact are rated 1 to 5 and multiplied for the risk score: 20 and above is Critical, 12 to 19 High, "
            "6 to 11 Medium, and below 6 Low. Times are UTC. The evidence shows what the data sources recorded; activity they "
            "did not record is not covered.")
    return [CondPageBreak(1.6 * inch), r.p("8. Methodology and data sources", "h1"), r.p(text)]


def approval(r, meta: dict) -> list:
    rows = [[Paragraph(x, r.s["head"]) for x in ("Role", "Name", "Signature", "Date")],
            [r.p("Prepared by", "cellb"), r.p(meta["prepared_by"], "cell"), r.p("", "cell"), r.p(meta["generated"][:10], "cell")],
            [r.p("Reviewed by", "cellb"), "", "", ""], [r.p("Approved by", "cellb"), "", "", ""]]
    t = Table(rows, colWidths=[1.3 * inch, 2.2 * inch, FRAME_W - 4.7 * inch, 1.2 * inch], rowHeights=[None, 32, 32, 32])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#141a26")), ("BOX", (0, 0), (-1, -1), 0.6, LINE),
                           ("INNERGRID", (0, 0), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    return [CondPageBreak(2 * inch), r.p("9. Review and approval", "h1"), t]
