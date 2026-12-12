"""A HuntStack investigation as a leadership report (PDF): executive summary, a likelihood by impact risk matrix with
the case plotted, key findings, impact, indicators, timeline and recommendations, with the investigation steps and the
evidence in an appendix. Same fonts, branding and escaping as the incident report (api/hunt/report_pdf.py): every
piece of text is escaped before it becomes markup, and nothing is fetched."""
from __future__ import annotations

import io

from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from api.hunt.report_pdf import FRAME_W, INK, LINE, MARGIN, SEV, SOFT, _fonts, _logo, _pages, _Report

LIKELIHOOD = ("Rare", "Unlikely", "Possible", "Likely", "Almost certain")
IMPACT = ("Negligible", "Minor", "Moderate", "Major", "Severe")
_IMPACT_OF = {"none": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
_VERDICT = {"malicious": "Malicious", "suspicious": "Suspicious", "benign": "Benign", "inconclusive": "Inconclusive"}
_OUTCOME = {"blocked": "Blocked", "succeeded": "Succeeded", "mixed": "Partly blocked", "unknown": "Not established"}
_LEVEL = (("Low", "#2e7d32"), ("Medium", "#d6a100"), ("High", "#e8711a"), ("Critical", "#c62828"))
ROWS_APPENDIX = 25


def likelihood(verdict: str, outcome: str) -> int:
    """1-5: how likely the threat is real and acting, from the verdict and whether it got through."""
    base = {"benign": 1, "inconclusive": 2, "suspicious": 3, "malicious": 4}.get(verdict, 2)
    return min(5, base + (1 if verdict == "malicious" and outcome in ("succeeded", "mixed") else 0))


def rating(lk: int, im: int) -> tuple[str, str]:
    """The risk level for a cell (likelihood x impact), and its color."""
    score = lk * im
    return _LEVEL[0] if score <= 4 else _LEVEL[1] if score <= 9 else _LEVEL[2] if score <= 16 else _LEVEL[3]


def _chip(r: _Report, text: str, color: str):
    t = Table([[Paragraph(f'<font color="white"><b>{r.t(text, 40)}</b></font>', r.s["cell"])]])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(color)), ("LEFTPADDING", (0, 0), (-1, -1), 6),
                           ("RIGHTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 2),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
    return t


def _matrix(r: _Report, lk: int, im: int) -> Table:
    """5x5, likelihood up the side (most likely on top), impact along the bottom, this case marked."""
    cell = 0.62 * inch
    rows, style = [], [("GRID", (1, 0), (-1, 4), 0.75, colors.white), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                       ("ALIGN", (1, 0), (-1, -1), "CENTER")]
    for i, y in enumerate(range(5, 0, -1)):
        row = [Paragraph(r.t(LIKELIHOOD[y - 1]), r.s["small"])]
        for x in range(1, 6):
            level, color = rating(y, x)
            mark = '<font color="white" size="13"><b>&#9679;</b></font>' if (y, x) == (lk, im) else ""
            row.append(Paragraph(mark, r.s["cell"]))
            style.append(("BACKGROUND", (x, i), (x, i), colors.HexColor(color)))
            if (y, x) == (lk, im):
                style.append(("BOX", (x, i), (x, i), 2.5, INK))
        rows.append(row)
    rows.append([""] + [Paragraph(r.t(n), r.s["small"]) for n in IMPACT])
    t = Table(rows, colWidths=[1.0 * inch] + [cell] * 5, rowHeights=[cell] * 5 + [0.32 * inch])
    t.setStyle(TableStyle(style))
    return t


def _kpis(r: _Report, items: list[tuple[str, str]]) -> Table:
    cells = [[Paragraph(r.t(v), r.s["kpi"]) for v, _ in items], [Paragraph(r.t(k), r.s["small"]) for _, k in items]]
    t = Table(cells, colWidths=[FRAME_W / len(items)] * len(items))
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), SOFT), ("LINEAFTER", (0, 0), (-2, -1), 0.5, LINE),
                           ("TOPPADDING", (0, 0), (-1, 0), 8), ("BOTTOMPADDING", (0, 1), (-1, 1), 8)]))
    return t


def _grid(r: _Report, head: list[str], body: list[list], widths: list[float] | None = None) -> Table:
    data = [[Paragraph(f"<b>{r.t(h)}</b>", r.s["cell"]) for h in head]] + \
           [[Paragraph(r.t(v, 500), r.s["cell"]) for v in row] for row in body]
    t = Table(data, colWidths=widths or [FRAME_W / len(head)] * len(head), repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), SOFT), ("LINEBELOW", (0, 0), (-1, -1), 0.5, LINE),
                           ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 4),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
    return t


HUMAN = ("AI-generated: a person must decide. The verdict, impact and recommendations in this report were written by an "
         "AI model (LLM) from the evidence and can be wrong. Every action must be reviewed and taken by a person; "
         "open-ctem never contains a host, lifts containment or acts on its own.")


def _human(r: _Report) -> Table:
    t = Table([[Paragraph(f"<b>{r.t(HUMAN)}</b>", r.s["cell"])]], colWidths=[FRAME_W])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fdebd9")),
                           ("LINEBEFORE", (0, 0), (0, -1), 4, colors.HexColor("#e8711a")),
                           ("LEFTPADDING", (0, 0), (-1, -1), 10), ("TOPPADDING", (0, 0), (-1, -1), 6),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    return t


def build(result: dict, meta: dict, contain: dict | None = None) -> bytes:
    """result: a finished HuntStack result (api/hunt/agent.py). meta: report_id, generated, prepared_by, app_title,
    org_name, accent_color, logo_url, light_logo_url. contain: api/hunt/containment.plan for the person printing it."""
    font, bold, mono, uni = _fonts()
    r = _Report(uni, (font, bold, mono))
    s = r.s
    inv = result.get("investigation") or {}
    imp = inv.get("impact") or {}
    verdict, outcome, severity = inv.get("verdict", "inconclusive"), imp.get("outcome", "unknown"), imp.get("severity", "none")
    lk, im = likelihood(verdict, outcome), _IMPACT_OF.get(severity, 1)
    level, level_color = rating(lk, im)
    issues, clues, lookups = result.get("issues") or [], result.get("clues") or [], result.get("lookups") or []
    out = []

    out.append(Paragraph(r.t("Cyber Security Investigation Report"), s["title"]))
    out.append(Paragraph(r.t(f"Report {meta['report_id']} | {meta['generated']} | Prepared by {meta['prepared_by']}"
                             + (f" for {meta['org_name']}" if meta.get("org_name") else "")), s["meta"]))
    out.append(Paragraph(r.t(f"Question investigated: {result.get('question', '')}", 600), s["meta"]))
    out.append(Paragraph(r.t(f"Time covered: {result.get('time_label') or result.get('time_range', '')}. "
                             f"Sources: {', '.join(result.get('sources') or []) or 'none'}", 600), s["meta"]))

    out.append(Paragraph(r.t("EXECUTIVE SUMMARY"), s["h2"]))
    chips = Table([[_chip(r, f"Risk: {level}", level_color), _chip(r, f"Verdict: {_VERDICT.get(verdict, 'Inconclusive')}", "#37474f"),
                    _chip(r, f"Severity: {severity.title()}", SEV.get(severity, "#607d8b")),
                    _chip(r, f"Outcome: {_OUTCOME.get(outcome, 'Not established')}", "#455a64")]], hAlign="LEFT")
    chips.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 6)]))
    out += [chips, Spacer(1, 8), _human(r), Spacer(1, 8), r.p(result.get("summary") or "The investigation did not reach an answer.")]
    if imp.get("summary"):
        out += [Spacer(1, 4), r.p(f"Impact: {imp['summary']}")]
    stats = result.get("stats") or {}
    out += [Spacer(1, 10), _kpis(r, [(f"{len(imp.get('hosts') or [])}", "Affected hosts"), (f"{len(imp.get('users') or [])}", "Affected accounts"),
                                     (f"{len(issues)}", "Findings"), (f"{len(clues)}", "Indicators"),
                                     (f"{stats.get('steps', 0)} / {stats.get('searches', 0)}", "Steps / searches")])]
    recs = inv.get("recommendations") or []
    if recs:
        out.append(Paragraph(r.t("WHAT WE RECOMMEND"), s["h2"]))
        out += [r.p(f"{n}. {x}") for n, x in enumerate(recs[:4], 1)]

    out.append(Paragraph(r.t("RISK MATRIX"), s["h2"]))
    note = Paragraph(r.t(f"Likelihood: {LIKELIHOOD[lk - 1]} (from the verdict, {_VERDICT.get(verdict, 'Inconclusive').lower()}, "
                         f"and the outcome, {_OUTCOME.get(outcome, 'not established').lower()}). Impact: {IMPACT[im - 1]} "
                         f"(severity {severity}). Rated {level}: likelihood x impact = {lk * im} of 25."), s["small"])
    legend = Table([[_chip(r, f"{n}", c) for n, c in _LEVEL]], hAlign="LEFT")
    out.append(KeepTogether([_matrix(r, lk, im), Spacer(1, 6), note, Spacer(1, 4), legend]))

    if issues:
        out.append(Paragraph(r.t("KEY FINDINGS"), s["h2"]))
        for i in issues:
            out.append(KeepTogether([
                Paragraph(f'<b>{r.t(i.get("title"), 200)}</b> <font color="{SEV.get(i.get("severity"), "#607d8b")}">'
                          f'{r.t(str(i.get("severity", "")).upper())}</font> <font color="#5f6b7a">({r.t(i.get("confidence"))} confidence)</font>', s["body"]),
                r.p(i.get("what_happened"), "body", 1500), r.p(i.get("why_it_matters"), "small", 600), Spacer(1, 8)]))

    if imp.get("hosts") or imp.get("users"):
        out.append(Paragraph(r.t("IMPACT"), s["h2"]))
        n = max(len(imp.get("hosts") or []), len(imp.get("users") or []))
        rows = [[(imp.get("hosts") or [])[k] if k < len(imp.get("hosts") or []) else "",
                 (imp.get("users") or [])[k] if k < len(imp.get("users") or []) else ""] for k in range(n)]
        out.append(_grid(r, ["Affected host", "Affected account"], rows))

    if contain and contain.get("hosts"):
        out.append(Paragraph(r.t("HOSTS THAT MAY NEED CONTAINING (FOR A PERSON TO DECIDE)"), s["h2"]))
        out.append(r.p(f"{contain['to_contain']} not contained, {contain['already_contained']} already contained. "
                       "Confirm each host in the EDR console before containing it or lifting its containment.", "small"))
        out.append(_grid(r, ["Host", "EDR", "Contained", "Sensor last seen", "Internet-facing"],
                         [[h["hostname"], h.get("edr") or "none on record", "Yes" if h["contained"] else "No",
                           (h.get("last_seen") or "never")[:16].replace("T", " "), "Yes" if h["internet_facing"] else "No"]
                          for h in contain["hosts"]]))

    timeline = sorted(({**t, "_i": i.get("title")} for i in issues for t in i.get("timeline") or []), key=lambda t: t.get("time") or "")
    if timeline:
        out.append(Paragraph(r.t("TIMELINE"), s["h2"]))
        out.append(_grid(r, ["When (UTC)", "Source", "What happened"], [[t.get("time"), t.get("source"), t.get("what")] for t in timeline[:40]],
                         [1.3 * inch, 1.2 * inch, FRAME_W - 2.5 * inch]))

    if clues:
        out.append(Paragraph(r.t("INDICATORS"), s["h2"]))
        out.append(_grid(r, ["Kind", "Indicator", "Why it matters", "Evidence"], [[c["kind"], c["value"], c.get("why"), f"#{c['from']}"] for c in clues],
                         [0.8 * inch, 2.3 * inch, FRAME_W - 3.8 * inch, 0.7 * inch]))

    if len(recs) > 4 or inv.get("next_questions"):
        out.append(Paragraph(r.t("ALL RECOMMENDATIONS AND NEXT STEPS"), s["h2"]))
        out += [r.p(f"{n}. {x}") for n, x in enumerate(recs, 1)]
        if inv.get("next_questions"):
            out += [Spacer(1, 6), r.p("Questions worth investigating next:", "small")] + [r.p(f"- {q}", "small") for q in inv["next_questions"]]

    out += [PageBreak(), Paragraph(r.t("APPENDIX A: HOW THE INVESTIGATION WAS DONE"), s["h2"])]
    thoughts = {t.get("step"): t.get("text") for t in result.get("thoughts") or []}
    steps = [[f"{t.get('step')}", thoughts.get(t.get("step"), "") if k == 0 or result["trail"][k - 1].get("step") != t.get("step") else "",
              f"#{t.get('n')} {t.get('title')}", t.get("status"), "" if t.get("rows") is None else f"{t.get('rows')}"]
             for k, t in enumerate(result.get("trail") or [])]
    if steps:
        out.append(_grid(r, ["Step", "Reasoning", "Action", "Status", "Rows"], steps,
                         [0.45 * inch, 2.6 * inch, FRAME_W - 4.45 * inch, 0.75 * inch, 0.65 * inch]))
    ans = result.get("answer")
    if ans and 0 < ans <= len(lookups) and lookups[ans - 1].get("rows"):
        lk_ = lookups[ans - 1]
        cols = (lk_.get("columns") or [])[:6]
        out += [Paragraph(r.t(f"APPENDIX B: THE ANSWER'S ROWS (first {ROWS_APPENDIX} of {lk_.get('count', 0)})"), s["h2"]),
                _grid(r, cols, [[row.get(c, "") for c in cols] for row in lk_["rows"][:ROWS_APPENDIX]])]
    out += [Spacer(1, 10), r.p("Generated from read-only searches. Every indicator, host and account named here appeared in "
                               "the data the investigation returned.", "small")]

    buf = io.BytesIO()
    label = f"{meta.get('app_title', 'open-ctem')} | Cyber Security Investigation Report"
    first, later = _pages(_logo(meta.get("logo_url")), _logo(meta.get("light_logo_url")), label,
                          meta.get("accent_color") or "#f5a623", f"Report {meta['report_id']} | Confidential", font, bold)
    doc = SimpleDocTemplate(buf, pagesize=(8.5 * inch, 11 * inch), leftMargin=MARGIN, rightMargin=MARGIN,
                            topMargin=1.35 * inch, bottomMargin=0.75 * inch, title="Cyber Security Investigation Report",
                            author=meta.get("prepared_by", ""))
    doc.build(out, onFirstPage=first, onLaterPages=later)
    return buf.getvalue()
