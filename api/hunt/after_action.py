"""An incident's after-action report (PDF): what happened, the response phase by phase (PICERL: Preparation,
Identification, Containment, Eradication, Recovery, Lessons learned) with every task, its outcome and who closed it,
the notes, findings and evidence each phase holds, the files attached, and the activity log. AI suggestions are
labelled as such, beside the human-in-the-loop notice. Same fonts, branding and escaping as the hunt reports."""
from __future__ import annotations

import io

from reportlab.lib.units import inch
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from api.hunt.case_report import _chip, _grid, _human, _kpis
from api.hunt.report_pdf import FRAME_W, MARGIN, SEV, _fonts, _logo, _pages, _Report

PHASES = (("preparation", "Preparation"), ("identification", "Identification"), ("containment", "Containment"),
          ("eradication", "Eradication"), ("recovery", "Recovery"), ("lessons", "Lessons learned"))
KIND = {"task": "Task", "note": "Note", "finding": "Finding", "evidence": "Evidence"}
STATE = {"open": "Open", "done": "Done", "skipped": "Skipped"}


def _when(v) -> str:
    return (v or "")[:16].replace("T", " ")


def build(inc: dict, meta: dict) -> bytes:
    """inc: api/routes/incidents.get_incident's view. meta: report_id, generated, prepared_by, app_title, org_name,
    accent_color, logo_url, light_logo_url."""
    font, bold, mono, uni = _fonts()
    r = _Report(uni, (font, bold, mono))
    s = r.s
    entries, files = inc.get("entries") or [], inc.get("files") or []
    tasks = [e for e in entries if e["kind"] == "task"]
    hunt = inc.get("origin") or {}
    out = [Paragraph(r.t("After-Action Report"), s["title"]),
           Paragraph(r.t(inc.get("title"), 200), s["h2"]),
           Paragraph(r.t(f"Report {meta['report_id']} | {meta['generated']} | Prepared by {meta['prepared_by']}"
                         + (f" for {meta['org_name']}" if meta.get("org_name") else "")), s["meta"]),
           Paragraph(r.t(f"Opened {_when(inc.get('created_at'))} UTC by {inc.get('created_by')}"
                         + (f" | Closed {_when(inc.get('closed_at'))} UTC" if inc.get("closed_at") else " | Still open")), s["meta"])]

    out.append(Paragraph(r.t("EXECUTIVE SUMMARY"), s["h2"]))
    chips = Table([[_chip(r, f"Severity: {inc.get('severity', '').title()}", SEV.get(inc.get("severity"), "#607d8b")),
                    _chip(r, f"Status: {inc.get('status', '').title()}", "#37474f"),
                    _chip(r, f"Phase: {dict(PHASES).get(inc.get('phase'), '')}", "#455a64")]], hAlign="LEFT")
    chips.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 6)]))
    out += [chips, Spacer(1, 8), r.p(inc.get("summary") or "No summary was written.")]
    done = sum(1 for t in tasks if t["state"] == "done")
    out += [Spacer(1, 10), _kpis(r, [(f"{done} / {len(tasks)}", "Tasks done"),
                                     (f"{sum(1 for t in tasks if t['state'] == 'open')}", "Still open"),
                                     (f"{sum(1 for e in entries if e['kind'] == 'finding')}", "Findings"),
                                     (f"{len(files)}", "Files"), (f"{len({e['author'] for e in entries})}", "Contributors")])]
    if any(e.get("ai_suggested") for e in entries):
        out += [Spacer(1, 8), _human(r)]
    if hunt.get("kind") == "alert":
        a = hunt.get("alert") or {}
        out += [Paragraph(r.t("WHERE IT STARTED"), s["h2"]),
                r.p(f"{a.get('source') or 'Tool'} alert: {a.get('title')} on {a.get('hostname') or 'no host'} "
                    f"({a.get('severity')}), detected {_when(a.get('detected_at'))} UTC", "small", 600)]
    if hunt.get("question"):
        out += [Paragraph(r.t("WHERE IT STARTED"), s["h2"]), r.p(f"Threat hunt question: {hunt['question']}", "small", 600)]
        imp = (hunt.get("investigation") or {}).get("impact") or {}
        if imp.get("hosts") or imp.get("users"):
            out.append(r.p(f"Affected hosts: {', '.join(imp.get('hosts') or []) or 'none named'}. "
                           f"Affected accounts: {', '.join(imp.get('users') or []) or 'none named'}.", "small", 2000))

    for key, label in PHASES:
        mine = [e for e in entries if e["phase"] == key]
        docs = [f for f in files if f["phase"] == key]
        out.append(Paragraph(r.t(label.upper()), s["h2"]))
        if not mine and not docs:
            out.append(r.p("Nothing was recorded in this phase.", "small"))
            continue
        ts = [e for e in mine if e["kind"] == "task"]
        if ts:
            out.append(_grid(r, ["Task", "Outcome", "By", "When"],
                             [[("[AI-suggested] " if t.get("ai_suggested") else "") + t["text"], STATE.get(t["state"], ""),
                               t.get("done_by") or "", _when(t.get("done_at"))] for t in ts],
                             [FRAME_W - 3.3 * inch, 0.8 * inch, 1.2 * inch, 1.3 * inch]))
        rest = [e for e in mine if e["kind"] != "task"]
        for e in rest:
            out.append(KeepTogether([Paragraph(f"<b>{r.t(KIND.get(e['kind'], e['kind']))}</b> <font color='#5f6b7a'>"
                                               f"{r.t(e['author'])}, {r.t(_when(e['created_at']))} UTC"
                                               f"{r.t(' | AI-suggested') if e.get('ai_suggested') else ''}</font>", s["small"]),
                                     r.p(e["text"], "body", 4000), Spacer(1, 6)]))
        if docs:
            out.append(_grid(r, ["File", "Note", "SHA-256", "Added by"],
                             [[f["name"], f.get("note") or "", f["sha256"], f"{f['author']} {_when(f['created_at'])}"] for f in docs],
                             [1.6 * inch, FRAME_W - 5.2 * inch, 2.2 * inch, 1.4 * inch]))

    act = inc.get("activity") or []
    if act:
        out += [PageBreak(), Paragraph(r.t("APPENDIX: ACTIVITY LOG"), s["h2"]),
                _grid(r, ["When (UTC)", "Who", "Action", "Detail"], [[_when(a["when"]), a["who"], a["action"], a.get("detail")] for a in act],
                      [1.2 * inch, 1.1 * inch, 1.4 * inch, FRAME_W - 3.7 * inch])]
    out += [Spacer(1, 10), r.p("Recorded by the response team in open-ctem. open-ctem takes no action on any system; "
                               "each task records what a person decided and did.", "small")]

    buf = io.BytesIO()
    label = f"{meta.get('app_title', 'open-ctem')} | After-Action Report"
    first, later = _pages(_logo(meta.get("logo_url")), _logo(meta.get("light_logo_url")), label,
                          meta.get("accent_color") or "#f5a623", f"Report {meta['report_id']} | Confidential", font, bold)
    doc = SimpleDocTemplate(buf, pagesize=(8.5 * inch, 11 * inch), leftMargin=MARGIN, rightMargin=MARGIN,
                            topMargin=1.35 * inch, bottomMargin=0.75 * inch, title="After-Action Report",
                            author=meta.get("prepared_by", ""))
    doc.build(out, onFirstPage=first, onLaterPages=later)
    return buf.getvalue()

