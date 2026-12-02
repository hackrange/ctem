"""The findings report and the RFI as PDFs, on the same engine as the alert and hunt reports (api/hunt/report_pdf.py):
the branded first page, wrapped cards inside the margins, and every piece of text escaped before it becomes markup."""
from __future__ import annotations

import io
from datetime import datetime, timedelta, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.units import inch
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from api.core.pdf_fields import Field
from api.core.vuln_report_bank import DATA_CLASSES, RFI_SECTIONS
from api.hunt.report_pdf import FRAME_W, LINE, MARGIN, SOFT, _fonts, _logo, _pages, _Report

MAX_ROWS = 300
PRIORITY = {"fix now": "#c62828", "fix soon": "#e8711a", "acceptable with controls": "#2e7d32"}
HOW = {"ai": "Narrative written by AI from the finding's kinds and counts (no names or addresses); check it before acting.",
       "ai-cached": "Narrative written by AI from the finding's kinds and counts (no names or addresses); check it before acting.",
       "builtin": "Narrative from CTEM's built-in guidance (AI is not turned on).",
       "builtin-fallback": "Narrative from CTEM's built-in guidance (the AI didn't answer in time)."}


def _grid(rows, widths, head=True, zebra=True) -> Table:
    t = Table(rows, colWidths=widths, repeatRows=1 if head else 0)
    st = [("BOX", (0, 0), (-1, -1), 0.6, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.3, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
          ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if head:
        st.append(("BACKGROUND", (0, 0), (-1, 0), SOFT))
    if zebra:
        st += [("BACKGROUND", (0, i), (-1, i), colors.HexColor("#fafbfc")) for i in range(2, len(rows), 2)]
    t.setStyle(TableStyle(st))
    return t


def _callout(r: _Report, flow: list, accent: str) -> Table:
    box = Table([[flow]], colWidths=[FRAME_W])
    box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), SOFT), ("LINEBEFORE", (0, 0), (0, -1), 3, colors.HexColor(accent)),
                             ("LEFTPADDING", (0, 0), (-1, -1), 12), ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 10)]))
    return box


def _kpis(r: _Report, items: list[tuple[str, object]]) -> Table:
    cells = [[r.p(v if v not in (None, "") else "-", "kpi", 40), r.p(k, "small", 60)] for k, v in items]
    t = Table([cells], colWidths=[FRAME_W / len(items)] * len(items))
    t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.6, LINE),
                           ("BACKGROUND", (0, 0), (-1, -1), SOFT), ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    return t


def _heat(r: _Report, heat: dict) -> Table | None:
    """Environments down, age across; darker means more resources (and older is to the right)."""
    rows, cols, cells = heat["rows"], heat["cols"], heat["cells"]
    if not rows:
        return None
    top = max([n for c in cells.values() for n in c.values()] or [1])
    data = [[r.p("Environment", "small")] + [r.p(c, "small") for c in cols] + [r.p("Total", "small")]]
    style = [("BOX", (0, 0), (-1, -1), 0.6, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.6, colors.white),
             ("ALIGN", (1, 1), (-1, -1), "CENTER"), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("BACKGROUND", (0, 0), (-1, 0), SOFT)]
    for i, env in enumerate(rows, start=1):
        line = [r.p(env, "cell")]
        for j, col in enumerate(cols, start=1):
            n = cells.get(env, {}).get(col, 0)
            line.append(str(n) if n else "")
            if n:
                k = 0.18 + 0.82 * n / top + (0.1 * j / len(cols))   # more and older: hotter
                style.append(("BACKGROUND", (j, i), (j, i), colors.Color(0.78 + 0.2 * min(k, 1), 0.86 - 0.62 * min(k, 1), 0.55 - 0.5 * min(k, 1))))
                style.append(("TEXTCOLOR", (j, i), (j, i), colors.white if k > 0.6 else colors.black))
        line.append(str(sum(cells.get(env, {}).values())))
        data.append(line)
    t = Table(data, colWidths=[1.6 * inch] + [(FRAME_W - 2.3 * inch) / len(cols)] * len(cols) + [0.7 * inch], rowHeights=[None] + [0.34 * inch] * len(rows))
    t.setStyle(TableStyle(style))
    return t


def _resources(r: _Report, s: dict) -> Table:
    cloud = s["vuln"].get("domain") == "cloud"
    head = ["Resource", "Type", "Account" if cloud else "Address", "Environment", "Grade", "Age (days)"]
    rows = [[r.p(h, "small") for h in head]]
    for x in s["resources"][:MAX_ROWS]:
        age = f"{x['age_days']}{' (past SLA)' if x['past_sla'] else ''}" if x["age_days"] is not None else ""
        rows.append([r.p(x["name"], "cell", 200), r.p(x["type"], "cell", 60), r.p(x["account"] if cloud else x["ip"], "cell", 120),
                     r.p(x["env"], "cell"), r.p(x["grade"], "cell"), r.p(age, "cell")])
    w = FRAME_W
    return _grid(rows, [w * 0.30, w * 0.13, w * 0.22, w * 0.14, w * 0.08, w * 0.13])


def _urls(r: _Report, s: dict) -> list:
    """Public addresses worked out from each resource's type and name, for security to check (CTEM doesn't fetch them)."""
    rows = [[r.p(h, "small") for h in ("Resource", "Address", "What it is")]]
    for x in s["resources"][:MAX_ROWS]:
        for u in x.get("urls") or []:
            rows.append([r.p(x["name"], "cell", 200), r.p(u.get("url"), "mono", 400),
                         Paragraph(f"<b>{r.t(u.get('what'), 80)}</b>. {r.t(u.get('note'), 300)}", r.s["cell"])])
    if len(rows) == 1:
        return []
    return _section(r, "PUBLIC ADDRESSES TO CHECK",
                    r.p("Where each resource would answer from the internet, worked out from its type and name. Opening one shows "
                        "whether it is really exposed; an error or access denied there is good news for that address only.", "small")) \
        + [_grid(rows, [FRAME_W * 0.24, FRAME_W * 0.44, FRAME_W * 0.32])]


def _section(r: _Report, title: str, *flow) -> list:
    """A heading kept on the same page as the start of what follows it (long tables still break across pages)."""
    return [KeepTogether([r.p(title, "h2"), *flow])]


def _doc(story, meta: dict, r: _Report, label: str, title: str, font: str, bold: str) -> bytes:
    dot = "  ·  " if r.uni else " | "
    footer = r.plain(dot.join([f"{meta['app_title']} Vulnerabilities", f"Generated {meta['generated']} by {meta['prepared_by']}", "Confidential"]))
    lab = r.plain(label + (dot + meta["org_name"] if meta.get("org_name") else ""))
    first, later = _pages(_logo(meta.get("logo_url")), _logo(meta.get("light_logo_url")), lab, meta["accent_color"], footer, font, bold)
    out = io.BytesIO()
    SimpleDocTemplate(out, pagesize=letter, leftMargin=MARGIN, rightMargin=MARGIN, topMargin=0.7 * inch, bottomMargin=0.7 * inch,
                      title=r.plain(title[:200]), author=r.plain(meta["app_title"]), creator="open-ctem").build(
        story, onFirstPage=first, onLaterPages=later)
    return out.getvalue()


def _head(r: _Report, s: dict, kind: str) -> list:
    v = s["vuln"]
    sep = " &nbsp;·&nbsp; " if r.uni else " | "
    facts = [r.t(v.get("source_label") or v.get("source") or ""), f"CVSS {r.t(v.get('cvss_base'))}" if v.get("cvss_base") else "",
             r.t(v.get("cve_id") or ""), "Known exploited" if v.get("is_kev") else "", "Confidential"]
    return [Spacer(1, 0.7 * inch), r.p(kind, "small"), r.p(v.get("title") or "Vulnerability", "title", 300),
            Paragraph(sep.join(x for x in facts if x), r.s["meta"])]


def build_report(s: dict, text: dict, how: str, meta: dict) -> bytes:
    font, bold, mono, uni = _fonts()
    r = _Report(uni, (font, bold, mono))
    v, acc = s["vuln"], meta["accent_color"]
    pr = text.get("priority") or "fix soon"
    story = _head(r, s, "FINDINGS REPORT")
    story += [Spacer(1, 8), _kpis(r, [("Affected resources", s["total"]), ("Environments", len(s["by_env"])),
                                      ("Past SLA", s["past_sla"]), ("Oldest (days)", s["oldest_days"]), ("CVSS", v.get("cvss_base"))])]
    story += [r.p("EXECUTIVE SUMMARY", "h2"),
              _callout(r, [Paragraph(f'<font color="{PRIORITY.get(pr, "#e8711a")}"><b>Recommendation: {r.t(pr.capitalize())}.</b></font> '
                                     f"{r.t(text.get('priority_why'))}", r.s["body"]), Spacer(1, 4), r.p(text.get("executive_summary"))]
                       + ([Spacer(1, 4), Paragraph(f"<b>In everyday terms:</b> {r.t(text['analogy'])}", r.s["body"])] if text.get("analogy") else []), acc)]
    if text.get("what_it_means"):
        story += _section(r, "WHAT IT MEANS TECHNICALLY", r.p(text["what_it_means"]))
    heat = _heat(r, s["heat"])
    if heat:
        story += [KeepTogether([r.p("WHERE AND HOW LONG: ENVIRONMENT BY AGE", "h2"), heat,
                                r.p("Each cell counts open findings. Darker cells mean more findings, and further right means older. "
                                    "Environments are inferred from resource and account names.", "small")])]
    if text.get("risks"):
        rows = [[r.p("Potential risk", "small"), r.p("What it could look like", "small")]]
        rows += [[r.p(x["risk"], "cell"), r.p(x["example"], "cell")] for x in text["risks"]]
        story += _section(r, "POTENTIAL RISK", _grid(rows, [FRAME_W * 0.3, FRAME_W * 0.7]))
    if text.get("attack_story"):
        story += _section(r, "HOW AN ATTACKER COULD USE IT", r.p(text["attack_story"]))
    if text.get("fixes"):
        rows = [[r.p("Recommended fix", "small"), r.p("Effort", "small"), r.p("Why", "small")]]
        rows += [[r.p(x["fix"], "cell"), r.p(x["effort"], "cell"), r.p(x["why"], "cell")] for x in text["fixes"]]
        story += _section(r, "RECOMMENDED FIXES (SIMPLEST FIRST)", _grid(rows, [FRAME_W * 0.45, FRAME_W * 0.12, FRAME_W * 0.43]))
    if s.get("fix"):
        story += _section(r, "THE SCANNING TOOL'S OWN GUIDANCE", r.p(s.get("fix_title") or "", "body", 300)) + [r.p(s["fix"], "cell", 3000)]
    for title, key in (("IF IT CAN'T BE FIXED NOW: COMPENSATING CONTROLS", "controls"), ("QUESTIONS THAT CHALLENGE THE CURRENT SETUP", "challenges")):
        if text.get(key):
            items = [Paragraph(f"&bull; {r.t(x)}", r.s["body"]) for x in text[key]]
            story += _section(r, title, items[0]) + items[1:]
    story += _urls(r, s)
    story += [r.p(f"AFFECTED RESOURCES ({s['total']})", "h2"), _resources(r, s)]
    if s["total"] > MAX_ROWS:
        story.append(r.p(f"The first {MAX_ROWS} of {s['total']} are listed; the page's CSV export has them all.", "small"))
    story += [Spacer(1, 10), r.p(HOW.get(how, ""), "small")]
    return _doc(story, meta, r, "Findings report", f"Findings report: {v.get('title') or ''}", font, bold)


def _answer(r: _Report, value: str | None, style: str = "cell") -> Paragraph:
    """A submitted answer printed in full (a form box would cut a long one off on paper)."""
    v = (value or "").strip()
    return Paragraph(r.t(v, 4000).replace("\n", "<br/>") if v else "<i>No answer</i>", r.s[style])


def _attested(r: _Report, a: dict) -> list:
    """Who attested, to what, from where, and whether the stored response still matches its seal."""
    ok = a.get("seal_ok")
    rows = [[r.p(k, "small"), r.p(v, "cell", 600)] for k, v in (
        ("Name", a.get("full_name")), ("Job title", a.get("job_title")), ("Team", a.get("team")), ("Email", f"{a.get('email') or ''} ({'confirmed with a code sent to it' if a.get('email_verified') else 'not confirmed'})"),
        ("Signed as", a.get("signature")), ("Submitted", a.get("submitted_at")), ("From address", a.get("ip")),
        ("Browser", a.get("user_agent")), ("Statement", a.get("statement")))]
    rows.append([r.p("Seal", "small"), Paragraph(
        f'<font color="{"#2e7d32" if ok else "#c62828"}"><b>{"Intact: unchanged since it was submitted" if ok else "Broken: the stored response was changed after it was submitted"}</b></font>'
        f"<br/>{r.t(a.get('seal'))}", r.s["cell"])])
    return [KeepTogether([r.p("ATTESTATION", "h2"), _grid(rows, [FRAME_W * 0.2, FRAME_W * 0.8], head=False, zebra=False)])]


def _decision(r: _Report, answers: dict | None = None) -> Table:
    """One box to tick, with its date where it needs one; a submitted response shows what was proposed."""
    w = FRAME_W - 12
    if answers is not None:
        pick, date = answers.get("proposal") or "", answers.get("proposal_date") or ""
        rows = [[r.p("[x]" if pick == key else "[ ]", "cell"), r.p(label, "cell"), r.p(date if pick == key and dated else "", "cell")]
                for key, label, dated in (("fix", "Fix by", True), ("exception", "Exception until", True),
                                          ("controls", "Keep, with the added controls listed above", False))]
        t = Table(rows, colWidths=[22, w - 22 - 1.3 * inch - 8, 1.3 * inch + 8])
        t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, LINE), ("BACKGROUND", (0, 0), (-1, -1), SOFT)]))
        return t
    rows = [[Field("check", f"decision_{key}", 12, 12, tooltip=label), r.p(label, "cell"),
             Field("text", f"decision_{key}_date", 1.3 * inch, tooltip=f"{label}: date (YYYY-MM-DD)") if dated else ""]
            for key, label, dated in (("fix", "Fix by", True), ("exception", "Exception until", True),
                                      ("controls", "Keep, with the added controls listed above", False))]
    t = Table(rows, colWidths=[22, w - 22 - 1.3 * inch - 8, 1.3 * inch + 8])
    t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, LINE), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                           ("BACKGROUND", (0, 0), (-1, -1), SOFT), ("LEFTPADDING", (0, 0), (-1, -1), 4)]))
    return t


def _signoff(r: _Report) -> Table:
    """Name, typed signature and date for each role."""
    w = FRAME_W
    rows = [[r.p(h, "small") for h in ("Role", "Name", "Signature (type your name)", "Date")]]
    for key, role in (("owner", "Resource owner"), ("security", "Security reviewer"), ("approver", "Risk approver")):
        rows.append([r.p(role, "cell"), Field("text", f"sign_{key}_name", w * 0.28 - 18, tooltip=f"{role}: name"),
                     Field("text", f"sign_{key}_signature", w * 0.32 - 18, tooltip=f"{role}: signature"),
                     Field("text", f"sign_{key}_date", w * 0.18 - 18, tooltip=f"{role}: date (YYYY-MM-DD)")])
    t = _grid(rows, [w * 0.22, w * 0.28, w * 0.32, w * 0.18], zebra=False)
    t.setStyle(TableStyle([("VALIGN", (0, 1), (-1, -1), "MIDDLE"), ("TOPPADDING", (0, 1), (-1, -1), 5), ("BOTTOMPADDING", (0, 1), (-1, -1), 5)]))
    return t


def build_rfi(s: dict, text: dict, how: str, meta: dict, answers: dict | None = None, attest: dict | None = None) -> bytes:
    """The fillable form; with answers (a response sent through its link) the answers printed in full instead."""
    from api.core.rfi_form import questions
    font, bold, mono, uni = _fonts()
    r = _Report(uni, (font, bold, mono))
    v, acc = s["vuln"], meta["accent_color"]
    now = datetime.now(timezone.utc)
    story = _head(r, s, "REQUEST FOR INFORMATION")
    ref = meta.get("ref") or f"RFI-{now:%Y%m%d}-{str(v.get('id') or '')[:8].upper()}"
    filled = answers is not None
    story += [Spacer(1, 6), _grid([[r.p("Reference", "small"), r.p(ref, "cell"), r.p("Issued", "small"), r.p(f"{now:%Y-%m-%d}", "cell")],
                                   [r.p("To", "small"), r.p(", ".join(x for x in ((attest or {}).get("full_name"), (attest or {}).get("job_title")) if x), "cell") if filled
                                    else Field("text", "owner", FRAME_W * 0.46 - 18, tooltip="Owner of the affected resources"),
                                    r.p("Response due", "small"),
                                    r.p(f"{now + timedelta(days=14):%Y-%m-%d}", "cell")],
                                   [r.p("From", "small"), r.p(meta["prepared_by"], "cell"), r.p("Affected", "small"), r.p(f"{s['total']} resource(s)", "cell")]],
                                  [FRAME_W * 0.14, FRAME_W * 0.46, FRAME_W * 0.16, FRAME_W * 0.24], head=False, zebra=False)]
    story += [r.p("PURPOSE", "h2"), _callout(r, [r.p(text.get("purpose"))] + ([Spacer(1, 4), Paragraph(
        f"<b>In everyday terms:</b> {r.t(text['analogy'])}", r.s["body"])] if text.get("analogy") else []), acc),
        r.p("This form is fillable: type in the boxes and save it (Acrobat, Edge, Chrome and Preview all can). Please answer every "
            "question. A yes or no is not enough where a question asks why or how; attach evidence (screenshots, policies, "
            "diagrams) and list it at the end.", "small")]
    story += [r.p("PART 1. WHAT DATA DO THE AFFECTED RESOURCES HOLD?", "h2"),
              r.p("The kind of data decides how much exposure is acceptable. Mark each row and name the resources it applies to.", "small")]
    rows = [[r.p(h, "small") for h in ("Type of data", "What it means, with an example", "Yes / No / Unsure", "Which resources")]]
    rows += [[r.p(a, "cell"), Paragraph(f"{r.t(b)} <i>Example: {r.t(c)}</i>", r.s["cell"]),
              _answer(r, answers.get(f"data{i}_held")) if filled else
              Field("choice", f"data{i}_held", FRAME_W * 0.18 - 18, options=["Not answered", "Yes", "No", "Unsure"], value="Not answered", tooltip=f"{a}: held?"),
              _answer(r, answers.get(f"data{i}_where")) if filled else Field("area", f"data{i}_where", FRAME_W * 0.22 - 18, 34, tooltip=f"{a}: which resources")]
             for i, (a, b, c) in enumerate(DATA_CLASSES, start=1)]
    story.append(_grid(rows, [FRAME_W * 0.19, FRAME_W * 0.41, FRAME_W * 0.18, FRAME_W * 0.22]))
    numbered = questions(text)
    for part, sec in enumerate(RFI_SECTIONS, start=2):
        qs = [q for q in numbered if q["section"] == sec]
        for i, q in enumerate(qs):
            n = q["n"]
            ans = _callout(r, [_answer(r, answers.get(q["id"]), "body")], "#9aa4b2") if filled else \
                Field("area", q["id"], FRAME_W - 16, 0.75 * inch, tooltip=f"Answer to question {n}")
            head = [r.p(f"PART {part}. {sec.upper()}", "h2")] if i == 0 else []   # a part's heading stays with its first question
            story.append(KeepTogether(head + [Paragraph(f"<b>{n}. {r.t(q['question'])}</b>", r.s["body"]),
                                              r.p(f"Why we ask: {q['why']}", "small") if q.get("why") else Spacer(1, 1),
                                              Spacer(1, 3), ans, Spacer(1, 8)]))
    if text.get("challenges"):
        rows = [[r.p("Concern with the current setup", "small"), r.p("Recommended change", "small")]]
        rows += [[r.p(x["concern"], "cell"), r.p(x["recommendation"], "cell")] for x in text["challenges"]]
        story += _section(r, "WHERE THE CURRENT SETUP ADDS RISK", _grid(rows, [FRAME_W / 2, FRAME_W / 2]))
    if text.get("exception_bar"):
        story += _section(r, "WHAT IT TAKES TO JUSTIFY AN EXCEPTION", r.p(text["exception_bar"]))
    addr = _urls(r, s)
    if addr:
        story += addr + [r.p("For each address above: who is meant to reach it, and what do they get back today?", "body")]
    story += [r.p(f"AFFECTED RESOURCES ({s['total']})", "h2"), _resources(r, s)]
    story += [KeepTogether([r.p("NOTES AND EVIDENCE ATTACHED", "h2"),
                            _answer(r, answers.get("notes"), "body") if filled else
                            Field("area", "notes", FRAME_W - 4, 1.1 * inch, tooltip="Anything else, and the evidence you attached")])]
    story += [KeepTogether([r.p("DECISION AND SIGN-OFF", "h2"), r.p("Proposed by the owner:", "small") if filled else Spacer(1, 1),
                            _decision(r, answers), Spacer(1, 6), _signoff(r)])]
    if attest:
        story += _attested(r, attest)
    story += [Spacer(1, 10), r.p(HOW.get(how, ""), "small")]
    return _doc(story, meta, r, "Request for information", f"RFI: {v.get('title') or ''}", font, bold)
