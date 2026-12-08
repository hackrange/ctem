"""Tools > Priority Calculator as a PDF: one assessment with an executive summary, how it was decided, where it sits on
the risk matrix and the remediation targets. Same look as the other reports (api/core/vuln_report_pdf.py)."""
from __future__ import annotations

from reportlab.lib import colors
from reportlab.platypus import Paragraph, Spacer, Table, TableStyle

from api.core.vuln_report_pdf import _callout, _doc, _grid, _kpis, _section
from api.hunt.report_pdf import FRAME_W, INK, _fonts, _Report
from api.scoring import priority_matrix as pm

# the app's severity colors: Act is critical, Track is low
FILL = {"Act": "#ef4444", "Out-of-Cycle": "#f97316", "Scheduled": "#eab308", "Track": "#22c55e"}
TINT = {"Act": "#fde3e3", "Out-of-Cycle": "#feead9", "Scheduled": "#fcf3cf", "Track": "#dcf5e5"}

_EXPLOIT = {"Active": "is being exploited in the wild", "Proof of concept": "has a public proof of concept but no known use in the wild",
            "None": "has no known exploit"}
_EXPOSE = {"External": "is reachable from the internet", "Internal": "is reachable only from inside the network"}


def _target(name: str) -> str:
    t = pm.TARGETS[name]
    return f"review every {t['days']} days" if t["kind"] == "review" else f"remediate within {t['days']} days"


def summary(inputs: dict, a: pm.Assessment, about: str) -> str:
    """The executive summary, in plain words. Every sentence comes from the inputs and the trace, nothing else."""
    final, base = pm.LEVELS[a.final], pm.LEVELS[a.base]
    what = f"This vulnerability ({about})" if about else "This vulnerability"
    out = [f"{what} is rated {final}: {_target(final)}.",
           f"It {_EXPLOIT[inputs['exploitation']]}, the affected asset {_EXPOSE[inputs['exposure']]}, "
           f"and the asset's business criticality is {inputs['criticality'].lower()}."]
    if a.final != a.base:
        why = "attacks can be automated and the impact is total" if a.shift > 0 else "attacks can't be automated and the impact is partial"
        out.append(f"The Priority Matrix starts it at {base}; because {why}, it moves {'up' if a.shift > 0 else 'down'} one level.")
    elif a.limit != "none":
        out.append(f"The Priority Matrix starts it at {base}, and it stays there ({a.limit[0].lower() + a.limit[1:]}).")
    else:
        out.append(f"The Priority Matrix rates it {base}, and the optional refinements don't change that.")
    out.append(f"Done means: {pm.TARGETS[final]['done']}")
    return " ".join(out)


def _matrix(r: _Report, inputs: dict, a: pm.Assessment) -> Table:
    """The heat map: likeliest on top, highest impact on the right, this assessment's cell boxed."""
    impact = list(reversed(pm.CRITICALITY))
    rows = [[r.p("Exploitation", "small"), r.p("Exposure", "small")] + [r.p(c, "small") for c in impact]]
    st = [("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("ALIGN", (2, 1), (-1, -1), "CENTER"), ("TOPPADDING", (0, 0), (-1, -1), 6),
          ("BOTTOMPADDING", (0, 0), (-1, -1), 6), ("LINEBELOW", (0, 0), (-1, 0), 0.6, colors.HexColor("#e3e7ee"))]
    for e in pm.EXPLOITATION:
        for xi, x in enumerate(pm.EXPOSURE):
            row = [r.p(e if xi == 0 else "", "cell"), r.p(x, "cell")]
            for c in impact:
                name = pm.LEVELS[pm.MATRIX[e][x][pm.CRITICALITY.index(c)]]
                hit = (e, x, c) == (inputs["exploitation"], inputs["exposure"], inputs["criticality"])
                label = name + (f" → {pm.LEVELS[a.final]}" if hit and a.final != a.base else "")
                row.append(r.p(label, "cell"))
                ri, ci = len(rows), len(row) - 1
                st.append(("BACKGROUND", (ci, ri), (ci, ri), colors.HexColor(FILL[name] if hit else TINT[name])))
                if hit:
                    st.append(("BOX", (ci, ri), (ci, ri), 2, INK))
            rows.append(row)
        st.append(("SPAN", (0, len(rows) - len(pm.EXPOSURE)), (0, len(rows) - 1)))
    t = Table(rows, colWidths=[FRAME_W * 0.2, FRAME_W * 0.14] + [FRAME_W * 0.22] * 3)
    t.setStyle(TableStyle(st))
    return t


def build(inputs: dict, a: pm.Assessment, about: str, ref_id: str, meta: dict) -> bytes:
    font, bold, mono, uni = _fonts()
    r = _Report(uni, (font, bold, mono))
    sep = " &nbsp;·&nbsp; " if r.uni else " | "
    final, base = pm.LEVELS[a.final], pm.LEVELS[a.base]
    t = pm.TARGETS[final]
    facts = [f"ID: {ref_id}" if ref_id else "", about, f"Assessed {meta['generated']}", f"Prepared by {meta['prepared_by']}", "Confidential"]
    story = [Spacer(1, 0.7 * 72), r.p("VULNERABILITY PRIORITY ASSESSMENT", "small"),
             r.p(f"{final}: {_target(final)}", "title", 200),
             Paragraph(sep.join(r.t(x) for x in facts if x), r.s["meta"]), Spacer(1, 8),
             _kpis(r, [("Priority", final), ("Target", f"{t['days']} days" + (" (review)" if t["kind"] == "review" else "")),
                       ("Starting priority", base), ("Refinement", {1: "+1 level", -1: "-1 level"}.get(a.shift, "None"))])]
    story += [r.p("EXECUTIVE SUMMARY", "h2"), _callout(r, [r.p(summary(inputs, a, about))], meta["accent_color"])]

    labels = (("exploitation", "Exploitation"), ("exposure", "Asset exposure"), ("criticality", "Asset criticality"),
              ("automatable", "Automatable"), ("impact", "Technical impact"))
    rows = [[r.p(x, "small") for x in ("Input", "Value", "What it means")]]
    rows += [[r.p(lab, "cell"), r.p(inputs[k], "cell"), r.p(pm.DEFINITIONS[k].get(inputs[k], ""), "cell")] for k, lab in labels]
    story += _section(r, "INPUTS", _grid(rows, [FRAME_W * 0.2, FRAME_W * 0.18, FRAME_W * 0.62]))

    rows = [[r.p(x, "small") for x in ("Step", "Result")],
            [r.p("1. Starting priority", "cell"), r.p(f"{base}, from the Priority Matrix", "cell")],
            [r.p("2. Refinement", "cell"), r.p(a.modifier, "cell")],
            [r.p("3. Cap or floor", "cell"), r.p("None applied" if a.limit == "none" else a.limit, "cell")],
            [r.p("4. Final priority", "cell"), r.p(f"{final}: {_target(final)}", "cell")]]
    story += _section(r, "HOW THIS WAS DECIDED", _grid(rows, [FRAME_W * 0.28, FRAME_W * 0.72]))

    story += _section(r, "RISK MATRIX", r.p("Starting priority by likelihood (exploitation and exposure, likeliest first) and impact "
                                            "(asset criticality, highest on the right). This assessment is boxed.", "small"),
                      Spacer(1, 4), _matrix(r, inputs, a))

    rows = [[r.p(x, "small") for x in ("Priority", "Target", "Done means")]]
    rows += [[r.p(n + (" (this one)" if n == final else ""), "cell"), r.p(_target(n).capitalize(), "cell"), r.p(pm.TARGETS[n]["done"], "cell")]
             for n in reversed(pm.LEVELS)]
    story += _section(r, "REMEDIATION TARGETS", _grid(rows, [FRAME_W * 0.2, FRAME_W * 0.24, FRAME_W * 0.56]))
    story += [Spacer(1, 10), r.p(
        "How the priority is set: exploitation, asset exposure and asset criticality give the starting priority. Automatable Yes with "
        "Total technical impact raises it one level; Automatable No with Partial impact lowers it one level; any other mix changes "
        "nothing. With no known exploit a result rises no higher than Scheduled, and with a proof of concept no higher than "
        "Out-of-Cycle. Act needs active exploitation on an external asset. A starting priority of Act is never lowered, and active "
        "exploitation never drops below Scheduled. Targets are calendar days; check them against your vulnerability management policy.",
        "small", 1200)]
    return _doc(story, meta, r, "Priority assessment", f"Priority assessment {ref_id}".strip(), font, bold)
