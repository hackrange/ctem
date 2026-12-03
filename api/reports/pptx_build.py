"""Builds a deck from a checked template (api/reports/pptx_safe.py): the first page, each content slide cloned from
its content design, then the final page; the template's own slides are then removed.

Text: {{name}} is replaced wherever it appears (a value with line breaks becomes one paragraph per line, each
formatted like the one it replaced); a paragraph holding only {{#list}} starts a section repeated for each item of
that list, up to the paragraph holding {{/list}}, each item's {{list.x}} filled in. Unknown names are left as they
are so a typo shows. Values are plain text: python-pptx escapes them, control characters are dropped and a
replaced value is never read for variables again.

Slots (pptx_safe.slots): blocks fill a slide's slots in order. A chart slot keeps the template chart's look (3D,
colors, labels, fonts) with new data in it; a {{chart}} box or a chart of another type is drawn anew in the slot's
place. Category names written into a chart's embedded workbook are formula-safe."""
from __future__ import annotations

import io
import re

from lxml import etree

from api.reports.pptx_safe import VAR, slots

A = "http://schemas.openxmlformats.org/drawingml/2006/main"
P = "http://schemas.openxmlformats.org/presentationml/2006/main"
R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
C = "http://schemas.openxmlformats.org/drawingml/2006/chart"
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_D3 = {"bar3DChart": "barChart", "line3DChart": "lineChart", "area3DChart": "areaChart", "pie3DChart": "pieChart"}
CHARTS = ("template", "column", "column3d", "stacked", "bar", "line", "area", "pie", "doughnut")
EMPTY = "None in this period."


def plain(v) -> str:
    """Text safe to put in a slide: no control characters (line breaks and tabs kept)."""
    return _CTRL.sub("", "" if v is None else str(v))


def cell(v) -> str:
    """A label as it goes into a chart's embedded workbook: never read as a formula (CWE-1236)."""
    s = plain(v).replace("\n", " ")
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


# ---------------------------------------------------------------- text

def _ptext(p) -> str:
    return "".join(t.text or "" for t in p.iter(f"{{{A}}}t"))


def _set_ptext(p, text: str) -> None:
    runs = p.findall(f"{{{A}}}r")
    if not runs:
        return
    runs[0].find(f"{{{A}}}t").text = text
    for r in runs[1:]:
        p.remove(r)
    for br in p.findall(f"{{{A}}}br"):
        p.remove(br)


def _sub(text: str, vals: dict) -> str:
    def one(m):
        k = m.group(1)
        return plain(vals[k]) if k in vals else m.group(0)
    return VAR.sub(one, text)


def _fill_body(body, vals: dict, lists: dict) -> None:
    """One text body (a shape's or a table cell's): repeat sections first, then variables."""
    paras = body.findall(f"{{{A}}}p")
    done = set()   # paragraphs a list made: already filled, and their values are never read for variables again
    i = 0
    while i < len(paras):
        m = VAR.fullmatch(_ptext(paras[i]).strip())
        if m and m.group(1).startswith("#"):
            name = m.group(1)[1:]
            end = next((j for j in range(i + 1, len(paras)) if _ptext(paras[j]).strip() in (f"{{{{/{name}}}}}",)), None)
            if end is None:
                i += 1
                continue
            tmpl = paras[i + 1:end]
            anchor = paras[i]
            items = lists.get(name) or []
            made = []
            for item in items:
                iv = {**vals, **{f"{name}.{k}": v for k, v in item.items()}}
                for t in tmpl:
                    c = _clone(t)
                    _fill_para(c, iv)
                    made.append(c)
                    done.add(c)
            if not items and tmpl:
                c = _clone(tmpl[0])
                _set_ptext(c, EMPTY)
                made.append(c)
                done.add(c)
            for c in made:
                anchor.addprevious(c)
            for p in paras[i:end + 1]:
                body.remove(p)
            paras = body.findall(f"{{{A}}}p")
            i += len(made)
            continue
        i += 1
    for p in body.findall(f"{{{A}}}p"):
        if p not in done:
            _fill_para(p, vals)


def _fill_para(p, vals: dict) -> None:
    """Variables in a paragraph. One that sits inside a single run is replaced there, so the run's own formatting
    stays (a bold label, then a plain value); one split across runs, or a value with line breaks, makes the
    paragraph one run in its first run's formatting."""
    text = _ptext(p)
    if "{{" not in text:
        return
    runs = [r.find(f"{{{A}}}t") for r in p.findall(f"{{{A}}}r")]
    runs = [t for t in runs if t is not None]
    inside = sum(len(VAR.findall(t.text or "")) for t in runs)
    if inside == len(VAR.findall(text)):
        news = [_sub(t.text or "", vals) for t in runs]
        if not any("\n" in x for x in news):
            for t, x in zip(runs, news):
                t.text = x
            return
    new = _sub(text, vals)
    lines = new.split("\n")
    _set_ptext(p, lines[0])
    for line in reversed(lines[1:]):
        c = _clone(p)
        _set_ptext(c, line)
        p.addnext(c)


def _clone(el):
    from pptx.oxml import parse_xml
    return parse_xml(etree.tostring(el))


def fill(root, vals: dict, lists: dict) -> None:
    for body in list(root.iter(f"{{{P}}}txBody", f"{{{A}}}txBody")):
        _fill_body(body, vals, lists)


# ---------------------------------------------------------------- slides

def _rect(el) -> tuple[int, int, int, int] | None:
    x = el.find(f".//{{{A}}}off")
    e = el.find(f".//{{{A}}}ext[@cx]")
    if x is None or e is None:
        return None
    return int(x.get("x")), int(x.get("y")), int(e.get("cx")), int(e.get("cy"))


def _is_title(el) -> bool:
    ph = el.find(f".//{{{P}}}nvPr/{{{P}}}ph")
    return ph is not None and ph.get("type") in ("title", "ctrTitle")


def clone(prs, src, out: dict, vals: dict):
    """A copy of slide src at the end of prs, its slots filled with out["blocks"]."""
    from pptx.opc.constants import RELATIONSHIP_TYPE as RT
    new = prs.slides.add_slide(src.slide_layout)
    tree = new.shapes._spTree
    for el in list(tree)[2:]:
        tree.remove(el)
    bg = src._element.cSld.bg
    if bg is not None:
        new._element.cSld.insert(0, _clone(bg))
    rmap = {}
    skip = (RT.SLIDE_LAYOUT, RT.NOTES_SLIDE, RT.CHART, RT.SLIDE)
    for rid, rel in src.part.rels.items():
        if rel.reltype in skip or rel.reltype.endswith("/chartEx") or "chartEx" in rel.reltype:
            continue
        rmap[rid] = (new.part.relate_to(rel.target_ref, rel.reltype, is_external=True) if rel.is_external
                     else new.part.relate_to(rel.target_part, rel.reltype))
    found = {s["pos"]: s for s in slots(src)}
    blocks = list(out.get("blocks") or [])
    title = out.get("title")
    for pos, el in enumerate(list(src.shapes._spTree)):
        if el.tag in (f"{{{P}}}nvGrpSpPr", f"{{{P}}}grpSpPr", f"{{{P}}}extLst"):
            continue
        slot = found.get(pos)
        if slot is not None:
            block = blocks.pop(0) if blocks else None
            if block is not None:
                _put(new, src, slot, block)
            continue
        c = _clone(el)
        _remap(c, rmap)
        if title and _is_title(c) and "{{" not in "".join(t.text or "" for t in c.iter(f"{{{A}}}t")):
            body = c.find(f"{{{P}}}txBody")
            if body is not None and body.find(f"{{{A}}}p") is not None:
                ps = body.findall(f"{{{A}}}p")
                for p in ps[1:]:
                    body.remove(p)
                if ps[0].find(f"{{{A}}}r") is not None:
                    _set_ptext(ps[0], plain(title))
        tree.append(c)
    fill(tree, vals, out.get("lists") or {})
    if out.get("notes"):
        new.notes_slide.notes_text_frame.text = plain(out["notes"])
    return new


def _remap(el, rmap: dict) -> None:
    for node in list(el.iter()):
        for k, v in list(node.attrib.items()):
            if not k.startswith(f"{{{R}}}"):
                continue
            if v in rmap:
                node.set(k, rmap[v])
            elif node.tag in (f"{{{A}}}hlinkClick", f"{{{A}}}hlinkHover"):
                node.getparent().remove(node)   # a jump to a template slide that won't be in the deck
                break


def drop_originals(prs, count: int) -> None:
    ids = prs.slides._sldIdLst
    for sid in list(ids)[:count]:
        prs.part.drop_rel(sid.rId)
        ids.remove(sid)


def render(template: bytes, layout: dict, out: list[dict], vals: dict) -> bytes:
    """out: [{"src": template slide index, "title", "texts", "notes", "blocks", "lists"}] in deck order."""
    from pptx import Presentation
    prs = Presentation(io.BytesIO(template))
    originals = list(prs.slides)
    n = len(originals)
    for number, o in enumerate(out, start=1):
        sv = {**vals, "slide.title": o.get("title") or "", "slide.number": str(number)}
        for i, t in enumerate((o.get("texts") or [])[:4]):
            sv["text" if i == 0 else f"text{i + 1}"] = _sub(plain(t), vals)
        clone(prs, originals[o["src"]], o, sv)
    drop_originals(prs, n)
    buf = io.BytesIO()
    prs.save(buf)
    return buf.getvalue()


# ---------------------------------------------------------------- slot contents

def _put(slide, src, slot: dict, block: dict) -> None:
    rect = _rect(slot["el"])
    if rect is None:
        return
    kind = block.get("kind")
    if kind == "chart" and block.get("categories"):
        if slot["kind"] == "chart" and block.get("chart", "template") == "template":
            _styled_chart(slide, src, slot["el"], rect, block)
        else:
            _new_chart(slide, rect, block)
    elif kind == "table" and block.get("rows"):
        _table(slide, rect, block)
    elif kind == "value":
        _value(slide, rect, block)
    else:
        _note(slide, rect, block.get("text") or "No data in this period.")


def _chart_data(block: dict):
    from pptx.chart.data import CategoryChartData
    cd = CategoryChartData(number_format=block.get("number_format") or "#,##0")
    cats = block["categories"]
    if cats and isinstance(cats[0], (list, tuple)):
        for top, subs in cats:
            c = cd.add_category(cell(top))
            for s in subs:
                c.add_sub_category(cell(s))
    else:
        cd.categories = [cell(c) for c in cats]
    for s in block["series"]:
        cd.add_series(cell(s["name"]), [None if v is None else float(v) for v in s["values"]])
    return cd


def _swap3d(raw: str, back: bool = False) -> str:
    for a, b in _D3.items():
        x, y = (b, a) if back else (a, b)
        raw = raw.replace(f"<c:{x}>", f"<c:{y}>").replace(f"</c:{x}>", f"</c:{y}>").replace(f"<c:{x} ", f"<c:{y} ")
    return raw


def _styled_chart(slide, src, frame_el, rect, block) -> None:
    """The template's chart, its look kept, with this block's data (and its workbook) in it."""
    from pptx.chart.xmlwriter import _CategorySeriesXmlRewriter
    from pptx.enum.chart import XL_CHART_TYPE
    from pptx.oxml import parse_xml
    from pptx.oxml.ns import qn
    rid = frame_el.find(".//" + qn("c:chart")).get(qn("r:id"))
    try:
        tmpl = src.part.related_part(rid)._element
    except KeyError:
        return _new_chart(slide, rect, block)
    if tmpl.find(f".//{{{C}}}scatterChart") is not None or tmpl.find(f".//{{{C}}}bubbleChart") is not None:
        return _new_chart(slide, rect, block)
    cd = _chart_data(block)
    frame = slide.shapes.add_chart(XL_CHART_TYPE.COLUMN_CLUSTERED, *rect, cd)
    part = frame.chart_part
    xlsx_rid = part._element.find(qn("c:externalData")).get(qn("r:id"))
    el = parse_xml(_swap3d(etree.tostring(tmpl).decode()).encode())
    for tag in ("c:userShapes",):   # drawings laid over the old data (hand-placed labels) can't follow new data
        for x in el.findall(qn(tag)):
            el.remove(x)
    _forget_sample(el)
    ext = el.find(qn("c:externalData"))
    if ext is None:
        ext = el._add_externalData()
    ext.set(qn("r:id"), xlsx_rid)
    _CategorySeriesXmlRewriter(cd).replace_series_data(el)
    el = parse_xml(_swap3d(etree.tostring(el).decode(), back=True).encode())
    part._element = el
    part.chart_workbook.update_from_xlsx_blob(cd.xlsx_blob)
    _colors(frame.chart, block, keep=True)
    if block.get("title"):
        frame.chart.has_title = True
        frame.chart.chart_title.text_frame.text = plain(block["title"])


def _forget_sample(el) -> None:
    """What a template chart set for its own sample numbers, which new data would inherit at the wrong places:
    one bar's color (c:dPt), one label moved by hand (c:dLbl), and fixed axis bounds and steps (a 0-200 axis
    flattens real counts). Series colors, label styles and the rest of the look stay."""
    for tag in ("dPt", "dLbl"):
        for x in list(el.iter(f"{{{C}}}{tag}")):
            x.getparent().remove(x)
    for ax in el.iter(f"{{{C}}}valAx"):
        for tag in ("max", "min"):
            for x in ax.findall(f"{{{C}}}scaling/{{{C}}}{tag}"):
                x.getparent().remove(x)
        for tag in ("majorUnit", "minorUnit"):
            for x in ax.findall(f"{{{C}}}{tag}"):
                ax.remove(x)


def to_3d(part) -> None:
    """A clustered column chart as 3D columns (python-pptx writes no 3D charts): bar3DChart, which has no overlap,
    and a gentle 3D view."""
    from pptx.oxml import parse_xml
    raw = etree.tostring(part._element).decode()
    raw = re.sub(r"<c:overlap [^>]*/>", "", raw)
    raw = _swap3d(raw, back=True)
    el = parse_xml(raw.encode())
    chart = el.find(f"{{{C}}}chart")
    if chart.find(f"{{{C}}}view3D") is None:
        view = parse_xml(f'<c:view3D xmlns:c="{C}"><c:rotX val="15"/><c:rotY val="20"/><c:rAngAx val="1"/></c:view3D>')
        chart.find(f"{{{C}}}plotArea").addprevious(view)
    part._element = el


_TYPES = {"column": "COLUMN_CLUSTERED", "column3d": "COLUMN_CLUSTERED", "stacked": "COLUMN_STACKED",
          "bar": "BAR_CLUSTERED", "line": "LINE_MARKERS", "area": "AREA", "pie": "PIE", "doughnut": "DOUGHNUT",
          "template": "COLUMN_CLUSTERED"}


def _new_chart(slide, rect, block) -> None:
    from pptx.enum.chart import XL_CHART_TYPE, XL_LEGEND_POSITION
    from pptx.util import Pt
    kind = block.get("chart") if block.get("chart") in _TYPES else "column"
    round_ = kind in ("pie", "doughnut")
    cats = block["categories"]
    if round_ and cats and isinstance(cats[0], (list, tuple)):   # a pie has one level: "period / group"
        cats = [f"{top} / {sub}" for top, subs in cats for sub in subs]
    if round_:   # and one series: the first
        block = {**block, "series": block["series"][:1], "categories": cats}
    frame = slide.shapes.add_chart(getattr(XL_CHART_TYPE, _TYPES[kind]), *rect, _chart_data(block))
    if kind == "column3d":
        to_3d(frame.chart_part)
    chart = frame.chart
    chart.font.size = Pt(11)
    chart.has_legend = round_ or len(block["series"]) > 1
    if chart.has_legend:
        chart.legend.position = XL_LEGEND_POSITION.BOTTOM if not round_ else XL_LEGEND_POSITION.RIGHT
        chart.legend.include_in_layout = False
    if block.get("labels", True):
        plot = chart.plots[0]
        plot.has_data_labels = True
        plot.data_labels.font.size = Pt(10)
        plot.data_labels.number_format = block.get("number_format") or "#,##0"
        plot.data_labels.number_format_is_linked = False
        if round_:
            plot.data_labels.show_percentage = False
    if block.get("title"):
        chart.has_title = True
        chart.chart_title.text_frame.text = plain(block["title"])
        chart.chart_title.text_frame.paragraphs[0].runs[0].font.size = Pt(14)
    else:   # no automatic title (a one-series chart would show the series' name)
        chart.has_title = False
    _colors(chart, block, keep=False)


def _rgb(hex_: str):
    from pptx.dml.color import RGBColor
    return RGBColor.from_string(hex_.lstrip("#").upper())


def _colors(chart, block, keep: bool) -> None:
    """Series colors the deck set (a template chart keeps its own otherwise); for one-series pies and doughnuts,
    a color per slice. Written into the chart XML, so 3D charts (which python-pptx can't read) get them too."""
    from pptx.oxml import parse_xml
    sers = chart._chartSpace.findall(f".//{{{C}}}ser")
    line = chart._chartSpace.find(f".//{{{C}}}lineChart") is not None
    for ser, spec in zip(sers, block["series"]):
        col = (spec.get("color") or "").lstrip("#")
        if not re.fullmatch(r"[0-9A-Fa-f]{6}", col):
            continue
        _fill(ser, col, line, parse_xml)
    pc = block.get("point_colors")
    if pc and sers and not keep and not line:
        ser = sers[0]
        for i, col in enumerate(pc[:len(block["categories"])]):
            col = (col or "").lstrip("#")
            if not re.fullmatch(r"[0-9A-Fa-f]{6}", col):
                continue
            dpt = parse_xml(f'<c:dPt xmlns:c="{C}" xmlns:a="{A}"><c:idx val="{i}"/><c:bubble3D val="0"/>'
                            f'<c:spPr><a:solidFill><a:srgbClr val="{col.upper()}"/></a:solidFill></c:spPr></c:dPt>')
            anchor = next((x for x in (ser.find(f"{{{C}}}{t}") for t in ("dLbls", "cat", "val")) if x is not None), None)
            if anchor is not None:
                anchor.addprevious(dpt)


def _fill(ser, col: str, line: bool, parse_xml) -> None:
    sp = ser.find(f"{{{C}}}spPr")
    if sp is None:
        sp = parse_xml(f'<c:spPr xmlns:c="{C}" xmlns:a="{A}"/>')
        after = ser.find(f"{{{C}}}tx")
        (after.addnext(sp) if after is not None else ser.insert(2, sp))
    if line:
        ln = sp.find(f"{{{A}}}ln")
        if ln is None:
            ln = parse_xml(f'<a:ln xmlns:a="{A}" w="28575"/>')
            sp.append(ln)
        for x in list(ln):
            if x.tag.endswith("Fill"):
                ln.remove(x)
        ln.insert(0, parse_xml(f'<a:solidFill xmlns:a="{A}"><a:srgbClr val="{col.upper()}"/></a:solidFill>'))
        return
    for x in list(sp):
        if x.tag.endswith(("solidFill", "gradFill", "pattFill", "noFill", "blipFill")):
            sp.remove(x)
    fill_el = parse_xml(f'<a:solidFill xmlns:a="{A}"><a:srgbClr val="{col.upper()}"/></a:solidFill>')
    xf = next((x for x in (sp.find(f"{{{A}}}{t}") for t in ("prstGeom", "custGeom", "xfrm")) if x is not None), None)
    (xf.addnext(fill_el) if xf is not None else sp.insert(0, fill_el))


def _table(slide, rect, block) -> None:
    from pptx.util import Pt
    cols, rows = block["columns"], block["rows"][:15]
    shape = slide.shapes.add_table(len(rows) + 1, len(cols), *rect)
    t = shape.table
    for j, c in enumerate(cols):
        t.cell(0, j).text = plain(c)
    for i, r in enumerate(rows, start=1):
        for j, v in enumerate(r[:len(cols)]):
            t.cell(i, j).text = plain(f"{v:,}" if isinstance(v, int) else v)
    for row in t.rows:
        for c in row.cells:
            for p in c.text_frame.paragraphs:
                for r in p.runs:
                    r.font.size = Pt(12)


def _value(slide, rect, block) -> None:
    from pptx.enum.text import PP_ALIGN
    from pptx.util import Pt
    tf = slide.shapes.add_textbox(*rect).text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = plain(block.get("value"))
    r.font.size, r.font.bold = Pt(54), True
    if block.get("label"):
        q = tf.add_paragraph()
        q.alignment = PP_ALIGN.CENTER
        r = q.add_run()
        r.text = plain(block["label"])
        r.font.size = Pt(18)


def _note(slide, rect, text: str) -> None:
    from pptx.enum.text import PP_ALIGN
    from pptx.util import Pt
    tf = slide.shapes.add_textbox(*rect).text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = plain(text)
    r.font.size = Pt(20)
