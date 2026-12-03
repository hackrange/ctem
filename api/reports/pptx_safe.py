"""Checks an uploaded PowerPoint template before anything reads it, and describes its slides.

A .pptx is a zip of XML parts. Refused: anything over MAX_BYTES, a zip that expands too far or holds too many parts
(a zip bomb), macros, ActiveX and embedded OLE objects (.pptm, vbaProject.bin, oleObject, activeX), XML with a DOCTYPE
or entities, and links PowerPoint would fetch by itself when the deck opens (an external image, template or object:
a remote or UNC path leaks the viewer's address or Windows credentials). Hyperlinks people click (http, https,
mailto) are kept. python-pptx parses with entities off; the DOCTYPE check refuses them before that.

inspect() lists each slide: its title, the {{variables}} in its text, its charts (the slots a deck fills, in order)
and any {{#list}} repeat sections."""
from __future__ import annotations

import io
import re
import zipfile

MAX_BYTES = 10 * 1024 * 1024        # the reverse proxy's own upload limit
MAX_PARTS = 3000
MAX_EXPANDED = 300 * 1024 * 1024    # all parts together, uncompressed
MAX_RATIO = 200                     # a part may expand at most this much (past 1 MB)
MAX_SLIDES = 60
VAR = re.compile(r"\{\{\s*([#/]?[A-Za-z][A-Za-z0-9_.]{0,60})\s*\}\}")
SLOT_TEXT = {"chart", "block", "chart2", "block2", "chart3", "block3", "chart4", "block4"}
_BAD_PARTS = re.compile(r"(vbaProject|vbaData|oleObject|activeX)[^/]*$|\.(exe|dll|js|vbs|ps1|hta|scr)$"
                        r"|^(?!ppt/printerSettings/printerSettings\d+\.bin$).*\.bin$", re.I)   # printer settings: a plain blob
_BAD_TYPES = ("macroEnabled", "vnd.ms-office.vbaProject", "vnd.ms-office.activeX", "oleObject", "vnd.ms-office.vbaData")
_PRESENTATION = "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"
_TEMPLATE = "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml"
_HYPERLINK = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink"
_REL = re.compile(rb"<Relationship\b[^>]*>", re.S)
_ATTR = re.compile(rb'(\w+)\s*=\s*"([^"]*)"')


class TemplateError(ValueError):
    """A template CTEM refuses; the message is safe to show (it never echoes the file's content)."""


def check(data: bytes) -> None:
    """Raises TemplateError unless data is a plain PowerPoint presentation within the limits."""
    if not data:
        raise TemplateError("The file is empty.")
    if len(data) > MAX_BYTES:
        raise TemplateError("The file is over 10 MB.")
    if not data.startswith(b"PK\x03\x04"):
        raise TemplateError("That isn't a PowerPoint (.pptx) file.")
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        infos = z.infolist()
    except (zipfile.BadZipFile, ValueError, OSError):
        raise TemplateError("That isn't a PowerPoint (.pptx) file.") from None
    if len(infos) > MAX_PARTS:
        raise TemplateError("The file has too many parts.")
    total = 0
    names = set()
    for i in infos:
        total += i.file_size
        if total > MAX_EXPANDED or (i.file_size > 1024 * 1024 and i.file_size > MAX_RATIO * max(i.compress_size, 1)):
            raise TemplateError("The file expands too far to be a slide template.")
        if i.flag_bits & 0x1:
            raise TemplateError("Encrypted files can't be used; save it without a password.")
        if _BAD_PARTS.search(i.filename):
            raise TemplateError("The file holds macros, ActiveX controls or embedded objects; save it as a plain .pptx without them.")
        names.add(i.filename)
    if "[Content_Types].xml" not in names or "ppt/presentation.xml" not in names:
        raise TemplateError("That isn't a PowerPoint (.pptx) file.")
    try:
        types = z.read("[Content_Types].xml")
    except (zipfile.BadZipFile, KeyError, OSError, RuntimeError):
        raise TemplateError("That isn't a PowerPoint (.pptx) file.") from None
    if any(t.encode() in types for t in _BAD_TYPES):
        raise TemplateError("The file holds macros, ActiveX controls or embedded objects; save it as a plain .pptx without them.")
    if _PRESENTATION.encode() not in types and _TEMPLATE.encode() not in types:
        raise TemplateError("That isn't a PowerPoint (.pptx) file.")
    for i in infos:
        if not i.filename.endswith((".xml", ".rels")):
            continue
        try:
            body = z.read(i)
        except (zipfile.BadZipFile, OSError, RuntimeError):
            raise TemplateError("Part of the file is damaged.") from None
        if b"<!DOCTYPE" in body or b"<!ENTITY" in body:
            raise TemplateError("The file holds XML declarations PowerPoint doesn't write; save it again from PowerPoint.")
        if i.filename.endswith(".rels"):
            _check_rels(body)


def _check_rels(body: bytes) -> None:
    for rel in _REL.findall(body):
        a = {k.decode(): v.decode("utf-8", "replace") for k, v in _ATTR.findall(rel)}
        if a.get("TargetMode", "").lower() != "external":
            continue
        target = a.get("Target", "").strip().lower()
        if a.get("Type") == _HYPERLINK and target.startswith(("http://", "https://", "mailto:")):
            continue   # a link someone clicks; PowerPoint never fetches it by itself
        raise TemplateError("The file links to outside images, objects or templates that PowerPoint would fetch when it "
                            "opens; embed them instead (or remove the links) and upload it again.")


def _text_of(shape) -> list[str]:
    out = []
    if getattr(shape, "has_text_frame", False) and shape.has_text_frame:
        out += ["".join(r.text for r in p.runs) for p in shape.text_frame.paragraphs]
    if getattr(shape, "has_table", False) and shape.has_table:
        for row in shape.table.rows:
            for cell in row.cells:
                out += ["".join(r.text for r in p.runs) for p in cell.text_frame.paragraphs]
    if shape.shape_type == 6:   # a group
        for s in shape.shapes:
            out += _text_of(s)
    return out


def slots(slide) -> list[dict]:
    """The places a deck can put a chart, table or number on this slide, in order: its charts (kept styled when
    the deck uses the template's chart) and text boxes holding only {{chart}} or {{block}}."""
    from pptx.oxml.ns import qn
    out = []
    for pos, el in enumerate(slide.shapes._spTree.iterchildren()):
        tag = el.tag.rsplit("}", 1)[-1]
        if tag == "graphicFrame" and el.find(".//" + qn("c:chart")) is not None:
            out.append({"kind": "chart", "el": el, "pos": pos})
        elif tag == "AlternateContent" and b"chartex" in _tostring(el):
            out.append({"kind": "chartex", "el": el, "pos": pos})
        elif tag == "sp":
            txt = "".join(t.text or "" for t in el.iter(qn("a:t"))).strip()
            m = VAR.fullmatch(txt)
            if m and m.group(1).lower() in SLOT_TEXT:
                out.append({"kind": "marker", "el": el, "pos": pos})
    return out


def _tostring(el) -> bytes:
    from lxml import etree
    return etree.tostring(el)


def _chart_type(slide, el) -> str:
    from pptx.oxml.ns import qn
    c = el.find(".//" + qn("c:chart"))
    try:
        part = slide.part.related_part(c.get(qn("r:id")))
        plot = part._element.find(qn("c:chart")).find(qn("c:plotArea"))
        kinds = [x.tag.rsplit("}", 1)[-1] for x in plot if x.tag.endswith("Chart")]
        sers = len(plot.findall(".//" + qn("c:ser")))
        return f"{kinds[0] if kinds else 'chart'} ({sers} series)"
    except (KeyError, AttributeError, IndexError):
        return "chart"


def inspect(data: bytes) -> list[dict]:
    """Per slide: index, title, variables, slots ([{kind, type}]) and repeat sections. Call check() first."""
    from pptx import Presentation
    try:
        prs = Presentation(io.BytesIO(data))
    except Exception:   # noqa: BLE001 - a broken file: one message, never the parser's
        raise TemplateError("PowerPoint couldn't be read from that file; open and save it again in PowerPoint.") from None
    if len(prs.slides) > MAX_SLIDES:
        raise TemplateError(f"A template has at most {MAX_SLIDES} slides.")
    if len(prs.slides) < 3:
        raise TemplateError("A template needs at least three slides: a first page, a content page and a final page.")
    out = []
    for i, s in enumerate(prs.slides):
        texts = [t for sh in s.shapes for t in _text_of(sh)]
        title = ""
        if s.shapes.title is not None and s.shapes.title.has_text_frame:
            title = " ".join(s.shapes.title.text_frame.text.split())
        found = sorted({m.group(1) for t in texts for m in VAR.finditer(t)})
        sl = [{"kind": x["kind"], "type": _chart_type(s, x["el"]) if x["kind"] == "chart"
               else ("Office 2016 chart (drawn anew)" if x["kind"] == "chartex" else "{{chart}} box")} for x in slots(s)]
        out.append({"index": i, "title": title[:200] or f"Slide {i + 1}", "variables": [v for v in found if v[0] not in "#/"][:60],
                    "repeats": sorted({v[1:] for v in found if v[0] == "#"})[:10], "slots": sl,
                    "layout": (s.slide_layout.name or "")[:80]})
    return out


def default_layout(slides: list[dict]) -> dict:
    """First slide, last slide, and everything between as content designs."""
    n = len(slides)
    return {"first": 0, "final": n - 1, "content": list(range(1, n - 1))}
