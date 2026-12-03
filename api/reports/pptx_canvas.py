"""What the template designer draws: each slide of a template as positioned boxes (the master's and layout's own
shapes, then the slide's), with fills, text (size, weight, color, alignment from the run, the shape, the layout and
the master, in that order) and pictures, and the slots a deck fills. Positions are fractions of the slide.

Pictures are offered by key (media()) and only as PNG, JPEG or GIF: an SVG picture is drawn from the PNG copy
PowerPoint keeps with it, so nothing active is ever served."""
from __future__ import annotations

import hashlib
import io
import re

from api.reports.pptx_build import A, P, R
from api.reports.pptx_safe import slots

IMAGE_TYPES = {"image/png": "image/png", "image/jpeg": "image/jpeg", "image/jpg": "image/jpeg", "image/gif": "image/gif"}
MAX_ITEMS = 200
_NAMES = {"tx1": "dk1", "bg1": "lt1", "tx2": "dk2", "bg2": "lt2"}


def _q(ns, tag):
    return f"{{{ns}}}{tag}"


class _Theme:
    def __init__(self, master):
        from pptx.opc.constants import RELATIONSHIP_TYPE as RT
        self.colors = {}
        try:
            theme = master.part.part_related_by(RT.THEME)
            from lxml import etree
            root = etree.fromstring(theme.blob, etree.XMLParser(resolve_entities=False, no_network=True))
            for el in root.find(f".//{_q(A, 'clrScheme')}"):
                c = el.find(_q(A, "srgbClr"))
                s = el.find(_q(A, "sysClr"))
                v = c.get("val") if c is not None else (s.get("lastClr") if s is not None else None)
                if v:
                    self.colors[el.tag.rsplit("}", 1)[-1]] = v.upper()
        except (KeyError, AttributeError, TypeError, ValueError):
            pass

    def color(self, holder) -> str | None:
        """The color in a fill or run element (srgbClr, or schemeClr through the theme, lightened or darkened)."""
        if holder is None:
            return None
        c = holder.find(_q(A, "srgbClr"))
        val = c.get("val") if c is not None else None
        if c is None:
            c = holder.find(_q(A, "schemeClr"))
            if c is None:
                return None
            val = self.colors.get(_NAMES.get(c.get("val"), c.get("val")))
        if not val or not re.fullmatch(r"[0-9A-Fa-f]{6}", val):
            return None
        rgb = [int(val[i:i + 2], 16) for i in (0, 2, 4)]
        mod = c.find(_q(A, "lumMod"))
        off = c.find(_q(A, "lumOff"))
        if mod is not None or off is not None:
            m = int(mod.get("val")) / 100000 if mod is not None else 1
            o = int(off.get("val")) / 100000 if off is not None else 0
            rgb = [min(255, max(0, round(v * m + 255 * o))) for v in rgb]
        return "#" + "".join(f"{v:02X}" for v in rgb)


def _styles(master) -> dict:
    """The master's default text per kind and level: {kind: {lvl: (size pt, bold, color holder)}}."""
    out = {}
    tx = master._element.find(_q(P, "txStyles"))
    for kind, tag in (("title", "titleStyle"), ("body", "bodyStyle"), ("other", "otherStyle")):
        lv = {}
        st = tx.find(_q(P, tag)) if tx is not None else None
        for i in range(1, 4):
            p = st.find(_q(A, f"lvl{i}pPr")) if st is not None else None
            d = p.find(_q(A, "defRPr")) if p is not None else None
            lv[i - 1] = (int(d.get("sz")) / 100 if d is not None and d.get("sz") else None,
                         d is not None and d.get("b") == "1", d.find(_q(A, "solidFill")) if d is not None else None)
        out[kind] = lv
    return out


def _lst(el, lvl: int):
    """A shape's own list style for a level: (size, bold, fill) or Nones."""
    ls = el.find(f".//{_q(A, 'lstStyle')}")
    p = ls.find(_q(A, f"lvl{lvl + 1}pPr")) if ls is not None else None
    d = p.find(_q(A, "defRPr")) if p is not None else None
    if d is None:
        return None, None, None
    return (int(d.get("sz")) / 100 if d.get("sz") else None, (d.get("b") == "1") if d.get("b") else None, d.find(_q(A, "solidFill")))


class _Walker:
    def __init__(self, prs, theme, styles, media):
        self.w, self.h = prs.slide_width, prs.slide_height
        self.theme, self.styles, self.media = theme, styles, media

    def frac(self, x, y, cx, cy) -> dict:
        return {"x": round(x / self.w, 4), "y": round(y / self.h, 4), "w": round(cx / self.w, 4), "h": round(cy / self.h, 4)}

    def image(self, part, rid) -> str | None:
        try:
            img = part.related_part(rid)
        except KeyError:
            return None
        ct = IMAGE_TYPES.get(img.content_type)
        if ct is None:
            return None
        key = hashlib.sha256(str(img.partname).encode()).hexdigest()[:16]
        self.media[key] = (img.blob, ct)
        return key

    def chart_info(self, part, el) -> dict:
        """A template chart's type and series colors, so the designer's preview looks like it."""
        C = "http://schemas.openxmlformats.org/drawingml/2006/chart"
        try:
            c = el.find(f".//{{{C}}}chart")
            root = part.related_part(c.get(_q(R, "id")))._element
            plot = root.find(f".//{{{C}}}plotArea")
            kinds = [x.tag.rsplit("}", 1)[-1] for x in plot if x.tag.endswith("Chart")]
            cols = []
            for ser in plot.iter(f"{{{C}}}ser"):
                sp = ser.find(f"{{{C}}}spPr")
                cols.append(self.theme.color(sp.find(_q(A, "solidFill"))) if sp is not None else None)
            bar = plot.find(f".//{{{C}}}barDir")
            grouping = plot.find(f".//{{{C}}}grouping")
            return {"chart": kinds[0] if kinds else "", "colors": cols[:12], "horizontal": bar is not None and bar.get("val") == "bar",
                    "stacked": grouping is not None and grouping.get("val") in ("stacked", "percentStacked")}
        except (KeyError, AttributeError, TypeError, ValueError):
            return {}

    def paras(self, el, kind: str, inherit) -> list[dict]:
        body = el.find(_q(P, "txBody"))
        if body is None:
            return []
        out = []
        for p in body.findall(_q(A, "p"))[:40]:
            ppr = p.find(_q(A, "pPr"))
            lvl = int(ppr.get("lvl", 0)) if ppr is not None else 0
            text = ""
            size = bold = col = None
            for r in p:
                tag = r.tag.rsplit("}", 1)[-1]
                if tag in ("r", "fld"):
                    t = r.find(_q(A, "t"))
                    text += ("#" if tag == "fld" and (r.get("type") or "").startswith("slidenum") else (t.text or "") if t is not None else "")
                    rp = r.find(_q(A, "rPr"))
                    if rp is not None and size is None:
                        size = int(rp.get("sz")) / 100 if rp.get("sz") else None
                        bold = rp.get("b") == "1" if rp.get("b") else None
                        col = self.theme.color(rp.find(_q(A, "solidFill")))
                elif tag == "br":
                    text += "\n"
            own = _lst(el, lvl)
            lay = inherit(lvl) if inherit else (None, None, None)
            base = self.styles.get(kind, {}).get(min(lvl, 2), (None, False, None))
            size = size or own[0] or lay[0] or base[0] or 18
            bold = bold if bold is not None else own[1] if own[1] is not None else lay[1] if lay[1] is not None else base[1]
            col = col or self.theme.color(own[2]) or self.theme.color(lay[2]) or self.theme.color(base[2]) or "#222222"
            algn = ppr.get("algn", "l") if ppr is not None else "l"
            out.append({"text": text[:500], "size": size, "bold": bool(bold), "color": col, "align": algn, "level": lvl})
        return out

    def shapes(self, part, tree, skip_ph: bool, slot_pos: dict, layout_ph) -> list[dict]:
        items = []
        for pos, el in enumerate(tree):
            tag = el.tag.rsplit("}", 1)[-1]
            if pos in slot_pos:
                r = self.rect(el)
                if r:
                    items.append({"t": "slot", "slot": slot_pos[pos]["n"], "kind": slot_pos[pos]["kind"], **r,
                                  **(self.chart_info(part, el) if slot_pos[pos]["kind"] == "chart" else {})})
                continue
            if tag not in ("sp", "pic", "grpSp", "graphicFrame", "cxnSp"):
                continue
            ph = el.find(f".//{_q(P, 'nvPr')}/{_q(P, 'ph')}")
            if ph is not None and skip_ph:
                continue
            items += self.one(part, el, tag, ph, layout_ph)
            if len(items) > MAX_ITEMS:
                break
        return items

    def rect(self, el, ph=None, layout_ph=None) -> dict | None:
        off = el.find(f".//{_q(A, 'off')}")
        ext = el.find(f".//{_q(A, 'ext')}[@cx]")
        if (off is None or ext is None) and ph is not None and layout_ph:
            src = layout_ph(ph)
            if src is not None:
                return self.rect(src)
        if off is None or ext is None:
            return None
        return self.frac(int(off.get("x")), int(off.get("y")), int(ext.get("cx")), int(ext.get("cy")))

    def one(self, part, el, tag, ph, layout_ph) -> list[dict]:
        if tag == "grpSp":
            out = []
            for c in el:
                t = c.tag.rsplit("}", 1)[-1]
                if t in ("sp", "pic", "grpSp", "cxnSp"):
                    out += self.one(part, c, t, None, None)
            return out   # child offsets taken as placed (groups are rarely scaled in templates)
        r = self.rect(el, ph, layout_ph)
        if r is None:
            return []
        if tag == "graphicFrame":
            return [{"t": "table" if el.find(f".//{_q(A, 'tbl')}") is not None else "frame", **r}]
        if tag == "pic":
            blip = el.find(f".//{_q(A, 'blip')}")
            key = self.image(part, blip.get(_q(R, "embed"))) if blip is not None else None
            return [{"t": "image", "image": key, **r}] if key else []
        sppr = el.find(_q(P, "spPr"))
        fill = self.theme.color(sppr.find(_q(A, "solidFill"))) if sppr is not None else None
        ln = sppr.find(_q(A, "ln")) if sppr is not None else None
        line = self.theme.color(ln.find(_q(A, "solidFill"))) if ln is not None else None
        geom = sppr.find(_q(A, "prstGeom")) if sppr is not None else None
        kind = "title" if ph is not None and ph.get("type") in ("title", "ctrTitle") else "body" if ph is not None else "other"
        inherit = None
        if ph is not None and layout_ph:
            src = layout_ph(ph)
            inherit = (lambda lvl, s=src: _lst(s, lvl)) if src is not None else None
            if fill is None and src is not None:
                sp2 = src.find(_q(P, "spPr"))
                fill = self.theme.color(sp2.find(_q(A, "solidFill"))) if sp2 is not None else None
        body = el.find(_q(P, "txBody"))
        bpr = body.find(_q(A, "bodyPr")) if body is not None else None
        return [{"t": "shape", "fill": fill, "line": line, "geom": geom.get("prst") if geom is not None else "rect",
                 "anchor": (bpr.get("anchor") if bpr is not None and bpr.get("anchor") else "ctr" if ph is not None and kind == "title" else "t"),
                 "title": kind == "title", "ph": ph.get("type") if ph is not None else None,
                 "paras": self.paras(el, kind, inherit), **r}]

    def background(self, holders) -> dict:
        for part, cSld in holders:
            bg = cSld.find(_q(P, "bg"))
            if bg is None:
                continue
            pr = bg.find(_q(P, "bgPr"))
            if pr is not None:
                c = self.theme.color(pr.find(_q(A, "solidFill")))
                if c:
                    return {"color": c}
                blip = pr.find(f".//{_q(A, 'blip')}")
                if blip is not None:
                    key = self.image(part, blip.get(_q(R, "embed")))
                    if key:
                        return {"image": key}
            ref = bg.find(_q(P, "bgRef"))
            if ref is not None:
                c = self.theme.color(ref)
                if c:
                    return {"color": c}
        return {"color": "#FFFFFF"}


def _ph_finder(layout, master):
    def find(ph):
        typ, idx = ph.get("type") or "body", ph.get("idx")
        for holder in (layout, master):
            for el in holder.shapes._spTree:
                p = el.find(f".//{_q(P, 'nvPr')}/{_q(P, 'ph')}")
                if p is None:
                    continue
                if (idx is not None and p.get("idx") == idx) or ((p.get("type") or "body") == typ and typ != "body") or \
                        (idx is None and (p.get("type") or "body") == typ):
                    if el.find(f".//{_q(A, 'off')}") is not None:
                        return el
        return None
    return find


def canvas(data: bytes) -> tuple[dict, dict]:
    """({"ratio", "slides": [{"index", "bg", "items"}]}, {key: (bytes, content type)})."""
    from pptx import Presentation
    prs = Presentation(io.BytesIO(data))
    media: dict = {}
    out = []
    for i, s in enumerate(prs.slides):
        layout, master = s.slide_layout, s.slide_layout.slide_master
        theme = _Theme(master)
        wk = _Walker(prs, theme, _styles(master), media)
        sl = {x["pos"]: {"n": n, "kind": x["kind"]} for n, x in enumerate(slots(s))}
        items = []
        if layout._element.get("showMasterSp", "1") != "0":
            items += wk.shapes(master.part, master.shapes._spTree, True, {}, None)
        items += wk.shapes(layout.part, layout.shapes._spTree, True, {}, None)
        items += wk.shapes(s.part, s.shapes._spTree, False, sl, _ph_finder(layout, master))
        bg = wk.background([(s.part, s._element.cSld), (layout.part, layout._element.cSld), (master.part, master._element.cSld)])
        out.append({"index": i, "bg": bg, "items": items[:MAX_ITEMS]})
    return {"ratio": round(prs.slide_width / prs.slide_height, 4), "width_pt": round(prs.slide_width / 12700, 1), "slides": out}, media
