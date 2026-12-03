"""A deck as stored on a template, checked: every slide, chart and list is reduced to known fields and allowed
values here, so nothing an admin saves is ever a query. Charts are either SLA charts (api/reports/sla_blocks.py)
or any dashboard widget whose data is a number, a series, parts or a table (api/dashboards/catalog.py).

slide   {"layout": content design (template slide index), "title", "texts": [up to 4], "notes", "hidden",
         "blocks": [up to 4, filling the design's slots in order], "cves": a {{#cves}} list or None}
sla     {"type": "sla", "chart", "title", "measures": [{"m", "label", "color", "sev"}], "x": "period"|"group",
         "group", "top", "period", "span", "severities", "sources" (findings from these tools only), "filters", "match",
         "labels", "unassigned"}
widget  {"type": "widget", "metric", "viz", "params", "filters", "match", "chart", "title", "labels"}
cves    {"mode": "auto"|"manual", "items": [{"id", "name", "sla_days"}], "top", "noun", "sla_days", "filters", "match"}"""
from __future__ import annotations

import re

from api.core import vuln_dashboard as vd
from api.reports.pptx_build import CHARTS
from api.reports.sla_blocks import GROUPS, MEASURES, PERIODS, SEV_LABEL

MAX_SLIDES = 40
MAX_BLOCKS = 4
MAX_MEASURES = 6
SHAPES = ("value", "series", "parts", "table")   # dashboard data a slide can show
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_HEX = re.compile(r"#?[0-9A-Fa-f]{6}")
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_ROLE = re.compile(r"role:[a-z][a-z0-9_]{0,39}")


def text(v, n: int, lines: bool = False) -> str:
    s = _CTRL.sub("", v if isinstance(v, str) else "")
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    if not lines:
        s = " ".join(s.split())
    return s.strip()[:n]


def _int(v, lo: int, hi: int, d: int | None) -> int | None:
    try:
        return min(max(int(v), lo), hi)
    except (TypeError, ValueError):
        return d


def _color(v) -> str:
    return ("#" + v.lstrip("#").upper()) if isinstance(v, str) and _HEX.fullmatch(v) else ""


def _sevs(v) -> list[str]:
    return [s for s in SEV_LABEL if isinstance(v, list) and s in v]


def _filters(raw) -> tuple[list, str]:
    from api.dashboards import filters as flt
    conds = flt.clean(raw.get("filters"))
    return conds, "any" if conds and raw.get("match") == "any" else "all"


def clean_layout(raw, n: int) -> dict:
    """{"first", "final", "content": [...]} with indexes into the file's n slides; first and final differ and
    aren't content designs. ValueError when it can't be."""
    raw = raw if isinstance(raw, dict) else {}
    first, final = _int(raw.get("first"), 0, n - 1, 0), _int(raw.get("final"), 0, n - 1, n - 1)
    if first == final:
        raise ValueError("The first page and the final page must be different slides.")
    content = [i for i in dict.fromkeys(_int(x, 0, n - 1, None) for x in (raw.get("content") or [])) if i is not None
               and i not in (first, final)]
    if not content:
        raise ValueError("Mark at least one slide as a content page design.")
    return {"first": first, "final": final, "content": content}


def clean_measure(raw, i: int) -> dict | None:
    if not isinstance(raw, dict) or raw.get("m") not in MEASURES:
        return None
    return {"id": f"m{i}", "m": raw["m"], "label": text(raw.get("label"), 40) or MEASURES[raw["m"]][2],
            "color": _color(raw.get("color")), "sev": _sevs(raw.get("sev"))}


def clean_block(raw) -> dict | None:
    if not isinstance(raw, dict):
        return None
    if raw.get("type") == "widget":
        return _clean_widget(raw)
    if raw.get("type") != "sla":
        return None
    ms = [m for m in (clean_measure(x, i) for i, x in enumerate((raw.get("measures") or [])[:MAX_MEASURES])) if m]
    group = raw.get("group") if raw.get("group") in GROUPS or (isinstance(raw.get("group"), str) and _ROLE.fullmatch(raw["group"])) else "none"
    conds, match = _filters(raw)
    return {"type": "sla", "chart": raw.get("chart") if raw.get("chart") in CHARTS else "template", "title": text(raw.get("title"), 120),
            "measures": ms or [clean_measure({"m": "breached"}, 0)], "x": "group" if raw.get("x") == "group" else "period",
            "group": group, "top": _int(raw.get("top"), 1, 20, 6), "period": raw.get("period") if raw.get("period") in PERIODS else "auto",
            "span": _int(raw.get("span"), 0, 36, 0), "severities": _sevs(raw.get("severities")), "filters": conds, "match": match,
            "sources": [x for x in vd.SOURCES if isinstance(raw.get("sources"), list) and x in raw["sources"]],
            "labels": raw.get("labels") is not False, "unassigned": raw.get("unassigned") is True}


def _clean_widget(raw) -> dict | None:
    from api.dashboards import catalog as cat
    m = cat.REGISTRY.get(raw.get("metric"))
    if m is None:
        return None
    viz = raw.get("viz") if raw.get("viz") in m.vizzes() else m.vizzes()[0]
    if m.shape_for(viz) not in SHAPES:
        return None
    params = raw.get("params") if isinstance(raw.get("params"), dict) else {}
    conds, match = _filters(raw) if m.filterable else ([], "all")
    return {"type": "widget", "metric": m.id, "viz": viz, "params": {p.key: p.clean(params.get(p.key)) for p in m.params},
            "filters": conds, "match": match, "chart": raw.get("chart") if raw.get("chart") in CHARTS else "template",
            "title": text(raw.get("title"), 120), "labels": raw.get("labels") is not False}


def clean_cves(raw) -> dict | None:
    if not isinstance(raw, dict):
        return None
    items = []
    for x in (raw.get("items") or [])[:10]:
        cid = text((x or {}).get("id") if isinstance(x, dict) else "", 20).upper()
        if _CVE.fullmatch(cid) and cid not in {i["id"] for i in items}:
            items.append({"id": cid, "name": text(x.get("name"), 60), "sla_days": _int(x.get("sla_days"), 1, 365, None)})
    conds, match = _filters(raw)
    return {"mode": "manual" if raw.get("mode") == "manual" else "auto", "items": items, "top": _int(raw.get("top"), 1, 10, 3),
            "noun": text(raw.get("noun"), 30) or "devices", "sla_days": _int(raw.get("sla_days"), 1, 365, None),
            "filters": conds, "match": match}


def clean_slide(raw, layout: dict) -> dict | None:
    if not isinstance(raw, dict):
        return None
    lay = _int(raw.get("layout"), 0, 999, None)
    if lay not in layout["content"]:
        lay = layout["content"][0]
    blocks = [b for b in (clean_block(x) for x in (raw.get("blocks") or [])[:MAX_BLOCKS])]
    return {"layout": lay, "title": text(raw.get("title"), 200), "texts": [text(t, 2000, lines=True) for t in (raw.get("texts") or [])[:4]],
            "notes": text(raw.get("notes"), 4000, lines=True), "hidden": raw.get("hidden") is True,
            "blocks": [b if b else {"type": "none"} for b in blocks], "cves": clean_cves(raw.get("cves")) if raw.get("cves") else None}


def clean_deck(raw, layout: dict) -> list[dict]:
    if not isinstance(raw, list):
        return []
    return [s for s in (clean_slide(x, layout) for x in raw[:MAX_SLIDES]) if s]


def spec() -> dict:
    """What the designer offers for SLA charts."""
    return {"charts": list(CHARTS), "measures": [{"value": k, "label": v[2], "basis": v[0]} for k, v in MEASURES.items()],
            "groups": list(GROUPS), "periods": list(PERIODS), "severities": list(SEV_LABEL), "max_slides": MAX_SLIDES,
            "sources": list(vd.SOURCES),
            "max_blocks": MAX_BLOCKS, "max_measures": MAX_MEASURES}
