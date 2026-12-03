"""A deck for one template and one SLA Report selection, computed for the person asking (their device scope)."""
from __future__ import annotations

import asyncio
from datetime import date, datetime, timedelta, timezone

from api.reports import deck as dk
from api.reports import pptx_build, sla_blocks, starter

KPI = ("counted", "met", "late", "overdue", "on_track", "breached", "decided", "fixed")


def period_label(start: date, end: date) -> str:
    """"November 2026" for a whole month, "Q4 2026" for a quarter, "2026" for a year, else the dates."""
    nxt = end + timedelta(days=1)
    if start.day == 1 and nxt.day == 1:
        months = (nxt.year - start.year) * 12 + nxt.month - start.month
        if months == 1:
            return start.strftime("%B %Y")
        if months == 3 and start.month in (1, 4, 7, 10):
            return f"Q{(start.month - 1) // 3 + 1} {start.year}"
        if months == 12 and start.month == 1:
            return str(start.year)
    return f"{start.strftime('%b %d, %Y')} to {end.strftime('%b %d, %Y')}"


def variables(rep: dict, start: date, end: date, meta: dict) -> dict:
    """Every {{variable}} a template can use outside a slide's own (slide.title, text, cves...)."""
    k = rep.get("kpis") or {}
    today = datetime.now(timezone.utc).date()
    out = {"period": period_label(start, end), "from": start.isoformat(), "to": end.isoformat(),
           "from_us": start.strftime("%m/%d/%Y"), "to_us": end.strftime("%m/%d/%Y"),
           "data_collected": min(end, today).strftime("%m/%d/%Y"), "generated": today.strftime("%m/%d/%Y"),
           "month": end.strftime("%B %Y"), "quarter": f"Q{(end.month - 1) // 3 + 1} {end.year}", "year": str(end.year),
           "template": meta.get("template", ""), "company": meta.get("company", ""), "prepared_by": meta.get("prepared_by", ""),
           "filters": meta.get("filters", "") or "All assets", "scope": meta.get("scope", "")}
    for key in KPI:
        out[f"kpi.{key}"] = f"{int(k.get(key) or 0):,}"
    out["kpi.compliance"] = f"{k['compliance']}%" if k.get("compliance") is not None else "-"
    out["kpi.mttr"] = f"{k['mttr']}" if k.get("mttr") is not None else "-"
    out["kpi.avg_days_over"] = f"{k['avg_days_over']}" if k.get("avg_days_over") is not None else "-"
    return out


VARIABLES = ["period", "from", "to", "from_us", "to_us", "data_collected", "generated", "month", "quarter", "year", "template",
             "company", "prepared_by", "filters", "scope", *[f"kpi.{k}" for k in (*KPI, "compliance", "mttr", "avg_days_over")],
             "slide.title", "slide.number", "text", "text2", "text3", "text4"]
CVE_FIELDS = ["id", "name", "title", "severity", "status", "status_open", "status_done", "initial", "current", "sla", "noun", "met_pct", "fixed_pct", "first_seen"]


async def block_data(db, ctx: dict, dash, b: dict) -> dict:
    """One block's data, kept 20 minutes for this selection and viewer (sla_report's shared cache)."""
    from api.core import sla_report as sr
    if b.get("type") == "sla":
        key = sla_blocks.cache_key(ctx["key"], b)
        hit = await sr.cache_get("ppt", key)
        if hit is not None:
            return hit
        await sr.tune(db)
        out = await sla_blocks.compute(db, ctx, b)
        await sr.cache_put("ppt", key, out)
        return out
    if b.get("type") == "widget":
        return await widget_data(dash, b)
    return {"kind": "none"}


async def widget_data(dash, b: dict) -> dict:
    """A dashboard widget as slide data (the widget's own filters; computed for this viewer)."""
    from api.dashboards import catalog as cat
    m = cat.REGISTRY.get(b["metric"])
    if m is None or not cat.allowed(m, dash):
        return {"kind": "empty", "text": "This chart isn't available to you."}
    d = await cat.evaluate(dash, {"metric": b["metric"], "params": b["params"], "viz": b["viz"], "filters": b["filters"],
                                  "filter_match": b["match"]})
    if d.get("error"):
        return {"kind": "empty", "text": "This chart couldn't be computed."}
    shape, title = m.shape_for(b["viz"]), b.get("title") or m.label
    if shape == "value":
        v = d.get("value")
        txt = "-" if v is None else (f"{v:,}" if isinstance(v, int) else f"{v:,.1f}" if isinstance(v, float) else str(v))
        return {"kind": "value", "value": txt + ("%" if d.get("unit") == "%" else ""), "label": title}
    if shape == "table":
        cols = [c if isinstance(c, str) else str((c or {}).get("label") or (c or {}).get("key") or "") for c in d.get("columns") or []]
        rows = [[(c.get("text") or c.get("value") or "") if isinstance(c, dict) else c for c in r] for r in (d.get("rows") or [])[:15]]
        return {"kind": "table", "columns": cols, "rows": rows} if rows else {"kind": "empty"}
    chart = b["chart"] if b["chart"] != "template" else "template"
    if shape == "parts":
        items = [i for i in d.get("items") or [] if isinstance(i, dict)][:20]
        if not items:
            return {"kind": "empty"}
        return {"kind": "chart", "chart": chart, "categories": [str(i.get("name")) for i in items], "labels": b["labels"], "title": b.get("title") or "",
                "series": [{"name": title, "values": [i.get("value") or 0 for i in items]}],
                "point_colors": [i["color"].lstrip("#") if isinstance(i.get("color"), str) and i["color"].startswith("#") else "" for i in items]}
    xs = [str(x) for x in d.get("x") or []]
    series = [{"name": str(s.get("name") or ""), "values": [v if isinstance(v, (int, float)) else None for v in (s.get("data") or [])][:len(xs)],
               "color": s["color"] if isinstance(s.get("color"), str) and s["color"].startswith("#") else ""}
              for s in (d.get("series") or [])[:8] if isinstance(s, dict)]
    if not xs or not series:
        return {"kind": "empty"}
    return {"kind": "chart", "chart": chart, "categories": xs, "series": series, "labels": b["labels"], "title": b.get("title") or ""}


async def slides_data(db, user, tpl_deck: list, ctx: dict, vals: dict, progress=None) -> list[dict]:
    """Each visible deck slide with its data ready to render."""
    from api.dashboards import catalog as cat
    dash = await cat.context(db, user)
    out = []
    shown = [s for s in tpl_deck if not s.get("hidden")]
    for i, s in enumerate(shown):
        blocks = [await block_data(db, ctx, dash, b) for b in s["blocks"]]
        lists = {}
        if s.get("cves"):
            lists["cves"] = await sla_blocks.cves(db, ctx, s["cves"])
        out.append({"src": s["layout"], "title": pptx_build._sub(s["title"], vals), "texts": s["texts"], "notes": s["notes"],
                    "blocks": blocks, "lists": lists})
        if progress:
            await progress(i + 1, len(shown))
    return out


def design(tpl) -> tuple[bytes, dict]:
    """The template's file and its slide roles, or the built-in design."""
    if tpl.file:
        return tpl.file, tpl.layout
    return starter.build(), starter.LAYOUT


async def build(db, user, tpl, ctx: dict, rep: dict, start: date, end: date, meta: dict, progress=None) -> bytes:
    data, layout = design(tpl)
    vals = variables(rep, start, end, {**meta, "template": tpl.name})
    deck = dk.clean_deck(tpl.deck or [], layout)
    body = await slides_data(db, user, deck, ctx, vals, progress)
    out = [{"src": layout["first"]}, *body, {"src": layout["final"]}]
    return await asyncio.to_thread(pptx_build.render, data, layout, out, vals)
