"""The numbers behind a deck's SLA charts and CVE lists, from the same counting as the SLA Report
(api/core/sla_report.base): every block is an allow-listed spec (api/reports/deck.py), limited to the report's filters
and the viewer's devices, and narrowed further by the block's own device filters (the dashboards' filters).

Measures, each counted on its own date (the report's "date by"):
  new        first found in the period              (found)
  open       found in the period, still open        (found)
  on_track   found in the period, open, not due yet (found)
  due        fell due in the period                 (due)
  overdue    fell due in the period, still open     (due)
  breached   fell due in the period: overdue or fixed late (due)
  fixed      fixed in the period                    (fixed)
  met        fixed in the period by its due date    (fixed)
  late       fixed in the period after its due date (fixed)
  mttr       mean days from found to fixed, for those fixed in the period (fixed)
  exceptions accepted as a risk (an exception), first found in the period
A chart shows them per period (week, month, quarter or year; categories grouped by owner, OS... when grouped) or
per group over the whole range."""
from __future__ import annotations

import re

import json
from datetime import date, datetime, time as dtime, timedelta, timezone

from sqlalchemy import Date, String, and_, case, cast, distinct, func, literal_column, or_, select

from api.core import sla_report as sr
from api.core import vuln_dashboard as vd
from api.models.device import Device, DeviceTag
from api.models.tag import Tag
from api.models.vuln import Finding, FindingStatus, Vulnerability

MEASURES = {
    "new": ("found", None, "New"), "open": ("found", ("overdue", "on_track"), "Still open"),
    "on_track": ("found", ("on_track",), "Open, not due yet"), "due": ("due", None, "Fell due"),
    "overdue": ("due", ("overdue",), "Open past due"), "breached": ("due", ("late", "overdue"), "Breached"),
    "fixed": ("fixed", ("met", "late"), "Fixed"), "met": ("fixed", ("met",), "Met SLA"),
    "late": ("fixed", ("late",), "Fixed late"), "mttr": ("fixed", ("met", "late"), "MTTR (days)"),
    "exceptions": ("exception", None, "Exceptions"),
    # NodeZero pentests finished in the period (api/integrations/horizon3_runs.py): the attack impacts they proved
    # (credential theft, host or domain compromise...), those still open now, and how many pentests ran
    "impacts": ("pentest", ("impact",), "Proven impacts"), "impacts_open": ("pentest", ("open",), "Impacts still open"),
    "pentests": ("pentest", ("pentest",), "Pentests run"),
}
GROUPS = ("none", "severity", "source", "device_type", "os_family", "vulnerability", "asset")   # plus role:<key>
DEVICE_GROUPS = ("device_type", "os_family", "asset")
PERIODS = ("auto", "week", "month", "quarter", "year")
SEV_COLOR = {"critical": "C62828", "high": "E8711A", "medium": "D4A106", "low": "64748B"}
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
TYPE_LABEL = {"virtual_desktop": "Virtual desktop", "network_device": "Network device", "cloud_instance": "Cloud instance",
              "code_repository": "Code repository", "cloud_resource": "Cloud resource"}
MAX_GROUP_ROWS = 400_000


def unit_for(lo: datetime, hi: datetime, period: str) -> str:
    if period != "auto":
        return period
    days = (hi - lo).days
    return "week" if days <= 45 else "month" if days <= 731 else "quarter"


def start_of(d: date, unit: str) -> date:
    if unit == "week":
        return d - timedelta(days=d.weekday())
    if unit == "month":
        return d.replace(day=1)
    if unit == "quarter":
        return d.replace(month=(d.month - 1) // 3 * 3 + 1, day=1)
    return d.replace(month=1, day=1)


def step(d: date, unit: str, n: int = 1) -> date:
    if unit == "week":
        return d + timedelta(days=7 * n)
    months = {"month": 1, "quarter": 3, "year": 12}[unit] * n
    m = d.month - 1 + months
    return d.replace(year=d.year + m // 12, month=m % 12 + 1, day=1)


def label(d: date, unit: str) -> str:
    if unit == "week":
        return d.strftime("%b %d")
    if unit == "month":
        return d.strftime("%b %Y")
    if unit == "quarter":
        return f"Q{(d.month - 1) // 3 + 1} {d.year}"
    return str(d.year)


def window(lo: datetime, hi: datetime, unit: str, span: int) -> tuple[datetime, datetime, list[date]]:
    """The block's range: the report's, or the last `span` periods ending with the report's last one."""
    last = (hi - timedelta(days=1)).date()
    if span:
        first = step(start_of(last, unit), unit, -(span - 1))
        lo = datetime.combine(first, dtime.min, tzinfo=timezone.utc)
    keys, b = [], start_of(lo.date(), unit)
    while b <= last and len(keys) < 400:
        keys.append(b)
        b = step(b, unit)
    return lo, hi, keys


def _trunc(db, col, unit: str):
    if sr._sqlite(db):
        return col   # by day; rolled into periods in Python
    return cast(func.date_trunc(literal_column(f"'{unit}'"), col), Date)


_NO_GROUP = literal_column("''")   # the group key when a chart isn't split


def _keys(*cols) -> list:
    """GROUP BY columns without the no-group constant: Postgres refuses a constant there."""
    return [c for c in cols if c is not _NO_GROUP]


def _gcol(s, group: str):
    if group == "source":
        return s.c.source
    if group in DEVICE_GROUPS or group.startswith("role:"):
        return s.c.device_id
    if group == "vulnerability":
        return s.c.vuln_id
    return _NO_GROUP


async def _pentest_rows(db, lo, hi) -> list[tuple]:
    """Pentests finished in [lo, hi) as rows: one per pentest (severity None), one per impact it proved, and one more
    per impact still open. Pentest-wide: a report's device and source filters don't narrow a pentest's impacts."""
    from api.models.risk import PentestRun
    out = []
    for r in (await db.execute(select(PentestRun).where(PentestRun.completed_at >= lo, PentestRun.completed_at < hi)
                               .limit(5000))).scalars():
        day = r.completed_at.date()
        out.append((day, "", None, "pentest", 1, 0))
        for i in r.impacts or []:
            sev = i.get("severity") if i.get("severity") in SEV_LABEL else "low"
            out.append((day, "", sev, "impact", 1, 0))
            if i.get("open"):
                out.append((day, "", sev, "open", 1, 0))
    return out


async def _rows(db, lo, hi, basis: str, sla: dict, filters: list, group: str, unit: str) -> list[tuple]:
    """(period start, group key, severity, outcome, count, days taken) for one counting date."""
    if basis == "pentest":
        return await _pentest_rows(db, lo, hi)
    if basis == "exception":
        sev = vd._sev()
        day = sr._day(db, Finding.first_detected)
        g = {"source": Finding.source, "vulnerability": Finding.vuln_id}.get(group)
        if g is None:
            g = Finding.device_id if group in DEVICE_GROUPS or group.startswith("role:") else _NO_GROUP
        b = _trunc(db, day, unit)
        q = (select(b, g, sev, literal_column("'exception'"), func.count(), literal_column("0"))
             .join(Vulnerability, Vulnerability.id == Finding.vuln_id)
             .where(Finding.status == FindingStatus.risk_accepted, Finding.first_detected >= lo, Finding.first_detected < hi, *filters)
             .group_by(*_keys(b, g, sev)))
        return (await db.execute(q.limit(MAX_GROUP_ROWS))).all()
    s = sr.base(db, lo, hi, basis, sla, filters)
    b, g = _trunc(db, s.c.day, unit), _gcol(s, group)
    q = (select(b, g, s.c.sev, s.c.outcome, func.count(), func.sum(case((s.c.fixed_at.is_not(None), s.c.over + s.c.sla), else_=0)))
         .group_by(*_keys(b, g, s.c.sev, s.c.outcome)))
    return (await db.execute(q.limit(MAX_GROUP_ROWS))).all()


async def _names(db, group: str, keys: set) -> dict:
    """Group key -> the labels it counts under (a device can have several owners)."""
    from api.core import tag_roles
    from api.dashboards import fleet
    keys = [k for k in keys if k]
    out: dict = {}
    if group == "severity" or group == "none":
        return out
    if group == "source":
        return {k: [str(k).replace("_", " ")] for k in keys}
    for i in range(0, len(keys), 5000):
        chunk = keys[i:i + 5000]
        if group == "vulnerability":
            for vid, cve, title in (await db.execute(select(Vulnerability.id, Vulnerability.cve_id, Vulnerability.title)
                                                     .where(Vulnerability.id.in_(chunk)))).all():
                t = " ".join((title or cve or "Vulnerability").split())
                out[vid] = [t if len(t) <= 48 else t[:47] + "…"]
        elif group == "asset":
            out.update({d: [h or "?"] for d, h in (await db.execute(select(Device.id, Device.hostname).where(Device.id.in_(chunk)))).all()})
        elif group == "os_family":
            out.update({d: [fleet.OS_LABEL.get(f, f)] for d, f in (await db.execute(
                select(Device.id, fleet.os_family()).where(Device.id.in_(chunk)))).all()})
        elif group == "device_type":
            roles = await tag_roles.ensure(db)
            vdi = await tag_roles.marked_devices(db, "virtual_desktop", roles)
            marked = set((await db.execute(vdi.where(DeviceTag.device_id.in_(chunk)))).scalars()) if vdi is not None else set()
            for d, t in (await db.execute(select(Device.id, Device.device_type).where(Device.id.in_(chunk)))).all():
                v = "virtual_desktop" if d in marked else (t.value if hasattr(t, "value") else str(t))
                out[d] = [TYPE_LABEL.get(v, v.replace("_", " ").capitalize())]
        else:   # role:<key>
            roles = await tag_roles.ensure(db)
            tags: dict = {}
            for d, n in (await db.execute(select(DeviceTag.device_id, Tag.name).join(Tag, Tag.id == DeviceTag.tag_id)
                                          .where(DeviceTag.device_id.in_(chunk)))).all():
                tags.setdefault(d, []).append(n)
            for d in chunk:
                out[d] = tag_roles.values(tags.get(d, []), group[5:], roles)
    return out


async def device_filter(db, conds: list, match: str, user):
    """The block's own device filters (dashboard filter conditions, already cleaned) as a finding condition."""
    if not conds:
        return None
    from api.dashboards import filters as flt
    return Finding.device_id.in_(select(Device.id).where(await flt.where(db, conds, match, user)))


async def compute(db, ctx: dict, b: dict) -> dict:
    """A chart block's data: {"kind": "chart", categories, series, ...} or {"kind": "empty"}."""
    lo, hi, sla, user = ctx["lo"], ctx["hi"], ctx["sla"], ctx["user"]
    unit = unit_for(lo, hi, b["period"])
    lo, hi, keys = window(lo, hi, unit, b["span"])
    filters = list(ctx["filters"])
    extra = await device_filter(db, b["filters"], b["match"], user)
    if extra is not None:
        filters.append(extra)
    if b.get("sources"):   # findings from these tools only (a pentest's, say), not every finding on their devices
        filters.append(Finding.source.in_(b["sources"]))
    group, sevs = b["group"], set(b["severities"] or SEV_LABEL)
    data: dict = {}   # (period, group label, measure) -> [count, took]
    for basis in sorted({MEASURES[m["m"]][0] for m in b["measures"]}):
        rows = await _rows(db, lo, hi, basis, sla, filters, group, unit)
        names = await _names(db, group, {r[1] for r in rows}) if group not in ("none", "severity") else {}
        for day, gk, sev, outcome, n, took in rows:
            if sev is not None and sev not in sevs:   # None: a pentest itself, which has no severity
                continue
            d = sr._as_date(day)
            if d is None:
                continue
            p = start_of(d, unit)
            labels = ([SEV_LABEL.get(sev, sev)] if sev else []) if group == "severity" else [""] if group == "none" else names.get(gk) or []
            if not labels and b.get("unassigned"):
                labels = ["Unassigned"]
            for m in b["measures"]:
                mb, outs, _ = MEASURES[m["m"]]
                if mb != basis or (outs and outcome not in outs) or (m.get("sev") and sev not in m["sev"]):
                    continue
                for lab in labels:
                    cell = data.setdefault((p, lab, m["id"]), [0, 0.0])
                    cell[0] += int(n or 0)
                    cell[1] += float(took or 0)
    groups = [""]
    if group != "none":
        tot: dict = {}
        for (p, lab, mid), (n, _) in data.items():
            tot[lab] = tot.get(lab, 0) + n
        order = list(SEV_LABEL.values()) if group == "severity" else sorted(tot, key=lambda x: (-tot[x], str(x).lower()))
        groups = [g for g in order if tot.get(g)][:b["top"]]
    if not data or (group != "none" and not groups):
        return {"kind": "empty", "text": "No data for this slide's filters in this period."}

    def val(cells, m):
        n = sum(c[0] for c in cells)
        if m["m"] == "mttr":
            return round(sum(c[1] for c in cells) / n, 1) if n else None
        return n
    series = []
    for m in b["measures"]:
        if b["x"] == "group" and group != "none":
            vals = [val([data[k] for k in data if k[1] == g and k[2] == m["id"]], m) for g in groups]
        else:
            vals = [val([data[(p, g, m["id"])]] if (p, g, m["id"]) in data else [], m) for p in keys for g in groups]
        if m["m"] != "mttr":
            vals = [v or 0 for v in vals]
        series.append({"name": m["label"], "values": vals, "color": m.get("color") or ""})
    if b["x"] == "group" and group != "none":
        cats = groups
    elif group == "none":
        cats = [label(p, unit) for p in keys]
    else:
        cats = [(label(p, unit), groups) for p in keys]
    out = {"kind": "chart", "chart": b["chart"], "categories": cats, "series": series, "labels": b["labels"],
           "title": b.get("title") or "", "number_format": "0.0" if all(m["m"] == "mttr" for m in b["measures"]) else "#,##0"}
    if group == "severity" and b["x"] == "group":
        out["point_colors"] = [SEV_COLOR[k] for k, v in SEV_LABEL.items() if v in groups]
    return out


CVE_COUNTED = (FindingStatus.open, FindingStatus.in_progress, FindingStatus.remediated)


def _cve_match(cve: str):
    # cve is checked against ^CVE-\d{4}-\d{4,7}$ (deck.py): no LIKE wildcards can be in it
    return or_(Vulnerability.cve_id == cve, cast(Vulnerability.cve_ids, String).like(f'%"{cve}"%'))


async def cves(db, ctx: dict, spec: dict) -> list[dict]:
    """The CVE list for a {{#cves}} section: picked CVEs, or the ones added to the known-exploited list (KEV) in
    the report's range with the most devices, then new critical ones; each with exposure and SLA progress."""
    lo, hi, sla, user = ctx["lo"], ctx["hi"], ctx["sla"], ctx["user"]
    filters = list(ctx["filters"])
    extra = await device_filter(db, spec["filters"], spec["match"], user)
    if extra is not None:
        filters.append(extra)
    base = (select(Vulnerability.cve_id, func.count(distinct(Finding.device_id)).label("n"))
            .join(Vulnerability, Vulnerability.id == Finding.vuln_id)
            .where(Finding.status.in_(CVE_COUNTED), Finding.first_detected.is_not(None), Vulnerability.cve_id.is_not(None), *filters)
            .group_by(Vulnerability.cve_id))
    if spec["mode"] == "manual":
        picks = [(i["id"], i) for i in spec["items"]]
    else:
        kev = base.where(Vulnerability.kev_added_date >= lo.date(), Vulnerability.kev_added_date < hi.date())
        got = [r[0] for r in (await db.execute(kev.order_by(literal_column("n").desc()).limit(spec["top"]))).all()]
        if len(got) < spec["top"]:
            new = (base.where(Vulnerability.cvss_base >= 9.0).having(and_(func.min(Finding.first_detected) >= lo,
                                                                          func.min(Finding.first_detected) < hi)))
            got += [r[0] for r in (await db.execute(new.order_by(literal_column("n").desc()).limit(spec["top"] * 2))).all()
                    if r[0] not in got][:spec["top"] - len(got)]
        picks = [(c, {}) for c in got]
    took = sr._days(db, Finding.first_detected, func.coalesce(Finding.last_seen, Finding.first_detected))
    open_ = Finding.status.in_((FindingStatus.open, FindingStatus.in_progress))
    return [await _cve_row(db, cve, hi, filters, item, spec, sla, took, open_) for cve, item in picks]


def short_name(title: str | None, cve: str, n: int = 60) -> str:
    """A scanner title as a CVE's display name: without the CVE id (the deck shows it beside the name) and cut at a
    word, e.g. "Microsoft Office: CVE-2026-1: Outlook Spoofing Vulnerability" -> "Microsoft Office: Outlook Spoofing
    Vulnerability"."""
    t = re.sub(rf"\s*[(\[]?{re.escape(cve)}[)\]]?\s*:?", " ", title or "", flags=re.I)
    t = " ".join(t.replace(" :", ":").split()).strip(" :-")
    if not t:
        return cve
    if len(t) > n:
        t = t[:n].rsplit(" ", 1)[0].rstrip(" :,-") + "..."
    return t


async def _cve_row(db, cve, hi, filters, item, spec, sla, took, open_) -> dict:
    first = (await db.execute(select(func.max(Vulnerability.cvss_base), func.max(Vulnerability.title))
                              .where(_cve_match(cve)))).one()
    cvss, title = first
    sev = "critical" if (cvss or 0) >= 9 else "high" if (cvss or 0) >= 7 else "medium" if (cvss or 0) >= 4 else "low"
    days = int(item.get("sla_days") or spec.get("sla_days") or sla.get(sev, 30))
    initial, current, met, since = (await db.execute(
        select(func.count(distinct(Finding.device_id)), func.count(distinct(case((open_, Finding.device_id)))),
               func.count(distinct(case((and_(Finding.status == FindingStatus.remediated, took <= days), Finding.device_id)))),
               func.min(Finding.first_detected))
        .join(Vulnerability, Vulnerability.id == Finding.vuln_id)
        .where(_cve_match(cve), Finding.status.in_(CVE_COUNTED), Finding.first_detected.is_not(None), Finding.first_detected < hi, *filters)
    )).one()
    initial, current, met = int(initial or 0), int(current or 0), int(met or 0)
    name = item.get("name") or short_name(title, cve)
    return {"id": cve, "name": name, "title": " ".join((title or "").split())[:200], "severity": SEV_LABEL[sev],
            "status": "Complete" if initial and not current else "In-Progress" if initial else "Not seen",
            # the same, split so a template can color each (an In-Progress run in red, a Complete run in green):
            # exactly one is filled
            "status_open": "In-Progress" if initial and current else "Not seen" if not initial else "",
            "status_done": "Complete" if initial and not current else "",
            "initial": f"{initial:,}", "current": f"{current:,}", "sla": str(days), "noun": spec["noun"],
            "met_pct": str(round(100 * met / initial)) if initial else "0",
            "fixed_pct": str(round(100 * (initial - current) / initial)) if initial else "0",
            "first_seen": sr._as_date(since).strftime("%m/%d/%Y") if sr._as_date(since) else ""}


def cache_key(ctx_key: tuple, spec: dict) -> tuple:
    return (*ctx_key, json.dumps(spec, sort_keys=True, default=str))
