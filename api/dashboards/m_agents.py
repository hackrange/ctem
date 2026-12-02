"""Agent coverage widgets: for each security tool, how many devices it should be on, and on how many it reports, is
installed but silent, or is missing. Plus offline devices and devices no tool reports on, split by directory join.

Each tool is judged by its own last report: an EDR by its last contact, Zscaler by its agent check-in, a log platform
by its newest event, the rest by the stamp a sync leaves (api/core/source_seen.py). Who should have a tool follows
its kind: any device that can run an agent; workstations and servers for segmentation; workstations for a web proxy
agent; servers an EDR, scanner or endpoint agent sees for log forwarding."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import and_, exists, func, or_, select

from api.dashboards import fleet
from api.dashboards.catalog import Metric, Param, metric
from api.models.device import Device, DeviceType

KIND_LABEL = {"edr": "EDR", "agent": "endpoint agent", "scanner": "vulnerability scanner", "segmentation": "segmentation",
              "proxy": "web proxy agent", "logs": "log forwarding"}
# tool key (also its integration's vendor and its Device.sources name): kind
TOOLS = {"crowdstrike": "edr", "sentinelone": "edr", "msdefender": "edr", "cortex_xdr": "edr", "tanium": "agent",
         "rapid7_insightvm": "scanner", "qualys": "scanner", "guardicore": "segmentation", "zscaler": "proxy", "splunk": "logs"}
EDR_NAMES = {"msdefender": ("msdefender", "defender")}
JOINED = Param("joined", "Directory", ("any", "ad", "not_ad"),
               labels={"any": "All devices", "ad": "Joined to the directory (AD)", "not_ad": "Not joined to the directory"})
# the same choice in a sentence ("12 of 40 devices joined to the directory"), not the picker's label
DEVICES = {"any": "devices", "ad": "devices joined to the directory", "not_ad": "devices not joined to the directory"}
DAYS = Param("days", "Reporting within", ("14", "7", "30"), labels={"7": "7 days", "14": "14 days", "30": "30 days"})


def _tool_label(t: str) -> str:
    from api.core.vendor_names import name
    return f"{name(t)} ({KIND_LABEL[TOOLS[t]]})"


TOOL_PICK = Param("tools", "Tools", ("connected", *TOOLS), multi=True,
                  labels={"connected": "Every connected tool", **{t: _tool_label(t) for t in TOOLS}})
TOOL_ONE = Param("tool", "Tool", tuple(TOOLS), labels={t: _tool_label(t) for t in TOOLS})
MEASURE = Param("measure", "Count", ("gap", "not_installed", "silent", "reporting", "offline", "no_data", "total"),
                labels={"gap": "Not installed or not reporting", "not_installed": "Not installed", "silent": "Installed, not reporting",
                        "reporting": "Reporting", "offline": "Offline devices", "no_data": "Online, no tool reporting",
                        "total": "Devices"})


def _has(src: str):
    return func.coalesce(Device.sources, "").like(f"%,{src},%")


def _states(tool: str, cut):
    """(installed, reporting) conditions for one tool."""
    kind = TOOLS[tool]
    if kind == "edr":
        names = EDR_NAMES.get(tool, (tool,))
        mine = Device.edr_vendor.in_(names)
        return or_(_has(tool), mine), and_(mine, Device.edr_last_seen >= cut)
    if tool == "zscaler":
        from api.models.zscaler import ZscalerDevice as Z
        reg = and_(Z.host_key == Device.host_key, func.lower(func.coalesce(Z.registration_state, "")) == "registered")
        return exists().where(reg), exists().where(reg, Z.last_seen >= cut)
    if kind == "logs":
        from api.models.agent_seen import LogHost as L
        mine = and_(L.source == tool, L.host_key == Device.host_key)
        return exists().where(mine), exists().where(mine, L.last_seen >= cut)
    from api.models.agent_seen import DeviceSourceSeen as S
    return _has(tool), exists().where(S.device_id == Device.id, S.source == tool, S.seen_at >= cut)


def _expected(tool: str):
    """The devices that should have this tool."""
    kind = TOOLS[tool]
    if kind == "segmentation":
        return Device.device_type.in_(fleet.COMPUTE)
    if kind == "proxy":
        return Device.device_type == DeviceType.workstation
    if kind == "logs":   # servers something already watches: the ones whose logs matter and are known to exist
        return and_(Device.device_type == DeviceType.server, or_(fleet.has_edr(), fleet.has_scanner(), _has("tanium")))
    return None


def _online(cut):
    return or_(Device.last_seen >= cut, Device.edr_last_seen >= cut, Device.ad_last_logon >= cut, Device.alive_at >= cut)


def _base(ctx, p) -> list:
    w = [*fleet.scoped(ctx), fleet.edr_population()]   # devices that can run an agent, as the EDR check counts them
    if p.get("joined") == "ad":
        w.append(Device.ad_joined.is_(True))
    elif p.get("joined") == "not_ad":
        w.append(Device.ad_joined.isnot(True))
    return w


async def _connected(db) -> dict[str, bool]:
    """Tools with an integration set up, and whether it's on."""
    from api.models.integration import IntegrationConfig
    out: dict[str, bool] = {}
    for vendor, on in (await db.execute(select(IntegrationConfig.vendor, IntegrationConfig.is_enabled))).all():
        v = getattr(vendor, "value", vendor)
        if v in TOOLS:
            out[v] = out.get(v, False) or bool(on)
    return out


async def _tool_counts(ctx, base, online, tool, cut) -> tuple[int, int, int]:
    """(expected online, reporting, installed but silent). Only positive conditions are counted and the rest is
    subtracted: NOT of a NULL comparison is NULL, so a device with no EDR vendor would fall out of a NOT count."""
    installed, reporting = _states(tool, cut)
    exp = _expected(tool)
    w = [*base, online, *([exp] if exp is not None else [])]
    total, rep, inst = (await ctx.db.execute(select(func.count(), func.count().filter(and_(installed, reporting)),
                                                    func.count().filter(installed)).select_from(Device).where(*w))).one()
    return total, rep, inst - rep


def _picked(p, connected) -> list[str]:
    return list(p.get("tools") or [t for t in TOOLS if t in connected])


def _cell(n: int, bad: bool = True):
    return {"v": n, "tone": "critical"} if bad and n else n


async def _no_data(ctx, base, online, any_rep, up: int) -> int:
    """Online devices no tool reports on: online minus those some tool does (see _tool_counts on NOT)."""
    if any_rep is None:
        return up
    return up - (await ctx.db.execute(select(func.count()).select_from(Device).where(*base, online, any_rep))).scalar_one()


async def _table(ctx, p):
    days = int(p["days"])
    cut = fleet.now() - timedelta(days=days)
    base, online = _base(ctx, p), _online(cut)
    connected = await _connected(ctx.db)
    tools = _picked(p, connected)
    total, up = (await ctx.db.execute(select(func.count(), func.count().filter(online)).select_from(Device).where(*base))).one()
    live = [t for t in tools if t in connected]
    any_rep = or_(*(_states(t, cut)[1] for t in live)) if live else None
    no_data = await _no_data(ctx, base, online, any_rep, up)
    cols = ["Category", "Devices", "Reporting", "Installed, not reporting", "Not installed", "Missing or silent"]
    rows = [["Total devices", total, "", "", "", ""],
            ["Offline devices", _cell(total - up), "", "", "", ""],
            ["No data: online, no tool reporting", _cell(no_data), "", "", "", ""]]
    for t in tools:
        if t not in connected:
            rows.append([_tool_label(t), "Not connected", "", "", "", ""])
            continue
        n, rep, silent = await _tool_counts(ctx, base, online, t, cut)
        label = _tool_label(t) + ("" if connected[t] else " (integration off)")
        rows.append([label, n, rep, _cell(silent), _cell(n - rep - silent), _cell(n - rep)])
    return {"columns": cols, "rows": rows, "hrefs": [None] * len(rows),
            "headline": f"{up:,} of {total:,} {DEVICES[p['joined']]} that can run an agent were online in the last {days} days",
            "note": f"Online: seen by any tool, the directory or the network probe in {days} days. Tool rows count online devices only."}


async def _number(ctx, p):
    days = int(p["days"])
    cut = fleet.now() - timedelta(days=days)
    base, online = _base(ctx, p), _online(cut)
    m, tool = p["measure"], p["tool"]
    if m in ("total", "offline", "no_data"):
        total, up = (await ctx.db.execute(select(func.count(), func.count().filter(online)).select_from(Device).where(*base))).one()
        if m == "total":
            n = total
        elif m == "offline":
            n = total - up
        else:
            connected = await _connected(ctx.db)
            reps = [_states(t, cut)[1] for t in TOOLS if t in connected]
            n = await _no_data(ctx, base, online, or_(*reps) if reps else None, up)
        return {"value": n, "note": f"{MEASURE.labels[m]}: {DEVICES[p['joined']]} that can run an agent, {days}-day window"}
    if tool not in await _connected(ctx.db):
        return {"value": None, "note": f"{_tool_label(tool)} isn't connected"}
    total, rep, silent = await _tool_counts(ctx, base, online, tool, cut)
    n = {"gap": total - rep, "not_installed": total - rep - silent, "silent": silent, "reporting": rep}[m]
    return {"value": n, "note": f"{_tool_label(tool)}: {MEASURE.labels[m].lower()} of {total:,} online "
                              f"{DEVICES[p['joined']]} ({days}-day window)"}


C = "Coverage and tagging"
metric(Metric("coverage.agents", "Security tool coverage", C, "table", (JOINED, DAYS, TOOL_PICK), _table,
              "For each security tool: the online devices that should have it, and how many it reports on, has installed "
              "but silent, or is missing from. Also offline devices and devices no tool reports on. Split by directory join."))
metric(Metric("coverage.agent_count", "Security tool gap", C, "value", (MEASURE, TOOL_ONE, JOINED, DAYS), _number,
              "One number from the tool coverage table: devices missing a tool, silent, offline, or reported by no tool."))
