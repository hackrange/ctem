"""An asset's Firewall tab: every firewall layer that covers it in one list, each rule tagged with the layers that
have it, as the EDR's host firewall, the cloud's firewalls (security groups, NSGs, security lists) and a
segmentation tool reported them. A rule two layers both have is one row with both tags, never two rows.

Traffic reaches the host only if every layer lets it through, so the list is read layer by layer: a cloud firewall
allows only what a rule names and drops the rest, a host firewall takes the first rule that matches, and a
segmentation tool's override section wins over its blocks, which win over its allows."""
from __future__ import annotations

import re

ANY = {"*", "any", "0.0.0.0/0", "::/0", "", "all"}
# Short tags by tool; a tool not listed gets its name
EDR_TAG = {"crowdstrike": "CS", "sentinelone": "S1", "defender": "MDE", "microsoft_defender": "MDE", "sophos": "Sophos"}
SEG_TAG = {"guardicore": "GC"}
DIRS = {"Inbound": 0, "Both": 1, "Outbound": 2}
VIEW_DAYS = 7   # a segmentation listing not reported for a week isn't shown
REACH = {"internet": "open to the internet", "any_internal": "any address (no public IP)"}


def _addr_list(text: str | None) -> str:
    """Addresses in a fixed order; "Any" only when every entry is a catch-all, so a narrowed rule never reads as open."""
    vals = [v.strip() for v in re.split(r",\s*", str(text or "")) if v.strip()]
    if all(v.lower() in ANY for v in vals):
        return "Any"
    return ", ".join(sorted(set("Any" if v.lower() in ANY else v for v in vals)))


def _proto(p) -> str:
    v = str(p or "").strip()
    return "Any" if v.lower() in ANY else v.upper() if v.lower() in ("tcp", "udp", "icmp") else v


def _span(lo, hi) -> str:
    if lo is None:
        return "Any"
    return str(lo) if hi in (None, lo) else f"{lo}-{hi}"


def _ports(text: str | None) -> str:
    vals = [v.strip() for v in str(text or "").split(",") if v.strip()]
    if not vals or any(v.lower() in ANY for v in vals):
        return "Any"
    return ", ".join(sorted(set(vals), key=lambda x: (int(re.match(r"\d*", x).group() or 0), x)))


def _row(action, direction, protocol, ports, remote, program=None, local=None, rport=None) -> dict:
    """ports: this host's port; rport: the far end's port (Any unless a host firewall rule names one)."""
    return {"action": action, "direction": direction, "protocol": _proto(protocol), "ports": _ports(ports),
            "remote": _addr_list(remote), "rport": _ports(rport), "program": program or None,
            "local": None if _addr_list(local) == "Any" else _addr_list(local)}


def _key(r: dict) -> tuple:
    return (r["action"], r["direction"], r["protocol"], r["ports"], r["remote"], r["rport"], r["program"], r["local"])


def host_rules(view: dict, tag: str) -> list[dict]:
    """The EDR's ruleset (api/routes/device_edr.ruleset): the device's own port is the local one inbound and the
    remote one outbound."""
    out = []
    for r in view.get("rules") or []:
        outbound = r.get("direction") == "Outbound"
        port, rport = (r.get("remote_port"), r.get("local_port")) if outbound else (r.get("local_port"), r.get("remote_port"))
        remote = r.get("remote")
        if r.get("fqdn"):   # a name narrows the rule like an address does
            remote = r["fqdn"] if _addr_list(remote) == "Any" else f"{remote}, {r['fqdn']}"
        row = _row(r.get("action"), r.get("direction"), r.get("protocol"), port, remote, r.get("program"), r.get("local"), rport)
        out.append({**row, "enabled": bool(r.get("enabled")), "default": bool(r.get("default")),
                    "names": [{"tag": tag, "name": r.get("name") or "", "n": r.get("n"), "note": r.get("description") if r.get("default") else None}]})
    return out


def cloud_rules(assets: list) -> list[dict]:
    """A cloud firewall's inbound allows, then the drop it applies to everything else."""
    out = []
    for a in assets:
        for p in a.ports or []:
            row = _row("Allow", "Inbound", p.get("proto"), _span(p.get("from"), p.get("to")), ", ".join(p.get("sources") or []))
            out.append({**row, "enabled": True, "default": False,
                        "names": [{"tag": "Cloud", "name": str(p.get("via") or "")[:120], "note": REACH.get(p.get("reach"))}]})
    if assets:
        out.append({**_row("Block", "Inbound", "Any", "Any", "Any"), "enabled": True, "default": True,
                    "names": [{"tag": "Cloud", "name": "Default inbound", "note": "Cloud firewalls drop what no rule allows"}]})
    return out


def seg_rules(body: dict, tag: str) -> list[dict]:
    out = []
    for r in body.get("rules") or []:
        row = _row(r.get("action"), r.get("direction"), r.get("protocol"), r.get("ports"), None, r.get("program"))
        row["remote"] = str(r.get("remote") or "Any")[:320]   # labels, groups and processes in words: kept as written
        if " except " in str(r.get("ports") or ""):
            row["ports"] = str(r["ports"])[:220]   # keep the exception words as given
        out.append({**row, "enabled": True, "default": False, "names": [{"tag": tag, "name": r.get("name") or "", "note": r.get("note")}]})
    return out


def merge(rows: list[dict]) -> list[dict]:
    """One row per distinct rule; the layers that have it become its tags."""
    out: dict[tuple, dict] = {}
    for r in rows:
        k = _key(r) + (r["enabled"],)
        if k not in out:
            out[k] = {**r, "tags": [], "names": []}
        m = out[k]
        m["default"] = m["default"] and r["default"]
        for n in r["names"]:
            if n not in m["names"]:
                m["names"].append(n)
            if n["tag"] not in m["tags"]:
                m["tags"].append(n["tag"])

    def order(r):
        first = r["ports"].split(",")[0].split("-")[0].split(" ")[0]
        return (not r["enabled"], r["default"], DIRS.get(r["direction"], 3), int(first) if first.isdigit() else -1,
                r["action"] != "Block", r["protocol"], r["remote"])
    return sorted(out.values(), key=order)


async def of_device(db, d) -> dict:
    """{"available", "layers": [{tag, label, state, enforced, reported_at, rules}], "rules": [...]} for one device."""
    from sqlalchemy import select

    from api.core.edr_policies import of_device as edr_policy
    from api.models.cloud import CloudAsset
    from api.models.segmentation import DeviceRuleView
    from api.routes.device_edr import ruleset
    layers, rows = [], []
    pol = await edr_policy(db, d, "firewall")
    if pol is not None:
        vendor = str(d.edr_vendor or "edr").lower()
        tag = EDR_TAG.get(vendor, vendor[:12].title())
        v = ruleset(pol)
        mine = host_rules(v, tag)
        layers.append({"tag": tag, "label": "Host firewall", "state": v["state"], "enforced": v["enforced"],
                       "reported_at": v["reported_at"], "rules": len(mine)})
        rows += mine
    clouds = (await db.execute(select(CloudAsset).where(CloudAsset.device_id == str(d.id)))).scalars().all()
    if clouds:
        mine = cloud_rules(clouds)
        groups = sorted({f["name"] or f["id"] for a in clouds for f in a.firewalls or []})
        layers.append({"tag": "Cloud", "label": "Cloud firewall", "state": ", ".join(groups)[:300] or "No firewall attached",
                       "enforced": True, "reported_at": max(a.seen_at for a in clouds).isoformat(), "rules": len(mine)})
        rows += mine
    from datetime import datetime, timedelta, timezone
    fresh = datetime.now(timezone.utc) - timedelta(days=VIEW_DAYS)
    for seg in (await db.execute(select(DeviceRuleView).where(DeviceRuleView.device_id == str(d.id),
                                                              DeviceRuleView.reported_at > fresh))).scalars():
        tag = SEG_TAG.get(seg.source, seg.source[:12].title())
        mine = seg_rules(seg.body or {}, tag)
        state = str((seg.body or {}).get("state") or "Unknown")
        layers.append({"tag": tag, "label": "Segmentation", "state": state, "enforced": state == "Enforced",
                       "reported_at": seg.reported_at.isoformat(), "rules": len(mine),
                       "more": int((seg.body or {}).get("more") or 0)})
        rows += mine
    return {"available": bool(layers), "layers": layers, "rules": merge(rows)}
