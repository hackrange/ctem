"""Guardicore segmentation rules, read with GETs only, compiled into the rules that cover each device
(api/models/segmentation.py) for scoring (api/scoring/segmentation.py).

Fails closed on purpose: anything not understood counts against a block and for an allow. A block counts only when
it's explicitly enabled, not a draft, unscheduled, from any source, aimed at the device itself (not narrowed to a
process, service, domain or subnet), with ports and protocols that all parse, on an asset whose agent reports it
enforces. Every allow counts whenever it might reach the device, whatever its section: which section outranks
blocks isn't something the API answer spells out, so any allow on a port voids the discount there."""
from __future__ import annotations

import logging
from datetime import datetime, timezone

log = logging.getLogger("open-ctem.guardicore")
SOURCE = "guardicore"
BLOCKS = {"BLOCK", "BLOCK_AND_ALERT"}
ALLOWS = {"ALLOW", "ALLOW_AND_ENCRYPT"}
IDENTITY = ("asset_ids", "assets", "labels", "label_group_ids", "label_groups")
ANY_NET = {"0.0.0.0/0", "::/0"}
PROTOS = {"TCP", "UDP", "ANY"}
NOT_PORTS = {"ICMP", "ICMPV6", "IPV6-ICMP"}
LIVE_STATES = {"PUBLISHED", "ACTIVE", "ENABLED", "APPLIED"}
ON = {"on", "enabled", "active", "running", "enforcing", "enforced", "true", "yes"}
PER_DEVICE = 300
# A device we can't judge gets this: an allow on every port, so no flaw on it is discounted
OPEN_ALL = {"name": "not judged", "kind": "allow", "protos": None, "ports": None, "except": None}


def _ids(v) -> list[str]:
    return [str(x.get("id") if isinstance(x, dict) else x) for x in (v if isinstance(v, list) else []) if x]


def label_sets(labels) -> list[frozenset]:
    """{"or_labels": [{"and_labels": [...]}]} as label-id sets: an asset matches when it has every id of one."""
    out = []
    groups = labels.get("or_labels") if isinstance(labels, dict) else None
    for group in groups if isinstance(groups, list) else []:
        ids = frozenset(_ids(group.get("and_labels") if isinstance(group, dict) else None))
        if ids:
            out.append(ids)
    return out


def _endpoint(ep) -> dict:
    return {k: v for k, v in ep.items() if v not in (None, "", [], {}, False)} if isinstance(ep, dict) else {}


def _from_anywhere(src: dict) -> bool:
    """Only an empty source or catch-all subnets are "any source"; any other key, known or not, narrows it."""
    return all(k == "subnets" and isinstance(v, list) and v and set(map(str, v)) <= ANY_NET for k, v in src.items())


def _port(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 65535


def _ranges(ports, ranges):
    """[[lo, hi], ...]; [] when none are given; False when any value doesn't parse."""
    out = []
    for p in ports if isinstance(ports, list) else ([] if ports in (None, []) else [None]):
        if not _port(p):
            return False
        out.append([p, p])
    for r in ranges if isinstance(ranges, list) else ([] if ranges in (None, []) else [None]):
        if not (isinstance(r, dict) and _port(r.get("start")) and _port(r.get("end")) and r["start"] <= r["end"]):
            return False
        out.append([r["start"], r["end"]])
    return out


def _protos(rule: dict):
    """Protocols, upper case: None for all; False when one isn't understood."""
    raw = rule.get("ip_protocols")
    if raw in (None, []):
        return None
    vals = {str(p).upper() for p in raw} if isinstance(raw, list) else {"?"}
    return False if vals - PROTOS - NOT_PORTS else sorted(vals & PROTOS)


def compile_rule(rule: dict) -> dict | None:
    """The stored form of one rule (destination aside), or None when it can't count."""
    if not isinstance(rule, dict):
        return None
    action = str(rule.get("action") or "").upper()
    name = str(rule.get("ruleset_name") or rule.get("comments") or rule.get("id") or "unnamed")[:80]
    if action in BLOCKS:
        state = rule.get("state")
        dest = _endpoint(rule.get("destination"))
        if (rule.get("enabled") is not True or (state is not None and str(state).upper() not in LIVE_STATES)
                or rule.get("schedule") or not _from_anywhere(_endpoint(rule.get("source"))) or set(dest) - set(IDENTITY)):
            return None   # off, a draft, part-time, for some sources, or for one program or subnet: not a closed port
        protos, ports = _protos(rule), _ranges(rule.get("ports"), rule.get("port_ranges"))
        exc = _ranges(rule.get("exclude_ports"), rule.get("exclude_port_ranges"))
        if protos is False or ports is False or exc is False or protos == []:
            return None   # can't tell which ports it closes (or it's ICMP only)
        return {"name": name, "kind": "block", "protos": protos, "ports": ports or None, "except": exc or None}
    if action in ALLOWS and rule.get("enabled") is not False:
        protos, ports = _protos(rule), _ranges(rule.get("ports"), rule.get("port_ranges"))
        if protos == []:
            return None   # ICMP only: opens no port
        exc = _ranges(rule.get("exclude_ports"), rule.get("exclude_port_ranges"))
        # what doesn't parse makes the allow wider, never narrower
        return {"name": name, "kind": "allow", "protos": protos or None, "ports": ports or None,
                "except": (exc or None) if ports else None}
    return None


class Index:
    """Rules by what their destination names, so each asset checks only the rules that could be its own."""

    def __init__(self, rules: list[dict], groups: dict[str, tuple[list, list]]):
        self.everyone, self.by_asset, self.by_label, self.skipped, self.label_allows = [], {}, {}, 0, False
        for raw in rules:
            c = compile_rule(raw)
            if c is None:
                continue
            allow = c["kind"] == "allow"
            dest = _endpoint(raw.get("destination"))
            assets = _ids(dest.get("asset_ids") or dest.get("assets"))
            sets = label_sets(dest.get("labels"))
            unsure = bool(dest.get("labels")) and not sets
            excludes = []
            for gid in _ids(dest.get("label_group_ids") or dest.get("label_groups")):
                inc, exc = groups.get(gid, ([], []))
                if not inc:          # unknown, or criteria we can't read: who it covers is unknown
                    unsure = True
                    self.skipped += 1
                    continue
                sets += inc
                excludes += exc
            if unsure and allow:
                self.everyone.append((c, None, ()))   # might be anyone
                continue
            if unsure:
                continue                              # a block for we don't know whom covers no one
            if not any(dest.get(k) for k in IDENTITY) or (allow and not assets and not sets):
                self.everyone.append((c, None, () if allow else tuple(excludes)))
                continue
            for a in assets:
                self.by_asset.setdefault(a, []).append((c, None, ()))
            for s in sets:
                self.by_label.setdefault(min(s), []).append((c, s, () if allow else tuple(excludes)))
                self.label_allows = self.label_allows or allow

    def for_asset(self, asset_id: str, labels: set[str] | None) -> list[dict]:
        """labels None: the asset's labels couldn't be read, so a label-scoped allow might be its own."""
        if labels is None and self.label_allows:
            return [OPEN_ALL]
        labels = labels or set()
        found, seen = [], set()
        cands = self.everyone + self.by_asset.get(asset_id, []) + [x for lid in labels for x in self.by_label.get(lid, [])]
        for c, need, excludes in cands:
            if need is not None and not need <= labels:
                continue
            if c["kind"] == "block" and any(e <= labels for e in excludes):
                continue
            if id(c) not in seen:
                seen.add(id(c))
                found.append(c)
        allows = [c for c in found if c["kind"] == "allow"]
        if len(allows) >= PER_DEVICE:
            return [OPEN_ALL]
        return allows + [c for c in found if c["kind"] == "block"][:PER_DEVICE - len(allows)]


def asset_labels(asset: dict) -> set[str] | None:
    """The asset's label ids, or None when the answer didn't carry them readably."""
    raw = asset.get("labels")
    if not isinstance(raw, list) or any(not (isinstance(x, dict) and x.get("id")) and not isinstance(x, str) for x in raw):
        return None
    return set(_ids(raw))


def enforced(asset: dict) -> bool:
    """Does the asset's agent say it enforces policy? Without that, a rule is only a plan for that host."""
    if str(asset.get("status") or "on").lower() in ("off", "deleted", "inactive"):
        return False
    agent = asset.get("agent")
    if not isinstance(agent, dict):
        return False
    for k, v in agent.items():
        if "enforce" in str(k).lower():
            if isinstance(v, dict):
                v = v.get("status") or v.get("state") or v.get("enabled")
            return v is True or str(v).lower() in ON
    return False


def groups_of(objects: list[dict]) -> dict[str, tuple[list, list]]:
    out = {}
    for g in objects:
        if isinstance(g, dict) and g.get("id"):
            out[str(g["id"])] = (label_sets(g.get("include_labels")), label_sets(g.get("exclude_labels")))
    return out


def per_device(index: Index, assets: list[dict], devices: dict[str, str]) -> tuple[dict[str, list], int]:
    """Rules per CTEM device, and how many assets weren't judged (no enforcing agent reported). A device two
    Guardicore assets map to isn't judged either: a block on a stale twin mustn't discount the live host."""
    count: dict[str, int] = {}
    for a in assets:
        d = devices.get(str(a.get("id") or ""))
        if d:
            count[d] = count.get(d, 0) + 1
    out, unjudged = {}, 0
    for a in assets:
        d = devices.get(str(a.get("id") or ""))
        if not d:
            continue
        if count[d] > 1:
            out[d] = [OPEN_ALL]
        elif not enforced(a):
            unjudged += 1
        else:
            out[d] = index.for_asset(str(a.get("id")), asset_labels(a))
    return out, unjudged


async def store(db, rules_by_device: dict[str, list[dict]]) -> int:
    """Replace Guardicore's rows; devices whose rules changed are scored again. Returns devices covered."""
    from sqlalchemy import delete, select

    from api.models.segmentation import DeviceSegmentation as S
    from api.scoring.dirty import mark_devices
    now = datetime.now(timezone.utc)
    keep = {d: r for d, r in rules_by_device.items() if any(x.get("kind") == "block" for x in r)}
    old = {d: r for d, r in (await db.execute(select(S.device_id, S.rules).where(S.source == SOURCE))).all()}
    changed = {d for d in old if d not in keep} | {d for d, r in keep.items() if old.get(d) != r}
    await db.execute(delete(S).where(S.source == SOURCE))
    db.add_all(S(device_id=d, source=SOURCE, rules=r, reported_at=now) for d, r in keep.items())
    if changed:
        await mark_devices(db, changed)
    await db.commit()
    log.info("Guardicore segmentation: %d devices with a block, %d changed", len(keep), len(changed))
    return len(keep)
