"""Guardicore segmentation rules, read with GETs only, compiled into the rules that cover each device
(api/models/segmentation.py) for scoring (api/scoring/segmentation.py).

Fails closed on purpose: anything not understood counts against a block and for an allow. A block counts only when
it's explicitly enabled, not a draft, unscheduled, from any source, aimed at the device itself (not narrowed to a
process, service, domain or subnet), with ports and protocols that all parse, on an asset whose agent reports it
enforces (the agent list's enforcement_mode). An allow counts whenever it might reach the device and sits in a section
that outranks blocks (OVERRIDE_ALLOW, OVERRIDE_AUTHENTICATE, or one we don't know); a plain ALLOW-section allow
loses to a block and is skipped."""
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
LIVE_STATES = {"UNCHANGED"}   # published as listed; CREATED isn't published yet, MODIFIED and DELETED are pending
# Sections an allow wins from: an override allow (or authenticate) beats blocks; a plain allow section loses to them
PLAIN_SECTIONS = {"ALLOW", "AUTHENTICATE", "ALERT", "BLOCK"}
PER_DEVICE = 300
SHOW_MAX = 200     # rules listed per device and direction on its Firewall tab; the rest are counted
PROGRAM = ("processes", "windows_services")
SHOW_ACTION = {"ALLOW": "Allow", "ALLOW_AND_ENCRYPT": "Allow", "BLOCK": "Block", "BLOCK_AND_ALERT": "Block", "ALERT": "Alert"}
SECTION = {"OVERRIDE_ALLOW": "override allow", "OVERRIDE_AUTHENTICATE": "override authenticate", "OVERRIDE_ALERT": "override alert",
           "OVERRIDE_BLOCK": "override block", "ALLOW": "allow", "AUTHENTICATE": "authenticate", "ALERT": "alert", "BLOCK": "block"}
STATE_NOTE = {"CREATED": "not published yet", "MODIFIED": "has unpublished changes", "DELETED": "deleted, not published yet"}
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
    section = str(rule.get("section_position") or "").upper()
    if action in ALLOWS and rule.get("enabled") is not False and section not in PLAIN_SECTIONS:
        protos, ports = _protos(rule), _ranges(rule.get("ports"), rule.get("port_ranges"))
        if protos == []:
            return None   # ICMP only: opens no port
        exc = _ranges(rule.get("exclude_ports"), rule.get("exclude_port_ranges"))
        # what doesn't parse makes the allow wider, never narrower
        return {"name": name, "kind": "allow", "protos": protos or None, "ports": ports or None,
                "except": (exc or None) if ports else None}
    return None


def _list(v) -> list:
    return v if isinstance(v, list) else []


def _clip(text: str, n: int) -> str:
    """Cut long text with a short hash of the whole, so two values that differ past the cut stay different."""
    import hashlib
    return text if len(text) <= n else f"{text[:n - 13]}... #{hashlib.sha256(text.encode()).hexdigest()[:8]}"


def _span(ports, ranges) -> str:
    """Ports as text, as the server gave them: "Any" when none."""
    out = [str(p) for p in ports if not isinstance(p, bool)] if isinstance(ports, list) else []
    for r in ranges if isinstance(ranges, list) else []:
        if isinstance(r, dict):
            lo, hi = r.get("start"), r.get("end")
            out.append(str(lo) if lo == hi else f"{lo}-{hi}")
    return _clip(", ".join(sorted(set(out), key=lambda x: (len(x.split("-")[0]), x))), 200) or "Any"


def show_rule(rule: dict) -> dict | None:
    """A rule as the Firewall tab lists it (who it reaches is added per side). Enabled rules only."""
    if not isinstance(rule, dict) or rule.get("enabled") is False:
        return None
    action = SHOW_ACTION.get(str(rule.get("action") or "").upper())
    if not action:
        return None
    protos = sorted({str(p).upper() for p in rule.get("ip_protocols") or [] if p}) if isinstance(rule.get("ip_protocols"), list) else []
    name = str(rule.get("ruleset_name") or rule.get("comments") or rule.get("id") or "unnamed")[:80]
    notes = [f"{SECTION.get(str(rule.get('section_position') or '').upper(), str(rule.get('section_position') or '').lower())} section"
             if rule.get("section_position") else "", "scheduled" if rule.get("schedule") else "",
             STATE_NOTE.get(str(rule.get("state") or "").upper(), "")]
    exc = _span(rule.get("exclude_ports"), rule.get("exclude_port_ranges"))
    return {"action": action, "protocol": ", ".join(p.title() if p == "ANY" else p for p in protos) or "Any",
            "ports": _span(rule.get("ports"), rule.get("port_ranges")) + (f" except {exc}" if exc != "Any" else ""),
            "name": name, "note": ", ".join(n for n in notes if n) or None}


def _label_text(sets: list[frozenset], names: dict) -> list[str]:
    return [" & ".join(sorted(names.get(i, f"label {i[:8]}") for i in s)) for s in sets]


def _prog(p) -> str | None:
    """A process name, or a Windows service ({"service_name", "display_name"})."""
    if isinstance(p, str):
        return p
    if isinstance(p, dict):
        v = p.get("display_name") or p.get("service_name")
        return str(v) if v else None
    return None


def describe(ep, names: dict) -> str:
    """The far end of a rule, in words: "Any", addresses, labels, groups, assets or domains."""
    ep = _endpoint(ep)
    parts = []
    parts += ["Any" if str(x) in ANY_NET else str(x) for x in _list(ep.get("subnets")) if isinstance(x, (str, int))]
    parts += _label_text(label_sets(ep.get("labels")), names)
    parts += [names.get(g, f"group {g[:8]}") for g in _ids(ep.get("label_group_ids") or ep.get("label_groups"))]
    parts += [names.get(a, f"asset {a[:8]}") for a in _ids(ep.get("asset_ids") or ep.get("assets"))]
    parts += [f"domain {d}" for d in _list(ep.get("domains")) if isinstance(d, str)]
    if ep.get("address_classification"):
        parts.append(str(ep["address_classification"]).lower().replace("_", " ") + " addresses")
    for k, word in (("processes", "process"), ("windows_services", "service")):
        parts += [f"{word} {_prog(p)}" for p in _list(ep.get(k)) if _prog(p)]
    if ep.get("user_group_ids") or ep.get("user_groups"):
        parts.append("some user groups")
    return _clip(", ".join(dict.fromkeys(parts)), 300) or "Any"


def describe_side(rule: dict, side: str, names: dict) -> dict:
    """direction, remote (the other end) and program (on this end) for an asset on the given side."""
    here = _endpoint(rule.get(side))
    other = rule.get("source" if side == "destination" else "destination")
    program = [_prog(p) for k in PROGRAM for p in _list(here.get(k)) if _prog(p)]
    return {"direction": "Inbound" if side == "destination" else "Outbound", "remote": describe(other, names),
            "program": _clip(", ".join(program), 200) or None}


def names_of(assets: list[dict], rules: list[dict], groups: list[dict]) -> dict[str, str]:
    """Label, group and asset ids by name, from what the server sent, so a rule reads "env: prod", not an id."""
    out = {}

    def label(x):
        if isinstance(x, dict) and x.get("id") and (x.get("key") or x.get("value") or x.get("name")):
            out[str(x["id"])] = (f"{x.get('key')}: {x.get('value')}" if x.get("key") else str(x.get("name") or x.get("value")))[:80]
    for a in assets:
        for x in _list(a.get("labels")):
            label(x)
        if a.get("id") and a.get("name"):
            out.setdefault(str(a["id"]), str(a["name"])[:80])
    for r in rules:
        for side in ("source", "destination"):
            ep = _endpoint(r.get(side) if isinstance(r, dict) else None)
            for k in ("label_groups", "assets"):
                for x in _list(ep.get(k)):
                    if isinstance(x, dict) and x.get("id") and x.get("name"):
                        out.setdefault(str(x["id"]), (f"group {x['name']}" if k == "label_groups" else str(x["name"]))[:80])
            labels = _endpoint(r.get(side) if isinstance(r, dict) else None).get("labels")
            for grp in _list(labels.get("or_labels")) if isinstance(labels, dict) else []:
                for x in _list(grp.get("and_labels")) if isinstance(grp, dict) else []:
                    label(x)
    for g in groups:
        if isinstance(g, dict) and g.get("id") and g.get("name"):
            out[str(g["id"])] = f"group {str(g['name'])[:70]}"
    return out


class Index:
    """Rules by what their destination names, so each asset checks only the rules that could be its own."""

    def __init__(self, rules: list[dict], groups: dict[str, tuple[list, list]], side: str = "destination",
                 compile=compile_rule, any_side: bool = True, names: dict | None = None, members: bool = False):
        """side: which end of a rule the asset must be on. compile: the stored form (compile_rule for scoring,
        show_rule for the Firewall tab). any_side False: a rule with nothing on that side reaches no one in
        particular, so it isn't listed (every host's outbound list would otherwise carry every any-source rule)."""
        self.scoring, self.more = compile is compile_rule, 0
        self.everyone, self.by_asset, self.by_label, self.skipped, self.label_allows = [], {}, {}, 0, False
        for raw in rules:
            c = compile(raw)
            if c is None:
                continue
            allow = c.get("kind") == "allow"
            dest = _endpoint(raw.get(side))
            if not self.scoring:
                c = {**c, **describe_side(raw, side, names or {})}
            assets = _ids(dest.get("asset_ids") or dest.get("assets"))
            sets = label_sets(dest.get("labels"))
            unsure = bool(dest.get("labels")) and not sets
            excludes = []
            for gid in _ids(dest.get("label_group_ids") or dest.get("label_groups")):
                inc, exc = groups.get(gid, ([], []))
                if members:          # Guardicore lists each asset's groups: membership decides, its excludes applied
                    sets.append(frozenset({member(gid)}))
                    continue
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
                if self.scoring or (any_side and not set(dest) - set(IDENTITY) - set(PROGRAM)):
                    self.everyone.append((c, None, () if allow else tuple(excludes)))
                else:
                    self.skipped += bool(set(dest) - set(IDENTITY) - set(PROGRAM))   # aimed by address: can't place it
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
            if c.get("kind") != "allow" and any(e <= labels for e in excludes):
                continue
            if id(c) not in seen:
                seen.add(id(c))
                found.append(c)
        if not self.scoring:
            self.more = max(0, len(found) - SHOW_MAX)
            return found[:SHOW_MAX]
        allows = [c for c in found if c["kind"] == "allow"]
        if len(allows) >= PER_DEVICE:
            return [OPEN_ALL]
        return allows + [c for c in found if c["kind"] == "block"][:PER_DEVICE - len(allows)]


def asset_labels(asset: dict) -> set[str] | None:
    """The asset's label ids, or None when the answer didn't carry them readably."""
    raw = asset.get("labels")
    if not isinstance(raw, list) or any(not (isinstance(x, dict) and x.get("id")) and not isinstance(x, str) for x in raw):
        return None
    return set(_ids(raw)) | {member(g) for g in _ids(asset.get("label_groups"))}


PAUSED = {"EnforcementPaused", "EnforcementOffline", "EnforcementModuleError", "EnforcementMissingKO", "EnforcementMissingIpf",
          "AgentStopped", "AgentUninstalled", "AgentMissing", "PartialPolicy", "OutdatedPolicy"}


def enforced(asset: dict) -> bool:
    """Does the asset's agent enforce policy right now? From the agent list of online agents (asset["_enforcement"]):
    mode Enforcing, no alert saying enforcement is paused, offline or partial. Without that, a rule is only a plan."""
    if str(asset.get("status") or "on").lower() != "on":
        return False
    ag = asset.get("_enforcement")
    if not isinstance(ag, dict):
        return False
    modes = {str(ag.get(k) or "").lower() for k in ("enforcement_mode", "enforcement_operating_mode") if ag.get(k)}
    alerts = set(map(str, _list(ag.get("alerts"))))
    return modes == {"enforcing"} and str(ag.get("status") or "ONLINE").upper() == "ONLINE" and not alerts & PAUSED


def _group_sets(v) -> list[frozenset]:
    """A label group's labels: {"or_labels": [{"and_labels": [...]}]} as written, or {name: [{"label_id"}...]}
    as the v4.0 list answers (each named part an AND set, the parts OR-ed)."""
    if isinstance(v, dict) and "or_labels" in v:
        return label_sets(v)
    out = []
    for part in v.values() if isinstance(v, dict) else []:
        ids = frozenset(str(x.get("label_id") or x.get("id")) for x in _list(part) if isinstance(x, dict) and (x.get("label_id") or x.get("id")))
        if ids:
            out.append(ids)
    return out


def member(gid: str) -> str:
    """The pseudo-label an asset carries for each label group Guardicore says it belongs to."""
    return f"group:{gid}"


def groups_of(objects: list[dict]) -> dict[str, tuple[list, list]]:
    out = {}
    for g in objects:
        if isinstance(g, dict) and g.get("id"):
            out[str(g["id"])] = (_group_sets(g.get("include_labels")), _group_sets(g.get("exclude_labels")))
    return out


def has_memberships(assets: list[dict]) -> bool:
    """Does the asset list say which label groups each asset is in? Then a group never needs guessing."""
    return any(isinstance(a.get("label_groups"), list) for a in assets)


def agents_of(objects: list[dict]) -> dict[str, dict]:
    return {str(a["asset_id"]): a for a in objects if isinstance(a, dict) and a.get("asset_id")}


def state_of(asset: dict) -> str:
    if enforced(asset):
        return "Enforced"
    ag = asset.get("_enforcement")
    if not isinstance(ag, dict):
        return "No agent reported"
    mode = ag.get("enforcement_operating_mode") or ag.get("enforcement_mode") or "unknown"
    return f"Not enforcing (agent mode {str(mode)[:30]}); the rules describe what it would do"


def views(rules: list[dict], groups_raw: list[dict], groups: dict, assets: list[dict], devices: dict[str, str]) -> dict[str, dict]:
    """Per CTEM device, what its Firewall tab lists for Guardicore: inbound rules aimed at it (or at anyone),
    outbound rules naming it as the source."""
    names = names_of(assets, rules, groups_raw)
    members = has_memberships(assets)
    inbound = Index(rules, groups, "destination", show_rule, True, names, members)
    outbound = Index(rules, groups, "source", show_rule, False, names, members)
    out: dict[str, dict] = {}
    for a in assets:
        d = devices.get(str(a.get("id") or ""))
        if not d:
            continue
        labels = asset_labels(a) or set()
        aid = str(a.get("id"))
        found = inbound.for_asset(aid, labels) + outbound.for_asset(aid, labels)
        more = inbound.more + outbound.more
        if d not in out:
            out[d] = {"state": state_of(a), "rules": found, "more": more}
            continue
        out[d]["more"] += more
        view, have = out[d], {_key(r) for r in out[d]["rules"]}
        if view["state"] != state_of(a):
            view["state"] = "Mixed (more than one Guardicore asset)"
        view["rules"] = view["rules"] + [r for r in found if _key(r) not in have]
    return out


def _key(r: dict) -> tuple:
    return tuple(r.get(k) for k in ("action", "direction", "protocol", "ports", "remote", "program", "name"))


VIEW_BYTES = 64_000   # stored per device; past it, the last rules are counted, not kept


def _fit(view: dict) -> dict:
    import json
    rules, more = list(view["rules"]), int(view.get("more") or 0)
    if len(rules) > 2 * SHOW_MAX:
        more, rules = more + len(rules) - 2 * SHOW_MAX, rules[:2 * SHOW_MAX]
    while rules and len(json.dumps(rules)) > VIEW_BYTES:
        cut = max(1, len(rules) // 10)
        more, rules = more + cut, rules[:-cut]
    return {"state": view["state"], "rules": rules, "more": more}


async def store_views(db, rows: dict[str, dict]) -> None:
    """Rewrite only the devices whose listing changed, and drop those no longer covered."""
    from sqlalchemy import delete, select

    from api.models.segmentation import DeviceRuleView as V
    now = datetime.now(timezone.utc)
    new = {d: _fit(v) for d, v in rows.items() if v["rules"]}
    old = {d: b for d, b in (await db.execute(select(V.device_id, V.body).where(V.source == SOURCE))).all()}
    stale = [d for d in old if d not in new or old[d] != new[d]]
    for i in range(0, len(stale), 500):
        await db.execute(delete(V).where(V.source == SOURCE, V.device_id.in_(stale[i:i + 500])))
    db.add_all(V(device_id=d, source=SOURCE, body=b, reported_at=now) for d, b in new.items() if old.get(d) != b)
    # unchanged rows are still current: their report time moves on without a rewrite of the body
    same = [d for d in new if old.get(d) == new[d]]
    from sqlalchemy import update
    for i in range(0, len(same), 500):
        await db.execute(update(V).where(V.source == SOURCE, V.device_id.in_(same[i:i + 500])).values(reported_at=now))
    await db.commit()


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
