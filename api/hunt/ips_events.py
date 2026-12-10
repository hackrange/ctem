"""Investigate: a firewall or IPS alert from the SIEM whose notable kept only the source. Read-only searches of the
firewall's own events (Splunk's standard intrusion fields: signature, signature_id, dest, dest_port, action, dvc,
with common vendor names as a fallback) answer what was hit, where, on which ports, and whether it was let through;
a second search sizes what the source did that day (how many hosts and ports), which tells a scan from a single
attempt. Both ends are named from CTEM's inventory, and a listed authorized scanner is said by name.

Values put in a search are the source address (parsed as an IP) and index names already validated by the caller;
the rows only ever fill facts, and the notable's description text is never read."""
from __future__ import annotations

import ipaddress
import re

ROWS, SWEEP_HOSTS, SWEEP_PORTS = 25, 10, 50
_SIG = re.compile(r"^[\w .:/()+,-]{1,200}$")
_REF = re.compile(r"^https://(www\.)?fortiguard\.com/|^https?://www\.fortinet\.com/ids/|^https://(www\.)?cve\.org/", re.I)
_BLOCKED = re.compile(r"block|deny|denied|drop|reset|prevent", re.I)


def _ip(v) -> str | None:
    if "%" in str(v or ""):
        return None   # an IPv6 zone id can hold any text, quotes included
    try:
        return str(ipaddress.ip_address(str(v or "").strip()))
    except ValueError:
        return None


def _vals(v, n: int = 10) -> list[str]:
    vs = v if isinstance(v, list) else [v] if v not in (None, "") else []
    return [str(x)[:80] for x in vs[:n]]


def searches(src: str, idx: list[str], when: int) -> dict:
    """name -> (spl, earliest, latest)."""
    base = "(" + " OR ".join(f"index={i}" for i in idx) + ")"
    who = f'(src="{src}" OR src_ip="{src}" OR srcip="{src}")'
    return {
        "ips": (f"search {base} {who} (signature=* OR attack=*) | eval sig=coalesce(signature, attack), "
                f"sid=coalesce(signature_id, attackid), d=coalesce(dest_ip, dest, dstip), port=coalesce(dest_port, dstport), "
                f"act=coalesce(action, vendor_action), dev=coalesce(dvc, devname), svc=coalesce(service, app), r=coalesce(ref, url) "
                f"| stats count min(_time) as first max(_time) as last values(port) as ports values(act) as actions "
                f"values(svc) as service values(dev) as device values(r) as ref values(index) as idx by sig sid d "
                f"| sort - count | head {ROWS}", when - 3600, when + 600),
        # every signature event, not just the rows shown: one let through among many blocked still counts
        "allowed": (f"search {base} {who} (signature=* OR attack=*) | eval act=lower(coalesce(action, vendor_action, \"\")) "
                    f"| stats count count(eval(NOT match(act, \"block|deny|drop|reset|prevent\"))) as allowed", when - 3600, when + 600),
        "sweep": (f"search {base} {who} | eval d=coalesce(dest_ip, dest, dstip), port=coalesce(dest_port, dstport) "
                  f"| stats dc(d) as hosts dc(port) as ports count", when - 86400, when + 600),
    }


async def _named(db, ip: str | None) -> dict | None:
    if not ip:
        return None
    from api.hunt import ctem_data
    d = (await ctem_data.lookup(db, "devices", {"ip": ip}, 1) or [None])[0]
    return {"ip": ip, "hostname": d.get("hostname"), "type": d.get("device_type"), "os": d.get("os"),
            "edr": bool(d.get("edr_active"))} if d else {"ip": ip}


async def examine(db, item: dict, s: dict, idx: list[str], one) -> dict | None:
    """None when the alert has no source address or the firewall has no matching events."""
    src = _ip(s.get("src"))
    if not src or not idx or not s.get("when"):
        return None
    q = searches(src, idx, s["when"])
    rows = (await one("ips", *q["ips"]))[1]
    hits, skipped = [], 0
    for r in rows:
        sig = str(r.get("sig") or "")
        if not _SIG.match(sig):
            skipped += 1
            continue
        refs = [re.sub(r"^http://www\.fortinet\.com/", "https://www.fortinet.com/", x, flags=re.I) for x in _vals(r.get("ref"))]
        refs = [x for x in refs if _REF.match(x) and x.lower().startswith("https://")]
        hits.append({"signature": sig, "id": str(r.get("sid") or "")[:20] or None, "dest": _ip(r.get("d")),
                     "ports": _vals(r.get("ports")), "actions": _vals(r.get("actions")), "service": _vals(r.get("service"), 5),
                     "device": _vals(r.get("device"), 3), "count": str(r.get("count") or ""), "first": r.get("first"),
                     "last": r.get("last"), "advisory": refs[0] if refs else None})
    if not hits:
        return None
    sweep = ((await one("sweep", *q["sweep"]))[1] or [{}])[0]
    try:
        hosts, ports = int(float(sweep.get("hosts") or 0)), int(float(sweep.get("ports") or 0))
    except (TypeError, ValueError):
        hosts = ports = 0
    from api.core import authorized_scanners as sc
    scanners = await sc.load(db)
    listed = next((e for e in scanners if sc._is_ip_in(src, e)), None)
    source = await _named(db, src)
    dests = [await _named(db, d) for d in sorted({h["dest"] for h in hits if h["dest"]})[:5]]
    tally = ((await one("allowed", *q["allowed"]))[1] or [{}])[0]
    try:
        allowed, total = int(float(tally.get("allowed"))), int(float(tally.get("count")))
    except (TypeError, ValueError):
        allowed, total = None, 0
    # blocked only when Splunk counted every event blocked and every row was read: anything unread is "not blocked"
    blocked = allowed == 0 and total > 0 and not skipped and len(rows) < ROWS and \
        all(h["actions"] and all(_BLOCKED.search(a) for a in h["actions"]) for h in hits)
    scan = hosts >= SWEEP_HOSTS or ports >= SWEEP_PORTS
    out = {"source": source, "dests": dests, "hits": hits, "sweep": {"hosts": hosts, "ports": ports, "events": sweep.get("count")},
           "blocked": blocked, "scan": scan, "scanner": listed["label"] if listed else None}
    out["writeup"] = writeup(out)
    return out


def _who(d: dict | None) -> str:
    if not d:
        return "an unknown address"
    named = d.get("hostname") and str(d["hostname"]).lower() != d["ip"]
    return f"{d['hostname']} ({d['ip']})" if named else d["ip"]


def writeup(r: dict) -> dict:
    hits, sw = r["hits"], r["sweep"]
    sigs = sorted({h["signature"] for h in hits})
    dest_txt = ", ".join(_who(d) for d in r["dests"]) or "addresses the firewall didn't name"
    let = "blocked it" if r["blocked"] else "let it through (detected, not blocked)" if not any(
        any(_BLOCKED.search(a) for a in h["actions"]) for h in hits) else "blocked some of it"
    if r["scanner"] and r["scan"]:   # an address alone can be forged on a one-way packet; a scan's size can't
        verdict = f"Likely your authorized scanner ({r['scanner']}) at work, not an attack"
    elif r["scan"]:
        verdict = "Looks like a scan: the source touched many hosts or ports that day"
    elif r["blocked"]:
        verdict = "Blocked by the firewall"
    else:
        verdict = "Let through by the firewall: check the destination"
    happened = (f"The firewall's intrusion prevention saw {_who(r['source'])} send traffic matching {', '.join(sigs[:3])}"
                f"{' and more' if len(sigs) > 3 else ''} to {dest_txt}, and {let}.")
    evidence = [f"{h['signature']} -> {h['dest'] or '?'} on port {', '.join(h['ports']) or '?'}"
                f"{' (' + ', '.join(h['service']) + ')' if h['service'] else ''}: {h['count']} times, {', '.join(h['actions']) or 'action unknown'}"
                f"{', firewall ' + ', '.join(h['device']) if h['device'] else ''}" for h in hits[:8]]
    evidence.append(f"That day the source reached {sw['hosts']} host{'s' if sw['hosts'] != 1 else ''} on {sw['ports']} "
                    f"port{'s' if sw['ports'] != 1 else ''} ({sw.get('events') or 0} firewall events)")
    if r["source"] and r["source"].get("hostname"):
        evidence.append(f"Source in your inventory: {r['source']['hostname']}"
                        f"{', ' + r['source']['type'] if r['source'].get('type') else ''}{', ' + r['source']['os'] if r['source'].get('os') else ''}")
    if r["scanner"]:
        evidence.append(f"The source is listed under Authorized scanners as {r['scanner']}")
    unseen = []
    if not (r["source"] or {}).get("hostname") or str(r["source"]["hostname"]).lower() == r["source"]["ip"]:
        unseen.append("The source address isn't a computer in your inventory")
    if not any(h["advisory"] for h in hits):
        unseen.append("No vendor advisory link in the firewall's events")
    hand = []
    if r["scanner"] or r["scan"]:
        hand.append("Confirm a scan was scheduled for that time with whoever runs the scanner")
        if not r["scanner"] and (r["source"] or {}).get("hostname"):
            hand.append("If it is your scanner, add it under Admin > Risk model > Authorized scanners")
    if not r["blocked"]:
        hand.append("Check that the destination is patched for the signature (see the vendor advisory)")
    return {"verdict": verdict, "happened": happened, "evidence": evidence, "concerns": [], "unseen": unseen,
            "check_by_hand": hand, "advisories": sorted({h["advisory"] for h in hits if h["advisory"]})[:5]}
