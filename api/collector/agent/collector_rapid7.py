"""Rapid7 InsightVM Security Console module (v3 API, GET only): assets every run; software, findings and the vuln
catalog whole on their own clocks, and in between only for what changed (collector_rapid7_inc.py)."""
import base64
import re
import socket
import time

import collector_common as cc
import collector_rapid7_inc as inc

KIND = "rapid7_console"
LABEL = "Rapid7 InsightVM Security Console"
SECRETS = {"password": "Rapid7 console password"}  # nosec B105 - prompt label
# Each size divides the one before, so shrinking mid-list keeps the row position exact
SIZES = (200, 100, 50, 25)
TIMEOUT = 300
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_TAG_TYPES = {"custom", "location", "owner", "criticality"}


def _auth(s, secret):
    raw = f"{s['username']}:{secret['password']}".encode()
    return {"Authorization": "Basic " + base64.b64encode(raw).decode()}


def _get(s, secret, path):
    return cc.pinned_json("GET", s["host"], s["port"], path, headers=_auth(s, secret),
                          pin=s.get("pin"), cafile=s.get("ca_file"), timeout=TIMEOUT, kind=KIND)


def test(s, secret):
    _get(s, secret, "/api/3/assets?size=1&page=0")


def ask_settings():
    cc.say(f"\n== {LABEL} ==")
    host, port = cc.host_port(cc.ask("Console host (host or host:port)", validate=cc.check_host_port), 3780)
    return {"host": host, "port": port, "username": cc.ask("Console username"), "vuln_catalog_hours": 24}


def probe(settings):
    return {}, cc.tls_probe(settings["host"], settings["port"], "Rapid7 console")


def _pages(s, secret, path, query=""):
    """Page through a v3 list; a slow console gets smaller pages instead of a failed run. query: e.g. sort=added,DESC"""
    offset, i = 0, 0
    for _ in range(200_000):  # runaway guard
        size = SIZES[i]
        try:
            data = _get(s, secret, f"{path}?size={size}&page={offset // size}" + (f"&{query}" if query else "")) or {}
        except (TimeoutError, socket.timeout) as e:
            if i + 1 < len(SIZES):
                i += 1
                cc.say(f"  Rapid7 console slow on {path}; retrying with {SIZES[i]} per page")
                continue
            raise RuntimeError(f"Rapid7 console took over {TIMEOUT}s for {size} rows of {path}; "
                               "check console load or any proxy in front of it") from e
        rows = data.get("resources") or []
        yield rows
        offset += size
        info = data.get("page") or {}
        total = info.get("totalResources")
        if not rows or (total is not None and offset >= total) or \
                (total is None and offset // size >= info.get("totalPages", 1)):
            return


def _asset(a, tags=None):
    os_val = a.get("os")
    if isinstance(os_val, dict):
        os_val = os_val.get("name")
    out = {"hostName": (a.get("hostName") or "")[:253] or None, "ip": (a.get("ip") or "")[:45] or None,
           "os": str(os_val)[:256] if os_val else None}
    if tags is not None:  # None = couldn't read tags, so CTEM keeps what it has
        out["tags"] = tags.get(a.get("id"), [])[:100]
    return out if out["hostName"] or out["ip"] else None


def _tag_map(s, secret):
    """asset id -> [{type, name}] for every console tag (custom, location, owner, criticality)."""
    out = {}
    try:
        for rows in _pages(s, secret, "/api/3/tags"):
            for t in rows:
                tid, name, kind = t.get("id"), t.get("name"), str(t.get("type") or "custom").lower()
                if not isinstance(tid, int) or not isinstance(name, str) or kind not in _TAG_TYPES:
                    continue
                for aid in (_get(s, secret, f"/api/3/tags/{tid}/assets") or {}).get("resources") or []:
                    if isinstance(aid, int):
                        out.setdefault(aid, []).append({"type": kind, "name": name[:256]})
    except cc.HttpError as e:
        if e.status in (401, 403):
            cc.say("  Rapid7: this account can't read tags; asset tags are skipped")
            return None
        raise
    return out


def _score(block):
    try:
        val = float((block or {}).get("score"))
        return {"score": val} if 0 <= val <= 10 else None
    except (TypeError, ValueError):
        return None


def _vuln(v):
    cves = [c for c in (v.get("cves") or []) if isinstance(c, str) and _CVE.match(c)][:200]
    if not cves:
        return None
    cvss = v.get("cvss") or {}
    desc = v.get("description")
    text = desc.get("text") if isinstance(desc, dict) else desc
    return {"id": str(v.get("id") or "")[:256] or None, "title": (v.get("title") or "")[:512] or None, "cves": cves,
            "cvss": {"v2": _score(cvss.get("v2")), "v3": _score(cvss.get("v3"))},
            "description": {"text": str(text)[:20000]} if text else None,
            "severity": v.get("severity") if v.get("severity") in ("Critical", "Severe", "Moderate") else None}


CHUNK_ASSETS = 200   # assets read before their software is grouped and sent


def _sw_item(sw):
    cpe = sw.get("cpe")
    return {k: (str(v)[:256] if v is not None else None) for k, v in (
        ("vendor", sw.get("vendor")), ("product", sw.get("product") or sw.get("description")),
        ("family", sw.get("family")), ("type", sw.get("type")),
        ("cpe", cpe.get("v2.3") or cpe.get("v2.2") if isinstance(cpe, dict) else cpe))} | {
        "version": str(sw.get("version") or "")[:128]}


def _software(s, secret, names, read=None):
    """Each asset's software (the console lists it per asset), grouped by product and version with the hosts
    it's on, in batches small enough to upload; a string is a warning for CTEM. names: console asset id -> hostname or IP, from the asset pass."""
    group, refs, done, found = {}, 0, 0, 0

    def flush():
        items = list(group.values())
        for i in range(0, len(items), 500):
            yield items[i:i + 500]
        group.clear()

    for aid, host in names.items():
        try:
            rows = (_get(s, secret, f"/api/3/assets/{aid}/software") or {}).get("resources") or []
        except cc.HttpError as e:
            if e.status in (401, 403):
                msg = "the console account can't read asset software, so software was skipped"
                cc.say(f"  Rapid7: {msg}")
                yield msg   # a warning for CTEM's integration card, not just this box's log
                return
            if e.status == 404:
                continue   # the asset went away since the asset pass
            raise
        if read is not None:
            read.append(host)   # this host's software is now whole in CTEM's eyes, none included
        for sw in rows:
            if not isinstance(sw, dict):
                continue
            found += 1
            it = _sw_item(sw)
            key = (it["vendor"], it["product"], it["family"], it["version"])
            hosts = group.setdefault(key, it | {"hosts": []})["hosts"]
            if len(hosts) < 5000:
                hosts.append(host)
                refs += 1
        done += 1
        if done % 1000 == 0:   # a long pass says it's working (the journal shows it)
            cc.say(f"  Rapid7: software, {done:,} of {len(names):,} assets read")
        if done % CHUNK_ASSETS == 0 or refs >= 40000:
            yield from flush()
            refs = 0
    yield from flush()
    if names and not found:
        msg = f"the console returned no software for any of {len(names):,} assets"
        cc.say(f"  Rapid7: {msg}")
        yield msg


RETRY_HOURS = 6   # a pass that sent nothing (no access, or no software) is tried again this much later


def _software_due(s, secret, state, names, scans):
    """Software every software_hours (24 by default; 0 turns it off), whole, after the assets so every install maps to
    one; it counts as done only when software was sent, and a pass that sent none is retried in RETRY_HOURS. In
    between, each run re-reads only hosts scanned since the last pass and says so, so CTEM prunes just those."""
    hours = float(s.get("software_hours", 24) or 0)
    if hours <= 0 or str(s.get("software", "on")).lower() in ("off", "0", "false", "no"):
        return
    done, tried = f"rapid7_software_sent_at:{s['host']}", f"rapid7_software_tried_at:{s['host']}"
    inc_at = f"rapid7_software_inc_at:{s['host']}"
    now = time.time()
    if now - float(state.get(done, 0)) >= hours * 3600 and now - float(state.get(tried, 0)) >= RETRY_HOURS * 3600:
        sent = False
        for part in _software(s, secret, names):
            if isinstance(part, str):
                yield {"warnings": [part]}
            else:
                sent = True
                yield {"software": part}
        state[tried] = now
        if sent:
            state[done] = state[inc_at] = now
        return
    if not state.get(done):
        return   # no whole pass yet: nothing to be incremental against
    targets = inc.scanned_since(scans, names, float(state.get(inc_at) or state[done]))
    if targets:
        read = []
        yield {"software_partial": True}   # first, so CTEM knows before any of it lands
        for part in _software(s, secret, targets, read):
            yield {"warnings": [part]} if isinstance(part, str) else {"software_partial": True, "software": part}
        for i in range(0, len(read), 1000):
            yield {"software_partial": True, "software_hosts": read[i:i + 1000]}
    state[inc_at] = now


def _findings_due(s, secret, state, names, scans):
    mode, since = inc.findings_due(s, state, s["host"])
    if mode is None:
        return
    now = time.time()
    targets = names if mode == "full" else inc.scanned_since(scans, names, since)
    cc.say(f"  Rapid7: findings ({'every host' if mode == 'full' else 'hosts scanned since the last pass'}), {len(targets):,}")
    for part in inc.findings(s, secret, _pages, targets, scans):
        yield {"warnings": [part]} if isinstance(part, str) else part
    state[f"rapid7_findings_at:{s['host']}"] = now
    if mode == "full":
        state[f"rapid7_findings_full_at:{s['host']}"] = now


def _catalog_due(s, secret, state):
    """The whole catalog every vuln_catalog_hours (it's huge and barely changes); in between, the newest additions."""
    key, day_key = f"rapid7_vulns_at:{s['host']}", f"rapid7_vulns_day:{s['host']}"
    today = time.strftime("%Y-%m-%d", time.gmtime())
    if time.time() - float(state.get(key, 0)) < float(s.get("vuln_catalog_hours", 24)) * 3600:
        if state.get(day_key):
            for part in inc.catalog_since(s, secret, _pages, _vuln, state[day_key]):
                yield {"warnings": [part]} if isinstance(part, str) else {"vulnerabilities": part}
            state[day_key] = today
        return
    seen = 0
    for rows in _pages(s, secret, "/api/3/vulnerabilities"):
        seen += len(rows)
        if seen % 10000 < len(rows):   # the catalog takes a while; say so in the journal
            cc.say(f"  Rapid7: vulnerability catalog, {seen:,} read")
        yield {"vulnerabilities": [v for v in map(_vuln, rows) if v]}
    cc.say(f"  Rapid7: vulnerability catalog done, {seen:,}")
    state[key], state[day_key] = time.time(), today


def collect(s, secret, state):
    tags = _tag_map(s, secret)
    names, scans = {}, {}   # console asset id -> hostname or IP, and -> its latest scan
    pkey, fkey = f"rapid7_asset_prints:{s['host']}", f"rapid7_hosts_full_at:{s['host']}"
    every = time.time() - float(state.get(fkey, 0)) >= inc.HOSTS_FULL_HOURS * 3600
    prints, fresh, started = dict(state.get(pkey) or {}), {}, time.time()
    for rows in _pages(s, secret, "/api/3/assets"):
        out = []
        for r in rows:
            if isinstance(r.get("id"), int) and (r.get("hostName") or r.get("ip")):
                names[r["id"]] = str(r.get("hostName") or r.get("ip"))[:253]
                scans[r["id"]] = inc.last_scan(r)
            a = _asset(r, tags)
            if a is None:
                continue
            fp = inc.fingerprint(a)
            if every or prints.get(str(r.get("id"))) != fp:   # unchanged hosts stay as CTEM has them
                out.append(a)
            fresh[str(r.get("id"))] = fp
        if out:
            yield {"assets": out}
    state[pkey] = fresh
    if every:
        state[fkey] = started
    yield from _software_due(s, secret, state, names, scans)
    yield from _findings_due(s, secret, state, names, scans)
    yield from _catalog_due(s, secret, state)
