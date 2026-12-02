"""CrowdStrike Falcon module: host inventory + recent alerts, pulled from inside the network."""
import re
import time
import urllib.parse
from datetime import datetime, timedelta, timezone

import collector_common as cc
import collector_cs_alert as csa
import collector_cs_extras as cse
import collector_cs_hunt as csh
import collector_cs_policies as csp

KIND = "crowdstrike"
LABEL = "CrowdStrike Falcon"
SECRETS = {"client_secret": "CrowdStrike API client secret"}  # nosec B105 - prompt label
CLOUDS = {
    "us-1": "api.crowdstrike.com",
    "us-2": "api.us-2.crowdstrike.com",
    "eu-1": "api.eu-1.crowdstrike.com",
    "us-gov-1": "api.laggar.gcw.crowdstrike.com",
}
_ID = re.compile(r"^[0-9a-fA-F]{32}$")
ALERT_DAYS = 30


class _Falcon:
    def __init__(self, s, secret):
        self.base = f"https://{CLOUDS[s['cloud']]}"
        self.client_id, self.secret, self.cafile = s["client_id"], secret, s.get("ca_file")
        self.token, self.born = None, 0.0

    def _login(self):
        data = cc.url_json("POST", f"{self.base}/oauth2/token", cafile=self.cafile,
                           form={"client_id": self.client_id, "client_secret": self.secret["client_secret"]})
        self.token, self.born = data["access_token"], time.time()

    def call(self, method, path, body=None):
        if not self.token or time.time() - self.born > 25 * 60:  # tokens live 30 minutes
            self._login()
        for attempt in range(4):
            try:
                return cc.url_json(method, f"{self.base}{path}", body=body, cafile=self.cafile,
                                   headers={"Authorization": f"Bearer {self.token}"}) or {}
            except cc.HttpError as e:
                if e.status == 401 and attempt == 0:
                    self._login()
                elif e.status == 429 or e.status >= 500:
                    time.sleep(2 ** (attempt + 1))
                else:
                    raise
        raise RuntimeError(f"Falcon API kept failing on {path}")

    def write(self, method, path, body):
        """An alert update (collector_cs_actions): sent once, never retried on 5xx or 429, so a comment can't land twice."""
        if not self.token or time.time() - self.born > 25 * 60:
            self._login()
        try:
            return cc.url_json(method, f"{self.base}{path}", body=body, cafile=self.cafile,
                               headers={"Authorization": f"Bearer {self.token}"}) or {}
        except cc.HttpError as e:
            if e.status != 401:
                raise
        self._login()
        return cc.url_json(method, f"{self.base}{path}", body=body, cafile=self.cafile,
                           headers={"Authorization": f"Bearer {self.token}"}) or {}


def test(s, secret):
    _Falcon(s, secret).call("GET", "/devices/queries/devices/v1?limit=1")


def ask_settings():
    cc.say(f"\n== {LABEL} ==")
    cc.say("  needs an API client with Hosts: Read and Alerts: Read scopes")
    cc.say("  (Firewall management: Read and Device control policies: Read add the firewall / USB columns)")
    cloud = cc.ask(f"Falcon cloud ({', '.join(CLOUDS)})", default="us-1",
                   validate=lambda v: None if v in CLOUDS else "pick one of the listed clouds")
    cid = cc.ask("API client ID", validate=lambda v: None if _ID.match(v) else "client IDs are 32 hex chars")
    return {"cloud": cloud, "client_id": cid}


def probe(settings):
    # Public cloud API with a public CA; nothing to pin, just make sure it's a cloud we know
    if settings.get("cloud") not in CLOUDS:
        raise RuntimeError("unknown Falcon cloud")
    cc.say(f"  CrowdStrike: {CLOUDS[settings['cloud']]} (verified against the public CA store)")
    return {}, None


def _device_ids(api):
    ids, offset = [], ""
    while len(ids) < 2_000_000:
        q = f"/devices/queries/devices-scroll/v1?limit=5000{f'&offset={offset}' if offset else ''}"
        data = api.call("GET", q)
        batch = data.get("resources") or []
        ids.extend(batch)
        offset = ((data.get("meta") or {}).get("pagination") or {}).get("offset") or ""
        if not batch or not offset:
            return ids
    return ids


def _hidden_ids(api):
    """Hosts hidden in the Falcon console. The normal host searches leave them out, but a hidden host can still
    be contained or have a running sensor, so CTEM should know about it. Needs the same Hosts: Read scope."""
    ids, offset = [], 0
    while len(ids) < 2_000_000:
        try:
            data = api.call("GET", f"/devices/queries/devices-hidden/v1?limit=5000&offset={offset}")
        except cc.HttpError as e:
            if 400 <= e.status < 500 and e.status != 429:
                why = {404: "isn't available on this cloud", 403: "needs Hosts: Read"}.get(e.status, f"refused ({e})")
                cc.say(f"  CrowdStrike: hidden hosts API {why}; hidden hosts are skipped")
                return ids
            raise
        batch = [i for i in (data.get("resources") or []) if isinstance(i, str) and _ID.match(i)]
        ids.extend(batch)
        offset += len(batch)
        total = ((data.get("meta") or {}).get("pagination") or {}).get("total")
        if not batch or (isinstance(total, int) and offset >= total):
            return ids
    return ids


class _Logins:
    """Recent sign-ins per host, so a kiosk or password-reset account signing in last doesn't hide the owner."""
    # v1 first: it takes 100 hosts a call, while v2 refuses more than 10 (ten times the calls for the same answer).
    # v2 only once a cloud no longer has v1.
    PATHS = (("/devices/combined/devices/login-history/v1", 100), ("/devices/combined/devices/login-history/v2", 10))
    KEEP = 10

    def __init__(self, api):
        self.api, self.off, self.paths = api, False, list(self.PATHS)

    def _call(self, ids):
        while self.paths:
            path, size = self.paths[0]
            try:
                out = []
                for i in range(0, len(ids), size):
                    out += self.api.call("POST", path, {"ids": ids[i:i + size]}).get("resources") or []
                return out
            except cc.HttpError as e:
                if e.status in (400, 404):  # gone from this cloud, or a request it won't take: try the other one
                    cc.say(f"  CrowdStrike: login history {path.rsplit('/', 1)[-1]} refused: {e}")
                    self.paths.pop(0)
                    continue
                if 400 <= e.status < 500 and e.status != 429:
                    cc.say(f"  CrowdStrike: no access to login history ({e}); using the last sign-in only")
                    self.off = True
                    return []
                raise
        if not self.off:
            cc.say("  CrowdStrike: login history unavailable; using the last sign-in only")
        self.off = True
        return []

    def load(self, rows):
        out = {}
        ids = [d["device_id"] for d in rows if isinstance(d.get("device_id"), str) and _ID.match(d["device_id"])]
        for i in range(0, len(ids), 100):
            if self.off:
                break
            for r in self._call(ids[i:i + 100]):
                if isinstance(r, dict) and isinstance(r.get("device_id"), str):
                    out[r["device_id"]] = _recent(r.get("recent_logins"), self.KEEP)
        return out


def _recent(logins, keep):
    """Newest first, one entry per name."""
    rows = [x for x in (logins or []) if isinstance(x, dict)]
    rows.sort(key=lambda x: str(x.get("login_time") or ""), reverse=True)
    names, seen = [], set()
    for x in rows:
        n = _user(x.get("user_name"))
        if n and n.lower() not in seen:
            seen.add(n.lower())
            names.append(n)
        if len(names) == keep:
            break
    return names


def _device(d, policies=None, logins=None, hidden=False):
    did = d.get("device_id")
    seen = d.get("last_seen")
    return {"device_id": did if isinstance(did, str) and _ID.match(did) else None,
            "hostname": (d.get("hostname") or "")[:253] or None,
            "status": (d.get("status") or "")[:32] or None,
            "last_seen": seen if isinstance(seen, str) and len(seen) <= 40 else None,
            "hidden": bool(hidden or str(d.get("host_hidden_status") or "").lower() == "hidden"),
            "os_version": (d.get("os_version") or "")[:128] or None,
            "last_login_user": _user(d.get("last_login_user")),
            "product_type": (d.get("product_type_desc") or "")[:64] or None,
            "firewall_enabled": policies.firewall_on(d) if policies else None,
            "usb_storage_blocked": policies.usb_blocked(d) if policies else None,
            "prevention_policy_id": policies.prevention_of(d) if policies else None,
            "firewall_policy_id": policies.firewall_of(d) if policies else None,
            "usb_policy_id": policies.usb_of(d) if policies else None,
            "recent_logins": (logins or {}).get(d.get("device_id")) or None,
            # Where the machine is: its AD site, the public address it reaches the internet from, its LAN address
            "site_name": _txt(d.get("site_name"), 128), "machine_domain": _txt(d.get("machine_domain"), 253),
            "external_ip": _ip(d.get("external_ip")), "local_ip": _ip(d.get("local_ip")), "mac": _mac(d.get("mac_address")),
            "ou": [o for o in (_txt(x, 256) for x in (d.get("ou") or [])[:10] if isinstance(d.get("ou"), list)) if o] or None}


def _ip(v):
    import ipaddress
    try:
        return str(ipaddress.ip_address(str(v).strip())) if v else None
    except ValueError:
        return None


def _mac(v):
    v = str(v or "").strip().lower().replace("-", ":")
    return v if re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", v) else None


def _user(v):
    v = (v or "").strip() if isinstance(v, str) else ""
    return v[:256] if v and not any(ord(ch) < 32 for ch in v) else None


def _txt(v, cap):
    v = v.strip() if isinstance(v, str) else ""
    return v[:cap] if v and not any(ord(ch) < 32 for ch in v) else None


def _alert(a):
    """List fields plus the full detail (process tree, actions taken, IOCs, network, DNS); see collector_cs_alert."""
    return csa.summary(a) if isinstance(a, dict) else None


def _alert_query(offset, now=None):
    """Every alert from the last ALERT_DAYS days in any status, newest first, so status changes come through."""
    since = ((now or datetime.now(timezone.utc)) - timedelta(days=ALERT_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return "/alerts/queries/alerts/v2?" + urllib.parse.urlencode(
        {"limit": 1000, "offset": offset, "sort": "created_timestamp.desc", "filter": f"created_timestamp:>'{since}'"})


def collect(s, secret, state):
    api = _Falcon(s, secret)
    policies, history = csp.Policies(api), _Logins(api)
    posture = csp.Posture(api, state, s.get("client_id", "")[:8])
    ids = _device_ids(api)  # scroll cursors expire fast, so grab every id before shipping
    seen = set(ids)
    hidden = [i for i in _hidden_ids(api) if i not in seen]
    # visible hosts first: CTEM lets a live host win over a stale hidden record with the same name
    for group, is_hidden in ((ids, False), (hidden, True)):
        for i in range(0, len(group), 500):
            rows = api.call("POST", "/devices/entities/devices/v2", {"ids": group[i:i + 500]}).get("resources") or []
            if cse.on(s, "policies"):
                policies.load(rows)
            logins = history.load(rows)
            fresh = policies.new_policies()   # before the hosts that point at them
            if fresh:
                yield {"edr_policies": fresh}
            zta = posture.load([d.get("device_id") for d in rows if not is_hidden]) if cse.on(s, "posture") else {}
            yield {"devices": [_device(d, policies, logins, is_hidden) | ({"posture": zta[d["device_id"]]} if d.get("device_id") in zta else {})
                               for d in rows]}
    posture.done(state)
    if posture.note:
        policies.notes.append(posture.note)
    if hidden:
        cc.say(f"  CrowdStrike: {len(hidden)} hidden host(s) included")
    yield from csh.intel(api, s, state, policies.notes)   # before the telemetry it's matched against
    yield from cse.spotlight(api, s, state, policies.notes)
    yield from cse.discover(api, s, state, policies.notes)
    yield from csh.stream(api, s, state, policies.notes, s.get("ca_file"))
    yield from csh.fdr(s, secret, state, policies.notes)
    if policies.notes:
        yield {"warnings": list(dict.fromkeys(policies.notes))[:10]}
    if not cse.on(s, "alerts"):
        return
    again = [i for i in (s.get("refresh_ids") or []) if isinstance(i, str) and csa._ALERT_ID.match(i)][:500]
    for i in range(0, len(again), 500):   # alerts CTEM has without detail, asked for again by id
        rows = api.call("POST", "/alerts/entities/alerts/v2", {"composite_ids": again[i:i + 500]}).get("resources") or []
        if rows:
            yield {"detections": [x for x in map(_alert, rows) if x]}
    for offset in range(0, 10000, 1000):  # the alerts query endpoint stops at 10k
        found = api.call("GET", _alert_query(offset)).get("resources") or []
        if not found:
            return
        rows = api.call("POST", "/alerts/entities/alerts/v2", {"composite_ids": found}).get("resources") or []
        yield {"detections": [x for x in map(_alert, rows) if x]}
        if len(found) < 1000:
            return
