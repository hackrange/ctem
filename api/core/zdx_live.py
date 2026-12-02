"""Live ZDX (Zscaler Digital Experience) telemetry for one device, for troubleshooting a user's network trouble on the
asset's Zscaler tab: app scores, device health, adapters and events (the overview), then one app's probes and the
cloud path hop by hop (on click). GETs only, through the Zscaler connector's allow-list; ZDX answers for at most a
two-hour window. Each answer is reduced to the fields listed here: hop MACs, adapter GUIDs and anything not named are
dropped."""
from __future__ import annotations

import time

WINDOW_S = 2 * 3600   # ZDX refuses a longer window
NET = ("net_type", "status", "ipv4", "ipv6", "dns_srvs", "dns_suffix", "gateway", "ssid", "signal_quality", "wifi_adapter_type",
       "band", "channel", "speed")
HW = ("hw_model", "hw_type", "cpu_model", "num_cores", "tot_mem", "disk_size")
SW = ("os_name", "os_ver", "os_build", "client_conn_ver", "zdx_ver")
EVENT = ("category", "name", "display_name", "prev", "curr", "type")
LEG = {"client": "This machine", "egress": "Network egress", "zen": "Zscaler service edge", "server": "App"}


def _s(v, n: int = 120):
    return None if v in (None, "") else str(v)[:n]


def _num(v):
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return None if f < 0 else round(f, 2)   # ZDX sends -1 for "no data"


def window() -> dict:
    now = int(time.time())
    return {"from": now - WINDOW_S, "to": now}


def _last(points) -> float | None:
    vals = [_num(p.get("value")) for p in points or [] if isinstance(p, dict)]
    vals = [v for v in vals if v is not None]
    return vals[-1] if vals else None


def device(raw: dict | None, people: bool) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    hw, sw = raw.get("hardware") or {}, raw.get("software") or {}
    nets = [n for n in raw.get("network") or [] if isinstance(n, dict)]
    return {"hardware": {k: _s(hw.get(k)) for k in HW}, "software": {k: _s(sw.get(k)) for k in SW},
            "user": _s(sw.get("user")) if people else None,
            "adapters": [{k: _s(n.get(k), 200) for k in NET if n.get(k) not in (None, "")} for n in nets[:12]]}


def apps(raw) -> list[dict]:
    rows = [{"id": _s(a.get("id"), 20), "name": _s(a.get("name")), "score": _num(a.get("score"))}
            for a in raw or [] if isinstance(a, dict) and str(a.get("id") or "").isdigit()]
    return sorted(rows[:60], key=lambda a: (a["score"] is None, a["score"] if a["score"] is not None else 0))


def health(raw) -> list[dict]:
    out = []
    for c in raw or []:
        if not isinstance(c, dict):
            continue
        for inst in (c.get("instances") or [])[:10]:
            for m in (inst.get("metrics") or [])[:10] if isinstance(inst, dict) else []:
                if isinstance(m, dict):
                    out.append({"category": _s(c.get("category"), 30), "instance": _s(inst.get("name"), 80),
                                "metric": _s(m.get("metric"), 30), "unit": _s(m.get("unit"), 10), "last": _last(m.get("datapoints"))})
    return out[:60]


def events(raw) -> list[dict]:
    out = []
    for e in raw or []:
        if not isinstance(e, dict):
            continue
        at = e.get("timestamp")
        for x in (e.get("instances") or [e])[:20]:
            if isinstance(x, dict):
                out.append({"at": at, **{k: _s(x.get(k), 160) for k in EVENT if x.get(k) not in (None, "")}})
    return out[:100]


def probes(web, web_metrics, path_list, path) -> dict:
    """One app: its web probe (page fetch, first byte, DNS, availability) and the newest cloud path, leg by leg."""
    w = next((p for p in web or [] if isinstance(p, dict)), {})
    metrics = {_s(m.get("metric"), 30): {"unit": _s(m.get("unit"), 10), "last": _last(m.get("datapoints"))}
               for m in web_metrics or [] if isinstance(m, dict)}
    cp = next((p for p in path_list or [] if isinstance(p, dict)), {})
    newest = next((p for p in reversed(path or []) if isinstance(p, dict)), {})
    legs = []
    for leg in (newest.get("cloudpath") or [])[:6]:
        if not isinstance(leg, dict):
            continue
        hops = []
        for h in (leg.get("hops") or [])[:40]:
            if isinstance(h, dict):
                sent, got = _num(h.get("pkt_sent")), _num(h.get("pkt_rcvd"))
                hops.append({"ip": _s(h.get("ip"), 64), "avg_ms": _num(h.get("latency_avg")), "max_ms": _num(h.get("latency_max")),
                             "loss_pct": round(100 * (sent - got) / sent, 1) if sent and got is not None else None})
        legs.append({"from": LEG.get(str(leg.get("src")), _s(leg.get("src"), 30)), "to": LEG.get(str(leg.get("dst")), _s(leg.get("dst"), 30)),
                     "latency_ms": _num(leg.get("latency")), "loss_pct": _num(leg.get("loss")), "hops": hops,
                     "silent_hops": _num(leg.get("num_unresp_hops"))})
    return {"web_probe": _s(w.get("name")), "avg_page_fetch_ms": _num(w.get("avg_pft")), "avg_score": _num(w.get("avg_score")),
            "metrics": metrics, "path_probe": _s(cp.get("name")), "path_at": newest.get("timestamp"), "legs": legs}
