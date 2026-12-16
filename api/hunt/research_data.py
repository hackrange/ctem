"""What the Watch's research step reads, for a web destination nobody has identified. Everything comes from data the
deployment already has: the SIEM's own web proxy logs (the same index, sourcetype and field the finding was found
in, so nothing here is tied to one proxy vendor) and CTEM's own lists of approved vendors and SaaS apps.

  companions   the sites the same machines reach in the same days, ranked by how specific they are to those
               machines: an app's config poller shows up beside the app itself (monday.com beside a CloudFront
               address), while sites everyone visits rank low however many of the machines reach them
  verdicts     what the proxy itself says about the destination and its companions: category, class, action
  vendors      a companion (or the destination) matched to the third-party risk supplier list and the SaaS app
               inventory, with the supplier's tier and status and whether the app is sanctioned

Every search is read-only, built from validated names and quoted values, and passed through the hunt's own guard."""
from __future__ import annotations

import re
from dataclasses import dataclass

from api.hunt.spl_guard import quote_value, vet_spl

WINDOW = "-3d"
MAX_MACHINES = 40
MAX_CANDIDATES = 40
_FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,63}$")
_INDEX = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,79}$")
_SOURCETYPE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_:.\-]{0,99}$")
HOST = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
# Where a machine is named in web logs, most specific first; the destination's own field is never one of them
MACHINE_FIELDS = ("devicehostname", "src_host", "src_nt_host", "ComputerName", "client_host", "dvc_host",
                  "src_ip", "src", "c_ip", "clientip", "ClientIP", "user")
CATEGORY_FIELDS = ("urlcategory", "urlsupercategory", "urlclass", "appname", "appclass", "category",
                   "url_category", "action", "threatname", "riskscore")
# Shared hosting and CDNs: their names say nothing about whose app it is, so they're never "the app"
SHARED = ("cloudfront.net", "amazonaws.com", "akamaiedge.net", "akamaized.net", "akamai.net", "edgekey.net",
          "edgesuite.net", "azureedge.net", "azurefd.net", "windows.net", "fastly.net", "fastlylb.net",
          "cloudflare.net", "cloudflare.com", "googleusercontent.com", "googleapis.com", "gstatic.com",
          "b-cdn.net", "trafficmanager.net", "herokuapp.com", "vercel.app", "netlify.app")
_TWO_PART = {"co", "com", "org", "net", "gov", "ac", "edu"}
_SPL_TERM = re.compile(r"(?<![\w.])([A-Za-z_][A-Za-z0-9_.]{0,63})\s*=\s*\"?([A-Za-z0-9.-]{4,253})\"?")


@dataclass
class Target:
    host: str
    index: str
    sourcetype: str | None
    field: str
    machine: str


def base(host: str) -> str:
    """monday.com for app.monday.com; example.co.uk for www.example.co.uk."""
    parts = host.lower().rstrip(".").split(".")
    n = 3 if len(parts) >= 3 and parts[-2] in _TWO_PART and len(parts[-1]) == 2 else 2
    return ".".join(parts[-n:])


def shared(host: str) -> bool:
    return any(host == s or host.endswith("." + s) for s in SHARED)


def targets(issue: dict, lookups: list[dict]) -> list[Target]:
    """The web destinations a finding is about, with where its own searches found them."""
    text = " ".join(str(issue.get(k) or "") for k in ("title", "what_happened"))
    out: dict[str, Target] = {}
    for n in issue.get("lookups") or []:
        lk = lookups[n - 1] if isinstance(n, int) and 0 < n <= len(lookups) else None
        spl = str((lk or {}).get("spl") or "")
        idx = re.search(r"\bindex=(\"?)([A-Za-z0-9_-]+)\1(?=\s|$)", spl)   # the whole value, or nothing
        st = re.search(r"\bsourcetype=(\"?)([A-Za-z0-9_:.\-]+)\1(?=\s|$)", spl)
        if not idx or not _INDEX.match(idx.group(2)):
            continue
        cols = lk.get("columns") or []
        cols = cols if isinstance(cols, list) else re.findall(r"'([^']+)'", str(cols))
        for field, value in _SPL_TERM.findall(spl):
            host = value.lower()
            if field in ("index", "sourcetype", "source", "host") or not HOST.match(host) or host not in text.lower():
                continue
            machine = next((m for m in MACHINE_FIELDS if m in cols and m != field), None)
            if machine and host not in out and _FIELD.match(field):
                out[host] = Target(host, idx.group(2), st.group(2) if st and _SOURCETYPE.match(st.group(2)) else None,
                                   field, machine)
    return list(out.values())[:2]


def _where(t: Target) -> str:
    st = f" sourcetype={quote_value(t.sourcetype)}" if t.sourcetype else ""
    return f"search index={t.index}{st}"


def _in(field: str, values: list[str]) -> str:
    return f"{field} IN ({', '.join(quote_value(v) for v in values)})"


async def companions(splunk, t: Target) -> dict:
    """{"machines": n, "sites": [{"site", "machines", "share", "everyone", "specific"}]} for the same machines."""
    spl = vet_spl(f"{_where(t)} {t.field}={quote_value(t.host)} | stats count by {t.machine} | sort - count", MAX_MACHINES)
    machines = [str(r.get(t.machine)) for r in await splunk.run_search(spl, earliest=WINDOW, max_rows=MAX_MACHINES)
                if r.get(t.machine)]
    if len(machines) < 2:
        return {"machines": len(machines), "sites": []}
    spl = vet_spl(f"{_where(t)} {_in(t.machine, machines)} | stats dc({t.machine}) as machines by {t.field} "
                  f"| where machines>=2 | sort - machines", 400)
    seen: dict[str, int] = {}
    for r in await splunk.run_search(spl, earliest=WINDOW, max_rows=400):
        host = str(r.get(t.field) or "").lower()
        if HOST.match(host) and not shared(host) and base(host) != base(t.host):
            seen[host] = max(seen.get(host, 0), int(r.get("machines") or 0))
    top = sorted(seen, key=lambda h: -seen[h])[:MAX_CANDIDATES]
    if not top:
        return {"machines": len(machines), "sites": []}
    spl = vet_spl(f"{_where(t)} {_in(t.field, top)} | stats dc({t.machine}) as everyone by {t.field}", MAX_CANDIDATES)
    everyone = {str(r.get(t.field) or "").lower(): int(r.get("everyone") or 0)
                for r in await splunk.run_search(spl, earliest=WINDOW, max_rows=MAX_CANDIDATES)}
    by_site: dict[str, dict] = {}
    for host in top:
        b, mine, all_ = base(host), seen[host], max(everyone.get(host, 0), seen[host])
        cur = by_site.get(b)
        if cur is None or mine > cur["machines"]:
            by_site[b] = {"site": b, "example": host, "machines": mine, "everyone": all_}
    sites = []
    for s in by_site.values():
        share = s["machines"] / len(machines)
        s.update(share=round(share, 2), specific=round(share * s["machines"] / max(s["everyone"], 1), 3))
        if share >= 0.5:
            sites.append(s)
    sites.sort(key=lambda s: -s["specific"])
    return {"machines": len(machines), "sites": sites[:5]}


async def verdicts(splunk, t: Target, hosts: list[str]) -> list[dict]:
    """The proxy's own category, class and action for the destination and its companions."""
    want = [h for h in dict.fromkeys([t.host] + hosts) if HOST.match(h)][:6]
    vals = " ".join(f"values({f}) as {f}" for f in CATEGORY_FIELDS)
    terms = " OR ".join(f"{t.field}={quote_value(h)} OR {t.field}={quote_value('*.' + h)}" for h in want)
    spl = vet_spl(f"{_where(t)} ({terms}) | eval site=lower({t.field}) | stats count {vals} by site | sort - count", 30)
    out = []
    for r in await splunk.run_search(spl, earliest=WINDOW, max_rows=30):
        row = {"site": str(r.get("site") or "")[:253], "count": int(r.get("count") or 0)}
        for f in CATEGORY_FIELDS:
            v = r.get(f)
            v = v if isinstance(v, list) else [v] if v else []
            if v:
                row[f] = [str(x)[:80] for x in v[:4]]
        out.append(row)
    return out[:12]


def _words(name: str) -> set[str]:
    return {w for w in re.split(r"[^a-z0-9]+", (name or "").lower()) if len(w) >= 4}


async def vendors(db, hosts: list[str]) -> list[dict]:
    """Suppliers and SaaS apps whose name, or recorded website, matches a site. A website match is exact; a name
    match (the site's own name as a word of the supplier's) is labeled as such, since names can collide."""
    from sqlalchemy import select

    from api.models.identity import SaasAppRecord
    from api.models.risk import ThirdPartyRisk
    labels = {base(h).split(".")[0]: base(h) for h in hosts if HOST.match(h) and not shared(h)}
    labels = {k: v for k, v in labels.items() if len(k) >= 4}
    if not labels:
        return []
    out = []
    for s in (await db.execute(select(ThirdPartyRisk))).scalars():
        extra = s.extra if isinstance(s.extra, dict) else {}
        site = " ".join(str(extra.get(k) or "") for k in ("website", "domain", "url", "web_site")).lower()
        for label, b in labels.items():
            how = "website" if b in site else "name" if label in _words(s.supplier_name) or \
                re.sub(r"[^a-z0-9]", "", s.supplier_name.lower()) == label else None
            if how:
                out.append({"site": b, "kind": "supplier", "name": s.supplier_name[:120], "tier": s.tier,
                            "status": s.status, "grade": s.risk_grade, "match": how, "source": s.source})
    for a in (await db.execute(select(SaasAppRecord))).scalars():
        for label, b in labels.items():
            if label in _words(a.app_name) | _words(a.vendor or ""):
                out.append({"site": b, "kind": "saas_app", "name": a.app_name[:120], "vendor": (a.vendor or "")[:120],
                            "sanctioned": bool(a.is_sanctioned), "users": a.user_count, "match": "name", "source": a.source})
    out.sort(key=lambda v: (v["match"] != "website", v["kind"] != "supplier"))
    return out[:10]
