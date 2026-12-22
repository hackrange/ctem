"""What the findings report and the RFI are built from: one vulnerability as its page shows it, and every affected
resource the person may see (the page's own endpoints, so the same permissions and asset scope apply), summed up by
environment, age and exposure. ai_facts() is the allow-list an AI may see: kinds and counts, never names, accounts,
addresses or hosts."""
from __future__ import annotations

import re
from collections import Counter

MAX_RESOURCES = 2000
PAGE = 500
AGE_BUCKETS = (("0-30 days", 30), ("31-90 days", 90), ("91-365 days", 365), ("Over a year", None))
ENVS = (("Production", r"prod|prd|live"), ("Disaster recovery", r"(?:^|[^a-z])dr(?:[^a-z]|$)|disaster"),
        ("Staging", r"stg|stage|staging|uat|preprod"), ("QA / test", r"(?:^|[^a-z])qa|test|tst"),
        ("Development", r"dev|sandbox|sbx"))
_GRADE = ("A", "B", "C", "D", "F")


def environment(*names) -> str:
    """A best guess from a resource's own name first, then its account's (prod, staging, QA, dev, DR): a staging bucket
    in an account named for production is staging. "Unknown" when nothing says."""
    for name in names:
        text = str(name or "").lower()
        for label, pattern in ENVS:
            if re.search(pattern, text):
                return label
    return "Unknown"


def _bucket(days) -> str:
    if not isinstance(days, (int, float)):
        return AGE_BUCKETS[-1][0]
    for label, top in AGE_BUCKETS:
        if top is None or days <= top:
            return label
    return AGE_BUCKETS[-1][0]


def category(v: dict, rows: list[dict]) -> str:
    """Which question bank fits: public cloud storage, other public cloud, any cloud, web, code, or infrastructure."""
    text = f"{v.get('title') or ''} {v.get('description') or ''}".lower()
    kinds = {str((r.get("details") or {}).get("resource_type") or "").lower() for r in rows}
    if v.get("domain") == "cloud":
        public = "public" in text or any("public" in ((r.get("details") or {}).get("signals") or []) for r in rows)
        storage = any(k in kinds for k in ("storagecontainer", "s3", "bucket", "blob")) or "storage" in text or "bucket" in text
        return "cloud_storage_public" if public and storage else "cloud_public" if public else "cloud"
    return v.get("domain") if v.get("domain") in ("web", "code") else "infra"


def resource(r: dict) -> dict:
    """One affected resource as the reports list it."""
    d = r.get("details") or {}
    name = d.get("resource") or r.get("hostname") or "unknown"
    acct = d.get("account") or ""
    return {"name": str(name)[:200], "type": d.get("resource_type") or r.get("os") or r.get("domain") or "",
            "account": " ".join(x for x in (acct, f"({d['account_id']})" if d.get("account_id") else "") if x)[:120],
            "region": d.get("region") or "", "env": environment(name, acct), "status": (r.get("status") or "").replace("_", " "),
            "grade": r.get("risk_grade") or r.get("device_grade") or "", "score": r.get("composite_score"),
            "age_days": r.get("age_days"), "past_sla": bool(r.get("past_sla")), "exposure": r.get("exposure") or "",
            "reach": r.get("reach") or "", "signals": [str(s) for s in d.get("signals") or []][:6],
            "ip": r.get("ip") or "", "user": r.get("user") or "",
            "urls": [u for u in d.get("public_urls") or [] if isinstance(u, dict) and str(u.get("url", "")).startswith(("https://", "http://"))]}


def summarize(v: dict, rows: list[dict]) -> dict:
    res = [resource(r) for r in rows]
    envs = Counter(x["env"] for x in res)
    heat: dict[str, Counter] = {}
    for x in res:
        heat.setdefault(x["env"], Counter())[_bucket(x["age_days"])] += 1
    fix = next(((r.get("details") or {}) for r in rows if (r.get("details") or {}).get("fix")), {})
    ages = [x["age_days"] for x in res if isinstance(x["age_days"], (int, float))]
    return {
        "vuln": v, "resources": res, "category": category(v, rows), "total": len(res),
        "by_env": envs.most_common(), "by_type": Counter(x["type"] or "unknown" for x in res).most_common(8),
        "by_account": Counter(x["account"] or "unknown" for x in res).most_common(8),
        "grades": Counter(x["grade"] for x in res if x["grade"] in _GRADE),
        "past_sla": sum(x["past_sla"] for x in res), "oldest_days": max(ages) if ages else None,
        "heat": {"rows": [e for e, _ in envs.most_common()], "cols": [b for b, _ in AGE_BUCKETS],
                 "cells": {e: dict(c) for e, c in heat.items()}},
        "fix_title": fix.get("fix_title"), "fix": fix.get("fix"), "fix_links": fix.get("fix_links") or [],
        "score_why": next(((r.get("details") or {}).get("score_why") for r in rows if (r.get("details") or {}).get("score_why")), None),
    }


def ai_facts(s: dict) -> dict:
    """What an AI may see: the check and the counts. No resource names, accounts, regions, addresses or people."""
    v = s["vuln"]
    return {
        "check": v.get("title"), "description": (v.get("description") or "")[:800], "tool": v.get("source_label") or v.get("source"),
        "kind": s["category"], "domain": v.get("domain"), "cve": v.get("cve_id"), "cvss": v.get("cvss_base"),
        "known_exploited": bool(v.get("is_kev")), "exploit_available": v.get("exploit_available"), "epss": v.get("epss_score"),
        "attack_vector": v.get("attack_vector"), "affected": s["total"], "by_environment": dict(s["by_env"]),
        "by_resource_type": dict(s["by_type"]), "accounts": len(s["by_account"]), "past_sla": s["past_sla"],
        "oldest_days": s["oldest_days"], "public_addresses": sum(1 for r in s["resources"] if r["urls"]), "signals": sorted({x for r in s["resources"] for x in r["signals"]})[:10],
        "tool_fix": (s.get("fix") or "")[:1200] if isinstance(s.get("fix"), str) else None,
    }


async def gather(db, user, vuln_id, only: set[str] | None = None) -> dict:
    """The vulnerability and its open affected resources, through the page's own endpoints (404 when it can't see it)."""
    from api.routes.vulns import get_vuln, list_vuln_findings
    v = await get_vuln(vuln_id=vuln_id, current_user=user, db=db, tag=None, _sla=None)
    rows: list[dict] = []
    while len(rows) < MAX_RESOURCES:
        page = await list_vuln_findings(vuln_id=vuln_id, current_user=user, db=db, status="active", q=None, tag=None,
                                        sort=None, order=None, limit=PAGE, offset=len(rows), _sla=None)
        rows += page["findings"]
        if len(page["findings"]) < PAGE:
            break
    if only is not None:   # a request for chosen devices names only those
        rows = [r for r in rows if str(r.get("device_id")) in only]
    return summarize(v, rows[:MAX_RESOURCES])
