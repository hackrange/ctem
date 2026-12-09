"""The Priority Calculator's inputs for Code, Web apps and Cloud, from evidence the syncs already store: pure rules,
no database. api/core/priority_refresh.py runs them over the open findings and keeps the results in plain columns
(api/models/priority.py), because the facts they read sit in encrypted finding details.

Each value carries a short source label, so nothing is shown without where it came from. Rules (evidence over theory):

- Exploitation: the vulnerability-level signals stay in api/core/priority_signals.py. Per finding, a credential the
  code review tool verified as live, and a web attack the scanner carried out (proof plus the value it sent), are a
  proof of concept. Likelihood ratings, AI validation and EPSS are predictions and never raise it. A "not exploitable"
  validation is only an annotation. Cloud configuration checks have no exploit evidence: always None.
- Exposure: Code follows the repository (behind a live site), except a package the code is unlikely to call or a
  development-only dependency (Internal), and a secret, which is External only in a public repository. Web follows the
  site. Cloud is External on port evidence or an open public-state check (api/cloud/public_state.py).
- Criticality (Data sensitivity for Code and Web apps): an admin's asset criticality always wins (applied at query
  time). Otherwise High when the repository holds regulated or sensitive data, Low for non-production or public-only,
  and for Cloud the account classification an admin set. Anything else stays unknown and gets a range, never Medium."""
from __future__ import annotations

from api.core import vuln_type_conds as vt

LEVELS = ("High", "Medium", "Low")
# What the code review tool says a repository holds that makes it High (regulated or sensitive data)
SENSITIVE = {"pci": "PCI", "pii": "PII", "phi": "PHI", "cui": "CUI", "sox": "SOX", "customer data": "Customer Data",
             "login": "Login"}
NON_PRODUCTION = {"dev", "development", "qa", "test", "testing", "stage", "staging", "uat"}

SRC_LIVE_SECRET = "a live credential the code review tool verified"  # nosec B105 -- a label, not a credential
SRC_ATTACK_PROOF = "the scanner carried out the attack"
SRC_ACCOUNT = "your account classification"


def _low(v) -> str:
    return " ".join(str(v or "").split()).lower()


def category(source: str | None, source_vuln_id: str | None) -> str | None:
    """sast, package, secret, iac, or None for a code finding we can't tell."""
    label = vt.category_of(source, source_vuln_id)
    return {v: k for k, v in vt.CATEGORIES.items()}.get(label) if label else None


def finding_poc(domain: str, details: dict | None) -> str | None:
    """The source label when this finding itself is a proof of concept, else None."""
    d = details if isinstance(details, dict) else {}
    if domain == "code":
        s = d.get("secret") if isinstance(d.get("secret"), dict) else {}
        if s.get("verified") is True and _low(s.get("status")) == "verified":
            return SRC_LIVE_SECRET   # expired, unchecked or attempted credentials are not live
    elif domain == "web":
        if str(d.get("proof") or "").strip() and str(d.get("attack_value") or "").strip():
            return SRC_ATTACK_PROOF   # a configuration check's "proof" has no attack value
    return None


def not_exploitable(details: dict | None) -> bool:
    """The tool's validation says not exploitable: shown next to the result, never applied to it."""
    v = (details or {}).get("validation") if isinstance(details, dict) else None
    return isinstance(v, dict) and _low(v.get("rating")).replace("_", " ") == "not exploitable"


def reach(details: dict | None, is_reachable: bool | None = None) -> str | None:
    """The reachability verdict (reachable, unlikely, unknown), for a chip next to the result."""
    r = (details or {}).get("reachability") if isinstance(details, dict) else None
    verdict = _low((r or {}).get("verdict")) if isinstance(r, dict) else ""
    if verdict in ("reachable", "unlikely", "unknown"):
        return verdict
    return {True: "reachable", False: "unlikely"}.get(is_reachable)


def code_exposure(device_exposed: bool, cat: str | None, details: dict | None,
                  is_reachable: bool | None = None) -> tuple[str, str]:
    d = details if isinstance(details, dict) else {}
    if cat == "secret":
        asset = d.get("asset") if isinstance(d.get("asset"), dict) else {}
        if _low(asset.get("visibility")) == "public":
            return "External", "the repository is public"
        return "Internal", "a secret in a private repository isn't served by a site"
    if not device_exposed:
        return "Internal", "no live site runs this repository's code"
    if cat == "package":
        r = d.get("reachability") if isinstance(d.get("reachability"), dict) else {}
        if _low(r.get("verdict")) == "unlikely" or is_reachable is False:
            return "Internal", "the code is unlikely to call this package"
        if _low(r.get("scope")) == "development":
            return "Internal", "a development-only dependency"
    return "External", "a live site runs this repository's code"


def web_exposure(device_exposed: bool) -> tuple[str, str]:
    return ("External", "the site is live on the internet") if device_exposed else ("Internal", "the site isn't live on the internet")


def cloud_exposure(port_evidence: bool, public_state: bool) -> tuple[str, str]:
    if port_evidence:
        return "External", "a public address with a port open to the internet"
    if public_state:
        return "External", "a check says the resource is open to the public"
    return "Internal", "no evidence it is reachable from the internet"


def holds(details: dict | None) -> list[str]:
    a = (details or {}).get("asset") if isinstance(details, dict) else None
    return [str(h) for h in (a or {}).get("holds") or []][:10] if isinstance(a, dict) else []


def repo_criticality(held: set[str] | list[str], site_envs: list[str | None]) -> tuple[str | None, str | None]:
    """Data sensitivity of a repository: what it holds, then whether every linked site is non-production."""
    words = {_low(h) for h in held if h}
    sensitive = sorted(SENSITIVE[w] for w in words if w in SENSITIVE)
    if sensitive:
        return "High", "the code review tool says it holds " + ", ".join(sensitive)
    if site_envs and all(_low(e) in NON_PRODUCTION for e in site_envs):
        return "Low", "every linked site is non-production"
    if words and words <= {"public"}:
        return "Low", "it holds only public data"
    return None, None


def site_criticality(linked_high: list[str], env: str | None) -> tuple[str | None, str | None]:
    """Data sensitivity of a site: a linked repository holding sensitive data, then a non-production environment.
    Production alone says nothing either way, so it stays unknown."""
    if linked_high:
        return "High", "a linked repository holds sensitive data"
    if _low(env) in NON_PRODUCTION:
        return "Low", f"its environment is {_low(env)}"
    return None, None


def account_key(details: dict | None) -> tuple[str | None, str | None]:
    """(provider account id, account name) a cloud finding names."""
    d = details if isinstance(details, dict) else {}
    aid = " ".join(str(d.get("account_id") or "").split())[:128] or None
    name = " ".join(str(d.get("account") or "").split())[:128] or None
    return aid, name


def account_criticality(classes: dict, key: str | None) -> tuple[str | None, str | None]:
    """An admin's rating of the account, by its key (a keyed hash of the provider account id, else of its name)."""
    if key and classes.get(key) in LEVELS:
        return classes[key], SRC_ACCOUNT
    return None, None
