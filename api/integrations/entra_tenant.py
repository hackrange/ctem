"""Entra ID tenant settings that decide how far a phished account or a malicious app gets: whether people may consent to
apps themselves, Conditional Access gaps (legacy sign-in, admins without MFA), changes to a federated domain's trust
(a known way to forge sign-ins), and partner tenants whose MFA yours accepts."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta

from api.integrations.entra_roles import Finding

GLOBAL_ADMIN_TEMPLATE = "62e90394-69f5-4237-9190-012177145e10"
FEDERATION_KEY = "entra_federation_fingerprints"
FEDERATION_FINDING_DAYS = 14


async def collect(graph) -> dict:
    auth = await graph.get("/v1.0/policies/authorizationPolicy", "Policy.Read.All")
    ca = await graph.all("/v1.0/identity/conditionalAccess/policies", "Policy.Read.All")
    domains = await graph.all("/v1.0/domains?$select=id,authenticationType", "Directory.Read.All")
    from api.integrations.entra_graph import MissingPermission
    fed: dict | None = {}
    try:   # a federated domain's trust needs one more permission; without it the rest is still read
        for d in domains:   # a domain name goes into the path: letters, digits, dots and dashes only
            if d.get("authenticationType") == "Federated" and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", str(d.get("id") or "")):
                fed[d["id"]] = await graph.all(f"/v1.0/domains/{d['id']}/federationConfiguration", "Domain.Read.All")
    except MissingPermission:
        fed = None
    partners = await graph.all("/v1.0/policies/crossTenantAccessPolicy/partners", "Policy.Read.All")
    return {"auth": auth, "ca": ca, "federation": fed, "partners": partners}


def _on(p: dict) -> bool:
    return p.get("state") == "enabled"


def _blocks_legacy(p: dict) -> bool:
    c = p.get("conditions") or {}
    users = (c.get("users") or {}).get("includeUsers") or []
    apps = set(c.get("clientAppTypes") or [])
    return _on(p) and "All" in users and {"exchangeActiveSync", "other"} <= apps and \
        "block" in ((p.get("grantControls") or {}).get("builtInControls") or [])


def _admin_mfa(p: dict) -> bool:
    c = p.get("conditions") or {}
    users = c.get("users") or {}
    g = p.get("grantControls") or {}
    covers = GLOBAL_ADMIN_TEMPLATE in (users.get("includeRoles") or []) or "All" in (users.get("includeUsers") or [])
    return _on(p) and covers and ("mfa" in (g.get("builtInControls") or []) or bool(g.get("authenticationStrength")))


def fingerprint(configs: list[dict]) -> str:
    keep = [{k: c.get(k) for k in ("issuerUri", "passiveSignInUri", "signingCertificate", "nextSigningCertificate",
                                    "federatedIdpMfaBehavior")} for c in configs]
    return hashlib.sha256(json.dumps(keep, sort_keys=True).encode()).hexdigest()[:32]


def federation_changes(fed: dict, saved: dict, now: datetime) -> tuple[dict, list[Finding]]:
    """The fingerprints to save, and a finding for each federated domain whose trust changed in the last 14 days.
    The first read only records them."""
    out, new = [], {}
    first = not saved
    for domain, configs in sorted(fed.items()):
        fp = fingerprint(configs)
        old = saved.get(domain) or {}
        changed = old.get("changed_at")
        if old.get("fp") and old["fp"] != fp:
            changed = now.isoformat()
        elif not old and not first:
            changed = now.isoformat()   # a domain that became federated
        new[domain] = {"fp": fp, "changed_at": changed}
        if changed and now - datetime.fromisoformat(changed) <= timedelta(days=FEDERATION_FINDING_DAYS):
            out.append(Finding("entra_federation_changed", f"entra:federation:{domain}:{fp[:12]}", "high",
                               f"Federation trust changed for {domain}",
                               f"The sign-in trust for {domain} (who may vouch for its users, or the certificate their sign-ins "
                               f"are signed with) changed on {changed[:10]}. Attackers who reach a Global Administrator add or "
                               "change federation to forge sign-ins as anyone; confirm the change was planned."))
    return new, out


def findings(data: dict) -> list[Finding]:
    out = []
    grants = ((data["auth"] or {}).get("defaultUserRolePermissions") or {}).get("permissionGrantPoliciesAssigned") or []
    self_consent = [g for g in grants if str(g).startswith("ManagePermissionGrantsForSelf.")]
    if self_consent:
        legacy = any(g.endswith("microsoft-user-default-legacy") for g in self_consent)
        out.append(Finding("entra_user_consent_allowed", "entra:tenant:user_consent", "high" if legacy else "medium",
                           "People may let apps read their data without an admin",
                           ("Anyone may consent to any app for any permission. " if legacy else
                            "People may consent to apps for permissions Microsoft calls low risk. ")
                           + "Consent phishing (\"this app wants to read your mail\") then needs no password and survives a "
                             "password reset. Requiring admin approval for app consent closes it."))
    ca = data["ca"]
    if not any(_blocks_legacy(p) for p in ca):
        out.append(Finding("entra_ca_legacy_auth", "entra:ca:legacy_auth", "medium", "Legacy sign-in isn't blocked by Conditional Access",
                           "No enabled Conditional Access policy blocks legacy sign-in (older mail protocols and clients) for "
                           "everyone. Those sign-ins can't do MFA, which makes them the usual target of password spraying."))
    if not any(_admin_mfa(p) for p in ca):
        out.append(Finding("entra_ca_admin_mfa", "entra:ca:admin_mfa", "high", "Conditional Access doesn't require MFA for admins",
                           "No enabled Conditional Access policy requires MFA (or a sign-in strength) for Global "
                           "Administrators. If their sign-in is federated, MFA may happen at your identity provider; this "
                           "makes Microsoft enforce it too."))
    off = sorted(str(p.get("displayName") or "?") for p in ca if p.get("state") in ("disabled", "enabledForReportingButNotEnforced"))
    if off:
        out.append(Finding("entra_ca_not_enforced", "entra:ca:not_enforced", "low", f"{len(off)} Conditional Access policies aren't enforced",
                           "Disabled or report-only, so they protect nothing yet: " + ", ".join(off[:25]), len(off)))
    trusting = sorted(str(p.get("tenantId")) for p in data["partners"]
                      if ((p.get("inboundTrust") or {}).get("isMfaAccepted")))
    if trusting:
        out.append(Finding("entra_partner_mfa_trusted", "entra:tenant:partner_mfa", "low",
                           f"MFA from {len(trusting)} partner organizations is accepted as is",
                           "Guests from these tenants skip your MFA when their own organization says they did MFA: "
                           + ", ".join(trusting[:25]), len(trusting)))
    return out
