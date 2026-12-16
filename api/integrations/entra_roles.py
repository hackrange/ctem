"""Entra ID admin roles and MFA registration, as posture findings (api/integrations/entra.py saves them).

Who holds which directory role, judged by how much power the role gives (api/integrations/m365_audit.py tier()):
too many Global Administrators, cloud-only admin accounts with no MFA or only SMS or voice, guests and apps holding
admin roles. People whose domain is federated (they sign in through another identity provider, which does their MFA)
are never flagged for MFA that Entra can't see."""
from __future__ import annotations

from dataclasses import dataclass, field

from api.integrations.m365_audit import FULL, HIGH, tier

GLOBAL_ADMINS_OK = 5        # Microsoft: fewer than five Global Administrators
_WEAK = {"mobilePhone", "alternateMobilePhone", "officePhone", "email"}   # SMS, voice and email: phishable
_MEMBERS = "members($select=id,displayName,userPrincipalName,mail,userType,accountEnabled,appId)"


@dataclass
class Finding:
    kind: str
    ext: str
    severity: str
    title: str
    description: str
    count: int = 1
    email: str | None = None      # the person it is about (hashed and masked when saved)
    app: str | None = None
    app_id: str | None = None
    extra: dict = field(default_factory=dict)


def _kind(m: dict) -> str:
    t = str(m.get("@odata.type") or "")
    return "user" if t.endswith("user") else "group" if t.endswith("group") else "app" if t.endswith("servicePrincipal") else "other"


def _domain(upn: str) -> str:
    return upn.rsplit("@", 1)[-1].lower() if "@" in upn else ""


async def collect(graph) -> dict:
    roles = await graph.all(f"/v1.0/directoryRoles?$expand={_MEMBERS}", "Directory.Read.All")
    domains = await graph.all("/v1.0/domains?$select=id,authenticationType", "Directory.Read.All")
    mfa = await graph.all("/v1.0/reports/authenticationMethods/userRegistrationDetails", "AuditLog.Read.All")
    return {"roles": roles, "domains": domains, "mfa": mfa}


def holders(roles: list[dict]) -> list[dict]:
    """One row per (role, member): {role, tier, kind, id, name, upn, guest, enabled}."""
    out = []
    for r in roles:
        role = str(r.get("displayName") or "")
        for m in r.get("members") or []:
            upn = str(m.get("userPrincipalName") or m.get("mail") or "")
            out.append({"role": role, "tier": tier(role), "kind": _kind(m), "id": m.get("id"), "name": m.get("displayName") or upn,
                        "upn": upn, "guest": m.get("userType") == "Guest" or "#EXT#" in upn,
                        "enabled": m.get("accountEnabled") is not False, "app_id": m.get("appId")})
    return out


def findings(data: dict) -> list[Finding]:
    rows = holders(data["roles"])
    federated = {str(d.get("id") or "").lower() for d in data["domains"] if d.get("authenticationType") == "Federated"}
    mfa = {str(u.get("userPrincipalName") or "").lower(): u for u in data["mfa"] if u.get("userPrincipalName")}
    out: list[Finding] = []

    ga = sorted({r["name"] for r in rows if r["role"].lower() == "global administrator" and r["kind"] == "user" and r["enabled"]})
    if len(ga) > GLOBAL_ADMINS_OK:
        out.append(Finding("entra_too_many_global_admins", "entra:roles:global_admins", "medium",
                           f"{len(ga)} Microsoft Entra Global Administrators",
                           f"Microsoft recommends fewer than {GLOBAL_ADMINS_OK} (and at least two, for emergencies). Each one can "
                           "change anything in Microsoft 365, so each is a takeover if its account is phished. Hold these "
                           "through PIM, activated when needed, instead: " + ", ".join(ga[:25]), len(ga)))

    by_person: dict[str, list[dict]] = {}
    for r in rows:
        if r["kind"] == "user" and r["tier"] in (FULL, HIGH) and r["upn"]:
            by_person.setdefault(r["upn"].lower(), []).append(r)
    for upn, held in sorted(by_person.items()):
        names = sorted({h["role"] for h in held})
        worst = FULL if any(h["tier"] == FULL for h in held) else HIGH
        first = held[0]
        if first["guest"]:
            out.append(Finding("entra_guest_admin", f"entra:roles:guest:{first['id']}", "high",
                               f"Guest account holds {', '.join(names)}",
                               "An account from another organization holds an admin role in yours; its own organization "
                               "controls its password and MFA.", email=upn))
            continue
        if not first["enabled"] or _domain(upn) in federated:
            continue   # a federated person's MFA happens at their identity provider, where Entra can't see it
        reg = mfa.get(upn)
        if reg is None:
            continue
        methods = set(reg.get("methodsRegistered") or [])
        if not reg.get("isMfaRegistered"):
            out.append(Finding("entra_admin_no_mfa", f"entra:roles:nomfa:{first['id']}", "critical" if worst == FULL else "high",
                               f"Admin with no MFA: {', '.join(names)}",
                               "This cloud-only account holds an admin role and has no MFA method registered: a password "
                               "alone takes it over.", email=upn))
        elif methods and methods <= _WEAK:
            out.append(Finding("entra_admin_weak_mfa", f"entra:roles:weakmfa:{first['id']}", "high" if worst == FULL else "medium",
                               f"Admin MFA is SMS, voice or email only: {', '.join(names)}",
                               "Codes by text, call or email can be phished or intercepted (SIM swap); give admins an "
                               "authenticator app, passkey or security key.", email=upn))

    apps: dict[str, list[dict]] = {}
    for r in rows:
        if r["kind"] == "app" and r["tier"] in (FULL, HIGH):
            apps.setdefault(str(r["id"]), []).append(r)
    for sp, held in sorted(apps.items()):
        names = sorted({h["role"] for h in held})
        out.append(Finding("entra_app_admin_role", f"entra:roles:app:{sp}", "critical" if any(h["tier"] == FULL for h in held) else "high",
                           f"App {held[0]['name']} holds {', '.join(names)}",
                           "Anyone holding this app's secret or certificate signs in as an admin, with no MFA. Check that "
                           "the app needs the role, who owns it, and who can read its credentials.",
                           app=held[0]["name"], app_id=held[0].get("app_id")))

    no_mfa = sorted(upn for upn, u in mfa.items() if not u.get("isMfaRegistered") and u.get("userType") != "guest"
                    and _domain(upn) not in federated)
    if no_mfa:
        out.append(Finding("entra_cloud_users_no_mfa", "entra:mfa:cloud_only", "medium",
                           f"{len(no_mfa)} cloud-only accounts with no MFA registered",
                           "Accounts that sign in to Microsoft directly (not through your federated identity provider) "
                           "with no MFA method registered. Shared mailboxes and service accounts often show here; block "
                           "their sign-in if no one signs in to them: " + ", ".join(no_mfa[:25]), len(no_mfa)))
    return out
