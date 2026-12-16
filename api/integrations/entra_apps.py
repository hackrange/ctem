"""Entra ID enterprise applications: what each app may do across the tenant, who consented, and its credentials.

Application permissions (an app acting on its own, no user) on Microsoft Graph, Exchange Online and SharePoint, and
delegated consents (an app acting as the people who consented) become posture findings and SaaS app records (source
"entra"). Microsoft's own apps are left out: they are part of the service. A takeover permission (one that lets the
app make itself or anyone an admin) on any app is critical; reading everyone's mail or files is high."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from api.integrations.entra_roles import Finding

MS_TENANTS = {"f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47"}   # Microsoft's own apps
RESOURCES = {"00000003-0000-0000-c000-000000000000": "Microsoft Graph", "00000002-0000-0ff1-ce00-000000000000": "Exchange Online",
             "00000003-0000-0ff1-ce00-000000000000": "SharePoint Online"}
TAKEOVER = {"RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All", "Application.ReadWrite.All",
            "Directory.ReadWrite.All", "Policy.ReadWrite.ConditionalAccess", "UserAuthenticationMethod.ReadWrite.All",
            "Domain.ReadWrite.All", "Policy.ReadWrite.AuthenticationMethod", "Organization.ReadWrite.All"}
DATA = {"Mail.Read", "Mail.ReadWrite", "Mail.Send", "MailboxSettings.ReadWrite", "full_access_as_app", "Exchange.ManageAsApp",
        "Files.Read.All", "Files.ReadWrite.All", "Sites.Read.All", "Sites.ReadWrite.All", "Sites.Manage.All",
        "Sites.FullControl.All", "Chat.Read.All", "Chat.ReadWrite.All", "ChannelMessage.Read.All", "User.ReadWrite.All",
        "Group.ReadWrite.All", "GroupMember.ReadWrite.All", "Notes.Read.All", "Calendars.ReadWrite", "Contacts.ReadWrite"}
DELEGATED_RISKY = DATA | TAKEOVER | {"EWS.AccessAsUser.All", "Mail.Read.Shared", "Mail.ReadWrite.Shared", "Files.Read", "Files.ReadWrite"}
_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
NEW_CREDENTIAL_DAYS = 7
LONG_SECRET_DAYS = 730


async def collect(graph) -> dict:
    sel = "id,appId,displayName,appOwnerOrganizationId,servicePrincipalType,accountEnabled,verifiedPublisher,publisherName"
    sps = await graph.all(f"/v1.0/servicePrincipals?$select={sel}&$top=999", "Application.Read.All")
    by_app = {s.get("appId"): s for s in sps}
    assigned, roles = [], {}
    for app_id in RESOURCES:
        res = by_app.get(app_id)
        if not res or not _GUID.fullmatch(str(res.get("id") or "")):   # an id goes into the path: a GUID only
            continue
        full = await graph.get(f"/v1.0/servicePrincipals/{res['id']}?$select=id,appRoles", "Application.Read.All")
        roles.update({r.get("id"): (app_id, r.get("value")) for r in full.get("appRoles") or []})
        assigned += await graph.all(f"/v1.0/servicePrincipals/{res['id']}/appRoleAssignedTo?$top=999", "Application.Read.All")
    grants = await graph.all("/v1.0/oauth2PermissionGrants?$top=999", "Directory.Read.All")
    apps = await graph.all("/v1.0/applications?$select=id,appId,displayName,passwordCredentials,keyCredentials&$top=999",
                           "Application.Read.All")
    return {"sps": sps, "assigned": assigned, "roles": roles, "grants": grants, "apps": apps}


def _when(v) -> datetime | None:
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def apps(data: dict, tenant_id: str, now: datetime | None = None) -> list[dict]:
    """One row per non-Microsoft app that holds a permission or a consent, with what it holds."""
    now = now or datetime.now(timezone.utc)
    sps = {s["id"]: s for s in data["sps"] if s.get("id")}
    names = {s["id"]: RESOURCES.get(s.get("appId"), s.get("displayName") or "an API") for s in data["sps"] if s.get("id")}
    rows: dict[str, dict] = {}

    def row(sp_id):
        s = sps.get(sp_id)
        if not s or s.get("appOwnerOrganizationId") in MS_TENANTS:
            return None
        return rows.setdefault(sp_id, {"sp": s, "own": s.get("appOwnerOrganizationId") == tenant_id,
                                       "verified": bool((s.get("verifiedPublisher") or {}).get("displayName")),
                                       "app_perms": set(), "tenant_scopes": set(), "user_scopes": set(), "users": set(),
                                       "new_credential": None, "long_secrets": 0})
    for a in data["assigned"]:
        r = row(a.get("principalId"))
        res = data["roles"].get(a.get("appRoleId"))
        if r is not None and res:
            r["app_perms"].add((RESOURCES[res[0]], res[1]))
    for g in data["grants"]:
        r = row(g.get("clientId"))
        if r is None:
            continue
        scopes = {(names.get(g.get("resourceId"), "an API"), s) for s in str(g.get("scope") or "").split() if s}
        if g.get("consentType") == "AllPrincipals":
            r["tenant_scopes"] |= scopes
        else:
            r["user_scopes"] |= scopes
            if g.get("principalId"):
                r["users"].add(g["principalId"])
    by_app_id = {s.get("appId"): s.get("id") for s in data["sps"]}
    for app in data["apps"]:
        r = rows.get(by_app_id.get(app.get("appId")))
        if r is None:
            continue
        for c in (app.get("passwordCredentials") or []) + (app.get("keyCredentials") or []):
            start, end = _when(c.get("startDateTime")), _when(c.get("endDateTime"))
            if start and now - start <= timedelta(days=NEW_CREDENTIAL_DAYS):
                r["new_credential"] = max(filter(None, (r["new_credential"], start)))
            if c in (app.get("passwordCredentials") or []) and start and end and (end - start).days > LONG_SECRET_DAYS and end > now:
                r["long_secrets"] += 1
    return list(rows.values())


def _list(perms) -> str:
    return ", ".join(f"{res}: {p}" for res, p in sorted(perms))


def risk(r: dict) -> str:
    held = {p for _, p in r["app_perms"]}
    if held & TAKEOVER:
        return "critical"
    if held & DATA:
        return "high"
    if {p for _, p in r["tenant_scopes"] | r["user_scopes"]} & DELEGATED_RISKY:
        return "medium"
    return "low"


def findings(rows: list[dict]) -> list[Finding]:
    out = []
    for r in rows:
        s, name = r["sp"], r["sp"].get("displayName") or "an app"
        who = "your own app" if r["own"] else ("a verified publisher's app" if r["verified"] else "an app from an unverified publisher")
        held = {p for _, p in r["app_perms"]}
        ext = f"entra:apps:{s.get('appId')}"
        if held & TAKEOVER:
            out.append(Finding("entra_app_takeover_permission", f"{ext}:takeover", "critical",
                               f"{name} can make itself an admin",
                               f"This is {who}. It holds application permissions that let it, with no user and no MFA, grant "
                               f"roles or permissions or change sign-in policy: {_list(p for p in r['app_perms'] if p[1] in TAKEOVER)}. "
                               "Anyone with its secret or certificate controls the tenant.", app=name, app_id=s.get("appId")))
        if held & DATA:
            out.append(Finding("entra_app_data_permission", f"{ext}:data", "medium" if r["own"] else "high",
                               f"{name} can read everyone's mail or files",
                               f"This is {who}. Its application permissions reach every mailbox, file or chat without a user: "
                               f"{_list(p for p in r['app_perms'] if p[1] in DATA)}. Check it still needs them and who holds its credentials.",
                               app=name, app_id=s.get("appId")))
        risky_tenant = {p for p in r["tenant_scopes"] if p[1] in DELEGATED_RISKY}
        if risky_tenant and not r["own"]:
            out.append(Finding("entra_app_tenant_consent", f"{ext}:tenant_consent", "medium",
                               f"{name} was granted access for everyone",
                               f"An admin consented for the whole organization, so {name} ({who}) can act as any person "
                               f"who uses it: {_list(risky_tenant)}.", app=name, app_id=s.get("appId")))
        risky_user = {p for p in r["user_scopes"] if p[1] in DELEGATED_RISKY}
        if risky_user and not r["own"] and not r["verified"]:
            out.append(Finding("entra_app_user_consent", f"{ext}:user_consent", "medium",
                               f"{len(r['users'])} {'person' if len(r['users']) == 1 else 'people'} let {name} read their data",
                               f"People consented themselves to an app from an unverified publisher: {_list(risky_user)}. This is "
                               "how consent phishing takes over mailboxes without a password; check the app and revoke it if "
                               "unknown.", len(r["users"]), app=name, app_id=s.get("appId")))
        if r["new_credential"] and held & (TAKEOVER | DATA):
            out.append(Finding("entra_app_new_credential", f"{ext}:new_credential:{r['new_credential']:%Y%m%d}", "high",
                               f"New secret or certificate on {name}",
                               f"A credential was added on {r['new_credential']:%Y-%m-%d} to an app that holds powerful "
                               "permissions. Adding a secret to an existing app is a common way to keep access after a "
                               "breach; confirm who added it and why.", app=name, app_id=s.get("appId")))
    long = sorted(r["sp"].get("displayName") or "?" for r in rows if r["long_secrets"])
    if long:
        out.append(Finding("entra_app_long_secrets", "entra:apps:long_secrets", "low", f"{len(long)} apps have secrets valid over two years",
                           "Long-lived client secrets stay useful to whoever copies them; prefer certificates or managed "
                           "identities, or shorter secrets: " + ", ".join(long[:25]), len(long)))
    return out
