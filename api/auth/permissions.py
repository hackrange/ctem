"""The permission catalog: every feature a role can be given, grouped by section, and what each built-in role holds.

A key ("vulns.view") is the only thing a route or a check asks for. Built-in roles get their keys from here, in
code, so a database writer can't widen them. Custom roles get the keys an admin ticks (stored per role and sealed,
api/auth/role_grants.py). Each key's built-in roles are exactly the roles that passed the role-name check it
replaced, so built-in roles keep what they could do (tests/test_rbac_matrix.py holds that to the 1.34.0 snapshot).
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Perm:
    key: str
    label: str
    roles: tuple[str, ...]   # built-in roles holding it besides admin
    admin: bool = True       # admin holds it (identity verification decisions are kept from admin on purpose)
    admin_only: bool = False  # control over accounts, roles, sign-in or the platform, or issuing tokens that carry
                              # more than their holder has: never given to a custom role


# section title -> its permissions, in the order the role editor shows them
SECTIONS: dict[str, list[Perm]] = {
    "Dashboards": [
        Perm("dashboards.view", "Use dashboards and favorites",
             ("cyber", "grc", "inventory", "it_user", "read_only")),
        Perm("dashboards.manage", "Manage everyone's dashboards (publish, scope approvals)", ()),
    ],
    "Devices and software": [
        Perm("devices.view", "View devices, installed software and locations",
             ("cyber", "inventory", "it_user", "read_only", "service")),
        Perm("devices.all", "See every device, not only those their tags or assignments give", ("cyber", "inventory")),
        Perm("devices.assign", "Assign devices and set shipped, lost, stolen or returned; Asset Management import and export",
             ("inventory",)),
        Perm("assets.truncate", "Clear every Asset Management record (assignments and inventory status, never devices); undo within 14 days",
             (), admin_only=True),
        Perm("devices.scope", "Set a device's data scope", ("cyber",)),
        Perm("devices.people", "See people on a device: owner details, manager, EDR and sign-ins", ("cyber",)),
        Perm("devices.location", "See where a device was last reported (the globe on its page); every look is audited",
             ("cyber", "inventory")),
        Perm("software.manage", "Approve or flag software and set software exceptions", ("cyber",)),
        Perm("posture.exceptions", "Accept failing posture checks (EDR posture and configuration benchmark rules)", ("cyber",)),
        Perm("posture.request", "Ask for a posture check to be excepted on their own devices and tags (someone who may accept them decides)",
             ("cyber", "it_user")),
    ],
    "CMDB": [
        Perm("cmdb.view", "View the CMDB", ("cyber", "it_user", "read_only")),
        Perm("cmdb.manage", "Export the CMDB and push it to the service desk", ("cyber",)),
    ],
    "Vulnerabilities and exceptions": [
        Perm("vulns.view", "View vulnerabilities, findings and their proof",
             ("cyber", "grc", "it_user", "read_only", "service")),
        Perm("vulns.dashboard", "Vulnerability dashboard and top fixes", ("cyber", "it_user", "read_only")),
        Perm("vulns.update", "Change a finding's status and open tickets", ("cyber", "service")),
        Perm("exceptions.request", "Request vulnerability exceptions", ("cyber", "it_user")),
        Perm("exceptions.decide", "Approve, reject or revoke vulnerability exceptions", ("cyber",)),
        Perm("exceptions.rules", "Exception rules (accept findings by rule)", ()),
        Perm("vulns.sla", "Edit remediation SLAs", ()),
        Perm("reports.ppt", "Create PowerPoint reports from report templates (SLA Report)", ("cyber",)),
        Perm("reports.templates", "Report templates: upload and design PowerPoint templates", (), admin_only=True),
    ],
    "Tools": [
        Perm("tools.use", "Tools: the vulnerability Priority Calculator", ("cyber",)),
        Perm("tools.targets", "Tools: change the Priority Calculator's days per outcome", ()),
    ],
    "Alerts and threat hunt": [
        Perm("threat.alerts", "Work alerts: triage, allow lists, AI analysis, SIEM push", ("cyber",)),
        Perm("hunt.run", "Threat hunt and IP history", ("cyber",)),
        Perm("incident.work", "Cyber Incidents: open incidents, log and document each response phase (PICERL), after-action reports", ("cyber",)),
        Perm("hunt.advanced", "Threat hunt: HuntStack (the AI investigates step by step across every source; more AI calls per hunt)", ("cyber",)),
        Perm("attack_paths.view", "Attack paths", ("cyber",)),
        Perm("threat.rules", "Detection rules (threat and curated hunt rules)", ()),
    ],
    "Identity and ITDR": [
        Perm("identity.view", "Identity: people, posture, SaaS and AI apps, directory users, identity threats", ("cyber",)),
        Perm("identity.triage", "Triage identity threats and notify people", ("cyber",)),
    ],
    "Cloud": [
        Perm("cloud.view", "Cloud exposure", ("cyber",)),
        Perm("cloud.surface", "Attack Surface: add and remove public ranges, mark shared addresses ours or not ours", ()),
    ],
    "GRC": [
        Perm("grc.view", "View frameworks, controls, evidence, checks, assessments, audits, risks and suppliers",
             ("cyber", "grc", "grc_integration", "read_only")),
        Perm("grc.edit", "Record control tests, send test requests and review risks", ("grc",)),
        Perm("grc.exceptions", "Create and remove GRC exceptions", ("cyber",)),
        Perm("grc.settings", "Check schedule, test cadence and the FairTPRM token", (), admin_only=True),
    ],
    "Identity verification": [
        Perm("idv.view", "View identity verification requests", ("cyber", "idv_approvers")),
        Perm("idv.send", "Send a person an identity verification request", ("idv_approvers", "idv_validation"), admin=False),
        Perm("idv.approve", "Approve, decline and revoke identity verifications", ("idv_approvers",), admin=False),
        Perm("idv.desk", "Service desk embed: start caller verification panels", ("idv_desk",), admin=False),
        Perm("idv.embeds", "Manage service desk embeds", (), admin_only=True),
    ],
    "Integrations and shippers": [
        Perm("integrations.manage", "Add, edit, test and sync integrations", (), admin_only=True),
        Perm("integrations.truncate", "Delete an integration's data", (), admin_only=True),
        Perm("shippers.manage", "On-prem shippers: profiles, installers, secrets", (), admin_only=True),
    ],
    "Administration": [
        Perm("admin.users", "Users: create, edit, unlock, MFA, data access, page tags", (), admin_only=True),
        Perm("admin.roles", "Roles: create, edit and delete custom roles", (), admin_only=True),
        Perm("admin.impersonate", "View as another user", (), admin_only=True),
        Perm("admin.settings", "Settings: branding, SSO, retention, risk model, AI usage, tag roles", (), admin_only=True),
        Perm("admin.audit", "Audit log", ()),
        Perm("admin.maintenance", "Maintenance: backups, restore, database, utilization", (), admin_only=True),
        Perm("tokens.manage", "API tokens", (), admin_only=True),
        Perm("api.docs", "API documentation", ()),
    ],
}

PERMS: dict[str, Perm] = {p.key: p for ps in SECTIONS.values() for p in ps}
ADMIN_ONLY = frozenset(k for k, p in PERMS.items() if p.admin_only)


def _builtin() -> dict[str, frozenset[str]]:
    out: dict[str, set[str]] = {}
    for p in PERMS.values():
        for r in p.roles:
            out.setdefault(r, set()).add(p.key)
        if p.admin:
            out.setdefault("admin", set()).add(p.key)
    for r in ("no_access",):
        out.setdefault(r, set())
    return {r: frozenset(ks) for r, ks in out.items()}


BUILTIN: dict[str, frozenset[str]] = _builtin()

# Pages whose data isn't limited to a person's devices: every alert, hunt, incident, attack path, person, cloud asset
# and public address, and every inventory record. Some of it belongs to no device (a sign-in alert, a public range),
# so it can't be cut down to someone's devices. A role only holds these with "See every device" (role_grants.keys_for
# drops them otherwise, and the role editor refuses the mix), so a role scoped to some devices never sees all the rest.
WHOLE_FLEET = "devices.all"
FLEET_WIDE: frozenset[str] = frozenset({
    "threat.alerts", "hunt.run", "hunt.advanced", "incident.work", "attack_paths.view", "identity.view",
    "identity.triage", "cloud.view", "cloud.surface", "devices.assign", "assets.truncate",
    "exceptions.decide", "exceptions.rules"})   # deciding covers any device, and an exception can cover them all
assert FLEET_WIDE <= PERMS.keys()
assert all(WHOLE_FLEET in ks for ks in BUILTIN.values() if ks & FLEET_WIDE), "a built-in role holds fleet-wide data without devices.all"


def fleet_checked(keys) -> frozenset[str]:
    """These keys, without the fleet-wide ones unless they also see every device."""
    keys = frozenset(keys)
    return keys if WHOLE_FLEET in keys else keys - FLEET_WIDE


def builtin_keys(role_names) -> frozenset[str]:
    """What these built-in roles hold (custom role names add nothing here)."""
    out: set[str] = set()
    for r in role_names or ():
        out |= BUILTIN.get(r, frozenset())
    return frozenset(out)


def catalog() -> list[dict]:
    """The role editor's sections."""
    return [{"section": s, "perms": [{"key": p.key, "label": p.label, "admin_only": p.admin_only, "fleet_wide": p.key in FLEET_WIDE}
                                     for p in ps]}
            for s, ps in SECTIONS.items()]
