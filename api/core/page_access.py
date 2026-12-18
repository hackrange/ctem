"""
Page-level access control.

Each page needs a permission (api/auth/permissions.py): the same one its data's API needs, so whoever may read the
data may open its page, and a custom role ticked for a section sees that section's page. A page may also list tags:
a user given one of them (Admin > Users > Page tags) opens it without the permission, so business stakeholders or
IT users can get a page without a full analyst role.

Admin-only pages (Admin, Integrations, API tokens, SSO, shippers, API docs) need their admin permission; no tag
opens them.

Returns 404 on denied -- no enumeration oracle (consistent with BOLA policy).
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class PagePolicy:
    slug: str
    perm: str                                   # the permission that opens it
    tags: list[str] = field(default_factory=list)
    admin_only: bool = False                    # no page tag opens it


# slug -> policy
_PAGES: dict[str, PagePolicy] = {p.slug: p for p in [
    PagePolicy("/",                "vulns.dashboard", tags=["dashboard"]),   # the risk overview
    PagePolicy("/devices",         "devices.view", tags=["devices", "cmdb"]),
    # Discovered Users is personal data (phones, AD groups, passwords' state): the same permission its API needs
    PagePolicy("/users",           "identity.view"),
    PagePolicy("/software",        "devices.view", tags=["devices", "cmdb"]),
    PagePolicy("/hardening",       "devices.view", tags=["devices", "cmdb"]),
    PagePolicy("/vulns",           "vulns.view", tags=["vuln", "cve"]),
    PagePolicy("/dashboards",      "dashboards.view", tags=["dashboard"]),
    PagePolicy("/exceptions",      "exceptions.request", tags=["vuln"]),
    PagePolicy("/threat",          "threat.alerts", tags=["threat", "soc"]),
    PagePolicy("/threat/incidents", "incident.work"),               # no tag opens it: its data needs the permission
    PagePolicy("/idv",             "idv.view"),                      # identity verification: personal data
    PagePolicy("/identity",        "identity.view", tags=["identity", "itdr", "saas"]),
    PagePolicy("/ai",              "identity.view", tags=["identity", "saas", "ai"]),
    PagePolicy("/hunt",            "hunt.run", tags=["threat", "hunt", "soc"]),
    PagePolicy("/hunt/telemetry",  "hunt.run", tags=["threat", "hunt", "soc"]),
    PagePolicy("/assets",          "devices.assign"),                # Asset Management: inventory and admin
    PagePolicy("/sites",           "devices.all"),                   # where everything is: whoever sees every device
    PagePolicy("/attack-paths",    "attack_paths.view", tags=["threat", "vuln"]),
    PagePolicy("/grc",             "grc.view", tags=["grc", "risk", "compliance"]),
    PagePolicy("/cloud",           "cloud.view"),                    # the whole estate's exposure
    PagePolicy("/attack-surface",  "cloud.view"),                    # every public address and internet-facing name
    PagePolicy("/cmdb",            "cmdb.view", tags=["cmdb", "devices"]),
    PagePolicy("/tools",           "tools.use"),                     # admin and cyber; no page tag opens it
    PagePolicy("/settings/integrations", "integrations.manage", admin_only=True),
    PagePolicy("/settings/sso",    "admin.settings", admin_only=True),
    PagePolicy("/settings/shippers", "shippers.manage", admin_only=True),
    PagePolicy("/settings/device-types", "integrations.manage", admin_only=True),
    PagePolicy("/settings/tokens", "tokens.manage", admin_only=True),
    PagePolicy("/admin",           "admin.users", admin_only=True),  # Maintenance too
    PagePolicy("/api/docs",        "api.docs", admin_only=True),
]}


def can_access_page(slug: str, user) -> bool:
    """
    Returns True if the user may view this page.
    Caller should 404 on False -- never 403 (no info leakage).
    """
    from api.auth.role_grants import can
    policy = _PAGES.get(slug)
    if policy is None:
        return True  # unknown pages are open (404 from template loader anyway)
    if can(user, policy.perm):
        return True
    if policy.admin_only:
        return False
    return any(t in policy.tags for t in (getattr(user, "allowed_page_tags", None) or []))


def page_tags_for(slug: str) -> list[str]:
    """Return the tags associated with a page (for display in admin UI)."""
    p = _PAGES.get(slug)
    return p.tags if p else []


def all_pages() -> list[dict]:
    """Serializable list of all pages with their policies -- for the admin UI."""
    from api.auth.permissions import PERMS
    return [{"slug": p.slug, "tags": p.tags, "perm": p.perm, "perm_label": PERMS[p.perm].label} for p in _PAGES.values()]
