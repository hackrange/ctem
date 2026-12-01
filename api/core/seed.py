"""First-boot seeder: built-in roles, permissions, and initial admin user.

Safe to call on every startup -- every step is idempotent.
"""
from __future__ import annotations

import logging

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

log = logging.getLogger("open-ctem.seed")

# name, display_name, description
_ROLES = [
    ("admin",     "Administrator",    "Full access to all features and settings"),
    ("cyber",     "Cyber Analyst",    "Read/write vulnerability, risk, and attack path data"),
    ("grc",       "GRC Analyst",      "Read/write GRC frameworks, exceptions, and suppliers"),
    ("it_user",   "IT Operations",    "Read device and CMDB data"),
    ("read_only", "Read Only",        "Read access across all dashboards"),
    ("service",   "Service Account",  "Machine-to-machine API access via tokens"),
    ("no_access", "No Access", "Can sign in through SSO but sees only the access message; no permissions"),
    ("grc_integration", "GRC Integration", "Read-only GRC checks and evidence for FairTPRM's continuous monitors"),
    ("inventory", "Inventory",        "Sees every device; sets who it's assigned to and shipped, lost, stolen or returned"),
    ("idv_validation", "IDV Validation", "Service desk: sends a person an identity verification request and reads the result, nothing else"),
    ("idv_desk", "IDV Desk Embed", "The service desk embed's token: starts caller verification panels, nothing else"),
    ("idv_approvers", "IDV Approvers", "Approves, declines and revokes identity verifications; the only role that can"),
]

# What a custom role made before 1.35.0 held, as (resource, action) rows: the permission each now is. Rows that no
# route ever checked ("users", "reports", the "admin" pair, writes nothing read) carry nothing over.
_LEGACY = {("devices", "read"): "devices.view", ("findings", "read"): "vulns.view", ("findings", "write"): "vulns.update",
           ("grc", "read"): "grc.view", ("grc", "write"): "grc.edit", ("idv", "approve"): "idv.approve",
           ("idv", "send"): "idv.send", ("idv", "desk"): "idv.desk", ("inventory", "write"): "devices.assign",
           ("vulns", "read"): "vulns.view"}


async def run_seed(db: AsyncSession, settings) -> None:
    await _seed_roles_and_perms(db)
    await _seed_admin_user(db, settings)
    await _hold_unreviewed_learned_rules(db)
    await _idv_revoke_kinds(db)
    await db.commit()


async def _idv_revoke_kinds(db: AsyncSession) -> None:
    """People expired or revoked before 1.19.1 have no kind recorded: take it from their latest audit entry
    (idv.expire or idv.revoke), so an expire isn't treated as a revoke. Runs until none are left."""
    from api.models.settings import AuditLog
    from api.models.user import User
    for u in (await db.execute(select(User).where(User.idv_revoked_at.is_not(None), User.idv_revoked_kind.is_(None)))).scalars():
        act = (await db.execute(select(AuditLog.action).where(AuditLog.resource_id == u.id, AuditLog.action.in_(("idv.expire", "idv.revoke")))
                                .order_by(AuditLog.created_at.desc()).limit(1))).scalar_one_or_none()
        u.idv_revoked_kind = "expire" if act == "idv.expire" else "revoke"


async def _hold_unreviewed_learned_rules(db: AsyncSession) -> None:
    """Once, on upgrade: rules learned from a hunt before 1.11.2 went live unreviewed. Switch them off until an admin
    reviews them, as new learned rules now are. Rules people wrote, built-in and reviewed rules are untouched."""
    from sqlalchemy import update
    from api.models.settings import AppSetting
    from api.models.threat_rule import ThreatRule
    key = "migrate.learned_rules_held"
    if (await db.execute(select(AppSetting).where(AppSetting.key == key))).scalar_one_or_none() is not None:
        return
    await db.execute(update(ThreatRule).where(ThreatRule.status == "learned", ThreatRule.created_by == "ai",
                                              ThreatRule.enabled == True).values(enabled=False))  # noqa: E712
    db.add(AppSetting(key=key, value="1"))


async def _seed_roles_and_perms(db: AsyncSession) -> None:
    """Built-in roles' rows (their permissions come from code, api/auth/permissions.py). Custom roles made before 1.35.0
    move onto the permission catalog in init_db, with the column that seals them (_legacy_custom_roles)."""
    from api.models.user import Role
    for name, display, desc in _ROLES:
        if (await db.execute(select(Role).where(Role.name == name))).scalar_one_or_none() is None:
            db.add(Role(name=name, display_name=display, description=desc, is_builtin=True))
    await db.flush()
    log.info("roles seeded")


async def _legacy_custom_roles(db: AsyncSession) -> None:
    from api.auth.permissions import ADMIN_ONLY, BUILTIN
    from api.auth.role_grants import role_seal
    from api.models.settings import AppSetting
    from api.models.user import Permission, Role, RoleGrant, RolePermission
    from api.core.db import ADDED_COLUMNS
    # Only in the schema transaction that added roles.grants_seal (the upgrade to 1.35.0; api/core/db.py init_db). A marker row or a NULL seal
    # can be written by anyone with database access; neither starts this again, so old-style rows planted later are
    # never sealed. (Rolling the whole schema back to before 1.35.0 is a restore of an old backup: see role seals.)
    if "roles.grants_seal" not in ADDED_COLUMNS:
        return
    key = "migrate.custom_roles_catalog"
    if (await db.execute(select(AppSetting).where(AppSetting.key == key))).scalar_one_or_none() is not None:
        return
    from sqlalchemy import delete
    for role in (await db.execute(select(Role).where(Role.is_builtin.is_(False), Role.grants_seal.is_(None)))).scalars().all():
        if role.name in BUILTIN or (await db.execute(select(RoleGrant).where(RoleGrant.role_name == role.name))).first():
            continue
        pairs = (await db.execute(select(Permission.resource, Permission.action).join(
            RolePermission, RolePermission.permission_id == Permission.id).where(RolePermission.role_name == role.name))).all()
        keys = sorted({_LEGACY[(r, a)] for r, a in pairs if (r, a) in _LEGACY} - ADMIN_ONLY)
        for k in keys:
            db.add(RoleGrant(role_name=role.name, perm_key=k))
        role.grants_seal = role_seal(role.name, keys)
        log.info("custom role %s moved onto the permission catalog: %s", role.name, ", ".join(keys) or "nothing")
    await db.execute(delete(RolePermission))   # nothing reads the old rows now: none left to move again
    db.add(AppSetting(key=key, value="1"))
    await db.flush()


SEEDED_KEY = "seed.initial_admin_done"


async def _seed_admin_user(db: AsyncSession, settings) -> None:
    username = getattr(settings, "initial_admin_user", None)
    password = getattr(settings, "initial_admin_pass", None)
    if not username or not password:
        return

    from api.models.settings import AppSetting
    from api.models.user import User, UserRole
    from api.core.accounts import ctem_account
    # Once per install, and only into an install with no sign-in account at all. It used to run at every boot and
    # bring the installer admin back (admin role, .env password) after an admin deleted it.
    if (await db.execute(select(AppSetting.id).where(AppSetting.key == SEEDED_KEY))).first():
        return
    db.add(AppSetting(key=SEEDED_KEY, value="1", is_sensitive=False))
    if (await db.execute(select(User.id).where(ctem_account()).limit(1))).first():
        return   # an install that already has accounts (an upgrade): nothing to create, ever again

    from api.auth.local import hash_password
    user = User(
        username=username,
        display_name="Administrator",
        password_hash=hash_password(password),
        is_active=True,
        is_local=True,
        # the installer's password sits in .env and every backup: the first sign-in replaces it. No expiry, so a
        # first admin who signs in late is never locked out of a fresh install.
        password_change_required=True,
        password_expires_at=None,
    )
    db.add(user)
    await db.flush()
    db.add(UserRole(user_id=user.id, role_name="admin"))
    from api.auth.account_seal import reseal
    await reseal(db, user, ["admin"])
    log.info("initial admin user '%s' created", username)
