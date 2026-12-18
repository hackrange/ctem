"""Benchmark rules (CIS): one key per rule whatever benchmark version words it, and which rules count as critical.
Critical is a short built-in list of the settings attackers lean on most (below, by reason), which admins add to or
take from; the rest of a benchmark is kept per device but isn't a tracked gap."""
from __future__ import annotations

import hashlib
import json
import re

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

SETTING = "hardening.critical"   # {"add": [keys], "remove": [keys]} on top of the built-in list
_LEVEL = re.compile(r"^\(L\d\)\s*|^\(BL\)\s*|^\(NG\)\s*", re.I)
_ROLE = re.compile(r"\s*\((MS|DC) only\)\s*$", re.I)
_KEY = re.compile(r"[a-f0-9]{12}")

# (group, why it matters, the settings: a Windows policy name as the benchmark quotes it, or a phrase of the rule)
CRITICAL = (
    ("Credential theft", "Stolen sign-ins are how most intrusions start and spread; these keep passwords and tickets out of memory and off the wire.",
     ("'Configures LSASS to run as a protected process'", "'LSA Protection'", "'WDigest Authentication'",
      "'Turn On Virtualization Based Security: Credential Guard Configuration'", "'Allow Custom SSPs and APs to be loaded into LSASS'",
      "'Network security: LAN Manager authentication level'", "'Apply UAC restrictions to local accounts on network logons'",
      "'Configure password backup directory'", "'Enable Local Admin Password Management'")),
    ("Lateral movement", "What lets one compromised machine reach the next: relayable or legacy protocols and weak remote management.",
     ("'Configure SMB v1 client driver'", "'Configure SMB v1 server'", "'Microsoft network client: Digitally sign communications (always)'",
      "'Microsoft network server: Digitally sign communications (always)'", "'Turn off multicast name resolution'",
      "'Allow Basic authentication'", "'Allow unencrypted traffic'",
      "'Require user authentication for remote connections by using Network Level Authentication'", "'Encryption Oracle Remediation'")),
    ("Remote-help scams", "Voice and chat impersonation of a help desk is cheap to automate; unsolicited or user-started remote help is the way in.",
     ("'Configure Solicited Remote Assistance'", "'Configure Offer Remote Assistance'")),
    ("Unapproved software", "Paths that let a person or a web page install software without IT: app packages, the Store, elevated installers, autorun.",
     ("'Always install with elevated privileges'", "'Allow user control over installs'", "'Enable App Installer ms-appinstaller protocol'",
      "'Enable App Installer Hash Override'", "'Enable App Installer Experimental Features'",
      "'Only display the private store within the Microsoft Store'", "'Turn off Autoplay'", "'Set the default behavior for AutoRun'")),
    ("Running malicious code", "The operating system's own blocks on scripts, macros, downloads and silent elevation.",
     ("'Configure Attack Surface Reduction rules'", "'Configure Attack Surface Reduction rules: Set the state for each ASR rule'",
      "'Configure Windows Defender SmartScreen'", "'User Account Control: Behavior of the elevation prompt for standard users'",
      "'User Account Control: Run all administrators in Admin Approval Mode'")),
    ("AI on the endpoint", "A built-in assistant reads what the signed-in person can read and can be steered by content it opens.",
     ("'Turn off Windows Copilot'",)),
    ("Network exposure", "A host firewall that policy doesn't hold on can be switched off by anything running as the user's admin.",
     ("'Windows Firewall: Domain: Firewall state'", "'Windows Firewall: Private: Firewall state'", "'Windows Firewall: Public: Firewall state'")),
    ("Servers and Macs", "The same ideas off Windows: no direct root sign-in, a firewall, disk encryption and the system's own integrity checks.",
     ("sshd PermitRootLogin is disabled", "SSH root login is disabled", "sshd PermitEmptyPasswords is disabled",
      "SSH PermitEmptyPasswords is disabled", "Ensure Firewall Is Enabled", "Ensure Gatekeeper Is Enabled",
      "Ensure FileVault Is Enabled", "System Integrity Protection Status", "Ensure Remote Login Is Disabled")),
)


def clean(title: str | None) -> str:
    """A rule's title without its level tag, role note or odd spacing and quotes."""
    t = re.sub(r"\s+", " ", str(title or "")).strip().replace("\u2018", "'").replace("\u2019", "'").replace("\u201c", '"').replace("\u201d", '"')
    return _ROLE.sub("", _LEVEL.sub("", t))[:512]


def rule_key(title: str | None) -> str | None:
    t = clean(title).lower()
    return hashlib.sha256(t.encode()).hexdigest()[:12] if t else None


def group_of(title: str) -> tuple[str, str] | None:
    """(group, why) when the built-in list names this rule. A quoted setting matches only that whole setting."""
    low = clean(title).lower()
    for group, why, settings in CRITICAL:
        if any(s.lower() in low for s in settings):
            return group, why
    return None


def valid_key(k) -> bool:
    return isinstance(k, str) and bool(_KEY.fullmatch(k))


async def overrides(db: AsyncSession) -> tuple[set[str], set[str]]:
    from api.models.settings import AppSetting
    raw = (await db.execute(select(AppSetting.value).where(AppSetting.key == SETTING))).scalar_one_or_none()
    try:
        v = json.loads(raw) if raw else {}
    except ValueError:
        v = {}
    v = v if isinstance(v, dict) else {}
    pick = lambda name: {k for k in (v.get(name) or []) if valid_key(k)} if isinstance(v.get(name), list) else set()  # noqa: E731
    return pick("add"), pick("remove")


def is_critical(key: str, title: str, add: set[str], remove: set[str]) -> bool:
    return key in add or (key not in remove and group_of(title) is not None)


async def critical_keys(db: AsyncSession) -> set[str]:
    from api.models.hardening import HardeningRule
    add, remove = await overrides(db)
    rows = (await db.execute(select(HardeningRule.key, HardeningRule.title))).all()
    return {k for k, t in rows if is_critical(k, t, add, remove)}
