"""Microsoft 365 role changes in plain words. A SIEM notable for "Add member to role." names only a GUID as the actor
(ServicePrincipal_<id>, an enterprise application's object ID, different in every tenant) and the target; Microsoft's
own audit record says much more: the app's name, its app ID (the same in every tenant), the role, and whether the
principal came from another tenant. After a Splunk sync, CTEM reads that record once per role-change notable with one
read-only search, keeps the parsed facts with the alert, and the alert page says what happened, how much power the role
gives, whether that is usually expected, and what to check; the IDs stay under Technical details.

Only fixed operations and checked values ever go into a search (no quotes, pipes or brackets reach Splunk)."""
from __future__ import annotations

import json
import logging
import re

log = logging.getLogger("open-ctem.m365_audit")

PREFIX = "Microsoft 365 "   # how the notables are named: "Microsoft 365 " + the audit operation
ROLE_OPS = ("Add member to role.", "Remove member from role.", "Add eligible member to role.",
            "Remove eligible member from role.", "Add scoped member to role.", "Remove scoped member from role.")
PER_SYNC = 10   # role-change notables looked up per Splunk sync, at most

_GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_IS_GUID = re.compile(rf"^{_GUID}$", re.I)
_SP = re.compile(rf"^ServicePrincipal_({_GUID})$", re.I)
_EMAIL = re.compile(r"^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,200}\.[A-Za-z]{2,24}$")
_OBJECT = re.compile(rf"^(?:(?:User|Group|ServicePrincipal)_{_GUID}|{_GUID})$", re.I)

# Microsoft's own apps by app ID (the same in every tenant), in words an analyst without Azure knows
PIM_APP = "01fc33a7-78ba-4d2f-a4b7-768e336e890e"
SUPPORT_APP = "2b8844d8-6c87-4fce-97a0-fbec9006e140"
APPS = {
    PIM_APP: ("Privileged Identity Management (PIM)",
              "Microsoft's system for temporary, approved admin access. It adds a person to a role when they turn on "
              "access they are approved for, and removes them when that access runs out."),
    SUPPORT_APP: ("Microsoft support access",
                  "Microsoft's support tooling. It gives Microsoft support staff access to your tenant during a support case."),
}

FULL, HIGH, READ = "full", "high", "read"
TIERS = {
    FULL: ("Full control", "can change anything in Microsoft 365, including who else is an admin"),
    HIGH: ("Can change settings", "can change settings and accounts in its area"),
    READ: ("Read-only", "can see settings but change nothing"),
    None: ("Power not known", "CTEM doesn't know what this role allows"),
}
_ROLES = {
    FULL: ("global administrator", "company administrator", "privileged role administrator",
           "privileged authentication administrator"),
    HIGH: ("security administrator", "exchange administrator", "sharepoint administrator", "user administrator",
           "application administrator", "cloud application administrator", "conditional access administrator",
           "authentication administrator", "intune administrator", "hybrid identity administrator",
           "helpdesk administrator", "groups administrator", "teams administrator", "billing administrator",
           "license administrator", "compliance administrator", "security operator"),
    READ: ("global reader", "security reader", "directory readers", "reports reader", "message center reader",
           "usage summary reports reader"),
}


def tier(role: str | None) -> str | None:
    r = (role or "").strip().lower()
    for t, names in _ROLES.items():
        if r in names:
            return t
    if r.endswith(("reader", "readers")):
        return READ
    if r.endswith("administrator"):
        return HIGH
    return None


def candidate(raw: dict) -> str | None:
    """The audit operation of a role-change notable, else None."""
    name = str(raw.get("search_name") or "")
    op = name[len(PREFIX):] if name.startswith(PREFIX) else ""
    return op if op in ROLE_OPS else None


def search(raw: dict) -> tuple[str, int, int] | None:
    """(SPL, earliest, latest) finding this notable's audit record, or None when anything in it doesn't check out."""
    op, user, target = candidate(raw), str(raw.get("user") or ""), str(raw.get("description") or "").strip()
    try:
        seen = int(float(raw.get("last_seen")))
    except (TypeError, ValueError):
        return None
    if not op or not (_SP.match(user) or _EMAIL.match(user)):
        return None
    spl = f'search index=* sourcetype="o365:management:activity" Operation="{op}" UserId="{user}"'
    if _EMAIL.match(target) or _OBJECT.match(target):
        spl += f' ObjectId="{target}"'
    return spl + " | head 1 | table _raw", seen - 6 * 3600, seen + 3600


def _pick(items, kind: int, skip=()) -> str | None:
    for a in items if isinstance(items, list) else []:
        v = str((a or {}).get("ID") or "")
        if (a or {}).get("Type") == kind and v and v not in skip:
            return v
    return None


def _prop(rec: dict, name: str) -> str | None:
    for p in rec.get("ModifiedProperties") or []:
        if isinstance(p, dict) and p.get("Name") == name:
            return str(p.get("NewValue") or p.get("OldValue") or "") or None
    return None


def parse(rec: dict) -> dict | None:
    """The facts of one Microsoft 365 audit record of a role change, plain values only, capped."""
    if not isinstance(rec, dict) or rec.get("Operation") not in ROLE_OPS:
        return None
    cap = lambda v, n=200: str(v)[:n] if v else None   # noqa: E731
    user = str(rec.get("UserId") or "")
    sp = _SP.match(user)
    actors = rec.get("Actor") or []
    app_id = next((str(a.get("ID")) for a in actors if isinstance(a, dict) and a.get("Type") == 2
                   and _IS_GUID.match(str(a.get("ID") or "")) and (not sp or str(a.get("ID")).lower() != sp.group(1).lower())), None)
    if sp:
        known = APPS.get((app_id or "").lower())
        actor = {"kind": "app", "name": cap(known[0] if known else _pick(actors, 1) or "an app"), "app_id": app_id,
                 "about": known[1] if known else None, "object_id": sp.group(1)}
    else:
        actor = {"kind": "person", "name": cap(user, 254)}
    target_id = str(rec.get("ObjectId") or "")
    target_name = next((str(t.get("ID")) for t in rec.get("Target") or [] if isinstance(t, dict) and t.get("Type") == 1
                        and not _IS_GUID.match(str(t.get("ID") or "")) and str(t.get("ID")) not in ("User", "Group")), None)
    kind = "group" if target_id.lower().startswith("group_") else "app" if target_id.lower().startswith("serviceprincipal_") else "user"
    try:
        extra = {p.get("Name"): p.get("Value") for p in rec.get("ExtendedProperties") or [] if isinstance(p, dict)}
        principal_tenant = (json.loads(extra.get("additionalDetails") or "{}") or {}).get("Principal Tenant ID")
    except (ValueError, AttributeError):
        principal_tenant = None
    role = _prop(rec, "Role.DisplayName")
    return {"operation": rec["Operation"], "adding": rec["Operation"].startswith("Add"),
            "eligible": "eligible" in rec["Operation"], "at": cap(rec.get("CreationTime"), 40),
            "result": cap(rec.get("ResultStatus"), 40), "actor": actor,
            "target": {"kind": kind, "name": cap(target_name or (target_id if _EMAIL.match(target_id) else None), 254),
                       "id": cap(target_id, 120)},
            "role": {"name": cap(role, 120), "template_id": cap(_prop(rec, "Role.TemplateId"), 40), "tier": tier(role)},
            "outside_tenant": cap(principal_tenant, 40) if principal_tenant and principal_tenant != rec.get("OrganizationId") else None}


def pattern(f: dict) -> str:
    app = (f["actor"].get("app_id") or "").lower()
    if app == PIM_APP:
        return "pim_on" if f["adding"] else "pim_off"
    if app == SUPPORT_APP:
        return "support"
    if f.get("outside_tenant"):
        return "outside"
    return "by_hand" if f["actor"]["kind"] == "person" else "by_app"


def explain(f: dict | None, person: dict | None = None) -> dict | None:
    """{sentence, meaning, verdict, note, check, technical} for the alert page. person: the directory's view of the
    target, when the viewer may see people (its name replaces the address)."""
    if not isinstance(f, dict) or not f.get("actor"):
        return None
    p, t = pattern(f), f["role"]["tier"]
    role = f["role"]["name"] or "an admin"
    who = (person or {}).get("name") or f["target"]["name"] or {"group": "a group", "app": "an app"}.get(f["target"]["kind"], "an account")
    if f["target"]["kind"] == "group" and f["target"]["name"]:
        who = f"the group {f['target']['name']}"
    outside = " from outside your organization" if f.get("outside_tenant") else ""
    actor = f["actor"]["name"] or "someone"
    temp = "eligibility for " if f["eligible"] else ""
    if p == "pim_on":
        s = f"{who} turned on temporary {role} access through Privileged Identity Management (PIM)."
    elif p == "pim_off":
        s = f"{who}'s temporary {role} access ended: Privileged Identity Management (PIM) removed it."
    elif p == "support":
        s = f"Microsoft's support system gave {who}{outside} the {role} role."
    elif f["adding"]:
        s = f"{'The app ' if p in ('by_app', 'outside') and f['actor']['kind'] == 'app' else ''}{actor} gave {who}{outside} {temp}the {role} role."
    else:
        s = f"{'The app ' if f['actor']['kind'] == 'app' else ''}{actor} removed {who}{outside} from {temp}the {role} role."
    label, power = TIERS.get(t, TIERS[None])
    meaning = f"{role} is {label.lower()}: it {power}." if t else f"{role}: {power}."
    if p == "pim_on" and t == READ:
        verdict, note = "expected", f"Usually expected if {who} is approved for this role in PIM."
        check = "Their PIM activation history and the reason they gave."
    elif p == "pim_on":
        verdict, note = "check", f"Expected only if {who} is approved for this role in PIM; it gives {label.lower()}."
        check = "That the activation was approved, and the reason they gave."
    elif not f["adding"] and p in ("pim_off", "by_hand", "by_app"):
        verdict, note, check = "expected", "Access being taken away is rarely a risk by itself.", None
    elif p == "support":
        verdict, note = "reason", "This is how Microsoft support staff get into your tenant during a support case."
        check = "That there was an open Microsoft support ticket at this time."
    elif p == "outside":
        verdict, note = "review", "An account from another organization got a role in yours."
        check = "Who that organization is and why it needs this access."
    elif p == "by_hand":
        verdict = "check" if t == READ else "review"
        note = "A person changed admin access directly, outside PIM's approval and time limit."
        check = "That the change was approved, and that the person making it is who it says."
    else:
        verdict, note = "review", "An app changed admin access."
        check = "What the app is and why it manages roles."
    tech = [("Operation", f["operation"]), ("Actor", f["actor"].get("object_id") and f"ServicePrincipal_{f['actor']['object_id']}"
                                              or f["actor"]["name"]),
            ("App ID", f["actor"].get("app_id")), ("Target", f["target"]["id"]), ("Role template", f["role"]["template_id"]),
            ("Principal's tenant", f.get("outside_tenant")), ("Result", f.get("result")), ("Audit time (UTC)", f.get("at"))]
    return {"sentence": s, "meaning": meaning, "tier": t, "tier_label": label, "pattern": p, "verdict": verdict,
            "note": note, "check": check, "actor_about": f["actor"].get("about"),
            "technical": [[k, v] for k, v in tech if v]}


def ai_facts(f: dict | None) -> dict | None:
    """What the AI read may see: the pattern, the app and the role, never a person's name or address."""
    if not isinstance(f, dict) or not f.get("actor"):
        return None
    return {"what_happened": pattern(f), "operation": f["operation"], "role": f["role"]["name"],
            "role_power": TIERS.get(f["role"]["tier"], TIERS[None])[0],
            "acted_by": f["actor"]["name"] if f["actor"]["kind"] == "app" else "a person",
            "acted_by_about": f["actor"].get("about"), "target_kind": f["target"]["kind"],
            "from_outside_the_organization": bool(f.get("outside_tenant"))}


async def enrich(splunk, db) -> int:
    """Look up the audit record of role-change notables not looked up yet (PER_SYNC at most). Read-only searches."""
    from sqlalchemy import select

    from api.models.settings import AppSetting
    rows = (await db.execute(select(AppSetting).where(AppSetting.key.like("threat_alert_splunk_%")))).scalars().all()
    todo = []
    for row in rows:
        try:
            payload = json.loads(row.value or "")
        except ValueError:
            continue
        raw = payload.get("raw") if isinstance(payload, dict) else None
        if isinstance(raw, dict) and "m365" not in payload and candidate(raw):
            todo.append((row, payload, raw))
    done = 0
    for row, payload, raw in todo[:PER_SYNC]:
        q = search(raw)
        facts = None
        if q:
            try:
                got = await splunk.run_search(q[0], earliest=str(q[1]), latest=str(q[2]), max_rows=1)
            except Exception as e:  # noqa: BLE001 -- Splunk busy or down: try again next sync
                log.warning("Microsoft 365 audit lookup failed: %s", type(e).__name__)
                break
            try:
                facts = parse(json.loads(got[0]["_raw"])) if got else None
            except (ValueError, KeyError, TypeError):
                facts = None
        payload["m365"] = facts or {"none": True}   # looked up once; nothing found is remembered too
        row.value = json.dumps(payload)
        done += 1
    if done:
        await db.commit()
    return done
