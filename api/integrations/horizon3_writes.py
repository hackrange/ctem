"""NodeZero writes CTEM may send, each pinned to its exact query text and variable shapes, and the read-only guard
for everything else. The connector (api/integrations/horizon3.py) refuses any request these don't allow before it leaves."""
from __future__ import annotations

import re


# The one write CTEM may send (api/core/nodezero_sync.py, approved 2026-12-14): set the IP scope of one asset group's
# own op template to its current list minus stale addresses. A partial update: no other setting is sent or changed.
SCOPE_WRITE = ("mutation ctem_remove_stale($input: UpdateOpTemplateInput!) "
               "{ update_op_template(input: $input) { op_template { uuid schedule_op_form { op_param_max_scope } } } }")
_TPL_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SCOPE_RE = re.compile(r"^[0-9a-fA-F:./, ]{1,200000}$")


# The third (user, 2026-12-14): create CTEM's own asset groups, one per source, with their current addresses
CREATE_WRITE = ("mutation ctem_create_group($schedule_op_form: ScheduleOpFormInput!) { create_asset_group(schedule_op_form: $schedule_op_form) "
                "{ asset_group { uuid name op_template_uuid op_series_uuid } } }")
CTEM_GROUPS = frozenset({"CTEM - FortiGate WANs", "CTEM - Cloud", "CTEM - Public ranges", "CTEM - Offices", "CTEM - Web sites"})


def create_write_ok(query: str, variables: dict) -> bool:
    if query != CREATE_WRITE or not isinstance(variables, dict) or set(variables) != {"schedule_op_form"}:
        return False
    form = variables["schedule_op_form"]
    # an external asset group, like those made in the portal (without op_type NodeZero would make an internal pentest one)
    if (not isinstance(form, dict) or set(form) != {"op_name", "op_type", "op_param_max_scope"} or form["op_name"] not in CTEM_GROUPS
            or form["op_type"] != "ExternalAssetDiscovery"):
        return False
    scope = form["op_param_max_scope"]
    return isinstance(scope, str) and bool(scope.strip(" ,")) and bool(_SCOPE_RE.match(scope))


# The fourth (user, 2026-12-16: "I want the data in ctem to reflect horizon3"): NodeZero keeps a scope's addresses as the
# scope's own list, which update_op_template never changes (it sets only the scan settings), so a scope is updated
# through the scope itself: either its address list, or a daily discovery schedule ("0 H * * *", on, never off).
# Confirmed against the live API 2026-12-16: the list matched exactly right after the call, and the schedule read back
# as "Daily, At 06:00 AM".
SCOPE_UPDATE = ("mutation ctem_update_scope($input: UpdateInventoryOpScopeInput!) { update_inventory_op_scope(input: $input) "
                "{ uuid name cidr_count ead_schedule_uuid } }")
_DAILY = re.compile(r"^0 ([0-9]|1[0-9]|2[0-3]) \* \* \*$")


def scope_update_ok(query: str, variables: dict) -> bool:
    """True only for SCOPE_UPDATE with exactly {input: {uuid, schedule_op_form: {op_param_max_scope}}} and a non-empty
    address list, or exactly {input: {uuid, ead_schedule_enabled: true, ead_cron_expression: "0 H * * *"}}."""
    if query != SCOPE_UPDATE or not isinstance(variables, dict) or set(variables) != {"input"}:
        return False
    inp = variables["input"]
    if not isinstance(inp, dict) or not _TPL_UUID.match(str(inp.get("uuid") or "")):
        return False
    keys = set(inp) - {"uuid"}
    if keys == {"schedule_op_form"}:
        form = inp["schedule_op_form"]
        if not isinstance(form, dict) or set(form) != {"op_param_max_scope"}:
            return False
        scope = form["op_param_max_scope"]
        return isinstance(scope, str) and bool(scope.strip(" ,")) and bool(_SCOPE_RE.match(scope))
    if keys == {"ead_schedule_enabled", "ead_cron_expression"}:
        return inp["ead_schedule_enabled"] is True and isinstance(inp["ead_cron_expression"], str) and bool(_DAILY.match(inp["ead_cron_expression"]))
    return False


# The cleanup (user, 2026-12-14: stale addresses "removed, unauthorized and removed from the external ips"): set an
# inventory IP's authorization (and nothing else), and delete stale inventory IPs, by their inventory ids
INVENTORY_AUTH = ("mutation ctem_inventory_auth($input: [UpdateInventoryIpInput!]!) "
                  "{ update_inventory_ips(input: $input) { uuid ip authorization_status } }")
INVENTORY_DELETE = "mutation ctem_inventory_delete($uuids: [ID!]!) { delete_inventory_ips(uuids: $uuids) { deleted_count } }"
_INV_ID = _TPL_UUID
MAX_INVENTORY = 100


def inventory_auth_ok(query: str, variables: dict) -> bool:
    if query != INVENTORY_AUTH or not isinstance(variables, dict) or set(variables) != {"input"}:
        return False
    rows = variables["input"]
    return (isinstance(rows, list) and 0 < len(rows) <= MAX_INVENTORY
            and all(isinstance(r, dict) and set(r) == {"uuid", "authorization_status"} and _INV_ID.match(str(r["uuid"]))
                    and r["authorization_status"] in ("Authorized", "Unauthorized") for r in rows))


def inventory_delete_ok(query: str, variables: dict) -> bool:
    if query != INVENTORY_DELETE or not isinstance(variables, dict) or set(variables) != {"uuids"}:
        return False
    ids = variables["uuids"]
    return isinstance(ids, list) and 0 < len(ids) <= MAX_INVENTORY and all(isinstance(x, str) and _INV_ID.match(x) for x in ids)


def scope_write_ok(query: str, variables: dict) -> bool:
    """True only for SCOPE_WRITE with exactly {input: {uuid, schedule_op_form: {op_param_max_scope}}} and a non-empty
    list of addresses and ranges: never another mutation, field or setting."""
    if query != SCOPE_WRITE or not isinstance(variables, dict) or set(variables) != {"input"}:
        return False
    inp = variables["input"]
    if not isinstance(inp, dict) or set(inp) != {"uuid", "schedule_op_form"} or not _TPL_UUID.match(str(inp["uuid"])):
        return False
    form = inp["schedule_op_form"]
    if not isinstance(form, dict) or set(form) != {"op_param_max_scope"}:
        return False
    scope = form["op_param_max_scope"]
    return isinstance(scope, str) and bool(scope.strip(" ,")) and bool(_SCOPE_RE.match(scope))


def read_only(query: str) -> str:
    """CTEM only reads from NodeZero: one query operation, never a mutation or subscription."""
    body = re.sub(r"#[^\n]*", "", str(query)).strip()
    if not body.startswith(("query", "{")) or re.search(r"\b(mutation|subscription)\b", body):
        raise PermissionError("Horizon3: CTEM sends read-only queries only")
    return query
