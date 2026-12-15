"""Horizon3.ai NodeZero (autonomous pentesting), GraphQL API: its weaknesses as findings, and what it proves about
reachability.

- Each weakness from a recent completed pentest is a finding under its own source (CVE aliases kept, CISA KEV, proof).
- A weakness NodeZero proved (has_proof) marks the same CVE on that host, from every other source, reachable.
- A network finding a scanner saw listening on a port, on a host NodeZero tested and found without that port open,
  is not reachable by an attacker on NodeZero's path: reachability_source "horizon3_closed" (likelihood zero).
  This uses NodeZero's open services per pentest (services_page, confirmed against the live API); if a tenant
  doesn't answer it, the closed-port check is skipped with a note.
Auth (docs.horizon3.ai): POST {"key": <API key>} to /v1/auth for a token (one hour), then GraphQL with Bearer."""
from __future__ import annotations

import logging
import re
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.core.ssrf import safe_client
from api.integrations.base import BaseConnector, register
from api.models.integration import Vendor

log = logging.getLogger("open-ctem.horizon3")

REGIONS = {"us": "https://api.gateway.horizon3ai.com", "eu": "https://api.gateway.horizon3ai.eu", "au": "https://api.gateway.horizon3ai.au"}
SOURCE = "horizon3"
PAGE = 100            # the API's maximum
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_PENTESTS = """query q($page_input: PageInput) { pentests_page(page_input: $page_input) { pentests {
  op_id op_type name state launched_at completed_at hosts_count services_count weaknesses_count impacts_count } } }"""
# Archived pentests: the list doesn't say, but it filters on is_archived (confirmed against the live API)
_ARCHIVED_IDS = """query q($page_input: PageInput) { pentests_page(page_input: $page_input) { pentests { op_id name } } }"""
ARCHIVED = {"filter_by_inputs": [{"field_name": "is_archived", "values": ["true"]}]}
_WEAK = """query q($op_id: String!, $page_input: PageInput) { weaknesses_page(input: {op_id: $op_id}, page_input: $page_input) {
  weaknesses { uuid vuln_id vuln_name vuln_category vuln_aliases vuln_cisa_kev vuln_known_ransomware_campaign_use severity
  score base_score context_score ip host_name has_proof impact_paths_count affected_asset_text } } }"""
# What else a NodeZero pentest knows, per host (field names confirmed against the live API)
_HOSTS = """query q($op_id: String!, $page_input: PageInput) { hosts_page(input: {op_id: $op_id}, page_input: $page_input) {
  hosts { ip ip_addresses host_name host_names os_names is_domain_controller is_in_scope score severity
  services_count weaknesses_count credentials_count cloud_provider } } }"""
_PATHS = """query q($op_id: String!, $page_input: PageInput) { attack_paths_page(input: {op_id: $op_id}, page_input: $page_input) {
  attack_paths { uuid name score severity impact_type impact_title affected_asset_text time_to_finding_s } } }"""
_CREDS = """query q($op_id: String!, $page_input: PageInput) { credentials_page(input: {op_id: $op_id}, page_input: $page_input) {
  credentials { uuid user_name cred_type is_cracked is_injected has_proof is_domain_admin ip host_name time_to_finding_s } } }"""
_STORES = """query q($op_id: String!, $page_input: PageInput) { data_stores_page(input: {op_id: $op_id}, page_input: $page_input) {
  data_stores { name ip host_name port data_store_type } } }"""
# Each open service NodeZero found in a pentest (confirmed against the live API: Service has ip, port, protocol,
# host_name; the API doesn't allow schema introspection)
_SERVICES = """query q($op_id: String!, $page_input: PageInput) { services_page(input: {op_id: $op_id}, page_input: $page_input) {
  services { ip port protocol host_name } } }"""


# The one write CTEM may send (api/core/nodezero_sync.py, approved 2026-12-14): set the IP scope of one asset group's
# own op template to its current list minus stale addresses. A partial update: no other setting is sent or changed.
SCOPE_WRITE = ("mutation ctem_remove_stale($input: UpdateOpTemplateInput!) "
               "{ update_op_template(input: $input) { op_template { uuid schedule_op_form { op_param_max_scope } } } }")
_TPL_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SCOPE_RE = re.compile(r"^[0-9a-fA-F:./, ]{1,200000}$")


# The third (user, 2026-12-14): create CTEM's own asset groups, one per source, with their current addresses
CREATE_WRITE = ("mutation ctem_create_group($schedule_op_form: ScheduleOpFormInput!) { create_asset_group(schedule_op_form: $schedule_op_form) "
                "{ asset_group { uuid name op_template_uuid op_series_uuid } } }")
CTEM_GROUPS = frozenset({"CTEM - FortiGate WANs", "CTEM - Cloud", "CTEM - Public ranges", "CTEM - Offices"})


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


def _dt(v):
    """NodeZero sends times without a zone ("2026-11-10T21:54:42"); they're UTC."""
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00")) if v else None
    except ValueError:
        return None
    return t.replace(tzinfo=timezone.utc) if t is not None and t.tzinfo is None else t


@register(Vendor.horizon3)
class Horizon3Connector(BaseConnector):
    _token: str | None = None
    _born: float = 0.0
    notes: list

    @property
    def _base(self) -> str:
        return REGIONS.get(str(self.config.get("region") or "us").lower(), REGIONS["us"])

    async def _auth(self, client) -> str:
        if self._token and time.time() - self._born < 50 * 60:   # tokens last an hour
            return self._token
        r = await client.post(f"{self._base}/v1/auth", json={"key": self.config["api_key"]})
        if r.status_code == 401:
            raise PermissionError("Horizon3 refused the API key (401)")
        r.raise_for_status()
        self._token, self._born = r.json()["token"], time.time()
        return self._token

    async def _gql(self, client, query: str, variables: dict | None = None) -> dict:
        read_only(query)
        return await self._send(client, query, variables)

    async def write_scope(self, client, template_uuid: str, scope: str) -> dict:
        """The one approved write (SCOPE_WRITE). Refused here, before anything leaves, unless it is exactly that."""
        v = {"input": {"uuid": template_uuid, "schedule_op_form": {"op_param_max_scope": scope}}}
        if not scope_write_ok(SCOPE_WRITE, v):
            raise PermissionError("Horizon3: CTEM sends only the approved scope update")
        return await self._send(client, SCOPE_WRITE, v)

    async def create_group(self, client, name: str, scope: str) -> dict:
        """The third approved write (CREATE_WRITE): one of CTEM's own groups, by its fixed name."""
        v = {"schedule_op_form": {"op_name": name, "op_type": "ExternalAssetDiscovery", "op_param_max_scope": scope}}
        if not create_write_ok(CREATE_WRITE, v):
            raise PermissionError("Horizon3: CTEM creates only its own asset groups")
        return await self._send(client, CREATE_WRITE, v)

    async def set_authorization(self, client, uuids: list[str], status: str) -> dict:
        """Inventory IPs to authorized or unauthorized (INVENTORY_AUTH), at most MAX_INVENTORY a call."""
        # NodeZero's InventoryAuthorizationStatus values are spelled "Authorized" and "Unauthorized" (its graphql_def)
        v = {"input": [{"uuid": u, "authorization_status": {"authorized": "Authorized", "unauthorized": "Unauthorized"}.get(status, status)}
                       for u in uuids]}
        if not inventory_auth_ok(INVENTORY_AUTH, v):
            raise PermissionError("Horizon3: CTEM sends only the approved authorization change")
        return await self._send(client, INVENTORY_AUTH, v)

    async def delete_inventory(self, client, uuids: list[str]) -> dict:
        """Stale inventory IPs deleted (INVENTORY_DELETE), at most MAX_INVENTORY a call."""
        v = {"uuids": list(uuids)}
        if not inventory_delete_ok(INVENTORY_DELETE, v):
            raise PermissionError("Horizon3: CTEM deletes only stale inventory IPs")
        return await self._send(client, INVENTORY_DELETE, v)

    async def _send(self, client, query: str, variables: dict | None = None) -> dict:
        if not ((query == SCOPE_WRITE and scope_write_ok(query, variables or {}))
                or (query == INVENTORY_AUTH and inventory_auth_ok(query, variables or {}))
                or (query == INVENTORY_DELETE and inventory_delete_ok(query, variables or {}))
                or (query == CREATE_WRITE and create_write_ok(query, variables or {}))):
            read_only(query)
        for attempt in range(2):
            tok = await self._auth(client)
            r = await client.post(f"{self._base}/v1/graphql", json={"query": query, "variables": variables or {}},
                                  headers={"Authorization": f"Bearer {tok}"})
            body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            expired = str(body.get("message") or body.get("Message") or "").lower()
            if attempt == 0 and (r.status_code in (401, 403) or "expired" in expired or "unauthorized" in expired):
                self._token = None   # sign in again once
                continue
            if body.get("errors"):   # before the status: a query the API rejects comes back as a 400 with its reasons
                raise ValueError("Horizon3: " + "; ".join(str(e.get("message"))[:200] for e in body["errors"][:3]))
            r.raise_for_status()
            return body.get("data") or {}
        raise PermissionError("Horizon3 refused the token")

    async def test_connection(self) -> bool:
        try:
            async with safe_client(timeout=30.0) as client:
                await self._gql(client, _PENTESTS, {"page_input": {"page_num": 1, "page_size": 1}})
            return True
        except Exception as e:  # noqa: BLE001
            log.warning("Horizon3 test failed: %s", type(e).__name__)
            return False

    async def _pages(self, client, query: str, key: str, inner: str, variables: dict, cap: int = 200,
                     page_extra: dict | None = None) -> list[dict]:
        out = []
        for page in range(1, cap + 1):
            data = await self._gql(client, query, {**variables, "page_input": {"page_num": page, "page_size": PAGE, **(page_extra or {})}})
            rows = ((data.get(key) or {}).get(inner)) or []
            out += rows
            if len(rows) < PAGE:
                break
        return out

    async def _services_query(self, client, op_id: str) -> str | None:
        """The services query, if this API answers it (a page of one); None, with a note, if it doesn't."""
        try:
            await self._gql(client, _SERVICES, {"op_id": op_id, "page_input": {"page_num": 1, "page_size": 1}})
            return _SERVICES
        except ValueError as e:
            log.warning("Horizon3 services query refused: %s", str(e)[:200])
            return None

    async def _extras(self, client, op_id: str) -> dict:
        """Hosts (what was tested, and how NodeZero rates each), attack paths, credentials and data stores; each is
        optional, so one the tenant doesn't answer is just left out."""
        out = {}
        for key, q, page, inner in (("hosts", _HOSTS, "hosts_page", "hosts"), ("paths", _PATHS, "attack_paths_page", "attack_paths"),
                                    ("creds", _CREDS, "credentials_page", "credentials"), ("stores", _STORES, "data_stores_page", "data_stores")):
            try:
                out[key] = await self._pages(client, q, page, inner, {"op_id": op_id}, cap=500)
            except ValueError as e:
                log.warning("Horizon3 %s not available: %s", key, str(e)[:160])
        return out

    async def _live_ops(self, client) -> tuple[list[dict], dict[str, str] | None]:
        """The pentests that aren't archived, and id -> name of those that are (None if NodeZero wouldn't say, and then
        nothing is left out or removed). An archived pentest's results leave CTEM."""
        ops = await self._pages(client, _PENTESTS, "pentests_page", "pentests", {}, cap=50)
        try:
            arch = await self._pages(client, _ARCHIVED_IDS, "pentests_page", "pentests", {}, cap=50, page_extra=ARCHIVED)
        except ValueError as e:
            self.notes.append("Horizon3 didn't say which pentests are archived, so none were left out")
            log.warning("Horizon3 archived pentests refused: %s", str(e)[:200])
            return ops, None
        archived = {str(o["op_id"]): str(o.get("name") or "")[:200] for o in arch if o.get("op_id")}
        live = [o for o in ops if str(o.get("op_id")) not in archived]
        if ops and not live:   # a filter the API ignored would look like this: never wipe NodeZero out on it
            self.notes.append("Horizon3 called every pentest archived, so none were left out")
            log.warning("Horizon3: every pentest came back archived; ignoring the archived list")
            return ops, None
        if len(live) < len(ops):
            self.notes.append(f"{len(ops) - len(live):,} archived pentest(s) left out")
        return live, archived

    async def _forget_archived(self, db, archived: dict[str, str] | None, live: list[dict]) -> dict:
        """What CTEM kept from archived pentests is removed: attack paths, run history, an asset's NodeZero view, and
        the "port closed" judgment they made on other tools' findings (older ones name the pentest but don't give
        its id: those go by name, only when no live pentest has that name)."""
        from sqlalchemy import delete

        from api.integrations.horizon3_apply import CLOSED
        from api.models.device import Device
        from api.models.risk import AttackPath, PentestRun
        from api.models.vuln import Finding
        if not archived:
            return {"paths": 0, "runs": 0, "views": 0, "closed": 0}
        views = 0
        for d in (await db.execute(select(Device).where(Device.pentest.is_not(None)))).scalars():
            if str((d.pentest or {}).get("pentest_id") or "") in archived:
                d.pentest = None
                views += 1
        names = {v for v in archived.values() if v} - {str(o.get("name") or "")[:200] for o in live}
        closed = 0
        for f in (await db.execute(select(Finding).where(Finding.reachability_source == CLOSED))).scalars():
            nc = (f.details or {}).get("nodezero_closed") or {}
            if str(nc.get("pentest_id") or "") in archived or (not nc.get("pentest_id") and nc.get("pentest") in names):
                f.is_reachable, f.reachability_source = None, None   # back to what the scanner said: a rescore follows
                f.details = {k: v for k, v in (f.details or {}).items() if k != "nodezero_closed"}
                closed += 1
        paths = [r.id for r in (await db.execute(select(AttackPath).where(AttackPath.confirmed_by == SOURCE))).scalars()
                 if str((r.graph or {}).get("pentest_id") or (r.external_id or "").split(":", 1)[0]) in archived]
        for i in range(0, len(paths), 500):
            await db.execute(delete(AttackPath).where(AttackPath.id.in_(paths[i:i + 500])))
        ids = sorted(archived)
        runs = 0
        for i in range(0, len(ids), 500):
            runs += (await db.execute(delete(PentestRun).where(PentestRun.source == SOURCE, PentestRun.op_id.in_(ids[i:i + 500])))).rowcount or 0
        await db.commit()
        if paths or runs or views or closed:
            log.info("Horizon3: from archived pentests, removed %d attack paths, %d pentest runs, %d asset views and %d "
                     "port-closed judgments", len(paths), runs, views, closed)
        return {"paths": len(paths), "runs": runs, "views": views, "closed": closed}

    async def _paths(self, client, db, ops: list[dict], open_series: list[dict] | None) -> None:
        """Attack paths with their chain, from every pentest that had an impact: read once, then again while recent."""
        from api.integrations import horizon3_apply as apply
        from api.integrations import horizon3_story as story
        from api.integrations.base import load_sync_state, save_sync_state
        state = await load_sync_state(db, getattr(self, "integration_id", None))
        read = set(state.get("paths_read") or [])
        recent = datetime.now(timezone.utc) - timedelta(days=int(self.config.get("op_days") or 30))
        still_open = None if open_series is None else {(s.get("ip"), str(s.get("vuln_id") or "")[:200]) for s in open_series}
        from api.integrations import horizon3_runs as runs_
        cache: dict = {}
        runs = await runs_.known(db)   # every finished pentest is kept, with the impacts it proved (reports count them)
        for op in ops:
            if not runs_.finished(op) or not op.get("impacts_count"):
                await runs_.record(db, runs, op, None)
                continue
            if op["op_id"] in read and (_dt(op.get("completed_at")) or recent) < recent and not runs_.needs_paths(runs, op):
                await runs_.record(db, runs, op, None)
                continue
            try:
                paths = await self._pages(client, story.PATHS_QUERY, "attack_paths_page", "attack_paths", {"op_id": op["op_id"]}, cap=50)
            except ValueError as e:
                self.notes.append("Horizon3 didn't answer the attack path chain, so paths keep their summary only")
                log.warning("Horizon3 attack paths refused: %s", str(e)[:200])
                await db.commit()
                return
            await story.save_paths(db, op, paths, lambda ip, name: apply._device(db, ip, name, cache, create=False), still_open, recent)
            await runs_.record(db, runs, op, paths)
            read.add(op["op_id"])
        runs_.judge(runs, still_open, recent)
        await db.commit()
        pruned = await story.prune(db, still_open, recent)
        if pruned["paths"] or pruned["assets"]:
            log.info("Horizon3: removed %d attack paths and %d assets that are no longer real", pruned["paths"], pruned["assets"])
        await save_sync_state(db, getattr(self, "integration_id", None), {**state, "paths_read": sorted(read)[-2000:]})

    async def _open_series(self, client) -> list[dict] | None:
        """Every open weakness series (NodeZero's weaknesses tracked across pentests); None if the API has none."""
        from api.integrations.horizon3_series import OPEN, QUERY
        try:
            return await self._pages(client, QUERY, "weakness_series_page", "weakness_series", {}, cap=500, page_extra=OPEN)
        except ValueError as e:
            self.notes.append("Horizon3's API offered no weakness series, so only the last pentests' weaknesses are read")
            log.warning("Horizon3 weakness series refused: %s", str(e)[:200])
            return None

    async def _apply(self, db, apply, op, weak, services, extra, tries: int = 3, findings: bool = True) -> int:
        """Apply one pentest; a deadlock with another writer to the same assets is retried (the work is idempotent)."""
        import asyncio

        from sqlalchemy.exc import DBAPIError
        for attempt in range(tries):
            try:
                return await apply.op(db, op, weak, services, extra, findings=findings, iid=getattr(self, "integration_id", None))
            except DBAPIError as e:
                await db.rollback()
                if "deadlock" not in str(e).lower() or attempt == tries - 1:
                    raise
                log.warning("Horizon3: deadlock applying %s; retrying", op.get("op_id"))
                await asyncio.sleep(2 * (attempt + 1))
        return 0

    async def _save_series(self, db, apply, series, open_series, proof, tries: int = 3, external=None) -> tuple[int, int]:
        """Every open weakness written and the rest closed, in one transaction; a deadlock with another writer to the
        same assets (an EDR import) rolls it back and runs it again from the start (it's an upsert), instead of losing
        the whole sync's work."""
        import asyncio

        from sqlalchemy.exc import DBAPIError
        iid = getattr(self, "integration_id", None)
        for attempt in range(tries):
            cache: dict = {}   # devices looked up in this attempt's transaction
            try:
                wrote, seen = await series.apply(db, open_series, proof, lambda ip, name=None: apply._device(db, ip, name, cache), iid,
                                                 known=lambda ip, name=None: apply._device(db, ip, name, cache, create=False))
                if external is not None:   # proved from the internet: the finding on the server behind it, and an incident
                    from api.integrations import horizon3_external as ext
                    seen |= await ext.apply(db, external, iid)
                closed = await series.close_the_rest(db, seen, iid)
                await series.mark_exploited(db)   # what's still open and proved, now that the rest is gone
                await db.commit()
                return wrote, closed
            except DBAPIError as e:
                await db.rollback()
                if "deadlock" not in str(e).lower() or attempt == tries - 1:
                    raise
                log.warning("Horizon3: deadlock saving the open weaknesses; retrying")
                await asyncio.sleep(5 * (attempt + 1))
        return 0, 0

    async def sync(self, db: AsyncSession) -> int:
        self.notes = []
        days = int(self.config.get("op_days") or 30)
        since = datetime.now(timezone.utc) - timedelta(days=days)
        n = 0
        async with safe_client(timeout=60.0) as client:
            ops, archived = await self._live_ops(client)
            done = [o for o in ops if str(o.get("state") or "").lower() in ("done", "complete", "completed")
                    and (_dt(o.get("completed_at")) or datetime.min.replace(tzinfo=timezone.utc)) >= since]
            done.sort(key=lambda o: _dt(o.get("completed_at")))   # oldest first, so the newest run has the last word
            svc_q = await self._services_query(client, done[0]["op_id"]) if done else None
            if done and not svc_q:
                self.notes.append("Horizon3's API offered no services query, so findings aren't marked unreachable yet")
            from api.integrations import horizon3_apply as apply
            from api.integrations import horizon3_series as series
            open_series = await self._open_series(client)
            if open_series is not None:   # the window applies here too: a weakness no pentest saw in it is closed
                old = sum(1 for s in open_series if (_dt(s.get("last_seen_at")) or since) < since)
                open_series = [s for s in open_series if (_dt(s.get("last_seen_at")) or since) >= since]
                if old:
                    self.notes.append(f"{old:,} weakness(es) NodeZero still lists as open weren't seen by a pentest in the "
                                      f"last {days} days, so they aren't findings")
                if archived:   # last seen by an archived pentest: not a finding, so close_the_rest removes it
                    kept = [s for s in open_series if str(s.get("last_op_id") or "") not in archived]
                    if len(kept) < len(open_series):
                        self.notes.append(f"{len(open_series) - len(kept):,} open weakness(es) last seen by an archived "
                                          "pentest aren't findings")
                    open_series = kept
            proof = {}
            for op in done:
                weak = await self._pages(client, _WEAK, "weaknesses_page", "weaknesses", {"op_id": op["op_id"]})
                proof.update({(w.get("ip"), str(w.get("vuln_id") or "")[:200]): True for w in weak if w.get("has_proof")})
                # Open services from the pentests that scan the network (an AD password audit doesn't)
                services = (await self._pages(client, svc_q, "services_page", "services", {"op_id": op["op_id"]}, cap=2000)
                            if svc_q and str(op.get("op_type") or "") == "NodeZero" else None)
                extra = await self._extras(client, op["op_id"]) if str(op.get("op_type") or "") == "NodeZero" else {}
                n += await self._apply(db, apply, op, weak, services, extra, findings=open_series is None)
            if open_series is not None:   # every weakness NodeZero still has open, whichever pentest last saw it
                # What each pentest proved, however old: an exploited weakness stays exploited while it's open
                from api.integrations import horizon3_story as story
                for op in (o for o in ops if str(o.get("state") or "").lower() in ("done", "complete", "completed", "ended")):
                    for w in await self._pages(client, series.PROVED_QUERY, "weaknesses_page", "weaknesses",
                                               {"op_id": op["op_id"]}, cap=100, page_extra=series.PROVED):
                        key = (w.get("ip"), str(w.get("vuln_id") or "")[:200])
                        if not isinstance(proof.get(key), dict):   # ops come newest first: the newest proof wins
                            proof[key] = story.proof_of(w, op)
                from api.integrations import horizon3_external as ext
                try:   # what NodeZero proved from the internet, a running Continuous External Test's included
                    external = await ext.collect(self, client, ops, since)
                except (ValueError, KeyError, TypeError) as e:
                    external = None
                    self.notes.append("Horizon3's external results couldn't be read this time")
                    log.warning("Horizon3 external results: %s", str(e)[:200])
                wrote, closed = await self._save_series(db, apply, series, open_series, proof, external=external)
                from api.integrations.pentest_merge import reconcile
                await reconcile(db)   # what a scanner also has open stays one finding (the scanner's)
                log.info("Horizon3: %d open weaknesses from %d series, %d closed", wrote, len(open_series), closed)
                n += wrote
            await self._paths(client, db, ops, open_series)
            await self._forget_archived(db, archived, ops)
        if self.notes:
            log.info("Horizon3: %s", "; ".join(self.notes))
        return n
