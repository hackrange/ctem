"""Broad Exception requests: the detailed, attested form (types of data held, questions that challenge the setup, the
proposal, notes) either sent as a link to an owner (kind "link", api/routes/rfi_links.py and rfi_public.py) or filled
in inside CTEM by a signed-in person who may request exceptions (kind "request", api/routes/exception_requests.py).

Both share this: the form fixed when the request is made, answers saved field by field, a submission that needs every
answer and an attestation, sealed with an HMAC, and, when the proposal is a time-limited exception or keeping it with
added controls, pending exceptions for admin or cyber to approve: one per vulnerability, on the devices the request
covers that still have it open and aren't already covered by another open or approved exception."""
from __future__ import annotations

import json
import secrets
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.models.rfi import RfiLink

MAX_VULNS = 50
REQUEST_DAYS = 30          # how long an unfinished request inside CTEM is kept
CONTROLS_DAYS = 90         # "keep it with added controls" with no date: reviewed after this many days


def now() -> datetime:
    return datetime.now(timezone.utc)


def aware(d):
    return d.replace(tzinfo=timezone.utc) if d is not None and d.tzinfo is None else d


async def visible_devices(db: AsyncSession, user, vuln_id: str) -> list[str]:
    """Devices with this vulnerability open that this person can see."""
    from api.auth.device_scope import device_scope
    from api.models.device import Device
    from api.models.vuln import Finding, FindingStatus
    stmt = (select(Finding.device_id).join(Device, Device.id == Finding.device_id)
            .where(Finding.vuln_id == vuln_id, Finding.status.in_((FindingStatus.open, FindingStatus.in_progress))))
    access = await device_scope(user, db)
    if access is not None:
        stmt = stmt.where(access)
    return list(dict.fromkeys(str(r[0]) for r in (await db.execute(stmt.limit(5000))).all()))


async def readable(db: AsyncSession, me, rows: list[RfiLink]) -> set[str]:
    """Which of these requests this person may read. A request names its resources, carries the owner's answers and
    who attested, so seeing the vulnerability isn't enough: someone who sees only some assets reads the ones they
    made, and the ones where every resource it covers is theirs to see (none recorded, or one since gone: not theirs)."""
    from api.auth.device_scope import device_scope
    from api.models.device import Device
    access = await device_scope(me, db)
    if access is None:
        return {x.id for x in rows}
    uid = str(me.id)
    covers = {x.id: {d for devs in (x.device_map or {}).values() for d in devs or []}
              for x in rows if uid not in (x.created_by, x.owner_id)}
    wanted, seen = sorted(set().union(*covers.values())) if covers else [], set()
    for i in range(0, len(wanted), 5000):
        seen |= {str(r[0]) for r in (await db.execute(select(Device.id).where(Device.id.in_(wanted[i:i + 5000]), access))).all()}
    return {x.id for x in rows if x.id not in covers or (covers[x.id] and covers[x.id] <= seen)}


async def build(db: AsyncSession, me, vuln_ids: list, *, kind: str, recipient: str = "", days: int = REQUEST_DAYS,
                device_ids: list[str] | None = None) -> tuple[RfiLink, str]:
    """A new request (not committed) and its key. 404 (from gather) for a vulnerability this person can't see."""
    from fastapi import HTTPException

    from api.core import rfi_form
    from api.core.vuln_report_data import gather
    from api.core.vuln_report_text import words
    from api.main import _get_branding
    ids = list(dict.fromkeys(str(v) for v in vuln_ids))[:MAX_VULNS]
    first, more, devmap = None, [], {}
    for vid in ids:
        # 404 unless this person can see it; only the resources they can see, and of those only the chosen ones
        s = await gather(db, me, vid, {str(d) for d in device_ids} if device_ids is not None else None)
        devs = await visible_devices(db, me, vid)
        if device_ids is not None:   # chosen on the vulnerability's page: only those, and only ones that have it
            wanted = {str(d) for d in device_ids}
            if not wanted <= set(devs):
                raise HTTPException(404)
            devs = [d for d in devs if d in wanted]
        devmap[vid] = devs
        if first is None:
            first = s
        else:
            more.append(s)
    text, how = await words(db, "rfi", first)
    brand = await _get_branding(db)
    t, key = now(), secrets.token_urlsafe(32)
    meta = {"ref": f"BE-{t:%Y%m%d}-{secrets.token_hex(3).upper()}", "requested_by": me.username, "recipient": recipient,
            "org_name": brand.get("org_name"), "app_title": brand.get("title", "open-ctem"), "accent_color": brand.get("accent_color", "#f5a623")}
    f = rfi_form.form(first, text, meta)
    if more:   # one form for several: the first one's questions, every vulnerability and resource listed
        f["vulns"] = [{"title": s["vuln"].get("title") or "Vulnerability", "cve": s["vuln"].get("cve_id") or ""} for s in [first, *more]]
        f["title"] = f"{len(f['vulns'])} vulnerabilities: {f['title']} and {len(more)} more"
        extra = [{"name": r["name"], "type": r["type"], "env": r["env"], "region": r.get("region") or ""} for s in more for r in s["resources"]]
        f["resources"] = (f["resources"] + extra)[:rfi_form.MAX_RESOURCES]
        f["total"] = first["total"] + sum(s["total"] for s in more)
    report = {"s": {k: first[k] for k in ("vuln", "resources", "total", "category", "heat", "by_env")}, "text": text, "how": how}
    from api.routes.rfi_links import key_hash
    x = RfiLink(vuln_id=ids[0], key_hash=key_hash(key), key_enc=key if kind == "link" else None, recipient=recipient or None,
                created_by=str(me.id), created_by_name=me.username, created_at=t, expires_at=t + timedelta(days=days),
                snapshot=json.loads(json.dumps({"form": f, "report": report}, default=str)), draft={"answers": {}, "edits": {}},
                draft_rev=0, kind=kind, owner_id=str(me.id) if kind == "request" else None, vuln_ids=ids, device_map=devmap)
    db.add(x)
    await db.flush()
    return x, key


def save(x: RfiLink, editor: str, changes: dict) -> dict:
    """Merges only the changed, checked fields into the draft; ValueError for a field this form doesn't take."""
    from api.core import rfi_form
    f = (x.snapshot or {}).get("form") or {}
    changes = rfi_form.clean_changes(f, changes)
    d = dict(x.draft or {})
    answers, edits = dict(d.get("answers") or {}), dict(d.get("edits") or {})
    t = now().isoformat()
    for k, v in changes.items():
        if answers.get(k, "") != v:
            answers[k] = v
            edits[k] = {"by": (editor or "").strip() or "Someone with the link", "at": t}
    if changes:
        x.draft = {"answers": answers, "edits": edits}
        x.draft_rev = (x.draft_rev or 0) + 1
        x.last_saved_at = now()
    return {"answers": answers, "edits": edits, "rev": x.draft_rev, "saved_at": t}


def need(f: dict, answers: dict) -> list[str]:
    """What's still missing: every question, and a proposal (fix, exception or added controls)."""
    from api.core import rfi_form
    out = rfi_form.missing(f, answers)
    if not answers.get("proposal"):
        out.append("proposal")
    return out


def _until(answers: dict) -> datetime:
    from api.core import vuln_exceptions as vx
    today = now().date()
    try:
        d = date.fromisoformat(answers.get("proposal_date") or "")
    except ValueError:
        d = None
    if answers.get("proposal") == "controls" and d is None:
        d = today + timedelta(days=CONTROLS_DAYS)
    if d is None or d <= today:
        d = today + timedelta(days=CONTROLS_DAYS)
    return vx.end_of_day(min(d, today + timedelta(days=vx.MAX_DAYS)))


def reason(f: dict, answers: dict, attest: dict) -> tuple[str, str]:
    """The exception's reason and compensating controls, from the attested answers (the full record stays with the request)."""
    prop = {"exception": "a time-limited exception", "controls": "keep it with added controls"}.get(answers.get("proposal"), "")
    held = [d["label"] for d in f.get("data_classes") or [] if answers.get(f"{d['id']}_held") == "Yes"]
    head = (f"Broad Exception {f.get('ref')}, attested by {attest.get('full_name')} ({attest.get('job_title')}). "
            f"Proposal: {prop}. Data held: {', '.join(held) or 'none of the listed types'}.")
    qa, controls = [], []
    for sec in f.get("sections") or []:
        for q in sec["questions"]:
            line = f"{q['n']}. {q['question']}\n{answers.get(q['id'], '')}"
            (controls if sec["title"] in ("Compensating controls", "Monitoring and response") else qa).append(line)
    body = "\n\n".join([head, *qa, *([f"Notes: {answers['notes']}"] if answers.get("notes") else [])])
    return body[:6000], "\n\n".join(controls)[:6000]


async def to_exceptions(db: AsyncSession, x: RfiLink, answers: dict, attest: dict, requested_by: str, requested_by_id: str | None) -> list[str]:
    """Pending exceptions for what the request asked for (nothing for a fix). Devices already covered by another open
    or approved exception are left out; a vulnerability with none left gets none."""
    from api.core import vuln_exceptions as vx
    from api.models.vuln import ExceptionScope, ExceptionStatus, Finding, FindingStatus, VulnException
    if answers.get("proposal") not in ("exception", "controls"):
        return []
    f = (x.snapshot or {}).get("form") or {}
    why, controls = reason(f, answers, attest)
    until, made = _until(answers), []
    for vid in x.vuln_ids or [x.vuln_id]:
        devs = (x.device_map or {}).get(vid) or []
        if not devs:
            continue
        still = {str(r[0]) for r in (await db.execute(select(Finding.device_id).where(
            Finding.vuln_id == vid, Finding.device_id.in_(devs),
            Finding.status.in_((FindingStatus.open, FindingStatus.in_progress))))).all()}
        live = (await db.execute(select(VulnException).where(
            VulnException.vuln_id == vid, VulnException.status.in_([ExceptionStatus.pending, ExceptionStatus.approved])))).scalars().all()
        covered: set[str] = set()
        for e in live:
            if e.status == ExceptionStatus.approved and not vx.is_active(e):
                continue
            if e.scope in (ExceptionScope.all, ExceptionScope.tag):
                covered = set(devs)
                break
            covered |= set(e.device_ids or [])
        left = [d for d in devs if d in still and d not in covered]
        for i in range(0, len(left), vx.MAX_DEVICES):
            exc = VulnException(vuln_id=vid, scope=ExceptionScope.devices, device_ids=left[i:i + vx.MAX_DEVICES], kind="exception",
                                reason=why, compensating_controls=controls or None, expires_at=until,
                                status=ExceptionStatus.pending, requested_by_id=requested_by_id,
                                requested_by=requested_by[:255], requested_at=now(), request_id=x.id)
            db.add(exc)
            await db.flush()
            made.append(str(exc.id))
    return made


async def submit(db: AsyncSession, x: RfiLink, editor: str, changes: dict, attest: dict, *, ip: str, user_agent: str,
                 email_verified, actor: str, requested_by: str, requested_by_id: str | None) -> dict:
    """Locks the response (ValueError, or a dict with "missing", when it can't be yet): seals it, writes the audit row,
    makes the pending exceptions it asks for. The caller commits."""
    from api.core import rfi_form
    from api.models.settings import AuditLog
    f = (x.snapshot or {}).get("form") or {}
    answers = {**((x.draft or {}).get("answers") or {}), **rfi_form.clean_changes(f, changes)}
    attest = rfi_form.clean_attestation(attest)
    missing = need(f, answers)
    if missing:
        return {"missing": missing}
    t = now()
    attest |= {"email_verified": email_verified, "ip": ip, "user_agent": (user_agent or "")[:300]}
    x.answers, x.attestation, x.submitted_at = answers, attest, t
    x.seal = rfi_form.seal(x.id, x.vuln_id, f, answers, attest, t)
    x.draft = {"answers": {}, "edits": {}}   # the submitted copy is the record; no second copy lying around
    x.exception_ids = await to_exceptions(db, x, answers, attest, requested_by, requested_by_id)
    n = len(x.exception_ids)
    db.add(AuditLog(actor_user_id=requested_by_id if x.kind == "request" else None, actor_username=actor[:255],
                    action="rfi_link.submit", resource_type="rfi_link", resource_id=x.id, ip_address=ip,
                    detail=(f"{f.get('ref')} answered and attested ({'signed in' if email_verified == 'signed_in' else 'email confirmed' if email_verified else 'email not confirmed'})"
                            + (f"; {n} exception request{'s' if n != 1 else ''} waiting for approval" if n else ""))))
    return {"state": "submitted", "ref": f.get("ref"), "submitted_at": t.isoformat(), "by": attest["full_name"], "seal": x.seal,
            "exceptions": n}
