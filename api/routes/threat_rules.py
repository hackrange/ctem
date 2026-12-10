"""Admin > Threat Curated Rules (api/hunt/curated.py): list, add, edit, review, test and remove, draft with the AI,
import rules another AI wrote from the framework file, and download that file (api/hunt/rule_author.py). Admins only;
every change is in the Audit Log, and a rule is checked to stay generic whoever writes it."""
from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.rbac import require
from api.core.db import get_session
from api.models.threat_rule import ThreatRule
from api.models.user import User

router = APIRouter(prefix="/api/v1/threat-rules", tags=["admin"])
Text = Field(min_length=1, max_length=120, pattern=r"^[^\x00-\x1f<>]+$")
Technique = Field(default_factory=list, max_length=10)


class RuleBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Text
    kind: Literal["alert", "splunk", "triage"] = "alert"
    match: dict
    severity: Literal["critical", "high", "medium", "low"] = "high"
    description: str | None = Field(None, max_length=600, pattern=r"^[^\x00-\x08\x0b-\x1f<>]*$")
    what_to_do: list[str] = Field(default_factory=list, max_length=8)
    attack: list[str] = Technique
    enabled: StrictBool = True


class TryBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["alert", "splunk", "triage"] = "alert"
    match: dict
    days: Literal[7, 30, 90] = 30


class DraftBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    describe: str = Field(min_length=10, max_length=2000)


class ImportBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rules: list[dict] = Field(min_length=1, max_length=50)
    notes: str | None = Field(None, max_length=4000)   # what the other AI said alongside its rules; not kept


class RulePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(None, min_length=1, max_length=120, pattern=r"^[^\x00-\x1f<>]+$")
    match: dict | None = None
    severity: Literal["critical", "high", "medium", "low"] | None = None
    description: str | None = Field(None, max_length=600, pattern=r"^[^\x00-\x08\x0b-\x1f<>]*$")
    what_to_do: list[str] | None = Field(None, max_length=8)
    enabled: StrictBool | None = None
    reviewed: StrictBool | None = None


def _view(r: ThreatRule) -> dict:
    return {"id": str(r.id), "name": r.name, "kind": r.kind, "match": r.match, "severity": r.severity,
            "description": r.description, "what_to_do": r.what_to_do or [], "attack": r.attack or [], "enabled": r.enabled,
            "status": r.status, "learned_from": r.learned_from, "hits": r.hits,
            "last_hit_at": r.last_hit_at.isoformat() if r.last_hit_at else None, "created_by": r.created_by,
            "created_at": r.created_at.isoformat() if r.created_at else None}


async def _rule(db, rule_id: uuid.UUID) -> ThreatRule:
    r = (await db.execute(select(ThreatRule).where(ThreatRule.id == str(rule_id)))).scalar_one_or_none()
    if r is None:
        raise HTTPException(404)
    return r


async def _checked(db, kind: str, match: dict, skip_id: str | None = None) -> tuple[dict, str]:
    from api.hunt import curated
    try:
        clean = curated.validate(kind, match, await curated.known_names(db))
    except (ValueError, TypeError) as e:
        raise HTTPException(400, detail=str(e)) from None
    fp = curated.fingerprint(kind, clean)
    dupe = (await db.execute(select(ThreatRule.id).where(ThreatRule.fingerprint == fp))).scalar_one_or_none()
    if dupe and str(dupe) != skip_id:
        raise HTTPException(409, detail="A rule with the same pattern already exists")
    return clean, fp


@router.get("")
async def list_rules(_: User = Depends(require("threat.rules")), db: AsyncSession = Depends(get_session)):
    from api.hunt import curated_pack
    from api.hunt.ai import get_ai
    await curated_pack.sync(db)   # the built-in pack appears as soon as CrowdStrike is enabled
    rows = (await db.execute(select(ThreatRule).order_by(ThreatRule.status, ThreatRule.hits.desc(), ThreatRule.name))).scalars()
    return {"rules": [_view(r) for r in rows], "ai": await get_ai(db) is not None}


@router.get("/framework")
async def rule_framework(vocabulary: bool = False, _: User = Depends(require("threat.rules")), db: AsyncSession = Depends(get_session)):
    """The rule framework for another AI (rule_framework.json), with this install's alert vocabulary when asked."""
    from api.hunt.rule_author import framework
    return JSONResponse(await framework(db, vocabulary),
                        headers={"Content-Disposition": 'attachment; filename="open-ctem-threat-rule-framework.json"'})


@router.post("/try")
async def try_rule(body: TryBody, _: User = Depends(require("threat.rules")), db: AsyncSession = Depends(get_session)):
    """What a rule not saved yet would match in recent alerts: the false positive check before saving."""
    from api.hunt import curated
    from api.hunt.rule_author import trial
    try:
        clean = curated.validate(body.kind, body.match, await curated.known_names(db))
    except (ValueError, TypeError) as e:
        raise HTTPException(400, detail=str(e)) from None
    return {"match": clean, **await trial(db, body.kind, clean, body.days)}


@router.post("/draft")
async def draft_rules(body: DraftBody, admin: User = Depends(require("threat.rules")), db: AsyncSession = Depends(get_session)):
    """The AI drafts rules for a described threat; each is checked and tried on 30 days of alerts. Nothing is saved."""
    from api.hunt.ai import get_ai
    from api.hunt.rule_author import draft
    from api.routes.admin import _audit
    ai = await get_ai(db)
    if ai is None:
        raise HTTPException(409, detail="No AI integration is set up: add one on Settings > Integrations to draft rules.")
    out = await draft(db, ai, body.describe.strip())
    await _audit(admin, "threat_rule.ai_draft", "threat_rule", "-",
                 f"Asked the AI for threat curated rules ({len(out['drafts'])} drafted): {body.describe.strip()[:200]}", db)
    return out


@router.post("/import")
async def import_rules(body: ImportBody, admin: User = Depends(require("threat.rules")), db: AsyncSession = Depends(get_session)):
    """Rules another AI wrote from the framework file: each checked like a hand-written rule, added turned off for review."""
    from api.hunt import curated
    from api.hunt.rule_author import check
    from api.routes.admin import _audit
    names, added, skipped, seen = await curated.known_names(db), [], [], set()
    for raw in body.rules:
        got = await check(db, raw, names, alerts=[])
        if "error" in got:
            skipped.append({"name": got.get("name") or "(no name)", "reason": got["error"]})
            continue
        r = got["rule"]
        if got["duplicate"] or got["fingerprint"] in seen:
            skipped.append({"name": r["name"], "reason": f"same pattern as {got['duplicate'] or 'another rule in this file'}"})
            continue
        seen.add(got["fingerprint"])
        db.add(ThreatRule(name=r["name"], kind=r["kind"], match=r["match"], fingerprint=got["fingerprint"], severity=r["severity"],
                          description=r["description"], what_to_do=r["what_to_do"], attack=r["attack"], enabled=False,
                          status="learned", learned_from="Imported from a rule file", created_by=admin.username,
                          updated_by=admin.username))
        added.append(r["name"])
    await db.flush()
    await _audit(admin, "threat_rule.import", "threat_rule", "-",
                 f"Imported {len(added)} threat curated rule(s), turned off for review; skipped {len(skipped)}", db)
    await db.commit()
    return {"added": added, "skipped": skipped}


@router.post("")
async def add_rule(body: RuleBody, admin: User = Depends(require("threat.rules")), db: AsyncSession = Depends(get_session)):
    from api.routes.admin import _audit
    clean, fp = await _checked(db, body.kind, body.match)
    from api.hunt.curated import _TECH
    r = ThreatRule(name=body.name, kind=body.kind, match=clean, fingerprint=fp, severity=body.severity,
                   description=body.description, what_to_do=[s[:300] for s in body.what_to_do], enabled=body.enabled,
                   attack=[a.strip().upper() for a in body.attack if _TECH.match(a.strip().upper())][:10],
                   status="manual", created_by=admin.username, updated_by=admin.username)
    db.add(r)
    await db.flush()
    await _audit(admin, "threat_rule.create", "threat_rule", str(r.id), f"Threat curated rule added: {r.name}", db)
    await db.commit()
    return _view(r)


@router.put("/{rule_id}")
async def edit_rule(rule_id: uuid.UUID, body: RulePatch, admin: User = Depends(require("threat.rules")), db: AsyncSession = Depends(get_session)):
    from api.routes.admin import _audit
    r = await _rule(db, rule_id)
    changed = []
    if body.match is not None:
        r.match, r.fingerprint = await _checked(db, r.kind, body.match, skip_id=str(r.id))
        changed.append("match")
    for field in ("name", "severity", "description", "enabled"):
        v = getattr(body, field)
        if v is not None and v != getattr(r, field):
            setattr(r, field, v)
            changed.append(field)
    if body.what_to_do is not None:
        r.what_to_do = [s[:300] for s in body.what_to_do]
        changed.append("what_to_do")
    if body.reviewed and r.status == "learned":
        r.status = "reviewed"
        changed.append("reviewed")
    r.updated_by = admin.username
    await _audit(admin, "threat_rule.update", "threat_rule", str(r.id),
                 f"Threat curated rule {r.name}: {', '.join(changed) or 'no change'}", db)
    await db.commit()
    return _view(r)


@router.delete("/{rule_id}")
async def delete_rule(rule_id: uuid.UUID, admin: User = Depends(require("threat.rules")), db: AsyncSession = Depends(get_session)):
    from api.routes.admin import _audit
    r = await _rule(db, rule_id)
    from api.hunt import curated_pack
    await _audit(admin, "threat_rule.delete", "threat_rule", str(r.id), f"Threat curated rule removed: {r.name}", db)
    await curated_pack.forget(db, r)   # a deleted built-in rule stays deleted
    await db.delete(r)
    await db.commit()
    return {"ok": True}


@router.post("/{rule_id}/test")
async def test_rule(rule_id: uuid.UUID, _: User = Depends(require("threat.rules")), db: AsyncSession = Depends(get_session)):
    """What this rule matches in the last 7 days of alerts (process and command line conditions included), without
    touching its hit count."""
    from api.hunt.rule_author import trial
    r = await _rule(db, rule_id)
    return await trial(db, r.kind, r.match, days=7)
