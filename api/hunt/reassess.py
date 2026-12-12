"""Re-assess a saved HuntStack answer once searches that were still running when it was written have finished
(api/hunt/late_jobs.py). One AI call reads every result as it is now, full rows included, and writes the summary,
verdict, impact and suggested actions again. Nothing is searched again. The earlier answer is kept beside the new one
(reassessed.before), so a conclusion someone may have acted on is never replaced without a trace, and only the hunt's
owner can ask for it (api/routes/hunt.py). Author: Tim Rice <tim.j.rice@hackrange.com>"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

log = logging.getLogger("open-ctem.hunt")
LOCK = "hunt_reassess:"
WHY = ("searches that were still running when the first answer was written have now finished, so every result below "
       "is complete unless it says otherwise; write the answer again from all of them")


class _Run:
    """What the answer prompt reads from a live run, rebuilt from a saved hunt."""

    def __init__(self, lookups: list[dict], trail: list[dict], parts: list | None = None):
        self.results = [{**lk, "rows": list(lk.get("rows") or []) + list(lk.get("more_rows") or [])} for lk in lookups]
        by_n = {t.get("n"): t for t in trail}
        self.steps = [{"kind": lk.get("kind") or "search", "status": "failed" if lk.get("error") else
                       ("done" if (by_n.get(n) or {}).get("status") != "failed" else "failed")}
                      for n, lk in enumerate(lookups, 1)]
        self.refused: list[str] = []
        self.ai_secs: list[float] = []
        self.step = 99   # parts come from the saved hunt, never from this answer
        self.parts = [{"text": str(p.get("text") or "")[:200], "from": p.get("from") or "question"}
                      for p in (parts or []) if isinstance(p, dict)]
        self.claims = {i: {n for n in (p.get("covered_by") or []) if isinstance(n, int)}
                       for i, p in enumerate(parts or [], 1) if isinstance(p, dict)}


async def run(saved_id: str, owner: str) -> None:
    from sqlalchemy import select
    from api.core.ai_usage import AIBudgetExceeded, guard
    from api.core.db import session_scope
    from api.hunt import agent_parts
    from api.hunt import ai as hunt_ai
    from api.hunt.agent_case import investigation
    from api.hunt.agent_prompts import _final
    from api.models.incident import SavedHunt
    try:
        async with session_scope() as db:
            row = (await db.execute(select(SavedHunt).where(SavedHunt.id == saved_id, SavedHunt.owner_id == owner))).scalar_one_or_none()
            if row is None or not isinstance(row.result, dict) or not row.result.get("advanced"):
                return
            result = dict(row.result)
            lookups = [lk for lk in result.get("lookups") or [] if isinstance(lk, dict) and lk.get("kind") != "answer"]
            fake = _Run(lookups, result.get("trail") or [], result.get("parts"))
            note = {"at": datetime.now(timezone.utc).isoformat()}
            ai = await hunt_ai.get_ai(db)
            final = None
            if ai is None:
                note["error"] = "No AI integration is on, so the answer could not be re-assessed."
            else:
                try:
                    await guard()
                    final = await _final(ai, str(result.get("question") or ""), str(result.get("time_label") or ""),
                                         "(The Splunk map is not kept with a saved hunt: read the results.)", fake, WHY)
                except AIBudgetExceeded as exc:
                    note["error"] = str(exc)[:300]
            if final and (final.get("summary") or final.get("verdict")):
                inv = result.get("investigation") or {}
                note["before"] = {"summary": str(result.get("summary") or "")[:1500], "verdict": inv.get("verdict"),
                                  "severity": (inv.get("impact") or {}).get("severity")}
                result["summary"] = hunt_ai.defang(str(final.get("summary") or "")[:1500])
                result["investigation"] = investigation(final, fake)
                agent_parts.take(final, fake)
                result["parts"] = agent_parts.for_answer(fake)
            elif "error" not in note:
                note["error"] = "The AI did not return a new answer. Try again in a few minutes."
            row.result = {**result, "reassessed": note}
            await db.commit()
    except Exception:   # noqa: BLE001 -- the page stops waiting at its own limit; the hunt stays as it was
        log.exception("huntstack re-assess failed")
    finally:
        try:
            from api.hunt.late_jobs import _redis
            _redis().delete(LOCK + saved_id)
        except Exception:   # noqa: BLE001 -- it expires on its own
            log.debug("huntstack: re-assess lock not released", exc_info=True)
