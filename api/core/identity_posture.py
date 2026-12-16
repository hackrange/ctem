"""A person's posture: their open posture findings, from every source, as their identity risk's posture part (20% of
the composite). Before this, nothing ever set it, so a person's posture findings never counted toward their risk."""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

WEIGHT = {"critical": 40.0, "high": 25.0, "medium": 10.0, "low": 3.0}


def composite(rec) -> float:
    """The composite identity score from its parts (the weights the identity page explains)."""
    return round((rec.itdr_score or 0.0) * 0.40 + (rec.posture_score or 0.0) * 0.20 + (rec.credential_score or 0.0) * 0.15
                 + (rec.shadow_saas_score or 0.0) * 0.15 + (rec.shadow_ai_score or 0.0) * 0.10, 2)


async def refresh(db: AsyncSession) -> int:
    """Set every person's posture score and count from their open findings; returns how many people have any."""
    from api.models.identity import IdentityRiskScore, PostureFinding
    rows = (await db.execute(select(PostureFinding.user_email_hash, PostureFinding.severity, func.count(),
                                    func.max(PostureFinding.user_display))
                             .where(PostureFinding.is_resolved.is_(False), PostureFinding.user_email_hash.is_not(None))
                             .group_by(PostureFinding.user_email_hash, PostureFinding.severity))).all()
    per: dict[str, list] = {}
    for h, sev, n, shown in rows:
        x = per.setdefault(h, [0.0, 0, shown])
        x[0] += WEIGHT.get(str(sev), 0.0) * n
        x[1] += n
    for rec in (await db.execute(select(IdentityRiskScore))).scalars():
        score, n, _ = per.pop(rec.user_email_hash, (0.0, 0, None))
        if (rec.posture_score or 0.0) != min(100.0, score) or (rec.posture_findings or 0) != n:
            rec.posture_score, rec.posture_findings = min(100.0, score), n
            rec.composite_identity_score = composite(rec)
            db.add(rec)
    for h, (score, n, shown) in per.items():   # people with findings and no score yet
        rec = IdentityRiskScore(user_email_hash=h, user_display=shown, posture_score=min(100.0, score), posture_findings=n,
                                itdr_score=0.0, shadow_saas_score=0.0, shadow_ai_score=0.0, credential_score=0.0)
        rec.composite_identity_score = composite(rec)
        db.add(rec)
    await db.commit()
    return len({h for h, *_ in rows})
