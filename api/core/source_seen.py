"""When each tool last reported a device. add_source() notes it; the session writes the notes at commit.

A device a sync only reads back unchanged never reaches a flush, so notes wait in session.info until the commit and
then go in 500 at a time. A stamp only moves forward, and an unchanged one is rewritten at most once an hour."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import event, inspect, select
from sqlalchemy.orm import Session, object_session

log = logging.getLogger("open-ctem.source_seen")
KEY = "source_seen"
PENDING = "_source_seen_pending"   # a device not in a session yet carries its own notes
REWRITE_AFTER = timedelta(hours=1)
BATCH = 500


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def note(dev, source: str | None, at: datetime | None = None) -> None:
    if not source:
        return
    now = datetime.now(timezone.utc)
    at = min(_aware(at), now) if isinstance(at, datetime) else now   # a feed's clock running ahead can't buy months of "reporting"
    s = object_session(dev)
    if s is None:
        pend = getattr(dev, PENDING, None)
        if pend is None:
            pend = []
            setattr(dev, PENDING, pend)
        pend.append((source, at))
    else:
        s.info.setdefault(KEY, []).append((dev, source, at))


def _adopt(session: Session, flush_context, instances) -> None:
    """Notes made before the device joined the session."""
    from api.models.device import Device
    for obj in session.new:
        if isinstance(obj, Device) and getattr(obj, PENDING, None):
            session.info.setdefault(KEY, []).extend((obj, s, at) for s, at in obj.__dict__.pop(PENDING))


def _write(session: Session) -> None:
    if not session.info.get(KEY) and not any(getattr(o, PENDING, None) for o in session.new):
        return
    session.flush()   # new devices get their ids (and the flush may add notes of its own)
    notes = session.info.pop(KEY, [])
    best: dict[tuple[str, str], datetime] = {}
    for dev, src, at in notes:
        st = inspect(dev)
        if dev.id is None or st.deleted or st.was_deleted or st.transient:
            continue
        k = (str(dev.id), src[:64])
        if k not in best or at > best[k]:
            best[k] = at
    if best:
        _upsert(session, best)


def _upsert(session: Session, best: dict) -> None:
    from api.models.agent_seen import DeviceSourceSeen as T
    if session.bind.dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    else:
        from sqlalchemy.dialects.sqlite import insert
    keys = sorted(best)
    for i in range(0, len(keys), BATCH):
        chunk = keys[i:i + BATCH]
        ids = sorted({d for d, _ in chunk})
        have = {(d, s): _aware(t) for d, s, t in session.execute(
            select(T.device_id, T.source, T.seen_at).where(T.device_id.in_(ids))).all()}
        rows = [{"device_id": d, "source": s, "seen_at": best[(d, s)]} for d, s in chunk
                if (d, s) not in have or have[(d, s)] < best[(d, s)] - REWRITE_AFTER]
        if rows:
            stmt = insert(T).values(rows)
            session.execute(stmt.on_conflict_do_update(index_elements=["device_id", "source"],
                                                       set_={"seen_at": stmt.excluded.seen_at},
                                                       where=T.seen_at < stmt.excluded.seen_at))


async def sweep(db) -> int:
    """Stamps of devices that are gone (merged or deleted)."""
    from sqlalchemy import delete
    from api.models.agent_seen import DeviceSourceSeen as T
    from api.models.device import Device
    n = (await db.execute(delete(T).where(T.device_id.not_in(select(Device.id))))).rowcount or 0
    await db.commit()
    return n


def _forget(session: Session, previous_transaction) -> None:
    """Only the outermost rollback drops the notes: a savepoint rolling back leaves the transaction going on."""
    if previous_transaction.parent is None:
        session.info.pop(KEY, None)


def install() -> None:
    if not event.contains(Session, "before_commit", _write):
        event.listen(Session, "before_flush", _adopt)
        event.listen(Session, "before_commit", _write)
        event.listen(Session, "after_soft_rollback", _forget)
