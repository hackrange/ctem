"""Writes that touch rows another job may hold: lock them in one order and retry a batch Postgres picks as a deadlock
victim, so the run carries on instead of failing.

Every job that updates many devices (or vulnerabilities, or software titles) in one transaction can meet another doing
the same. Postgres breaks a circular wait by failing one of them ("deadlock detected"). Two rules keep that rare and
harmless: write a batch in one flush (SQLAlchemy orders a flush's UPDATEs by primary key, so all writers lock rows in
the same order) and commit each batch; and when it still happens, roll the batch back and run it again."""
from __future__ import annotations

import asyncio
import logging

log = logging.getLogger("open-ctem.db")


def is_deadlock(exc: BaseException) -> bool:
    from sqlalchemy.exc import DBAPIError
    return isinstance(exc, DBAPIError) and "deadlock detected" in str(exc).lower()


async def on_deadlock(db, fn, what: str, tries: int = 4):
    """Run fn() (one batch's writes and its commit); on a deadlock roll it back and run it again, a few times.
    Commit what came before first: the rollback undoes everything since the last commit."""
    for i in range(tries):
        try:
            return await fn()
        except Exception as e:
            if not is_deadlock(e) or i == tries - 1:
                raise
            await db.rollback()   # the batch's own writes go; new rows leave the session, the rest reload on use
            log.info("%s: a batch met another job's writes (deadlock); retrying it", what)
            await asyncio.sleep(1 + 2 * i)
