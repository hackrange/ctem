"""Splunk searches as jobs with their own id (SID), for HuntStack. A hunt search that takes longer than WAIT seconds is
not thrown away: Splunk keeps running it, the hunt goes on with the rows found so far (a preview), and the full rows
are picked up when it finishes (api/hunt/late_jobs.py), or at CEILING, when Splunk stops it and keeps what it found.

Read-only: a job is started with the same search endpoint as every other hunt search, and its status and rows are
only read. The one thing done to a job is stopping it (finalize) or removing it (cancel), and only to a job this
connector started: every SID it touches must look like the ones it makes (ctem_hunt_ + 32 hex characters), so another
person's or another tool's search can never be stopped or read through here.

status_buckets and reduce_freq make Splunk summarize stats searches as it goes: without them a stats search shows no
rows in its preview, and a finalized one hands back nothing. Author: Tim Rice <tim.j.rice@hackrange.com>"""
from __future__ import annotations

import asyncio
import contextlib
import re
import time
import uuid
from typing import Awaitable, Callable

from api.core.ssrf import safe_client

SID = re.compile(r"^ctem_hunt_[0-9a-f]{32}$")
WAIT = 80          # seconds a hunt waits for a search before going on with its rows so far
POLL = 3           # how often a waiting hunt checks on its search
CEILING = 600      # Splunk stops a hunt search after this long (max_time), whether or not CTEM is still watching
KEEP_AFTER = 900   # and deletes a job nobody removed this long after it stopped (timeout)
_CALL = 30.0       # seconds for one status, results or control call


def new_sid() -> str:
    return "ctem_hunt_" + uuid.uuid4().hex


class SplunkJobs:
    def __init__(self, conn):
        self._c = conn

    def _url(self, sid: str, tail: str = "") -> str:
        if not isinstance(sid, str) or not SID.match(sid):
            raise ValueError("not a search job open-ctem started")
        return f"{self._c._base}/services/search/jobs/{sid}{tail}"

    def _auth(self):
        return (self._c._username, self._c._password)

    async def start(self, spl: str, earliest: str, latest: str = "now") -> str:
        sid = new_sid()
        async with safe_client(verify=self._c._verify) as client:
            resp = await client.post(f"{self._c._base}/services/search/jobs", auth=self._auth(), timeout=_CALL, data={
                "search": spl, "id": sid, "exec_mode": "normal", "output_mode": "json",
                "earliest_time": earliest, "latest_time": latest, "max_time": CEILING, "timeout": KEEP_AFTER,
                "status_buckets": 300, "reduce_freq": 10})
            resp.raise_for_status()
        return sid

    async def status(self, sid: str) -> dict:
        """done, failed, finalized (stopped early, so its rows are only part), progress 0-1. gone: Splunk no longer has it."""
        async with safe_client(verify=self._c._verify) as client:
            resp = await client.get(self._url(sid), auth=self._auth(), params={"output_mode": "json"}, timeout=_CALL)
        if resp.status_code == 404:
            return {"done": True, "failed": True, "gone": True, "finalized": False, "progress": 0.0}
        resp.raise_for_status()
        c = ((resp.json().get("entry") or [{}])[0] or {}).get("content") or {}
        msgs = c.get("messages") if isinstance(c.get("messages"), dict) else {}
        try:
            progress = max(0.0, min(1.0, float(c.get("doneProgress") or 0)))
        except (TypeError, ValueError):
            progress = 0.0
        return {"done": bool(c.get("isDone")), "failed": bool(c.get("isFailed")) or bool(msgs.get("fatal") or msgs.get("error")),
                "finalized": bool(c.get("isFinalized")), "progress": progress, "gone": False}

    async def rows(self, sid: str, max_rows: int, preview: bool = False) -> list[dict]:
        async with safe_client(verify=self._c._verify) as client:
            resp = await client.get(self._url(sid, "/results_preview" if preview else "/results"), auth=self._auth(),
                                    params={"output_mode": "json", "count": max_rows}, timeout=_CALL)
        if resp.status_code == 204 or not resp.content.strip():   # no rows yet
            return []
        resp.raise_for_status()
        return [r for r in (resp.json().get("results") or []) if isinstance(r, dict)][:max_rows]

    async def _control(self, sid: str, action: str) -> None:
        async with safe_client(verify=self._c._verify) as client:
            resp = await client.post(self._url(sid, "/control"), auth=self._auth(), timeout=_CALL,
                                     data={"action": action, "output_mode": "json"})
        if resp.status_code != 404:
            resp.raise_for_status()

    async def finalize(self, sid: str) -> None:
        """Stop it and keep what it found."""
        await self._control(sid, "finalize")

    async def cancel(self, sid: str) -> None:
        """Remove the job from the search head (its rows are read first)."""
        await self._control(sid, "cancel")


async def drop(jobs: SplunkJobs, sid: str) -> None:
    """Remove a job, never failing the caller: Splunk deletes it on its own KEEP_AFTER seconds after it stops."""
    with contextlib.suppress(Exception):
        await asyncio.shield(jobs.cancel(sid))


async def collect(jobs: SplunkJobs, sid: str, max_rows: int, sleep=asyncio.sleep) -> dict:
    """Stop a job that is still running, read what it found and remove it. partial: it was stopped before it finished."""
    st = await jobs.status(sid)
    if not st["done"]:
        await jobs.finalize(sid)
        for _ in range(10):
            await sleep(1.5)
            st = await jobs.status(sid)
            if st["done"]:
                break
        st = {**st, "finalized": True}
    if st.get("gone") or st["failed"]:
        await drop(jobs, sid)
        raise RuntimeError("Splunk could not finish this search")
    rows = await jobs.rows(sid, max_rows, preview=not st["done"])
    await drop(jobs, sid)
    return {"rows": rows, "partial": bool(st["finalized"]), "progress": st["progress"]}


async def run(jobs: SplunkJobs, spl: str, earliest: str, latest: str, max_rows: int,
              keep: Callable[[str], Awaitable[bool]], wait: float = WAIT, poll: float = POLL,
              sleep=asyncio.sleep, clock=time.monotonic) -> dict:
    """One search. Finished within wait: its rows. Still running: if keep(sid) agrees, the rows found so far with
    running=True and its sid (the caller picks up the rest), otherwise Splunk stops it and its rows so far come back
    with partial=True. A job is never left behind when this fails or is cancelled."""
    sid = await jobs.start(spl, earliest, latest)
    t0 = clock()
    try:
        while True:
            st = await jobs.status(sid)
            if st["failed"]:
                raise RuntimeError("Splunk could not run this search")
            if st["done"]:
                rows = await jobs.rows(sid, max_rows)
                await drop(jobs, sid)
                return {"rows": rows, "partial": st["finalized"], "running": False, "progress": 1.0}
            if clock() - t0 >= wait:
                break
            await sleep(poll)
        if await keep(sid):
            return {"rows": await jobs.rows(sid, max_rows, preview=True), "partial": True, "running": True,
                    "sid": sid, "progress": st["progress"]}
        return {**await collect(jobs, sid, max_rows, sleep), "running": False}
    except BaseException:
        await drop(jobs, sid)
        raise
