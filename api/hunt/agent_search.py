"""HuntStack: how one Splunk search runs, and how its result reads when Splunk did not finish it.

With a Splunk connector that runs jobs (api/integrations/splunk_jobs.py), a search gets WAIT seconds. One still running
then is kept running in Splunk when the hunt may keep it (api/hunt/late_jobs.claim): the hunt goes on with the rows found
so far, marked running, and the full rows replace them when it finishes. One it may not keep is stopped, and the rows it
found come back marked partial; none at all is an error that says nothing here does not mean nothing happened.
Author: Tim Rice <tim.j.rice@hackrange.com>"""
from __future__ import annotations

import logging
import time

from api.integrations.splunk import SEARCH_MAX_SECONDS

log = logging.getLogger("open-ctem.hunt")

UNMEASURED = ("You tried to answer before any Splunk search measured the log data. Lookups of alert or event text that "
              "find nothing cannot show that something did NOT happen. Run the searches that measure it (volumes, "
              "timing, who and where), or answer and say plainly that it was not measured.")


def measured(run) -> bool:
    return any(r.get("kind") == "search" and not r.get("error") for r in run.results)


def stopped(limit: int) -> str:
    return f"Splunk stopped this search at its {limit}-second limit before it finished; no rows here does not mean nothing happened"


def cut_short(res: dict, secs: float) -> dict:
    """A search Splunk stopped at its time limit came back with what it had so far, often nothing: never let that read
    as "nothing happened"."""
    if res.get("error") or secs < SEARCH_MAX_SECONDS - 3:
        return res
    if not res.get("rows"):
        return {**res, "error": stopped(SEARCH_MAX_SECONDS)}
    return {**res, "partial": True}


async def search(splunk, act: dict, earliest: str, run) -> dict:
    """One AI search as a Splunk job. A result still running carries "_sid" for the run to pop and keep."""
    from api.hunt import late_jobs
    from api.hunt.results import splunk_table
    from api.integrations import splunk_jobs
    a, b = act.get("window") or (earliest, "now")

    async def keep(sid: str) -> bool:
        if late_jobs.claim(getattr(run, "task_id", None), sid):
            run.kept_at[sid] = time.time()
            return True
        return False
    try:
        got = await splunk_jobs.run(splunk.jobs(), act["spl"], str(a), str(b), late_jobs.MAX_ROWS, keep)
    except Exception:
        log.warning("huntstack search failed: %s", act.get("spl"), exc_info=True)
        return {**act, "source_label": "Splunk", "columns": [], "rows": [], "count": 0, "error": "Splunk could not run this search"}
    cols, rows = splunk_table(got["rows"])
    res = {**act, "source_label": "Splunk", "columns": cols, "rows": rows, "count": len(rows)}
    if got["running"]:
        return {**res, "_sid": got["sid"], "partial": True,
                "running": {"progress": round(got["progress"], 2), "until": int(run.kept_at[got["sid"]] + splunk_jobs.CEILING)}}
    if got["partial"]:
        return {**res, "partial": True} if rows else {**res, "error": stopped(splunk_jobs.WAIT)}
    return res
