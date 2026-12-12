"""HuntStack: a Splunk search cut off at the time limit runs again over a shorter window, so a busy index still answers
and the answer says which window it measured. Author: Tim Rice <tim.j.rice@hackrange.com>"""
import re

_OWN_WINDOW = re.compile(r"\b(earliest|latest)\s*=", re.I)
NARROWER = (("-24h", "the last 24 hours", 86400), ("-4h", "the last 4 hours", 14400))
_SPAN = {"-24h": 86400, "-7d": 604800, "-30d": 2592000, "0": 10 ** 12}


def was_cut(res: dict) -> bool:
    return "second limit" in str(res.get("error") or "")


async def narrowed(res: dict, act: dict, earliest: str, run, run_once, may_run) -> dict:
    """res: the search over the hunt's range. run_once(earliest) runs it again; may_run() says whether time and the
    search budget allow another. Searches that set their own window, or a window the question named, are left alone."""
    if act.get("kind") != "search" or not was_cut(res) or run.span or _OWN_WINDOW.search(str(act.get("spl") or "")):
        return res
    for e, label, secs in NARROWER:
        if secs >= _SPAN.get(earliest, 0) or not may_run():
            continue
        run.searches += 1
        again = await run_once(e)
        if not was_cut(again):
            return {**again, "narrowed": label, "title": f"{act['title']} ({label})"}
        res = again
    return res
