"""Priority Calculator facet counts: for each option of each input, how many open vulnerabilities the matching list
would show if that option were picked, with every other current pick held (each group ignores its own pick).

Every condition is the list's own (priority_matches.group_cond and base_conds), so a count and the list it leads to
never disagree. One statement per type: the open findings in the viewer's scope are first folded to one row per
(vulnerability, the asset facts the inputs read), which is far fewer rows than findings, and every count is then a
COUNT(DISTINCT ...) CASE column over those rows, with the list's conditions rewritten onto them.

Infrastructure is millions of findings, so for viewers who see every asset its rows come from a snapshot the worker
refreshes every few minutes (api/core/infra_facets.py), built from these same rows; the answer then carries "as_of".
A viewer who sees only some assets always gets the live count, so a snapshot never counts assets they can't see."""
from __future__ import annotations

from sqlalchemy import and_, case, func, select, true
from sqlalchemy.sql.util import ClauseAdapter

from api.core import priority_matches as pmx
from api.core import priority_signals as signals
from api.models.device import Device
from api.models.priority import DevicePriority as DP, FindingPriority as FP
from api.models.vuln import Finding
from api.scoring import priority_matrix as pm

GROUPS = {"exploitation": pm.EXPLOITATION, "exposure": pm.EXPOSURE, "criticality": pm.CRITICALITY,
          "automatable": pm.AUTOMATABLE, "impact": pm.IMPACT}
KINDS = ("infra", "code", "web", "cloud")


def _folded(kind: str, base: list, extra: list | None = None):
    """One row per vulnerability and the asset facts every input condition reads (extra: more facts to keep)."""
    cols = [Finding.vuln_id, Device.is_internet_exposed, Device.criticality, *(extra or [])]
    if kind in pmx.DERIVED:
        cols += [FP.exposure, FP.poc, DP.criticality]
    q = pmx._join(select(*cols).select_from(Finding).join(Device, Device.id == Finding.device_id), kind)
    return q.where(*base).group_by(*cols).subquery("f")


def _label(group: str, cond_of) -> object:
    """The option a folded row falls under, from the list's own condition for each option. The options of every
    group but criticality are exclusive and cover every row, so each row gets exactly one; each subquery runs once."""
    return case(*[(cond_of(group, o), o) for o in GROUPS[group]], else_=None)


def labelled(kind: str, f, proven: dict) -> tuple[list, object]:
    """(each exclusive group's label column, the criticality level column) for the folded rows f. On Infrastructure
    the criticality options are exclusive too (an unknown one is never listed), so one level column holds it."""
    on = ClauseAdapter(f).traverse   # the list's conditions, read from the folded rows
    cond_of = lambda g, o: on(pmx.group_cond(kind, g, o, proven))  # noqa: E731
    labels = [_label(g, cond_of).label(g) for g in GROUPS if g != "criticality"]
    return labels, cond_of


def _live(kind: str, base: list, proven: dict):
    f = _folded(kind, base)
    labels, cond_of = labelled(kind, f, proven)
    flags = [case((cond_of("criticality", o), 1), else_=0).label("c_" + o) for o in pm.CRITICALITY]
    return select(f.c.vuln_id, *labels, *flags).subquery("r")


async def _count(db, r, held: dict, full: bool) -> tuple[int, dict]:
    """(the count with every held pick, and with full: each option's count with the other groups' picks held)."""
    def hold(g, o):
        return r.c["c_" + o] == 1 if g == "criticality" else r.c[g] == o

    conds = {g: hold(g, v) for g, v in held.items()}
    count = lambda cond: func.count(func.distinct(case((cond, r.c.vuln_id))))  # noqa: E731
    cols = [count(and_(true(), *conds.values()))]
    keys = []
    if full:
        for g, options in GROUPS.items():
            others = [c for h, c in conds.items() if h != g]
            for o in options:
                cols.append(count(and_(hold(g, o), *others)))
                keys.append((g, o))
    row = (await db.execute(select(*cols).select_from(r))).one()
    by: dict = {}
    for (g, o), n in zip(keys, row[1:]):
        by.setdefault(g, {})[o] = int(n or 0)
    return int(row[0] or 0), by


async def facets(db, scope, vtype: str, held: dict, picks: dict | None = None, asset_type: str | None = None,
                 live: bool = False) -> dict:
    """held: the current picks by group (a missing one isn't held). Returns {"type": {kind: n}, group: {option: n}},
    plus "as_of" when Infrastructure's counts come from the snapshot, or "preparing" when there is none yet (no
    counts are shown rather than zeros that aren't real). live: never use the snapshot."""
    from api.core import infra_facets
    held = {g: v for g, v in held.items() if g in GROUPS and v in GROUPS[g]}
    proven = await signals.pentest_impacts(db)
    out: dict = {"type": {}}
    snap = None if live or scope is not None else await infra_facets.current(db)
    for kind in KINDS:
        cur = kind == vtype
        if kind == "infra" and scope is None and not live:
            if snap is None:   # a fresh install: nothing to show until the worker's first run
                if cur:
                    out["preparing"] = True
                continue
            r = infra_facets.rows(snap["generation"], asset_type if cur else None)
            if cur:
                out["as_of"] = snap["as_of"]
        else:
            base = await pmx.base_conds(db, scope, kind, picks if cur else None, asset_type if cur else None)
            r = _live(kind, base, proven)
        total, by = await _count(db, r, held, cur)
        out["type"][kind] = total
        out |= by
    return out
