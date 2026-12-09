"""Priority Matrix: one vulnerability on one asset gets Act, Out-of-Cycle, Scheduled or Track.

Exploitation, asset exposure and asset criticality pick the base outcome. Automatable and technical impact can nudge
it one step, never past the ceilings and floors below. Every result carries a four-step trace, which is the audit
evidence, so the notes are fixed strings: change one here and every copied summary changes with it.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

TRACK, SCHEDULED, OUT_OF_CYCLE, ACT = 0, 1, 2, 3
LEVELS = ("Track", "Scheduled", "Out-of-Cycle", "Act")

EXPLOITATION = ("Active", "Proof of concept", "None")
EXPOSURE = ("External", "Internal")
CRITICALITY = ("High", "Medium", "Low")
AUTOMATABLE = ("Yes", "No", "Unknown")
IMPACT = ("Total", "Partial", "Unknown")

# Remediation targets in calendar days. "review" means re-score every N days rather than fix within N.
# Defaults only: check them against your own vulnerability management policy before an auditor sees them.
TARGETS = {
    "Act": {"days": 3, "kind": "remediate", "done": "Patched, or mitigated by isolating, disabling or adding a "
            "control. Check for compromise when technical impact is Total."},
    "Out-of-Cycle": {"days": 14, "kind": "remediate", "done": "Patched outside the normal cycle, and verified by rescan."},
    "Scheduled": {"days": 30, "kind": "remediate", "done": "Deployed in a planned window, and verified by rescan."},
    "Track": {"days": 90, "kind": "review", "done": "Re-scored every {days} days and fixed through normal lifecycle "
              "work. Escalates at once if exploitation changes."},
}
DEFAULT_DAYS = {name: t["days"] for name, t in TARGETS.items()}


def targets(days: dict | None = None) -> dict:
    """TARGETS with an install's own days (api/core/priority_targets.py); the defaults when none are given."""
    days = days or DEFAULT_DAYS
    return {n: {**t, "days": days.get(n, t["days"]), "done": t["done"].replace("{days}", str(days.get(n, t["days"])))}
            for n, t in TARGETS.items()}


# Draft wording, not policy: swap in your asset classification policy's own words
DEFINITIONS = {
    "exploitation": {
        "Active": "Exploitation has been seen in the wild, for example a listing in a known-exploited-vulnerabilities "
                  "catalog or confirmed threat intelligence.",
        "Proof of concept": "A public proof of concept exists, but no use in the wild has been seen.",
        "None": "No known exploit code and no known exploitation.",
    },
    "exposure": {"External": "Reachable from the internet.", "Internal": "Reachable only from inside the network."},
    "criticality": {
        "High": "An outage or breach would stop revenue-generating operations or expose regulated or sensitive data.",
        "Medium": "Supports business functions; an outage is tolerable for a day or more.",
        "Low": "Minimal business impact, such as a test system or a system with no sensitive data.",
    },
    # Code and Web apps: the same three levels, named for what they measure there (api/core/priority_inputs.py)
    "sensitivity": {
        "High": "Handles regulated or sensitive data, such as card data, personal or health data, controlled data, "
                "financial reporting, customer data or sign-ins.",
        "Medium": "Supports business functions with no regulated or sensitive data known.",
        "Low": "A non-production system, or one that handles only public data.",
    },
    "automatable": {
        "Yes": "An attacker can reliably automate every step, from finding targets to exploiting them.",
        "No": "At least one step needs manual effort or case-by-case work.",
        "Unknown": "Not assessed. No refinement is applied.",
    },
    "impact": {
        "Total": "Full control of the software, or full disclosure of all its data.",
        "Partial": "Anything less than full control or full disclosure.",
        "Unknown": "Not assessed. No refinement is applied.",
    },
}

# exploitation -> exposure -> (High, Medium, Low)
MATRIX = {
    "Active": {"External": (ACT, ACT, OUT_OF_CYCLE), "Internal": (OUT_OF_CYCLE, SCHEDULED, SCHEDULED)},
    "Proof of concept": {"External": (OUT_OF_CYCLE, SCHEDULED, SCHEDULED), "Internal": (OUT_OF_CYCLE, SCHEDULED, TRACK)},
    "None": {"External": (SCHEDULED, TRACK, TRACK), "Internal": (TRACK, TRACK, TRACK)},
}

NOTE_MISSING = "Refinements not applied: input missing"
NOTE_MIXED = "Mixed signals: no modifier"
NOTE_CAP = {"None": "Escalation capped: no known exploit",
            "Proof of concept": "Escalation capped: no active exploitation",
            "Active": "Escalation capped: Act requires an exposed asset"}
NOTE_KEEP_ACT = "Downgrade not applied: active exploitation on an exposed asset"
NOTE_FLOOR = "Downgrade not applied: active exploitation floor"
NOTE_TOP = "Already at highest level"
NOTE_BOTTOM = "Already at lowest level"


def ceiling(exploitation: str, exposure: str) -> int:
    """The highest level a refinement may lift a result to."""
    if exploitation == "Active":
        return ACT if exposure == "External" else OUT_OF_CYCLE
    return OUT_OF_CYCLE if exploitation == "Proof of concept" else SCHEDULED


def floor(exploitation: str, base: int) -> int:
    """The lowest level a refinement may drop a result to."""
    if base == ACT:
        return ACT
    return SCHEDULED if exploitation == "Active" else TRACK


@dataclass(frozen=True)
class Assessment:
    assessable: bool
    base: int | None = None
    shift: int = 0
    modifier: str = ""          # trace step 2
    limit: str = "none"         # trace step 3: the cap or floor note, or "none"
    final: int | None = None
    low: int | None = None      # the levels these inputs could reach with any refinement
    high: int | None = None

    def as_dict(self, days: dict | None = None) -> dict:
        d = asdict(self)
        if self.assessable:
            name = LEVELS[self.final]
            d |= {"base_name": LEVELS[self.base], "final_name": name, "target": targets(days)[name]}
        return d


def assess(exploitation: str | None, exposure: str | None, criticality: str | None,
           automatable: str | None = "Unknown", impact: str | None = "Unknown") -> Assessment:
    """Run the decision order. A missing or unknown required input is not assessable: nothing is ever guessed."""
    if exploitation not in EXPLOITATION or exposure not in EXPOSURE or criticality not in CRITICALITY:
        return Assessment(assessable=False)
    automatable = automatable if automatable in AUTOMATABLE else "Unknown"
    impact = impact if impact in IMPACT else "Unknown"

    base = MATRIX[exploitation][exposure][CRITICALITY.index(criticality)]
    top, bottom = ceiling(exploitation, exposure), floor(exploitation, base)
    shift, limit, final = 0, "none", base

    if "Unknown" in (automatable, impact):
        modifier = f"No change. {NOTE_MISSING}"
    elif (automatable, impact) == ("Yes", "Total"):
        shift, modifier = 1, "+1 level (Automatable Yes + Total impact)"
    elif (automatable, impact) == ("No", "Partial"):
        shift, modifier = -1, "-1 level (Automatable No + Partial impact)"
    else:
        modifier = f"No change. {NOTE_MIXED}"

    if shift == 1:
        if base == ACT:
            limit = NOTE_TOP
        elif base + 1 > top:
            limit = NOTE_CAP[exploitation]
        else:
            final = base + 1
    elif shift == -1:
        if base == ACT:
            limit = NOTE_KEEP_ACT
        elif base == TRACK:
            limit = NOTE_BOTTOM
        elif base - 1 < bottom:
            limit = NOTE_FLOOR
        else:
            final = base - 1

    return Assessment(True, base, shift, modifier, limit, final,
                      low=max(base - 1, bottom), high=min(base + 1, top))


NOTE_NOT_NEEDED = "Criticality not set: result is the same at every level"


def assess_range(exploitation: str | None, exposure: str | None, automatable: str | None = "Unknown",
                 impact: str | None = "Unknown") -> dict | None:
    """An asset whose criticality isn't known: the matrix run at High, Medium and Low with the same refinements.
    When all three agree that level is a fact ("criticality not needed"); otherwise the honest range, whose floor is a
    sound minimum. Nothing is ever guessed: None when exploitation or exposure is missing."""
    got = [assess(exploitation, exposure, c, automatable, impact) for c in CRITICALITY]
    if not all(a.assessable for a in got):
        return None
    finals = [a.final for a in got]
    low, high = min(finals), max(finals)
    same = low == high
    note = NOTE_NOT_NEEDED if same else f"Criticality not set: {LEVELS[low]} to {LEVELS[high]}"
    label = (f"{LEVELS[low]}, criticality not needed" if same
             else f"{LEVELS[low]} to {LEVELS[high]}, criticality not set")
    return {"low": low, "high": high, "low_name": LEVELS[low], "high_name": LEVELS[high], "invariant": same,
            "note": note, "label": label, "by_criticality": {c: LEVELS[f] for c, f in zip(CRITICALITY, finals)}}


def reference(days: dict | None = None) -> dict:
    """Everything the calculator page shows that isn't a result: the table, targets and wording."""
    return {
        "levels": list(LEVELS),
        "inputs": {"exploitation": list(EXPLOITATION), "exposure": list(EXPOSURE), "criticality": list(CRITICALITY),
                   "automatable": list(AUTOMATABLE), "impact": list(IMPACT)},
        "matrix": {e: {x: [LEVELS[v] for v in row] for x, row in by.items()} for e, by in MATRIX.items()},
        "targets": targets(days),
        "definitions": DEFINITIONS,
    }
