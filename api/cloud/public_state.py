"""Which cloud configuration checks say a resource IS reachable or readable from the internet right now, for the
Priority Calculator's Cloud exposure (api/core/priority_inputs.py).

A fixed allow-list of check-name phrases, reviewed one by one. It is deliberately not the scoring "public" signal
(api/scoring/cloud_score.py), which also matches checks that only report a missing guardrail: a bucket without a
block-public-access setting, a region without a sharing block, an alert rule that isn't set up, a launch template, or
an OAuth client flow. Those describe what could go wrong, not what is open, so they never make a resource External."""
from __future__ import annotations

import re

# The resource is open now: phrases the check names use for a present, public state
_STATE = tuple(re.compile(p, re.I) for p in (
    r"\bexpos(e|es|ed|ing)\b.*\bto (the )?public\b",       # "Access List Exposes SSH ... to the Public", "Exposed to Public"
    r"\bexposing public access\b",                          # "Security Rules Exposing Public Access to Vulnerable Services"
    r"\ballows public access\b",
    r"\ballows access from the public\b",
    r"\bpublicly accessible\b",
    r"\bpublic access via\b",
    r"\bwith public access\b",                              # "... With Public Access Policy", "... with Public Access Enabled"
    r"\bopen to the public\b",
    r"\bwith a public ip exposing (ssh|rdp)\b",
    r"\bpublic ip address and any port exposure\b",
    r"\ballows access to (ssh|rdp) from public ip space\b",
    r"\bpublic network access\b",
    r"\baccess analyzer\b.*\bpublic\b",                     # an access analyzer found the resource shared publicly
    r"\buses public storage container\b",
))

# Missing guardrails and templates: never a public state, whatever else the name says
_NOT_STATE = tuple(re.compile(p, re.I) for p in (
    r"\bwithout block public\b",
    r"\bblock public sharing\b",
    r"\baccess analyzer not enabled\b",
    r"\bactivity log alert\b",
    r"\blaunch configuration\b",
    r"\bpublic client enabled\b",
    r"\bwithout\b.*\bpublic\b",
))


def is_public_state(check_name: str | None) -> bool:
    """True when the check's name says the resource is reachable or readable from the internet now."""
    name = " ".join(str(check_name or "").split())[:512]
    if not name or any(p.search(name) for p in _NOT_STATE):
        return False
    return any(p.search(name) for p in _STATE)
