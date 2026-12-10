"""Investigate's verdict once the startup-script and firewall checks are in (api/hunt/startup_script.py,
api/hunt/ips_events.py): a proven routine sign-in script, or what the firewall saw, replaces "can't tell"; anything
that ran on the host ("immediate") always wins."""
from __future__ import annotations


def firewall(v: dict, ips: dict | None) -> dict:
    """A firewall alert with no endpoint to search: say what the firewall saw instead of "can't tell"."""
    if not ips or v.get("level") == "immediate":
        return v
    w = ips["writeup"]
    if ips["scanner"] and ips["scan"]:
        return {"level": "low", "label": w["verdict"], "why": w["happened"], "actions": w["check_by_hand"]}
    return {"level": "low" if ips["blocked"] else "investigate", "label": w["verdict"], "why": w["happened"],
            "actions": w["check_by_hand"] or ["Check the destination host for the signature's weakness"]}


def routine(v: dict, startup: dict | None) -> dict:
    """A proven start-at-sign-in script, when nothing else on the host is a concern: say so plainly."""
    if not startup or not startup.get("expected"):
        return v
    if v.get("level") not in ("low", "widespread"):   # anything else on the host still needs a person
        startup["expected"] = False
        startup.setdefault("writeup", {})["verdict"] = "The sign-in script looks routine, but something else about this alert needs a look"
        return v
    return {"level": "routine", "label": f"Routine: {startup['title']} starts at sign-in",
            "why": "The script Windows runs at sign-in only starts approved software from its install folder, does nothing "
                   "else itself, and has done the same for weeks. " + str(v.get("why") or ""),
            "actions": ["Read the script on the computer once to confirm it only starts the program",
                        "If it does, close the alert as a false positive"]}
