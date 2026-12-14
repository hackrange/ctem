"""What a threat actor could do with what an alert shows, how likely that is now, and the words a SOC analyst can use
to tell someone else: from fixed, reviewable playbooks (never an AI guess), with every likelihood reason tied to a
fact in the alert or in CTEM (a sign-in accepted or rejected, an action the tool took, an internet source, a
privileged or service account, a firewall that allows admin sign-in from the internet)."""
from __future__ import annotations

import re
from datetime import datetime

LEVELS = ("Low", "Medium", "High", "Critical")
_SEV = {"critical": 3, "high": 2, "medium": 1, "low": 0, "informational": 0, "info": 0}

# kind: (pattern over the alert's words, what an attacker could do, what would make it real, next steps)
PLAYBOOKS: list[dict] = [
    {"kind": "sign_in_guessing", "label": "Password guessing",
     "match": r"lock(ed)?[ _-]?out|brute|password spray|IAS_AUTH_FAILURE|failed (log ?on|sign[ -]?in)|too many (log ?on|sign)|guess",
     "could": ["Sign in as any account whose password is guessed, with that person's access",
               "Through a firewall's admin sign-in page: take full control of the firewall (change rules, open a "
               "way in, read or redirect traffic, and move into the network behind it)",
               "Keep locking real employees out of their accounts while the guessing continues"],
     "real_if": "a guessed password is accepted, most of all for an account in an admin group",
     "next": ["Check that no sign-in was accepted for the accounts named, and reset any that were",
              "Take admin sign-in off internet-facing interfaces, or limit it to trusted addresses",
              "Block the source addresses at the device being guessed against",
              "Require a second factor for every admin sign-in"]},
    {"kind": "app_consent", "label": "Application consent",
     "match": r"consent to application|oauth|app(lication)? consent|grant(ed)? permissions?",
     "could": ["Read the person's mail and files through the app without their password",
               "Keep that access after a password reset, until the app's grant is removed",
               "Send mail as the person for phishing inside the company"],
     "real_if": "the app is not one the company approved and it was granted mail or file permissions",
     "next": ["Look up the app and its publisher, and the permissions it was granted",
              "Remove the grant and sign the person out everywhere if it isn't approved",
              "Allow only admin-approved apps to be consented to"]},
    {"kind": "mail_rules", "label": "Mailbox rules or forwarding",
     "match": r"forward(s|ing)? (all )?(company )?mail|inbox rule|mailbox (export|access)|auto[- ]?forward",
     "could": ["Copy company mail to an outside address without anyone noticing",
              "Hide replies or warnings from the person so a fraud (a changed bank account, a fake invoice) goes unseen"],
     "real_if": "the rule sends mail outside the company or deletes or hides mail",
     "next": ["Remove the rule or forwarding and check what was sent", "Reset the account and sign it out everywhere",
              "Block automatic forwarding to outside addresses"]},
    {"kind": "edr_tamper", "label": "Security tool changed",
     "match": r"exclusion|sensor (was )?(disabled|uninstall)|tamper|defen[cs]e evasion|disable(d)? (antivirus|defender|edr)",
     "could": ["Run tools the EDR would otherwise stop, on the hosts the change covers",
               "Hide later activity from the security team"],
     "real_if": "the change wasn't made by the security team for an approved reason",
     "next": ["Confirm who made the change and why", "Undo it if it isn't approved", "Look for activity on the covered hosts since the change"]},
    {"kind": "privilege_change", "label": "Privilege change",
     "match": r"added to .{0,40}(admin|administrators)|domain admins|privilege(d)? group|role assign|elevat",
     "could": ["Use the new rights to reach every system the group controls", "Create more accounts or turn off protections"],
     "real_if": "the change wasn't requested and approved",
     "next": ["Confirm the change with the person's manager or the change record", "Remove it if it isn't approved",
              "Check what the account did with the new rights"]},
    {"kind": "routing_exposed", "label": "Routing service open to the internet",
     "match": r"\bBGP\b|tcp/179|\bport 179\b|\bOSPF\b|routing (service|protocol|daemon)",
     "could": ["Knock over the routers' BGP sessions with a flood of connections, cutting sites off from the data centers while their internet stays up",
               "Exploit a flaw in the routing service on every exposed router at once, since they all run the same software",
               "Inject or steal routes, but only from a configured neighbor's address and with its password if one is set",
               "Fingerprint the devices as routers running dynamic routing and target them"],
     "real_if": "no local-in policy limits the routing port to known neighbors, or a neighbor has no password",
     "next": ["Add a local-in policy on every router: allow the routing port only from its real neighbors, deny it on internet-facing interfaces",
              "Push it to all devices at once from the management console",
              "Set a password on every BGP neighbor",
              "Re-run the outside check to prove the port no longer answers"]},
    {"kind": "exposed_service", "label": "Exposed internet service",
     "match": r"exploit public-facing|answers? from (the whole )?(the )?internet|open to the internet|admin access .{0,60}internet-facing|"
              r"outside check",
     "could": ["Break in through a flaw in the exposed service, often with no password at all",
               "Guess or reuse passwords on its sign-in page",
               "Use the device as a way into the network behind it, or take over the systems it manages"],
     "real_if": "the service has an unpatched flaw or a weak password, and nothing limits who can reach it",
     "next": ["Take the service off the internet, or limit it to known source addresses",
              "Patch it to the latest fixed version", "Check its logs for sign-ins or changes from unknown addresses",
              "Re-run the outside check to prove it no longer answers"]},
    {"kind": "cloud_exposure", "label": "Cloud exposure",
     "match": r"public access|bucket|security group|0\.0\.0\.0/0|publicly accessible|exposed to the internet",
     "could": ["Read or download the data from the internet", "Change or delete it if writing is open too"],
     "real_if": "the resource holds company or customer data and is reachable without signing in",
     "next": ["Turn public access back off", "Check the access logs for downloads while it was open", "Find out who changed it and why"]},
    {"kind": "exploit_allowed", "label": "Attack let through",
     "match": r"ips allowed|threat allowed|exploit|injection|web threat|vulnerab",
     "could": ["Run code on the target if it has the flaw being tried", "Use the target as a way into the rest of the network"],
     "real_if": "the target has the vulnerability being exploited and the attempt was allowed",
     "next": ["Check the target for the vulnerability and patch it", "Change the firewall's action for this signature to block",
              "Look at the target's logs for what happened after the attempt"]},
    {"kind": "command_and_control", "label": "Connection to a known-bad address",
     "match": r"\bc2\b|\bcnc\b|command and control|beacon|known (malware|phishing|cnc)|malicious (ip|address|domain)",
     "could": ["Control the host remotely", "Send company data out through the connection", "Download more malware"],
     "real_if": "the connection was allowed and carried data, or keeps repeating",
     "next": ["Check whether the connection was allowed and how much data moved",
              "Contain the host if it was allowed and repeats (a decision for the team, never automatic)",
              "Block the address at the firewall"]},
    {"kind": "malware", "label": "Malicious software",
     "match": r"malware|ransom|trojan|maliciousmodule|machine learning|\bml\b|mlsensor|quarantin|backdoor|credential (theft|dump)|lsass|macro",
     "could": ["Run commands on the host as the signed-in person", "Steal passwords and session tokens saved on it",
               "Spread to other hosts the person can reach"],
     "real_if": "the file ran and the tool didn't stop it",
     "next": ["Confirm whether the tool blocked or quarantined it", "If it ran: contain the host and reset the person's passwords (the team decides)",
              "Look for the same file on other hosts"]},
    {"kind": "policy_violation", "label": "Policy violation",
     "match": r"policy violation|blocked by policy|not allowed by policy",
     "could": ["Use a path the network rules say shouldn't exist to reach systems behind it"],
     "real_if": "the connection was allowed and the systems are sensitive",
     "next": ["Confirm whether the connection is a real business need", "Allow it on purpose with an owner, or block it"]},
]

_TACTIC_COULD = {
    "initial access": "Get a first foothold in the company", "execution": "Run their own code",
    "persistence": "Stay in after a reboot or a password reset", "privilege escalation": "Gain admin rights",
    "defense evasion": "Hide from the security tools", "credential access": "Steal passwords or session tokens",
    "discovery": "Map the network to plan the next step", "lateral movement": "Move to other systems",
    "collection": "Gather data to take", "command and control": "Control systems remotely",
    "exfiltration": "Send data out of the company", "impact": "Encrypt, destroy or disrupt systems or data",
}
_MITIGATED = re.compile(r"\b(blocked|prevented|quarantined|killed|denied|dropped|rejected|remediated)\b", re.I)


def playbook(alert: dict, item_raw: dict | None = None) -> dict | None:
    """The first playbook the alert's name matches (title, rule, technique), else the first its description does: a
    remediation step in a long description (an "AWS security group") never outranks what the alert is about."""
    head = " ".join(str(x or "") for x in (alert.get("title"), alert.get("technique"), (item_raw or {}).get("search_name")))
    body = " ".join(str(x or "") for x in (alert.get("description"), alert.get("tactic"), (item_raw or {}).get("description")))
    for words in (head, body):
        for p in PLAYBOOKS:
            if re.search(p["match"], words, re.I):
                return p
    return None


def assess(alert: dict, summary: dict, more: dict | None = None, item_raw: dict | None = None) -> dict:
    """{label, could, real_if, level, reasons, next, say}: the level starts at the tool's severity and moves only
    for facts in the alert, each one listed."""
    p = playbook(alert, item_raw)
    could = list(p["could"]) if p else []
    if not could and alert.get("tactic"):
        c = _TACTIC_COULD.get(str(alert["tactic"]).strip().lower())
        if c:
            could = [c]
    score = _SEV.get(str(alert.get("severity") or "").lower(), 1)
    reasons: list[tuple[str, int]] = [(f"The tool rated it {alert.get('severity') or 'unrated'}", 0)]
    who = summary.get("who") or []
    people = [w.get("person") or {} for w in who]
    if any(x.get("admin_groups") for x in people):
        reasons.append(("An account involved is in an admin group", 1)); score += 1
    if any(x.get("service_account") for x in people):
        reasons.append(("A service account is involved: it often has wide access and no second factor", 1)); score += 1
    if who and people and all(x.get("disabled") for x in people if x):
        reasons.append(("Every account involved is disabled", -1)); score -= 1
    tried = [w for w in who if w.get("how") == "Tried in the attack"]
    if tried and not any(w.get("person") for w in tried):
        reasons.append(("None of the accounts tried exist in the directory", -1)); score -= 1
    if any(pl.get("internet") and pl.get("role") == "Source" for pl in summary.get("where") or []):
        reasons.append(("It came from the internet", 0))
    if any("admin sign-in" in w and "internet-facing" in w for w in summary.get("why") or []):
        reasons.append(("A device in it allows admin sign-in from the internet", 1)); score += 1
    text = f"{alert.get('title') or ''} {alert.get('description') or ''} {alert.get('status') or ''}"
    if more and more.get("ok"):
        if more.get("accepted"):
            reasons.append((f"{more['accepted']} sign-in(s) were accepted around this alert", 2)); score += 2
        elif more.get("sessions"):
            reasons.append(("Every sign-in around this alert was rejected", -1)); score -= 1
        if any(g.get("admin") for g in (more.get("fortigates") or {}).values()) \
                and not any(r[0].startswith("A device in it allows") for r in reasons):
            reasons.append(("The device being signed in to allows admin sign-in from the internet", 1)); score += 1
        for c in more.get("campaign") or []:
            try:
                n = int(c.get("accounts") or 0)
            except ValueError:
                n = 0
            if n >= 50:
                reasons.append((f"{c['caller']} tried {n} accounts in a day: an organized, automated attack", 0))
    elif _MITIGATED.search(text):
        reasons.append(("The tool says it stopped the activity", -1)); score -= 1
    level = LEVELS[max(0, min(3, score))]
    return {"label": p["label"] if p else (alert.get("tactic") or "Detection"), "could": could,
            "real_if": p["real_if"] if p else None, "level": level,
            "reasons": [{"text": t, "effect": e} for t, e in reasons], "next": list(p["next"]) if p else [],
            "say": say(alert, summary, more, could, level, p)}


def _when(s: str | None) -> str:
    if not s:
        return "recently"
    try:
        return datetime.fromisoformat(s).strftime("%b %d at %H:%M UTC")
    except ValueError:
        return "recently"


def say(alert: dict, summary: dict, more: dict | None, could: list[str], level: str, p: dict | None) -> str:
    """One paragraph a SOC analyst can paste to a manager or the system's owner."""
    who = summary.get("who") or []
    named = []
    for w in who[:3]:
        per = w.get("person") or {}
        named.append(f"{per['name']} ({per['title']})" if per.get("name") and per.get("title") else w["account"])
    more_n = len(who) - len(named)
    who_txt = ", ".join(named) + (f" and {more_n} more" if more_n > 0 else "") if named else "no named account"
    src = [pl for pl in summary.get("where") or [] if pl.get("role") == "Source" and pl.get("address")]
    where = ""
    if more and more.get("ok") and more.get("sessions"):
        callers = sorted({s["caller"] for s in more["sessions"] if s.get("caller")})[:3]
        devices = sorted({s["device"] for s in more["sessions"] if s.get("device")})[:3]
        if callers:
            net = (more.get("networks") or {}).get(callers[0], {}).get("network")
            where = f" from {', '.join(callers)}{f' ({net})' if net else ''}"
        if devices:
            where += f" against {', '.join(devices)}"
    elif src:
        a = src[0]
        net = f" ({a['network']})" if a.get("network") else ""
        where = f" from {a['address']}{net}"
    w = summary.get("when") or {}
    out = [f"On {_when(w.get('last') or w.get('first'))}, {alert.get('source') or 'a security tool'} reported "
           f"\"{alert.get('title') or 'an alert'}\" involving {who_txt}{where}."]
    if more and more.get("ok") and more.get("sessions"):
        out.append(f"{more['accepted']} sign-in(s) were accepted." if more.get("accepted")
                   else "Every attempt was rejected, so there is no sign the attacker got in.")
        camp = max((c for c in more.get("campaign") or []), key=lambda c: int(c.get("accounts") or 0), default=None)
        if camp and int(camp.get("accounts") or 0) >= 50:
            out.append(f"The same source tried {camp['accounts']} accounts in the last day, so this is part of a wider, automated attack.")
    if could:
        out.append(f"If it succeeds, an attacker could {could[0][0].lower() + could[0][1:]}"
                   + (f", and {could[1][0].lower() + could[1][1:]}" if len(could) > 1 else "") + ".")
    if p and p.get("real_if"):
        out.append(f"That becomes real if {p['real_if']}.")
    out.append(f"Current risk: {level}.")
    if p and p.get("next"):
        out.append(f"Recommended next step: {p['next'][0][0].lower() + p['next'][0][1:]}.")
    return " ".join(out)
