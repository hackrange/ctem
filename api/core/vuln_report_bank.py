"""Built-in wording for the findings report and the RFI when no AI is on (or it fails): plain language and a real-world
example for each kind of finding, plus the fixed data classification questions every RFI asks."""
from __future__ import annotations

RFI_SECTIONS = ("Business need", "Exposure and access", "Compensating controls", "Monitoring and response",
                "Remediation and exception")

# What kind of information the affected resources hold decides how much exposure is acceptable
DATA_CLASSES = (
    ("Public", "Meant for anyone: marketing pages, published price lists, a website's images and scripts.",
     "A brochure on a store's front counter."),
    ("Internal", "Day-to-day business information that isn't secret but shouldn't be published: org charts, internal "
     "procedures, project plans.", "A memo pinned to the break-room board."),
    ("Confidential", "Business information that would hurt if it leaked: contracts, pricing models, financials, "
     "source code, customer lists.", "A signed contract in a locked drawer."),
    ("PII (personally identifiable information)", "Anything that identifies a person: names with email addresses, "
     "phone numbers, home addresses, dates of birth, account usernames.", "A customer's name and delivery address on an order."),
    ("SPII (sensitive PII)", "PII that can cause real harm if exposed: Social Security numbers, driver's license or "
     "passport numbers, bank account numbers, biometrics, medical or background-check results.",
     "A scanned driver's license attached to a rental application."),
    ("PHI (protected health information)", "Health details tied to a person, covered by HIPAA in the US.",
     "A workers' compensation claim with a doctor's notes."),
    ("Payment card data (PCI)", "Card numbers, expiry dates, security codes, cardholder names.", "A card number on a deposit receipt."),
    ("Secrets and credentials", "Passwords, API keys, tokens, private keys, connection strings, configuration files "
     "holding any of these.", "A spare key to the building taped under a mat."),
    ("Regulated or contractual", "Data a law or a customer contract controls: export-controlled data, state privacy "
     "laws (CCPA and others), data a customer agreement says must stay private.", "Records a client contract forbids sharing."),
)

_COMMON_Q = [
    ("Business need", "What business process needs this setup as it is today, and who relies on it?",
     "If no one can name the need, the safest fix is to remove it."),
    ("Business need", "Who owns each affected resource (a named person and team), and who approved the current configuration?",
     "Every exception needs an accountable owner."),
    ("Exposure and access", "Who exactly must be able to reach it: the whole internet, partners, employees, or only other systems?",
     "Most setups need far less reach than they have."),
    ("Compensating controls", "What other protections are in place (sign-in, network rules, encryption, a web application firewall)?",
     "A control only counts if it would actually stop the attack in the report."),
    ("Monitoring and response", "Would anyone notice if this were misused today? Where are access logs kept, and who reviews them?",
     "An unwatched door can be used for months before anyone knows."),
    ("Monitoring and response", "If misuse were found, who would be called, and how fast could access be shut off?",
     "A clear plan turns a long breach into a short incident."),
    ("Remediation and exception", "If it can't be fixed now, what date can it be, and what is blocking it?",
     "Exceptions should end; open-ended ones become permanent risk."),
    ("Remediation and exception", "If an exception is requested, what is the business cost of fixing it versus the cost of a breach?",
     "This is the trade-off the approver has to sign off on."),
]

_FIX_CONFIRM = {"fix": "Confirm the change with a fresh scan, then close the finding", "effort": "low",
                "why": "A fix nobody verifies tends to come back with the next deployment."}

BANK = {
    "cloud_storage_public": {
        "report": {
            "executive_summary": "{n} cloud storage location(s) are reported as open to the public for \"{check}\" "
                                 "({envs}). Anyone on the internet may be able to read files in them without signing in. "
                                 "Some public storage is intentional, such as a website's images and pages, but the same "
                                 "setting would also publish anything else placed there. The owners need to confirm what "
                                 "each one holds and close the ones that don't need to be public.",
            "analogy": "It's like a storeroom with a locked front door but a mail slot anyone can reach through: you can't "
                       "see the shelves, but if you know a box's label you can take it.",
            "what_it_means": "The storage policy or access list grants read access to everyone. Listing may be blocked, "
                             "but individual files can still be downloaded by name, and names are often guessable.",
            "risks": [
                {"risk": "Customer or employee data leaks", "example": "A reports folder meant for a web app also holds "
                 "exported customer lists; a search engine indexes one link and the file spreads."},
                {"risk": "Secrets get exposed", "example": "A configuration file with a database password is copied into "
                 "the same storage during a deployment, and an attacker downloads it."},
                {"risk": "Content gets replaced", "example": "If write access is also open, an attacker swaps a website "
                 "script for one that steals card numbers from shoppers."},
            ],
            "attack_story": "Attackers run automated tools that try thousands of common storage names and file paths every "
                            "day. When one answers, they download everything they can name, look for passwords and "
                            "personal data, and either use it or sell it. None of this needs special skill.",
            "fixes": [
                {"fix": "Turn on the provider's 'block public access' setting for storage that doesn't serve a public "
                        "website", "effort": "low", "why": "One switch removes the exposure entirely."},
                {"fix": "Serve public websites through a content delivery network with private storage behind it",
                 "effort": "medium", "why": "Visitors still get the site, but the storage itself is no longer public."},
                {"fix": "Limit public access to the website's own folder and file types", "effort": "low",
                 "why": "Anything saved outside that folder stays private."},
                _FIX_CONFIRM,
            ],
            "controls": ["Keep only website files in public storage, and nothing else", "Turn on access logging and alert "
                         "on unusual downloads", "Encrypt sensitive files with keys only your systems hold",
                         "Review the storage contents on a schedule"],
            "challenges": ["Why does this storage need to be public rather than served through a delivery network?",
                           "What stops someone from saving a sensitive file here by mistake?",
                           "Is the same storage used for both the public website and private data?"],
            "priority": "fix soon",
            "priority_why": "Public website storage is often acceptable with controls; anything that isn't a website "
                            "should be closed now.",
        },
        "rfi": {
            "purpose": "This request asks the owner of {n} cloud storage location(s) reported for \"{check}\" to explain "
                       "why they are open to the public and what they hold. The answers decide whether each one is fixed, "
                       "accepted as an exception, or kept with stronger controls.",
            "analogy": "Think of a storeroom with a mail slot open to the street: we need to know what's on the shelves "
                       "and why the slot has to be there.",
            "questions": _COMMON_Q + [
                ("Exposure and access", "Does each location serve a public website? If so, which site, and is anything other "
                 "than that site's files stored there?", "Website files are meant to be public; everything else is not."),
                ("Exposure and access", "Can anyone write or delete files, or only read them?",
                 "Open writing lets an attacker change what your customers see."),
                ("Compensating controls", "Could the site be served through a content delivery network with the storage kept "
                 "private? If not, why?", "This keeps the site working and removes direct public access."),
                ("Monitoring and response", "Is access logging on for this storage, and are large or unusual downloads alerted on?",
                 "Without logs, nobody can say whether data has already been taken."),
            ],
            "challenges": [
                {"concern": "Public read access applies to every file, not just the ones meant to be shared.",
                 "recommendation": "Limit public access to one folder, or front the site with a delivery network."},
                {"concern": "Listing is blocked, but file names are often predictable.",
                 "recommendation": "Don't rely on hidden names; remove public access to anything that isn't public."},
            ],
            "exception_bar": "An exception is reasonable only when the storage serves a public website, holds nothing "
                             "but that site's files, can't be written to by the public, and has logging turned on.",
        },
    },
    "cloud_public": {
        "report": {
            "executive_summary": "{n} cloud resource(s) are reported as reachable from the public internet for \"{check}\" "
                                 "({envs}). Anything reachable from the internet gets probed by automated attack tools within "
                                 "hours. The owners need to confirm each one truly needs public access.",
            "analogy": "It's like propping open a side door of an office building: most people walking by won't come in, "
                       "but the ones who do aren't there to visit.",
            "what_it_means": "A policy, network rule or sharing setting grants access to principals outside the organization.",
            "risks": [{"risk": "Unauthorized access", "example": "An outside account uses the open permission to read data "
                       "or run actions nobody intended to allow."},
                      {"risk": "A stepping stone deeper in", "example": "An attacker uses the exposed resource to learn about, "
                       "and then reach, internal systems."}],
            "attack_story": "Attackers scan cloud address ranges and public permission settings constantly. When one answers, "
                            "they test what it lets them do and look for a way to go further.",
            "fixes": [{"fix": "Restrict the policy to named accounts, networks or services", "effort": "low",
                       "why": "Keeps legitimate use working while shutting out everyone else."},
                      {"fix": "Remove public access where no one can name the need", "effort": "low",
                       "why": "The cheapest fix is turning off what isn't used."}, _FIX_CONFIRM],
            "controls": ["Require sign-in for every action", "Alert on access from unexpected accounts or countries",
                         "Review the permission every quarter"],
            "challenges": ["Who outside the organization actually needs this access?",
                           "Could a private connection or a narrower rule do the same job?"],
            "priority": "fix soon", "priority_why": "Public access is rarely needed as broadly as it is granted.",
        },
        "rfi": {
            "purpose": "This request asks the owner of {n} cloud resource(s) reported for \"{check}\" to justify their "
                       "public access. The answers decide whether each is fixed, accepted, or kept with stronger controls.",
            "analogy": "A side door propped open needs a reason, a guard, or to be closed.",
            "questions": _COMMON_Q + [("Exposure and access", "Which outside accounts, networks or services need this "
                                       "access, and could the rule name only them?", "Narrow rules shrink the attack surface.")],
            "challenges": [{"concern": "Access is granted more broadly than the named need.",
                            "recommendation": "Replace 'everyone' with the specific accounts or networks that use it."}],
            "exception_bar": "An exception is reasonable when the public need is documented, the access is read-only or "
                             "authenticated, and misuse would be detected.",
        },
    },
    "web": {
        "report": {
            "executive_summary": "{n} web application(s) show \"{check}\" ({envs}). Web applications face the internet "
                                 "directly, so weaknesses in them are found and tried quickly.",
            "analogy": "It's like a shop counter with a faulty till: every customer interacts with it, so a flaw is noticed fast.",
            "what_it_means": "The application handles some input or configuration in a way that can be abused.",
            "risks": [{"risk": "Data theft through the application", "example": "A crafted request makes the site return "
                       "another customer's records."}],
            "attack_story": "Automated scanners crawl public sites and try known tricks against every form and address.",
            "fixes": [{"fix": "Apply the code or configuration fix in the tool's guidance", "effort": "medium",
                       "why": "Fixing the cause beats filtering symptoms."}, _FIX_CONFIRM],
            "controls": ["A web application firewall rule for this weakness", "Rate limiting and alerting on unusual requests"],
            "challenges": ["Is the affected page needed publicly, or could it sit behind sign-in?"],
            "priority": "fix soon", "priority_why": "Internet-facing weaknesses are tried first.",
        },
        "rfi": {"purpose": "This request asks the owner of {n} web application(s) reported for \"{check}\" how they are "
                           "protected and when the fix is planned.",
                "analogy": "A faulty till at a busy counter gets noticed by the wrong customer sooner or later.",
                "questions": list(_COMMON_Q), "challenges": [],
                "exception_bar": "An exception is reasonable when a tested control blocks the weakness and a fix date is set."},
    },
    "code": {
        "report": {
            "executive_summary": "{n} code repository finding(s) show \"{check}\" ({envs}). Weaknesses in code ship to "
                                 "every place that code runs.",
            "analogy": "It's like a design flaw in a key cut for every door: fix the template, and every copy gets better.",
            "what_it_means": "The code or one of its libraries has a known weakness.",
            "risks": [{"risk": "The weakness ships to production", "example": "A vulnerable library in a shared component "
                       "ends up in every service that uses it."}],
            "attack_story": "Attackers look for applications built with known-vulnerable code and reuse public exploits.",
            "fixes": [{"fix": "Update the library or change the code as the tool advises", "effort": "medium",
                       "why": "Fixing it at the source fixes every deployment."}, _FIX_CONFIRM],
            "controls": ["Block the build when a high-severity issue is found"],
            "challenges": ["Is the vulnerable code actually reachable when the application runs?"],
            "priority": "fix soon", "priority_why": "Code issues multiply with every deployment.",
        },
        "rfi": {"purpose": "This request asks the owner of {n} code finding(s) for \"{check}\" whether the code is used "
                           "and when it will be fixed.",
                "analogy": "A flawed key template means every copy is flawed.",
                "questions": list(_COMMON_Q), "challenges": [],
                "exception_bar": "An exception is reasonable when the code is shown unreachable or a fix date is set."},
    },
    "infra": {
        "report": {
            "executive_summary": "{n} system(s) are affected by \"{check}\" ({envs}). Known weaknesses on servers and "
                                 "computers are what attackers try first, because tools to exploit them are easy to find.",
            "analogy": "It's like a recalled lock on several doors: the manufacturer published the flaw, so burglars know "
                       "it too.",
            "what_it_means": "The installed software or configuration has a publicly known weakness.",
            "risks": [{"risk": "A break-in through a known flaw", "example": "Ransomware crews scan for exactly this kind of "
                       "unpatched system and use it as their way in."}],
            "attack_story": "Once a weakness is public, attackers automate it. Systems reachable from the internet are hit "
                            "first; internal ones are next after any other foothold.",
            "fixes": [{"fix": "Apply the vendor's update or configuration change", "effort": "medium",
                       "why": "Removes the weakness instead of guarding it."}, _FIX_CONFIRM],
            "controls": ["Limit who can reach the system over the network", "Make sure endpoint protection is active"],
            "challenges": ["Why hasn't the update been applied, and what would it take?"],
            "priority": "fix soon", "priority_why": "Public weaknesses get automated quickly.",
        },
        "rfi": {"purpose": "This request asks the owner of {n} system(s) affected by \"{check}\" why it isn't fixed yet "
                           "and how the systems are protected meanwhile.",
                "analogy": "A recalled lock should be replaced, or the door guarded until it is.",
                "questions": list(_COMMON_Q), "challenges": [],
                "exception_bar": "An exception is reasonable when the system can't be updated yet, network access to it is "
                                 "narrowed, and a fix date is set."},
    },
}
BANK["cloud"] = BANK["cloud_public"]

for _b in BANK.values():   # questions as the PDF reads them
    _b["rfi"]["questions"] = [q if isinstance(q, dict) else {"section": q[0], "question": q[1], "why": q[2]}
                              for q in _b["rfi"]["questions"]]
