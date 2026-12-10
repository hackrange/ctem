# open-ctem

**Continuous Threat Exposure Management**: open source, risk-based exposure management that scores what an attacker can actually reach.

> Author: Tim Rice &lt;tim.j.rice@hackrange.com&gt;  
> Version: 1.81.1  
> License: MIT

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/hackrange/ctem/main/get-ctem.sh | sudo bash
```

Ubuntu 22.04 or newer. Installs Docker and everything else it needs, then prints how to sign in. Add `-s -- --restore FILE` after `bash` to rebuild a server from a backup. Details in [Installation and backups](#installation-and-backups).

---

## What's in this repository

Only `api/`, `requirements.txt` and the `docker/` files go into the running CTEM; installing uses the scripts at the
top. Everything marked *development only* is for people working on the code and never ships in the image.

| Path | What it is | Needed to run CTEM? |
|---|---|---|
| `get-ctem.sh`, `install.sh`, `upgrade.sh` | One-line bootstrap (checks Ubuntu, clones, installs), the installer, and the upgrader | Yes: how you install and upgrade |
| `api/` | The application (below) | Yes |
| `docker/` | Dockerfile, docker-compose.yml, nginx.conf | Yes |
| `requirements.txt` | Runtime Python packages, pinned | Yes |
| `.env.example` | The settings file the installer fills in | Yes, as a template |
| `scripts/installer/` | install.sh helpers: dependencies, backup, restore, maintenance agent | Yes, used by install.sh |
| `sbom.cdx.json`, `sbom-collector.cdx.json` | Software Bills of Materials for the CTEM and shipper images | No: a record of what ships |
| `docs/` | Longer write-ups (project overview, integration validation, ServiceNow caller verification) | No: reading |
| `CHANGELOG.md`, `LICENSE` | Release history and the MIT license | No |
| `requirements-dev.txt` | Test and SBOM tooling | No: development only |
| `scripts/make_sbom.sh` | Regenerates both SBOMs inside their exact base images | No: development only |
| `.github/`, `.gitleaks.toml`, `.gitignore` | Secret-scanning settings and repository housekeeping | No: development only |

Inside `api/`:

```
api/
  auth/          OIDC, local login, TOTP, RBAC middleware
  core/          Config, DB, encryption, SSRF client, Celery tasks, security middleware
  collector/     On-prem shipper: ingest + profile rules (server) and agent/ (the code installed on the box)
  integrations/  Vendor connectors (one file per vendor)
  maintenance/   Data repair commands, backup archive format, post-restore key check, host maintenance agent
  models/        SQLAlchemy ORM models
  routes/        FastAPI route handlers
  scoring/       Risk engine: compensating controls, admin sign-ins, CVE chains, device/user scores
  web/           Jinja2 templates + static assets
```

## What it does

open-ctem continuously discovers, prioritizes, validates, and mobilizes remediation of real exposure across your entire environment. Unlike compliance scanners that report CVE counts, open-ctem scores **reachability** -- whether an attacker can actually exploit a finding given your compensating controls, network segmentation, and EDR posture.

**Risk score (risk-based, the default):** each finding is scored by how likely it is to be exploited, whether an attacker can reach it on that host, and what it would cost, as a weighted geometric mean, so a severe flaw nobody exploits or can reach stays low and a likely, reachable one rises:

```
score = 100 × likelihood^0.45 × reachability^0.35 × impact^0.20
likelihood   = strongest of KEV, EPSS (full at 20%), pentest proof, threat actors   × EDR protection, days offline
reachability = pentest proof, else listening service (internet-facing or internal), client-side flaw (workstation
               or server), adjacent, local or physical access; scaled down by host firewall and segmentation
impact       = CVSS and asset criticality                                           × privileged credentials held
```

**Admin sign-ins** count as privileged credentials held: an admin signing in interactively leaves their credentials in memory, so a flaw there leads to whatever they administer. On a workstation, where admins should use runas or sudo, any admin sign-in raises impact 40% (25% when only a recent sign-in was an admin). On a server, an account in a privileged AD group (Domain Admins and the like) raises it 40%, an admin-named account (the admin sign-in check's patterns, Administrator, root) 25%, a recent one 10%; servers the admin sign-in check's curated rules leave out (jump servers) don't count. The score's reasons say which. A device's score is the average of its worst tenth of findings. Weights, the likelihood values and the reachability ladder are set in **Admin > Risk model** (Reset restores the defaults); turning it off goes back to the classic CVE-weighted score (CVSS 25%, EPSS 30%, KEV 20%, criticality 15%, reachability 10%, then multipliers).

**Evidence over theory** (Admin > Risk model, off until an admin turns it on) scores what is known about a flaw ahead of what is predicted, using the same sources and order as the Priority Calculator. Proof counts as exploitation: KEV, NodeZero exploiting it on the host, CISA rating it actively exploited, or NodeZero exploiting the same CVE elsewhere in the estate. A public exploit (CISA proof of concept, or the scanner says one exists) is a middle rung. Whether attacks can be automated, as NodeZero proved or CISA rated it, raises a likelihood that rests on prediction (EPSS, a public exploit) and known not automatable lowers it; proof is never lowered, and neither the CVSS vector's own reading nor a likelihood that is only a CVSS guess is moved. The severity half of impact uses the technical impact NodeZero proved or CISA rated, and the CVSS score only when neither exists. A finding the Priority Matrix rates Act (actively exploited, internet-facing, High criticality) scores at least 81, unless a pentest showed it can't be reached there. Each source is named in the score's reasons.

**Cloud Inventory.** The Cloud page lists every AWS, Azure and OCI instance with its internet reachability (ports and the firewall that allows them), scanner and EDR coverage and findings, and singles out the ones breachable now.

**Utilization.** Admin > Utilization shows CPU, memory and disk live and over a year, where storage goes (databases, biggest tables, WAL, Redis), and warns before the disk fills (once it has 3 days of history; a one-off jump such as a first import isn't read as steady growth). **Background workers** run in two pools: one for syncs, rescores and scheduled jobs, and one for what people click and wait on (Hunt, threat analysis), so a long sync never holds up a person. The same page shows each pool's busy slots and queue, and admins set how many jobs each runs at once (1 to 16, audited, applied without a restart).

**Rule exceptions.** Admins can except whatever a rule describes (for example hostnames `can*` with an OS starting with `Cisco IOS`, all vulnerabilities or a filtered set), drafted from plain English by the AI and previewed before creation. They need a reason, compensating controls and an end date, and stay current as devices and findings change.

**Tag mapping.** Admin > Tag mapping tells CTEM what your tags mean: map prefixes such as `owner:E-O:` to Executive owner or `env:` to Environment. Suggestions come from your own tags; the dashboard filters, tag-focus chips and CMDB owner and environment read the mapping.

**Reachability (breachability = likelihood × reachability).** Reductions come only from facts, and each one shows its reason (hover the **Reach** chip on a finding). A finding's one reachability factor is the strongest that applies: CVSS physical access ×0.3, local access ×0.5, adjacent network ×0.8; otherwise found by a local check with no listening service tied to it ×0.75. Found on a listening port (Rapid7 records the port, for example `443/tcp`) is not discounted, and a NodeZero-confirmed exploitable finding never is. An EDR-contained or Not In Scope device counts nothing (reachability 0); its findings stay visible. The raw score is always kept alongside.

---

## Features

| Capability | Detail |
|---|---|
| Risk grades | A-F with % for every device and user |
| CVE chaining | Hosts with reachable findings in one subnet form likely chains, scored 0 to 10 from their worst CVSS; pivot points are ranked by how many chains fixing them would cut, then KEV, then risk |
| Threat Curated Rules | Generic detections the AI learns from its high-fidelity findings, plus 68 built-in ones for common and current attacks (ClickFix and its FileFix, WebDAV, finger, DNS and macOS variants, the ARTEX AI attack framework, help desk vishing, EDR killers, npm worms, infostealers) added once CrowdStrike is enabled; hunts run them first for free and only pay the AI for what's new. A rule can require the alerting process, its parent or grandparent and words in its command line, and rule out benign ones, so it fires on the attack and not on admin work. An **unless** exception (two or more of: the alerting process, the start of a file name it wrote, how new the host was) leaves out a known benign case, such as a sensor-tamper alert from Windows Installer putting a trusted agent on a machine built that day, while an uninstall or an older machine still fires. Closed and suppressed alerts never raise a rule finding. **Add a rule** can ask the AI to draft rules from a description, each tested on the last 30 days of alerts before you save it; **Rule framework** downloads a JSON file any other AI can write rules from, and **Import rules** takes its answer (imported rules start off for review) (Admin > Threat Curated Rules) |
| Cloud findings | CSPM checks graded on their own terms (severity, public exposure, identity), with provider, account, region, resource and ARN, and the tool's fix steps in the Fix queue (Rapid7 InsightCloudSec, read-only) |
| Audit Log | Admin > Audit Log: sign-ins (success, each refusal and why, MFA enrollment, sign-out, with address and browser; never a password, code or a typed name that matches no account), integration changes (who, vendor, name and the names of the settings changed, never their values), and the other actions marked audited in this README; CSV export is formula-injection safe |
| View as | Admins see CTEM as one person does to check their access: read-only, 30 minutes at most, never as another admin, all in the Audit Log (Admin > Users) |
| Discovered user details | Click a person for their profile, office, AD account (when it was created, last logon, password expiry), groups, machines and risk; filter by passwords expiring soon or accounts created in the last 7, 30, 90 or 365 days; sort by when the account was created; search by name or phone |
| Data retention | Hosts no tool has seen in N days lose their findings only after the network probe confirms they don't answer. A host only NodeZero or the probe ever reported is then deleted too; one a scanner, EDR or directory still lists keeps its record so the stale-record check can tell you to retire it there. A NodeZero weakness last seen before the cut-off never brings back a confirmed-gone host or makes an asset for one nothing else knows. Fixed pentest results are removed (Admin > Data retention); a fixed attack impact keeps only its type, severity and pentest date, for reports |
| Sites and neighborhoods | Each asset's likely office, city and state (from EDR AD sites, people's offices, and its /24 and public-address neighbors), with evidence; a Sites page with per-place tool coverage and pentest-only gaps; location filters on Devices and Vulnerabilities |
| Compensating controls | Firewall, EDR, Zscaler, Guardicore policies auto-adjust scores |
| CISA KEV override | The default risk model rates a KEV flaw at the top of likelihood; with the classic model turned on, KEV findings floor at 75/100 |
| KEV + EPSS enrichment | Daily CISA KEV flags and FIRST EPSS scores, refreshed again after every sync (`THREAT_FEEDS_ENABLED=false` to turn off) |
| Drill-down lists | Device and vulnerability lists with server-side paging, sorting, search, and detail pages (devices -> findings, vulnerabilities -> affected devices) |
| Per-type vulnerability filters | The vulnerability list, dashboard, SLA report, fixes and exceptions filter by type (the list's columns follow it too): Code by category (SAST, package, secret, IaC), organization, application and repository; Web apps by site; Cloud by resource type; Infrastructure by KEV, pentest, CVSS and location |
| CSV export | Every list exports all matching rows with its current filters and sort; formula-injection safe |
| Findings report and Broad Exception | Each vulnerability downloads as a findings report PDF (plain-language executive summary with an everyday example, potential risks, environment-by-age heat chart, fixes simplest first, compensating controls, every affected resource) and a fillable Broad Exception PDF the owner can answer, save and send back (what types of data the resources hold, from public to PII, SPII, PHI, PCI and secrets; questions that challenge the setup; what an exception needs; sign-off). AI writes the narrative when it is turned on, from kinds and counts only, never names, accounts or addresses; built-in text otherwise. Same permissions and asset scope as the page |
| Broad Exception requests | The detailed, attested exception request. Admin and cyber send it as a link to an online form the owner answers without an account; everyone else who may ask for exceptions uses "Create an exception" on a vulnerability (or several ticked in the list) and fills in the same form inside CTEM. Answers save as they are typed, every question and a proposal (fix, time-limited exception, or keep with added controls) are required, and submitting needs an attestation (name, title, email confirmed with an emailed code for links or by sign-in inside CTEM, typed signature). The response is locked and sealed (HMAC) and printable as a PDF. A proposed exception or added controls becomes a pending exception for admin or cyber on exactly the assets the request covers. Links last up to 30 days, can be withdrawn or sent again (emailed or copied, audited, at most 10 emails a link), and their key is kept encrypted and looked up by its hash |
| Exceptions/RFI | Tabs for Incomplete (unfinished requests and open links), Pending (waiting for a decision, including asks to end one early), Active and Completed. People who can't decide see their own exceptions and those on vulnerabilities on their assets (other assets are counted, not named); they can't change an attested request, but can ask admin or cyber to revoke an exception, who revoke it or keep it with a note |
| Public addresses to check | Cloud findings list the public addresses a resource would answer on (storage buckets and websites, AI service endpoints, queues, topics), worked out from its type and name and never fetched, so security can check whether it is really exposed |
| No indexing | `X-Robots-Tag` noindex/noai on every response, robots meta on every page, `/robots.txt` disallows all crawlers including AI crawlers |
| NodeZero reachability | ×2.0 if confirmed exploitable, ×0.3 if confirmed safe |
| Identity blast radius | Privileged AD group membership raises user risk score |
| Tag-based RBAC | Groups see only assets matching their assigned tags; their vulnerability lists count, age and filter (past SLA, risk grade) by those assets alone |
| Object-level authz | Every GET-by-ID returns 404 for forbidden: no enumeration oracle |
| AES-256-GCM encryption | All PII and credentials encrypted per-record with unique nonce |
| OIDC/PKCE + TOTP | Full SSO with break glass local auth and progressive lockout |
| Cyber Threat module | Aggregates alerts from all tools into one list, worst first: search, severity/status/source filters, short source codes (CS, R7, S1, MDE...), click through to the alert, its device, its MITRE ATT&CK technique and the alert in Falcon; AI analysis (async, cached) |
| Hunt module | Natural language AI queries across all telemetry sources; each finding as a clickable attack map and a PDF incident report with the logo. Toggles above the question pick which sources a hunt searches (Splunk live, each connected alert tool, open-ctem data), all on by default and enforced on the server. Cyber and admin can **Investigate** a Watch finding (the same read-only Splunk searches as an alert, around its first host, user and time) and **Close** it for the whole team with a classification (audited; it shows again if it drops off the Watch and comes back). A sign-in alert open-ctem judged the person's own (mistyped, from their city or their phone) is left out of hunts and the Watch, the rest carry that verdict and how many people share the IP, and EDR gaps count only on computers and servers |
| GRC / FairTPRM | Risk export and compliance evidence ingestion |
| CMDB | Every device, server-side paged with search, type filter and sorting; full ServiceNow import set JSON export |
| Full REST API | Interactive OpenAPI docs at `/api/docs` for signed-in admins (hidden from everyone else) |
| Customizable branding | Logo, accent color, app title all configurable |

---

## Integrations

Every source is matched to the same device row by host name, however it spells it: `DESKTOP001` (CrowdStrike, AD), `desktop001.ad.acme.example` (Rapid7) and `desktop001$` all land on one device, so EDR, AD, vulnerability and last-user data show up together. A parent and child domain count as one (`ad.acme.example` ~ `acme.example`). A bare short name goes to the AD-joined record, or else the fleet's main domain. Two hosts with the same short name in unrelated domains stay separate. When a host's DNS suffix differs from its AD domain (a disjoint namespace), the machine domain its EDR reports counts as one of its domains, so the scanner's `host.<DNS suffix>` joins the AD and EDR record. A scanner asset whose name is in a domain no device of that name is in (a host's cloud-internal name beside its corporate one) joins the device of that name at the same address: the same MAC, or the same IP when the MACs don't disagree; a name that is the address spelled out (`ip-10-0-0-5`) is never joined this way, and that second asset record adds findings without replacing the device's OS, MAC or tags. A cloud instance whose address and name fit more than one device stays with the one it was matched to. Syncs running at the same time can't make two devices for one new host: a new host's device is made once, under a per-host lock, and every other sync adds to it. The inventory shows one uppercase short host name per device with a **Sources** column (CS, R7, AD, ...) and a type icon. Search finds a host by name, FQDN, address, MAC (in any spelling; MACs are stored lowercase and colon-separated) or tag, or by a person: their username or UPN (whole or its first half, `jane.doe`) as its detected or assigned user, or anyone the identity provider saw signed in on it (exact matches: UPNs are encrypted at rest); the FQDN is on the device page and the CSV export has both Hostname and FQDN columns. A CrowdStrike sensor running inside WSL, which Falcon lists as its own Linux host under the same name, never replaces the Windows sensor's OS, policies or firewall state on the device (unless the Windows sensor has been silent for 30 days). Hosts that CrowdStrike has network-contained are flagged **Contained**: their findings show as info with a zero score until containment is lifted, with the original score shown beside the adjusted one. Admin and cyber can mark a device **Not in scope** from its page, with a justification and a last day up to a year ahead (`PUT /api/v1/devices/{id}/scope`, `DELETE` to undo). Until then its vulnerabilities don't count: risk 0, no open findings, and it's left out of vulnerability affected counts and the KEV, SLA and internet-facing GRC checks. Its findings stay visible, dimmed. The exclusion ends on its own after the last day, and every change is audited. Filter the inventory with Status: Not in scope. After upgrading, run `docker compose -f docker/docker-compose.yml --env-file .env exec app python -m api.maintenance.backfill_sources` once to fill Sources for existing devices. Web apps, websites, code repositories and cloud resources are never matched or merged with hosts by name: a host's lookup gets a host, and a website is found only by its exact name when no host fits. A one-word domain (`none`, `WORKGROUP`, a NetBIOS name, which endpoint tools report for a machine in no domain) is read as no domain. Duplicates an earlier build made are folded once, automatically, after upgrading to 1.33.4, once more after 1.35.1 for hosts split across a disjoint namespace, again after 1.39.3 for short-name rows made for machines reported in domain `none`, and after 1.60.1 for rows a cloud sync kept adding and hosts a scanner knew under two unrelated DNS names: the worker pauses syncing (at most 2 hours, shown in the Integrations banner), waits up to 20 minutes for running syncs to finish (otherwise it tries again an hour later), merges, rescores only the merged devices, resumes syncing and records it in the Audit Log. It never runs while an admin has syncing paused, and never twice. To preview or run it by hand: `docker compose -f docker/docker-compose.yml --env-file .env exec app python -m api.maintenance.merge_devices` (add `--apply` to merge).

**Device types come from evidence.** After every sync CTEM decides what each device is (workstation, server, network device, printer, phone, camera, storage, mainframe, or unknown) and whether it can run an endpoint agent, strongest evidence first: an agent on it (an EDR or endpoint management tool reports it, or it carries an admin-set agent tag); Windows-only ports (RPC, RDP, WinRM) or print ports (9100, 515) a pentest or the network probe saw; the OS fingerprint (network OS, printer, NAS, camera, phone, management card, mainframe: z/OS, IBM i and AIX, hypervisor, legacy Unix, Windows, macOS, Linux); Apple's device sync port or video streaming; a directory computer account. A scanner's own asset type is never enough to make a workstation, and ports a firewall answers on for every address are ignored. A device with a directory account can't become a printer by opening a print port. Each device's page shows the evidence and how sure CTEM is. **Integrations > Device types** (admins) explains the order, lists devices by type, and holds the agent tags: tags a scanner puts on hosts that run its agent, so those count as able to run the EDR agent. Saving them reclassifies devices and rescores the ones that change; every change is in the Audit Log (`GET`/`PUT /api/v1/device-types`). The EDR coverage check counts only devices that can run an agent; its page has tabs for Missing EDR, Can't run EDR (with the evidence) and Unidentified, so nothing is silently dropped. CTEM tags the devices the check counts `ctem:edr-in-scope` and its Missing EDR list `ctem:edr-missing`, refreshed after every sync, so filters, dashboards and exports can use the same set.

| Vendor | Type | Data pulled |
|---|---|---|
| LDAP / Active Directory | Identity | Users (name, title, office, city, state, postal code, department, E.164 phone numbers, account created, last logon, password age/expiry, lockout, disabled; account created needs shipper 1.8.5), computers, groups, GPOs |
| Qualys | Vulnerability | Findings, CVSS, asset data |
| Rapid7 InsightVM | Vulnerability | Assets, per-asset findings and asset tags (custom, location, owner, criticality; cloud v4 API or on-prem console) |
| Rapid7 InsightAppSec | Vulnerability | Web app findings with triage status |
| Rapid7 InsightCloudSec | Cloud | Cloud posture findings (Cloud type; resources are cloud resources, not hosts) |
| Horizon3 NodeZero | Pentest | Reachability validation, exploit proofs, attack paths with their chain and impact, every finished pentest with the impacts it proved (for impacts per month in decks); a weakness counts only while a pentest saw it within the integration's window (default 30 days), even if NodeZero still lists it open (read-only GraphQL queries; mutations are refused) |
| AWS | Cloud exposure | EC2 instances, public IPs, security groups and network ACLs (read-only: only seven allow-listed Describe and STS actions can run) |
| Azure | Cloud exposure | VMs, public IPs, NIC and subnet NSGs; Azure Arc servers (joined to their host with its OS, never changing its exposure); public load balancers (a port is internet-open only if the backends' NSGs allow it); App Service web apps (with their access restrictions) and API Management as websites by hostname (an app registration with the Reader role on the subscriptions, or a management group above them; the test and sync fail and say so when it can read none, and the card says when they hold nothing CTEM imports) |
| Oracle Cloud (OCI) | Cloud exposure | Instances, public IPs, security lists and NSGs (API signing key). Busy or failing Oracle answers are retried; a region that keeps failing is skipped for that run, its instances kept, and named on the card |
| CrowdStrike Falcon | EDR + Threat | Devices (with AD site, OUs, public and LAN address, MAC from shipper 1.6.0), alerts with full detail |
| SentinelOne | EDR | Devices, threat data |
| Tanium | Endpoint | Inventory, users, disk encryption, last patch installed and patch scan age, software, Comply CVE findings with proof (read only, GET) |
| Guardicore | Microsegmentation | Every powered-on asset with its labels and label groups, a page at a time; each agent's enforcement mode; segmentation rules per device (see below); the last week of incidents, when the account can read them (management URL and a refresh token, recommended because it does not expire with the password, or a username and password; API v4.0, or v3.0 on older servers). A refused request shows Guardicore's own reason, such as an account that must set a new password |
| Splunk | SIEM | Notable events from the integration's SPL Query (checked by the hunt's read-only search rules when saved and before each run, up to 8,000 characters), SPL catalog and index map (once a day), which hosts sent events in the last 30 days (once an hour). Splunk Threat Curated Rules marked hourly or daily also raise alerts on their own; Splunk alerts not seen again for 90 days are removed (app setting `splunk_alert_retention_days`) |
| Microsoft Defender | EDR | Devices, alerts |
| Palo Alto Cortex XDR | EDR + Threat | Incidents, findings |
| Palo Alto NGFW | Firewall | Policy data, block events |
| Fortinet | Firewall | Policy data |
| Zscaler (OneAPI, read only) | Network / SSE | Client Connector coverage gaps (no agent or a silent one on workstations CTEM sees), ZIA policy weaknesses (risky URL categories allowed, broad SSL bypass, any-to-any firewall rules, DLP off or monitor only), admin sign-in and super admins, ZDX reporting; each agent's ZIA, ZPA and ZDX health (Zscaler's service-status export, read once a day because Zscaler allows it three times a day); the asset's Zscaler tab (see below); one token POST then allow-listed GETs only |
| Grip Security | SaaS | Shadow IT, SaaS risk, identity threats. A brute-force sign-in alert shows the real person (by the Okta user it names, else the email), and with Okta connected, where it happened from Okta's System Log: the sign-in tries with IP, city and device, the apps opened right after, and whether it looks like the person mistyping, their phone with an old saved password, or a guess from another country. Grip's identity alerts stay on the Identity page and count toward a person's identity risk and the identity alert check, but threat hunts and investigations don't read them: its brute-force alert is most often the person mistyping, so hunts use the identity provider's own detections |
| Okta (read only) | Identity provider | Who signs in on each Windows and macOS computer (Okta Verify), so a workstation with no EDR still gets its user; the phone each person's SMS or voice MFA factor reaches, their factors and account state; computer posture (disk encryption, TPM, managed, serial); posture findings (no or phishable-only MFA, unencrypted computers, computers with no EDR, computers only Okta knows, one name claimed by two serial numbers); System Log threats (ThreatInsight, denied pushes, lockouts, suspicious-activity reports, breached credentials, admin role grants, MFA resets); who holds which app and their last sign-in to each (app lists weekly, SSO sign-ins 90 days back). GETs on an allow-list of paths on the org's own host only. The device pull runs on its own interval (weekly by default) |
| ServiceNow | ITSM + CMDB | Ticket creation, CMDB export |
| UPS, FedEx, USPS, DHL | Shipment tracking | Delivery status of shipped assets in Asset Management (read only: each carrier's OAuth token request and, for FedEx, its tracking lookup are the only POSTs, on an allow-list) |
| Snyk | AppSec | Code and container findings |
| GitHub Advanced Security | AppSec | SAST/secret scan findings |
| ForgeRepo | SCM | Repository security findings |
| GitHub Code Review | SAST and DAST | Repositories as **Code** assets with code, dependency (CVE, KEV, EPSS, reachability), credential and misconfiguration findings; external sites as **Web application** assets with their latest DAST findings, telemetry and the repositories behind them. Application, owners and environment arrive as tags, a tag map adds your own, and code behind a live site counts as internet exposed. Each repository keeps GCR's own grade for a finding (reachability, validation and what it holds make it differ by repository), and a finding's details show why: what the scanner said, what changed the grade and why, triage, and any GCR waiver or exclusion |
| AI (Anthropic, Amazon Bedrock, OpenAI, custom, or GitHub Code Review's) | Analysis | Risk narratives, threat analysis, hunt, curated rule drafts. With a GitHub Code Review integration enabled, **GitHub Code Review AI** uses the model GitHub Code Review already has, through its API token (an administrator's, with the ai scope) once its AI page shares it with API tokens: no AI key in CTEM |

**Scope, scoring model, security reviews and hardening** in one place: [docs/project-overview.md](docs/project-overview.md).

**Which integrations are verified**: see [docs/integration-validation.md](docs/integration-validation.md). Integrations not checked off there haven't been tested against the vendor's real API yet.

**CrowdStrike Falcon scopes** (all Read, except Alerts: Write for alert updates below; never Real Time Response): Hosts, Alerts, Firewall management, Device control policies, Prevention policies, Zero Trust Assessment; and when licensed, Vulnerabilities (Spotlight), Assets (Discover), Event streams, Falcon Data Replicator, Identity Protection and Intel. Each extra is optional: a refusal is a note on the integration card naming the scope, and the rest of the pull carries on. With the policies in, the asset page has Firewall (see below), USB (device control and authorized devices) and Posture (Zero Trust Assessment checks, disk encryption first) tabs for admins and cyber, and scores credit only the protections a host's policies actually enforce, with the reason on each finding.

**CrowdStrike alert updates** (cyber and admin): on a CrowdStrike alert's page in Cyber Threats, **Update in CrowdStrike** sets the status (in progress, closed, reopened, new), a classification (true positive, false positive, benign / expected, kept as a `ctem_` tag on the alert, replacing any earlier one) and a comment, which Falcon shows with the person's username. Nothing else in Falcon is ever changed: only those four Falcon actions are built, from an allow-list, and the API client needs **Alerts: Write**. Every update is in the Audit Log, and the alert page lists them with their result. With a direct CrowdStrike integration it's sent at once. With CrowdStrike read by a shipper, set **Alert updates from CTEM** to On for the shipper's CrowdStrike source and run `open-ctem-collector approve` on the box (shipper 1.8.0 or later). The shipper then takes queued updates every 5 minutes, checks each one again on the box, and sends it with its own API client, separately from the CrowdStrike pull so a long pull never holds them up. Each update is sent once; one the shipper never reports back on fails after 30 minutes so it can be retried. The new status shows in CTEM as soon as CrowdStrike accepts it, and the next pull brings back Falcon's own copy. An alert saved by an early pull (no title, link or detail, older than the 30 days each pull reads) is named for its technique, gets a console link made like the others, and can be updated too. In the timeline, the same detection firing many times on a host is one line with a count.

**Investigate** (cyber and admin): on any alert's page, **Investigate in Splunk** runs read-only searches around it. It shows who and where, the original event in full, and what the person was doing 15 minutes either side, including the pages that led to the flagged address. It checks what ran on the host 30 minutes either side: a shell or script started from the Run dialog (the ClickFix paste) or by a browser, Startup folder writes, Run key changes and scripts saved to Downloads. It ends with a verdict and what to do. No AI is involved. It searches only the indexes the Splunk integration's SPL Query names, so name your proxy, firewall and endpoint (EDR event) indexes there. Each run is audited, and the answer is encrypted and kept 30 days. **Close** closes that alert only: in CrowdStrike for CrowdStrike alerts, in CTEM for every other tool (which is never changed); Reopen undoes it. **Accept as expected** hides every future match, so it is folded under a warning. Accepting a detection on more than one host needs an admin, a critical detection is accepted only for one host and one process, file or hash (an entry that isn't that narrow never hides a critical alert), and a high or critical one for at most 30 days, extensions included.

**Cyber Threats triage** (cyber and admin): the page opens on **Needs attention**, open alerts from the last 14 days ranked by severity, other tools alerting on the same host that day, the same detection spreading across hosts and internet-facing hosts. **All alerts** and **Suppressed** are a switch away. Repeats of one detection on one host and day are one row with a count; clicking it asks whether to see them all. Tick rows to **Close** them (CrowdStrike alerts in CrowdStrike, the rest in CTEM, audited) or **Suppress** them for the whole team (audited, with an optional reason; **Unsuppress** in the Suppressed view). A Threat Curated Rule of kind `triage` gives one tool's exact detection pattern a verdict and reason for free, such as `{"source":"guardicore","pattern":"Connection from a known malware address <ip> to <host>","internet_facing":true,"verdict":"benign","reason":"Internet scanning of a public host"}`. With **Alert triage** turned on in Admin > AI Usage, the AI judges the top unsettled rows every 15 minutes, each pattern once, from names and MITRE data only, and turns sure, generic verdicts into triage rules that start off for review. An AI benign verdict never hides a critical or high alert; only an enabled rule does.

**Splunk alert feed**: CTEM raises a small set of high-fidelity alerts (KEV on internet-facing assets, high/critical EDR alerts, unauthorized software, control checks that start failing, threat intel matches, remote response sessions), each once with a stable `key`, as `sourcetype=ctem:alert`. Deliver them directly to a reachable HEC (the Splunk integration's "HEC URL for CTEM alerts") or through the shipper's Splunk source (local HEC and/or a Universal Forwarder file), or both.

**Threat hunting telemetry**: with Falcon Data Replicator on the shipper's CrowdStrike source, Threat Hunt > Telemetry stacks every distinct process, DNS lookup, connection and logon per day by host count (rare first), matched against Falcon Intel indicators, alongside the real-time Falcon event stream. Raw data stays in your S3; CTEM keeps 30 days of stacks.

**Okta.** Give the API token to a Read-Only Administrator. People are matched by their full UPN only (a bare-name match counts only for a directory user with no UPN), and a directory user two Okta accounts claim is left alone. Okta names a computer by its own hostname, which its user can change, so only workstations are matched, and a name two live computers with different serial numbers both claim is left unapplied and raised as a finding. An asset's **Identity** tab (admins and cyber) shows the people on it with their MFA phone, directory phones and factors, and the computer as Okta Verify saw it. CTEM leaves half of each Okta rate-limit bucket for the org. A person's **manager** comes from the directory: AD names the manager by DN (through Okta's profile), and CTEM shows the person with that DN (first and last name, email, title, department). It's on Discovered Users and, for an asset's detected user, a Manager link on the asset's Details that opens it (admins and cyber). Okta ThreatInsight logs one event per request it blocks, so repeats from the same source IP with the same reason (within 24 hours of each other) are one ITDR alert with a count; every ITDR alert opens in full on Identity Risk (source IP, country, Okta's verdict and reason, network owner, how often it repeated).

**Zscaler tab** (assets with a Zscaler Client Connector, which also show **ZC** in Sources): the agent's registration, version, last check-in and each service's health and last connection. **Fetch live** reads ZDX for the last two hours, for troubleshooting a user's network trouble: each app's ZDX score (worst first); click an app for its page fetch, first byte, DNS and availability and its network path leg by leg (this machine, network egress, Zscaler service edge, the app) with latency, loss and each hop; device health (CPU, memory, disk, battery, each adapter's throughput); network adapters with their address, gateway and DNS servers; and recent events. Each live read shows a progress bar with the seconds so far, and an app's results scroll into view with the app marked. Anyone who can see the asset can use it. Admins and cyber also see the Zscaler user and can **Load agent details**: policy, expected version and upgrade state, anti-tampering, device trust, and when and why each service was turned off. Live reads are cached (ZDX five minutes, agent details six hours) and capped per hour so they stay inside Zscaler's API limits; the agent's disable and uninstall one-time passwords that Zscaler returns with its details are never kept or shown.

**Software by person and export**: on the Software page, the User box takes a UPN (`jane.doe@acme.example`), a username (`jdoe`) or `DOMAIN\jdoe` and shows only the software on that person's machines: where an EDR saw them sign in, the directory user seen signing in, the machines assigned to them, and those the identity provider saw them on. A name that belongs to a directory user also finds the machines they used under their other names. It matches whole names only, never part of one, and never shows more than the viewer's own assets. **Download CSV**, above a title's asset list, exports every asset with that title (the selected version and person, if any), not only the first 200 shown: host, user, last logged-in user, assigned person, versions, sources, OS, type, last reported and status on that asset. Cells that could run as a spreadsheet formula are written as text.

**Approving software on an asset** (admins and cyber): on its Software tab, select titles (or all of them) and choose **Approve only here** (an exception on this asset, with a reason and optional end date) or **Approve everywhere** (the titles' own status).

**CrowdStrike Spotlight on or off**: Spotlight vulnerabilities come through the shipper's CrowdStrike source. Its **Pull Spotlight vulnerabilities** checkbox is on the shipper (Settings > Shippers, with the other Falcon products, now checkboxes too) and on the CrowdStrike integration's card; both are the same setting. The shipper stops asking Falcon at its next check-in, and CTEM ignores any Spotlight data still on its way, so a full pass never closes findings while it's off. Existing Spotlight findings stay as they are. Changing it is audited.

**Self-healing.** Background work fixes passing problems itself. A sync that fails for a reason that should pass (a database deadlock or lock timeout, a dropped connection, the vendor timing out, rate-limiting or answering 5xx) runs again on its own after 5, then 15, then 45 minutes, and its card says when ("Retrying automatically at 14:20 UTC, attempt 2 of 3"); after three, the next scheduled sync takes over. A failure a person has to fix (401 or 403, bad credentials, a missing scope or setting) is not retried in a loop: the card says what's wrong. Daily jobs (the full rescore at 05:00 UTC, threat intel at 01:30, database upkeep at 02:15, the finding history roll-up) that didn't run at their time, because the scheduler was paused or restarting, run as soon as it's noticed, within 5 minutes. A sync a restart cut off is closed and its lock freed when the worker comes back. Writes that touch many assets take their row locks in a consistent order, so two jobs rarely deadlock in the first place.

**AI Inventory** (cyber and admin) puts every kind of AI in one place, each marked sanctioned, unsanctioned or not reviewed: **AI agents** people built (from Grip: custom Copilot agents and the like) with their owner (the directory person, by name and email, when one matches; otherwise the masked address the source gave), whether they're shared or reach the internet, and the concerns that spread their risk (shared, internet-connected, no owner, marked unsanctioned); **AI apps** people use (shadow AI from Grip and FairTPRM) with their users; **AI browser extensions**; **installed AI software** on assets (the software inventory, matched by name); and **running AI agents** seen on endpoints (Tanium's running processes, when that pull is on), with the machines each runs on ("and N more" lists them all). A person's identity page lists the agents they own, and an asset's **AI Agents** tab (cyber and admin, shown only when there are any) lists the agents owned by the people who use that computer (assigned, detected or signing in). Two control checks cover it: `ctem_ai_agents` and `ctem_unauthorized_ai_software`. Grip doesn't report what an agent can access (its scopes), so agents are judged by who can reach them.

**Pause syncing** (admins, at the top of Integrations) stops all integration syncing for 30 minutes, 1 hour, 4 hours or until resumed: no scheduled sync starts, Sync Now and syncs already queued are skipped, and on-prem shippers are told to send again on their next run (they keep their data). Syncs already running finish and scoring carries on, so the worker can drain for maintenance. A banner says who paused it and when it resumes; a timed pause ends on its own, and pausing and resuming are audited.

**Truncate** (admins, on each integration card) removes the data that integration's source reported, so the next sync starts clean: its findings, software installs, cached alerts, tag links and sync history, and the assets no other source reports (assets other sources also report are kept, minus this source's data). Software review decisions, tags and their access rules, and vulnerabilities with an exception are kept. Data is tagged by source, not by integration, so two integrations of the same vendor (say, InsightVM cloud and an InsightVM console) share it, and the warning names the other one. It runs in the background behind a warning that lists what goes, needs the integration's name typed to confirm, pauses that source's syncs and shipper uploads while it runs, rescores afterwards, and is audited. It can't start while a sync of that source is running (the dialog says so), and a truncate refused or failed in the background says so on the card. Cards also show the last sync's warnings, such as a shipper skipping software it can't read. A sync cut off by a worker restart is closed as "Interrupted by a restart" when the worker comes back, and its integration syncs again on schedule.

**Firewall tab** (asset page, admins and cyber): every firewall layer on the host in one list: the EDR's host firewall (tagged by tool, CS for CrowdStrike), the cloud firewall (Cloud: security groups, NSGs, security lists, with the drop they apply to everything else) and segmentation (GC for Guardicore: inbound rules aimed at the host or at anyone, outbound rules naming it as the source, labels shown by name). A rule two layers share is one row with both tags, never two rows. Each layer shows whether it's enforced and when it was last reported; filter by layer, direction and disabled rules. Host firewall rules keep their evaluation number. Segmentation lists up to 200 rules per direction and counts the rest.

**Segmentation in risk scores** (Guardicore): each sync reads the segmentation rules with GETs only and keeps, per device, the rules that cover it. A flaw on a listening service is discounted 40% only when every port it listens on is blocked from any source by an enabled, published (unchanged since the last publish), unscheduled block rule aimed at the device itself, no allow in an override section could reach any of those ports (a plain allow loses to a block), and the device's agent is in Enforcing mode, online, with no alert that enforcement is paused, offline or partial. The reason names the rule. Anything the connector can't read fails closed: a block from some sources only, for one program, with ports, protocols or targets it can't parse, or aimed at a label group it can't resolve gives no discount, and an allow it can't fully place counts as reaching every device. A device that two Guardicore assets map to gets no discount, and rules not reported for a week stop counting. If the account can't read the rules, the card says so and the last rules age out.

**Pull options** (InsightVM and Tanium cards): Pull vulnerabilities, Pull software inventory and, on Tanium, Pull disk encryption choose which tool brings what, so the same data isn't pulled twice. On Tanium, **Pull running processes** (off by default; it needs read access to Tanium's Running Processes sensor) finds AI agents running on endpoints: local model servers, coding and desktop agents, MCP servers. Only processes named like an AI agent are kept, and if Tanium refuses the sensor the rest of the sync goes on with a warning on the card. When both InsightVM and Tanium report a CVE on a machine it is one finding, InsightVM's, reading "Found by Rapid7 InsightVM + Tanium", whose Proof shows both tools' evidence (Tanium's is the file and version it found against the vulnerable range; the person's profile folder is masked); its age starts at the earlier first-found date and it counts once. If InsightVM closes it while Tanium still reports it, Tanium's opens. If Tanium stops reporting it after InsightVM last looked, and Tanium knew every CVE that InsightVM check covers, InsightVM's closes with "Tanium saw it fixed on <date>" and InsightVM reopens it if its next check still finds it. A machine Tanium has no results for is never treated as fixed. A CVE that InsightVM has its own check for (one about that CVE alone, not a bundle) is one vulnerability, InsightVM's, on the Vulnerabilities page, listing every affected machine whichever tool found it. Installed software is one title per product whichever tool reports it: titles are keyed by their normalized name (which leads with the vendor), so "SolarWinds Worldwide, LLC" and "SolarWinds" are one product, and a name sent without a vendor (Tanium) joins the title that is that name led by its vendor ("PuTTY" and "Simon Tatham PuTTY"). Linux packages are titled "Linux <package>" from every tool (Tanium's Linux endpoints included), so they never merge with a Windows product of the same name, and a name sent without a vendor never joins one. A package a tool reports under its distribution's name ("Ubuntu", "Red Hat"), with Debian's architecture suffix (`libc6:amd64`) or with its version in the name is the same "Linux <package>" title, and a distribution that names itself as the vendor marks the package as its own. A Linux distribution's own packages are system components, hidden from the third-party view like Windows' own: they are known by the distribution's release tag in the version (`1.40.16-15.el8_10`, `2.4.0-1.amzn2023`, `5.1-6ubuntu1`, `3.0.11-1~deb12u2`, `17.31.15-150400.3.49.1` on SUSE). A vendor's package built for a distribution (`falcon-sensor-6.12.0.el7`, `mysql-community`, Oracle `jdk`) stays third-party, and so does a package with no release tag (a vendor's own agent or client tools, Chrome). Debian and Ubuntu packages taken unchanged from Debian carry no tag, so on those hosts some OS packages can still show as third-party.

**Device location** (admins, cyber and inventory: permission `devices.location`): with the Tanium card's **Pull device location** on (off by default; turn it on only where your policy allows the Windows location service, and give the API token read access to the GPS Location sensor), each sync keeps the device's latest reported position when the location service is ready and allowed, never for a virtual machine, rounded to about 100 m and encrypted; an older position stays until a newer one comes. The asset info grid shows **Location** (the office or city open-ctem placed the device in) and, for those roles, a globe that opens a map of the position with the nearest town and state, how far it is from the nearest office and when it was read. The map, the towns and the offices all come from the server: map outlines from Natural Earth (public domain), towns from GeoNames (CC BY 4.0, places of 5,000 people or more in the US and Canada), and each office's point is the middle of the positions of its desktops already placed there (at least three within 25 km), learned hourly. No map service or geocoder is asked, so no outside party learns where a device is. A device with no position shows its last public address from the EDR, marked low confidence. Every look at a position is audited (`device.location_view`), and the position is never in the device list, exports or hunts.

**Tanium tab** (asset page): the last patch installed, by what (Windows Update, Tanium, ...), how many in 90 days, the last successful patch scan, a pending reboot, BitLocker, hardware and, for admins and cyber, the primary and last signed-in users. The asset's info grid shows Last patch installed, marked Not patching past 30 days, and Posture lists computers with no patch in 30 days, no successful patch scan in 7, or (with Pull disk encryption) no disk encryption.

**Claude on Amazon Bedrock:** add a *Claude on Amazon Bedrock* integration, pick the AWS region and model (Bedrock IDs such as `anthropic.claude-sonnet-5-5`), and sign in with an IAM access key, a Bedrock API key, or the server's own AWS credentials (instance role). The endpoint is always `bedrock-mantle.<region>.api.aws`, so there is no URL to enter. Give the IAM principal only permission to invoke the chosen Claude models. **Test** sends a tiny real message. When more than one AI integration is enabled, the oldest one is used, so disable the Anthropic one to switch every AI feature (hunt, rule drafts, threat analysis) to Bedrock. Usage is metered like any other provider; enter your Bedrock prices under Admin > AI Usage, or CTEM estimates with Anthropic list prices.

### Rapid7 endpoints

One Insight Platform API key (an organization or user key) can cover several Rapid7 products. Pick the region your org lives in; the connectors only talk to `https://<region>.api.insight.rapid7.com` for `us`, `us2`, `us3`, `eu`, `ca`, `au`, or `ap`.

| Product | Base URL | Auth |
|---|---|---|
| InsightAppSec | `https://<region>.api.insight.rapid7.com/ias/v1` | `X-Api-Key` |
| InsightVM (cloud) | `https://<region>.api.insight.rapid7.com/vm/v4/integration` | `X-Api-Key` |
| InsightVM (on-prem console) | `https://<console-host>:3780/api/3` | Basic (console user) |
| InsightCloudSec (CSPM) | Your tenant host, e.g. `https://us1.cloudsec.insight.rapid7.com` (Command Platform tenants; older standalone installs use their own URL). `/v2` is added for you | `Api-Key` (a Cloud Security key: Command Platform > Administration > Cloud Security > Profile, or an API-only user; Insight Platform keys are not accepted, and a bad key gets a 302 to the Rapid7 logout page). Read-only: it only sends GET requests |

Quick key check: `GET https://<region>.api.insight.rapid7.com/validate` returns 200 for any valid key, in any region, so use a product call (e.g. `GET /ias/v1/apps?size=1`) to confirm the region and product access. Syncs pull every record by default. InsightVM's first sync is a full import; after that each sync asks only for assets scanned since the last successful sync and only their new and remediated findings, with a full refresh every **Full sync every (days)** (default 7; `full_sync_days`). **Full sync at** and **Full sync time zone** on the InsightVM card pin the full refresh to the first sync on or after that local hour once it's due (for example 1 day at 3:00 am America/New_York, which follows daylight saving); left at Any time, it runs at whichever sync comes first once the days have passed. A full refresh also closes any open finding Rapid7 no longer lists on its host, since Rapid7 can drop a finding without reporting it remediated. Set `full_sync: true` on the integration to force one. InsightVM streams assets 250 at a time, so a large tenant (10k+ assets, millions of findings) never sits in memory at once; the first full sync of a big tenant can take a while. "Max Assets / Findings / Insights per Sync" are optional limits (blank = all). The Command Platform key needs InsightVM access for the InsightVM connector; a 401 "does not have permission" means the key lacks that product.

---

## On-prem shippers (internal LDAP, Rapid7 console, CrowdStrike, Splunk)

Each source runs side by side in its own systemd instance (`open-ctem-collector-source@ldap`, `@rapid7_console`, `@crowdstrike`, `@splunk`), so a long console pass never delays the EDR. `sudo open-ctem-collector logs` and `status` cover them all.

When CTEM is hosted outside your network it can't reach your domain controllers, Rapid7 Security Console, or Splunk search head. A **shipper** is a small agent on one internal box that reads those sources locally and pushes the data to CTEM's REST API over outbound HTTPS. Nothing inside your network has to accept a connection from CTEM.

**Setting one up**

1. In CTEM go to **Settings > Integrations > Shippers > + New shipper**. Pick the sources (LDAP / AD, Rapid7 InsightVM console, CrowdStrike Falcon, Splunk), enter hosts, users, SPL, and the schedule. No passwords yet.
2. Click **Download installer**. The script holds a one-time enrollment code (24 hours, optionally limited to source CIDRs) and no secrets.
3. Copy it to the internal box and run `sudo bash open-ctem-shipper-NAME.sh`. It asks:
   - **Local script mode** (Python venv + systemd + cron; the box key is sealed with `systemd-creds`, TPM-backed when available) or **self-contained Docker** (read-only, cap-dropped container that restarts on its own). Docker is optional.
   - Whether each source's TLS certificate matches (self-signed consoles get their fingerprint pinned), and to approve each destination.
   - Optionally the source passwords, which it tests and then seals.
4. Set or rotate passwords any time under **Shippers > Rotate**.

A **generic installer** (no code inside) is also available: the box signs in once with an admin account (+ MFA code), and you pick the sources in the wizard. The admin password is used for that one request and never stored.

**How credentials stay safe**

- The box generates an RSA-3072 key pair at install. The private key never leaves the box. CTEM only stores the public key and a hash of the box's push token, which is pinned to the box's source IP.
- Passwords are sealed **in your browser** (WebCrypto, RSA-OAEP-256 + AES-256-GCM, bound to the shipper, source, and field) before they're sent. CTEM stores the envelope, wrapped again with its own key, and can't decrypt it. A database dump or a read-only compromise of CTEM exposes no internal credentials. The shipper unseals in memory only.
- Destinations (host, port, TLS mode, certificate pin, Splunk SPL, Falcon cloud) only take effect after `open-ctem-collector approve` on the box, so even a compromised CTEM can't point a shipper at an attacker's server to harvest a password. The GUI shows "waiting for approve on the box" until then.
- Compare the key fingerprint the installer prints with the one CTEM shows before typing passwords.
- Every batch is staged to a private spool (mode 0600) on the box and deleted as soon as CTEM confirms it. Unsent batches retry on the next run, and anything older than 7 days is purged.

**Day two** (on the box): `open-ctem-collector approve | secrets [--all] | set-url URL | run-now | test | test-ctem | status | logs`. **Network discovery** (shipper 1.7.0): ping and common ports on addresses nothing manages and their /24s, on a cron schedule, internal space only minus box-approved exclusions; `open-ctem-collector probe --dry-run` shows what it would touch. Every command and the installer print the agent version first (`open-ctem-collector --version` too). If CTEM's hostname changes, `open-ctem-collector set-url https://new-host` moves the shipper without re-enrolling: it only switches when the new address answers as open-ctem over verified HTTPS, accepts this shipper's token and returns its own profile, and keeps the box key, approvals and sealed passwords (`--ca-file` for a private CA). To pick up new shipper code, download a fresh installer and run it on the box: when a shipper is already installed it upgrades in place (`--upgrade` does the same explicitly), replacing the code only and keeping the box key, sealed passwords, approved destinations and every source setting, so nothing is re-entered. `--reinstall` forces a fresh enrollment. The shipper checks in every 5 minutes. Each source has its own **Run every** setting (5 minutes to a day; blank follows the shipper's default), so LDAP can run every 30 minutes, Rapid7 every 5 hours and Splunk every 5 minutes. Schedule changes apply at the next check-in and don't need approval on the box. `sudo bash open-ctem-shipper-NAME.sh --uninstall` removes it (revoke it in CTEM too).

**Troubleshooting:** `open-ctem-collector logs` showing `203/EXEC Permission denied` means the venv isn't readable by the service user (installs before this fix); re-run the installer. If LDAP syncs succeed with 0 records, run `open-ctem-collector test`, which now says when the bind works but no users are visible to that account. Shippers keep each request under 768 KB, so a load balancer with nginx's default 1 MB body limit is fine. A slow Rapid7 console gets smaller pages automatically (200 down to 25 rows) instead of a timed-out run.

**Rapid7 console source** (GET requests only). Each run reads the console's host list and sends CTEM the hosts whose name, address, OS or tags changed (every host once a day). **Software every (hours)** reads every host's software, whole; in between, each run re-reads software only for hosts scanned since the last pass, and CTEM drops uninstalled software on just those hosts. **Vuln catalog every (hours)** reads the console's whole vulnerability catalog (the checks: titles, CVEs, CVSS, severity, not which host has what); in between, each run reads only the newest additions, and if the console ignores the date order it says so on the card and waits for the whole read. **Findings, hosts scanned since the last pass, every (hours; 0 = off)** (shipper 1.9.0) reads the current findings of hosts the console scanned since the last pass (1 suits most), and **Findings, all hosts, every (hours)** reads every host's (24 by default), so CTEM sees a fix or a new finding soon after the console's scan instead of after the cloud catches up. CTEM opens what a host's list has and closes what it no longer has ("The Rapid7 console no longer lists it on this host"), counting only checks at the integration's minimum severity. With both the cloud and the console feeding the same findings, the newest scan wins: a finding only opens or closes on a scan at least as new as the one that last set it, so the cloud, a few hours behind, never flips back what the console's newer scan settled.

**Notes:** Set `PUBLIC_URL=https://ctem.acme.example` so installers carry the right default address. A shipper-fed Splunk supplies notable events and the index catalog, but Hunt can't run live SPL through it (it's push-only). The CrowdStrike API client needs *Hosts: Read* and *Alerts: Read*; add *Firewall management: Read* and *Device control policies: Read* for the inventory's firewall and USB-blocking columns (they reflect the Falcon policies applied to each host). The shipper also pulls each host's login history (same *Hosts: Read* scope), so a kiosk or password-reset account signing in last (`kioskUser0`, a password-reset service account) no longer hides who uses the machine: CTEM picks the newest sign-in that matches a directory user, and the device page lists the recent sign-ins. If a column stays blank, the shipper's log on the box says which scope is missing. With shipper 1.0.6 or later (or CTEM's direct CrowdStrike connector, which now uses the Alerts API too), each alert in Cyber Threats carries its full detail, so you don't need the Falcon console: a plain-English summary of what happened, what Falcon did (killed, quarantined, blocked, contained), a timeline (process starts, files, network connections, DNS lookups, the detection, other alerts on the host, the last status change), the process tree with command lines, users and hashes, indicators, quarantined files, network and DNS activity, and CTEM's own view of the host (risk, open and KEV findings, assigned user). The detail is encrypted at rest, shown only to admin and cyber, and is not sent to the AI provider (the alert's optional AI read gets names and MITRE data only: no command lines, users, paths, addresses, domains or hashes). Each alert also has an interactive attack path and a story of the alerts tied to it by host, user or process tree. Shipper 1.0.7 (and the direct connector) also pull hosts that are **hidden** in the Falcon console, which the normal host search leaves out, with the same *Hosts: Read* scope: a hidden host still shows as having CrowdStrike, keeps its containment state, and gets a *Hidden* chip and an inventory filter. A hidden copy left behind by a reimage doesn't overwrite the live host with the same name, and *EDR last seen* is now Falcon's own last contact time rather than the time of the pull.

---

## Dashboards you build

*Dashboards* lets anyone build dashboards from a catalog of ready-made widgets: single numbers, charts (line, area, bars, donut) and tables, drawn with ECharts on a drag-and-resize grid (GridStack.js). The catalog covers vulnerabilities (counts, trends, aging, mean time to remediate, top lists, by source or device type, with severity, KEV, source and device-type options), devices and EDR (counts by status such as contained or hidden in Falcon, EDR coverage, by type, grade and inventory status, riskiest devices), exceptions, GRC (control check results, compliance by framework from the latest FairTPRM assessment) and Cyber Threats (alerts over time, by severity, status, MITRE tactic and host). Security tool coverage widgets show, for each tool, the online devices that should have it and how many it reports on, has installed but silent, or is missing from, plus offline devices and devices no tool reports on, split by directory join (see below). Directory widgets count stale AD computer and user objects at any age (for example 21, 30 and 90 days), list the stalest computers, count and list AD user accounts created in the last N days (newest first, optionally leaving out OUs, so an account nobody expected stands out), and chart the trend from hourly snapshots; a stale-computer card opens the device list filtered to exactly those objects.

- **Each viewer sees their own numbers.** Widgets store a metric id and allow-listed options, never a query, and are computed for whoever is looking: an IT user sees only their devices, cyber the whole fleet. Threat widgets are for admin and cyber; GRC widgets for people with GRC access.
- **Sharing:** private, shared with chosen roles (any role whose members can use dashboards, custom roles included), or with everyone. Only the owner and admins change a dashboard; others can view, star or copy it. Admins have an *All dashboards* view.
- **Favorites:** star a dashboard to keep it in the menu's Favorites section and the Favorites tab.
- **Building:** in edit mode, drag stock widgets (about 50, grouped by topic) or any catalog metric from the library onto the grid, then move, resize and duplicate them. Switch a widget's chart type (number, gauge, line, area, bars, stacked bars, columns, donut, pie, table, scatter, bubble), color and transparency right on the widget.
- **Starter dashboards:** Risk overview, Remediation progress, Environment trends, Asset coverage, Endpoint agent coverage, Asset inventory and Vulnerability trends.
- **Security tool coverage:** each tool is judged by its own last report within 7, 14 or 30 days: an EDR by its last contact, a web proxy agent (Zscaler) by its check-in, a log platform (Splunk) by its newest event, and the rest (Tanium, a scanner, Guardicore) by when their sync last reported the device, using the tool's own time where it gives one. Devices count when they can run an agent. Segmentation counts workstations and servers, a web proxy agent counts workstations, and log forwarding counts servers that an EDR, a scanner or an endpoint agent already sees. A device is online when any tool, the directory or the network probe saw it in the window. Per-tool report times start with this release, so a tool shows as not reporting until its first sync after the upgrade.
- **Themes:** Default, Ocean glass, Sunset, Forest, Violet glass, Slate outline and Neon glass. They work in light and dark mode, and severity colors keep their meaning.
- **Filters:** any device-based widget can count only devices matching conditions on tags, tag-mapping roles (Executive owner, Application...), sources, device type, OS family, criticality or grade (all or any), or only the devices the viewer has access to. Every widget already shows each viewer only what they may see.
- **CSV export:** tables and charts download their data as formula-safe CSV.
- **AI follow-ups:** keep refining a dashboard in the "Ask the AI" box while editing; when a request is unclear, the AI asks a short question with suggested answers instead of guessing.
- **Draft and publish:** new dashboards are private drafts. Edits to a published dashboard stay a draft until you publish, so viewers never see half-finished changes.
- **Rename:** *Rename* changes a dashboard's name and description without touching its widgets or sharing.
- **Several sources at once:** vulnerability widgets take a list of sources (tick a few; none ticked means all).
- **Vulnerabilities by calendar quarter:** a card for Q1 to Q4 of this year (or this quarter) showing findings open at its end, found, fixed, or mean days to remediate, against the quarter before; split by workstations or servers with a widget filter.
- **Mean days to remediate as a number:** show it as a chart by month, or choose *Number* for the fixes in the last 30, 90, 180 or 365 days, with the change from the period before.
- **Style:** each widget can pick a color (blue, green, red, orange, yellow, purple, teal or gray) and a transparency; number cards can set amber and red thresholds.
- **AI help** (with an AI integration): describe a widget and it opens in the editor to check; describe a dashboard and it drafts one to edit (up to 24 widgets, keeping any rows you lay out, such as one card per quarter), reusing a widget with different options where that fits; *Edit with AI* changes an existing dashboard on request ("make the trend blue", "add a 14-day card") and shows the result in edit mode, saved only when you click Save; *Explain* summarizes what a dashboard shows. The AI only picks from your own catalog, and Explain sends numbers only, never hostnames or people.
- Widget results are cached for 15 minutes per viewer scope; dashboards refresh every 5 minutes while open.

## Vulnerability dashboard

*Vuln Dashboard* (admin, cyber, read-only) shows the whole fleet: headline tiles (open, critical, high, KEV, exploit available, critical/high past SLA, devices affected, new and fixed in the last week, exceptions), open findings over time by severity with a KEV line (zoomable), new versus fixed per day, the age of open findings against the SLA, mean days to remediate by month, open findings by device type, and the most widespread vulnerabilities (one line per CVE, each device counted once however many scanners report it) and riskiest devices. Filter by range, source and device type; tiles, slices and rows click through to the matching list. The **Code** tab adds a second row of filters, organization, application and code repository (an organization or application narrows the repository list), and labels everything in repositories; the main dashboard's Code tab has organization and repository filters too. Trends are rebuilt from each finding's first-detected and fixed dates, so there is history from day one; findings fixed before CTEM started tracking aren't in the data, so the chart marks where fix tracking began. The unfiltered view is rebuilt every 15 minutes in the background. Every view is built once and kept: a visit answers at once from the last build, and a build older than 30 minutes or than the latest sync is redone in the background. A view nobody has opened before is built once however many people open it at the same moment (the page says it is being built and opens it when ready), so a busy morning never runs the same heavy query once per person.

Charts use [Apache ECharts](https://echarts.apache.org/) 6.1.0 (Apache-2.0) and the dashboard grid [GridStack.js](https://gridstackjs.com/) 14.1.1 (MIT), served from CTEM itself (`api/web/static/vendor/`, with licenses and checksums), never from a CDN. Read-only, IT and other scoped viewers see the Vuln Dashboard for their own devices only; the views of anyone who opened it in the last week are rebuilt in the background too, so their first click doesn't wait for a build. While a view loads, the page says so.

**SLA Report** (`/vulns/sla`) reports SLA breaches for a date range with the same tabs and filters: findings whose SLA due date (or, by choice, first-found or fixed date) falls in the range, each met, fixed late, still open past due or not due yet, with % met, breaches over time by severity, by source and by asset, and the breached findings worst first, exportable in full as CSV. Ranges are presets (this or last month or quarter, last 30 or 90 days, year to date, last calendar year) or any dates up to three years; the address keeps the filters for bookmarking and sharing. **Download PDF** gives the same report as a branded PDF: a summary built from the counts, the charts and tables, and the 200 worst breaches. Filter by executive or technical owner and by device type, where virtual desktops are their own type: the devices with a tag mapped to the **Virtual desktop** role in Admin > Tag mapping (a marker role that leaves the tag's application or location as it was). Owners spelled two ways (an email address in one source, a name in another) become one with **Friendly names** in Admin > Tag mapping, which suggests the matches. The common views (preset ranges on Infrastructure and All) are built ahead every 15 minutes and shared by every app process, so they open at once. Sources, device types and owners each take several values at once.

**PowerPoint decks from templates** (SLA Report > **PowerPoint**, for admins and the Cyber role): pick a report template and get a .pptx for the report's dates and filters, built in the background with progress, for a monthly, quarterly or yearly review that looks the same every time and can be made again for any past period. Admins design templates at **SLA Report > Templates** (`/vulns/sla/templates`), as many as needed: upload your company's PowerPoint (or start from the built-in design) and mark its slides as the first page, content designs and the final page. Text in any slide may hold variables such as `{{period}}`, `{{data_collected}}` or `{{company}}`, filled in with the slide's own fonts and colors; a `{{#cves}}`...`{{/cves}}` section repeats per CVE (newly known-exploited and most exposed, or ones you name) with initial and current exposure and how much was fixed within SLA. Each chart in a content design is a slot that keeps its look, 3D included, with live data put in; a text box holding only `{{chart}}` is drawn anew. A template can also fix which vulnerabilities its decks count (Infrastructure, say) instead of following the report's tab. To move or resize anything, use **Edit in PowerPoint**: download the design, change it in PowerPoint and upload it back; the slides keep their settings. The designer (with a full-screen mode) draws every slide as it will look, with live numbers for a sample range: click a title to rename it, click a chart to choose what it shows, add, copy, hide and reorder slides. A chart is an SLA chart (new, open, not due yet, due, open past due, breached, fixed, met, fixed late, MTTR or risk exceptions, or a pentest's results: attack impacts NodeZero proved, those still open, and pentests run; over time or by group such as owner, severity, source, device type, OS family or vulnerability; the last N months, quarters or years; any device filter from the dashboards, or only one tool's findings) or any dashboard chart. Uploads are checked: no macros, embedded objects or external links other than web and mail hyperlinks, size and zip limits.

## Priority Calculator

**Tools > Priority Calculator** (`/tools/priority-calculator`, admins and the Cyber role) rates one vulnerability on one asset as **Act** (remediate within 3 days), **Out-of-Cycle** (14 days), **Scheduled** (30 days) or **Track** (review every 90 days). Those are the defaults: admins can change the days for each outcome (How it works > Change days; the `tools.targets` permission), and the result, targets, risk matrix and PDF use them. The matrix that picks the outcome never changes, and each change is audited. Exploitation (active, proof of concept or none), asset exposure (external or internal) and asset criticality (high, medium or low) give the starting priority from the Priority Matrix. Automatable Yes with Total technical impact raises it one level, and Automatable No with Partial impact lowers it one level, within limits: Act needs active exploitation on an external asset, a proof of concept tops out at Out-of-Cycle and no known exploit at Scheduled, a starting Act is never lowered, and active exploitation never drops below Scheduled. Each result shows its steps. A switch says what is being assessed, with the Vulnerabilities page's picks for that type (Infrastructure asset type; Code category, organization, application and repository; Web apps site; Cloud resource type). The **Risk matrix** tab shows every combination as a heat map. **Matching vulnerabilities** under the result lists the open vulnerabilities where one asset meets every pick (Active: KEV, threat intelligence or your pentest's proof; exposure: the asset's internet exposure; criticality: the scanner's business criticality), most affected assets first, with a CSV export; on Infrastructure an asset with no criticality is counted as not assessable, never guessed. **Code, Web apps and Cloud** take their inputs from evidence the syncs already store, worked out on the worker after each sync and daily: the same CVE marked KEV or exploited on another source counts here, a credential the code review tool verified as live and an attack the web scanner carried out (proof plus the value it sent) are a proof of concept, and Cloud configuration checks have no exploit evidence, so Cloud never rises above None. Likelihood ratings, AI validation and EPSS never count as exploitation; a tool that says not exploitable is shown next to the result, never applied. Exposure is per finding: code follows its repository (behind a live site), except a package the code is unlikely to call or a development-only dependency (Internal) and a secret (External only in a public repository); web apps follow the site; a cloud resource is External on a public address with an open port or a check saying it is open to the public now, never on a missing-guardrail check. For Code and Web apps the criticality pick reads **Data sensitivity**: High when the repository (or a repository linked to the site) holds regulated or sensitive data, Low for non-production or public-only data. Cloud resources take the level an admin gives their account (Admin > Risk model > Cloud account classification, audited). An asset criticality set by an admin always wins. When none is known the asset is listed with its range, the result at High, Medium and Low: "criticality not needed" when all three agree, otherwise for example "Scheduled to Out-of-Cycle, criticality not set"; the CSV and PDF carry the range and its floor. Automatable and Technical impact also read CVSS 4 vectors for these types. Every pick button shows how many open vulnerabilities would match with the other picks held (the list's own rules and scope; none for people who may not read vulnerabilities), and options with no matches are greyed out but still clickable. Code, Web apps and Cloud count live; Infrastructure counts come from a summary the worker refreshes every 10 minutes and after each sync ("Counts as of" under the picks), except for people who see only some assets, who get live counts. The matching list is always live and is the source of truth. Each count reads "1 of 6,961" (matching, of all its open assets); click it to see the matching assets. The PDF report ends with the same list. Type a CVE in the ID box to fill Exploitation, Automatable and Technical impact from your pentest's proof (exploited by NodeZero means automatable; its attack path's proven impact), CISA's SSVC rating (read daily from CISA's public Vulnrichment repository with the other threat feeds), your own KEV and intelligence data, or the CVSS vector, each labeled with its source; the matching list narrows by the same values. **Copy summary** gives a plain-text record, the link keeps the picks, and **PDF report** gives a branded PDF with an executive summary. The rules live in `api/scoring/priority_matrix.py`; the targets and the criticality wording there are defaults to check against your own policy.

## Vulnerability exceptions and proof

**Proof:** on a vulnerability's affected devices, and on a device's findings, **Proof** shows what the scanner found and where (for example the path of a vulnerable PHP install), the port and the fix. It is fetched live from Rapid7 InsightVM for that one finding when you click, so nothing extra is stored; the scanner's HTML is turned into plain text first. Tanium findings show the evidence Tanium reported with them (what it found against the vulnerable range, and its fix); an InsightVM finding that Tanium also found shows both, each under its tool's name.

**Exceptions** (menu: *Exceptions*): admin and cyber create exceptions, which take effect at once; IT users request them for findings on their own devices, and admin or cyber approve (optionally changing the end date) or reject them with a note. An exception covers one finding, chosen devices, every device (including ones found later), or every device with a tag (including ones tagged later). Each needs a reason and an end date at most a year out; compensating controls are optional. While active, its findings are marked *Excepted* (risk accepted) and don't count toward risk, open counts, SLA, KEV or exposure; when it expires or is revoked they count again. Requesters see their own requests and how each was decided. Every step is in the audit log. For admin and cyber, a red count bubble on the menu, the *Waiting for approval* tab and the Vuln Dashboard's Exceptions tile shows requests waiting for approval. Approved exceptions on GitHub Code Review findings are mirrored to GCR in the background, so nobody waits on GCR's API.

## GRC with FairTPRM (both directions)

**FairTPRM updates CTEM.** The FairTPRM integration mirrors suppliers and the GRC module: frameworks and their compliance, internal controls, the risk register, evidence status and continuous monitors. The GRC page shows them next to CTEM's telemetry and flags **risk drift**: a risk recorded as mitigated whose controls are ineffective, whose CTEM checks are failing, that has no linked controls, or whose review date has passed.

**Shadow SaaS and Shadow AI.** The `ctem_shadow_saas` and `ctem_shadow_ai` checks accept Grip connected to CTEM, or FairTPRM's Shadow SaaS inventory (Grip, HERO or CSV fed) through `GET /api/v2/shadow-saas/apps`; an app reported by both counts once. FairTPRM only counts as a source after that data actually arrives, so an older FairTPRM or a token user who can't view Shadow SaaS shows as "no data", never as a pass. The FairTPRM token's user needs the administrator, cyber_tprm or auditor group.

**Internet-facing exposure from web apps.** `ctem_exposed_criticals` (v2) also counts Rapid7 AppSec web apps. An app is internet-facing when a scanned URL points at a public host: private, loopback and link-local IPs, single-label names, `.local`, `.internal`, `.lan`, `.corp`, `.home.arpa` and any domains listed in the integration's **Internal domains** setting are treated as internal (decided from the URL, no DNS lookups).

**Assessment results and audits.** CTEM also pulls FairTPRM's maturity assessments: overall FairScore (1 to 4) and compliance, answer progress, per-domain scores against FairTPRM's maturity targets, per-framework compliance, and the gaps (non-conforming and partial questions), plus audits with their findings. The GRC page shows the latest completed assessment up top, every assessment and audit below, and each assessment opens to its gap list. Gaps and findings are encrypted at rest; assessor notes, remediation text and report PDFs never leave FairTPRM. This needs FairTPRM with `GET /api/v2/grc/assessments`; an older FairTPRM keeps syncing everything else and the panel says it needs the update.

**Editing risks from CTEM.** Admins and the `grc` role can edit a risk's status, review date and treatment plan on the GRC page (**(edit)** on each row). The change goes straight to FairTPRM through `PUT /api/v2/grc/risks/{id}/review`, which records who made it in CTEM plus the before and after values in FairTPRM's audit log; CTEM audits it too. Likelihood, impact, treatment, category, owner and controls stay editable only in FairTPRM. This needs a FairTPRM token with **read_write** scope and FairTPRM with the review endpoint; if either is missing the page says so and nothing changes.

**CTEM updates FairTPRM.** CTEM answers 27 control checks (29 with a patch agent such as Tanium) that FairTPRM continuous monitors call on their schedule; each run becomes FairTPRM evidence and updates control effectiveness in every framework the control maps to.

| Check | Measures |
|---|---|
| `ctem_edr_coverage` | Active devices with a healthy EDR agent |
| `ctem_host_hardening` | Host firewall on, USB mass storage blocked |
| `ctem_asset_inventory` | Active devices with an owner and criticality; single-source assets |
| `ctem_stale_ad_computers` | AD computers with no logon in 90 days |
| `ctem_kev_remediation` | Open CISA KEV findings past their deadline |
| `ctem_vuln_sla` | Critical/high findings past SLA (optionally reachable only) |
| `ctem_vuln_age` | Open findings older than allowed for Infrastructure, Code and Web apps: each severity's SLA from Change SLAs (or one ceiling), with the age profile |
| `ctem_admin_local_logons` | Workstations and servers where an admin or service account (`adm*`, `svc_*`, `sulocal_*` and similar admin-account patterns by default) signed in interactively, from the EDR's sign-in history; rules can change the patterns and leave out jump servers |
| `ctem_deprovisioning` | Leaver access left behind, from AD/LDAP: disabled accounts still in groups, enabled accounts in a Disabled/Terminated OU, and long-idle enabled accounts (suits controls like "Automated deprovision of account triggers") |
| `ctem_ai_agents` | AI agents people built (Grip) that aren't sanctioned: unsanctioned, or unreviewed and shared, internet-connected or with no owner, fail; other unreviewed agents warn |
| `ctem_unauthorized_ai_software` | Assets running AI software (assistants, chat and agent apps, browser extensions, local model runners, found by name) that isn't approved: marked unauthorized fails, not reviewed yet warns; approved AI and per-asset exceptions don't count |
| `ctem_unauthorized_software` | Assets running software marked Unauthorized in the software inventory (an error, never a pass, until some source reports software) |
| `ctem_exposed_criticals` | Internet-facing devices with critical or KEV findings |
| `ctem_attack_paths` | Open validated attack paths |
| `ctem_reachable_unscanned` | Internal hosts a pentest, cloud inventory or network probe reached that no vulnerability scanner covers |
| `ctem_risk_exceptions` | Expired or permanent risk exceptions |
| `ctem_dormant_accounts` | Enabled people accounts idle 90+ days |
| `ctem_password_policy` | People accounts whose passwords never expire |
| `ctem_privileged_accounts` | AD admin group members: count, idle, disabled leftovers |
| `ctem_itdr_alerts` | Open critical/high ITDR alerts and their age |
| `ctem_shadow_ai` / `ctem_shadow_saas` | Unsanctioned AI / SaaS apps in use |
| `ctem_monitoring_health` | Every telemetry source syncing, every shipper checking in |
| `ctem_stale_tool_records` | Devices still listed in a scanner, EDR or directory that no tool has seen in N days |
| `ctem_orphan_ad_computers` | Directory computer objects with no logon in N days that no scanner or EDR has ever reported |
| `ctem_edr_silent_on_network` | Workstations and servers the scanner saw recently whose EDR agent hasn't checked in for N days |
| `ctem_scan_gap` | Workstations and servers alive in EDR or the directory that the scanner hasn't seen in N days, or ever |
| `ctem_patch_agent_stale` | Workstations whose patch agent checked in within 5 days but installed no patch in 30, while they carry open vulnerabilities a patch, rollup or upgrade fixes (or the agent itself found); no patch history is counted apart, never as stale. Offered only with a patch agent (Tanium) integrated |
| `ctem_patch_agent_coverage` | Workstations online in 5 days (any tool) with no patch agent, or one that stopped checking in. Offered only with a patch agent (Tanium) integrated |

- `GET /api/v1/grc/checks` lists them with default thresholds and suggested control mappings; `GET /api/v1/grc/checks/{type}` runs one (thresholds can be overridden within their bounds).
- A check whose source data is missing or older than its window returns `error`, never `pass`.
- Results sent to FairTPRM carry counts only. The detail behind a check (hosts, CVEs, accounts) comes from `/checks/{type}/report`, signed with Ed25519 (`X-CTEM-Evidence-Signature` over the exact body; public key at `/api/v1/grc/evidence-key`), formula-safe as CSV, and every download is audited.
- In CTEM, click a check on the GRC page to see that detail as a remediation list (`/grc/checks/{type}`, API `/api/v1/grc/checks/{type}/items`): searchable, sortable, paged, with each device linked to its page.
- `/checks/{type}/history?from=&to=` rolls up daily results (up to 400 days) for audit-period evidence; every check runs daily so there are no gaps.
- **Connecting FairTPRM:** GRC page > **FairTPRM access** (admin) creates a read-only, IP-bound token for the `svc-fairtprm-grc` service account. Enter that token and the CTEM URL in FairTPRM's open-ctem integration.

---

## Curated rules

**Admin > Curated Rules** lets an admin change what a control check counts without code. A rule is a JSON document in the `open-ctem/curated-rule@1` standard (schema at `/api/v1/rules/schema`):

```json
{"schema": "open-ctem/curated-rule@1", "name": "EDR coverage: workstations and servers only",
 "check": "ctem_edr_coverage", "scope": {"include": {"device_types": ["workstation", "server"]}}}
```

- **Scope** (device-based checks: EDR coverage, host hardening, asset inventory, stale AD computers, KEV, SLA, internet-facing exposure): `include` and `exclude` take `device_types` (workstation, server, network_device, printer, phone, camera, storage, mainframe, cloud_instance, unknown), `os_contains`, `os_starts_with`, `hostname_patterns` (`*` and `?`), `tags`, `sources`, `criticality`, `internet_facing` and `edr_contained` (true when the EDR has network-isolated the device). Source names take any case and common names (`CrowdStrike`, `InsightVM`, `Defender`). A device must meet every `include` condition, and is left out if it meets any one `exclude` condition; values in one list are alternatives. To leave out only a combination, make `exclude` a list of blocks: a device is left out when it meets every condition of any one block, for example `"exclude": [{"sources_only": ["rapid7_insightvm"], "not_seen_days": 5}]` drops old scan records only the scanner still holds. `sources_only` means reported by those sources and no other; `not_seen_days` means no source has seen the device for that many days. Printers and firewalls are often typed `unknown` by scanners, so exclude them by `os_contains` too (for example `printer`, `ricoh`, `fortigate`).
- **Thresholds**: a rule can move a check's thresholds, only inside the bounds the check already allows. They become the org's defaults; a FairTPRM monitor's explicit parameter still wins. Two enabled rules can't set the same threshold differently.
- **Plain English**: with an AI integration enabled, type the rule ("for EDR coverage only count workstations and servers") and AI drafts the JSON. The draft is validated like anything typed and is never saved until you save it.
- **Preview** shows the check's result now and with the rule, how many devices stay in scope, and examples of what it leaves out.
- **New checks** (`open-ctem/custom-check@1`, "+ New check"): a rule can also create a control check, named `ctem_custom_<id>`, that the GRC page, its remediation list and FairTPRM monitors use like a built-in one. `population` is the devices it looks at and `match` the condition, using the same filters plus `ad_joined`, `ad_stale_days` (no AD logon for N days, or never), `sources_only` (reported by those sources and no other), `seen_within_days` / `not_seen_days` (a scan, EDR heartbeat or AD logon within, or not within, N days), `reported_by` with `reported_within_days` (that tool's own agent checked in within N days), `patch_age_days` (the patch agent's newest installed patch is at least N days old; no history doesn't match), `patchable_findings_min` (at least N open findings a patch, rollup or upgrade fixes) and `inventory_status` (`in_use`, `shipped`, `awaiting_return`, `pending`, `in_stock`, `repair`, `returned`, `retired`, `lost`, `stolen`). `measure: "count"` counts matching devices (fewer is better, `pass_max` / `warn_max`) and lists them; `measure: "percent"` is the share that match (more is better, `pass_at` / `warn_at`) and lists the rest. Optional `controls` become its suggested mappings. Disabling or deleting it removes the check; its history stays.

```json
{"schema": "open-ctem/custom-check@1", "name": "Servers with a vulnerability scan", "id": "scanned_servers",
 "measure": "percent", "population": {"device_types": ["server"]},
 "match": {"sources": ["rapid7_insightvm", "qualys"]}, "thresholds": {"pass_at": 95, "warn_at": 85}}
```

- Rules are filters on an allow-list of fields; nothing in a rule runs as code or SQL, and rules never change stored data. Every result records the rules (name and version) that shaped it, in CTEM and in the evidence FairTPRM keeps. A rule that stops validating (say a check changed) makes its check report an error instead of silently measuring something else. Every change is audited.

## Authentication modes

| Mode | Behavior |
|---|---|
| `oidc_only` | Immediately redirects to the IdP; no local sign-in form |
| `local_only` | Username + password + TOTP only |
| `both` | Login page shows the local form and the SSO button |

### Single sign-on (OIDC)

**Admin > Single sign-on** (admin) walks through it:

1. Pick **Okta**, **Auth0**, **Ping Identity (PingOne)** or **Microsoft 365 (Entra ID)**. CTEM shows that provider's current setup steps with its own redirect URI (`https://<PUBLIC_URL>/auth/callback`) and sign-out URL filled in.
2. Enter what the provider needs (Okta domain and authorization server, Auth0 domain, PingOne region and environment ID, or Entra tenant ID); CTEM builds the issuer.
3. Paste the client ID and secret. The secret is encrypted at rest and never shown again.
4. Choose the **default role** for new people (No Access unless you change it; never admin), the **message** people with No Access see, and SSO-and-local or SSO-only. A server set up by the installer has `AUTH_MODE=local_only` in `.env`, which wins over this choice: remove that line, or set it to `both` (SSO and local) or `oidc_only`, and restart the app. With `both`, password sign-in stays on until SSO is saved and turned on here. `oidc_only` in `.env` never falls back to passwords: until SSO works, nobody can sign in, and `AUTH_MODE=local_only` is the way back in.
5. **Test** checks the provider's live discovery document, issuer, signing keys, PKCE and client-secret support. Save, then sign in from a private window.

Roles are pinned to people in **Admin > Users**; signing in never changes them. Anyone whose only role is **No Access** sees the configured message and gets no session. ID tokens are verified against the provider's signing keys (asymmetric algorithms only) with issuer, audience, expiry and nonce checks, and an SSO sign-in never attaches to an existing local or directory account. An SSO account that enrolled an authenticator in CTEM (**My Profile**) is asked for its code after the identity provider too.

**Break-glass:** environment variables win over the wizard. `AUTH_MODE=local_only` in `.env` brings the local sign-in back if the IdP or the settings break; `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` and `OIDC_REDIRECT_URI` configure SSO without the database; set all four or none (the app refuses to start with only some of them). Remove `AUTH_MODE` from `.env` to let the wizard choose the sign-in mode. `PUBLIC_URL` must be set for SSO.

Signed-out visits to a CTEM page (for example a link in an email) return to that page after password, MFA or SSO sign-in; only same-site paths are honored.

TOTP brute force protection: 5 fails = 5 min lockout, 10 = 30 min, 15+ = hard lock with admin unlock required.

Password brute force protection: 10 failed passwords on one account = 15 min cool-off, plus a per-IP limit on every sign-in endpoint.

A password an admin sets (a new account, or a reset) is a one-time key: the first sign-in replaces it with the person's own before anything else, and it stops working after 72 hours (`INITIAL_PASSWORD_HOURS`). Each account carries a keyed seal over its sign-in state and roles, and each API token one over itself: a role, password hash, authenticator or token written into the database outside CTEM opens nothing. After a manual upgrade to 1.13.2 or later, run `docker compose -f docker/docker-compose.yml --env-file .env exec app python -m api.maintenance.seal_accounts` once (`install.sh --upgrade` and restores do it for you).

The first admin from `.env` is created once, on a new install with no sign-in account; deleting it later keeps it deleted. New installs start with `MFA_REQUIRED=false` so the first admin can sign in; set it to `true` in `.env` for production once that admin has enrolled. With `MFA_REQUIRED=true`, a local user without TOTP is walked through enrollment (QR code + first code) on their next sign-in, right after setting their own password if an admin set it. Users can also enroll or replace their authenticator from **My Profile**; replacing one requires a current code.

---

## Installation and backups

One line, on a fresh **Ubuntu 22.04 or newer** server (amd64 or arm64):

```bash
curl -fsSL https://raw.githubusercontent.com/hackrange/ctem/main/get-ctem.sh | sudo bash
```

It installs everything it needs (git, python3-cryptography, Docker Engine and the compose plugin from Docker's own repository), clones the project to `/data/docker/ctem`, generates every password and key, makes a self-signed TLS certificate, builds and starts the stack, waits for it to answer, and prints the admin username, admin password and backup password. Save those. It refuses any other OS. If ports 80 or 443 are taken it picks free ones instead (see "Behind a reverse proxy on the same server" below).

| Variable | Default | What it does |
|---|---|---|
| `CTEM_DIR` | `/data/docker/ctem` | Where the checkout goes |
| `CTEM_REPO` | `https://github.com/hackrange/ctem.git` | Install from a copy somewhere else |
| `CTEM_BRANCH` | `main` | Branch to install |

**Database sizing** (in `.env`): `DB_SHM_SIZE` (default `2g`) is the database container's shared memory, which Postgres uses for parallel queries; `DB_MAX_CONNECTIONS` (default `300`) covers the app's connection pools with room for many people signed in at once. Both apply when the database container is recreated (`docker compose up -d db`).

Pass a variable through sudo like this: `curl -fsSL .../get-ctem.sh | sudo CTEM_DIR=/srv/ctem bash`.

### Install from a backup

Copy the `.ctembak` file to the new server, then:

```bash
curl -fsSL https://raw.githubusercontent.com/hackrange/ctem/main/get-ctem.sh | sudo bash -s -- --restore /root/ctem-server001-20261123-020000Z.ctembak
```

Same install, then it asks for the backup's password and rebuilds the old server: every user, role, setting, integration, dashboard, rule, finding and audit entry, the branding, the `.env` settings (SSO, email, AI key, encryption keys), the TLS certificate, a local `docker-compose.override.yml`, and uploaded files. The database and Redis get new passwords of their own. When it is done, sign in with the same accounts as before. If something stops it partway (a full disk, say), run the same command again and it picks up where it left off.

### Backups

```bash
sudo bash /data/docker/ctem/install.sh --backup                  # locked with BACKUP_ENCRYPTION_PASSWORD from .env
sudo bash /data/docker/ctem/install.sh --backup --password       # asks you for the password instead
sudo bash /data/docker/ctem/install.sh --backup --out /mnt/nas   # somewhere other than ./backups
```

A backup is one `.ctembak` file holding the database (`pg_dump`), `.env`, the TLS certificate and key, a local compose override, a locally edited `nginx.conf`, and the uploads volume. It is encrypted as it is written (AES-256-GCM in 1 MB chunks, key from the password with scrypt), so no unencrypted copy ever touches the disk, and a wrong password, a changed byte or a cut-short file is refused before anything is restored. Each file inside also carries a SHA-256 that is checked on the way out, and every new backup is opened and checked before it is kept.

**The backup holds the encryption keys and every integration credential, so the password is the only thing protecting them.** Passwords need 16+ characters with at least three kinds of character (or 24+ of anything). The installer generates `BACKUP_ENCRYPTION_PASSWORD` (40 random characters); keep a copy in a password manager, off the server, or losing the server loses the only way into its backups. Copy backups off the server too.

To restore onto a server that already runs open-ctem (replacing everything on it):

```bash
sudo bash /data/docker/ctem/install.sh --restore /root/ctem-server001-20261123-020000Z.ctembak
```

It asks you to type `RESTORE`, takes a safety backup of the current server first, keeps the old `.env` as `.env.pre-restore-<time>`, and signs everyone out. A backup only restores onto the same or newer open-ctem code; restoring onto older code is refused. For unattended runs, `CTEM_BACKUP_PASSWORD` supplies the password and `CTEM_RESTORE_CONFIRM=RESTORE` the confirmation.

### Admin > Maintenance

Admins get the same backups and restores in the web UI under **Admin > Maintenance**:

- **Backups:** take one now (locked with the server's password, or one you type for that backup), download or delete backups, and turn on daily backups at a set hour (UTC) that keep the newest N. Backups you take by hand, safety backups and uploads are never deleted automatically. The page warns when daily backups are on but the newest is over 26 hours old, or when `BACKUP_ENCRYPTION_PASSWORD` is missing or weak.
- **Restore:** pick a backup on the server or upload one, enter its password and check it opens (it shows where and when it was taken), type `RESTORE`, and follow the progress while the app restarts. Very large backups are easier to copy into the install's `backups/` folder with scp; they show up in the list.

The web app never touches the host itself. A small root-owned agent (`api/maintenance/host_agent.py`, run by the systemd units `ctem-maintenance.path` and `ctem-maintenance.timer`) picks up requests the page drops into `run/spool/inbox`, checks each one as untrusted input and runs the same `install.sh --backup` or `--restore` described above. The app can write only to `run/spool`; the agent's status and the backups are mounted into it read-only. Passwords sent to the agent are sealed to its own key (X25519 + AES-256-GCM) and never sit on disk in plain text.

Controls on top of admin-only access:

- Downloading or deleting a backup, changing the schedule and anything to do with restore need a fresh **step-up**: your password again (plus your TOTP code when enrolled). SSO-only accounts must have signed in within the last 10 minutes. A step-up lasts 10 minutes, five wrong tries lock it for 15, and API tokens never qualify.
- A restore started from the page keeps this server's `docker-compose.override.yml` and `nginx.conf`, and every restore drops `COMPOSE_*` and `DOCKER_*` settings from the backup's `.env`, so a backup file can't decide what containers may touch on the host.
- `MAINTENANCE_UI_RESTORE=false` in `.env` turns restores from the page off (command line only). `MAINTENANCE_UPLOAD_MAX_GB` (default 50) caps uploads.
- Every request is in the Audit Log, and Recent activity on the page shows each job with its full log.

A command-line and a page job never overlap: they take turns on one lock. New installs set the agent up automatically. A server installed before it existed gets it on the next `--upgrade` after this one, or right away with `sudo bash /data/docker/ctem/install.sh --maintenance-setup`.

### Development without the installer

```bash
cp .env.example .env
# Fill in real values (generate keys with: python3 -c "import secrets; print(secrets.token_hex(32))")
mkdir -p docker/certs && openssl req -x509 -nodes -newkey rsa:3072 -days 825 -subj "/CN=localhost" \
  -keyout docker/certs/server.key -out docker/certs/server.crt   # nginx needs a certificate to start
docker compose -f docker/docker-compose.yml --env-file .env up -d
# App:   https://localhost
# Docs:  https://localhost/api/docs  (signed-in admins)
```

### Upgrading a server

```bash
sudo /data/docker/ctem/upgrade.sh            # what's new, wait for running syncs, then upgrade
sudo /data/docker/ctem/upgrade.sh --check    # only say whether an update is available
```

`upgrade.sh` fetches from `origin`, lists the new commits (and exits if there are none), waits for any integration sync that is running to finish (up to 30 minutes; `--wait N` changes that, `--now` skips it), then runs `install.sh --upgrade`. That upgrade refuses to run over uncommitted local changes, takes a full encrypted backup into `backups/` (adding `BACKUP_ENCRYPTION_PASSWORD` to `.env` first if an older install has none), fast-forwards the checkout from `origin`, pulls the base images, rebuilds the app, worker and beat images, restarts the stack and waits for `/health`. If the app doesn't come up healthy it rolls the code back and rebuilds the previous version, unless the new version has already re-encrypted secrets the old one can't read: then the code stays, and you fix the cause or restore the backup with `--restore`. Restore the backup too if you need the data back. A local `docker/docker-compose.override.yml` is honored. Schema changes apply on startup, so there's no separate migration step. Shippers on other boxes are upgraded separately (see On-prem shippers).

### Behind a reverse proxy on the same server

If ports 80 or 443 are already in use when you install (another web server, or a reverse proxy already on the box), the installer doesn't fail: it says which port is taken and by what, gives open-ctem free ports on this server only instead (HTTP 8080, HTTPS 8443 and the reverse proxy listener 8085, or the next free ones), writes them to `.env` (`PUBLIC_BIND`, `HTTP_PORT`, `HTTPS_PORT`, `LB_PORT`), and ends by saying what to point the proxy at, for example `http://127.0.0.1:8085`. TLS ends at your proxy, which sends `Host` and `X-Forwarded-For`; the installer trusts the forwarded client address from Docker's gateway on this server only, so open-ctem sees real client IPs. Then set `PUBLIC_URL` to the proxy's https address and add its host name to `ALLOWED_HOSTS`. With 80 and 443 free, nothing changes.

### Behind an upstream load balancer

Set `LB_BIND_IP` in `.env` to the private IP your load balancer reaches this host on. nginx publishes a dedicated listener on `LB_BIND_IP:8085` that trusts only the client IP the load balancer appends to `X-Forwarded-For`. Set `LB_TRUSTED_IPS` to the load balancers' own addresses (comma separated IPs or CIDRs): only connections from them may set the client IP there, and anything else that reaches the listener is seen as itself. Until it is set, the listener keeps believing any peer and nginx logs a warning at start. Leave `LB_BIND_IP` unset and the listener binds to loopback only. The public `:80` and `:443` listeners never trust client-supplied forwarding headers.

---

## Testing

The automated test suite (about 1,400 tests) is kept with the maintainers rather than published here, and every release passes it before it ships, along with the security, dependency and SBOM checks. Runtime dependencies live in `requirements.txt`; test and SBOM tooling live in `requirements-dev.txt` and never ship in the image.

---

## SBOM

CycloneDX Software Bills of Materials ship with the code: `sbom.cdx.json` for the CTEM image and `sbom-collector.cdx.json` for the on-prem shipper image. Each lists every installed Python package plus its base image and Python runtime, and is built inside that exact base image, so it describes what really ships. Regenerate both whenever a base image or a pinned package changes (requirements.txt, or the shipper Dockerfile's pins); the precheck fails until they match:

```bash
scripts/make_sbom.sh
```

---

## Role-based access

| Role | Access |
|---|---|
| `admin` | Everything: user management, config, all data. The only role that sees Admin, Integrations, API tokens, SSO, shippers, Maintenance and the API docs |
| `cyber` | All risk data, threat module, hunt, exceptions, Tools; nothing administrative |
| `it_user` | Devices and findings scoped to their assigned tags |
| `grc` | GRC frameworks, exceptions and suppliers |
| `read_only` | Read access across the dashboards |
| `no_access` | Can sign in through SSO but sees only the access message (the default for new SSO people) |
| `service` | Machine-to-machine API access through tokens |
| `grc_integration` | Read-only GRC checks and evidence, for FairTPRM's continuous monitors |
| `idv_validation`, `idv_approvers`, `idv_desk` | Identity verification: send requests and read results; approve, decline and revoke; the service desk embed's token |
| `inventory` | Every device (no findings); Asset Management: sets who a device is assigned to and its inventory status, imports, exports and clears asset records |

**Custom roles.** Every check in CTEM asks for a permission, such as `vulns.view` (vulnerabilities and findings), `exceptions.decide` (approve exceptions) or `devices.assign` (assign devices). Admin > Roles lists them by section: Dashboards, Devices and software, CMDB, Vulnerabilities and exceptions, Tools, Alerts and threat hunt, Identity and ITDR, Cloud, GRC, Identity verification, Integrations and shippers, and Administration. A built-in role holds a fixed set, defined in code, and can be viewed but not changed. An admin creates a custom role ("GRC Reviewer", "Desktop Support Lead") by ticking permissions, or copies a built-in role and changes it; its members get exactly what is ticked, on every page and API route.

- A page needs the same permission as its data: whoever may read vulnerabilities opens the Vulnerabilities page. Page tags still open a page without the permission.
- What devices a member sees still follows their tags and assignments, unless the role has **See every device** (`devices.all`).
- Permissions that control accounts, roles, sign-in or the platform (users, roles, View as, settings and SSO, maintenance, integrations, shippers), and those that issue tokens (API tokens, the FairTPRM token, service desk embeds), stay with the `admin` role and can't be given to a custom role. Nobody gives a permission they don't hold.
- Creating, changing or deleting a role asks the admin to confirm it's them, and the audit log keeps what changed. A custom role can be deleted only once no user, tag access rule, SSO default or shared dashboard uses it.
- A custom role's permissions are sealed like accounts: changed in the database outside CTEM, the role grants nothing.

**Device assignment and status.** CTEM links each device to the directory user CrowdStrike last saw signing in (`ACME\jdoe`, `jdoe@acme.example`, and admin-style accounts whose names start with a prefix in `ACCOUNT_ALIAS_PREFIXES`, default `sulocal_`). That detected user is only a hint and never grants access. Who a device is *supposed* to belong to is set by a person with the `admin` or `inventory` role and kept in its own table that syncs never touch: **Assign** (or confirm the detected user with one click), plus a status of **Shipped** (UPS, FedEx, USPS or DHL with a tracking number), **Lost**, **Stolen** or **Returned**. The inventory shows the assigned user with a check mark and filters by status; assigning and the sign-in details are on the device page. Alias sign-ins that use a first name (`localadm_pat`) link only when exactly one active person has that first name. Inventory search finds devices by partial username of the assigned or detected user or by their full UPN (`jdoe@ad.acme.example`), and `jdoe` also finds `sulocal_jdoe` sign-ins. Sign-ins in UPN form link to the matching person, and the device page shows each person's UPN and title (from the AD shipper 1.0.3 or later). Every change is audited.

| REST endpoint | What it does |
|---|---|
| `GET /api/v1/devices?status=assigned\|shipped\|awaiting_return\|pending\|in_stock\|repair\|returned\|retired\|lost\|stolen` | List devices (each has `assigned_user`, `detected_user`, `last_login_user`, `inventory_status`) |
| `PUT /api/v1/devices/{id}/assignment` `{"user_id", "note"}` | Assign (admin / inventory) |
| `DELETE /api/v1/devices/{id}/assignment` | Unassign; any status stays |
| `PUT /api/v1/devices/{id}/status` `{"status", "carrier", "tracking_number", "note"}` | Set status; `shipped` needs a carrier and tracking number, `null` puts it back in use |
| `GET /api/v1/devices/assignable-users?q=` | Directory users for a picker |

**Asset Management** (sidebar, for `inventory` and `admin`; it needs *Assign devices* and *See every device*) is where inventory teams work on the whole fleet at once: cards and views for shipped assets, shipments not received within 10 days, ones the carrier says were delivered but nobody confirmed, lost or stolen, awaiting return, pending fulfillment, in stock, in repair, retired and unassigned; a search by name, serial, tracking number or username; **Received** to close a shipment; and live carrier status when a carrier integration is set up (checked every 2 hours, or **Track** for now). An asset that checked in after it shipped is marked *online*. Each record also keeps serial number, model, cost center, stockroom, location and warranty date, shown on the device page. **Location** is the site as your inventory names it (imported from a *Location*, *Site* or *Physical Network Location* column, and searchable); under it the page shows where CTEM itself places the device (city and state, office or directory site) when that says something different. **Edit** on any row changes all of it in one place: who has it, status and shipment, serial, model, location, cost center, stockroom and warranty (a blank field clears it). **New asset** adds one by name: if CTEM already knows a device by that name the record joins it, otherwise a device is made with the source *Manual entry*, and the first tool to report that name lands on the same device. The device page links to the same editor. Model, location, cost center, stockroom and **vendor** (who supplied or shipped it, not the carrier) are pick-or-type fields: the list opens with the values already in use, narrows as you type (matching anywhere in the text), works with the arrow keys, and marks what you typed as a new value when nothing matches. Whatever is saved takes the spelling the records already use, so `main office` and `MAIN  OFFICE` are stored as the existing `Main Office`; imports do the same. Every column header sorts the list (click again to reverse; blanks stay last). **Last online** shows when the scanner or EDR last heard from the device, with a red badge counting the days once it's been silent more than 21. Beside the view, **carrier** and **vendor** filters narrow the list and the export, and the Shipped card counts shipments per carrier with how many are late. Asset Management shows each device by its short name (`LT-4471`, not `lt-4471.ad.example.com`), in the export too; imports match either.

A device added by hand joins the real one when a tool reports it: by name when the names match, and by **serial number** when they don't (the laptop was imaged under another name). EDR, endpoint management and identity-provider connectors that report a serial keep it on the device; every 15 minutes, while no sync is running, a hand-entered device that no tool has reported is folded into the one device a tool reports with the same serial, with its assignment, status and details. When that device already has its own asset record, or more than one device reports the serial, nothing moves. Imports also find a device by the serial a tool reported.

An asset that is **shipped, in stock, pending or in repair** and that no tool (EDR, scanner, directory sign-in, network probe) has heard from since that status was set is *not deployed yet*: EDR and scanner coverage, the GRC device checks and the asset dashboards leave it out instead of counting a laptop in a box as a gap. The EDR check lists these as *Not deployed yet*. The moment anything hears from the device it counts again. Inventory statuses: in use, shipped, awaiting return, pending fulfillment, in stock, in repair, returned, retired, lost and stolen. Nobody else can change them: the device page shows edit controls only to inventory and admin, and the API refuses everyone else.

- **Export** downloads the records as CSV (spreadsheet formulas neutralized). Its columns read straight back in.
- **Import** takes a CSV or XLSX (up to 64 MB; sent in parts, so a proxy's request limit doesn't matter) and shows exactly what it would change before anything is saved. It needs a device name (matched like every source, `desktop001` or `desktop001.ad.acme.example`) or a serial number CTEM already has. People are matched to directory users by UPN or email, by sAMAccountName (`ACME\jdoe` works), or by name (`Jane Doe` or `Doe, Jane`); several people with one name are told apart by the computer's last signed-in user (a *Last Logged In User* column), then by who is still active, and are otherwise listed for review, never guessed. Only directory people are assigned, never CTEM sign-in accounts. A blank cell changes nothing, the same file twice changes nothing, a device marked lost or stolen keeps that status, and anything someone changed in CTEM in the last 7 days is kept. Rows that need a person download as a review CSV. Column names other inventory tools use (*Assigned to*, *Substate*, *Serial number*, *Warranty expiration*, ...) are recognized. XLSX files are read without macros or formulas, with limits on size, rows and unpacked size; a long run of blank rows ends the sheet.
- **Undo history:** every import, and every clear, saves the records it changes (encrypted) for 14 days; **Restore** puts those devices back, and the restore can itself be undone.
- **Clear asset records** (permission *assets.truncate*, admin only; inventory can't be given it) removes every assignment, inventory status and shipment, never a device. It needs the phrase `CLEAR ASSET RECORDS` and a fresh identity check (password and code, or an SSO sign-in in the last 10 minutes), in a browser.

| REST endpoint | What it does |
|---|---|
| `GET /api/v1/assets/summary`, `GET /api/v1/assets/records?view=&q=` | Counts and records (views: `shipped`, `overdue`, `delivered`, `lost`, `awaiting_return`, `unassigned`, ...) |
| `GET /api/v1/assets/export.csv?view=` | Export |
| `PUT /api/v1/assets/import/part?upload=&n=&of=` | Upload a file in parts of up to 768 KB; the last answers with the preview and a plan id (30 minutes, yours only) |
| `GET /api/v1/assets/import/{plan}/rows?kind=changes\|issues\|kept`, `.../issues.csv` | Review the plan |
| `POST /api/v1/assets/import/{plan}/apply` `{"confirm": true}` | Apply once |
| `POST /api/v1/assets/{device_id}/received`, `.../track` | Close a shipment; ask the carrier now |
| `GET /api/v1/assets/snapshots`, `POST /api/v1/assets/snapshots/{id}/restore`, `POST /api/v1/assets/truncate` | Undo history, restore and clear (browser step-up) |

Use an API token (`Authorization: Bearer ...`). Only admins mint tokens; for a script that should run with inventory rights, an admin fills in **Runs as** with the inventory account's username, and the token carries that account's permissions. Interactive docs for every endpoint are at `/api/docs` for signed-in admins.

---

## Dashboards

The executive dashboard filters by tag category: **Executive Owner**, **Technical Owner**, **Application**, **Environment**, **Severity** -- all driven by the tag system. Each filter narrows the entire view to assets matching that tag combination.

**AI usage** (Admin > AI Usage): month-to-date AI cost and tokens against optional monthly limits (dollars and/or tokens), with a forecast and per-model / per-feature breakdowns. Claude models are priced from Anthropic list prices; custom, OpenAI-compatible and Amazon Bedrock providers use the input/output/cache prices you enter there (Bedrock falls back to Anthropic list prices as an estimate). Each AI provider (Claude, Bedrock, OpenAI, custom, GitHub Code Review AI) also has its own card with its month so far, its own monthly cost and token limits (checked before each of its calls, on top of the overall ones) and its own prices, which win for its calls; GitHub Code Review AI needs its own prices unless it reports a Claude model, by full id or short name such as Haiku55 (after a restart, the model of its last successful call counts).

Counts are server-side totals across every device you can see. Click a risk card (Critical, High, Medium, KEV, Total) to open the device list with that filter applied. Scores refresh after every integration sync and every two hours.

---

## Security design

- No IDOR: every object fetch verifies ownership or tag-based access; returns 404 (not 403) for forbidden
- No BFLA: all state-changing routes re-check server-side role and permission
- No SQL injection: parameterized queries only via SQLAlchemy ORM
- No SSRF: DNS-pinned httpx transport blocks RFC 1918, loopback, link-local, and metadata IPs
- No secret leakage: generic error handler returns message + request ID only; details go to server logs
- No XSS from data: every API value rendered into the page goes through an HTML escape helper
- CSRF: Origin check on every cookie-authenticated write, plus an HMAC token on the sign-in forms
- Spoof-proof client IPs: API token IP binding and rate limits use the address nginx vetted, never a raw header
- Encryption: AES-256-GCM column encryption with per-record nonce; HMAC-SHA256 for indexed lookups
- Headers: HSTS, CSP, X-Frame-Options: DENY, X-Content-Type-Options: nosniff

---

## Reporting security issues

Please report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes, never in a public issue.

## Contributing

Every commit runs pre-ship checks first: secrets scan, SAST (Bandit), dependency audit (pip-audit), the SBOM check, and the maintainers' full test suite. Nothing merges with a failure.

Example credentials in `.env.example` are fake and are declared in `.github/secret_scanning.yml` and `.gitleaks.toml` so scanners skip them.
