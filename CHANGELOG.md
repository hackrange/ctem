# Changelog

All notable changes to open-ctem are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)

open-ctem is a Python rewrite of an earlier PHP version begun about 18 months before this repository; that history isn't in this repository (see [docs/project-overview.md](docs/project-overview.md)). Versions here start with the Python release, and each version is tagged `vX.Y.Z` at the commit that finished it. The on-prem shipper has its own version numbers.

## [Unreleased]

## [1.135.0] - 2026-12-24

### Added
- MAC addresses from the firewalls (FortiManager source, shipper 1.13.0+): with **Pull MAC addresses** on, the shipper also reads each FortiGate's ARP table, DHCP leases and detected devices through FortiManager's proxy (action get only; the box's guard still refuses every other call), and reports the MAC each FortiGate sees behind an inside address. Neighbors on a WAN link, leases that ran out and devices a FortiGate last saw more than a day ago aren't reported.
- An asset with no MAC address gets one from that data when a scanner, an endpoint agent or network discovery saw it at the address in the last 7 days and every FortiGate reporting the address gives the same MAC. The same private range behind two offices gives two answers, so nobody gets one. A MAC a tool reported is never changed; one filled in this way is corrected if the address later answers with another MAC while the asset still holds it. The asset page shows which firewall saw the MAC and how (ARP table, DHCP lease, detected device).
- CSV exports with one row per asset now carry the asset's MAC address, type and location: a vulnerability's affected assets, an asset's findings, a software title's assets, SLA breaches, and Asset Management (asset type and MAC address; it already had the location). The Assets export gains Location.

### Changed
- `open-ctem-collector fortimanager-check` also shows how many rows each of the three MAC pages returns for one FortiGate, and how many address and MAC pairs would be reported.

## [1.134.7] - 2026-12-23

### Security
- Advisory CTEM-2026-001 states one severity rating, ours, with its reasoning.

## [1.134.6] - 2026-12-23

### Security
- Advisory CTEM-2026-001 now also describes the write side closed by the same fix in 1.134.3: an account that may change vulnerabilities but sees only some assets could withdraw or re-send a request about an asset outside its access. No code change in this release.

## [1.134.5] - 2026-12-23

### Security
- Advisory CTEM-2026-001 is rated CVSS 3.1 4.3 (confidentiality Low, Medium), with the reasoning stated in [SECURITY-ADVISORIES.md](SECURITY-ADVISORIES.md).

## [1.134.4] - 2026-12-23

### Security
- Security advisories: [SECURITY-ADVISORIES.md](SECURITY-ADVISORIES.md) publishes each vulnerability reported to us and fixed, with an identifier, what was affected, the release that fixes it and who reported it. The first is CTEM-2026-001 (Broad Exception and RFI records readable for assets outside a user's access; fixed in 1.134.3), reported by Idan Amos.
- [SECURITY.md](SECURITY.md) now sets out supported versions, what a useful report contains, response targets, rules for testing in good faith, what is out of scope, the advisory list and disclosure credits.

## [1.134.3] - 2026-12-22

### Security
- A finding's status can only be moved between open and in progress through `PATCH /api/v1/vulns/findings/{id}/status`, and only while it is one of those. Accepting a risk or marking a false positive goes through an exception, and a finding is remediated when a scan no longer sees it. Before, anyone who could update findings could set any status there, with no approval and no audit entry. Each change is now in the audit log and re-scores the device.
- GRC checks: a result is kept as the check's evidence (its latest result and its history) only when the run used the check's own thresholds. A run with thresholds given in the request is answered and neither stored nor cached. Before, anyone who could view GRC could change a check's recorded result by asking for it with other thresholds.
- API tokens: making a token and changing a token's allowed addresses need a fresh step-up at a browser, so a token can no longer make another token or widen its own address list. A token made for another account is refused when that account is an admin or can do anything the maker can't. An address range wider than /16 (IPv4) or /48 (IPv6) is refused, and so is the IPv4-mapped IPv6 range. Address changes and revocations are in the audit log. A script that made tokens through the API with a token has to be given one made at the browser.
- Step-up is also asked for saving the SSO settings, switching an admin account off or on, deleting one, taking the admin role from one, issuing the FairTPRM token and adding a service desk embed. The API tokens, SSO, GRC and Identity Verification pages ask for it in place and then carry on.
- CTEM-2026-001 (see [SECURITY-ADVISORIES.md](SECURITY-ADVISORIES.md)): Broad Exception requests and RFI links: someone whose access covers only some assets reads a request (its hosts, the owner's answers, who attested, the PDF) only when they made it or can see every asset it covers. Before, anyone who could open the vulnerability's page could read every request on it, and an infrastructure vulnerability's page is open to all. The lists, sending a link again and withdrawing one follow the same rule, with the same answer as for a request that doesn't exist. A request made for chosen devices names only those devices, and the exception it becomes (which carries the answers) is read by its requester and by those who see every device.
- Integrations: a saved secret (shown masked on the form) is kept only when every setting that says where or how it is sent is unchanged. This now includes a vendor's platform or FQDN, any port, the mail security mode and the sign-in style, so a stored password can't be redirected to another host or sent in the clear by editing one of them. Change one and the form asks for the credentials again. The LDAP and scanner-console TLS switches read a saved "false" as off.
- Hunt: "Suppress similar" follows the same limits as accepting an alert on the Cyber Threats page. It needs access to Cyber Threats alerts, an entry for every host needs an admin, a critical detection is accepted only for one host and one process, file or hash, and a high, critical or unknown-severity one for at most 30 days.
- Identity verification: an approver is also matched to the person being verified by username, an account that approves verifications can't change its own email (an admin does), and an approver with no email, UPN or directory id on file decides nothing until one is added. Before, an approver could change their email, approve their own verification and change it back. An approver can't revoke, expire or re-send their own verification either. Email changes, a person's own or an admin's, are in the audit log.
- Vulnerability exceptions: approving, rejecting and revoking exceptions, and exception rules, are whole-fleet permissions. A custom role holds them only together with "See every device"; a role that had one without it no longer has it.
- API tokens: an allowed range wider than /16 (IPv4) or /48 (IPv6) on a token saved before those were refused is no longer honored. The API tokens page marks such a token; edit its addresses to name the ones it should work from. The token's other addresses keep working.
- GRC checks: `python -m api.maintenance.evidence_review` lists stored results that were measured at thresholds other than the check's own, and removes them with `--delete`.
- The app signs in to PostgreSQL as its own ordinary role (`DB_APP_USER`, by default the database user's name with `_app`), which owns its tables and nothing else. Before, it used the account the database was created with, which PostgreSQL makes a superuser (able to read files and run programs on the database server), so a flaw in the app would have reached that far. New installs and restores get the role at once. An existing install is moved to it with `sudo bash install.sh --db-role`, run once after upgrading to this release: it waits for running syncs and stops the app for a moment. Upgrades that start from this release do it themselves. The database user in `.env` stays for backup, restore and upgrade.
- Containers: every container drops the Linux capabilities it doesn't need (the app, workers and scheduler keep none) and can't gain privileges. The app, workers and scheduler no longer receive the passwords only the server's own scripts use (backups, the database's and the cache's own), and only the app receives the first admin's password. The cache's health check no longer carries its password on the command line. The web server and cache images are pinned to exact versions.
- Sign-out is a POST from the Sign out button, so a link or image on another site can't sign anyone out. The old address answers with a redirect and does nothing.
- Branding: a logo is an image under `/static/` or an uploaded image, never another address on the site.
- `GET /api/v1/tags` lists, for someone whose access covers only some assets, the tags their access is built on and the tags on devices they can see. Tag names can carry owners, applications and accounts.
- Out-of-range `limit` and `offset` on the admin users, suppliers, GRC exceptions and identity score lists are refused (422) in place of a server error.
- Audit log: creating, changing, re-keying, revoking and deleting a shipper, issuing its installer, creating a ticket, and creating or revoking a GRC exception are recorded.
- Vulnerability exceptions: asking to end an exception early is for its requester (and those who decide exceptions), not for anyone who can read it.
- Identity verification: a check that isn't matched to a person in the directory yet can be declined but not approved, since there is nobody to compare the approver with.
- Asset import: an XLSX file is read in bounded memory whatever its shape. A small upload built as one enormous row, as cells outside any row, as tags nested without end or as an oversized strings or styles part is refused instead of filling the worker's memory.

## [1.134.2] - 2026-12-21

### Fixed
- Cyber Threats: the alert list loads several times faster when thousands of alerts are stored. Working out which accepted-alert entries could cover an alert, and whether an alert came from an authorized scanner's address, was repeated for every alert and entry on every load; each is now worked out once per detection name and host, or per address, and reused. What matches is unchanged.

## [1.134.1] - 2026-12-20

### Fixed
- Threat Curated Rules: importing or drafting a rule no longer refuses a name because a host or user name is part of a longer word in it (a short user name inside "forward", for example). The name is refused only when it carries a known host or user as a word of its own, and the reason now says which word to change.

## [1.134.0] - 2026-12-20

### Added
- **Ask for a posture exception.** People who may not accept a failing posture check themselves (IT users; new permission `posture.request`) can ask for one from an asset's Hardening or Posture tab, on that device or on one of its tags that their access gives them, with a reason and an end date. The check keeps failing, and the control checks keep counting it, until someone who may accept posture checks approves the request in the new **Exception requests** list on the Hardening page; approving creates the exception. Requests can be rejected with a note or withdrawn by their owner, nobody decides their own request, and every step is audited.

### Security
- **Posture exceptions follow what the person can see.** Someone who holds `posture.exceptions` without seeing every device (a custom role) can now create, change, remove and list exceptions only for devices they can see and tags their access gives them, and can no longer except a device type or everywhere. Built-in roles are unchanged.

## [1.133.2] - 2026-12-20

### Changed
- **README links to the project website.** The header and a line under it point to [open-ctem.com](https://open-ctem.com) for guides, videos and more information.

## [1.133.1] - 2026-12-18

### Fixed
- **Hardening page: the Search rules box was unstyled.** It now uses the same search box style as the other list pages.

## [1.133.0] - 2026-12-18

### Added
- **Hardening: configuration benchmark (CIS) gaps per device and across the fleet.** With **Pull configuration benchmarks** on the Tanium card (off by default), CTEM reads each endpoint's CIS findings from Tanium Comply once a day (read-only GET, CIS standards only) and keeps the device's pass and fail counts and the rules it fails; one rule keeps one identity across benchmark versions and operating systems. A new **Hardening** page lists the rules with how many devices fail each and the devices behind a rule, limited to the devices the viewer may see, and an asset gets a **Hardening** tab with its benchmark, pass rate and failing rules.
- **Critical rules are the tracked gaps.** A built-in list of about 45 settings, grouped by what each guards against (credential theft, lateral movement, remote-help scams, unapproved software, running malicious code, AI on the endpoint, network exposure, server and Mac basics), marks the rules that matter most; people who may accept posture checks add or remove rules, and each change is audited. A failing rule takes the same exceptions as an EDR posture check (device, tag, device type or everywhere, with a reason and an end date).
- **Two control checks**, offered while a benchmark tool is integrated: `ctem_hardening_critical` (share of assessed devices failing no critical rule, after exceptions, with the rules behind the gaps) and `ctem_benchmark_adherence` (share of devices passing at least a set percentage of their benchmark). Results older than three days are an error, never a pass, and both report how many devices' own scans are over a month old.

## [1.132.0] - 2026-12-18

### Added
- **Microsoft Store apps in the software inventory (Tanium).** Packaged apps install per user and never appear in a scanner's or an agent's registry-based application list, so a browser or mail client installed that way was invisible. The Tanium card gets **Microsoft Store apps** (off by default) reading Tanium's Installed Store Apps sensor two ways. **Stored** reads what Tanium collects and mirrors it each sync; the sensor must be registered for collection in Tanium, and the card says so when Tanium holds no readings. **Live** needs nothing set up in Tanium: each sync asks up to **Machines asked per sync** online Windows machines (200 unless set, at most 1000) by name, never asked first, then the ones asked longest ago, so the fleet fills in over a few days and keeps refreshing; silent machines are asked again after 6 hours and what a machine no longer lists is removed. Read-only GET requests; a machine name that could alter the query is never sent, and answers for machines that weren't asked are ignored. Installs are filed under `tanium_store` with the kind Store app, Windows' own packages as system components, and truncating the Tanium integration removes them too.

## [1.131.2] - 2026-12-17

### Fixed
- **GitHub Code Review AI's Allow web search couldn't be saved.** The card offered the box, but its settings check accepted only questions per minute and refused the box with "takes no address or key". The box saves now, and the message names the two settings the card takes.

### Added
- **Web search through GitHub Code Review AI.** With Allow web search ticked, Watch research asks GitHub Code Review to search the web first and answer only from what it found (its token API's web search, set up on GitHub Code Review's AI page), and cites the https pages it used. If GitHub Code Review has no web search set up, didn't search, found nothing or judged the question sensitive, the lookup is left out, never answered from memory. The Test button checks web search too when the box is ticked. Only public names and addresses go into these questions.

## [1.131.1] - 2026-12-17

### Fixed
- **NodeZero settings and syncs failed with "NodeZero didn't answer as expected".** NodeZero now refuses a nested read whose page sizes multiply past 500. CTEM read 100 asset groups a page with 100 addresses each, which NodeZero refused once five or more groups existed, so saving the NodeZero settings, the asset group list and the group sync all failed. CTEM now reads 4 groups a page, with every address of every group still read.
- **A blank NodeZero form could be saved over the settings.** When NodeZero couldn't list its asset groups, Edit settings showed the NodeZero sections empty, and Save stored the blank form (groups off, no sources, 00:00). The saved settings now load even when NodeZero refuses, with the reason shown. Save and run stay off until the saved settings are on the form, and the cleanup can't be saved until NodeZero lists its groups, so the groups ticked before are never dropped.

## [1.131.0] - 2026-12-17

### Added
- **Names for the accounts in Watch alerts and hunts.** Each alert and hunt finding lists "Accounts in this alert": the directory's display name, title and department for every account it names (a UPN, DOMAIN\name or an account name, in the alert's text or its evidence), and the involved-user chips show the name too. An address matches on the whole UPN or email; an address at the organization's own domain, or its Microsoft 365 tenant domain (name.onmicrosoft.com), also matches on the account name when AD's UPN suffix differs. The organization's domains are those of the accounts that sign in through the identity provider and of people already matched. A local sign-in account's domain never counts, so an outside address never borrows an employee's name. The stored Watch is never changed; if the lookup fails, the alert still shows.
- **SIDs resolved.** A domain SID in an alert (S-1-5-21-…, for example a member added to a local Administrators group) shows the user or group it names. A group also shows its member count and first members. A SID the directory hasn't named is marked "not in the directory CTEM reads yet". The direct LDAP connector and shipper 1.12.0 read each user's and group's objectSid, plus each group's first 200 members (encrypted at rest, like group memberships). The shipper skips anything that isn't a domain SID, and CTEM checks every SID's shape before storing it.

### Upgrade notes
- Upgrade the shipper with `--upgrade` to 1.12.0 so it sends SIDs and groups. An older shipper keeps working, without SIDs.

## [1.130.0] - 2026-12-17

### Fixed
- **NodeZero's "Preview and sync now" no longer fails with a timeout (504).** The sync runs on a worker in the background, and the page waits for its result and shows how long it has been running. A second sync can't start while one is running, and a failed sync is shown with its reason next to the last good one.
- **The CTEM - Web sites group can be created in NodeZero.** Its name was missing from the short list of groups CTEM may create, so 1.129.0's first sync was refused.

### Added
- **Web sites list in External IP Addresses' Edit settings.** Paste web sites in any form (URLs, names with a port or path, one per line or comma-separated) and each is cut down to its fully qualified name. Addresses, internal names and anything that isn't a name are refused and listed back.
  - CTEM looks each site up in DNS when it's added and every hour after, keeping public addresses only. A failed lookup keeps the addresses it had.
  - Listed sites appear as **Web site** rows tagged **Added**, whether or not the web scanner integration is on, and count toward the CTEM - Web sites NodeZero group like the scanner's sites.
  - Each site can be removed from the list. Adding and removing are audited.
- **Discover with Shodan.** Enter a main domain to see the names Shodan's DNS data has under it, with the addresses Shodan has for each, then tick the ones to add. It needs the Shodan integration, reads at most three pages (a Shodan query credit each), runs at most once a minute per person, adds nothing on its own, and is audited.

## [1.129.0] - 2026-12-17

### Added
- **Web sites in External IP Addresses.** While the GitHub Code Review integration is on, every unique public address its external sites answer on is listed, with the type **Web site** and a **Web site** source tag.
  - Each address row names every site on it, the application and environment, the ISP, and the ports the web scanner saw open.
  - An address that's already listed (a cloud instance, say) gains its sites there instead of getting a second row.
  - **Show → Web sites** filters them, a **Web sites** card counts them, search matches site names, and the CSV export has **Web sites**, **Web scanner open ports** and **Behind a CDN** columns.
  - Addresses on Cloudflare, Akamai, Fastly and other CDN edges are marked **Behind a CDN**, because other customers' sites share them.
  - CTEM's outside check and the Shodan lookups skip CDN edge addresses, since they aren't ours alone.
- **CTEM - Web sites group in NodeZero.** Tick **Web sites** under CTEM's groups in NodeZero to keep a group of the sites' own addresses. CDN edge addresses are left out of it, and out of the Missing from NodeZero marker, because NodeZero tests those sites by name.
- **Other open records of the same CVE.** A vulnerability's page names the other records of its CVE that are still open on assets the viewer may see, such as a web-scan finding on a site next to a host scanner's patch check.

### Fixed
- **NodeZero results on a shared address land on the site NodeZero reached.** When NodeZero reports an address with the site it tested, such as "203.0.113.10 (portal.example.com)", the finding goes on that web site instead of a new asset named by the address. Two sites behind the same CDN address each get their own finding.
- **GitHub Code Review web-scan findings carry the CVE they name**, from the finding's own field, its title or its references, and their severity. They now count on that CVE's page and as critical where graded so.

## [1.128.0] - 2026-12-17

### Added
- **Missing from NodeZero** in External IP Addresses. An exposed address of ours is marked **Not in NodeZero** when CTEM has known it for over a day and NodeZero's inventory still doesn't list it, so NodeZero isn't testing it. An address counts as exposed when it answers CTEM's outside check, Shodan lists an open port, a cloud firewall rule is open to anyone, or a WAN link allows admin access.
  - The **Show** dropdown has a **Missing from NodeZero** option, and a summary card appears when any are missing.
  - The CSV export has an **In NodeZero** column, so the list can go straight into a ticket with Horizon3.
  - The inventory list comes from the read CTEM's NodeZero group sync already makes, so nothing new is sent to Horizon3. A list older than three days marks nothing, and so does the Horizon3 integration being off.

### Changed
- **External IP Addresses lists every cloud resource with a public address**, including instances only another tool reports, such as the cloud security posture tool or the provider's threat detections in the SIEM. They're listed as Cloud with no ports claimed, since CTEM hasn't read their firewall rules, and CTEM's NodeZero cloud group picks them up.

## [1.127.0] - 2026-12-17

### Changed
- **Accepted and suppressed alerts cover fewer threat categories.** An entry for a threat-intel connection alert, such as "Connection from a Known Phishing, Known CNC, Known Malware address (*) to *" on a host, now also covers the same alert on that host when the address carries only some of those categories ("Known Phishing", or "Known Phishing, Known CNC"), in any order. A category the entry doesn't list, such as a named malware family ("Androxgh0st - Malware"), still alerts. So do another host, another address when the entry names one, and a critical alert, as before.

### Fixed
- **NodeZero cleanup's preview says when there's nothing to do.** When every address in NodeZero is current and authorized, it says so beside the greyed-out Clean up and authorize button. When only addresses CTEM has never known remain, it says to tick the ones that are no longer yours. Running the preview again no longer stacks up extra handlers on the list.

## [1.126.0] - 2026-12-16

### Changed
- **Owner filters narrow each other** on the Vulnerabilities page, the Vulnerability Dashboard, the Security Overview and Fixes. Picking an executive owner leaves only that owner's applications, environments, technical owners and device types in the other dropdowns, and the same goes for every other dropdown and the device type. A dropdown is never narrowed by its own pick, so you can still switch to another value, and a pick the others don't list stays visible.
- **These dropdowns list only values found on devices the viewer may see.** Before, they listed every owner and application in the fleet, even to people who see only some devices.

## [1.125.0] - 2026-12-16

### Added
- **Watch research for unidentified web destinations.** Before a Watch finding about an unknown web address is shown, CTEM finds out what it is, from data it already has:
  - **Companion sites:** the sites the same machines use in the same days, ranked by how specific they are to those machines. An app's configuration poller shows up beside the app itself, while sites everyone visits rank low. Shared hosting and CDN names are never taken for the app.
  - **The web proxy's own verdict:** its category, class and action for the address and its companions.
  - **Approved vendors and SaaS apps:** companions matched to the third-party risk supplier list (tier, status, grade) and the SaaS app inventory (sanctioned or not). Each match says whether it was made by website, which is exact, or by name, which is weaker.
  - The AI then re-reads the finding with this evidence and says whether it's expected business traffic, still suspicious or not identified, naming the evidence. The reading is shown above the finding with the evidence underneath; the finding's own text, and a kept finding's words, are never rewritten.
  - Evidence is cached per address for three days and the AI's reading per finding, so the hourly Watch doesn't repeat the same searches. At most six findings are researched per run, and every search is read-only and passes the hunt's search guard.
- **Allow web search** switch on the GitHub Code Review AI, Custom AI and Anthropic integration cards, off by default. When it's on, the Watch research also asks the AI to search the web for the address. The question names only the public host name and file name, never machine names, users or log fields. GitHub Code Review AI and Custom AI ask in plain words, for gateways that search the web themselves, and the links in the answer are kept as sources. A direct Anthropic integration uses Anthropic's web search tool. Web searches are counted on the AI usage page under their own purpose.

## [1.124.0] - 2026-12-16

### Added
- One cloud inventory, from every source that sees an instance, each instance listed once by provider and instance ID.
  - InsightCloudSec: the instances its findings name (provider, account and its name, region, name).
  - GuardDuty findings in the SIEM: once every six hours, one read-only search takes the newest finding per instance from the last 30 days, with the instance's tags, VPC, subnet, private and public addresses, security groups, instance type, image and IAM role.
  - A row a cloud integration wrote keeps its facts; another source only adds itself to **Seen by** and fills details the cloud API doesn't give. An instance only other tools report is marked **Not read by CTEM**: its open ports are unknown, so it never counts toward scoring, exposure, fleet counts, stale-host checks or the attack surface, and threat hunting reads its exposure as unknown, not closed. A reported instance links to the one host at its private address, never by name. It goes when no source has reported it for seven days; a cloud integration's row never goes this way.
  - A CSPM's stand-in record for an instance a cloud integration also reads is folded into that integration's device (findings, tags and history move), matched on the exact provider and instance ID only, and never a real host.
- The Cloud page shows a **Seen by** column, private addresses beside public ones (and finds either in the search), a **Not read by CTEM** card and filter, and reachability "Unknown" for instances no cloud integration reads. The CSV export adds private IPs and Seen by.
- An alert that names a host only by its cloud instance ID links to the device that instance is tied to (by the ID, not by a name another machine may share), and the alert page lists under the device what it is (description, application, environment, owner, the stack that built it), and for people with Cloud exposure access (cloud.view) where it lives and how it's reached: provider, account, region, network, addresses, firewalls, instance type, image and role, and which tools see it.

## [1.123.0] - 2026-12-16

### Added
- Microsoft Entra ID for the Azure integration: with **Read Microsoft Entra ID** on (off by default), once a day, CTEM reads Microsoft Graph with the integration's own app registration, GET requests only, paging links followed on the Graph host only.
  - Admin roles and MFA registration: too many Global Administrators; cloud-only admin accounts with no MFA, or only SMS, voice or email; guests and apps holding admin roles; cloud-only accounts with no MFA. People on a federated domain are never flagged for MFA, which their identity provider does where Entra can't see it.
  - Enterprise apps and their permissions on Microsoft Graph, Exchange Online and SharePoint: apps that can make themselves an admin (critical), apps that can read everyone's mail or files, organization-wide consents, people consenting to apps from unverified publishers (the consent-phishing pattern), new secrets on powerful apps and secrets valid over two years. Microsoft's own apps are left out. Each app holding a permission or a consent is also a SaaS app record with what it holds.
  - Tenant settings: whether people may consent to apps themselves, Conditional Access gaps (legacy sign-in not blocked, no MFA required for Global Administrators, policies not enforced), changes to a federated domain's trust (flagged for two weeks; the first read only records it) and partner organizations whose MFA is accepted.
  - Everything becomes posture findings (source entra). An area the app registration has no permission for is skipped with a warning on the card naming the permission, and its earlier findings stay as they were; findings no longer found in an area that was read are resolved.

### Fixed
- A person's posture findings now count toward their identity risk. The posture part (20% of the composite identity score) was never set, so it was always zero; it now comes from the person's open posture findings from every source, weighted by severity, and the composite uses one shared formula.

## [1.122.0] - 2026-12-16

### Added
- Microsoft 365 role changes in plain words. A SIEM notable for a role change names only a GUID as the actor (an enterprise application's object ID); after each Splunk sync CTEM reads Microsoft's own audit record for each new role-change notable with one read-only search, keeps the facts with the alert, and the alert page's What happened panel says who did what in one sentence ("Jane Doe turned on temporary Global Reader access through Privileged Identity Management (PIM)"), how much power the role gives (full control, can change settings, read-only), whether it is usually expected, and what to check. Microsoft's own apps are named (Privileged Identity Management, Microsoft support access), a principal from another tenant is called out, and the IDs stay under Technical details.
- The person is shown by their directory name and title, with a link to them, for those who may see people; others see the address the notable carries.
- The AI first read gets the same facts (the pattern, the app, the role and its power, never a person's name), so it can tell an approved temporary activation from a change made by hand.
- Only fixed operations and checked values ever reach a search, at most ten lookups per sync, each notable looked up once (nothing found is remembered too) and kept through later syncs.

## [1.121.2] - 2026-12-16

### Fixed
- A SIEM notable whose destination is an ID rather than a machine (Microsoft 365 notables carry the tenant's ID there) is no longer taken as its host. Every Microsoft 365 alert in a tenant counted as "the same host", so an alert's story tied unrelated people's admin actions together, and the AI first read could call routine admin work an account takeover.
- A SIEM notable's own user now ties it to that person's other alerts ("same user"), with the same keyed hash an EDR alert's person gets, so their SIEM and EDR alerts tie together too. Service accounts, machine accounts and IDs tie nothing.

## [1.121.1] - 2026-12-16

### Fixed
- The Vulnerability remediation SLA check's cards by kind of asset are well formed again: each card closed early, so its "Open these assets" link and a stray tag fell into the grid as extra cells. Kinds with nothing past SLA are left out instead of drawn greyed, the rest are sorted with the most findings first, and each says how many assets its findings are on.
- Clicking a card to show only that kind of asset in the list below works again (it raised an error), and Enter or Space on a focused card does the same.

## [1.121.0] - 2026-12-16

### Changed
- The daily full risk rescore and the rescore after each sync score hosts four at a time, each in its own database session, instead of one by one. Each host is still its own transaction and no two lanes take the same host. On a large fleet this was 2.6 times faster per host.
- A person's risk score reads their machines with two indexed lookups (assigned to them; detected as theirs and assigned to nobody) instead of one query that read the whole devices table for every person. New index `ix_devices_owner_user_id`, built concurrently after start-up.

### Fixed
- The rescore's cache of EDR policies held database rows from one session for a minute; after a host's rescore rolled back (a deadlock with a sync, say), the next hosts could fail on the expired rows until the cache refreshed. It now keeps plain copies.

## [1.120.0] - 2026-12-16

### Changed
- A scoped Vulnerabilities list (a tag, a place, an asset type, or what a tag-scoped person may see) opens at once. Its per-vulnerability counts used to be rebuilt from every open finding on those assets on each page load (over 30 seconds for a tag of about 10,000 workstations); they are now counted once per scope, saved in the database and shared by everyone with the same access. Every filter and sort applies on top of the saved counts.
- Saved counts are redone in the background when a sync changes the data, when they are more than 15 minutes old, or when someone changes a finding's status, while the last counts are still shown. A scope nobody has counted yet is counted once however many people open it; the list says it is counting and loads by itself when done, instead of timing out. Scopes opened in the last week are recounted after each sync, and ones nobody opened in a week are dropped.
- The key for saved counts carries what the viewer may see, so a change of access is never answered from someone else's counts. A viewer limited in a way that fingerprint doesn't capture is always counted live.
- Nginx's access log records how long each request took, and how long the app took, so slow pages can be found from real use.

## [1.119.3] - 2026-12-16

### Fixed
- The Vulnerabilities list no longer times out for a tag or a tag-scoped person when it is searched or filtered by the vulnerability itself (CVE, title, KEV, CVSS, source, exploited). The per-asset counts used to be built for every vulnerability on the tag's assets before the search applied; the matching vulnerabilities are now looked up first and only their open findings are counted. A CVE search on a tag of about 10,000 assets went from over two minutes to well under a second, and broad searches from about 20 seconds to under 10.
- A tag-scoped list page builds its counts once, with the total read from the same pass, instead of once for the total and again for the rows.

### Changed
- New partial index of open findings by asset (`ix_findings_open_device`), built concurrently after start-up so reads and writes carry on, so a tag-scoped view no longer reads every asset's closed findings.
- Only the scoped list's walk over every asset's findings gets more sort memory for its transaction; searches don't need it, which keeps memory use low with many people signed in.

## [1.119.2] - 2026-12-16

### Fixed
- CTEM's NodeZero groups authorize our addresses again. NodeZero's gateway gives up after about 30 seconds, and its IP inventory pages of 100 often ran past that, so authorizing stopped at the first slow page and the sync said "0 authorized" with no reason. The inventory is now read, authorized and cleaned 25 IPs at a time, a page that times out (or that NodeZero answers with its own unexpected error) is asked again up to three times, and a refusal is never retried.
- When authorizing does stop, the last-sync line and the activity log say why instead of a silent 0.

## [1.119.1] - 2026-12-16

### Added
- A demo-only switch, DEMO_DOC_RANGES_PUBLIC=true (off unless set): CTEM's own NodeZero groups also take addresses in the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), so a demo built on an invented company shows its groups without naming any real host. Nothing else treats those addresses as public (the outside check and registry lookups still skip them), and private or other reserved addresses never go.

## [1.119.0] - 2026-12-16

### Fixed
- CTEM's own NodeZero groups now really match CTEM. NodeZero keeps a scope's addresses as the scope's own list, and the update CTEM sent changed only the scope's scan settings, which CTEM then read back: the groups looked in step in CTEM while NodeZero's lists stayed as they were when the groups were made (addresses that became ours missing, ones no longer ours still there). CTEM now updates each scope through the scope itself (NodeZero's update_inventory_op_scope, pinned to the address list and nothing else) and compares against what the scope holds.
- Each sync reads every group back from NodeZero and counts it done only when NodeZero holds exactly what was sent; otherwise the last-sync line and the activity log say how many are missing and how many aren't ours.
- External IP Addresses > Edit settings > Clean up NodeZero lists only the asset groups NodeZero shows today, read live from NodeZero each time the settings open, so a group added or removed in NodeZero appears or goes on its own. NodeZero's older asset group list still returns groups its portal no longer shows; the cleanup no longer offers them, ignores a saved tick on one, and never changes its scope. CTEM's own per-source groups are still found in either list. If NodeZero refuses its current group list, the settings say so instead of showing no groups.
- The cleanup removes stale addresses from a scope through the scope itself too; a scope that also holds domains is left alone with a note (change it in NodeZero).

### Added
- External IP Addresses > Edit settings > CTEM's groups in NodeZero: NodeZero discovers each group daily at a chosen hour (UTC), so its Total IPs keep up; set through the same pinned scope update (a daily schedule, turned on or moved, never anything else), or left as set in NodeZero.
- Preview and sync now opens with a check: how many external IP addresses CTEM lists as ours, how they come down to the distinct addresses sent (names without an address, rows sharing an address, not public, ranges wider than /16), and how many NodeZero holds, marked in step or with what's missing. The table adds what NodeZero's discovery found and each group's discovery schedule and last run.

## [1.118.0] - 2026-12-15

### Changed
- Archived NodeZero pentests leave open-ctem. The NodeZero sync asks which pentests are archived (NodeZero's pentest list filters on is_archived) and leaves them out: their weaknesses, services, proof, internet exposure and attack paths aren't read, an open weakness whose last pentest is archived is not a finding (findings already in open-ctem from it are deleted, not marked fixed, so fix rates aren't skewed), and what open-ctem kept from an archived pentest is removed: its attack paths, its run history (so SLA reports and decks stop counting its impacts), an asset's NodeZero view taken from it, and its "port closed, not reachable" call on another tool's finding, which is then scored again from what that tool says. The port-closed call now records the pentest's id; older ones are matched by the pentest's name, only when no pentest still in use has that name. The sync's notes say how many pentests and weaknesses were left out. If NodeZero won't say which pentests are archived, nothing is left out or removed and the sync says so. A Cyber Incident opened from an archived pentest's internet exposure stays, since the team may have worked it.

## [1.117.1] - 2026-12-15

### Changed
- Tickets no longer name the product. A vulnerability ticket's subject starts with [Vulnerability], its heading reads SECURITY VULNERABILITY (it is a finding to fix, not an incident), and the requester line, footer and last remediation step say to update the finding status without naming where; the HTML email says the same. A Threat Hunt ticket's subject starts with [Threat Hunt]. The hidden ServiceNow source field (u_source) is unchanged, so the ServiceNow sync still finds the tickets it opened, old and new.

## [1.117.0] - 2026-12-15

### Added
- Administrators can delete a closed Cyber Incident: **Delete incident** at the top of the incident, after typing its title to confirm. Its tasks, notes, findings, evidence, files and leadership updates go with it. The server refuses anyone who isn't an administrator (the same answer whether or not the incident exists) and refuses an incident that is still open, so it has to be closed first. The activity log keeps the incident's earlier history and records who deleted it and when, with its severity, who opened it, when it was opened and closed, and how many entries, files and updates went with it, but not its title or text, which stay encrypted. An incident NodeZero opened for an exposure is not opened again after it is deleted.

## [1.116.1] - 2026-12-15

### Fixed
- **Fixes kept no owner filter.** Opening Fixes from a Vulnerability Dashboard tile or its All fixes link dropped the owner, application and environment choice, so the list counted every asset again. Fixes now has the same Filter by row, and the list, its counts and an open fix's vulnerabilities and assets count only assets with the chosen tags. As elsewhere, the filter only narrows what the viewer may see and an unknown tag is refused.

## [1.116.0] - 2026-12-15

### Added
- Vulnerabilities and the Vulnerability Dashboard have the Security Overview's owner filter row: one dropdown per tag role marked as a filter in Admin > Tag mapping (Executive owner, Technical owner, Application owner, Application, Environment), listing only the values found on the open type's assets (hosts, repositories or sites), with a Clear button. A choice is the tag focus, so it follows you between the overview, these two pages and the device pages. On Vulnerabilities the row also has a device type (Infrastructure and All; in the list and its CSV export), and the tag chips stay only for a focused tag no dropdown shows. On the dashboard every number, chart and table counts only the assets with the chosen tags, on every tab including All; a filtered view is built and cached on its own, and its trend covers the window only, like a device type.
- The filters only narrow what the viewer may already see. A device type that isn't one, or a tag that doesn't exist, is refused (422) instead of building a view for it.

## [1.115.0] - 2026-12-15

### Added
- Software: the Software link in the menu carries a red bubble with the number of unauthorized titles on the viewer's assets right now (third-party titles with a current install; only the assets that person may see). It is hidden at zero, updates when a title is approved or marked unauthorized, and the Unauthorized filter on the page shows the same count as a red bubble.

### Changed
- Software: a website installed or pinned from a browser is no longer listed as software. Chrome, Edge and Brave register a site someone installs as an app under the browser's own install folder as the publisher (`Google\Chrome`, `Microsoft\Edge`); those entries, names that are a web address, and items whose install path is a browser's apps folder or an internet shortcut (`.url`, `.website`, `.webloc`) are skipped whichever tool reports them. The ones already stored are removed by the hourly regroup (name rules version 8); a title someone reviewed is kept, with no installs. The browsers themselves are still listed. A tool that reports only a name and version gives nothing to tell an installed site from a program of the same name, so those can still appear.

## [1.114.0] - 2026-12-14

### Changed
- NodeZero internet exploits: the Cyber Incident's severity follows NodeZero's own rating of the weakness (critical, high, medium or low), not critical for everything, so an information leak such as a short-name disclosure opens a low incident. A Rapid Response, which NodeZero doesn't rate, takes the CVSS score CTEM already has for its CVE, else critical. When an external pentest and a Rapid Response report the same exposure, the higher rating stands. The vulnerability keeps NodeZero's rating too.

## [1.113.0] - 2026-12-14

### Fixed
- NodeZero internet exploits: on an address several assets share, as behind a CDN, no host name NodeZero gives decides which asset gets the finding. This now covers the host name on an external pentest's weakness as well as the Rapid Response label, because NodeZero can attach either one to any site behind the address. The exposure is keyed by the address, so the same vulnerability reported by both an external pentest and a Rapid Response opens one Cyber Incident, not two.
- NodeZero internet exploits: results NodeZero itself words as "Possibly Affected" or "Inconclusive" no longer become findings or critical Cyber Incidents, even when NodeZero marks them as having proof.

## [1.112.0] - 2026-12-14

### Fixed
- NodeZero internet exploits: a host name NodeZero only uses to label an address ("address (name)", as in Rapid Response) no longer decides which asset gets the finding when several assets share that address, as behind a CDN. On a shared address the label can name any site behind it, so it could point the finding and the Cyber Incident at the wrong system. The server is now matched by evidence that doesn't depend on the label: its own address, or the same vulnerability open on exactly one internal asset. The incident and the finding still show the label, marked as not used, and the incident says to check the site's certificate for the real host. A host name NodeZero actually tested against still decides.

## [1.111.0] - 2026-12-14

### Fixed
- NodeZero groups: CTEM now finds the asset groups it created. NodeZero keeps a group made through its API as an inventory scope, which the older asset group list doesn't show, so every run tried to create the groups again and NodeZero refused the duplicate name. CTEM now reads both lists, keeps the groups' addresses current, and no longer tries to create a second copy.
- NodeZero authorization: current addresses in the IP inventory are authorized again. NodeZero accepts the status only as `Authorized` or `Unauthorized`, so every authorization and deauthorization CTEM sent was refused. The approved write still allows exactly those two values and nothing else.

## [1.110.0] - 2026-12-14

### Added
- **NodeZero exploits proved from the internet become findings on the server behind them, and Cyber Incidents.** Each sync reads what NodeZero proved exploitable on an internet-facing host: a weakness an external pentest proved (a Continuous External Test included while it is still running, so a notable event shows up without waiting days for the run to end) and a Rapid Response asset marked external and exploitable.
  - The host is tied to the internal server it reaches, best evidence first, and the finding records how: an internal asset with that host name (certain); the one internal asset whose own, public or cloud address it is, when no other asset shares it (certain); the only internal asset with the same CVE open from any scanner or pentest (likely).
  - The finding goes on that server (on the internet-facing host when nothing matched), proved, reachable and exposed to the internet, and both assets are marked internet-exposed.
  - One Cyber Incident per host and vulnerability, opened once with severity critical and the steps to work it: confirm the match, look for exploitation, restrict access at the WAF or CDN, apply the fix, have NodeZero verify it, hold the review. Its page shows the internet-facing host, the server behind it and how they were matched. Later syncs never open a second one; closing it is the team's call.
  - Only reads from NodeZero.

### Fixed
- A NodeZero result is no longer matched to an asset by an address several assets share, such as a CDN's or a load balancer's: the host name decides. Before, the first of the sites behind that address could get it.

## [1.109.0] - 2026-12-14

### Security
- **Pages that show every device's data need "See every device"**: Cyber Threats, Threat Hunt and HuntStack, Cyber Incidents, Attack Paths, Identity (people, directory users, identity threats), Cloud and External IP Addresses, and Asset Management show data that isn't limited to a person's devices, and some of it belongs to no device at all (a sign-in alert, a public range). A custom role now holds those permissions only together with "See every device".
  - Enforced where every permission is checked, so a custom role saved before this release without "See every device" no longer grants those pages. No built-in role changes.
  - The role editor marks those permissions "Every device", ticks "See every device" along with them and clears them if it is unticked; the server refuses a role that mixes them.

### Fixed
- Count tiles size their numbers to the tile's own width, so seven-digit counts no longer run into the next tile on narrower windows and phones (Vulnerability Dashboard's New and Fixed, and every other page with count tiles). Numbers stay full size where there is room.

## [1.108.0] - 2026-12-14

### Added
- **Search in the left navigation, as you type**: a box at the top of the menu (press `/` or Ctrl+K from anywhere).
  - Page names come first: "cyber" offers Cyber Threats, with Enter to go there. Only pages in your own menu are offered.
  - Then the data that matches, grouped by module with a count each: Devices, Assets, Discovered Users, Identity Verification, Cyber Threats, External IP addresses, IP address history, Cloud, Software and Vulnerabilities. A strip of modules with their counts sits at the top; each module shows its first matches and a "See all" link that opens its page already searched.
  - Search by hostname, IP or MAC address, username, email, UPN (whole or its first half), name, city or state, CVE or software title.
  - Each module is asked through the same list API its page uses, with the same permission and device scope, and only when that page is in your menu. Search never shows anything the page wouldn't.
  - Arrow keys, Enter and Esc work; it fits a phone (44px targets, no zoom on focus) and follows light and dark.
- **Menu sections fold**: click a section name to fold it. The section holding the current page always stays open, and each browser remembers what you folded.
- Assets search also finds a device by IP or MAC address and its person by UPN or email. Discovered Users search also finds people by email, city, state or office. Cyber Threats search also finds alerts by the person the tool recorded (matched by keyed hash, so no name is decrypted to search) and by the source, destination and user a SIEM or firewall recorded.
- Asset Management, Discovered Users and Identity Verification accept a search in the link (`?q=`).

### Changed
- **Count tiles have a new look on every page**: Dashboard, External IP Addresses, Cloud, Attack Paths, Asset Management (and its import preview), CMDB, Identity Risk and each person's identity page, Discovered Users, AI Inventory and AI usage, GRC checks, Vulnerability Dashboard, SLA Report, Maintenance and the Threat Hunt report.
  - Each row of counts is one ticket: a single strip with uneven corners, its counts divided by hairlines. Labels are set in a monospace face and numbers in Space Grotesk.
  - On pages with a total (External IP Addresses, Cloud, Asset Management, the import preview), the total stands first and larger, set off by a dashed tear line.
  - A part of a whole shows its share as a bar and a percentage: the sources on External IP Addresses, risk grades on the Dashboard and outcomes in the import preview. The bar is the header accent color from Admin > Branding, slightly see-through, on a faint track.
  - The count whose filter is in use is tinted with the accent instead of underlined. Severity shows in the number's color; the colored left edges are gone.
  - On a phone the counts sit two to a row, with the total across the top.
- Dashboard widgets' numbers use the same type.

## [1.107.0] - 2026-12-14

### Added
- **IP address history for attribution.** External IP Addresses has a **Show historical** toggle that lists who held each of our public addresses and when:
  - one row per period: the address, its holder (FortiGate and interface, office, cloud resource or range), ISP and registry details, assigned from and assigned to (or "Still ours");
  - search by address or range (a range finds every address inside it), holder, ISP or account; show current, past or both;
  - **Ours at** a date and time narrows the list to the periods that covered that moment, so an address seen in an incident can be attributed after it has moved on;
  - CSV export (formula-safe).
- Periods are recorded hourly. A period ends at the last hour the address was seen ours, and a change of holder starts a new one. A gap of up to 3 hours continues the period. A source that reports nothing at all (its integration down) keeps its periods open instead of ending them.
- The first run seeds periods from the existing address history. Periods are kept two years after they end; reading them needs `cloud.view`, the same as the list.

## [1.106.0] - 2026-12-14

### Added
- **Finding report.** Threat Hunt > Watch > **Generate report (PDF)** now builds a formal cyber security finding report:
  - cover page with the report ID, severity, status and a document-control table;
  - executive summary with key points, a risk rating and a 5×5 risk map (likelihood × impact), business impact and the top actions;
  - the attack path on its own landscape page, filling the page;
  - details and timeline, affected assets, MITRE ATT&CK, proof (the query and the rows behind it), a remediation plan with priority, timeframe and suggested owner, method, and sign-off;
  - "Confidential: internal use only" and "Page N of M" on every page.
- With an AI integration, the AI drafts the summary, ratings, business impact and plan from the finding with addresses masked. The draft is cached per version of the finding and labeled as AI-drafted. Without one, the ratings come from the finding's severity and confidence.
- **NodeZero cleanup** (External IP Addresses > Edit settings > NodeZero, admins only, audited), replacing the one-group cleanup:
  - tick any of NodeZero's asset groups (with a tick-all box) and, separately, its IP inventory (Assets > IPs);
  - addresses that were ours and have moved on are removed from the ticked groups' scopes, set to unauthorized and deleted from the inventory, in that order;
  - our current addresses there are authorized for pentesting where NodeZero allows it;
  - an option counts addresses CTEM has never known as stale too, except ones NodeZero found through a domain;
  - a group's scope is never emptied, CTEM's own groups and domains are never touched, and a timed run stops when it would remove more than half;
  - "Preview and run now" saves the ticks first, so the preview shows exactly what will run. The earlier one-group setting carries over.

### Changed
- CTEM's own NodeZero groups authorize current addresses through NodeZero's inventory.

### Fixed
- When NodeZero no longer lists one of CTEM's own groups, the next sync creates it again instead of failing.

## [1.105.2] - 2026-12-14

### Fixed
- **Shipper 1.11.1: FortiGate routing is read.** FortiManager gives each interface's VDOM as a list. Shipper 1.11.0 read it as text, so no VDOM name passed its check, no routing table was ever asked for, and every FortiGate showed no BGP neighbors or local-in policies. Upgrade the shipper to read them.
- Clicking a serious finding on the Security Overview opens that finding on Threat Hunt (scrolled to and outlined), not the top of the Watch list. A finding that has since been closed says so.
- `fortimanager-check` lists each VDOM it reads and FortiManager's answer for each routing table: rows, doesn't exist, empty or no permission.

## [1.105.1] - 2026-12-14

### Fixed
- CTEM's NodeZero groups are created as external asset groups (External Asset Discovery), like those made in the portal. Without a type, NodeZero would make an internal pentest group.
- When NodeZero refuses a change because the Horizon3 API key's user may not manage asset groups, the page says so instead of a generic error.

## [1.105.0] - 2026-12-14

### Added
- **NodeZero groups kept current** (External IP Addresses > Edit settings > NodeZero). Shown only while the Horizon3 integration is on; admins only (`cloud.surface`); every change audited.
  - **CTEM's groups.** CTEM creates its own NodeZero asset groups, one per source: "CTEM - FortiGate WANs", "CTEM - Cloud", "CTEM - Public ranges" and "CTEM - Offices". It keeps each group's IP scope equal to that source's current public addresses, adding new ones and removing ones that are no longer ours.
  - It then authorizes for pentesting the addresses NodeZero has found that are ours now, when NodeZero's own rules allow it.
  - A source with no current addresses leaves its group as it is.
  - **By hand or on a timer.** Each part has a run-now button (after a preview), and a timer: off, or every 6, 12 or 24 hours from a chosen UTC hour. A timed run stops for a group when it would remove more than half of it. A timed cleanup of an existing group removes only stale addresses, never unknown ones.
  - **Cleaning up an existing group.** Pick one of your own groups and press Preview. Addresses CTEM's history shows were ours and no longer are are removed. Addresses CTEM has never known stay unless you tick them (a tick-all box is there).
  - Current addresses can't be removed, nothing is added, and the group is never left empty.
  - CTEM keeps a two-year history of the public addresses that were ours (encrypted, refreshed hourly), so it can tell stale from unknown.
  - CTEM sends NodeZero only three writes, each pinned to its exact text and variable shape and refused before sending otherwise: create one of its own named groups; update one group's IP scope (a partial update of its scan template; no other setting); authorize IPs. It never deauthorizes or deletes anything from NodeZero's inventory, and never touches domains, schedules or other settings. Every other NodeZero call is still a read-only query.

## [1.104.0] - 2026-12-14

### Added
- **Phones.** On narrow screens:
  - The sidebar becomes a slide-out menu behind a menu button in the top bar. It closes on a link, a tap outside or Esc.
  - Lists built as tables become cards, one per row, with each value labeled by its column.
  - Other wide tables scroll inside themselves instead of widening the page. Long text and code wrap.
  - Buttons and checkboxes are finger-sized, and fields use 16 px text so the phone doesn't zoom in.
  - The top bar keeps clear of the phone's notch.
- **Installable app.** CTEM offers a web app manifest and icons, so Add to Home Screen or Install opens it full screen.
  - Its service worker, served from `/sw.js`, keeps only static files and an offline page.
  - Signed-in pages, API data, uploads and exports always go to the server and are never stored on the device. A page that can't load offline shows the offline page.
  - Each release installs a new worker that deletes the previous cache.
  - Signing out clears the cache (`Clear-Site-Data`), and the app clears its own as well.
- An alert or finding about BGP or another routing service open to the internet gets its own risk profile. It says what an attacker could do: disrupt routing, exploit the routing service on every exposed router, or inject routes only from a configured neighbor's address. The fix is a local-in policy that limits the routing port to known neighbors.

## [1.103.0] - 2026-12-14

### Added
- **Shipper 1.11.0: FortiGate routing.** For each FortiGate, the FortiManager module also reads its BGP neighbors, neighbor groups, dynamic-neighbor ranges and local-in policies, per VDOM.
  - These are JSON-RPC `get` calls on those four tables only, field by field, and never a neighbor's password. The box's read-only guard refuses every other table, including the BGP settings object itself.
  - A table a FortiGate doesn't have counts as empty. A refused read is a warning, and CTEM keeps the last good read.
  - The source setting `routing: off` skips these reads.
  - `open-ctem-collector fortimanager-check` reports how many of each it can read for one FortiGate.
  - Upgrade the shipper with `--upgrade`. The API admin's profile needs read access to router and firewall settings.
- External IP Addresses: a FortiGate WAN link shows its BGP neighbors and dynamic ranges. If the FortiGate runs BGP and no enabled local-in deny policy covers BGP from any source on that interface, the link is marked "BGP not limited". Until a 1.11.0 shipper has read a FortiGate, nothing is shown for it.

## [1.102.0] - 2026-12-13

### Added
- Cyber Incidents: a Leadership Status tab with short, factual updates an executive can be given when they ask where an incident stands. It shows the latest update and earlier ones, each with who saved it and when, whether AI drafted it, and Copy and Remove (the author or an administrator only).
- With an AI integration enabled, Generate update drafts one from the incident's own record: title, summary, severity, status, phase, and each task, note and finding with its phase and state.
  - Nothing is saved until a person reviews it and saves it.
  - The draft is laid out as overall status, what happened, actions taken, next steps and business impact, in under 170 words.
  - Before the record is sent to the AI, IP addresses, email addresses and file hashes are replaced with placeholders.
- Every saved update is held to house style on the server, whoever wrote it: US English (common UK spellings corrected), no em or en dashes, plain text. Drafting, saving and removing are in the incident's activity log.

- Cyber Threats > alert: when a Cyber Incident was opened from the alert, the page offers Open Cyber Incident (open incidents first) instead of Make a Cyber Incident, for people who work incidents.

### Changed
- Serious findings added by hand read one fact per line (What, When, Who, Where, How, Outcome), with Why it matters as its own paragraph and one numbered next step per line. The hosts, people and addresses are added only while they fit the alert's 2000 characters. The Threat Hunt Watch page keeps a write-up's line breaks.
- Cyber Incidents: Edit on a task, note, finding or evidence entry opens a full form in place of the entry instead of the browser's small prompt box. It has a text area sized to the text, a character count, and Save and Cancel; Ctrl+Enter saves and Esc cancels.

## [1.101.1] - 2026-12-13

### Fixed
- An upgrade restarts the app, workers and scheduler once instead of twice. It used to bring everything up and then recreate those four again, so a request made during the second restart failed with 502. Now only a container still running an older image than its tag is recreated a second time. The change takes effect from the next upgrade after this one.
- An alert's Risk section picks its playbook from the alert's title, rule and ATT&CK technique before its description, so a remediation step in a long description (an "AWS security group") no longer labels an exposed service as cloud data exposure. A new "Exposed internet service" playbook covers services that answer from the internet (outside check findings, admin access on internet-facing interfaces, Exploit Public-Facing Application).

## [1.101.0] - 2026-12-13

### Added
- Cyber Threats > alert: a Risk section in the who, what, when, where, why panel, so a SOC analyst can tell someone else what the alert means.
  - It shows what a threat actor could do and what would make that real, with next steps. These come from fixed, reviewable playbooks, not an AI guess. The playbooks cover password guessing and lockouts, application consent, mailbox rules and forwarding, security tool changes, privilege changes, cloud exposure, attacks let through, connections to known-bad addresses, malicious software and policy violations. Any other alert falls back to its MITRE tactic.
  - A level (Low, Medium, High, Critical) starts at the tool's severity and moves only for facts it lists:
    - raised by a sign-in accepted around the alert, an account in an admin group, a service account, or a device that allows admin sign-in from the internet;
    - lowered when every attempt was rejected, every account is disabled, no account tried exists, or the tool says it stopped the activity.
  - A paragraph ready to paste into a message, with a copy button.
- The alert PDF opens with the risk and the people involved. It uses the follow-up lookup only from its saved copy, so printing never runs a search.

## [1.100.0] - 2026-12-13

### Added
- Cyber Threats > alert: a "Who, what, when, where, why" panel at the top of every alert, from every source.
  - **Who:** each account the alert names, the accounts it saw tried, the EDR's user, and the person last signed in to each host it names. Each is matched to the directory: name, title, department, location, locked, disabled, service account, admin groups and last sign-in. Person details need identity.view; signed-in people need devices.people and follow device scope.
  - **When:** first and last seen, and how many times. **Where:** each address (internet or private, with the owning network and AS number for public ones) and each host, marked when it is one of your FortiGates. **Why:** the rule, the tool's reason, MITRE ATT&CK, whether it came from the internet, and any named FortiGate that allows admin sign-in on an internet-facing interface.
- For a RADIUS (Microsoft NPS) lockout or failure with an account, one read-only follow-up search, run through the hunt's SPL gate, in the indexes the hunt's data map found NPS logs in (never index=*). The NPS log keeps the caller's address and the device on a different line of the same session, so the alert can't carry them. The panel shows:
  - where each attempt came from, with its network;
  - the device it was meant for, with the RADIUS client's name and its own address, and that FortiGate's internet and private addresses;
  - whether any sign-in was accepted;
  - how many accounts each internet caller tried in the last day.
  The result is kept 6 hours, and "Look again" is allowed after 10 minutes.
- The Cyber Threats alert list shows the account an alert names under its device.

### Changed
- External IP Addresses: "Add public ranges" and "Outside check" are folded away behind an "Edit settings" button, shown only to people who may change them.

## [1.99.0] - 2026-12-13

### Added
- **Devices behind a public address.** On External IP Addresses, a row's device count opens a window with the public address (its ISP and AS number) at the top, then each device the EDR saw behind it in the last 24 hours: computer (linked to the device), logged-in user, private RFC 1918 address, and that person's title and UPN from the directory, matched by sAMAccountName, DOMAIN\name or UPN. A range shows which of its addresses each device used. Only rows the list shows and devices the viewer may see; title and UPN only for people who may view identity data; anything else is the same "not found". At most 500 devices.

### Fixed
- **Upgrade backups on the Maintenance page.** The backup `install.sh --upgrade` makes first showed as "Copied in" with an unknown password, because only backups the maintenance agent made were recorded. It's now listed as "Before an upgrade", with the server password (or its own, when one was given), under the agent's lock. The newest 3 upgrade backups are kept and older ones removed (each is a full copy); daily, manual, safety and uploaded backups are untouched. Backups made by earlier upgrades stay listed as "Copied in".

## [1.98.0] - 2026-12-13

### Added
- **Outside check.** External IP Addresses has an Outside check panel for admins (cloud.surface): once a day, or on Run now (at most every 15 minutes), the CTEM server checks from outside the network which ports answer on the addresses the list shows as ours right now: live FortiGate WAN links, offices, cloud addresses, and added ranges up to /28. Never an address typed in for it. TCP is a plain connect, closed at once. UDP has its own line and sends one harmless, well-formed request per supported service (DNS, NTP, NetBIOS name status, IKE and IKE over NAT-T, SSDP, STUN, memcached version), counting only a reply, since a silent UDP port may be open or filtered. SNMP is never asked: that needs a community string, which is a password guess. Off until an admin turns it on; every change and every manual run is in the audit log. What answered shows in the Open to the internet column ("Answers from outside") and in the CSV, and the Open to the internet filter includes it.
- **Shodan integration.** Settings > Integrations > Shodan (read only): one host lookup per current public address of ours, about one a second (no query credits), keeping only the open ports, the CVE ids Shodan lists and when it last saw the address. Shown next to the outside check, in the CSV, and in the Open to the internet filter. Shodan takes its key in the URL, so CTEM blanks keys and signed links in its HTTP log lines.
- **Shipper 1.10.1: FortiGates with VDOMs.** A FortiGate with VDOMs answers FortiManager's live status request with one response per VDOM; the shipper read only a single response, so those FortiGates (typically data-center and cloud firewalls) showed no WAN links. Every VDOM's interfaces are read now, and a VDOM that refuses is reported as an error, never as old addresses. `open-ctem-collector fortimanager-check` is in the helper (it was missing), and takes `--device NAME` to check one FortiGate, still printing only counts and shapes, never addresses. Upgrade the shipper with `--upgrade`.

### Fixed
- Link type chips on External IP Addresses used styles that didn't exist; they're colored now. "Space Exploration Technologies" (how MaxMind names Starlink) counts as Satellite.

## [1.97.0] - 2026-12-13

### Added
- **ISP names from MaxMind GeoLite2 ASN.** A new integration, MaxMind GeoLite2 ASN (free; an account ID and license key), downloads MaxMind's database of which network carries each public address, on the schedule you set (weekly is plenty). CTEM fetches the published SHA-256 first and downloads only when it changed, checks the download against it, reads the database file in memory and keeps one copy in its own database for the app and workers. The account credentials go to MaxMind only and never follow a redirect to its storage. External IP Addresses then names each address's ISP and shows its AS number (on hover, and in the CSV as a new ASN column), looked up locally: no address is sent anywhere. The link type comes from that name. The registries' RDAP data still says who each block is registered to, and names the ISP when no MaxMind database is set up.

### Changed
- A saved field named license_key is treated as a secret (never sent back to the browser), like other keys.

## [1.96.1] - 2026-12-13

### Fixed
- **Shippers: a fifth source couldn't be added.** A shipper was limited to four sources, so adding FortiManager (or any fifth source) to a shipper that already had four was refused. A shipper can now carry one of each source type. Unknown source types are still refused.
- **Shippers: readable errors.** When the server refused a shipper's settings, the page showed "[object Object]". It now shows the reason.

## [1.96.0] - 2026-12-13

### Added
- **Attack Surface: ISP and link type.** Each address shows its ISP. When an ISP registered the block in its customer's name (ARIN REASSIGNED, RIPE ASSIGNED PA, APNIC ASSIGNED NON-PORTABLE), the ISP is the holder of the block above it, found with the registries' standard "up" search (RFC 9910), at most two steps, and a parent already looked up is reused. A block a company holds on its own names no ISP: it's left blank, never guessed. The link type (Wired, Cellular or Satellite) comes from the ISP's name. Filter by link type, search by ISP, and both are in the CSV export. Only the regional registries are asked, as before, and the walk counts toward the same paced daily lookups. Addresses looked up before this release get their ISP at their 30-day refresh.
- **Sites: sortable columns and CSV export.** Click any column of Places or Subnets to sort (again to reverse); coverage columns sort by their share of the place's assets. Export CSV on each gives the same rows, with each tool's count and percentage, limited to the assets the viewer may see.

## [1.95.0] - 2026-12-13

### Added
- **FortiManager on the shipper** (shipper 1.10.0, Settings > Shippers): every managed FortiGate and the **live** address of each WAN link, read through FortiManager.
  - Reads only. JSON-RPC `get` on the device list and each FortiGate's interface and admin-port settings, and FortiManager's proxy with action `get` on the FortiGate's interface status page. The box refuses every other call before it is sent: no set, add, update or delete, no workspace lock, install or script, nothing else through the proxy.
  - Live addresses only: a DHCP, PPPoE, LTE or Starlink link's address comes from what the FortiGate reports now, never from saved settings. A FortiGate that doesn't answer is shown as offline with no addresses, and a link it stops reporting drops off at the end of the run.
  - Each link shows the admin access its settings allow on it (HTTPS, SSH, FGFM, HTTP, Telnet, SNMP); a WAN link that allows admin access is counted as open to the internet.
  - Device passwords and keys FortiManager holds are never requested. The API key is sealed to the shipper like its other secrets, sent in the Authorization header only, and the FortiManager address and ADOMs need approval on the box.
  - `open-ctem-collector fortimanager-check` on the box shows what the API admin can read (version, ADOM and FortiGate counts, the shape of one live answer) without sending anything to CTEM.
- **Attack Surface: source tags.** Every row shows which sources saw it: CS (EDR), ZS (Zscaler), FG (FortiGate), AWS, AZ, OCI, Added. Filter by a tag, or by "only this source" to find, for example, WAN links no person's device reports through.
- **Attack Surface: offices from Zscaler.** The real client ISP address Zscaler logs for each person (ZIA web and ZPA app logs in Splunk, as Zscaler's Splunk add-on names them) counts toward an office alongside the EDR's view, once an hour over the last 24 hours. Only the address, the number of people and when it was last seen are kept, never who. Zscaler's own egress and proxy addresses never count.
- An office address that is a FortiGate WAN link folds into that link's row with its people and tags. A FortiGate link inside a range an admin added is tagged Added.

### Changed
- Attack Surface: a cloud security proxy's egress is recognized by who the regional registries say holds the address (Zscaler, Netskope, Cloudflare, Palo Alto Networks, Cisco Umbrella and similar), not a built-in list of ranges, so a provider's new ranges are left out of offices too. An office address waits for its registration lookup before it can be told apart.
- Attack Surface has its own sidebar section, EAS (External Attack Surface): External IP Addresses, with Offices, Firewall WAN Links, Cloud and Open to the Internet opening the list already filtered. The page is titled External IP Addresses.
- Threat Curated Rules: a Splunk rule may use regular expression escapes (`\s`, `\.`, `\x40`, `\\`), so rules that parse fields with `rex` and `match()` can be saved. A rule is still refused when it holds a `DOMAIN\user` name, a mailbox, an address or an id, including one written with escapes (`\x40` for @, `\.` for a dot).

## [1.94.0] - 2026-12-13

### Added
- **Attack Surface page** (sidebar, for people who can see Cloud): every public address and internet-facing name the organization has, in one list with a CSV export.
  - **Cloud:** the cloud connectors now bring in every public resource, not only instances:
    - **AWS:** load balancers (one row per load balancer, its interfaces grouped, its security groups and network ACLs evaluated like an instance's), NAT gateways, databases, functions and endpoints with a public address, from the network-interface list the connector already reads. CloudFront distributions and API Gateway APIs need `cloudfront:ListDistributions` and `apigateway:GET`; without them they're skipped with a warning on the integration card.
    - **Azure:** public IP addresses on Application Gateways, Azure Firewalls, VPN and ExpressRoute gateways, Bastion and NAT gateways, from the list the connector already reads.
    - **OCI:** reserved public IPs, NAT gateway addresses and public load balancers, under the read policy the connector already needs.
  - **Ranges you add:** admins paste public addresses or ranges (one per line with an optional label, or a firewall's interface export). Private addresses and anything wider than /22 are left out.
  - **Offices:** a public address that 3 or more people's devices go out from now (the EDR's view of each device's public address, counting only devices it saw in the last 24 hours, because public addresses change often) is listed as an office, with when it was last seen. Published egress ranges of cloud security proxies are left out. Admins can mark any other address not ours, and undo that.
  - **Registered to:** who each address's network block is registered to (the ISP, or the customer it reassigned the block to), with the block, its name and country, from the regional internet registries' public RDAP service. Looked up once a day for new addresses, one lookup per block, kept 30 days. Only the five registries' hosts are called, every redirect checked. Off with the other public feeds.
  - A new permission, `cloud.surface` (admins), adds and removes ranges and decides on shared addresses. Every change is audited.

## [1.93.0] - 2026-12-13

### Added
- Identity hunts over Okta's System Log, each raised on the Identity page with what was found and what to do, people named masked:
  - **Password spray followed by a successful sign-in:** one address fails the password of 10 or more accounts within an hour, and one of those accounts then signs in from it. An address where more than 3 accounts sign in (an office or VPN connection, where failures are typos) is left out.
  - **New MFA factor after someone else removed one:** a person's factor is removed by another person (the help desk, or an attacker with admin access), a new factor is enrolled within a day, and Okta scored the session that enrolled it as high risk, from a new country, or a new device from a new place. A help desk replacing a lost phone enrolls from the person's usual device and is not raised.
  - **Okta Verify push approved after repeated denials:** 2 or more denials within an hour, then an approval within the hour after (MFA fatigue).
  - **Account active after it was deactivated:** a sign-in or app access more than 5 minutes after the account was deactivated, for deactivations in the last 2 days.
  - **Network zone widened:** a person adds a range of 256 or more addresses to a network zone, or creates a zone that holds one. Only hashes of the ranges are kept between syncs, and a zone's first change after this release only records it.
  - **Sign-in policy turned off:** a person deactivates or deletes a sign-on, app access, MFA enrollment or password policy or rule (medium).
  - **Okta API token created** (medium).
  - **Dormant account signs in:** an account neither Okta nor Active Directory (the directory integration's last logon) saw for 90 days or more signs in to Okta; accounts created within 90 days are new, not dormant (medium).
  
  Every read is a GET of the System Log through the connector's allow-list and rate limit, at most 60 targeted reads per sync, from where the last sync stopped (a week back at most).

## [1.92.4] - 2026-12-12

### Added
- HuntStack answers every part of the question, the same way each time. In its first step it lists what the question asks and names the kind of question (an event on one machine, a file or program reported as malicious, data leaving or beaconing, one account's activity); each kind adds the parts an analyst always checks, such as the logon that started a session or what delivered a file. Every step shows which finished results measured which part. An answer that leaves a part unmeasured is sent back once, to measure it or to say it was not checked, and the page lists each part under **What was checked** with the results that measured it, or as not checked. Re-assessing an answer keeps the same parts.
- `python -m api.hunt.replay cases.json --runs 3`: replays HuntStack questions several times and scores each answer against the facts it must contain, to measure how consistent the investigation is before a change ships. Read-only; saves nothing; cases stay on the server.

### Changed
- A HuntStack search can set how many minutes either side of an event it reads (`around` with `minutes`, 1 to 240; 30 when not set).

## [1.92.3] - 2026-12-12

### Added
- HuntStack no longer loses a slow Splunk search. Each search runs as a Splunk search job with its own id. After 80 seconds the hunt goes on with the rows found so far and Splunk keeps running the search; up to 2 searches per hunt and 4 across all hunts are kept this way, and any past those are stopped with the rows found so far. A search that finishes while the hunt is still working replaces its rows so far before the AI's next step. One still running when the answer is written is checked every 30 seconds in the background, and its full rows go into the saved hunt when it finishes. Splunk stops a hunt search after 10 minutes and keeps what it found. The page says which searches are still running and updates itself; when searches finished after the answer was written, the hunt's owner can **Re-assess the answer with all rows** (one AI call, no new searches), and the earlier answer stays visible beside the new one. open-ctem can read, stop or remove only search jobs it started itself.

### Fixed
- A stats search Splunk stopped at its time limit now returns the counts found so far instead of nothing: searches ask Splunk to summarize as they go.
- A one-shot Splunk search waits 20 seconds past Splunk's own time limit, so the rows found by then arrive instead of a timeout with nothing.

### Changed
- HuntStack looks around one event the way an analyst does: it finds the event's exact time and searches the minutes before and after it, not the whole range; it takes the time a command ran from its process-start event, not from a later command-history snapshot; it reads who was signed in from the logon events in the window; and it does not treat the machine's own public address, reported on every sensor event, as a remote party.

## [1.92.2] - 2026-12-12

### Changed
- HuntStack investigates a reported file or tool like an analyst: it searches the distinctive part of a name with a wildcard, so a mistyped or partial name still finds the file; it finds the field that names the endpoint (not the log forwarder) before filtering by machine; it shows a search can see a machine before saying something did not happen there, and never calls a report unsupported from zero rows alone; it reads a raw sensor event that names the file and the action as evidence; it does not treat a program as safe because it is installed, since a trusted updater writing a script into a Startup folder is a supply-chain case; it rates a confirmed autostart write on several machines at least high; and it follows the delivering program's downloads in the web gateway or proxy logs to every machine that fetched them.

## [1.92.1] - 2026-12-12

### Added
- Serious findings an analyst adds by hand: an administrator adds a finding with its evidence tables on the server (`python -m api.hunt.watch_kept add|list|drop`, audited, no web route). It goes through the same clean-up as the AI's findings, so it names only hosts, people and addresses its own evidence holds; it stays first on the dashboard's Serious findings and Threat Hunt > Watch through every hourly run until someone closes it (dropped two weeks after closing); and it is raised as a Cyber Threats alert from source open-ctem (chip CTEM), with what happened, why it matters and what to do next, detected at the time the activity was seen.

### Fixed
- HuntStack: a Splunk search stopped at its time limit came back with what it had so far, often nothing, and read as "nothing found": on a busy index a 7-day hunt could report no beaconing or data leaving without having measured either. Such a search is now marked as stopped and never counts as an empty result, and one cut off over the whole range runs again over the last 24 hours, then the last 4 hours, with the answer saying which window it measured.
- HuntStack: when the AI planned a search but left out the action's type, the search was skipped, and a step whose actions were all skipped ended the hunt early. The type is now read from the action's shape (every action still passes the same checks), and when every action in a step is refused, the AI is told why and tries again (up to twice in a row).
- HuntStack: an answer given before any search measured the logs is sent back once, since lookups that find nothing cannot show that something did not happen; the summary says what was not checked rather than calling it not found.
- HuntStack: a field inventory from the discovery step is no longer shown as the answer table, and the fields of one index are fetched once per hunt.

### Changed
- HuntStack works questions about data leaving and beaconing the way an analyst does: bytes sent rather than event counts, uploads rather than downloads, the gap between connections and how much it varies, then the machines and process behind it. It checks port, protocol and how many machines share a destination before calling a fixed interval beaconing (time sync, DNS, monitoring and vendor call-home are routine, and one long-lived connection is not many), and rates severity high or suggests containment only on evidence of something malicious, never timing alone. Up to 8 steps (was 6), still within the same time limit.

## [1.92.0] - 2026-12-12

### Added
- Threat Hunt keeps every finished hunt: it is saved encrypted under an unguessable id and its link (`/hunt?h=...`) opens it again later with everything it found, including the AI's work, after the one-day task result is gone. Its CSV downloads, reports and containment list keep working. **Your recent hunts** lists them. Only the person who ran a hunt can open it. Saved hunts are kept 180 days, or as long as a Cyber Incident uses one.
- Cyber Threats > **Cyber Incidents** (new permission "Cyber Incidents", cyber by default): the response team's record of a case, worked through PICERL in separate tabs (Preparation, Identification, Containment, Eradication, Recovery, Lessons learned) plus Overview and Activity. Each phase holds tasks (open, done or not needed, with who closed them and when), notes, findings, evidence and files. Every change is in the Audit Log and the incident's Activity tab, without the words people wrote, which stay encrypted. **After-action report (PDF)** with the organization's branding: executive summary, progress per phase, every task's outcome, notes, findings and files with their SHA-256, and the activity log.
- **Make a Cyber Incident** from a Cyber Threats alert (what the tool reported, with tasks to confirm it and to decide on containing its host), from a whole hunt or from one of its findings. From a HuntStack hunt, its verdict, impact, indicators and suggested actions come along, each suggestion filed under the PICERL phase its words point to and marked AI-suggested under a banner that a person must review and decide; open-ctem never acts on any system.
- Incident files: PDF, PNG, JPEG, Office (docx, xlsx, pptx) and UTF-8 text (txt, csv, log, json, md), up to 8 MB and 50 per incident, checked against their extension's file signature, encrypted at rest and always downloaded, never opened in the browser.

### Fixed
- HuntStack: clicking a follow-up question could also start a second hunt with the previous question, because another part of the Hunt page read the same button attribute. The follow-up buttons now use their own, and a test keeps them apart.

## [1.91.0] - 2026-12-12

### Added
- Attack maps keep every box on the screen: zooming in (+, Ctrl+wheel or a pinch) makes the boxes and their text bigger and lays the map out again to fit, tightening the spacing before anything is pushed off; only when nothing more fits does it close in on a spot. Drag a box to move it (its links follow, and it keeps its place when the map is laid out again); the fit button tidies everything back.
- Cyber Threats: a **Roll up** picker. *Same host and day* (the default) works as before; *Same detection, all hosts* makes each detection one row with a count bubble showing how many alerts and hosts it covers, and clicking the bubble shows them all; *No roll-up* lists every alert.

### Changed
- Attack maps (Threat Hunt findings, the hourly Watch, alert pages): full screen gives the map the whole screen, with the step cards hidden; a **Steps** button there shows them beside the map again.
- Cyber Threats says it is loading: a spinner and "Loading cyber threats..." while the list loads, the rows dimmed while a sort, filter or page change is on its way, and a note when a big list takes more than a few seconds, so an empty table is never mistaken for no threats.
- Cyber Threats sorts and pages faster: the alerts read and normalized for the list are reused until an alert is added, changed or removed (and for at most a minute), instead of being read again on every click. Each request still gets its own copy, so one person's marks never reach another's list.

## [1.90.0] - 2026-12-12

### Added
- Threat Hunt: HuntStack, a checkbox for people with the new "Threat hunt: HuntStack" permission (cyber by default, needs an AI integration). The AI works the question like an analyst, over several steps: it finds which Splunk indexes and sourcetypes hold data for the time range, checks fields before searching, runs up to three searches at once alongside open-ctem's own data (EDR alerts and events, threat intel, software, IP history, tool coverage, cloud assets), pulls clues (hosts, accounts, IPs, hashes, domains, processes) out of what it finds, follows them across sources, joins results on a host, user or IP, and works out the impact. It ends with a verdict, severity, whether the activity was blocked, the affected hosts and accounts, recommended actions and follow-up questions you can run with one click. Searches stay read-only and within the sources picked on the page; a time range in the question is used when it fits the 31-day cap. A live panel shows each step, the clues so far, elapsed time and an estimate of the time left. Limits: 6 steps, 15 Splunk searches, about 7 minutes, one run per person and two at once in all.
- HuntStack: a clue, an affected host or an affected account is kept only when a returned result holds it, so text in a log cannot plant one.
- HuntStack: "Hosts that may need containing" lists the affected hosts you may see, with their EDR, whether each is already contained, when its sensor last checked in and whether it faces the internet. With CrowdStrike connected, one link opens the hosts not yet contained in the Falcon console for a person to review and contain, and another opens the contained ones for a person to review and lift containment. open-ctem never contains a host or lifts containment on its own; a test fails the build if code ever calls an EDR containment action.
- HuntStack: every set of suggested actions carries a banner saying it was written by an AI model (LLM) and that a person must review and decide.
- HuntStack: Generate leadership report (PDF) with the organization's branding: executive summary with risk level, verdict, severity and outcome, a 5x5 likelihood by impact risk matrix with the case plotted, key findings, affected hosts and accounts, the hosts that may need containing, timeline, indicators, recommendations, and an appendix with how the investigation ran and the answer's rows. It carries the same human-in-the-loop notice.

### Changed
- Threat Hunt stays on the question: a specific question no longer runs the Threat Curated Rules or plans lookups in every source; a general sweep ("anything bad this week?") still does. Saved plans made before this are planned again once.

## [1.89.0] - 2026-12-12

### Added
- Threat Hunt: every lookup has a Download CSV button with all of its rows, not only the first 100 the page shows (your own hunts and the shared hourly check only; anything else is a 404; cells that start with = + - @ are made safe for spreadsheets). A question that asks for data, such as a list of hosts, now shows the rows it found instead of only "Nothing suspicious".
- Alert rules: an admin may set an accepted or suppressed alert's end date up to 3 years out; everyone else keeps 1 year. The server enforces the limit; the date picker follows it.

## [1.88.4] - 2026-12-12

### Changed
- **No patch history no longer hides a machine that isn't patching.** In *Stale patching with patchable vulnerabilities*, a workstation whose patch agent reports no install history at all was always counted as unknown. Now the scanner decides: if it has shown the machine missing an operating system update (a Windows cumulative update, a macOS or Linux kernel update) for longer than the patch window, the machine is listed as critical and fails the check. Application updates don't count.
- **Patch agent coverage shows when each machine was really last online.** Each row now has the newest contact from any tool and which tool made it, plus every tool's own last contact, so a machine the EDR saw this morning no longer looks like it was last seen weeks ago because the scanner and directory are behind. Online is judged the same way: only a tool's own contact counts (an EDR heartbeat, an agent check-in, a sign-in). A new column says when the EDR has the machine network-contained, which can explain why the patch agent can't reach it.

### Fixed
- **Patch agent coverage called a machine "not installed" when the agent had dropped it.** A workstation the patch agent reported before but no longer lists now shows "no longer listed by" the agent, with its last check-in, and is counted with the agents that stopped reporting; "not installed" means the agent never reported it.
- **A check's item list showed "last seen" columns as a date only, and a bare date could show as the day before.** Last-seen, last-logon and first-detected columns now show the date and time in your time zone, and a date without a time stays on its own day instead of shifting back a day west of UTC.

## [1.88.3] - 2026-12-12

### Fixed
- **`startup_ctem.sh --help` printed a line of the script after its usage.**

## [1.88.2] - 2026-12-12

### Changed
- **`startup_ctem.sh` is safe on a running open-ctem.** It starts only what is down and never restarts a running service just because it can. A running service on an older image or settings is switched only once the worker is idle (no sync, no job), with the scheduler paused, waiting up to 15 minutes (`--wait N`, `--now`); if the worker is still busy, nothing running is touched and the scheduler resumes.

### Removed
- **`upgrade.sh`.** It only ran `upgrade_ctem.sh`; use that (same options). A server still on an older version upgrades with its own `upgrade.sh` once, and has `upgrade_ctem.sh` from then on.

## [1.88.1] - 2026-12-12

### Fixed
- **`startup_ctem.sh --status` printed nothing.** Reading the version from a service that has no app code (the database, Redis, the web front door) failed, and the script's strict error mode ended it there without a message. Those services now show without a version, and a service that disappears while being checked no longer ends the script.

## [1.88.0] - 2026-12-12

### Added
- **`shutdown_ctem.sh` and `startup_ctem.sh`.** Shutdown pauses the scheduler, waits up to 15 minutes for running syncs and jobs to finish (`--wait N`, `--now`), then stops the web front door first and the database last with up to 3 minutes to write to disk; open-ctem then stays off, even across a reboot, until startup. Startup starts every service from the images on the server, recreates any whose image or settings changed, waits until all are healthy and the app answers `/health`, and lists each service's state and version, warning when versions differ or a `ctem-*` host service has failed. `startup_ctem.sh --status` only reports.

### Changed
- **The upgrade waits for the worker, not only for syncs.** `upgrade_ctem.sh` (what `upgrade.sh` now runs, same options) pauses the scheduler and waits up to 60 minutes until no sync and no job is running, so a restart never cuts off the processing that follows a sync. A worker that doesn't answer is never taken as idle. If it is still busy, nothing is upgraded and the scheduler resumes; otherwise the scheduler stays paused through the backup and rebuild, and restarts with the upgrade or on any failure. Uncommitted changes in the checkout are reported before anything waits.

## [1.87.0] - 2026-12-12

### Added
- **Authorized scanner types.** Each entry in Admin > Risk model > Authorized scanners is a Vulnerability scanner (the default, and what existing entries become) or a Pentest host. A vulnerability scanner's scan and discovery alerts are now filed under Suppressed, marked "Authorized scanner" with the reason, instead of only leaving Needs attention; its other detections stay in view, labeled, as before. Every alert whose recorded source is a pentest host is filed under Suppressed the same way. Hunts and the hourly check skip both. Never moved: critical alerts (by the tool, even when a rule lowered them), alerts that fire on the host itself, and alerts where only a SIEM's source field or the alert text names the host. Changing a type is audited.

## [1.86.0] - 2026-12-11

### Added
- **Hunt reads a time window from the question.** "What talked to 203.0.113.9 from 12/1/2026 11:00 PM to 11:56 PM Eastern" searches exactly that window, not the range picker's: every planned and follow-up Splunk search and the Threat Curated Rules. The AI only reads the words; the server checks the zone and the dates (in the past, end after start, at most 31 days, within ten years) before anything runs, and the answer shows the window in the named zone and in UTC. A zone that isn't named is read as UTC. A question with no date or time in it spends nothing extra.

### Fixed
- **Hunt's map of Splunk was empty on Splunk Cloud.** Splunk Cloud's index list reports zero events for every index to a search-only account, and the map skipped indexes with zero events, so the AI planned searches with no index, event type or field names. When every index reports zero, the indexes holding events now come from `eventcount`. Event types and their fields are now sampled from the last 7 days rather than all time, so mapping a very large index doesn't run to the search time limit every day.
- **"The server refused that."** on saving an alert rule now says which field and why (for example "Reason: write at least 10 characters"), and the form says so before sending when the reason is too short or the end date is empty.

## [1.85.1] - 2026-12-11

### Added
- A **URL** alert rule condition (contains), read from a SIEM notable's `url`, `http_url` or `uri` column, so a web proxy alert can be matched by the address it allowed. The rule form offers it.

### Security
- A Splunk notable that rolls up several events can list several values in one column. 1.85.0 used the first one, so a rule could match a harmless value and hide a different one rolled into the same notable. A column listing more than one value now counts as not recorded (the condition never matches), values are compared in full before the 400-character cap, and such a column never falls through to another column name.

## [1.85.0] - 2026-12-11

### Added
- Alert rule conditions on Splunk notables: a notable's process, command line, parent process, file and SHA-256 now come from its own columns (Splunk CIM names such as `process`, `process_name`, `parent_process_name`, `file_path`, `process_hash`, and EDR add-on names such as `CommandLine`, `ImageFileName`, `ParentBaseFileName`, Sysmon `Hashes`), so "Command line contains", Process, Parent, File and Hash conditions work on them as they do on EDR alerts. "Make a rule for alerts like this" offers those values, and hunt evidence shows them. The description is still never read: a command line that appears only in the notable's description sentence doesn't count. An EDR alert's own detail still wins over any column, and a critical alert still needs a host and one program, file or hash before a rule can hide it. Your SPL Query must return these columns for rules to use them.

## [1.84.2] - 2026-12-11

Shipper 1.9.2.

### Fixed
- Shipper `--upgrade` (local script mode) now rewrites the `open-ctem-collector` command along with the code. Before, a box installed before `set-url` and `probe` existed kept its old command, so `open-ctem-collector set-url URL` printed the usage line instead of moving the shipper to CTEM's new address. Docker mode already rewrote it.
- The shipper installer exited 1 after a clean `--uninstall`: its cleanup step ended on a false test when nothing had been unpacked.

## [1.84.1] - 2026-12-10

### Fixed
- **IP address history missed an address a device really used.** An asset keeps one address on its record, and the scanner's pick wins, so a laptop with two network adapters (home Wi-Fi and a VPN or tunnel) had only one of them recorded, and a lookup for the other (the one the EDR, firewall and proxy logs show) found nothing. Each asset now keeps the address its EDR (CrowdStrike Falcon), endpoint agent (Tanium) and scanner (Rapid7 InsightVM) last reported, with that tool's own contact time, and the hourly history records every one of them reported in the last 3 hours as its own span, labeled with the tool that saw it. The address on the asset's record doesn't change. Addresses are checked before they're kept (no loopback, link-local or malformed values) and stored encrypted. History from before the upgrade can't be filled in.

## [1.84.0] - 2026-12-10

### Added
- Investigate explains a script that Windows runs from a Startup folder at sign-in. It checks the EDR's own events, never the alert's text: the alert is about the script host and is one of the script's runs (not one of many runs together); every program the script started is software Approved in CTEM on that computer, from its install folder, with the same file and command line every time, and is not a program that runs whatever it's handed (a shell, script engine, interpreter or browser); when that install folder is one the user can write to, the same file is on at least 10 other computers; the script host itself did nothing else (no network, files, registry, Windows automation or other programs), nothing started from WMI and no shell or script program started from Explorer within seconds of a run; the same script ran at sign-in on at least 3 earlier days; the script host is the Windows program, common across the fleet; and when the EDR still knows who wrote that exact file, it was the same software. When all hold, and nothing else about the alert needs a person, the verdict is "Routine: (software) starts at sign-in" and exactly those runs no longer count as a pasted command. It is advice for the person reading the alert: nothing is closed or hidden on its own. A search that came back short, or a check it can't do, says "can't tell". What can't be seen (who wrote the script, its text, work handed to other Windows services, what the started program does next) is said, not guessed.
- Investigate explains a firewall intrusion prevention alert that names only a source (no host): the signatures it hit, the destinations and ports, whether the firewall let it through or blocked it, which firewall, the vendor's advisory, and how many hosts and ports the source reached that day (a scan or a single attempt). Both ends are named from your inventory. A listed authorized scanner is said by name, and called likely routine only when the source also scanned many hosts or ports (an address alone can be forged). "Blocked" means Splunk counted every one of the source's intrusion events that hour as blocked. It reads the standard intrusion fields most firewalls send to Splunk, with common vendor names as a fallback.
- Each of these opens with a plain-language write-up: a one-line verdict, what happened, the evidence, what couldn't be seen, and what to check by hand, then each check as met, not met or unknown.

### Fixed
- Investigate's search of the host's events could miss a shell or script started from Explorer or a browser on a busy computer: hundreds of temporary script files written in the same hour filled its rows first. Program starts and file or registry writes are now searched apart, each only for what the checks read.
- Investigate read a Splunk search that Splunk stopped early (its time limit) or that reported an error as a complete answer. For Investigate it is now a failed search, and when the host's own program-start or file-write search fails or hits its row limit, the verdict is "can't tell", never "nothing ran". Other searches (hunts, notables) keep the rows they get, as before.
- An IPv6 address with a zone suffix is no longer accepted where CTEM reads an address (rule conditions, authorized scanners, the new firewall checks).

## [1.83.1] - 2026-12-10

### Fixed
- Threat hunt > Who and what was involved: a person the hunt shows by display name ("Rice, Jane", "Jane Doe <jdoe@acme.example>") opened with "that name has characters we don't search on". CTEM now looks the name up in the directory and opens the profile by that person's sign-in name, showing both. When nobody, or more than one person, has that name it says so instead of guessing.

## [1.83.0] - 2026-12-10

### Added
- Alert rules take conditions: rows of field, test and value that must all match. Fields are source and destination IP, source and destination host, user, process, parent process, command line, file, process hash and the tool's severity; tests are is, is one of, contains (command line and file) and is in network (a /16 or narrower). Values are read only from what the security tool recorded in its own fields (a firewall's source and destination, a SIEM notable's src, dest and user, an EDR alert's process detail), never from the description. A field the tool didn't record never matches. The form fills in what the alert recorded and offers the rest as one-click additions.
- A match preview while making a rule: how many alerts in the last 30 days it would cover, on how many hosts, with the newest listed and linked.
- Cyber Threats > Alert rules: every accept, suppress and severity rule in one list, with who made it and why, its conditions in words, hits and last hit, and its end date. Filter by Needs review (ending within 14 days, or on for a month and matching nothing in the last month), On, Ending soon, Not matching anything, Ended or Turned off, and by action. Renew, turn off, turn on or remove from the list.
- Renewing a rule pushes out its end date under the same limits as making it (a high or critical detection at most 30 days, a rule on more than one host needs an admin); who renewed it and when is kept and audited.
- Admin > Risk model > Authorized scanners (admins, audited): your vulnerability scanners and pentest hosts, each an internal address or a range of up to 16, and/or its host name, with a label. Network scan alerts whose source, as the firewall or segmentation tool recorded it, is a listed scanner, and a scanner's own outbound port scan alerts, leave Needs attention marked "Scanning or discovery from your authorized scanner (label)", and hunts skip them. Host names match exactly. Everything else from a scanner (account or group discovery, exploit attempts, a SIEM notable naming it as the source) stays in front of a person with the label. Alerts that fire on the scanner itself, and critical alerts, are never moved. Investigations say when an alert came from a listed scanner.
- Software > a title > Get more info (when an AI integration is on): an AI-written profile with privacy and data risks first (a risk rating, the maker and where it is based, the laws that can reach its data, what it sends out, known security and privacy issues, settings that cut the risk, and safer choices), then what it is, what's in it and key points. The AI is given the title, vendor and version numbers only, never hosts, people or counts; what CTEM knows (computers, versions, the approval decision) is shown beside it and not sent. Kept per title with its date and marked as AI-written; Refresh asks again. Limited to 20 a person an hour, audited, for people who may read Software and only about titles on assets they may see.

### Changed
- The alert page's rule panel is now "Make a rule for alerts like this", with plain wording on what a rule covers and a link to Alert rules.

## [1.82.0] - 2026-12-10

### Added
- **Alert rules can suppress or re-rate, not only accept.** From an alert, Accept, suppress or re-rate alerts like this makes one rule for this alert and every future one that matches. The detection can be the alert's exact name or the same detection from any address or host (its addresses and host become `*`, so "Connection from a known malware address (*) to *" covers every address). Narrow it to one host, to one address the alert names, or by process, parent, file or hash. Then pick what it does: **Accept** (stays in the list, raises no hunt, hourly-check or SIEM findings), **Suppress** (that, and hidden from the list; it shows under Suppressed as "Suppressed by rule" with the rule's reason) or **Change severity** (stays in the list at the severity you set, with the tool's own beside it; hunts read it at the new severity). The same limits as accepting apply: a cyber user names a host, a critical detection needs one host and one process, file or hash, and a high or critical one is limited to 30 days. Raising a severity is never limited. Every change is audited.
- **Routine activity leaves Needs attention on its own, only on evidence.** Two built-in checks give a "benign (expected)" verdict with its reason; the alerts stay under All alerts, and hunts skip them. A rule people write still wins.
  - A shadow copy deletion (Inhibit System Recovery) whose programs run from where Windows servicing, an installer bundle or a driver installer lives, judged on each program's own file path (never its command line), started by the real service manager and running as the system account where ordinary users could also write. It is cleared only with no warning sign, Falcon rating the exact file common, and an independent witness that an install happened: downloads from software update services in that window (from the alert's investigation, run in the background for these alerts) or a patch installed that day. The same file on other computers is shown as context only, since a rollout and a worm look alike. The investigation also checks, by the file's hash across the fleet, that it isn't a renamed system tool (a copy of PowerShell, cmd or the like) and that it runs from the drive Windows runs from; a command line with script-host arguments (encoded commands, downloads, web addresses) never counts. Each alert in a rolled-up row must pass, and a built-in check never takes a critical alert out of view.
  - A low or medium port scan the tool says is aimed at this host from elsewhere (a port probe), with no other kind of detection on that host that day, from any tool. A scan inside a chain of detections, a high or critical one, one the host itself is running (such as GuardDuty's Recon:EC2/Portscan) or one with no direction given stays; an authorized scanner is settled with a rule for that host.
- **Trusted networks (Admin > Risk model).** Admins list the company's own public addresses, such as office and VPN internet addresses (one per line, /16 or narrower, never an internal range; audited). A sign-in alert that succeeded from one reads "Likely the person: the sign-in succeeded from your company's trusted network", it leaves hunts like other sign-ins judged the person's own, and a hunt is told the address is the company's.

### Changed
- **Admin > Risk model fills the page and splits into sections.** Risk model, Cloud accounts and Trusted networks each have their own tab (kept in the link, such as /admin#risk/trusted), the model's settings sit side by side on wide screens, and Save stays in view at the bottom.
- **The Priority Calculator reads a web app scanner's CVSS vector.** A CVSS 3 vector sent without its "CVSS:3.x/" label (every base metric present, including the ones CVSS 2 lacks) now fills Automatable and Technical impact, labeled "CVSS vector" and used only when neither your pentest nor CISA rates the finding. A CVSS 2 vector is never read that way.
- **A host named only by its cloud ID shows its name.** An alert that names an instance only by its ID (for example an AWS finding about `i-0abc...`) shows the CTEM device linked to that instance in the cloud inventory, else the instance's name tag, with the ID beside it, in the list, the alert page, hunts and rules. Rules written for the name, the short name or the ID all match.

### Fixed
- **Alert rules for one address match it only where the rule names it.** The address stays in the detection's name ("Connection from 192.0.2.5 to *"), so a rule for a scanner's outbound connections never hides a connection from elsewhere to the scanner, and an address written in an alert's description or command line never matches.
- **A severity rule never lowers a worse alert than it was checked for.** A rule that only raised a detection's severity when it was made can't later lower a high one, and lowering a high alert needs a named host (a critical one also a process, file or hash), the same as hiding it. The alert page and the list apply rules in the same order.
- **A cloud instance's name tag can't borrow another host's rules.** Rules match a cloud resource by its ID or the computer it is linked to; a name taken from a tag, which anyone who may tag the instance can set, is shown only.
- **Run key changes are judged on every path in them.** A value is routine only when its program sits where installed software lives and every path in its arguments does too; writable Windows folders, "..", script hosts and build tools (cmd, MSBuild, rundll32, conhost and the like) are unusual. The value is saved on its own; an older record is never read as routine.
- **The trusted network verdict needs the whole story from there.** A sign-in alert reads as the person's own only when the sign-in succeeded from a trusted network and the failed tries came from it (or the same address) too; guesses from elsewhere are still judged as before, and failures alone never read as the person.
- **Hunts never skip a critical alert as routine**, and judge an alert at the severity a rule set. A severity rule that lowers alerts never lowers one worse than those it was checked against when made. Rules written for a tool's own wording still match after a cloud ID is shown with its name.
- **Investigate called a software update an "Immediate threat".** Any Run key change near the alert made it an immediate threat, though installs and updates set Run keys all the time (an installer's cache, Program Files, Windows). Run key changes are now split: one an install or update sets (or clears) is listed as routine and never raises the verdict; one that starts something from a user or temp folder, a script host, a web address or an unknown place still does.
- **Investigate's "same detection" count could count a word, not the detection.** For a web alert named like "Web threat allowed: suspicious", it searched for the word "suspicious" and reported every proxy event with that word (thousands of events, hundreds of people) as the same detection. It now counts the people and hosts that reached the flagged site; a generic threat name alone (suspicious, malicious, phishing and the like) is never counted.
- **Investigate names new software as the likely cause.** Software first seen on the host in the week before the alert that isn't approved in Software, on three computers or fewer (or marked Unauthorized), turns the verdict into "Review new software on this host", naming it with when it arrived and how many computers have it, and asks whether it was meant to be installed and to remove it through software management, instead of containing hosts.
- **A detection that reached many people** (the same site for 20 or more people or 10 or more hosts in 7 days) with nothing unusual on the host reads "Widespread: likely a common app or site", with steps to settle it once by a rule, never to contain hosts.

## [1.81.1] - 2026-12-10

### Changed
- **Threat hunts and investigations no longer read Grip's identity alerts.** Grip's brute-force alert fires on a few failed sign-in tries followed by a success, which is most often the person mistyping a password or a phone with an old saved one, so a hunt could write routine sign-ins up as account takeovers. Hunts now read only the identity provider's own detections (Okta's). Grip's alerts still show on the Identity page and still count toward each person's identity risk and the identity alert check.

## [1.81.0] - 2026-12-10

### Added
- **Device location.** A globe in an asset's info grid opens a map of where the device was last reported, with the nearest town and state, the distance to the nearest office and when it was read. Positions come from the Windows location service through Tanium's GPS Location sensor, with the Tanium card's new **Pull device location** on (off by default): only ready, allowed readings, never virtual machines, rounded to about 100 m, encrypted, latest only. The map outlines (Natural Earth, public domain) and towns (GeoNames, CC BY 4.0) ship with open-ctem and offices are learned from their desktops' positions, so no map service or geocoder ever sees a position. Without a position it shows the device's last public address, marked low confidence. Only admins, cyber and inventory (new permission `devices.location`) see it, and every look is audited.
- **Location in the asset info grid:** the office or city open-ctem placed the device in.

## [1.80.1] - 2026-12-10

### Fixed
- **Hourly and daily jobs run at fixed times.** The Watch, the daily risk rescore, snapshots, location inference, IP history and the duplicate-device merge ran on timers counted from when the scheduler started, and every deploy restarts it, so on a day with several deploys they kept being put off (the Watch, and the dashboard's serious findings with it, could go hours without a run). They now run at fixed minutes past the hour (the rescore at 04:15 UTC).
- **Sign-in alerts open-ctem judged the person's own no longer reach hunts or the Watch.** A brute-force alert whose failed tries came from the IP the person then signed in from, from their city, or from their phone (most "success after failed tries" alerts from SaaS identity tools) is left out of the evidence. The write-up had been told to trust that verdict but still called a company address many people share an attacker's. The Identity page still lists every alert, and those from another part of the country or another country still count.

## [1.80.0] - 2026-12-10

### Added
- **Investigate and Close on Watch findings.** On Threat Hunt > Watch, cyber and admin can run the same read-only Splunk searches as an alert's Investigate around a finding's first host, user and time (only values that pass their patterns are searched; internal addresses only), and close a finding for the whole team as a false positive, benign or a true positive with a note. Each close, reopen and investigation is in the Audit Log. A closed finding stays hidden while the Watch keeps seeing it; if it drops off and comes back later it shows again, marked as having been closed before. **Show closed findings** lists them with Reopen.
- **Exceptions on Threat Curated Rules.** An alert rule can carry an `unless` block: an alert meeting every condition in it doesn't count. Conditions are the alerting process (`process_any`), the start of a file name that process wrote (`files_written_any`) and how new the host was when the alert fired (`host_new_days`, 1 to 30, from when open-ctem first saw it). An exception needs two or more conditions, one of them a process or a file, and a malformed one is refused rather than trimmed. Missing detail or a host open-ctem doesn't know never counts as meeting a condition. For example, a sensor-tamper rule can leave out Windows Installer writing a trusted agent's installer on a machine built that day, while an uninstall, an older machine or any other process still fires. The Threat Rules page shows the exception in the rule's summary, and the rule framework file describes it.

### Fixed
- **Closed and suppressed alerts no longer raise Threat Curated Rule findings.** 1.79.1 left them out of hunt lookups, but the rules themselves still matched them, so a Watch finding built on alerts someone had closed came back at the next run.
- **Watch report, map and Suppress similar open the right finding.** They address a finding by its place in the stored Watch, which shifted when someone hid a finding; the Watch now sends each finding's own place.

## [1.79.1] - 2026-12-10

### Fixed
- **Attack map arrow labels are readable in dark mode.** Words on the arrows (such as "by") were drawn black on the dark background; they now use the theme's text color.
- **Closed and suppressed alerts no longer feed hunts or the Watch.** Like accepted alerts, an alert someone closed (in CTEM or in the EDR, including a close still on its way) or suppressed is left out of the evidence, so a finding built on alerts that were dealt with drops off at the next Watch run instead of coming back.
- **A closed CrowdStrike alert leaves Needs attention at once.** Through a shipper, a close reaches CrowdStrike at the shipper's next check-in (a few minutes), and until then the alert still showed as open, so people closed it again. It now counts as closed as soon as someone closes it, the alert page says it's on its way, and Reopen before it arrives cancels it; a close CrowdStrike refuses leaves the alert open.
- **Scrolling over an attack map scrolls the page.** On Threat Hunt, the alert page and pentest paths the map used to zoom on every mouse-wheel turn; it now zooms with the +/- buttons, Ctrl+scroll (Cmd+scroll on a Mac) or a trackpad pinch.
- **Threat Hunt no longer reports a missing EDR on code repositories, websites or cloud resources.** EDR runs only on computers and servers, so the hunt's device lookup shows EDR as not applicable for those, and asking for devices without EDR lists only machines that could run it. A hunt over open-ctem data had reported internet-facing repositories "with no EDR" as easy targets.
- **Threat Hunt weighs a sign-in alert the way open-ctem already judged it.** Each sign-in alert the hunt reads now says how many different people had sign-in alerts from the same IP in the last 30 days, and the write-up treats open-ctem's own check (the person mistyping, their phone, or tries from somewhere else) as the verdict unless other evidence contradicts it. An address many people share is read as an office, VPN or proxy, not an attacker, so routine mistyped passwords behind one company address are no longer written up as account takeovers.

## [1.79.0] - 2026-12-09

### Added
- **Pick which sources a hunt searches.** Threat Hunt shows a toggle for Splunk, each connected alert tool (such as CrowdStrike or Guardicore) and open-ctem data, all on by default. The server enforces the picks: an unticked source is never searched, its alerts are left out of lookups and Threat Curated Rules, and its tool isn't refreshed. A plan made for some of the sources isn't saved for reuse.
- **Scheduled Splunk rules raise alerts.** A Splunk Threat Curated Rule with `"notable": "hourly"` or `"daily"` also runs on its own, over the last hour or the last 24 hours, and each row it returns becomes an alert, up to 50 per run. The alert's id comes from the rule and the row's words, not its counts or times, so a finding that keeps showing up updates in place. Each rule runs by itself behind the hunt's read-only search rules, up to 20 rules an hour, one run at a time, and keeps at most 500 alerts (oldest go first). Changing the schedule doesn't make a new rule. The Rule framework file describes the field.
- **Cyber Threats opens on Needs attention.** A view switch picks Needs attention, All alerts or Suppressed, each with its count. Needs attention ranks open alerts from the last 14 days by severity, another tool alerting on the same host that day, the same detection on three or more hosts, and an internet-facing host, and leaves out closed, accepted and benign rows.
- **Repeats show as one row.** Alerts with the same tool, detection, host, day, status and severity roll up into one row with a count. Addresses and the host's own name are taken out of the title first, so a detection that names a different address each time still rolls up. Clicking a rolled-up row asks whether to see every repeat. Alerts with no title, host or description are no longer listed.
- **Select rows to close or suppress.** Tick rows (a rolled-up row brings all its repeats) to close them, CrowdStrike alerts in CrowdStrike in batches of 100 through the existing audited update and the rest in CTEM, or to suppress them. Suppressing hides alerts for the whole team, with an optional reason. Only cyber and admin can do it, each change is one Audit Log entry, and the Suppressed view shows who suppressed each alert and when, with Unsuppress.
- **Triage rules.** A Threat Curated Rule of kind `triage` gives every alert with one tool's exact detection pattern a verdict (escalate, investigate or benign) and a reason, at no AI cost. It can be narrowed by severity and by whether the host is internet-facing. The pattern must be generic: addresses and host names are written `<ip>` and `<host>`, and a rule naming a known host, user or address is refused. Test shows what it would settle over recent alerts.
- **Investigate on every alert.** One button runs read-only Splunk searches around the alert and answers what an analyst needs to act. It shows who and where (user, device owner, internal and public address, location) and the original event in full (category, rule, action, destination, sessions and bytes). It shows the sites the person used 15 minutes either side and the pages that led to the flagged address, such as a search engine, then a site, then the bot check that reached it. It shows how often the same detection hit other people in 7 days. It checks what ran on the host 30 minutes either side: a shell or script started from the Run dialog (the ClickFix paste) or by a browser, a file written to the Startup folder, a Run key change and a script saved to a person's Downloads. It ends with a verdict (Immediate threat, Investigate, or Low) and what to do. No AI is involved. It searches only the indexes the Splunk integration's SPL Query names, and every value put into a search is checked and quoted, then passes the hunt's read-only check. Only cyber and admin can run or read it, each run is in the Audit Log, and the answer is encrypted at rest and kept 30 days. It needs a Splunk integration CTEM searches directly.
- **Close on every alert, and for any tool from the list.** CrowdStrike alerts close in CrowdStrike as before. Alerts from tools CTEM only reads from close in CTEM, with a classification and an optional note, and the tool is never changed. Closing affects that alert only, never future ones. Closed alerts leave Needs attention, Reopen undoes it, and each change is in the Audit Log.
- **AI alert triage, off by default.** Admin > AI Usage turns it on and sets how many rows a run judges (1 to 50, 20 by default). Every 15 minutes one AI call judges the highest-ranked open rows that no triage rule settles, each pattern once, and the verdict is kept for 14 days. The AI sees the tool, the detection pattern with addresses and known names taken out, severity, MITRE data and counts: never command lines, users, paths or hashes. It stops at the AI limits. A verdict the AI is sure holds for every alert of that pattern becomes a triage rule that starts off, for an admin to review, so the same pattern needn't be paid for again. An AI benign verdict never drops a critical or high alert from Needs attention; only an enabled triage rule can.

### Changed
- **The Splunk integration's SPL Query is checked before it runs.** It now passes the same read-only rules as every hunt search when saved and before each sync: it starts with `search`, names its indexes and uses only reading commands. It can be up to 8,000 characters, so one query can cover every source. Splunk also stops the search when CTEM stops waiting for it.
- **Lighter Splunk syncs.** The index map and SPL catalog are rebuilt once a day, and the list of hosts sending logs once an hour, instead of on every sync. A sync every few minutes now runs only the alert query.
- **Tighter read-only search check.** A quoted phrase that holds both a pipe and a single quote is refused, so no reading of the quotes can turn the pipe into an extra command. Ordinary quoted pipes, such as a `rex` pattern, still work.
- **Alert lists keep the newest when they are very long.** Past 20,000 cached alerts, the oldest are left out instead of an arbitrary set.
- **Removed an unused method that could send events to Splunk.** The Splunk integration only reads from Splunk.
- **Accepting an alert is kept narrow.** Accept as expected hides every future alert that matches, so the server now refuses risky ones. Accepting a detection on more than one host needs an admin. A critical detection can only be accepted for one host and one process, file or hash, and an existing entry that isn't that narrow no longer hides a critical alert. A high or critical detection, or one CTEM has no alerts for yet, is accepted for at most 30 days, and extending or turning an entry back on meets the same limits. On the alert page it sits folded under a warning that points to Close.
- **Team-wide Suppress replaces the per-person Hide on Cyber Threats.** The page no longer uses each person's hidden list; the API's `hidden` filter still works.
- **Old Splunk alerts are removed.** Splunk alerts that haven't been seen again for 90 days are deleted each night (app setting `splunk_alert_retention_days`, 7 to 3650).

## [1.78.1] - 2026-12-09

### Fixed
- **A Windows host running the CrowdStrike sensor inside WSL could show the wrong firewall policy.** Falcon lists the WSL sensor as a separate Linux host with the same name and the Linux default policies. Whichever record synced last took over the device, so the host could show OS "WSL 2.0", the Linux default firewall policy (not enforced, no rules) and no firewall enforcement, even though its Windows sensor enforces a firewall policy. The WSL record no longer replaces the host's OS, sensor, policies or firewall and USB state while the Windows sensor holds the device; it takes over only if the Windows sensor hasn't been seen for 30 days. Affected devices correct themselves at the next CrowdStrike sync.

## [1.78.0] - 2026-12-09

### Added
- **The Priority Calculator covers Code, Web apps and Cloud from evidence.** The matching list for these types takes its inputs from what the syncs already store, worked out on the worker after each sync and once a day. The same CVE marked KEV or exploited on another source counts here; a credential the code review tool verified as live, and a web attack the scanner carried out (its proof and the value it sent), count as a proof of concept. Cloud configuration checks have no exploit evidence, so Cloud never rises above None. Likelihood ratings, AI validation and EPSS never count as exploitation, and a tool that says not exploitable is shown next to the result, never applied.
- **Per-finding exposure for these types.** Code follows its repository, except a package the code is unlikely to call or a development-only dependency (Internal) and a secret, which is External only in a public repository. Web apps follow the site. A cloud resource is External on a public address with an open port, or when an open check says it is open to the public now; checks that only report a missing guardrail never count.
- **Ranges instead of guesses.** An asset whose criticality is unknown is listed with its range, the result at High, Medium and Low: "criticality not needed" when all three agree, otherwise for example "Scheduled to Out-of-Cycle, criticality not set". The CSV and PDF carry the range and its floor.
- **Admin > Risk model > Cloud account classification.** Admins rate a cloud account High, Medium or Low (audited), and its resources take that level at once, labeled "your account classification". The setting and the audit trail keep a keyed hash of the account, never its id in the clear.
- **Data sensitivity for Code and Web apps.** The criticality pick reads Data sensitivity for these types: High when the repository, or a repository linked to the site, holds regulated or sensitive data; Low for non-production or public-only data. An asset criticality set by an admin always wins.
- **Counts on every Priority Calculator pick.** Each Exploitation, Exposure, Criticality (or Data sensitivity), Automatable and Technical impact option, and each type, shows how many open vulnerabilities would match with your other picks held, using the matching list's own rules and scope. Code, Web apps and Cloud count live. Infrastructure counts come from a summary the worker refreshes every few minutes, with a "Counts as of" note; people who see only some assets get live counts, and before the first summary the page says counts are being prepared. Options with no matches are greyed out but still clickable, so what-if results still work. People who may not read vulnerabilities see no counts. The matching list itself is always live.
- **More context in the matching list.** Each row shows proof found on the finding itself, KEV or an exploit on another source, how many assets have no criticality set, where the tool says not exploitable or unlikely reachable, and how many listed ids share one fix. Each asset shows where its criticality and exposure came from.

### Changed
- **Automatable and Technical impact read CVSS 4 vectors for Code, Web apps and Cloud.** Network, low complexity, no attack requirements, no privileges and no user interaction is Automatable; high confidentiality and integrity is Total. The CVE box falls back to a CVSS 4 vector when no CVSS 3 vector exists. Infrastructure is unchanged.

### Fixed
- **Exceptions/RFI kept showing the Broad Exception link list.** After opening the Incomplete tab, every other tab still showed that list instead of its own.

## [1.77.5] - 2026-12-09

### Added
- **Guardicore signs in with a refresh token.** Issue one on the management server (`gc-mgmtctl issue_refresh_token`) and paste it into the integration. It doesn't expire with the account's password, so a password change or expiry no longer stops the sync. The username and password become optional; when both are saved, the refresh token is tried first and the password is the fallback, with a note on the card asking for a new token. The token is stored encrypted, sent only in the sign-in request's header, and checked when saved.

### Fixed
- **A refused Guardicore sync said only "401 UNAUTHORIZED".** It now gives Guardicore's own reason, for example that the account must set a new password before it can read anything. The reason is cleaned and shortened, and never includes the token or the address.

## [1.77.4] - 2026-12-09

### Fixed
- **Identity Risk showed nothing.** A quote in the empty-list message stopped the page's script from loading, so its tiles, scores and alerts never appeared.

## [1.77.3] - 2026-12-09

### Fixed
- **Opening or saving Background workers could restart the web app (502).** Asking the workers for their status waited on their replies inside the web app, which stalled it long enough to be restarted. The interactive worker now asks and answers; the page says when the workers don't answer.
- **Saving the worker slots grew a pool again on every save.** The page read each pool's starting size instead of its live one, so saving 10 twice added slots twice. It now reads and shows the live size, and saving the same count changes nothing.

## [1.77.2] - 2026-12-09

### Added
- **Admin > Utilization > Background workers.** Each worker's busy slots, held jobs and queue, and how many jobs each runs at once (1 to 16), saved by admins (audited) and applied live without a restart; a worker that starts takes the saved count.

### Fixed
- **Hunt could sit on "pulling together everything we know" while syncs ran.** What people click and wait on (Hunt profiles, investigations and searches, threat analysis) now runs on its own worker, `worker-interactive`, so syncs and rescores never queue ahead of it. The installer and restore scripts restart it with the others.

## [1.77.1] - 2026-12-09

### Fixed
- **Admin > Risk model showed nothing.** A quote in the Evidence help text stopped the page's script from loading.

## [1.77.0] - 2026-12-09

### Added
- **Evidence over theory in device risk (Admin > Risk model, off until turned on).** The risk-based score can weigh what is known about a flaw ahead of what is predicted, with the Priority Calculator's sources and order. CISA rating a flaw actively exploited, or NodeZero exploiting the same CVE elsewhere in your estate, counts as exploitation like KEV; a public exploit is a middle rung; whether attacks can be automated, as NodeZero proved or CISA rated it, raises a predicted likelihood and known not automatable lowers it, while proof is never lowered and the CVSS vector's own guess moves nothing. The severity half of impact uses the technical impact NodeZero proved or CISA rated, and the CVSS score only without either. A finding the Priority Matrix rates Act keeps at least grade F unless a pentest showed it can't be reached. Each value is tunable, the reasons name each source, and Reset turns it off again.

### Changed
- **Technical impact from the CVSS vector reads Total on high confidentiality and integrity.** Availability no longer has to be high as well; checked against CISA's ratings, this agrees more often.

### Fixed
- **A NodeZero check that reached no verdict counted as an exploit.** NodeZero marks a weakness proved whenever it keeps the output of what it ran, and some of its checks print their own verdict. A finding whose check says it isn't vulnerable or couldn't tell, or that matched only a version, is no longer scored as "a pentest exploited it here" (full likelihood and reachability), no longer marks the vulnerability pentest-exploited or exploit available, and doesn't make the same CVE from other sources reachable. It now counts as what NodeZero did establish: a weakness on a service it reached. Only a confirmed result, or output that is the access itself (a default password, an anonymous session), counts as proof. Each NodeZero finding keeps the verdict; it takes effect at the next NodeZero sync.

## [1.76.0] - 2026-12-09

### Added
- **The Priority Calculator knows CISA's ratings.** Once a day, open-ctem reads CISA's SSVC ratings (Vulnrichment: Exploitation, Automatable and Technical Impact) for the CVEs behind open findings, by GET from CISA's public repository; only public CVE IDs leave the install, each CVE is refreshed every two weeks, and a refused or failed request stops the run so the rest wait for the next one. It runs with the other public threat feeds and is off when they are.
- **A CVE in the calculator fills in what is known about it.** Type a CVE in the ID box and the calculator fills Exploitation, Automatable and Technical impact where nothing was picked yet, and says where each value came from: your pentest's proof; CISA's rating; your KEV, threat intelligence, pentest and exploit data; or, for Automatable and Technical impact without a CISA rating, the CVSS 3 vector (network, low complexity, no privileges and no user interaction means automatable; high confidentiality, integrity and availability means total). A value you picked yourself is never replaced, and the page notes when CISA disagrees with it. A CVE that isn't stored yet is asked about once. People without vulnerability access see CISA's public rating only.

### Changed
- **The matching vulnerabilities use the refinements and CISA's exploitation rating.** Automatable and Technical impact now narrow the list, from your own pentest first (a vulnerability NodeZero exploited is automatable, and the impact its still-open attack path proved counts: host, domain or critical infrastructure compromise and ransomware exposure are Total, sensitive data or brand exposure Partial), then CISA's rating, then the CVSS vector, and every row (and the CSV and PDF) says which source each value came from. Unknown lists only vulnerabilities that neither gives a value for, so a vulnerability known to be automatable, or known to have total or partial impact, never shows under Unknown. A vulnerability CISA rates actively exploited counts as Active (proof of concept as Proof of concept), in the list, its assets and the PDF.

## [1.75.0] - 2026-12-09

### Added
- **The Priority Calculator shows when it is working.** Changing a pick shows a spinner, the seconds so far and a moving bar over the matching list at once (broad picks such as no known exploit on internal assets can take several seconds), and dims the previous list and result until the new answer arrives.
- **The Priority Calculator's PDF report lists the matching vulnerabilities.** For people who may read vulnerabilities, the report ends with the open vulnerabilities that match its inputs (the 50 with the most affected assets, with each one's exploitation signals and asset count), and the executive summary says how many vulnerabilities and assets match and how many assets were left out for having no business criticality. The list is scoped to what that person may see, and scanner text is printed as plain text.
- **The matching list shows exactly which assets match.** Each vulnerability's count now reads "1 of 250": the assets that meet every pick, of all the open assets it is on. Click the count to open those matching assets under the row (up to 500, each linking to its device), so a vulnerability open on thousands of devices shows only the ones the picks are about. The CSV adds an *All open assets* column.
- **Each organization sets the Priority Calculator's days.** Admins can change how many days each outcome allows (Act, Out-of-Cycle, Scheduled, and Track's review interval) from *How it works > Change days*, with *Use defaults* to go back to 3, 14, 30 and 90. The result, the remediation targets, the risk matrix and the PDF report all use the saved days at once. Only the days change: which outcome each combination of exploitation, exposure and criticality gets stays fixed. The days must run in order (Act shortest) and each is a whole number from 1 to 365. The new `tools.targets` permission belongs to admins and can be given to a custom role; everyone else is refused, and every change is written to the audit log.

## [1.74.0] - 2026-12-08

### Added
- **The Priority Calculator lists the vulnerabilities that match.** Under the result, *Matching vulnerabilities* lists the open vulnerabilities where one asset meets every pick: the exploitation (Active means KEV-listed, named by threat intelligence or proven by your pentest; Proof of concept means a public exploit exists), the asset's internet exposure, its business criticality from the scanner (Very High and High count as High, Very Low and Low as Low), and the type's own picks. Most affected assets come first, each linking to its vulnerability, with an Export CSV of up to 5,000. An asset with no business criticality is never guessed: the list says how many were left out as not assessable. Automatable and Technical impact aren't stored, so they don't narrow the list. It shows only assets the person may see, and only to people who may read vulnerabilities; answers are kept for 20 minutes.

### Fixed
- **The Priority Calculator's ID box no longer shrinks to a sliver.** The CVE or ticket ID now has its own labeled row above the Copy summary, PDF report and Print buttons, so the buttons can't squeeze it on a narrower window.

## [1.73.0] - 2026-12-08

### Added
- **Tools > Priority Calculator, for admins and the Cyber role.** A new Tools section in the sidebar holds a vulnerability priority calculator. Exploitation (active, proof of concept or none), asset exposure (external or internal) and asset criticality (high, medium or low) give a starting priority of Act, Out-of-Cycle, Scheduled or Track, each with a remediation target (3, 14 or 30 days, or a 90-day review). Two optional refinements, Automatable and Technical impact, can move it one level. They never move it past the limits: Act needs active exploitation on an external asset, a proof of concept rises no higher than Out-of-Cycle, no known exploit no higher than Scheduled, a starting Act is never lowered, and active exploitation never drops below Scheduled. Every result shows its four steps (starting priority, refinement, cap or floor, final priority), and a missing required input gives no result rather than a guess. A switch picks what is being assessed, with that type's own picks as on Vulnerabilities: Infrastructure by asset type (Workstations, Servers...), Code by category, organization, application and repository, Web apps by site, Cloud by resource type. Names come only from assets the person may see. A **Risk matrix** tab shows every combination as a heat map with the current one outlined. **Copy summary** gives a plain-text record for a ticket, the page link keeps every pick, and **PDF report** gives a branded PDF with an executive summary, the inputs, how the result was decided, the risk matrix and the remediation targets. The rules run on the server, which works the result out again for the PDF and checks every pick. A new permission, **Tools** (`tools.use`), opens it; admins can give it to a custom role, and no page tag opens it.

## [1.72.0] - 2026-12-08

### Changed
- **Exceptions/RFI filters by type.** A switch next to the tabs picks Infrastructure, Code, Web apps or Cloud (an exception takes its vulnerability's type), with that type's own filters: Code by category, organization, application and repository; Web apps by site; Cloud by resource type. An exception shows under a repository, site or resource type when its vulnerability is found there. Rule exceptions show under All types only. Picks stay in the page link and are checked against what the person may see (an unknown or hidden name is refused the same way, and the page drops a stale one from an old link). Under All types, each non-infrastructure row is marked with its type.

## [1.71.0] - 2026-12-08

### Changed
- **Fixes gets the per-tab filters and a Cloud tab.** Code adds Category (SAST, open-source package, secret, infrastructure as code), Organization, Application and Repository; the new Cloud tab lists the cloud configuration fixes and filters by resource type. Each pick narrows the fixes and their asset and finding counts, stays in the page link, and is checked against what the viewer may see (an unknown or hidden name is refused the same way, and the page drops a stale one from an old link). A fix's "View the assets" button opens the cloud resource list for cloud fixes.

## [1.70.0] - 2026-12-08

### Changed
- **The SLA Report gets the per-tab filters too.** Code adds Category (SAST, open-source package, secret, infrastructure as code) next to Organization, Application and Repository; Web apps gets Site; Cloud gets Resource type. A pick narrows the report, the breach list, the CSV and PDF exports and the PowerPoint deck, is named on the PDF and deck covers, and is checked against what the viewer may see (an unknown or hidden name is refused the same way). A pick left from another tab is ignored.

## [1.69.0] - 2026-12-08

### Changed
- **The Vulnerabilities list's filters and columns follow the type picked.** Code gets a second row with Category (SAST, open-source package, secret, infrastructure as code), Organization, Application and Repository; Web apps gets Site; Cloud gets Resource type (bucket, pod, security group, function and so on). Pentest and location filters show only for Infrastructure, KEV for Infrastructure and Code (packages with a CVE), and the CVSS filter reads as severity (Critical, High and above, Medium and above) outside Infrastructure. The Source list holds only the scanners that report the type shown, read from the data instead of a fixed list. Columns change too: Code shows Category, Severity, CVE, KEV and Repositories; Web apps and Cloud show Severity and Sites or Resources; Infrastructure keeps CVSS, EPSS, Pentest and Exploit. A filter's choices list only the repositories, sites and resources the viewer may see, and naming one they can't see shows nothing, the same as a name that doesn't exist. The export carries the same filters and a Category column.
- **The Vulnerability Dashboard gets the same per-tab filters.** Code adds Category next to Organization, Application and Repository; Web apps gets Site; Cloud gets Resource type. Each is checked against what the viewer may see (an unknown or hidden name is refused the same way), narrows every number and chart on the tab, shows in the subtitle, and carries into the vulnerability list when you open a tile.

## [1.68.1] - 2026-12-08

### Fixed
- **No more database transactions left open in the background.** A background build of the vulnerability dashboard left the loop that handed it a database session early, which kept that session, its open transaction and its locks alive until Python got round to collecting it, often minutes later. Such a transaction is what made a schema change, and every query behind it, wait. Every job and background build now opens its session in a block that closes it, and its transaction, the moment the work ends; a test keeps the old pattern out.
- **A safety limit for the web app:** Postgres now ends any of the web app's transactions left idle for more than 5 minutes, so one forgotten by mistake can't hold locks for longer than that. Background workers are not limited, since a sync may read from a vendor's API mid-transaction.

## [1.68.0] - 2026-12-08

### Added
- **Sortable Asset Management columns.** Every column header sorts the whole list, not just the page (click again to reverse; blanks stay last).
- **Last online** in Asset Management: when the scanner or EDR last heard from the device, with a red badge counting the days once it has been silent more than 21; *Never* when nothing has.

### Fixed
- **A schema upgrade can no longer stall the site.** Adding a column at startup waited for its table without limit, so one long-open transaction could hold every later query on that table behind it. Each column add now waits at most 5 seconds, retries, and stops the start with a clear error if the column still can't be added, instead of starting code that reads a column that isn't there.

## [1.67.0] - 2026-12-08

### Added
- **Vendor on asset records**: who supplied or shipped the asset, imported from a *Vendor*, *Supplier* or *Purchased from* column, edited in Asset Management, searchable, and in the export.
- **Carrier and vendor filters** in Asset Management, applied to the list and the export; the Shipped card counts shipments per carrier and how many of each are late.
- **Typeahead** for model, location, cost center, stockroom and vendor: opens with the values in use, matches anywhere in the text, works from the keyboard, and marks a new value as new.

### Changed
- **One spelling per value.** A typed or imported model, location, cost center, stockroom or vendor takes the spelling the records already use (case and spacing ignored), so lists and filters don't split one site or supplier into several.

## [1.66.0] - 2026-12-08

### Added
- **Hand-entered devices join the reported one by serial number.** Connectors that report a hardware serial (endpoint management, EDR, identity provider) now keep it on the device, ignoring firmware placeholders like *To Be Filled By O.E.M.* Every 15 minutes, while no sync is running, a device added in Asset Management that no tool has reported is merged into the one device a tool reports with the same serial, assignment and details included, and audited. A device that already has its own record, or a serial more than one device reports, is left for people. Imports also match a device by a tool-reported serial.
- **Not deployed yet.** An asset that is shipped, in stock, pending or in repair, and that nothing has heard from since that status was set, is left out of EDR and scanner coverage, the GRC device checks and the asset dashboards; the EDR check lists it under *Not deployed yet*. It counts again as soon as any tool hears from it.
- **Pick-or-type fields** for model, location, cost center and stockroom in the asset editor: the values already in use, filtered as you type, or a new one.

### Changed
- **Clearing asset records is admin only.** Inventory no longer holds *assets.truncate* and can't be given it through a custom role; inventory can still undo its own imports.
- **Asset Management shows short names** (`LT-4471`, not the full domain name) in the list, the editor and the export. Imports match either form.

## [1.65.0] - 2026-12-08

### Added
- **Create and edit assets in Asset Management.** Every row has **Edit**, which changes who has the asset, its status and shipment, and its serial number, model, location, cost center, stockroom and warranty date in one dialog; a blank field clears it. **New asset** adds a record by device name: one CTEM already knows by that name gets the record, otherwise a device is created with the source *Manual entry*, which the first tool to report that name joins. A serial number already on another asset is refused. The device page links to the same editor, which also gives a device with no record yet its first one. Inventory and admin only, and every change is audited.

## [1.64.0] - 2026-12-08

### Added
- **Location on asset records.** Each record keeps the site as the inventory names it, imported from a *Location*, *Site* or *Physical Network Location* column (other common spellings too), shown in Asset Management and on the device page and found by search. Asset Management also shows where CTEM itself places the device (city and state, office or directory site) under it, and the export has both a *Location* column, which imports read back, and a *Detected location* column, which they ignore.

## [1.63.0] - 2026-12-08

### Added
- **Asset Management** for inventory teams (the `inventory` role and admins): a sidebar page with cards and views for shipped assets, shipments not received within 10 days, ones the carrier says were delivered but nobody confirmed, lost or stolen, awaiting return and unassigned, a search by name, serial, tracking number or username, **Received** to close a shipment, and an *online* mark on an asset that checked in after it shipped.
- **More inventory statuses:** awaiting return, pending fulfillment, in stock, in repair and retired, beside shipped, returned, lost and stolen, on the device page, the device list filter, dashboards and rules. Each record also keeps serial number, model, cost center, stockroom and warranty date, shown on the device page.
- **Import and export of asset records.** Export downloads CSV with formulas neutralized, in columns the import reads back. Import takes CSV or XLSX (up to 64 MB, sent in parts), previews every change, and applies only after you confirm. People are matched by UPN or email, by sAMAccountName (`ACME\jdoe`), or by name (`Jane Doe` or `Doe, Jane`), with ties settled by the computer's last signed-in user and then by who is still active; anything else is listed for review, never guessed, and only directory people are ever assigned. Blank cells change nothing, a lost or stolen device keeps its status, and anything changed in CTEM in the last 7 days is kept. Rows needing a person download as a review CSV.
- **Undo:** every import and every clear saves the records it changes, encrypted, for 14 days, and **Restore** puts those devices back (the restore can be undone too).
- **Clear asset records** (new permission *assets.truncate*, held by inventory and admin) removes every assignment, inventory status and shipment, never a device. It needs a typed phrase and a fresh identity check in a browser, and is audited.
- **Carrier tracking** (UPS, FedEx, USPS, DHL integrations, read only): shipped assets get the carrier's status, ETA and delivery date every 2 hours, or on demand. Each connector calls only its carrier's fixed address, and its token request (and FedEx's tracking lookup) are the only POSTs, on an allow-list a test pins.

### Changed
- The device page shows the assignment and inventory status edit controls only to people who can use them (inventory and admin); the API already refused everyone else.

## [1.62.0] - 2026-12-08

### Added
- **Patch agent control checks.** Two checks appear when a patch agent (Tanium) is integrated, and are hidden, not run and answer 404 when it isn't. *Stale patching with patchable vulnerabilities* (`ctem_patch_agent_stale`) lists workstations whose agent checked in within 5 days but installed no patch in 30, while they carry open vulnerabilities a patch, rollup or upgrade fixes (workarounds and configuration changes don't count). Each row shows the last patch and its age, the patchable and KEV finding counts and the fix that would clear the most; machines with no patch history are counted apart, never as stale. *Patch agent coverage on workstations* (`ctem_patch_agent_coverage`) lists workstations online in 5 days with no agent, or with one that stopped checking in. Days and limits are thresholds, and curated rules can scope both.
- **Custom checks can say the same.** New filters for curated rules and custom checks: `reported_by` with `reported_within_days` (a tool's own agent checked in recently), `patch_age_days` and `patchable_findings_min`. The AI drafter on Admin > Curated Rules knows them, with these two checks as examples, so "workstations online in 5 days with no patch in 30 days" drafts a working check. The newest patch date is kept on the asset for this, filled from the next Tanium sync.

## [1.61.0] - 2026-12-07

### Added
- **An asset's AI Agents tab.** When anyone who uses a computer (its assigned user, the user its EDR detected, or someone the identity provider saw sign in on it) owns an AI agent, the asset page shows an AI Agents tab listing those agents: platform, owner and how they're tied to the computer, reach, review state, concerns and last seen. It is for cyber and admin (it needs both seeing people on a device and the AI inventory); anyone else, and anyone who can't see the asset, gets a 404 and no tab.

- **The Running AI Agents list shows every endpoint.** "and N more" next to a process is now a link that lists every endpoint running it (the ones you may see), 200 at a time. The Tanium sync keeps the full list for this; until its next run, the link lists the endpoints the summary already had.

### Fixed
- **Intel's Local Manageability Service showed as a running AI agent.** The bare process name `lms` was matched as LM Studio's command line tool, but `LMS.exe` is part of Intel's Management Engine drivers and runs on most Intel business PCs, so it showed up on nearly every Windows endpoint. It is no longer matched (LM Studio itself still is), and it leaves the AI page and each asset's Tanium tab right away, before the next sync.

### Changed
- **The AI page names an agent's real owner.** The AI Agents list showed only the masked address its source gave (`******th@acme.example`), which told nobody who to ask. It now matches the owner to the directory person, the same way the identity pages do, and shows their name and email (and whether the account is disabled); search finds owners by email too. Owners with no directory match keep the masked address. The raw address is still not stored with the agent.
- **Live Zscaler reads show they're working.** Fetch live, Refresh, Load agent details and clicking an app under Troubleshoot with ZDX now show a progress bar with a spinner and the seconds so far, instead of a line of grey text. The clicked app is marked while its timings load and its results scroll into view; a later click replaces an earlier one, and Fetch live can't be pressed twice while a read runs.

## [1.60.2] - 2026-12-07

### Fixed
- **The Vulnerabilities list was slow for people who see only some assets.** For anyone whose access is limited by tags, each load counted affected devices and the oldest finding separately for every vulnerability in the catalog, so a list of a few thousand could take 20 seconds or more, with any sort or filter. It now reads that person's open findings once and joins the counts in, which brings the same list back in well under a second. The past SLA and risk grade filters use the same counts. Results are unchanged, and admins and other global roles were not affected (they read stored counts).
- Looking up devices by tag, which every tag-scoped page does, no longer reads every tag link: the tag links table has an index on the tag. It is built in the background after the upgrade without blocking writes.

## [1.60.1] - 2026-12-04

### Fixed
- **A cloud instance could get a new device row on every sync.** When two device rows already shared an instance's private address and its name (an instance's display name and its host name each matching a row, say), the cloud sync (AWS, Azure, OCI) could not choose between them and made a third, then another on each run. It now picks one and stays with it: the row the instance was matched to last time, else the one an EDR reports on, then the one most sources know, then the oldest. When the address belongs only to rows with other names (an address since reused), the instance is found by its name instead of being made again.
- **One host its scanner knows under two unrelated DNS names is one device.** A machine with a scanner agent, named by its corporate DNS name, that a network scan also finds under its cloud-internal name (`ebsdb01.acme.example` and `ebsdb01.prod.cloudvcn.example`) became two devices, the second with no EDR and no OS. A scanner asset whose name is in a domain no device of that name is in now joins the device of that name at the same address: the same MAC, or the same IP when the MACs don't disagree. Two different MACs keep them apart (the same private range in two networks), a name alone still never crosses unrelated domains, and a name that is the address spelled out (`ip-10-0-0-5`) is never joined this way. The second asset record adds its findings; the device's OS, MAC, tags and criticality stay those of its own record, so they no longer depend on which record synced last.
- The rows both problems left behind are folded into one device each by a one-time job after the upgrade (syncing pauses briefly while it runs, as with earlier merges); merged devices are rescored. A merge now also moves the cloud inventory record to the surviving device instead of leaving it unmatched until the next cloud sync.

## [1.60.0] - 2026-12-03

### Added
- **Pentest impacts in PowerPoint decks**: SLA charts gain three series: **Proven impacts** (the attack impacts, such as host, credential or domain compromise, that NodeZero pentests finished in the period proved), **Impacts still open** (of those, the ones NodeZero still has open now) and **Pentests run**. Each impact series can be limited to severities, so a slide can show critical and high impacts per month in their own colors, and a chart can be split by severity. They count whole pentests: a slide's device filters don't narrow them.
- **Pentest history**: the Horizon3 sync now keeps every finished NodeZero pentest with the impacts it proved, after they're fixed (attack paths keep only what's real now). The first sync after the upgrade reads the impacts of earlier pentests once, with the same read-only queries. Whether an impact is still open is judged again on every sync; once fixed it keeps only its type, severity and pentest date, no hosts or weaknesses. Pentest names are stored encrypted.

## [1.59.3] - 2026-12-03

### Fixed
- **Charts in an uploaded design follow the real data**: a template chart's fixed value-axis bounds and steps, single-bar colors and hand-moved labels were set for its sample numbers and carried onto the deck's data (a 0 to 200 axis flattened real counts, and a color landed on whichever bar took that place). They're dropped; series colors, label styles and the rest of the chart's look stay.
- **No automatic chart title**: a chart with no title in its block showed its one series' name (such as "Open") above a doughnut. It now shows none.

## [1.59.2] - 2026-12-03

### Added
- **A template can fix which vulnerabilities its decks count** (designer: *Decks count*): Infrastructure, Code, Web apps, Cloud or All, or the SLA Report's tab as before. A device deck made while the report shows Code used to come out with every device chart empty; the PowerPoint dialog now says which vulnerabilities the deck counts and when the template overrides the report's tab.
- **Device type takes several values in device filters** ("Device type is any of Server, Workstation", or "is none of"), in report template charts and dashboard widgets alike, picked from a checklist; a condition with one type is saved as before.
- **CVE list status in two fields for coloring**: `{{cves.status_open}}` (In-Progress, or Not seen) and `{{cves.status_done}}` (Complete), exactly one filled, so a template can show each in its own color, for example in-progress in red and complete in green.
- **Add, duplicate and delete slides from above the slide** in the template designer (they were only at the end of the slide strip and as small icons on each thumbnail); a new slide goes right after the one being edited.
- **Edit in PowerPoint**: download a template's design, move, resize or restyle charts, text and pictures in PowerPoint, and upload it back; with the same number of slides every slide keeps its charts, texts and notes, and a chart's data follows its frame.

### Fixed
- **Uploading a PowerPoint design failed behind a proxy that limits request size** (many refuse anything over 1 MB, and show their own error page, so the reason never showed). The designer now sends the file in parts of 512 KB, which CTEM joins and checks exactly as before; the 10 MB limit and every check are unchanged.

### Changed
- **The template designer has more room**: templates are picked from a list at the top instead of a side column, and **Full screen** gives the slide, slide strip and settings the whole window (remembered; Esc leaves).

## [1.59.1] - 2026-12-03

### Fixed
- **PowerPoint decks with a chart not split by a group** (one bar per period, such as Late, Patch Now and New by month) failed to build: the database refused the chart's query. They build again.
- **CVE names in a deck's CVE list** no longer repeat the CVE id or stop mid-word: a name taken from the scanner's title drops the id (the slide shows it beside the name) and is cut at a word.

## [1.59.0] - 2026-12-03

### Added
- **PowerPoint decks from the SLA Report.** Admins and the Cyber role (new permission *reports.ppt*) pick a report template on the SLA Report and get a .pptx for its dates and filters, built in the background with a progress bar (one at a time per person, kept 15 minutes, only for whoever asked), so a monthly, quarterly or yearly review is the same deck every time, from live or past data.
- **Report templates and a designer** (SLA Report > Templates, admins; new permission *reports.templates*). As many templates as needed, each a PowerPoint uploaded as the design (or the built-in one) with its slides marked as first page, content designs and final page, and a deck of slides built on those designs. Variables in any text (`{{period}}`, `{{data_collected}}`, `{{company}}`, `{{kpi.met_pct}}` and more) keep the slide's own formatting; `{{#cves}}`...`{{/cves}}` repeats per CVE: the newly known-exploited and most exposed, or ones you name, with initial and current exposure, % fixed within SLA and status. A chart in a design is a slot that keeps its look (colors, fonts, 3D) with live data; a `{{chart}}` text box becomes any chart type, a table or a big number. Charts are SLA measures (new, open, not due yet, due, open past due, breached, fixed, met, fixed late, MTTR, risk exceptions), over time or grouped by owner, severity, source, device type, OS family, vulnerability or asset, for the report's dates or the last N periods, narrowed by dashboard device filters or to one tool's findings, or any dashboard chart. The designer draws each slide as it will look with live numbers for a sample range: rename a title on the slide, click a chart to set it, add, copy, hide, drag to reorder, write each slide's texts and speaker notes, and download a sample deck. Changes are versioned against overwrites and in the Audit Log.
- **Uploads are checked**: .pptx only, at most 10 MB and 60 slides, zip size and ratio limits, no macros, ActiveX, embedded objects, DTDs or external links other than http(s) and mail hyperlinks; template pictures are served only as PNG, JPEG or GIF.

### Changed
- **SLA Report filters take several values**: sources, device types, executive owners and technical owners each open a searchable checklist, and the address, CSV, PDF and decks follow the choice.

## [1.58.0] - 2026-12-03

### Changed
- **SLA Report is faster.** Its queries run with more sort memory and 8 parallel workers (for that report's transaction only), and a report's two queries run at the same time, about half the time on a large install. A report and each page of its breaches are kept 20 minutes in Redis, so every app process answers from the same copy (each process used to keep its own, so a reload on another process built it again). The worker builds the common views ahead every 15 minutes: the last 90 and 30 days, this and last month and this quarter, by SLA due date, on Infrastructure and All, with the first page of breaches, so opening the page answers at once. Preset ranges are now UTC days, the same as the server's, so they match what is built ahead. Without Redis, each process keeps its own copy as before.

## [1.57.1] - 2026-12-03

### Fixed
- **Friendly name suggestions** list an address once when sources spell it in different capitals (saving the suggestions refused the list as a duplicate).
- **SLA Report numbers follow a Tag mapping change at once** (owners, virtual desktops, friendly names): its 10-minute cache is now keyed on the mapping too, so a change shows on the next load instead of after the cache runs out.

## [1.57.0] - 2026-12-03

### Added
- **Friendly names for tag values** (Admin > Tag mapping > Friendly names): when sources spell the same owner differently, for example one tags `exec_owner:jane.doe@acme.example` and another `owner:E-O: Jane Doe`, give the address a friendly name and CTEM shows and filters both as one: owner lists, dashboards, the SLA Report's owner filters, and access rules by owner (a rule for the name then also covers assets tagged with the address; the panel says so). Suggestions for owner email addresses that have none yet: the owner name already in use with the same last name and a matching first name (Ed for Edward), or the address's own name in title case; use one, all, or type your own. Matching ignores case; tags are never changed; at most 1,000 names, no chains. Admins only, and every change is in the Audit Log.

## [1.56.1] - 2026-12-03

### Changed
- **SLA Report tiles are wide enough for large counts.** At least 190 pixels each, so seven-digit numbers fit, in two rows on a laptop screen: outcomes (SLA met, Met, Breached, Fixed late, Open past due), then timing and totals (MTTR, Avg days over, Not due yet, Findings counted). The CSV and PDF buttons stay together when the filters wrap.

## [1.56.0] - 2026-12-03

### Added
- **SLA Report: executive owner, technical owner and device type.** Executive and technical owner lists (the values Admin > Tag mapping reads from the tags, only those on assets the viewer may see; a name they can't see is refused like one that doesn't exist), and a device type list on the Infrastructure and All tabs: Workstations, Servers, Virtual desktops, the other host types, and on All also code repositories, web apps and cloud resources. The PDF names the owners and device type picked, and links keep them.
- **SLA Report shows the good next to the bad.** Each week or month has a green Met bar beside its breaches (stacked by severity; low breaches are slate there so green only ever means met), and breaches by source also show met in green. The PDF's chart puts breached and met side by side. The filters sit in two labeled rows, Assets (source, device type, executive owner, technical owner, Clear filters) and Dates (range, from, to, date by, the CSV and PDF); the owner lists are always shown, and say where owners come from when none are mapped.
- **MTTR on the SLA Report.** Under each week or month on the met-and-breached chart, in green: MTTR (Mean Time to Remediate), the average days from first found to fixed for the findings fixed in that group (met and late). An MTTR tile for the whole report, and in the PDF an MTTR figure under each date, an MTTR column per period and a sentence in the summary.
- **Virtual desktop tag role** (Admin > Tag mapping): a built-in *marker* role. A device with a tag matching it is a virtual desktop, its own device type on the SLA Report, and Workstations and Servers then leave it out. It only marks: a tag mapped here keeps the value another role reads from it (its application or location stays as it was). The default rule is `vdi:`; add your own tags (for example the ones your scanner puts on virtual desktops) with "Starts with" or "Is exactly".

## [1.55.1] - 2026-12-03

### Added
- **SLA Report as a PDF** (Download PDF on the SLA Report): the branded report for the same tab, filters and date range as the page, with a summary written from the counts (no AI), the tiles, breaches by week or month as a stacked chart by severity with a table per period (% met), met versus breached by severity with each one's SLA days, breaches by source, the assets with the most breaches, the 200 worst breached findings (following the list's severity, outcome and sort choices; the CSV export has them all) and how the numbers are counted. Every piece of text is escaped before it becomes PDF markup; it shares the export limit (two at a time).

## [1.55.0] - 2026-12-03

### Added
- **SLA Report** (Vulnerabilities > SLA Report, `/vulns/sla`): how findings did against their SLA in a chosen date range, for reporting breaches. The Vulnerability dashboard's tabs (Infrastructure, Code, Web apps, Cloud, All) and filters (source, device type; organization, application and repository on Code), plus a date range (this or last month, this or last quarter, last 30 or 90 days, year to date, last calendar year, or any dates up to three years) and which date has to fall in it: the SLA due date (default), first found, or fixed. Each finding counted is met (fixed by its due date), fixed late, still open past due, or not due yet; tiles for % met, breached, fixed late, open past due, met, not due yet and average days over; breaches by week or month by severity with a % met line, met versus breached by severity, breaches by source, the assets with the most breaches, and the breached findings, worst first, paged, filtered by severity or outcome and exported in full as CSV (formula-safe cells; two exports at a time). SLA days are the install's own (Vulnerabilities > Change SLAs). Findings closed as accepted risk, false positive or merged, and Contained or Not In Scope assets, aren't counted. The filters and range are kept in the page's address, so a report can be bookmarked or shared; a preset such as "last month" stays relative. The dashboard's roles see it; scoped viewers see their own assets only. A report's numbers are kept 10 minutes.

## [1.54.0] - 2026-12-03

### Added
- Create an exception, in detail: people who may request exceptions but can't approve them (not admin or cyber) get "Create an exception" on a vulnerability's page, and the list's "Create exception" for ticked vulnerabilities (up to 50), in place of the short request form. It opens the same modern form a Broad Exception link uses, inside CTEM: types of data held, the questions about the setup, a proposal and notes, saved as they are typed and kept under Exceptions/RFI > Incomplete until submitted. From a vulnerability's page with assets ticked, it covers those assets. Submitting needs every answer, a proposal and an attestation (the signed-in account's email is the one recorded); the request is then locked and sealed, and a time-limited exception or "keep it with added controls" becomes a pending exception for admin or cyber, on the assets the request covers that still have it open and aren't already covered. Admin and cyber keep the quick form, in effect at once.
- An answered Broad Exception link that proposes an exception or added controls also becomes a pending exception, for the assets the sender could see when the link was made. The email to the sender says so.
- Ask to revoke: people who can't revoke can ask admin or cyber to end an exception that is in effect, with a reason. The ask shows under Pending; admin or cyber revoke it or keep it with a note. An attested request can't be changed.
- An exception made from a Broad Exception request shows its reference, who attested it, and a link to the attested answers.

### Changed
- "Request for information (RFI)" is now "Broad Exception" everywhere it shows: the buttons, the form, the PDF, the emails and the references (BE-...; earlier ones keep RFI-...).
- Exceptions is now Exceptions/RFI, with tabs Incomplete, Pending, Completed and All (admin and cyber also get Active). The RFIs page moved into Incomplete; its old address goes there.
- People who can't decide exceptions now see their own and those on a vulnerability that is on one of their assets (not only their own). Assets they can't see are counted, not named.
- A Broad Exception now needs a proposal (fix, exception or added controls) before it can be submitted.

## [1.53.2] - 2026-12-03

### Added
- An RFIs page (Vulnerabilities > RFIs in the sidebar) lists every request for information on the vulnerabilities you can see: reference, vulnerability, who it was sent to (and the address it was emailed to, with how many times), who sent it, status (sent, opened, answered, expired, withdrawn) with the last activity, and when it was sent and closes. Filter by status, search by reference, vulnerability or person, and open the answers, the PDF, or withdraw from there. A vulnerability's own list links to it.
- Send again: people who may send RFIs (permission to change vulnerabilities) can send the same link again while it is open, emailed to an address and shown to copy, so answers saved so far stay with it. Each resend is audited, and a link can be emailed at most 10 times.

### Changed
- A link's key is now also kept encrypted (AES-256-GCM, like answers and attestations) so it can be sent again; links are still found by the key's hash. Links made before this release can't be sent again: send a new one.

## [1.53.1] - 2026-12-03

### Changed
- Devices > Cloud resources has a "With findings" box, ticked to start, so resources with nothing open are hidden; untick it to see every resource. The choice stays in the page's link.
- The "Riskiest devices" dashboard widget lists only devices with open findings.

## [1.53.0] - 2026-12-02

### Added
- Send an RFI as a link: from a vulnerability's page, "Send RFI link" makes a link to an online form that anyone holding it can answer without a CTEM account, for 1 to 30 days. CTEM can email the link to the owner, or you copy it; it is shown once and only a hash of its key is kept. The key travels in the link's #fragment, so it never reaches server logs or other sites.
- The form is modern and works on phones and in dark mode: a progress bar, a section list that ticks off as parts are finished, Yes / No / Unsure buttons for each type of data, text boxes that grow, a proposal (fix by, time-limited exception, or keep with added controls), and notes. Answers save to the server as they are typed, field by field, so two people can work on it at once, nobody's work is lost, and the next person to open the link sees everything so far with who last edited each answer.
- Submitting needs every question answered and an attestation: full name, job title, work email, both statements agreed, and the name typed again as a signature. When email is set up, a 6-digit code sent to that email must be entered too (10 minutes, 5 tries, at most 5 codes an hour per link), so the record shows the attester controls the address. CTEM records the time, network address and browser, locks the response, and seals it with an HMAC: the response view and PDF say whether it is still unchanged. The person who sent the link is emailed when it is answered. After submission the link shows only that it was answered, not the answers.
- What a link shows is fixed when it is made and kept small: the check, the plain-language explanation, the questions, and each affected resource's name, type, environment and region. Never account numbers, public addresses, scores or other findings.
- The vulnerability's page lists its requests for information with their status (sent, opened, answered, expired, withdrawn), the answers so far or as submitted with who edited what, the attestation and seal, a PDF with the answers printed in full and the attestation, and Withdraw. Reading them follows the vulnerability's page permissions and asset scope; sending and withdrawing need permission to change vulnerabilities. Making and withdrawing links are audited. The form's calls are rate limited per address.

## [1.52.7] - 2026-12-02

### Changed
- The RFI PDF is a fillable form that can be saved and sent back: the owner's name, a Yes / No / Unsure choice and a resources box for every type of data, a scrolling answer box under every question, a notes and evidence box, the decision as tick boxes with their dates, and name, typed signature and date for each sign-off. It fills and saves in Acrobat, Edge, Chrome and Preview, and prints with what was typed. The findings report stays read-only.

## [1.52.6] - 2026-12-02

### Changed
- The findings report, RFI and threat alert PDF buttons show that they are working: the button greys out and is disabled, with a spinning wheel and the seconds so far ("Preparing... 12s"), since an AI-written report can take up to a minute. When the PDF arrives it downloads and the page says so; if it fails (signed out, no access, too slow) the page says why instead of nothing happening.

## [1.52.5] - 2026-12-02

### Added
- Findings report and RFI PDFs on every vulnerability's page. The findings report has a plain-language executive summary with an everyday example, a recommendation (fix now, fix soon, or acceptable with controls), what it means technically, potential risks each with a real-world example, how an attacker could use it, a heat chart of environment by age, recommended fixes simplest first, the scanning tool's own guidance, compensating controls, questions that challenge the current setup, the public addresses to check and every affected resource. The request for information is a formal request to the resources' owner: its purpose, the types of data the resources hold (public, internal, confidential, PII, SPII, PHI, PCI, secrets, regulated) to mark per resource, questions by section (business need, exposure and access, compensating controls, monitoring and response, remediation and exception) each with why it is asked and space to answer, where the current setup adds risk, what an exception needs, and a decision and sign-off block. When AI is turned on it writes the narrative for both audiences from the finding's kinds and counts only (never names, accounts, addresses or hosts), its reply is checked before use and cached until the facts change; without AI, or if it doesn't answer in time, built-in text for the kind of finding (public storage, other public cloud, web, code, infrastructure) is used, and each PDF says which wrote it. Both PDFs follow the page's permissions and asset scope; asking for a fresh AI answer needs permission to change vulnerabilities.
- Cloud findings list the public addresses to check: where a resource would answer from the internet (storage bucket, static website and a typical file, AI service and OpenAI endpoints, Azure storage, queues and notification topics), worked out from its type, name and region and never fetched by CTEM. They show in the affected list, the finding's details and both PDFs.

### Changed
- Creating an exception says exactly what it covers: only the vulnerabilities named, never others, and then where. From the vulnerability list the default is now only the assets each vulnerability is open on today (one exception per vulnerability on exactly those devices, sites, repositories or resources). Every asset, or every asset with a tag, are still offered and say that they include assets found or tagged later. The wording uses the right kind of asset for the tab (site, repository, resource).
- The vulnerability list hides vulnerabilities with nothing affected on every tab, Web apps included (it used to show them there by default). Clear "With affected sites" to see them.

### Fixed
- A vulnerability whose findings were all closed (for example, marked false positive) showed an empty page. It now shows the latest finding with its status, says nothing is open, and lists all statuses.
- Environments in reports are read from the resource's own name before its account's, so a staging bucket in a production account counts as staging.

## [1.52.4] - 2026-12-02

### Fixed
- Guardicore threat alerts were nearly empty (no title, description, host or time): the connector read fields Guardicore's v3.0 incident list doesn't have. Alerts now say what happened from the incident's tags, such as "Policy violation: <rule> (<host> to <address>)" or "Connection from a Known Malware address (<address>) to <host>", with a summary of who connected to what (inside or outside, and the country), the policy rule or reputation hit, the App and Env labels, and when it started and ended. The flagged address is named on the side it's on, so inbound and outbound are told apart. Alerts refresh on the next Guardicore sync.

## [1.52.3] - 2026-12-02

### Changed
- The shipper's Rapid7 console findings fields say which hosts each reads: "Findings, hosts scanned since the last pass, every (hours; 0 = off)" (the frequent, light pass) and "Findings, all hosts, every (hours)" (the daily whole read). The old labels made the two easy to swap.

## [1.52.2] - 2026-12-02

Shipper 1.9.1.

### Fixed
- CrowdStrike login history through a shipper: the v2 endpoint takes at most 10 hosts a call and the shipper sent 100, so every run logged "login history v2 refused: HTTP 400" before falling back to v1. The shipper now asks v1 first (100 hosts a call) and uses v2, 10 hosts at a time, only on a cloud without v1.

## [1.52.1] - 2026-12-02

### Fixed
- A shipper's uploads and check-ins could time out at the proxy (504) together: every request updated the shipper's "last seen" in the same transaction as its batch, so one slow batch held that row locked while the box's other sources and check-ins waited. The heartbeat is now saved on its own right away, at most once a minute.
- One momentary DNS failure (the resolver answering "try again") failed a whole sync, such as a long InsightVM full sync. Outbound fetches now retry a temporary DNS failure three times over about 12 seconds; a name that doesn't exist still fails at once, and every answer is checked against blocked addresses as before.

## [1.52.0] - 2026-12-02

Shipper 1.9.0.

### Added
- Rapid7 console findings through the shipper: "Findings every (hours, 0 = off)" reads the current findings of hosts the console scanned since the last pass, and "Findings, every host, every (hours)" (24 by default) reads every host's. CTEM opens what a host's list has and closes what it no longer lists, counting only checks at the integration's minimum severity. Off until it's set, so upgrading a shipper changes nothing by itself.
- Newest scan wins between InsightVM's cloud feed and the console: each finding keeps the time of the scan that last opened or closed it, and an older scan from either feed no longer flips it back.
- The console source is incremental between its whole passes: only hosts whose details changed are sent (every host once a day), software is re-read only for hosts scanned since the last pass (CTEM prunes just those hosts), and the vulnerability catalog reads only its newest additions, falling back to the daily whole read with a warning if the console ignores the date order.
- Vulnerabilities keep the scanner's own severity (Rapid7: Critical, Severe, Moderate).

### Fixed
- Dashboards could take minutes or never load: the database container had Docker's 64 MB of shared memory while Postgres was tuned to run up to 32 parallel workers per query, so big dashboard queries failed with "could not resize shared memory segment". The database now gets 2 GB (`DB_SHM_SIZE`) and allows 300 connections (`DB_MAX_CONNECTIONS`; the app's pools can open more than Postgres's default 100). Both apply when the database container is next recreated.

## [1.51.0] - 2026-12-02

### Added
- InsightVM (cloud) card: Full sync every (days), Full sync at (an hour) and Full sync time zone. With an hour set, the full refresh runs at the first sync on or after that local hour once it's due, following daylight saving; without one it runs at whichever sync comes first, as before. Values outside 1 to 90 days, 0 to 23 hours or the listed time zones are refused on save.

## [1.50.0] - 2026-12-02

Shipper 1.8.5.

### Added
- AD account age: the shipper (1.8.5) and the direct LDAP connector read when each account was created (`whenCreated`, or `createTimestamp` on OpenLDAP), and CTEM keeps it on the person. An older shipper's payload leaves it as it was; upgrade the shipper on its box to start sending it.
- Discovered Users: an Account created column (the date and how long ago), sortable newest or oldest first, and a filter for accounts created in the last 7, 30, 90 or 365 days. A person's details show it under AD account.
- Dashboards: "New AD user accounts" (a count that clicks through to the list) and "New AD user accounts (list)", newest first with title, department, last logon, status and OU, optionally leaving out OUs; admins and cyber only. The stale AD user accounts list and its CSV gain an Account created column.

## [1.49.1] - 2026-12-02

### Fixed
- InsightVM findings that Rapid7 stopped listing without calling them remediated (an upgraded browser whose old install is gone, say) stayed open in CTEM forever, and their Proof said Rapid7 had no current proof. The full sync now closes any open finding Rapid7 no longer lists on that host, with the note "Rapid7 no longer lists it on this host"; if Rapid7 lists it again it reopens. Incremental syncs still close only what Rapid7 reports as remediated.

## [1.49.0] - 2026-12-02

### Added
- Devices with a registered Zscaler Client Connector show ZC in Sources, with the agent's last check-in as that source's last report.
- Zscaler stores each agent's ZIA, ZPA and ZDX health from Zscaler's service-status export, read at most once every 20 hours.
- An asset's Zscaler tab, left of Context: the agent and its service health; live ZDX for troubleshooting (app scores, one app's timings and network path hop by hop, device health, adapters, events); and, for admins and cyber, the agent's live details including when and why protection was turned off. Live reads are cached and capped per hour.

### Fixed
- The Zscaler "SSL rule skips inspection for everything" finding ignored a rule's destination and other limits, so a bypass for one site was reported as a bypass for everything.

## [1.48.0] - 2026-12-02

### Added
- Software: a User search box shows only the software on one person's machines, by UPN, username or DOMAIN\name, matched whole, across the person's other names and within the viewer's access.
- Software: Download CSV exports every asset with a title (or one version of it, or one person's), past the 200 the page lists, with the user, last logged-in user and assigned person on each machine.

## [1.47.3] - 2026-12-02

### Fixed
- NodeZero weaknesses ignored the integration's "Pentests from the last (days)" window: any weakness NodeZero still listed as open stayed a finding, even one no pentest had seen for months, often on an address that now belongs to another host. A weakness last seen before the window is now closed in CTEM like one NodeZero has fixed, and its attack paths stop counting.

## [1.47.2] - 2026-12-02

### Fixed
- Guardicore's agent list answered 400, so no host counted as enforcing and segmentation never lowered a score. It asked for a field the list doesn't offer; it now asks for online agents with the fields the list does offer.

## [1.47.1] - 2026-12-02

### Fixed
- Guardicore read every asset it ever saw, powered-off and deleted ones included, and made a device for each one no other tool knew. It now asks for powered-on assets only, and skips any asset that reports another status.

## [1.47.0] - 2026-12-02

### Added
- The asset page's Firewall tab shows every firewall layer on the host in one list: the host firewall (tagged by its EDR, CS for CrowdStrike), the cloud firewall (Cloud) and segmentation (GC for Guardicore). A rule two layers share is one row carrying both tags. Each layer shows whether it's enforced and when it was reported, and the list filters by layer, direction and disabled rules. Cloud rows say when a port is open to the internet.
- Guardicore keeps, per device, the rules that apply to it for that tab: inbound rules aimed at it or at anyone, and outbound rules naming it as the source, with labels, groups and assets shown by name.

### Changed
- For admins and cyber, the separate Cloud Firewall tab is folded into the Firewall tab; everyone else still sees it.
- Guardicore follows its published v4.0 API: rules are read a page at a time by start_at (only the first page was read before), a rule counts only once published unchanged, only an allow in an override section can cancel a block, label groups are matched by the membership Guardicore reports for each asset, and a host counts as enforcing only when the agent list says Enforcing, online, with no alert that enforcement is paused, offline or partial.

### Fixed
- Guardicore syncs failed with 400 on the incidents list, so no assets or rules were read. The incidents call now sends the time window it requires, and a refusal is a note on the card instead of a failed sync.

## [1.46.0] - 2026-12-02

### Added
- Guardicore segmentation rules lower risk scores where they really block. Each sync reads the rules (and the label groups they name) with GETs only and keeps the rules that cover each device. A flaw on a listening service is discounted 40% only when every port it listens on is blocked from any source by an enabled, published, unscheduled block rule aimed at the device itself, no allow rule could reach any of those ports, and the device's agent reports it enforces policy. The reason names the rule. Anything that can't be read fails closed (no discount), a device that two Guardicore assets map to gets none, rules not reported for a week stop counting, and the card warns when the rules, some label groups, or some agents' enforcement can't be read.
- Guardicore uses its v4.0 API, with assets read along with their labels, and falls back to v3.0 on older servers.

### Fixed
- Guardicore never adjusted risk scores. The setting it wrote didn't exist on devices and the scoring discount was never switched on, even though the README said Guardicore policies adjust scores.

## [1.45.1] - 2026-12-02

### Fixed
- Guardicore reads every asset a page at a time. Before, it read only the first 5,000 and silently dropped the rest. Paging stops on a short page, at the reported total, or when a page brings nothing new. A runaway answer stops at 200,000 assets, with a warning on the card.
- A new asset that only Guardicore knows starts as an unidentified device, and its OS from Guardicore decides its type. Before, every one was made a server, workstations included.
- The security tool coverage table's headline and number widgets' notes read as a sentence ("of 11,034 devices joined to the directory"). Before, they repeated the picker's label in parentheses ("(joined to the directory (ad))").

## [1.45.0] - 2026-12-01

### Added
- Security tool coverage widgets and an Endpoint agent coverage starter dashboard. For each security tool the table counts the online devices that should have it, then how many it reports on, how many have it installed but silent, and how many don't have it. It also counts offline devices and online devices that no tool reports on, filtered by directory join (joined, not joined or all) and a 7, 14 or 30 day window. A matching single-number widget shows any one of those counts.
- CTEM records when each tool last reported each device. Tanium and Rapid7 InsightVM report their own last-contact time; other feeds report the time of their sync. The Rapid7 console feed doesn't record a time while the Rapid7 cloud feed is on, so the console can't overwrite the cloud feed's last-assessment time. Merging devices or backfilling sources doesn't count as a report. Records of deleted devices are removed nightly.
- The Splunk sync records which hosts sent events in the last 30 days, using one read-only `metadata` search with the usual run-time cap. Several Splunk integrations add to one list, and a host silent for 30 days leaves it. If the search fails or comes back empty, the previous list is kept, and a failure saving the list doesn't fail the sync.

### Fixed
- OCI: a busy or failing Oracle answer (429, 5xx or a dropped connection) is retried up to four times with backoff, honoring Retry-After up to 30 seconds. A region that still fails is skipped for that run, and the other regions sync. A refusal (401, 403 or 404, for example after a policy change) still fails the run, so stale instances aren't kept. The skipped region's instances are kept rather than treated as terminated, and the card names the region. Before, one Oracle error stopped every region.
- Guardicore can be set up from the Add Integration form, which now asks for its management URL, username and password instead of the generic URL and API key that the connector never read. Missing sign-in details or a non-HTTPS URL is refused when saved, with the reason.

## [1.44.2] - 2026-12-01

Security hardening from an internal code review. Shipper 1.8.4.

### Security
- An account that signs in only through SSO must have signed in within the last 10 minutes to set up its first authenticator.
- Dashboard widgets that show vulnerability or risk detail need the vulnerability view permission. They no longer appear in the catalog for roles without it.
- The dashboard AI routes are limited per person per hour, so one account can't use up the AI budget other features share.
- The app refuses to start if `SECRET_KEY` is empty or still a placeholder, such as the value in the example file.
- An unencrypted value in an integration's stored settings is refused, never read as genuine settings, and never sealed at startup. An installation upgrading from a release that predates encrypted settings must start once on an earlier release first.
- The shipper takes certificate pins and CA files only from its own approval file. Values sent by the server are ignored.
- A kept SSO client secret is dropped when the issuer changes. It has to be entered again.
- The public shipper information endpoint no longer says whether MFA is enforced.
- Software exceptions check that the person may see the asset, as the rest of the asset routes do.
- An approver can't decide an identity verification about themselves.
- Links in hunt tickets and emails are defanged, and links are stripped from learned rule descriptions.
- Splunk hunt searches end on the search head when CTEM stops waiting for them.
- Deeply nested JSON or a malformed `Content-Length` on the shipper routes gets a 400, not a server error.

## [1.44.1] - 2026-12-01

### Fixed
- A Claude model reported by a short name (Haiku55, Sonnet 5.5, Opus48, as GitHub Code Review AI does) is priced from Anthropic list prices like its full id, instead of being left unpriced.

## [1.44.0] - 2026-12-01

### Added
- Admin > AI Usage has a card for each AI provider set up or used this month (Claude, Amazon Bedrock, OpenAI, custom AI, GitHub Code Review AI): its cost, tokens and calls so far, its own monthly cost and token limits, and its own prices. A provider's limits are checked before each of its calls, on top of the overall limits, so one provider can be capped without stopping the others; a cost limit on a provider whose model has no price pauses that provider only, until its prices are entered. A provider's own prices win for its calls and also price what it was already asked this month. GitHub Code Review AI uses its own prices (or Anthropic list prices when it reports a Claude model), never the shared custom prices; the shared prices stay the fallback for custom, OpenAI-compatible and Bedrock providers without their own.
- The AI usage feature breakdown names threat rule drafting.

### Fixed
- Under the overall monthly cost limit, a provider with unpriced use this month pauses only that provider, not every AI feature; a failed AI call that used no tokens never counts as unpriced.
- A provider that hasn't said which model it uses since a restart (GitHub Code Review AI) is priced by the model of its last successful call, instead of being paused as unpriced under a cost limit.

## [1.43.0] - 2026-12-01

### Added
- GitHub Code Review AI: with a GitHub Code Review integration enabled, the AI section offers GitHub Code Review's own model, so CTEM's AI features (hunts, alert reads, threat rule drafting, dashboards) need no AI key of their own. It asks through GitHub Code Review's `POST /api/v1/ai/complete` with the GitHub Code Review integration's address and token (never copied into the AI integration); GitHub Code Review answers only to an administrator's token with the ai scope, and only once its AI page shares the model with API tokens. CTEM's monthly AI budget, rate limit and usage metering apply as for every provider, and Test says plainly what to change when GitHub Code Review refuses.

### Fixed
- A brute-force sign-in whose failed tries came from the person's own phone (a mail or Okta app with an old saved password, on mobile data that shows another IP and a nearby city) is no longer called an attack: it says "probably the person's phone". Only failures from another country than the successful sign-in are treated as an attack; failures from elsewhere in the same country, not from a phone, say to check with the person.

## [1.42.0] - 2026-12-01

### Added
- Identity brute-force alerts from Grip name the real person instead of a masked address: matched by the Okta user the alert names, else by the email, to the directory. Hunts show them as `name <email>`, and a hunt's search for a person finds them even though the stored address is masked.
- Where a brute-force sign-in happened: with Okta connected, each active Grip brute-force alert is read once against Okta's System Log (GET, at most 60 per Okta sync), giving every sign-in try with its IP, city, region, country, browser and OS and Okta's reason for a failure, and the apps the person opened in the 30 minutes after the successful sign-in. The alert's target becomes the Okta sign-in, its source IP and country the successful sign-in's, and it says whether it looks like the person mistyping (every failure from the IP that then succeeded), probably the person (same city, another IP or device) or an attack (failures from elsewhere). Hunts and the Identity page alert detail show all of it; without Okta, the success IP and failed IPs Grip sends are shown.

- Five built-in Threat Curated Rules for the ARTEX AI attack framework abused through 2026: its tooling markers in a command line (probe files, its ProgramData staging folder, fork names, header and user agents, the BLOODALCHEMY implant's files); a web or database server process reading secrets or running reconnaissance as its agents do after exploiting an app; Windows process names running from ProgramData or user folders (its Gh0st RAT, BLOODALCHEMY and miner implants); its Microsoft_UPDATES scheduled task; and the command and control domains published for its campaigns. Each needs an EDR detection plus that evidence. Published IP addresses and file hashes aren't rule material (rules stay generic); add them to the EDR's own indicator list.

### Changed
- A Grip alert about someone CTEM can't find in the directory is left out of hunts: with only a masked address nobody can act on it. It stays on the Identity page.

## [1.41.0] - 2026-12-01

### Added
- Azure imports more than VMs, with the same Reader role: Azure Arc servers (machines outside Azure that Azure manages) join their CTEM device by name or address and fill its OS if it has none, without changing its internet exposure; public load balancers, whose ports count as open from the internet only when the network security groups on their backends allow them; and App Service web apps and API Management gateways as websites by hostname (a custom domain first), internet-facing when public network access is on, restricted when App Service access restrictions allow only listed sources, and not reachable from the internet for API Management in Internal virtual network mode. A website or load balancer is only ever its own row, never a host named like it.
- A resource type a subscription can't be read for (its provider isn't registered, or the role doesn't cover it) is skipped with a warning on the card instead of failing the sync, and a sync whose subscriptions hold nothing CTEM imports says so.

### Fixed
- Cloud Inventory counts only machines as missing EDR or unscanned (a load balancer or web app can't run either), and dashboards don't count an Azure Arc server as a cloud asset (it runs on-prem).

## [1.40.0] - 2026-12-01

### Added
- Threat Curated Rules can require the alerting process, its parent or its grandparent, and words in its command line, and rule out benign ones (`process_any`, `process_none`, `parent_any`, `ancestor_any`, `command_any`, `command_all`, `command_none`, `title_none`). They are checked only on alerts a rule's title or technique already picked, from the alert's stored detail; an alert without detail never matches them. Command lines are compared without the `^`, backtick and quote characters that hide words from a search without changing what runs. Existing rules match and deduplicate as before.
- 18 new built-in rules for current attacks, each tied to the process chain or command line the attack can't avoid: ClickFix from the Run box (directly or through cmd), ClickFix lure text in a command line, FileFix from a browser, the WebDAV rundll32 and net use variant, finger.exe, nslookup TXT payloads, headless console hosts, macOS Terminal and fake password prompts, remote access tools started from a Quick Assist session, Office apps starting downloaders, comsvcs LSASS dumps, kernel drivers loaded from user folders (EDR killers), npm install scripts reading secrets, browser credential theft by script hosts, scripts run straight from downloaded archives, AMSI bypass and Zerologon. They are added on their own where CrowdStrike is enabled.
- Add a rule can ask the AI (when an AI integration is set up) to draft high-fidelity rules from a description. The AI is given the rule framework and this install's alert titles, techniques and process names (never hosts, people or addresses); each draft is checked like a rule typed by hand and tried on the last 30 days of alerts, so you see how often it would fire before saving it. Drafts load into the form turned off; nothing is saved until you save it.
- A rule framework file (`GET /api/v1/threat-rules/framework`, Rule framework on the page): the rule format as JSON Schema, field and matching rules, fidelity guidance and examples, written so any other AI can write rules this system takes, optionally with this install's alert vocabulary. Import rules (`POST /api/v1/threat-rules/import`, up to 50 at a time) checks each one the same way and adds it turned off for review. Test on 30 days (`POST /api/v1/threat-rules/try`) tries a rule before saving it. Admins only; drafting and imports are in the Audit Log.

### Changed
- A rule's Test also checks its process and command line conditions.

## [1.39.3] - 2026-12-01

### Fixed
- A host's lookup never lands on a website, code repository or cloud resource that shares its short name (the website `app.acme.example` is not the server `app.ad.acme.example`): it gets a host row, or a new one, and a website is found only by its exact name when no host fits.
- GitHub Code Review findings that an earlier merge moved onto a host with a website's name are closed on the host (the website keeps its own copies) and the host no longer lists the tool as a source, on the next sync.
- An endpoint tool that reports domain `none` (or `WORKGROUP`, or a NetBIOS name) for a machine in no domain no longer makes a second device beside the host's full-name row: a one-word domain is read as no domain. The duplicates already made are folded once after upgrading, the same way as before: the worker pauses syncing (at most 2 hours, shown in the Integrations banner), waits up to 20 minutes for running syncs, merges, rescores the merged devices, resumes and records it in the Audit Log.
- Fleet EDR widgets count what the EDR coverage check counts, devices that can run EDR: "without EDR" counts (and their device lists), the endpoint scorecard's Missing EDR row, Hosts reporting to an EDR, and the coverage trend, which switches to the new measure from its first recorded day and says so. The "Workstations and servers without EDR" preset is now "Devices without EDR that can run it".

## [1.39.2] - 2026-12-01

### Fixed
- Azure: a sync or connection test that signs in but can read no subscription now fails with the reason (give the app registration the Reader role on the subscriptions, or on a management group above them) instead of reporting success with nothing imported. A subscription listed in Subscriptions that it can't read is named the same way. Only reads are added (one GET per listed subscription).
- An enabled integration that pulls data but has no sync schedule ran only when someone clicked Sync now, with nothing to say so. Its card now says it has no schedule, and adding an integration that pulls data starts with a schedule of every 6 hours (at a random minute; change or clear it before saving). AI, email and SMS integrations and shipper-fed ones need none and are never flagged.

## [1.39.1] - 2026-12-01

### Fixed
- Marking devices for a rescore no longer deadlocks with a sync that is updating the same devices. A mark is now an insert into its own table rather than an update of the device row, so it never waits on a row a sync holds; the post-sync rescore no longer fails with "deadlock detected" and waits for the next run. Marks older than seven days are pruned after each rescore.
- Syncs no longer deadlock with each other on the same devices. The EDR import writes hosts in batches of 200, each committed, instead of holding every host until the end; device location, network discovery and software titles write in one order; and a batch that still meets another job's writes is rolled back and run again instead of failing the sync.
- A device whose rescore fails no longer fails every device after it in the same run; a rescore that meets a sync's writes is run again.
- Vulnerability affected-device counts and first-found dates are refreshed by writing only the rows that changed, in batches, instead of rewriting every vulnerability in one statement.
- The installer's first admin is created once, on a new install with no sign-in account. It used to be recreated with the `.env` password and the admin role at every restart after an admin deleted it.
- A password sign-in that passed its password step before sign-in was switched to single sign-on only can no longer finish its MFA or first-password step.
- Truncating an integration waits for a shipper upload of that source that was already being applied, and an upload now checks for a running truncate after it is marked in flight, so neither can run under the other.
- Devices: the Source filter lists every tool that reported a device you can see (network discovery, autonomous pentest, identity provider, cloud and the rest), by name, and matches a device any of its tools reported rather than only the first.
- Dashboards can be shared with any role whose members can use dashboards, custom roles included, from the roles table; a leftover role that never existed is gone from the list and refused by the API. A dashboard already shared with a role that can't use dashboards still saves, and drops that role.

## [1.39.0] - 2026-11-30

### Added
- Security Overview has a device type filter (server, workstation, network device, printer, phone, camera, storage, mainframe, cloud instance, unknown) beside the risk grade. It narrows the Infrastructure counts, top risk list and exposure table, and the cards open the device list with the same type.
- Dashboard widgets "Control check percentage" and "Control check over time" show a control check's own recorded numbers (for EDR coverage: devices that can run EDR and have it), so a dashboard matches the check's GRC page, curated rules included. The trend notes when the check changed how it measures. Describing a dashboard ("EDR coverage card and a one-year trend") now picks these.
- Add a widget lists every percentage widget under Percentages in the Data menu, whatever section it lives in.
- CTEM keeps two tags in step with the EDR coverage check after every sync: `ctem:edr-in-scope` on every device it counts (has EDR, or can run it and doesn't) and `ctem:edr-missing` on its Missing EDR list, with the check's curated rules. Use them in device filters, dashboard filters, curated rules and exports. Other tags are never touched.

### Changed
- The "EDR coverage" and "EDR and scanner coverage over time" widgets say what they count (live, and a daily fleet snapshot of workstations and servers) and that they don't apply a check's curated rules.

### Fixed
- A newer OS fingerprint for a device that can't run an agent (printer, network gear, storage, camera, mainframe) beats Windows ports from a pentest a week or more older, as a phone's did in 1.38.0: the address changed hands.

## [1.38.0] - 2026-11-30

### Added
- Device type mainframe, for IBM z/OS and z/VM, IBM i (AS/400, OS/400) and AIX, in the inventory and CMDB filters and icons, curated rules, dashboards and the SLA breakdown. These can't run an EDR agent, so EDR coverage lists them under Can't run EDR. AIX was a legacy Unix server before.
- Threat Hunt > IP Address Usage History searches by hostname (short or full, including the name an asset had then), MAC address in any format (`aa:bb:cc:dd:ee:ff`, `aa-bb-...`, `aabb.ccdd.eeff`, bare hex), whole or part, sAMAccountName (with or without `DOMAIN\`) or UPN, as well as by IP address, from the same box. Results say how many assets and people the search matched.

### Fixed
- A device whose newer OS fingerprint says phone (Apple iOS, Android) is a phone even when a pentest at least a week older saw Windows ports on the same address: the address changed hands. Ports the network probe still sees, and print ports, count as before.

## [1.37.0] - 2026-11-30

### Changed
- EDR coverage counts only devices that can run an EDR agent, as decided by the device type evidence: a device with EDR counts as covered, a device that can run an agent and doesn't have one is a gap. Devices that can't run one (printers, network gear, phones, cameras, storage, legacy Unix) and devices CTEM can't identify yet are no longer in the percentage, and the summary says how many of each. A device not classified yet counts by its type, as before. Curated rules still scope the check on top. The check is version 2, since its percentage changed meaning.
- The EDR coverage check page has three tabs instead of one list: Missing EDR (the gaps to fix), Can't run EDR and Unidentified, each with the evidence that decided it. The signed report lists all three with an EDR status column.
- The EDR coverage dashboard widget and the "without EDR" device count use the same scope.

## [1.36.0] - 2026-11-30

### Added
- Device types printer, phone, camera and storage (NAS), in the inventory and CMDB filters and icons, curated rules, dashboards and the SLA breakdown.
- CTEM decides what each device is from evidence after every sync, strongest first: an endpoint agent on it, Windows-only or print service ports a pentest or the network probe saw, the OS fingerprint, weaker port signatures, a directory computer account. It also records how sure it is and whether the device can run an endpoint agent, and shows that on the device page. Ports a firewall answers on for every address are ignored.
- Integrations > Device types (admins): how the type is decided, devices by type, and agent tags, the tags a scanner puts on hosts running its agent, which then count as able to run the EDR agent. Changes are audited and reclassify right away.

### Changed
- A scanner's own asset type (such as "General") no longer makes a device a workstation, and hosts a vulnerability scanner finds first start as unknown until the evidence says what they are. Printers, phones and network gear that scanners had typed as workstations move to their real types, and devices nothing identifies become unknown.
- A device with a directory computer account can't be retyped a printer by opening a print port, so it stays in EDR coverage.
- Curated rules accept up to 12 device types in one list.

## [1.35.1] - 2026-11-30

### Fixed
- A host whose DNS suffix differs from its Active Directory domain (a disjoint namespace) no longer shows up as two devices. The directory names it `host.<AD domain>`, while scanners and agents resolve `host.<DNS suffix>`, and CTEM kept those apart, so the scanner's copy showed as a host without EDR in EDR coverage. The machine domain the EDR reports now counts as one of the device's domains when matching. Duplicates made this way are folded once after upgrading, the same way as in 1.33.4 (syncing paused while it runs, Audit Log entry), and a merged device keeps the EDR's domain, site, OU, policies and host firewall and USB state.
- Merging duplicate devices never folds a website or a code repository into a host, or two repositories whose names differ only in case. They're named like hosts but aren't one.

## [1.35.0] - 2026-11-30

### Added
- Custom roles with permissions by section. Admin > Roles lists every permission, grouped by section (Dashboards, Devices and software, Vulnerabilities and exceptions, Alerts and threat hunt, Identity, GRC, and more). An admin builds a custom role by ticking permissions or by copying a built-in role, edits it later, and deletes it once nothing uses it (users, tag access rules, the SSO default role, shared dashboards). Built-in roles can be viewed, not changed.
- Every page and API route now checks one permission instead of a list of role names, so a custom role's members get exactly what it ticks, server-side.

### Security
- Permissions that control accounts, roles, sign-in or the platform, or that issue tokens, stay with the admin role; nobody gives a permission they don't hold. Role changes need step-up and are audited with what changed. A custom role's permissions are sealed: edited in the database outside CTEM, the role grants nothing.

### Changed
- A page needs the same permission as its data. Built-in roles keep everything they had; a few gain the page for data they could already read: GRC Analyst opens GRC and Vulnerabilities, Inventory opens Devices and Sites.
- Custom roles made before this release keep the permissions their old rows granted.
- "Duplicate role" is now Copy on Admin > Roles (`POST /api/v1/admin/roles` with `copy_from`).

## [1.34.1] - 2026-11-30

### Fixed
- **The app starts with `AUTH_MODE=both` or `oidc_only` when SSO is set up in Settings > Single sign-on.** A startup check wanted the `OIDC_*` environment variables in every SSO mode, so the app exited at start and every page answered 502. That included removing `AUTH_MODE` from `.env` as the README advised, because the built-in default is `both`. Now the environment variables are needed only when SSO is set up from the environment: set all four or none, and a partial set (blank values count as unset) still stops the app with the names of the missing values. Until SSO is saved and turned on in the page, `both` keeps password sign-in on. `AUTH_MODE=oidc_only` in the environment never falls back to passwords: with no working SSO the sign-in page says single sign-on isn't set up and password sign-in is refused (`AUTH_MODE=local_only` is the break-glass). The SSO button is shown only when SSO is set up.

## [1.34.0] - 2026-11-30

Shipper 1.8.3.

### Changed
- **Sign-in accounts and discovered people no longer share one name space.** A person found in Active Directory or Okta could stop an admin from creating a sign-in account with the same name ("Username already exists", for an account nobody could see in Admin > Users). Each side is now unique on its own, whatever the case. Account creation, sign-in, SSO, lockouts and service accounts read only sign-in accounts. The directory and Okta syncs, and the matching of devices to people, read only discovered people. A directory sync never rewrites an SSO account either. A discovered person never gains sign-in or roles by sharing a name. The database change runs once at start: the old constraint is dropped only after both new indexes exist.
- Identity threats can now be resolved, marked a false positive with a note, or reopened from the alert's panel by cyber and admin users. Every change is audit-logged. Okta threats with no new event for 30 days close on their own, and a provider re-sync no longer reopens an alert someone triaged.
- Opening an alert no longer calls the AI on its own unless the alert is critical or high. Other alerts show a **Get AI read** button, and saved reads are reused.
- When two scanners report the same CVE on the same asset, it shows as one finding that lists both tools under "found by". If the finding that stays closes, the other tool's finding comes back.
- Threat Hunt curated rules now run every rule and keep the most severe results, so a late, high-value rule is never skipped because earlier rules already filled the list.
- The CMDB page now loads for everyone allowed to open it, showing only the records they can access. Push to ServiceNow and Export stay with admin and cyber. Push appears only when ServiceNow is set up and reports whether it started. Export downloads a file that follows the current search and type filter, and Total Records shows the full count.
- The administrator account the installer creates must choose a new password at its first sign-in, so the password left in `.env` and backups stops working once it's replaced.
- Grip and FairTPRM have their own setup fields, with hints for Grip's tenant URL and for FairTPRM's IP whitelist and module access. The Twilio card is a Test card like Email, with no Sync Now button or schedule.
- Assets has a **Cloud** tab for cloud resources.
- The Vulnerability Dashboard tiles open the list they count: **High** without the criticals, **Fix high**, **Exploit available**, **New (7 days)** and **Fixed (7 days)**. The vulnerability list has matching filters, shown as removable chips.
- Every connector and feed shows its product name (Rapid7 InsightVM, CrowdStrike Falcon, LDAP / Active Directory, Microsoft Defender for Endpoint, and so on) in Add Integration, the vulnerability Source column, IP history and "found by". Add Integration no longer offers the legacy `ai` entry or the shipper's network discovery. The Source filter adds CrowdStrike Spotlight and Tanium.
- Shipper 1.8.3:
  - When a pinned source's certificate changes, the shipper says to run `open-ctem-collector approve --repin SOURCE`. That shows the old and new fingerprints and re-pins only after you confirm.
  - When CTEM still has its default self-signed certificate, setup says so, points to `docker/certs/server.crt`, and offers to trust that certificate once you've compared its fingerprint. Verification stays on.
  - Setup is easier to read: destinations print as text, the network discovery ports appear once, the approve prompts use source names and yes/no prompts show their default once. The installer labels each step, the day-two summary lists `probe` and `test-ctem`, and the usage comment matches the downloaded file name.
- New API tokens can be given an expiry in days (1 to 3650).

### Fixed
- Membership in privileged AD groups such as Domain Admins never counted in user risk scores when the directory reported the groups by full name. It counts now, so a built-in domain Administrator with a password that never expires grades D instead of B.
- The Discovered Users MFA column counted only CTEM's own authenticator, while the **MFA Not Enabled** tile counted identity provider factors. Both count the same factors now.
- The asset Context tab and the Sites page counted Tanium as EDR. They now count an asset as covered only when an EDR sensor is running on it, which is how Details and the risk score count it.
- Agent proof could show evidence for a different product. It now shows what the agent finds today, and an agent-only vulnerability is no longer named after one host's product when other hosts report it in a different product.
- A Linux package was two or three titles when tools named it differently: under the distribution ("Ubuntu curl") or "Linux", or with Debian's architecture suffix ("libssh2-1-dev:amd64"). It is one "Linux <package>" title now, and stored titles regroup once after the upgrade, keeping review decisions. Package names containing "x86-64" are no longer cut, and the two Windows OpenSSL publishers' builds are one "OpenSSL" title.
- A Windows program sent without a vendor (PowerShell from an endpoint agent) could join a Linux package title of the same name. It never joins a package title now, and installs already there move off it.
- A software title's asset list repeated each asset once per day's report. It shows each asset once now, with every version and source it was reported with.
- A full scanner sync could bring back old findings for a host that was cleaned up as gone, just by repeating a scan from before the cleanup. Those findings stay out now, and a new scan still brings them back.
- The one-time duplicate-device merge now also waits for shipper uploads that were already being applied when it paused syncing.
- The Identity Risk pager on Shadow SaaS, Shadow AI and AI Agents did nothing, so only the first 50 rows could be reached.
- The login page subtitle showed "NONE" when no organization name was set.
- The current page number in list pagers was nearly invisible.
- Action queues showed a CVE id twice when the title already started with it.
- With **Add a KEV line** on, an area chart drew KEV as a filled area over the severities. It's a line now.
- The dashboard's Shadow AI card counted AI apps and agents but said "Unsanctioned AI apps" and linked to Identity Risk. It says "AI apps and agents in use" now and opens the AI page.
- The Reach chip's hover text showed the classic model's percentages under the default risk model.
- The Shippers page showed network discovery as "undefined · every 30 min". It shows its sweep setting and UTC schedule now, and the page subtitle mentions network discovery.
- Editing a token's allowed IPs closed the window as if it had saved, even when the server refused the list. The window now stays open and shows the error. A negative or very large token expiry is refused instead of making an expired token or an error. The token table's empty and error rows span the full width.
- Cancel in the Pause syncing chooser did nothing.
- The AWS, Azure and OCI forms showed **Add cloud instances CTEM has never seen** unchecked, while the connector treats a missing setting as on. The box starts checked now.
- Page Access Tags help listed `admin` (which does nothing) and left out `ai`. Removing every role in Edit User said "User updated" but kept the roles. It now removes them, after a confirmation.
- Branding help text named old defaults and buttons. Reset to Defaults now asks first and no longer lets a later save restore the old favicon. Clearing the menu logo now removes it.
- Admins' **Shared with me** list showed every user's private drafts.
- Small UI fixes:
  - number cards no longer spill under the filter chips in edit mode;
  - the Cloud Inventory filters and Firewall column fit at 1440px;
  - the Not In Scope editor stays in its column, and disabled buttons look disabled;
  - a pending exception says it's counted once approved, not "covers 0 findings";
  - empty states no longer name one vendor or a shipper version;
  - the Identity Risk subtitle no longer credits only one product;
  - the Data retention note says UTC;
  - the vulnerability search placeholder fits.
- README: the KEV floor applies only to the classic model; the installer picks other ports when 80 or 443 are taken; the custom roles description matches what roles do today.

## [1.33.5] - 2026-11-30

### Fixed
- **Accepted risk** (dashboard number and trend) was always 0%. It counted open findings with an exception, but an approved exception moves the findings it covers to Risk accepted, so nothing ever matched. It now counts findings an exception accepted, against everything still exposed (open plus accepted); false positives aren't counted as accepted risk. The trend's heavy numbers (assets by worst severity, accepted risk %) are recomputed every 4 hours instead of once a day, so a first run before any sync no longer leaves a 0 until the next day.
- **Past SLA** meant two things under one label. The Vulnerability Dashboard tile and the vulnerability number widget count critical and high findings past their SLA (as the SLA check does) and now say **Critical/high past SLA**; their link opens that same list. The Security Overview rows count every severity against its own SLA and now say **(any severity)**.
- Cloud resources a CSPM tool reports (buckets, roles, security groups) counted as on-prem in the cloud vs on-prem widgets (assets over time, MTTR, vulnerabilities vs risk, top vulnerabilities). They count as cloud now.
- **Alerts over time** left out informational alerts while **Alerts by severity** counted them, so the two disagreed. Both have every severity now.
- **Most widespread vulnerabilities** listed one CVE once per scanner, each with that tool's title and only its own device count. It's one line per CVE now, under the title of the row that reaches the most devices, with each device counted once however many scanners report it.
- Attack Paths **Top pivot points** took the riskiest internet-facing devices and never looked at chains, so hosts with nothing reachable could top the list. It now counts the chains each host is in (with the same model the chain list uses), leaves out hosts with no reachable findings, and ranks by chains, then KEV, then risk. A new **Chains** column shows the count. The Grade chip is colored by grade instead of by KEV count, the Type column uses plain words, and the page loads the hosts' findings in one query instead of one per host.
- The attack chain score is 0 to 10 (the average of the two hosts' worst CVSS) but was drawn as 0 to 100, so the worst chains looked green. The bar and chip use the 0 to 10 scale now. With **KEV only** checked and no chains found, the page no longer says "great posture".
- A CVE with two vulnerability rows (two scanners) could keep a blank EPSS score on one of them forever, because the other row's score made the CVE look up to date. Every row of a CVE is filled and refreshed now.
- Grip AI agents showed `[object Object]` under Reach, and every agent with any sharing setting (even personal) counted as "shared with others". Sharing is stored as one word now (organization, personal, ...), older rows are read the same way, and only sharing beyond the owner is a concern.
- A Grip integration with a refused token, a wrong Base URL or a web page instead of data finished "Active" with zero records. The sync now fails and says why on the card. A module this tenant doesn't have is a warning on the card, and the rest of the sync goes on.
- **Test** on an Anthropic or OpenAI integration said "Connection successful!" for a wrong or revoked key. It passes only when the provider answers, and otherwise says why: the key was refused, the model isn't available to this key, or rate limited.
- Utilization warned the disk would fill "in about 8 days" on a young install, from 6 hours of history and a first big import. The projection now needs 3 days of history, and one-off jumps (an import, a restore) count as normal growth.
- MAC addresses were stored as each tool spelled them (`A4:BB:6D:52:EC:3B`, `a4-bb-6d-52-ec-3b`), so one network card looked like two. Every write now stores them lowercase and colon-separated. Existing rows are rewritten by the hourly maintenance job, and search finds a MAC however it's typed.
- Tanium made every new host a workstation, so a Linux server it saw first (Amazon Linux, Ubuntu, RHEL) stayed one. A new host's type now comes from its OS, chassis and platform: Linux is a server unless it's a desktop distro or a laptop. A host already typed workstation becomes a server when Tanium reports a server chassis or a Linux VM. A host matched to a cloud instance becomes a server too, unless its OS is a desktop one (a cloud desktop stays a workstation).

## [1.33.4] - 2026-11-30

### Changed
- A host no tool has seen in the Data retention window, and that the network probe has confirmed silent, is now deleted when only NodeZero or the probe ever reported it. Before, only probe-only hosts were deleted, so a host NodeZero once saw stayed as an empty asset for good. A host a scanner, EDR or directory still lists keeps its record (its findings go, as before), so the stale-record check can still tell you to retire it in that tool.
- NodeZero keeps a weakness open until a later pentest tests that host again, so a host that's gone stayed open there, and every NodeZero sync wrote it back. A NodeZero weakness last seen before the Data retention cut-off is now written only to a host CTEM still has and the probe hasn't confirmed silent; it never makes an asset for a host nothing else knows. Otherwise it's left out and its finding removed.
- Duplicate devices made before 1.33.3 are folded once, automatically, after upgrading: syncing is paused (at most 2 hours, shown in the banner), running syncs are given up to 20 minutes to finish (else it tries again an hour later), the duplicates are merged with the same rules as `merge_devices`, only the merged devices are rescored, syncing resumes and the Audit Log records it. It never runs while an admin has syncing paused, and never twice.

### Fixed
- NodeZero findings carried over from an earlier sync no longer fail to compare their first-seen times when the database hands back times without a zone.
- The README said hosts only NodeZero reported were removed; nothing removed them until this release.

## [1.33.3] - 2026-11-29

### Fixed
- Two integrations syncing at the same moment no longer make two devices for one new host (one under its FQDN, one under its short name). A new host's device is now made in a short transaction of its own, under a per-host lock, and committed at once, so the next sync to meet that host finds it and adds to it. Every connector that creates hosts by name goes through it. Duplicates made before this upgrade stay until `python -m api.maintenance.merge_devices --apply` folds them.
- Cloud and EDR syncs running together no longer fail on a tag both meet for the first time ("Saving the results failed (a database error)", the whole sync lost until its next schedule). Tags and tag links are written with insert-or-skip, and a sync that still hits a unique-key clash retries on its own after 5 minutes, like a deadlock.
- Finding and vulnerability lookups by source id are indexed (`findings (source, source_id)`, `vulnerabilities (source, source_vuln_id)`). Every connector and shipper upload looks up each incoming finding this way, and without the index each one scanned the whole findings table, so large uploads crawled and held the database at full CPU. On upgrade the indexes are built in the background, without locking writes, after the app starts (a half-built one from an interrupted start is rebuilt); new installs get them when the tables are created.
- Truncate on an integration card is refused up front while a sync of that source is running, and the dialog says so before you type the name. Before, it was accepted, then refused in the background with nothing on the card saying it hadn't run. A truncate refused or failed in the background now says so on the card.

### Security
- Integration changes are audit-logged: create, edit, test, Sync Now and remove, with who, from where, the vendor and name, and the names of the settings added, changed or removed. Setting values (keys, passwords, tokens) are never written to the log.
- Sign-ins are audit-logged: success (password, single sign-on, with or without MFA), each refusal and why (unknown account, wrong password, disabled or locked account, locked out after repeated failures, MFA code rejected, account changed outside CTEM, no role with access), MFA enrollment at sign-in, sign-out (once: replaying an ended session's cookie adds nothing), and the shipper installer's admin sign-in (its password-only first step is logged as a password check, not a sign-in), each with the address and browser. A refusal names the account only when one matches. Passwords, MFA codes and whatever was typed as a username are never recorded.

## [1.33.2] - 2026-11-28

### Changed
- New default open-ctem mark (concentric rings, the core in the accent color) in the menu bar and on the sign-in page, and a built-in favicon (`api/web/static/img/favicon.svg`) used whenever no favicon is uploaded in Admin > Branding. Before, a server with no uploaded favicon had none, so browsers kept showing whatever icon they had cached for that hostname. An uploaded logo or favicon still wins, and uploaded SVG is still refused.

## [1.33.1] - 2026-11-28

### Changed
- Installing where ports 80 or 443 are already in use no longer fails. The installer says which port is taken and by what, gives open-ctem free ports on this server only (HTTP 8080, HTTPS 8443, the reverse proxy listener 8085, or the next free ones) in `.env`, trusts the client address a reverse proxy on this server forwards, and ends by saying what to point the proxy at. A restore onto such a server does the same. With 80 and 443 free nothing changes; the ports are now settings (`PUBLIC_BIND`, `HTTP_PORT`, `HTTPS_PORT`, `LB_PORT`).

## [1.33.0] - 2026-11-28

### Added
- Tanium: **Pull running processes**, off by default, finds AI agents running on endpoints from Tanium's Running Processes sensor (local model servers such as Ollama, LM Studio and llama.cpp; coding and desktop agents such as Claude, Codex, Aider, Cursor and Copilot; MCP servers). Only processes named like an AI agent are kept, never the rest. It needs read access to that sensor in Tanium; when Tanium refuses it, the rest of the sync still succeeds and the card says what to ask for.
- AI Inventory: a Running AI Agents tab (each process, how many endpoints run it and which), and a machine's Tanium tab lists the AI agents seen running on it.

## [1.32.0] - 2026-11-28

### Added
- AI Inventory (cyber and admin): every AI agent, AI app, AI browser extension and installed AI tool in one place, each marked sanctioned, unsanctioned or not reviewed, with filters and search. Agents show their owner (linked to their identity page), whether they're shared or connected to the internet, and their concerns; apps and extensions show their users; installed AI software shows how many assets run it.
- A control check for AI agents, `ctem_ai_agents`: an agent that's marked unsanctioned, or unreviewed and shared, internet-connected or without an owner, fails; other unreviewed agents warn; no AI agent data is an error, never a pass.
- A person's identity page lists the AI agents they own.
- Grip AI agents keep their review state and the platform they're built on. Grip's API doesn't say what an agent can access, so agents are judged by who can reach them.

### Changed
- Code comments use generic example names.

## [1.31.0] - 2026-11-28

### Added
- A control check for unauthorized AI software, `ctem_unauthorized_ai_software`: assets running AI software that isn't approved, found by name (assistants, chat and agent apps, browser extensions and local model runners such as ChatGPT, Claude, Copilot, Gemini, DeepSeek, Perplexity, Ollama and LM Studio). Software marked unauthorized fails the check; AI software not reviewed yet warns, because it's shadow AI nobody has decided on; approved AI, and AI an exception allows on an asset, doesn't count. Its report (the check's page, and the signed CSV) lists each asset with the AI software, version, status, why it's unauthorized, and which tool reported it.

## [1.30.0] - 2026-11-28

### Added
- Self-healing for background work, so a passing problem fixes itself instead of becoming a support ticket. A sync that fails for a reason that should pass (a database deadlock or lock timeout, a dropped connection, the vendor timing out, rate-limiting or answering 5xx) retries on its own after 5, 15 and 45 minutes, and its card says when; a failure a person must fix (401/403, credentials, a missing scope or setting) isn't retried in a loop. This covers every connector, with no per-connector code: a sync is an upsert, so running it again is safe. Previously a failed sync waited for its next schedule (three days for a NodeZero sync that runs every third day).
- Daily jobs that didn't run at their time of day (the scheduler paused or restarting then) run as soon as it's noticed, within 5 minutes: the full rescore, the threat intel refresh, database upkeep and the finding history roll-up.

### Changed
- Writes that mark many assets for rescoring take their row locks in a consistent order, so two jobs writing the same assets rarely deadlock in the first place.

## [1.29.7] - 2026-11-28

### Fixed
- The daily full rescore didn't run when the server was deployed more than once a day: it was a "every 24 hours from when the scheduler started" timer, which restarts with every deploy, so many assets went days without a full rescore (anything that didn't change, such as days offline or a new scoring factor, waited). The full rescore now runs at 05:00 UTC and the threat intel refresh at 01:30 UTC every day, whatever restarts in between; a test keeps any job from running on a day-long timer again.
- A NodeZero sync could do an hour of work and then lose all of it to a deadlock with another job writing the same assets in its last save (every open weakness, then the rest closed). That save is now retried from the start, as each pentest's own save already was.

## [1.29.6] - 2026-11-28

### Fixed
- The asset's "Why" also names the pentest behind NodeZero's own findings (for example a weakness with no CVE): the pentest's name and date from the asset's newest pentest view when it's the same pentest, otherwise when NodeZero last found it.

## [1.29.5] - 2026-11-28

### Fixed
- "Why C, risk 54/100?" on an asset listed reasons (say, "A pentest exploited it here") without saying what: which finding they were about, or which pentest. It now names the finding that weighs most, as a link to its vulnerability, and the NodeZero pentest that proved it and when (found on the finding, or on the pentest's own finding for that CVE merged into it), with a link to the Pentest tab. An asset shows it from its next rescore. The explanation also stays valid when its reasons are long (the least telling are dropped instead of the text being cut).

## [1.29.4] - 2026-11-28

### Changed
- Documentation reviewed for production. README: what's needed to run CTEM; API docs are admin-only; all 25 control checks; the real roles; full `docker compose` commands for maintenance; that installed servers start with `AUTH_MODE=local_only` and `MFA_REQUIRED=false` and when to change them; a certificate for running without the installer; when an upgrade can't roll the code back; a link to the new SECURITY.md. The project overview describes the risk-based model (and admin sign-ins) and points to this changelog for versions. The integration page is a public status table. `.env.example` documents every setting the app reads, says to clear the first admin's password after first sign-in and what `PUBLIC_URL` is for, and no longer lists two settings that upgrades then flagged as new.
- Figures, names and events from one deployment are gone from the changelog, docs and code comments; examples are generic.

### Added
- SECURITY.md: how to report a vulnerability privately, what's in scope, and how releases are checked.

## [1.29.3] - 2026-11-28

### Changed
- The automated test suite (`tests/`) and its settings (`pytest.ini`) are no longer published in the repository; they aren't needed to run CTEM. They stay with the maintainers, and every release still passes them before it ships. Both are in `.gitignore`. Earlier releases' history still contains them.

## [1.29.2] - 2026-11-28

### Changed
- README: "What's in this repository", near the top, says which files and folders are needed to run CTEM and which are development only (the test suite, test and SBOM tooling, repository housekeeping), so the public repository reads clearly. The version line at the top is current again (it said 1.15.0).

## [1.29.1] - 2026-11-28

### Security
- The CTEM image and the shipper image run Python 3.13.18 (were 3.12.16 and 3.12.15), pinned to an exact Python version (`python:3.13.18-slim-bookworm`) rather than a moving tag. That carries the fixes for CVE-2026-115557 and CVE-2026-3446 (the latter has no 3.12 fix). The full test suite passes on 3.13.18. Rebuild Docker shippers to pick it up; a shipper installed without Docker now prefers python3.14 or 3.13 when the box has them. CVE-2026-115559 (and four more) and CVE-2026-124249 are fixed only in CPython 3.16, not released yet.
- A software title's "reported as" names came from every asset, so a person who sees only some assets also saw the exact names (versions included) reported on others. They now come only from that person's assets, like the rest of the title.

### Changed
- SBOMs for both images, always current: `sbom.cdx.json` (CTEM) and the new `sbom-collector.cdx.json` (shipper), each built inside its exact base image by `scripts/make_sbom.sh`, and each naming its base image and Python runtime as well as every package. The precheck fails when either falls behind a pinned package or a base image.

## [1.29.0] - 2026-11-28

### Added
- An admin signing in interactively raises a host's risk (impact, through the privileged-credentials factor the model already had but nothing set). Workstations, where admins should use runas or sudo: any admin as the last sign-in +40%, an admin among recent sign-ins only +25%, with no exceptions. Servers: an account in a privileged AD group +40%, an admin-named account +25% (the admin sign-in check's patterns plus Administrator and root), recent only +10%; servers the admin sign-in check's curated rules leave out (jump servers) don't count. The score's reasons name it. Most hosts it affects move one grade (A to B, B to C). A change of last sign-in rescores the host; recent sign-ins and AD group changes count at the nightly full rescore.

## [1.28.0] - 2026-11-27

### Added
- A person's manager: on Discovered Users (a Manager line) and on an asset's Details under the detected user (a Manager link opening the manager's first and last name, email, title and department, with a link to their record). Admins and cyber only, like the asset's Identity tab. The manager comes from the directory: AD names them by DN (Okta's AD sync brings it), and CTEM matches the person with that DN (case and spacing ignored); a manager CTEM hasn't seen shows by name. People now keep a keyed hash of their DN for the lookup (the DN stays encrypted); it fills in at the next LDAP and Okta syncs.

## [1.27.0] - 2026-11-27

### Added
- Every ITDR alert opens in full from Identity Risk (and a person's page): the source IP and country, what the identity provider decided and why (for Okta ThreatInsight, for example: denied, with the threat it saw), the network owner, proxy, zone and user agent, how many times it repeated and over what span, and the person when there is one. Cyber and admin only; only known fields of the raw event are shown. Alerts with no person used to open nothing.

### Fixed
- One Okta ThreatInsight attack was dozens of alerts, one per blocked request. After each Okta sync, active alerts with no person, the same title, source IP and Okta reason, each within 24 hours of the last, are one alert with a count (x28) and its first and last time seen; the repeats are resolved with a pointer to it, not deleted.

## [1.26.2] - 2026-11-27

### Fixed
- Every CrowdStrike firewall policy with port ranges looked changed on every shipper upload, so every host on it was rescored for nothing (thousands of hosts, minutes of rescoring, each time). The ranges arrive as pairs that Python keeps as tuples and read back from the database as lists, and a tuple never equals a list, although the stored JSON was byte for byte the same. Policy bodies are now kept as stored JSON and only written when they differ, and the rescoring check compares JSON values in their stored form. Rules keep the order CrowdStrike reports; a real change, including the rules in another order, still rescores the policy's hosts.

## [1.26.1] - 2026-11-27

### Added
- A warning in the log when one save marks more than 100 devices for rescoring, saying why: how many directly and through EDR policies, and which inputs changed (counts and field names only, never hostnames or values); bulk marking names the module that did it. Some CrowdStrike shipper uploads mark thousands of devices whose score inputs end up unchanged; this shows what does it.

## [1.26.0] - 2026-11-27

### Added
- CrowdStrike Spotlight on or off with a checkbox, on the CrowdStrike integration's card and on the shipper's CrowdStrike source: one setting (the shipper's own), shown and changed in both places, audited. The box stops asking Falcon for Spotlight at its next check-in; CTEM drops Spotlight data still on its way while it's off, so a full pass closes nothing then. Existing Spotlight findings are kept.

### Changed
- The shipper's Falcon products (policies, Zero Trust Assessment, Spotlight, Discover, alerts, Intel, event stream) are checkboxes instead of On/Off lists.

## [1.25.2] - 2026-11-27

### Fixed
- Updating a CrowdStrike alert from Cyber Threats always failed ("The server refused that"): the audit entry recorded the alert's key (about 110 characters) as its resource id, a 36-character column, so Postgres refused the insert and the whole update rolled back. An audit resource id longer than the column is now stored as its UUIDv5 (the same for the same resource, so still searchable), and the alert update's audit detail names the alerts. The tests had missed it because SQLite doesn't enforce column lengths; they now check the stored id fits.

## [1.25.1] - 2026-11-27

### Fixed
- The daily EPSS refresh (over a thousand requests to FIRST covering every published CVE, several minutes) threw away every score it had fetched when one request failed near the end (FIRST rate-limits), so every post-sync run after that spent those minutes again asking and failing again, holding rescoring back. It now keeps what was answered and stops at the first refused request; the next run asks only for the rest.

## [1.25.0] - 2026-11-27

### Added
- Pause syncing on the Integrations page (admins): all integration syncing stops for 30 minutes, 1 hour, 4 hours or until resumed. No scheduled sync starts, Sync Now and already-queued syncs are skipped, and on-prem shipper uploads are refused with "send again on the next run" (the shipper keeps its data). Running syncs finish and scoring carries on, so the worker can drain before maintenance. A banner shows who paused it and when it resumes; a timed pause ends on its own; both changes are audited. Kept in the database, so it holds across restarts.

## [1.24.1] - 2026-11-27

### Changed
- A Linux distribution's own packages are system components, not third-party software (thousands of "Linux ..." titles on a large Linux estate, all shown as third-party before). A scanner reports every Linux package with the vendor "Linux"; the distribution's own carry its release tag in the version (el8_10, amzn2023, ubuntu, deb12u, a SUSE 15 build number). Vendors' packages built for a distribution (falcon-sensor, mysql-community, Oracle jdk and others) and packages with no tag (a vendor's agent, database client tools, Chrome) stay third-party. Stored titles are reclassed once.

### Fixed
- Tanium's software from Linux endpoints is named like a scanner's ("Linux <package>"), so it meets the same title, and a Windows product Tanium reports without a vendor no longer joins a Linux package of the same name (a Windows security agent had landed on the "Linux" title of the same name; it moves at the next Tanium sync).
- A title whose product name is only an edition word after its vendor ("Enterprise" from Splunk, titled "Splunk Enterprise") was renamed to the bare vendor on the next regroup and back on the next upload; it keeps its name now, and a regroup never tries to create a title that already exists.

## [1.24.0] - 2026-11-27

### Changed
- One software title per product whichever tool reports it. Titles are keyed by their normalized name, not vendor and name, so vendor spellings ("SolarWinds Worldwide, LLC" and "SolarWinds") are one title, and a name sent without a vendor (Tanium) joins the title that is that name led by its vendor ("PuTTY release" and "Simon Tatham PuTTY release" are "Simon Tatham PuTTY"). Versions in brackets ("- (2024.2.0.50539)") and a trailing "release" are dropped from titles. Stored titles regroup once (often by a quarter or more), keeping the strictest review decision and exceptions.
- One vulnerability per CVE across InsightVM and Tanium: a Tanium finding uses InsightVM's catalog entry when InsightVM has a check about that CVE alone (never a bundle check), so the Vulnerabilities page lists the CVE once with every affected machine, and an exception on it covers both tools. Existing Tanium findings move at the next Tanium sync; Tanium's emptied catalog rows are removed.
- Identity > person: the cards open what is behind them. Identity risk shows its parts, Leaked, Reused and Weak passwords filter the password table to those apps, and ITDR alerts and Posture findings go to their lists.

### Fixed
- The Vulnerability Dashboard could say it couldn't load: a filtered view nobody had opened in the last 30 minutes was built during the request (tens of seconds with a large set of Tanium findings) and the proxy gave up. Each view is now built once and kept: visits answer at once from the last build and an old build is redone in the background; a view never opened before is built once for everyone asking (the page shows that it is being built), at most two at a time per app process.

## [1.23.3] - 2026-11-27

### Changed
- Tanium findings have a **Proof** button, like InsightVM's, on a device's findings and a vulnerability's affected devices. It opens the same Proof dialog with what Tanium found against the vulnerable range and its fix. On an InsightVM finding Tanium also found, the dialog shows InsightVM's live proof and then Tanium's, each under its tool's name.

### Fixed
- The inline Tanium proof under a finding's title closed by itself a moment after it was opened, because the findings table redraws. It is gone; the Proof dialog replaces it.

## [1.23.2] - 2026-11-27

### Fixed
- Saving a large batch was quadratic: the rescoring hook checked every changed object against a set it rebuilt on each check (SQLAlchemy builds `session.new` anew on every access). A Tanium page of tens of thousands of new findings took minutes; it now takes seconds, and every big import gains the same.

## [1.23.1] - 2026-11-27

### Fixed
- Tanium's first sync failed on a database deadlock with the EDR import, both updating the same assets. Each page of a Tanium sync is now its own transaction that is rolled back and run again (up to four times) when it hits a deadlock.

## [1.23.0] - 2026-11-27

### Added
- Tanium integration, rebuilt and verified against a live Tanium deployment: Tanium's API Gateway over GET only, read queries only, an allow-list of sensors (never BitLocker Key). It brings endpoints (matched to existing assets) with hardware, users, disk encryption and patch installation history; installed software; and Tanium Comply CVE findings with their proof (the file and version found against the vulnerable range, the person's profile folder masked). Findings close when Tanium checks again and no longer reports them, or when a machine leaves Tanium; a machine with no results is left as it was, and a CVE excepted in Tanium is closed with that note. Set the API URL and a read-only token; add the CTEM server's address to the token's trusted IP addresses.
- Asset page Tanium tab and a Last patch installed line (Not patching past 30 days), to find machines that stopped patching. Posture findings for computers with no patch in 30 days, no successful patch scan in 7, and no disk encryption.
- Pull options on the InsightVM and Tanium cards: Pull vulnerabilities, Pull software inventory and (Tanium) Pull disk encryption, so each kind comes from the tool you choose. Existing integrations keep pulling everything.
- One finding per CVE per machine across InsightVM and Tanium: Tanium's merges into InsightVM's ("Found by Rapid7 InsightVM + Tanium", with Tanium's proof), the earlier first-found date wins and a fix counts once. When Tanium sees it fixed after InsightVM's last look (and knew every CVE of that check), InsightVM's closes with a note until InsightVM's next check.

### Changed
- InsightVM keeps every CVE a check covers, not just the first, so checks like an Oracle Java CPU line up with other tools CVE by CVE (existing checks fill in at the next full sync; Microsoft checks already carry their CVE in their id).

## [1.22.1] - 2026-11-26

### Fixed
- A sync cut off by a worker restart (a deploy, a crash) no longer stays "running" for good or holds back that integration's syncs for 3 hours. Each job and sync lock now records which worker start runs it; when a worker starts, and every 15 minutes, CTEM closes the runs left by a worker start that is over (marked "Interrupted by a restart") and frees their locks. A second worker that answers is left alone. Any run still open after 6 hours is closed as a backstop, except an on-site collector's, which closes its own.

## [1.22.0] - 2026-11-26

### Added
- IDV > Iframe Code: Delete for a revoked embed (a live one must be revoked first). It removes the embed, its already-disabled token and its old panel sessions; the verifications it sent and the audit log stay.
- Caller verification on any website: IDV > Iframe Code now offers Other website beside ServiceNow, with the steps, a plain iframe (and an optional listener for the result, checked against CTEM's exact address) and server code in Node.js, Python or PHP. The website's server keeps the embed's token and asks CTEM for a one-time panel link per page view; the same site, server-range and analyst-network limits apply.

## [1.21.2] - 2026-11-26

### Changed
- With one Persona template in both fields, the Send re-verification link dialog and the ServiceNow panel say Persona decides (a government ID and a selfie if Persona has no ID on file, otherwise a selfie) instead of promising one, and hide Require a government ID and a selfie, which that template can't enforce. After an expire or revoke they warn that a selfie-only pass will wait in Pending for an IDV approver.

## [1.21.1] - 2026-11-26

### Fixed
- When Persona refuses to start a verification, the message now gives Persona's reason (for example "Inquiry template is not deployed to this environment").
- People expired or revoked before 1.19.1 had no kind recorded and were treated as revoked (their next ID-and-selfie pass waited for an approver). The kind now comes from their latest audit entry, so an expire behaves as an expire.

## [1.21.0] - 2026-11-26

### Added
- Threat Hunt > IP Address Usage History (admin, cyber): which asset, and which person on it, held an address, and from when to when. Recorded hourly from every asset a tool saw, private (RFC 1918, carrier NAT, IPv6 unique local) and public addresses alike, as spans that grow while nothing changes and split when the address, person or asset changes. Each answer says how it was attributed: which feed put the address on the asset's record and in what role, which tools reported it, and how the person was tied to the asset (detected user from sign-in data, assigned in CTEM, or last sign-in reported by the EDR). Search by an address exactly or by its /24 (IPv6 /64), at a moment or in a window, or open every address an asset or a person held. Times are GMT, with Show in time zone (typed times are read in that zone too). Addresses are encrypted at rest and found by keyed hash; every search is audited.
- Admin > Data retention: how long IP address usage history is kept (default two years, 30 days to ten years), with how many spans there are and the oldest.

## [1.20.1] - 2026-11-26

### Added
- Persona integration card: Templates in use (admins). Each inquiry template with its status in Persona, uses (all time and last 30 days), passes, how often it ran selfie-only, last use, and what CTEM uses it for (ID + selfie links, selfie-only links, earning the badge). Explains inquiry templates (itmpl_) against verification templates (vtmpl_).

## [1.20.0] - 2026-11-26

### Added
- Selfie or ID + selfie re-verification. Someone with a valid verified government ID on file (passed in a check that counts, since their last expire or revoke) is sent a selfie-only check that matches their face to the verified one; anyone without one, and everyone after an expire or revoke, is sent a government ID and a selfie. The Send re-verification link dialog and the ServiceNow panel show which one and why ("On file: Driver's license (US), verified ..."), and the sender can require ID + selfie instead, never less.
- Persona integration: a selfie-only template setting (blank = always ID + selfie). The panel says Identity verified for a selfie check only when the face matched the verified one.

## [1.19.1] - 2026-11-26

### Changed
- IDV Expire and Revoke now differ in what brings the badge back. Expire (no longer enough): the person must verify again with a government ID and a selfie, and that pass restores the badge by itself. Revoke (something was wrong): their approved checks are declined in Persona, they can verify again, and their next pass waits in Pending for an IDV approver to confirm.
- Both open a confirmation dialog that says the person will have to verify again with a government ID and a selfie, and offers "Also send a re-verification link now" to a verified text or email contact (with the recently-changed check); the outcome shows as a message.

## [1.19.0] - 2026-11-26

### Added
- GRC > Past SLA check: a Drill down panel. Devices, Findings and Fixes open those lists filtered to findings past SLA; Risk grade shows the past-SLA findings by grade (each opens the vulnerabilities at that grade); tiles by kind of asset (workstations, servers, network devices, cloud, code, web apps, other) show findings and assets past SLA, filter the list below on click, and open those assets. The list gains Asset and Risk grade columns.
- Devices list: past_sla filter ("With findings past SLA" chip). Fixes: past_sla filter ("Past SLA only" chip), ranking only past-SLA findings.

## [1.18.4] - 2026-11-26

### Changed
- Risk scores read as what they are: "Risk 37/100" (0 is no risk, 100 the worst; lower is better, said on hover) on the devices and Discovered Users lists, device and person details, the dashboard, threat alerts and the Why link, with Score columns named Risk. Bars are colored by the same bands as the grades. Nothing stored or exported changes.

## [1.18.3] - 2026-11-26

### Added
- Persona integration: Enable IDV approval. Unticked, the IDV page, its review queue and sidebar link (with its bubble) go away and approve, decline, revoke and the live ID read are refused; the IDV badges keep showing. An integration saved before this setting counts as on.

### Fixed
- Discovered Users showed in the sidebar for IT Operations and Read Only, then said "Error loading users": its data is admin and cyber only, so the page and link now are too.

## [1.18.2] - 2026-11-26

### Fixed
- In 1.18.1 every click on a page opened the Send re-verification link dialog (and it couldn't be closed): the page's marker for who may send shared the buttons' attribute name. It now has its own.

## [1.18.1] - 2026-11-26

### Added
- Admin > Roles: click a role to see who holds it (username, name, email, kind, status, last sign-in).

### Changed
- Send re-verification link (Discovered Users, a device's detected user) is only for IDV Approvers and IDV Validation members: the button shows only for them, and the server checks the new idv:send permission. Cyber and admin still see IDV details.

## [1.18.0] - 2026-11-26

### Added
- Caller verification for the service desk, embedded in ServiceNow tickets (docs/servicenow-caller-verification.md). An analyst finds the caller, sends a Persona check to their verified MFA phone or email, and watches it live: sent, delivered, opened, verifying, then Identity verified (with the ID type and country and the face match) or Not verified with the reason and what to do next.
- IDV page > Iframe Code (admins): make an embed (the exact service desk site, its server address ranges, the analysts' network ranges), get its token once with the steps and a paste-ready ServiceNow UI Macro, see each embed's use, and revoke any of them, which stops its token and open panels at once.
- Locked down: only the embed's IP-bound token starts a panel (never a browser session); only its exact site may frame the panel (CSP frame-ancestors; every other page stays unframeable) and the page holds no data; a one-time launch token in the URL fragment (2 minutes) is traded once, from the analysts' network, for a 30-minute session key kept only in memory and tied to that address; no cookies; CORS stays closed; the result is posted only to the embed's site, and ServiceNow's server can read it with its token.

### Changed
- After a revoke or expire, only a new check that passed both a government ID and a selfie matching that ID brings the IDV badge back (or an approver's approval); a selfie-only re-check never does.
- IDV Pending shows only what needs a decision (failed or flagged checks, and passed-but-not-ID-verified ones); a check the person hasn't finished, such as a link not yet opened, no longer sits there.
- An embed's token has its own role (IDV Desk Embed) and is refused everywhere except starting panels and reading their outcome; links go only to people CTEM discovered, never to CTEM sign-in accounts; the panel says Identity verified only for a government ID with a matching face; searches per panel are counted atomically; each analyst has their own hourly send limit, with a ceiling per embed; the generated ServiceNow macro starts a fresh panel on every form render.
- The send logic behind Send re-verification link moved to one shared module, so the button and the service desk panel follow exactly the same rules.

## [1.17.3] - 2026-11-26

### Fixed
- Send re-verification link failed with "Persona didn't start the verification": Persona's short link is on perso.na, its own link shortener, which CTEM's link check didn't accept. It now accepts exactly withpersona.com, its subdomains and perso.na.

## [1.17.2] - 2026-11-26

### Added
- Twilio: Send test text on the integration card (admins): a short fixed message with no link to the number given, up to five an hour, audited with the number masked; Twilio's own reason shows when it refuses.

### Changed
- Twilio phone numbers must be in international (E.164) form, + then the country code and number. Spaces, dashes, dots and brackets are tidied away (+1 (555) 010-0123 is saved as +15550100123); a number without its country code is flagged as you type and refused, never guessed.

## [1.17.1] - 2026-11-26

### Changed
- Email integration form shows only the fields for the chosen way of sending: SMTP host, port, security, username and password for an SMTP server; tenant ID, app (client) ID and client secret for Microsoft 365 (Graph API). Switching hides the others, and hidden fields aren't saved.

## [1.17.0] - 2026-11-26

### Added
- Send re-verification link: a button by the person on Discovered Users and by a device's detected user (admin, cyber and IDV Validation, permission idv:request). CTEM starts a Persona check on the service desk's template (the person's identity provider id as its reference, their directory name prefilled so the name comparison runs) and sends its one-time link, good for 24 hours, by text through Twilio or by email.
- It goes only to a contact the person's SSO/MFA provider verified: the phone of an active SMS MFA factor, or the address of an active email MFA factor. Never a directory phone, a voice-only factor or a number typed in, and the full number or address never reaches the browser. Okta fills these today; another provider (Ping, Duo, ...) works by filling the same fields.
- A contact enrolled or changed in the last 7 days (or with no date) needs the sender to confirm it with the person another way first, since that is what an account takeover looks like. The dialog shows each contact's enrollment date.
- Not for service accounts or accounts the provider doesn't hold as active. One link per person every 10 minutes, 30 an hour per sender. Every attempt is recorded and audited, failed ones too; the link itself is never stored, logged or shown.
- Okta sync reads each person's email MFA factor and when each factor was enrolled or last changed (everyone's factors are read again once).

## [1.16.3] - 2026-11-26

### Changed
- IDV bubble (sidebar and the Pending tab) counts only checks from the last 5 days waiting for review; older ones stay in the list under Show all.

## [1.16.2] - 2026-11-26

### Fixed
- IDV page showed nothing in 1.16.1: a function in the page script was named history, hiding the browser's own, so the list never loaded.

## [1.16.1] - 2026-11-26

### Fixed
- IDV review dialog uses most of the screen width (up to 1280px); the shared dialog style had capped it at 520px.

### Changed
- IDV review dialog, rebuilt around the one check being reviewed: why it needs a manual review in plain sentences with the real values (for example the name on the driver's license against the name in the directory, or which IDs looked like a photo of a screen), one line of history (verified N times before, failed attempts, whether a government ID ever passed), the signals for this check one per line (ID presented, country, capture, selfie result, name on the ID, device, ISP and network, country by IP and GPS, VPN/proxy flags, threat level, how it was started), and what to validate. The name and network are read from Persona live for approvers, never stored, so no one needs to sign in to Persona to review.
- IDV Pending also holds checks Persona passed that earn no badge for someone with no badge: a selfie-only re-check from someone who never passed a government ID, or one started from a hosted link ("Passed, not ID-verified"). They count on the IDV bubble, and an approver approves (for example after a video call) or declines them.
- Expire verification (IDV approvers): requires a new identity verification when the old one is no longer enough (periodic, role change, name change), with a warning that the person must onboard again. Unlike Revoke, it leaves Persona's checks as they are.
- IDV list shows the last 5 days by default (30, 90 days or all time to pick), with a count of older ones and Show all; a search looks at every date. Expired (abandoned) checks aren't shown.

## [1.16.0] - 2026-11-26

### Added
- IDV Approvers role (permission idv:approve): the only role that can approve, decline or revoke an identity verification. Admin and cyber still see the IDV page; an admin who should decide adds the role.
- IDV review dialog: click any row (or Review, now right after the name). Shows why the check needs a decision (each failed Persona check, what it means and what to validate before approving), what the person presented (government ID type, country, capture method, selfie, result), the key checks, device and network, how it was started, and the person's other attempts.
- For approvers, read live from Persona when the dialog opens and never stored: the name printed on each ID next to the directory name (match or no match), and each session's ISP, network, connection type, country by IP and by GPS. Each look is audited.
- Decisions take a reason from a fixed list plus a note; the reason is shown on the request and sent to Persona.
- Revoke: takes a person's verification away. The IDV badge goes, their approved checks are declined in Persona (when Persona actions are on), and only a new pass brings it back. Okta decides when it next asks them to verify.
- IDV table: Country column.

### Changed
- The IDV badge needs a government ID the person passed. A selfie-only re-check (Okta's, which compares a new selfie with an earlier one) counts only for someone who passed an ID check that itself counts; checks from a hosted link never do.
- A failed check leaves the review queue ("Failed, passed later") only when a later pass verified a government ID or an approver approved it, not after a selfie-only pass (1.15.1 accepted any pass).
- Country and ID type come from the government ID verification when the inquiry's fields don't carry them (Okta's templates don't). CTEM now reads each check's verifications: kind, status, ID type, country, capture method and check names and results; never names, numbers, dates or photos.

## [1.15.1] - 2026-11-26

### Changed
- Discovered Users: the summary cards count every discovered person, not just the page on screen, and each card is a button that filters the list to the people it counts (removable chip, kept in the URL). New card: Identity Verified. MFA Not Enabled now means no Okta factor enrolled (and no CTEM authenticator). The grade filter now runs on the server, across all pages.

### Fixed
- IDV: a failed check the person has since passed (with a pass that earns the badge) leaves the review queue as "Failed, passed later" on the Rejected tab, and goes back if that pass goes.
- IDV: country, state and ID type were never filled in, because Persona sends field names with dashes. Checks read before the fix are read again once, and device facts for checks beyond one sync's budget are read over the next syncs.

## [1.15.0] - 2026-11-26

### Added
- **Identity verification (Persona).** A Persona integration reads identity verifications: Okta's own verification flow and, next, the service desk's requests. Each inquiry is matched to its person by Okta user id (the Okta sync now keeps it).
  - **IDV page** (cyber and admin, an ID-card icon in the sidebar): Pending, Approved and Rejected tabs. A failed or flagged check waits in Pending for a cyber decision, with a count bubble in the sidebar; Review approves or declines it in Persona too, with the reason kept in the audit log. A failed check nobody reviews within 30 days lapses to Rejected.
  - **IDV badge:** a small green certificate beside a verified person's name in Discovered Users, on their person page and on a computer's Identity tab, and under the detected user on the computer's details, with the last verification date.
  - **Only the approved facts are kept**, encrypted: status, dates, template, the ID's state or province and country, the ID type, and the device and network the check ran on (device type, OS and browser names, VPN, proxy, Tor and datacenter flags, Persona's threat level). Never a name, birth date, address, ID number, photo, selfie, IP address or GPS position; CTEM asks Persona for as little as its API allows and drops the rest on arrival.
  - **Calls are allow-listed:** GET on inquiries and templates; POST only to approve or decline (and, for the service desk, start an inquiry and make its one-time link), and only when "Allow actions" is on for the integration. Several Persona integrations stay apart: one's sync or truncate never touches another's requests.
- **Twilio integration** for the text messages that will carry the service desk's verification links: send one message and read its delivery status, nothing else. Use a Restricted API key (Messaging: Messages Create and Read).
- **IDV Validation role** (`idv_validation`) for the service desk's identity verification requests.

### Changed
- **"Why this grade" is a link beside the grade** on a computer's page. It opens a dialog with two tables, what decreases the risk and what increases it, each factor with its detail and effect, instead of taking room in the header.
- **Sidebar stars:** star a link and it shows bold, so the pages someone uses most stand out. Saved with the person's preferences, so it follows them to any browser.

### Security
- Only Persona inquiries an API key started (Okta's integration or CTEM's service desk), or that cyber approved in CTEM, earn the IDV badge; an inquiry started from a hosted link could carry anyone's Okta id. Integrations can also name the templates they trust. An Okta id two people share links to nobody, and a request whose Okta id changes is relinked.
- The computer page shows the detected user's verification date to admins and cyber only.
- Persona approve and decline are never retried or held up by rate limits, and a transport failure answers 502, not 500.
- The IDV search refuses control characters (a NUL byte made Postgres raise); found by a ZAP active scan of this release.

## [1.14.1] - 2026-11-25

### Added
- **Risk grade view on the vulnerability dashboard.** A fourth option on the Count switch, beside Findings, Unique and Fixes: the cards become open findings at each risk grade, F to A, from the risk-based model. Each card opens the vulnerability list filtered to that grade (a removable "Risk grade" chip there), within what the viewer may see.

## [1.14.0] - 2026-11-25

### Added
- **Risk-based scoring, on by default.** Each finding is scored by how likely it is to be exploited, whether an attacker can reach it on that host, and what it would cost, combined as a weighted geometric mean, so one weak dimension isn't averaged away: a CVSS 10 flaw with a 0.2% EPSS on a host with no listening service drops, while a guessable SNMP community on a live service rises.
  - **Likelihood:** the strongest of KEV, EPSS (counted in full at 20%), a pentest's proof and threat-actor use, after the EDR's protection (what its policy blocks, exploit mitigations for memory flaws) and days offline.
  - **Reachability:** from evidence instead of "unknown counts as half". A pentest's result first, then a listening service (internet-facing or internal, through the cloud firewall where known), a client-side flaw (higher on workstations, where people browse and open files), or a flaw needing the same segment, local or physical access; host firewall rules and segmentation scale it down.
  - **Impact:** severity and asset criticality, raised where the host holds privileged credentials.
  - **Admin > Risk model:** the weights, likelihood values and reachability ladder, each beside its default; Reset restores them, and turning it off returns to the classic CVE-weighted score. Every change is audited and rescores the fleet.
    An internet-facing host with no data on which service a flaw sits on gets its own rung; a flaw the scanner saw on a live port counts as reachable whatever NVD's attack vector says, but a local or physical vector never gets the internet-facing rung. Client-side rungs apply to workstations and servers only, not network appliances.
  - On a sample of 1,000 random devices, the top 1% of findings holds two thirds more KEV findings and seven times as many with EPSS of 10% or more, and half as many that are only "CVSS 9 or above". B-grade findings fall by more than nine tenths. Hosts with something actively exploited move to D or F (the share at D and F nearly triples); C nearly empties.
  - The settings API takes strict numbers only, and the audit log records every value that changed, old and new.

## [1.13.3] - 2026-11-25

### Added
- **Find hosts by UPN.** Devices search matches a person's UPN whole or its first half (`jane.doe`, where the directory username is `jdoe`), for the detected user, the assigned user, and anyone the identity provider saw signed in on that computer (shared or handed-over machines). Directory and Admin user search take the first half too. UPNs are encrypted at rest, so these are exact matches, never partial. Existing people get the first-half key on the next identity provider or directory sync.

### Changed
- **Scoring after a sync is much faster.** It took 35 to 45 minutes and rescored about half the fleet every time; on a large fleet that's tens of thousands of devices and millions of open findings.
  - **Only what changed is rescored.** A device is rescored when something its score reads actually changes: its EDR, policies, exposure, criticality or containment, a finding's status, reachability, exposure or ports, or its vulnerability's CVSS, EPSS, KEV listing or threat actors. A sync seeing a host again no longer counts. Bulk writes mark what they change, a test fails on one that doesn't, and the daily full rescore remains the backstop.
  - **One pipeline at a time.** Each sync used to start its own, so several ran over the same devices at once. A sync that ends while one runs joins its next round.
  - **EPSS is asked for once a day.** Every run asked FIRST's public API about every published CVE (well over a thousand requests); now only CVEs not refreshed today, or never scored. KEV and EPSS values are written only where they changed, and findings are rescored when a KEV listing changes or an EPSS score moves by half a point or more (smaller daily drift waits for the daily full rescore).
  - A run that fails puts its window back and tries again after five minutes; long runs keep their place in line.
  - The memory-corruption check on a flaw's description runs once per vulnerability, not once per host.
  - Scores are unchanged: a test changes inputs every way scoring reads them and checks the selective rescore lands exactly where a full one does.

## [1.13.2] - 2026-11-25

### Security
- **Accounts and API tokens are sealed (CTE-031).** Whoever could write to the database, without the app's keys, could take over an account without touching a secret. They could copy a known authenticator secret into an admin's row (anyone mid-enrollment holds one, readable in their session cookie), switch an admin's MFA off so it re-enrolled, write in a password hash they knew, add the admin role to their own account, or add an API token row for anyone. Now:
  - each account carries a keyed seal over its sign-in state and roles (password hash, MFA on or off and its secret, active, locked, local or SSO identity, the first-password flag, when its sessions were last ended, its page access), and each API token and shipper credential one over itself (a planted shipper credential would otherwise be sent future secrets sealed to its own key);
  - the seal is checked on every request and at each sign-in step before anything is written, so a planted role or token opens nothing and a tampered account is never offered enrollment;
  - only CTEM's own changes re-seal, and only with the state they checked (a role slipped in while a change runs is not sealed in): admin create, reset, roles, enable and disable, unlock, authenticator setup and removal, the person's own enrollment and password change, new SSO accounts, issuing, editing and revoking tokens, enrolling and revoking shippers;
  - an admin change to an account someone else edited is refused (409). **Admin > Users > Repair** trusts nothing it held: the admin picks its roles and whether it's active, a local account gets a new one-time password, its authenticator goes, and an SSO account loses its identity link;
  - View As refuses such an account, and a stored SSO setting can never make admin the default role for new sign-ins.
- **Upgrading: seal the existing accounts once.** `install.sh --upgrade` does it (re-running a failed upgrade finishes it; it keeps a marker on the host, not in the database), and every restore does it for what it restored. After a manual upgrade, run `docker compose exec app python -m api.maintenance.seal_accounts`. Until it runs, nobody can sign in. It never runs at app start or from anything stored in the database, so a database writer can't trigger it. An account refused afterwards was changed outside CTEM: an admin resets it. Accepted, not covered:
  - a database writer can replay a row's own earlier state with its earlier seal, from a copy taken before a change (an old backup's password hash, a revoked token);
  - what each role is allowed to do (role permissions), device tags and assignments, and the access rules built on them are not sealed. A database writer could widen a role, though not to admin or cyber, which are checked by name;
  - changing `ENCRYPTION_KEY` breaks every seal; `seal_accounts` restores them by trusting the database as it is then, so check it first.
- **A password an admin sets is a one-time key (CTE-035).** Creating an account or resetting a password marks it to be replaced at the first sign-in, and it expires after 72 hours (`INITIAL_PASSWORD_HOURS`). That sign-in asks for the person's own password before anything else, MFA enrollment included, and the MFA step can't be skipped to. Shipper enrollment refuses such an account until it's done in the browser. Someone who learns the given password later, or after it expires, holds nothing.

- **NodeZero findings belong to their integration.** A Horizon3 sync deleted every NodeZero finding it didn't see, whichever NodeZero account reported it, and cleared every "exploited by a pentest" flag before setting its own. Findings are now tied to their integration. Only a run's own findings are matched, closed or deleted, and nothing is deleted for an unnamed integration. The exploited flag is worked out from every integration's open, proved findings. Older untagged findings are taken over while there is a single Horizon3 integration.

### Changed
- Signed-in self-service (authenticator enrollment, profile preferences, password change) moved to `api/routes/auth_profile.py`; the routes are unchanged.

## [1.13.1] - 2026-11-25

### Security
Fixes from a third penetration test.
- **GitHub Code Review assets belong to their integration (CTE-032).** Assets were keyed only by repository name or GCR site number, so a second GCR integration reporting the same name, or site 1, landed on the first one's asset and could retag it. The owner tags it wrote grant people access to that asset's findings. Each integration now keys its assets by its own id. Older unscoped assets are claimed on the next sync only when there is a single GCR integration; otherwise each integration builds its own. Two more crossings closed with it:
  - **Vulnerabilities:** issue numbers and titles are each GCR's own, so another GCR's issue 7 rewrote the title, score and KEV flag of this one's issue 7. Each integration now has its own rows. An older row is taken over in place only when every finding on it is this integration's or untagged, so no finding is closed and reopened.
  - **Exception write-back:** exceptions went to the first enabled GCR, whichever GCR the finding came from. Each now goes back to its own GCR only; an untagged older finding is sent only when there is a single GCR.
- **A saved secret never follows a moved endpoint (CTE-036).** Editing an integration reuses saved secrets only while every endpoint setting stays the same. The check now covers the Splunk HEC URL (which kept its HEC token when pointed elsewhere), the Zscaler vanity domain, the SentinelOne console, the ServiceNow instance, tenant ids and the Okta domain. Leaving an endpoint setting out now counts as a change. So does weakening how the secret travels: the port, Splunk's SSL mode, LDAPS, StartTLS, skipping the certificate check, or allowing plain HTTP.
- **LDAP edits kept StartTLS off.** New LDAP integrations are saved with StartTLS, but the form doesn't show it, so editing one dropped it and the bind password then went unencrypted. An edit now keeps it.
- **Extra headers are masked (CTE-037).** An AI integration's extra headers can carry an Authorization header; they are now shown as a saved secret (the form field is a secret field) and kept on edit.
- **Restored uploads (CTE-038):** they are extracted with Python's `data` filter instead of `tar -p` as root. Archive-supplied owners and setuid, setgid and sticky bits are dropped, and links, device files and paths that leave the folder are refused.
- **SSO asks for the CTEM authenticator (CTE-034).** An SSO account that enrolled an authenticator in CTEM is asked for its code after the identity provider, the same as a password sign-in.

## [1.13.0] - 2026-11-25

### Added
- **Okta app access:** who holds which app, and when they last signed in to it, groundwork for proposing access nobody uses.
  - **Holdings:** each person's app list (their Okta dashboard apps) is read weekly, oldest first, up to 3,000 people a sync (`app_budget`). Access that disappears from the list keeps its sign-in history, marked no longer held.
  - **Sign-ins:** the newest SSO sign-in per person per app comes from the System Log. The first syncs catch up 90 days back (all Okta keeps), up to 150,000 sign-ins a sync.
  - Works with a token that can't list apps. An app no one holds doesn't appear, nor do apps that aren't on people's dashboards; a Read-Only Administrator token would close that gap.
- **Truncate on an Okta integration** now also removes what Okta added to people (account state, MFA phone, app access) and to computers (the Okta device record).

## [1.12.1] - 2026-11-25

### Fixed
- **Okta:** Okta's API answers an occasional HTTP 500 on a page that works when asked again; the first sync stopped there after 20 minutes. Okta's 5xx answers are now retried up to three times with a growing wait. A device pull that still fails no longer fails the whole sync: people, MFA and threats are read anyway, the card shows a warning, and the device pull runs again on the next sync. One person's MFA factors failing to read no longer stops the others.

## [1.12.0] - 2026-11-25

### Added
- **Okta integration (identity provider, read only).** GETs on an allow-list of four paths on the org's own host; anything else, another host, plain http, a redirect or a next-page link pointing elsewhere is refused before the token is sent. Half of each Okta rate-limit bucket is left for the org.
  - **People:** matched to directory users by UPN. Okta fills gaps (title, department, phones) and adds account state and last sign-in. Each person's MFA factors are read weekly, people on computers first, within a per-sync budget. The phone their SMS (else voice) factor reaches is kept as the most reliable contact. Local accounts are never touched.
  - **Computers:** Windows and macOS computers registered with Okta Verify are matched to devices by name, with Okta as a new source (OKTA). Where no EDR reports sign-ins, the person enrolled on it becomes the detected user. Posture (disk encryption, TPM, managed, screen lock, serial) is kept. Optionally adds computers CTEM has never seen (active in the last 90 days). The device pull is slow (Okta pages devices with users 20 at a time), so it runs on its own interval, weekly by default.
  - **Signals:** posture findings for people with no real second factor or phishable factors only, unencrypted computers, computers with no EDR, computers only Okta knows, and one computer name claimed by two serial numbers. System Log security events become identity threats on the Identity page: ThreatInsight, denied pushes, lockouts, suspicious-activity reports, breached credentials, admin role grants, impersonation and MFA resets.
- **Identity tab** on an asset (admins and cyber): the people on the computer with their MFA phone, directory phones, email, factors and last sign-in, and the computer as Okta Verify saw it.
- **Bulk software approval** on an asset's Software tab (admins and cyber): select titles or all of them, then **Approve only here** (an exception on this asset with a reason and optional end date; only titles installed there) or **Approve everywhere**. New `PUT /api/v1/software/device/{id}/exceptions`; each change is audited.

### Fixed
- **Sign-in:** a double-submitted sign-in form (a double click, or Enter and a click) left people on the load balancer's 403 page although the first submit had signed them in. A form whose token no longer matches is still refused and nothing in it is processed, but a signed-in person now goes on to where they were headed (on this site only), and anyone else sees the sign-in form again. The **Sign in** and **Verify** buttons also gray out once clicked (a small same-origin script; the page still allows no inline script), so the form is sent once.

### Security
- Okta data can't take over people or computers: a look-alike login (jdoe@partner.example) never lands on a directory user with a different UPN, a person two Okta accounts claim is left alone, a laptop renamed to another computer's name is caught by its serial number, servers are never matched, and a username differing only by case doesn't become a second account. Non-email sign-in names are masked in identity threats.

## [1.11.4] - 2026-11-25

### Security
- **Encryption:** every new encrypted value is written in the envelope that ties it to its kind and, for secrets, to its column (read since 1.11.3). At start, stored integration settings, shipper secrets and authenticator secrets are rewritten in that envelope, so a copy of one placed in another column by someone with database write access no longer opens there. SSO settings and the evidence signing key are rewritten too, bound to their kind. Other encrypted values move over as they are next written. Copies taken before the upgrade (an old dump or backup) still open, so rotate any credential such a copy may have exposed.
- **Rollback:** 1.11.4 can run beside and roll back to 1.11.3, but not to 1.11.2 or earlier. `install.sh --upgrade` from an older version now rolls back to 1.11.3 if the new version doesn't come up, instead of to the version it started from.

## [1.11.3] - 2026-11-25

### Security
Fixes from a second third-party penetration test. Shipper 1.8.2.
- **Web restores check the database dump first.** A crafted backup could run commands on the database server while it was restored. A restore started from the web page now reads the dump's table of contents and refuses anything open-ctem's own backups never contain:
  - functions, triggers or extensions other than timescaledb and pgstattuple;
  - any statement besides creating tables, types and indexes, or loading rows;
  - non-ASCII text outside quoted names;
  - a dump that doesn't set standard strings and UTF-8;
  - a backup that holds the dump twice.

  Restores from the command line are unchanged. Backup key settings in an uploaded archive are capped, so a crafted header can't make the server use gigabytes of memory.
- **Maintenance agent:** the spool folder can no longer be renamed by the app, and the agent opens every spool entry relative to the folder it checked, so a swapped-in link can't make it delete files elsewhere.
- **Shipper 1.8.2** accepts only real integration ids from the server, and never writes outside its spool.
- **Encryption:**
  - A value that looks encrypted but fails its check is refused instead of being used as plain text.
  - This release reads a new envelope that ties each value to its kind and, for secrets, to its column. It still writes the current envelope, so it can run beside and roll back to 1.11.2; the next release switches writes over.
- **Sign-in:**
  - A multi-factor code is claimed atomically, so it can't be used twice at once.
  - Parallel guesses count against the lockout one by one.
  - A pending second step expires when the password is reset.
- **Sessions:** a sign-out is also recorded in the database and checked when Redis can't be read.
- **Admin actions:** creating an admin, granting admin, setting another account's password, and setting up or removing another account's authenticator now ask the admin to confirm their password and code first.
- **SSO:** accounts are bound to the configured issuer at start, and sign-in matches subject and issuer exactly.
- **Network:**
  - Client addresses from the reverse proxy are trusted only once its name has resolved.
  - Redirects never downgrade https to http, never carry API keys or tokens to another site, and never resend a request body to another site.
- **AI:**
  - A monthly cost limit pauses AI for a model with no price instead of letting its cost go uncounted.
  - Threat analysis sends only alert names, severities and MITRE data, never the raw event.
  - Hunt write-ups name only hosts and users found in the rows they cite, and remediation steps carry no links.
  - Entity profiles and dashboard explanations fence their data.
  - Analysis results are shown only to the person who asked for them.
- **Integrations:**
  - GitHub Code Review and InsightCloudSec only change or close their own integration's findings.
  - SentinelOne matches its own agent id first and never overwrites another EDR's.
  - Splunk integrations saved without a TLS choice now verify the certificate.
  - New LDAP integrations use StartTLS with a verified certificate, and existing plaintext ones show a warning.
- **Access:**
  - Cloud provider tags grant access only when an admin's rule names them.
  - A fix's details are shown only to someone who can see a finding it fixes.
  - Dashboard widgets cached per person include their current device access.
  - Attack chains are bounded, so a large estate can't stall the server.

## [1.11.2] - 2026-11-25

### Security
Fixes from a third-party penetration test.
- **Sign-in:** a multi-factor setup code is tied to the account it was shown to and cleared at every password step. Before, someone who knew a password could carry a code from another account into the sign-in, get past the authenticator and replace it.
- **Hunt searches:** the read-only search guard now reads quotes the way Splunk does. A single-quoted pipe could hide a blocked command.
- **Sessions:**
  - The bearer path takes API tokens only, so a sign-in token copied out of a cookie no longer works after sign-out.
  - Sign-out, the per-address sign-in limit and the per-account password lockout keep working when Redis is down, counted in memory.
  - The lockout ignores spaces and case in the name.
- **SSO:** accounts are matched on subject and issuer. Existing accounts are bound to the first issuer they sign in through.
- **Client addresses:**
  - A failed lookup of the reverse proxy keeps its last known addresses.
  - The load-balancer listener refuses near catch-all trust ranges. With `LB_TRUSTED_IPS` unset it now trusts only `LB_BIND_IP`'s own network, and nothing when it listens on every address, so set `LB_TRUSTED_IPS` to your load balancers' addresses.
- **Outbound requests:** unspecified, multicast and reserved addresses, and IPv4 hidden inside IPv6 forms, are blocked. AI endpoints must use HTTPS unless they are local or `allow_http` is set.
- **AI analysis:**
  - Alert and log data in AI prompts is fenced as data.
  - A Threat Watch issue needs separate searches that really returned rows.
  - Rules learned from a hunt wait for an admin to review them and switch them on. Unreviewed learned rules from earlier versions are switched off once on upgrade.
  - Saved monthly token caps over six digits are enforced, and a cap that can't be read blocks AI use instead of lifting the limit.
- **Restores from the web page:**
  - They keep only open-ctem's own settings, plus this server's network, proxy, debug and maintenance settings.
  - They keep this server's TLS certificate.
- **Host agent and uploads:** the maintenance agent no longer follows symlinks when it sets up its folders. Backup uploads recheck free space while they are written.
- **Identity person page:** every directory value is escaped.
- **Dashboards:** the widget cache is keyed by each viewer's rights and scope. The domain scorecard's stale-account row needs the Cyber Threats permission.
- **Findings record the integration that reported them,** so a CrowdStrike profile's full Spotlight pass, or one InsightCloudSec tenant's sync, only changes or closes its own findings.
- **Splunk:** new integrations verify the certificate by default. Integrations saved without a TLS choice keep working and show a warning.

## [1.11.1] - 2026-11-25

### Fixed
- The scheduler could not start after 1.10.2 made the app's code read-only: it kept its schedule file there. It now keeps it in temp space, so hourly and nightly jobs run again.

## [1.11.0] - 2026-11-25

### Added
- **Curated rule hits are weighed against context before they become findings.** A Threat Curated Rule says a pattern can be an attack; CTEM now checks whether this time looks like one. Alerts the tool itself rates informational are never high confidence (low ones at most medium). A detection seen steadily for two weeks or more without spreading faster is routine, and one first seen in the hunt's range is called new. Most of its earlier alerts already closed in the tool lowers it. One person per machine lowers it, while one account across several hosts, or a new detection reaching several new hosts within two days, keeps it high whatever else says. Each step down lowers confidence by one, the reasons are written into the finding, and anything below the watch's bar still shows in on-demand hunts.
- **Suppress similar from a hunt finding.** Each finding on the Hunt page (the watch included) has Suppress similar: it lists the signatures among its alerts (the detection, the process and the process that started it, with how many alerts, hosts and file versions) and accepts the ones you tick, everywhere or only on the finding's hosts, and optionally only for those exact files by hash. Alerts with that signature stop raising hunt, watch, hourly-check and SIEM findings and show as Accepted; each entry needs a reason and an end date within a year, and is audited. A watch finding whose every alert is now accepted leaves the watch at once.
- Accepted alerts can be narrowed to the parent process too (only when started by Code.exe, say), from an alert's page as well.
- **Remediated findings are removed after a retention window, without losing history.** A remediated finding last seen more than 90 days ago (Admin > Data retention, 30 to 365) is counted into a daily summary (found and fixed per day, by source, kind of work, severity and KEV, with its days to fix) and then removed, daily at 04:15 UTC. The vulnerability trend, fix counts, quarterly numbers and mean time to remediate read the summary for those days, so they come out the same as before. A view narrowed to a device type, a tag scope or a repository covers only the window.
- **Each device's trend line keeps a year.** Every device's open, critical and high counts are saved on each day they change (the first run fills in the past year from its findings), and the trend line reads them for days older than the window.

### Changed
- Risk score history older than a year keeps one entry per entity per week.

## [1.10.2] - 2026-11-25

### Security
- **The load-balancer listener believes client IPs only from the load balancers.** Set `LB_TRUSTED_IPS` to their addresses: only connections from them may set the client IP on `:8085`, so another container on the Docker network can no longer pose as any address to get past API token IP limits or sign-in throttling. Catch-all ranges are refused. An install that publishes the listener and hasn't set it yet keeps working as before, and nginx logs a warning at start.
- **The app's code is read-only to the user it runs as.** The image no longer hands `/app` to that user, so nothing running in the app can rewrite it; the app still writes to its spool and temp space.
- **The collector image runs Python 3.12.15** (was 3.12.8), which carries the fixes for the published CPython advisories. Rebuild on-prem collectors to pick it up.

### Fixed
- The supplier gaps API's description now states its real access rule (anyone with GRC read, as for the supplier list); a test fails if a GRC grant narrower than all-scope is ever added without a scope check.

## [1.10.1] - 2026-11-25

### Added
- **Posture exceptions on a device's Posture tab.** A failing EDR posture check (a Zero Trust Assessment check such as LT Terminal Fault Mitigation) has an Except button: accept it on this device, on every device with one of its tags (an app tag, say), on every device of its type (all workstations) or everywhere, with a reason and an end date within a year. While in force the check shows as Excepted with who, why and until when, and leaves the failing count; the narrowest exception is the one shown. Cyber or Admin only; every change is audited; turning one off, removing it or reaching its end date makes the check fail again.

## [1.10.0] - 2026-11-25

### Added
- **Identity: see the person, and which apps hold their at-risk passwords.** Grip identities are matched to the directory person with the same keyed email hash (no address is stored again), so the ITDR, posture and scores lists show real names and addresses. Every row opens: an identity opens its own page (who they are with a link to their directory record, their scores, leaked, reused and weak passwords by app, MFA coverage, risky extensions, ITDR alerts and posture findings); a posture finding or an app opens in full in a panel. Grip's per-app password counts are matched to each app's users during the sync (only apps that have any are read); where an app has fewer such accounts than people flagged in it, each is marked "possibly" rather than certain.
- **Ask a person to change their passwords.** An identity's page drafts an email naming each app and what is wrong with its password, with no links (people are told to sign in to each app directly) and never a password. Cyber or Admin can send it from a signed-in browser when email is set up (at most once a day per person, audited) or copy it to send themselves.
- **Attack maps use the screen and keep everything readable.** In full screen (or any roomy window) the boxes spread apart to fill the space instead of the whole map being scaled up; a link's label slides along its line to a spot clear of boxes and other labels and sits above them; box labels have a halo so lines passing behind still show. Clicking a box or a step card now shows only that path (what led to it and what it led to next), packed together and centered beside its details, rather than fading the rest; Show everything (or the card again) brings the whole map back. Leaving full screen or resizing lays the map out again.
- **Attack Paths: chains and pivot points open, and pivot points sort.** Click a chain or a pivot point for each host's worst reachable findings (KEV first, then CVSS) and a link to the device; the pivot table sorts by any column and lists up to 50 hosts.

### Changed
- **Shadow AI and Shadow SaaS checks use FairTPRM alone when it reports apps.** FairTPRM is where apps are reviewed and exceptions granted, and Grip names the same app differently (FairTPRM by domain), so mixing them listed apps twice.

## [1.9.2] - 2026-11-24

### Fixed
- **Identity: the summary cards open what they count.** Each card (ITDR alerts, posture findings, shadow SaaS, shadow AI, AI agents) opens its tab and stays highlighted; Unsanctioned opens the apps list filtered to unsanctioned apps of every kind, with a way back to all.
- **Identity > ITDR threats said "Error loading threats" whenever there were threats.** The severity filter's variable hid the helper that draws the severity badge, so drawing the first row failed. A test now checks the page for any variable hiding a helper it calls.

## [1.9.1] - 2026-11-24

### Fixed
- **Zscaler: silent agents counted per machine.** A machine re-enrolled or reimaged keeps its old Client Connector record; the silent-agent count now judges each machine by its newest check-in, so those old records no longer count (a machine was counted once per old record).

## [1.9.0] - 2026-11-24

### Added
- **Attack maps: full screen, their own tab, and top to bottom.** Every attack map (alerts, hunt findings, the Pentest tab) has a full-screen button that brings the story cards along (Esc to leave), a button that switches between left to right and top to bottom (remembered in the browser), and fit to view; an alert's map also opens in its own tab at full window size.
- **An alert as a printable PDF.** Download PDF on an alert's page gives a report on the same engine as the hunt report: the logo, the alert's severity, status, host and detection time with an Open in CrowdStrike link, the AI read, what happened, the attack map, the details (with logon and identity fields) and the process tree with command lines and hashes as wrapped cards, indicators and files, network and DNS, the timeline, the alerts tied to it and the updates made from CTEM. Everything stays inside the margins, however long a command line is.
- **Zscaler, read only (OneAPI).** One token POST to the tenant's ZIdentity, then GETs on an allow-list of paths, nothing else (Client Connector's endpoints that return secrets are blocked). It reads the Client Connector inventory (matched to CTEM's devices, with which report to ZDX) and ZIA's URL filtering, SSL inspection, firewall and DLP rules and admins, and raises posture findings: workstations an EDR or scanner sees with no registered Client Connector or a silent one; URL rules that allow anonymizers, newly registered domains, hacking, P2P or malware categories; SSL rules that skip inspection for everything; firewall rules that allow any to any; DLP rules that are off or monitor only; admins who can sign in with a password; too many super admins. Findings resolve when fixed. Give the OneAPI client view-only roles in each product. Verified against Zscaler's live API (a full read is about 16 calls). Web and firewall traffic and DLP incidents are not in Zscaler's REST API (they need Cloud NSS or Workflow Automation).
- **Database upkeep (Admin > Maintenance > Database).** Busy tables get autovacuum thresholds sized for them (findings vacuums at 2% dead rows instead of 20%); every night at 02:15 UTC tables with many dead rows are vacuumed and analyzed and tables that changed a lot are analyzed; on Sundays indexes measurably bloated (leaf density under 60%) are rebuilt with REINDEX CONCURRENTLY, so nothing is locked for more than a moment. The page shows the biggest tables with their dead rows and last vacuum and analyze, the last run, and a Run upkeep now button.
- **Grip: browser extensions, desktop AI apps, and credential risk per person.** Every browser extension in the organization with Grip's risk score and malicious flag (and, for the malicious and high-risk ones, who has them, kept only as masks and keyed hashes); AI desktop apps on the devices Grip sees, in each device's software inventory; and each person's leaked, reused and weak passwords, MFA coverage and risky extensions, which now make a credential score inside their identity risk (identity risk weights: threats 40%, posture 20%, credentials 15%, shadow SaaS 15%, shadow AI 10%). GET only, verified against Grip's live API.
- **Accept an alert as expected (the allow list).** On an alert's page, cyber and admin can accept its detection so it stops raising Threat Curated Rule findings, AI hunt evidence, hourly-check findings and Splunk feed alerts. The entry is narrowed by what the alert's own detail says (the host, the process, the file it went after, the process hash; untick what shouldn't narrow it), needs a reason and an end date within a year, counts how often it matched, and can be turned off or removed; every change is in the Audit Log. Accepted alerts stay in CTEM and in the tool, marked Accepted, with a filter in Cyber Threats.
- **Hunt findings say which process and which file.** Evidence about EDR alerts now carries, from each alert's encrypted detail, the process (path), its command line and parent, the file it went after (a DLL it loaded, a file it wrote or opened, the indicator it matched), its SHA256 and the user, with an Open in CrowdStrike link (and Open alert in CTEM) on every row. The story says it too: each step names the process and file of the alert it describes ("Process: lsass.exe; File: C:\\...\\x.dll"). Built after the AI's write-up, so the detail still never goes into an AI prompt. Rule findings, AI findings, the hourly check and the PDF report all have it.

## [1.8.2] - 2026-11-24

### Fixed
- **Ten connectors were never loaded.** Grip, SentinelOne, Microsoft Defender, Cortex XDR, Fortinet, Palo Alto NGFW, Tanium, Snyk, GitHub Advanced Security and ForgeRepo were left out of the list the app and worker import, so a configured one failed every sync with "No connector registered". All are loaded now, and a test fails if a new connector is left out.
- **Grip works against its live API.** Every endpoint is under `/public` on the tenant, but threats, posture checks, AI agents and users were called without it (and the SaaS list too when the URL was entered as just the tenant), so they got the web app's page instead of data. A new identity's score failed on a missing posture score; identity scores no longer query once per person; and only AI-native and copilot apps count as AI apps (Grip's "AI Features/Add-on" and "No AI" were counted too, most apps in the list). Verified with a full sync against Grip's live API, GET only.

## [1.8.1] - 2026-11-24

### Added
- **Logon and identity alerts say where they came from.** CrowdStrike alerts now keep the fields Falcon gives logon and identity detections (source address and host, source and targeted accounts, logon type and similar), encrypted with the rest of the detail; hashes, paths, command lines and ids are left out. The alert page lists them, and its map shows the source addresses and hosts leading in and the accounts targeted. Needs shipper 1.8.1 (or the direct connector).
- **More of the Falcon console in CTEM.** CrowdStrike alerts also keep the IOA name, each process's SHA1, the files the process went after (target file paths, also on the map), and login details (login type, time and server, local admin), next to the command lines, process tree, hashes, actions taken, user and SID, host at detection time and prevalence already kept. Needs shipper 1.8.1.
- **Threat Curated Rule findings are actionable.** A rule's finding now names the user, the source addresses and hosts and the accounts targeted for each alert it matched, in its story, its people and machines involved, and its evidence, with a link to each alert; the PDF report has them too.
- **Alerts saved without detail are fetched again.** CrowdStrike alerts CTEM has without their detail (saved by an early pull and older than the 30 days each pull reads) are asked for by id in the next CrowdStrike pull, the same read the pull already does, at most once a week each, so their source, accounts, process tree and actions fill in where Falcon still has them.

### Fixed
- **Shipper 1.8.1: an approval shows in CTEM right away.** Each source runs in its own process and reported the approvals it started with when it checked in at the end, so a long run that began before `open-ctem-collector approve` put the old approval back in CTEM, and the shipper showed "waiting for approve on the box" until the next check-in. Check-ins now read the approvals saved on the box.

## [1.8.0] - 2026-11-24

### Security
- **Sign-in page allows no inline script.** The sign-in page has no script at all, so its Content Security Policy is now `script-src 'self'` (no `'unsafe-inline'`): injected markup can't run where passwords are typed. JSON responses now carry `default-src 'none'; frame-ancestors 'none'` (they are never rendered as pages) and `Cache-Control: no-store` (API data is per person). Every response also has `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin` (except static files) and a wider `Permissions-Policy`. `/health` no longer tells the unauthenticated world the version.

### Added
- **`upgrade.sh` in the install folder.** `sudo ./upgrade.sh` checks for updates, lists what's new, waits for running integration syncs to finish (so none is cut off), then backs up, pulls, rebuilds and restarts with a rollback if the new version doesn't come up healthy (`install.sh --upgrade`). `--check` only reports whether an update is available; `--now` skips the wait.
- **Attack path on every alert (Cyber Threats).** An interactive map beside the alert's story: the host and user, the process chain that ran, then what it did (files, connections, DNS) and what the EDR did, with the path that matters in red. Click a box to follow its path (what led to it and what it led to next) and read everything about it (command line, hashes, paths); drag to move, scroll or +/- to zoom. The story on the left ties together the alerts on the same host, for the same user on any host, and from the same process tree within a week, the same detection repeating folded into one step with how many times and when. Click a step to map that alert; each has See details and Show in CrowdStrike.
- **AI read of an alert.** With an AI integration on, each alert gets a short first read: what most likely took place, a verdict (likely malicious, suspicious, likely benign, unclear), why, and what to check next. Asked once and saved (Refresh asks again; the page says when the story changed since). The AI sees names and MITRE data only: never command lines, users, paths, addresses, domains or hashes.
- **Pentest tab: attack paths as a map.** An asset's NodeZero attack paths are now an interactive map (launch host, hosts reached, services, weaknesses exploited, credentials, impact) instead of a row of boxes: all paths together, with a host or weakness several paths share shown once, or click a path card for that path alone. Boxes carry short labels (the host, the service, the CVE) and NodeZero's full sentence in their details; each path card links the asset pages on it. "How NodeZero proved it" now looks like the link it is.
- **Threat Hunt findings as attack maps.** Each finding shows the accounts and addresses, the computers and each step in order as a clickable map beside its steps, like the alert page.
- **Hunt incident reports as PDF.** Generate report now downloads a PDF built on the server: the organization's logo, severity and key numbers, executive summary, the attack map, the story line step by step, evidence by source, MITRE techniques, a checklist of actions, and the evidence as wrapped field and value cards (first 5 rows of each) instead of wide tables, so nothing runs off the page. Open as a page is still there, with wide tables now wrapping too.
- **Built-in Threat Curated Rules.** 45 generic detections for common and current attacks (credential theft, ransomware precursors, EDR tampering, remote access tool abuse, LOLBins, lateral movement, persistence, C2, exfiltration, paste-and-run, help desk vishing and more) from MITRE ATT&CK, CISA advisories, public threat reports and community hunt packs. They're added on their own once a CrowdStrike integration is enabled, marked Built in; edits and disables are kept, and a deleted one stays deleted.
- **Update CrowdStrike alerts from CTEM (cyber and admin).** A CrowdStrike alert's page has **Update in CrowdStrike**: set its status (in progress, closed, reopened, new), classify it (true positive, false positive, benign / expected, kept as a `ctem_` tag) and comment, without opening the Falcon console. A direct CrowdStrike integration sends it at once. A shipper-fed CrowdStrike (shipper 1.8.0) sends it within about 5 minutes once **Alert updates from CTEM** is on for its CrowdStrike source and approved on the box. The box checks each update again before sending it. Only those Falcon actions can be sent; the API client needs Alerts: Write. Every update is audited and listed on the alert with its result, and the new status shows as soon as CrowdStrike accepts it.

### Fixed
- **Alert pages for alerts saved without their detail.** CrowdStrike alerts saved by an early pull had no title, link or detail, so the page used the whole description as the title and the timeline repeated it for every other alert on the host. They're now named for their technique, show the full description once, get a CrowdStrike console link made like the others, and say why the rest of the detail isn't there.
- **Alert timelines: the same detection firing again is one line.** Repeated alerts on a host with the same name and severity are now one timeline entry with how many times and over which days; the full list stays under Other alerts on this host.

## [1.7.0] - 2026-11-24

### Security
- **The network probe can't move the retention clock.** Probe results now use CTEM's own time, never the time the shipper reports, so a shipper can't backdate a silence (or date an answer ahead) to get a host's findings removed sooner. A silence also only counts for an address CTEM asked about: a managed host that a scanner or EDR still sees can't be reported silent into the retention process.
- **Sign-out and a new password end sessions on the server.** Signing out now ends that session everywhere, so a copied cookie stops working too; a new password (changed by its owner or reset by an admin) signs that account out of every other browser, while the one that changed it stays signed in. Without Redis, sign-out still clears the browser's cookie and a new password still ends the other sessions.
- **Only the reverse proxy decides the client address.** The app used to believe X-Forwarded-For from anything that could reach it, including other containers joined to its Docker network, which could then pick the address that API token allow-lists, shipper pins and sign-in throttling check. It now believes it only from the proxy (TRUSTED_PROXY_HOST, "nginx" in the image), followed by name if the container is recreated; if the name can't be resolved it behaves as before and logs it, so no one is ever throttled together.
- **Private findings stay within a person's access.** Someone who sees only some assets now gets "not found" for a Code, Web app or Cloud finding none of their assets have (its title can hold a file path or URL), the same answer as for an id that doesn't exist. Public infrastructure CVEs stay readable, with the note that none of their assets have it.
- **Cached views follow access changes at once.** The Vulnerability Dashboard and Fixes caches for someone with limited access now carry a fingerprint of what they may see, so removing a tag, rule or assignment takes effect on the next page load instead of up to 15 minutes later.
- **An all-data dashboard shows all the data only as approved.** On a dashboard approved to show everything, a viewer who changes its filters now gets their own data rather than a new slice of everything, and is told so once.
- **SSO-only covers shipper enrollment.** With sign-in set to SSO only in Admin > SSO (not just in the environment), an admin password can no longer enroll a shipper and the installer's check says so; enrollment codes still work.
- **One shipper per fleet-wide source.** CrowdStrike and the InsightVM console close and drop what they no longer report across everything that source holds, so a second shipper running the same source would close the first one's findings and software. Turning it on for a second shipper is now refused with the reason; a shipper that already runs it keeps running it.
- **Smaller Content Security Policy.** The CDN allowed for scripts and styles on every page is now allowed only on the API docs page, and only for its pinned Swagger UI files (still checked by their integrity hashes).
- **Current pip in the image.** The image upgrades pip at build (the app never runs it); the SBOM lists what ships.

### Added
- **Cloud findings say where they are and how to fix them.** Each InsightCloudSec finding now keeps its provider, account (by name, with the provider's account id), region, resource type, resource id and ARN, what the check is about (public or internet-facing, identity or admin rights, logging or housekeeping), the tool's tags and the compliance controls it maps to. Each check becomes a fix carrying Rapid7's own write-up (overview and remediation steps, as plain text with its https links), so the Fix queue's Cloud tab and the Vulnerability Dashboard's top fixes fill, and every cloud finding's details show How to fix. Cloud resources get their own asset page (account, region, type and ARN instead of IP, OS and EDR, with a Grade and Fix column per finding), and a check's page lists the resources failing it by account, region, type and grade, with the fix at the top. Still GET only; the details are encrypted at rest and only rewritten when they change.
- **Dashboards: a stale AD users list you can export.** A new "Stale AD user accounts (list)" table widget lists enabled AD accounts with no logon in N days (30 by default), stalest first, with name, title, department, office, last logon, days since, password last set, service account and OU. It and the stale users count can leave out OUs ("Terminated, LOA, Leave of Absence"), matched as whole words in any OU of the account's DN, so "LOA" doesn't drop "Loans". The table shows the stalest rows and Download CSV gives every account (up to 20,000), not just the rows shown. Asking the dashboard AI for stale users "for cleanup, with a table I can export" now builds it; before, it could only offer the count and the trend, which have nothing to list.
- **View as: an admin sees CTEM exactly as one person does (Admin > Users).** "View as" on a user shows every page with that person's roles, page access and data access, to check what they can and can't see. It asks for a reason, is read-only (anything that would change something is refused), ends after 30 minutes or at once if the admin loses the admin role or the account is disabled or locked, and a banner on every page says whose view it is with a Stop button. It works only from a signed-in browser (never an API token), never as another admin, and never inside another View as. The admin stays the one signed in; starting, stopping and the end of each view are in the Audit Log under the admin with the reason, and anything else written to the Audit Log meanwhile is put under the admin, marked with who they were viewing as.
- **Discovered Users: click a person for everything CTEM knows.** Profile (UPN, email, title, department, phones), where they work (office, city, state), the AD account (status, last logon, password set and when it expires), risk grade, score and its factors, every AD group, and the machines assigned to them or that they sign in to, each linking to the asset.
- **Days until a password expires.** Discovered Users has a Password expires column ("In 12 d", red inside a week, "Expired 3 d ago", "Never") from AD's own computed expiry, and a filter for passwords expiring within 7, 14 or 30 days (soonest first), expired, or set never to expire.
- **Search Discovered Users by first or last name and phone number.** Every word must be in the name ("jane doe", "doe"), and a phone matches on its digits whatever the formatting ("555-0101", "(555) 010 1999"; 4 digits or more). Names and phones stay encrypted at rest; they're matched on the server.

### Fixed
- **One line per CVE per asset when a scanner and the pentest both found it.** A CVE that InsightVM (or another scanner) and Horizon3 NodeZero both reported on one host showed twice, and was counted twice in the asset's open and KEV findings and the dashboards. It's now one line, the scanner's, with "Found by Rapid7 InsightVM + Horizon3 NodeZero" under it and a PENTEST VALIDATED mark in Reach (hover for why); its score counts the pentest's confirmation. NodeZero's own record of it is kept, as "merged", so the asset's Pentest tab still shows what NodeZero ran and proved. If the scanner's finding is closed while NodeZero still has the CVE open, NodeZero's line comes back on its own, so nothing a pentest proved disappears. Checked after every sync.
- **Dashboard links land on the list they count, with the filter showing.** The Security Overview's rows and the home cards now open the matching list already filtered, with each filter as a removable chip: assets without a technical owner, an executive owner or an application (on All assets, as counted); not seen by any tool in 30 days; EDR agents not reporting in 7 days; hosts missing EDR or a scanner (workstations and servers, as counted); repositories and sites with open findings; internet-facing sites with findings; devices with known exploited findings; internet-exposed devices; vulnerabilities past SLA (a new filter on Vulnerabilities); credentials found in code; and AD accounts with no logon in 90 days (a new filter on Discovered Users). Two links that went nowhere now work (open endpoint detections, stale AD accounts), and links that claimed "remediated" on a page with no such filter now open the Vulnerability Dashboard, where fixed work and MTTR are charted. A test compares each row's count with the list its link opens.
- **Cloud findings had a meaningless grade.** They were scored with the host formula, which leans on EPSS and KEV that a configuration check never has, so nearly every one was a B, critical public access included. They're now scored on their own terms: the tool's severity sets the base (critical 70, high 50) and what the check is about moves it (+20 open to the internet or anonymous access, +10 identity, credentials or admin rights, -10 logging or housekeeping). A critical public exposure is an F, a critical check a D, a high one a C; each finding says why. A cloud check's page showed web-app columns (Site, URL) with no grade; it now shows cloud ones.

## [1.6.0] - 2026-11-24

### Added
- **Threat Curated Rules: the AI's findings become free, reusable detections (Admin > Threat Curated Rules).** Every hunt, the dashboard's hourly check and questions on the Hunt page alike, runs the curated rules first: alert patterns over every tool's alerts (MITRE techniques or tactics, title words, source, "on N+ hosts") and read-only Splunk searches. What they match is an issue at once with no tokens spent, what they explain is left out of what the AI is sent, and when nothing new is left the AI isn't called at all. When the AI does find something high fidelity (the dashboard's bar: critical, or high with high confidence or two or more sources), the same answer carries a generic rule for it, which CTEM checks and keeps: never a host, user, account, address or ID (including the finding's own), and a pattern it already has is never added twice. Learned rules work right away and are marked "learned, not reviewed"; in Admin you can review, enable or disable, edit, test against the last 7 days, delete, or add your own, and every change is in the Audit Log. With the AI off, the curated rules still run and still reach the dashboard.
- **Hide an alert or a dashboard finding, for yourself only.** Threat page alerts and the dashboard's Serious findings each have a Hide button. What you hide is kept on your account (it follows you to any browser) and only disappears from your own view; everyone else still sees it. "Show hidden (N)" on the Threat page and "N hidden by you · show" on the dashboard bring them back, with Unhide on each.
- **Network discovery on the shipper (1.7.0).** A new shipper source pings and tries a short list of common ports (21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 1433, 1521, 3306, 3389, 5432, 5900, 5985, 8080, 8443 and a few more; up to 40, set per shipper) with a plain TCP connect that's opened and closed at once: no data sent, nothing read. Every port of a host is tried at once, so a silent address costs one timeout (0.6 s by default). It runs on a cron schedule set in the shipper's settings (02:00 UTC daily by default) and only on what nothing manages: addresses a pentest or cloud inventory found that no scanner, EDR or directory covers, plus the /24s they sit in, minus the managed hosts there, so unknown devices turn up. The box probes only internal space (RFC 1918) minus exclusions, and the ports, exclusions and sweeping need `open-ctem-collector approve` on the box to change, so CTEM alone can never widen what it touches. `open-ctem-collector probe --dry-run` lists exactly what it would try. What answers is recorded on the asset (when, and on which ports); an answering address no tool knows becomes a new asset flagged as a possible rogue device on its Context tab, and feeds the Reachable, not scanned check. Docker installs try the ports only (the container has no capabilities for ping).
- **Control check: Reachable, not scanned.** Internal hosts that a pentest, a cloud inventory or the shipper's network probe reached in the last 30 days but no vulnerability scanner covers (never, or not in 21 days), worst first: each with its address, which kind of tool knows it, its open and KEV findings and the worst one, ready to hand the scanner team. It fails at once when any of them already has open findings (a PHP server only the pentest knows, say). Works with any scanner, pentest or cloud tool.
- **Sites page and location filters (admins and cyber).** Sites lists every inferred place (city and state, office, AD site) with its assets, how many each kind of tool sees (scanner, EDR, directory, pentest), how many only the pentest knows, and its open and KEV findings; pick one to see its internal subnets with the same coverage, each linking to its assets. Devices and Vulnerabilities get a Location picker (state, city, office or AD site), and links from Sites carry it, along with a subnet filter on Devices. Unlocated assets are listed too, so coverage gaps there show.
- **Where an asset probably is, and its neighborhood (Context tab, admins and cyber).** CTEM infers each asset's office, city and state every hour: from the EDR's AD site for it, its owner's office and the offices of the people who sign in to it; an AD site learns its city from the people signing in at its machines. Assets on one internal /24 (RFC 1918) and assets reaching the internet from one public address pool what they know, so an asset with nothing of its own (a camera only the pentest found) takes its neighborhood's answer at a lower confidence. The tab shows the likely location with its evidence (counts, never names) and confidence, which kinds of tool see the asset, gaps such as "seen by the pentest, not by your vulnerability scanner", who shares its public address, and every neighbor on its subnet you can see: address, type, where it is, owner and owner tags, which tools see it, grade and open findings. Location evidence is encrypted.
- **Where things are: shipper 1.6.0 collects location signals.** The CrowdStrike shipper now keeps what Falcon already says about each host and used to drop: its AD site, OUs and domain, the public address it reaches the internet from, its LAN address and MAC (a scanner's address for a host still wins). The directory shipper also reads each person's office, city, state, postal code and department. Office fields and public addresses are encrypted at rest; public addresses are also kept as a keyed hash so hosts sharing one can be grouped. Older shippers keep working and send none of it; upgrade on the box with `sudo bash open-ctem-shipper.sh --upgrade`. These are the inputs for inferring each asset's office and city.
- **Pentest tab: how NodeZero got in, and what it got to.** For each weakness NodeZero exploited on an asset: when and in which pentest it proved it, how long in, the weakness description, the command it ran and what came back (credentials and long tokens masked), and the impact: the ones its attack paths reached, or "none found: NodeZero exploited it but got no further from here". Each attack path through the asset is drawn as the chain NodeZero walked (launch, host, service, weakness, impact) with times, and every host on it links to its asset. Proofs come from every pentest, however old, so assets known only from NodeZero's open weaknesses get theirs too; attack paths are read once from every pentest that had an impact. Paths now fill the Attack Paths page and the GRC attack path check, and a path counts as active only while NodeZero still has one of its weaknesses open. Everything is read with GraphQL queries; the connector refuses to send a mutation. The chain is stored encrypted.
- **Only what's real now: gone hosts and fixed pentest results are removed, not kept as history (Admin > Data retention).** A host is gone when no tool has seen it in 30 days (no scan, EDR check-in, directory logon, finding a tool still reports, cloud inventory row or probe answer) and the network probe has found it silent for 7 days running (no ping, nothing on the common ports; any answer restarts the count), so 37 days at least. Every unseen host is put on the probe's list, so nothing is removed on a guess: a host the probe hasn't tried yet, one silent for less than the full 7 days, or one with no internal address to try, keeps its findings. Gone hosts lose their findings daily at 03:30 UTC; the asset record stays, its Last seen updates the moment any tool sees it again, and when the vulnerability scanner reports it again CTEM reads its whole finding list on that same sync (not just what's new), so its findings are back within hours, not at the next weekly full sync. Admin > Data retention turns this on or off and sets both windows (the page shows how many hosts are unseen and how many are confirmed offline); STALE_HOST_DAYS seeds the default. NodeZero: a weakness NodeZero no longer has open is deleted instead of marked fixed; an attack path is kept only while one of its weaknesses is open, or, for a path through credentials alone, while its pentest is recent (credential paths were wrongly shown as "fixed since"); an asset only NodeZero knew is removed once nothing of NodeZero's is left on it. The Pentest tab shows only active attack paths.

### Changed
- **A network probe answer counts as "Last seen".** An asset's Last seen (Devices list and the asset page, and its sort) is now the newest sign of life from any tool including the shipper's network probe, with where it came from: "Today (net probe)", "3 days ago (EDR)". The scanner's own last-seen date is unchanged, so the scan-coverage checks still measure the scanner.

### Fixed
- **Dashboard "Serious findings" now always reads the alerts.** The hourly check reused a saved set of searches that only looked at vulnerability data, so with many EDR alerts in the week it still said "Nothing suspicious in the last 7 days". It now reads the newest alerts from every connected tool on every run, whatever searches it reuses, and that lookup is never folded into the saved plan.
- **Alert host addresses on two lines, and external IPs are searchable.** An alert's Host IPs read "10.0.12.5, external 203.0.113.7"; they're now "Internal: ..." and "External: ..." on their own lines. Searching Devices for a host's public address (from the EDR) finds it, like its internal one.
- **Shipper 1.7.2: network discovery runs.** In 1.7.1 the per-host probe and the approve-time check shared a name, so every run failed on its first host ("probe() takes 1 positional argument"); they're now separate, and the tests run the real per-host code with only the network faked. `open-ctem-collector run-now --only SOURCE` now runs just that source (it used to ignore the option and run everything), and `open-ctem-collector probe --dry-run` works from the box command (it was missing), in local and Docker installs. Upgrade on the box with `sudo bash open-ctem-shipper.sh --upgrade`.
- **A shipper with network discovery approved couldn't check in.** CTEM's check-in took at most four sources and didn't know network discovery, so once it was approved on the box every check-in was refused ("Invalid payload") and none of that shipper's sources shipped. It now takes every source the shipper knows; nothing changes on the box.
- **Shipper 1.7.1: network discovery can be approved, and long target lists are covered.** `open-ctem-collector approve` failed on network discovery (it had no label and was checked as if it had a server address); it now shows exactly what approving lets the box touch (internal space, the exclusions, the ports, whether it sweeps /24s) and approves that. With fewer addresses per run than CTEM hands it, each run used to take the same first ones, so the rest were never probed (and could never be confirmed offline); each run now picks up where the last stopped, so the whole list is covered over a few runs. Upgrade on the box with `sudo bash open-ctem-shipper.sh --upgrade`.
- **Shipper settings: a rejected value says which field and why.** Saving a shipper said only "Check the netprobe settings"; it now names the field and the reason ("max_hosts: Input should be less than or equal to 20000", "exclude_cidrs: only networks such as 192.0.2.0/24, separated by commas"), without echoing what was typed.
- **Vulnerability Dashboard: the Cloud tab's asset link opened an error.** It now opens Devices on a Cloud resources view.

## [1.5.0] - 2026-11-23

### Security
- **Vendor tenants are read, never changed.** The AWS connector can now run only seven read-only actions (DescribeRegions, DescribeInstances, DescribeNetworkInterfaces, DescribeSecurityGroups, DescribeNetworkAcls, GetCallerIdentity, AssumeRole); anything else is refused before it leaves the server, even if IAM would allow it. Tests pin each Rapid7 connector and OCI to the calls they make today: OCI and InsightCloudSec send only GET, InsightVM Cloud only its two read-only searches, and InsightAppSec only its read-only search.
- **Only admins do admin things.** The cyber role could open the Admin, Integrations, API tokens, SSO and shippers pages, saw them in the sidebar, could read integration settings and the API docs, and any signed-in user could mint their own API tokens. Those pages, the API docs and the integration endpoints are now admin-only (a page tag can't open them either), and only admins mint API tokens. An admin can mint one that runs as another account (for example an inventory service account for scripts), and it carries that account's own permissions; every token minted is in the Audit Log.

### Added
- **Admin > Maintenance: backups and restores in the web UI.** Take a backup now (server password or one typed for that backup), download or delete backups, schedule daily backups at a set hour that keep the newest N, and restore from a backup on the server or an uploaded one: check that its password opens it and see where and when it was taken, type RESTORE, and follow progress while the app restarts. A root-owned host agent (systemd `ctem-maintenance.path` and `.timer`) does the work by running `install.sh --backup`/`--restore`; the app can only drop requests into a spool folder and reads the agent's status and the backups read-only. Passwords are sealed to the agent's key and never stored in plain text. Downloading, deleting, scheduling and restoring need a fresh step-up (password, plus TOTP when enrolled; a recent sign-in for SSO-only accounts), and API tokens never qualify. Restores from the page keep the server's own compose override and nginx.conf, every restore drops `COMPOSE_*`/`DOCKER_*` settings from the backup's `.env`, `MAINTENANCE_UI_RESTORE=false` keeps restores on the command line, and command-line and page jobs share one lock. New installs set the agent up; existing ones get it from `install.sh --maintenance-setup` or the next upgrade.
- **One line install on Ubuntu 22.04 or newer.** `curl -fsSL https://raw.githubusercontent.com/hackrange/ctem/main/get-ctem.sh | sudo bash` checks the OS (Ubuntu 22.04+ only, amd64 or arm64), installs git, python3-cryptography, Docker Engine and the compose plugin (from Docker's repository, or Ubuntu's own packages on a release Docker hasn't published for yet), clones to `/data/docker/ctem`, generates every credential, builds and starts the stack and prints how to sign in. It waits for the apt lock instead of failing on a just-booted server, stops if ports 80 or 443 are taken, and runs nothing until the whole script has downloaded. The old `install.sh` one-liner hands over to it.
- **Encrypted full backups: `install.sh --backup`.** One `.ctembak` file holds the database, `.env` (encryption keys included), the TLS certificate and key, a local compose override, a locally edited `nginx.conf` and the uploads volume. It is encrypted while it is written (AES-256-GCM in 1 MB chunks, scrypt key, chunk counter and last-chunk flag in every nonce), so nothing unencrypted lands on disk and a wrong password, a changed byte or a cut-short file is refused. Locked with `BACKUP_ENCRYPTION_PASSWORD` from `.env` (new installs get a 40-character one), or `--password` to type one (16+ characters, three kinds, or 24+). Every new backup is opened and checked before it is kept. Memory stays flat whatever the database size.
- **Rebuild a server from a backup: `get-ctem.sh ... --restore FILE`.** On a bare server it installs everything, asks for the backup password, puts back the settings, keys, certificate and override, loads the database at the backup's TimescaleDB version, restores uploads, gives the database and Redis new passwords, and proves the restored keys open the restored data before saying it is done. A run that stops partway picks up where it left off when run again. On a server already running open-ctem it asks you to type RESTORE, takes a safety backup first, keeps the old `.env`, and recreates every app container so none keeps the old keys. Backups from newer code than the checkout are refused. The database image is now pinned to `timescale/timescaledb:2.32.0-pg16` (what `latest-pg16` was) so a backup and the server it lands on agree on the extension version; the next `--upgrade` restarts the database container once to switch to the pinned tag.
- **Dashboards: Vulnerabilities by calendar quarter** (`vuln.quarter`, under Vulnerabilities): pick Q1 to Q4 of this year or "This quarter" and the number to show: findings open at the end of the quarter, found in it, fixed in it, or mean days to remediate, with the change from the quarter before. Severity, KEV, several sources and device type options, and widget filters (Device type is Server, say) to split it by asset. A quarter before CTEM's first sync says its numbers read low, since fixes before then aren't recorded.
- **GitHub Code Review: why a finding has its grade.** CTEM now reads GCR's newer finding fields. A finding's details show the grade here, what the scanner said when that differs, what set it (AI validation, a person's regrade, an organization rule, reachability, known exploited, and the rest), by whom, when and why, plus the validation rating and confidence. Also triage (state and reason), which scanners found it and whether more than one did, and whether GCR has a waiver (requested, approved, until when, why) or an exclusion rule on it. The vulnerability gets the advisory's CVSS vector, attack vector and CISA KEV date when GCR has them. Updates at the next GCR sync.
- **Vuln Dashboard, Code tab: organization, application and code repository filters** on a second row. An organization or application narrows the repository list; each value is checked against what the viewer may see. The device type picker shows only on Infrastructure, the device type chart becomes "Open findings by source" on Code and Web apps, and tiles link to repositories. The main dashboard's Code tab gets organization and repository filters, and the device list accepts `repo_org` and `repo`.
- **Exceptions waiting for approval: a red count bubble** on the menu, the *Waiting for approval* tab and the Vuln Dashboard's Exceptions tile (admin and cyber), kept current while the page is open.
- **Dashboards: Rename**, a button that changes the name and description only.
- **Dashboards: several sources at once** on vulnerability widgets and the action queue (tick the ones you want; none means all). Widgets saved with one source keep it.
- **Dashboards: Mean days to remediate as a number** (Show as: Number) for fixes in the last 30, 90, 180 or 365 days, with the change from the period before and number thresholds.
- **Vendor security score by calendar quarter** (a dashboard card, `tprm.score_quarter`, for people who can see GRC): the security score percentage TPRM shows on a vendor (the average of its UpGuard rating as a percentage of the maximum, Shodan score and custom score, rounded as FairTPRM does), as of the last day of a calendar quarter of this year (today for the current one), averaged across a tier (tier 1, 2, 3 or all) or for one vendor named on the card, with the change from the quarter before. Stock widgets "Tier 1 vendor score Q1" to "Q4" and a starter dashboard "Vendor security score by quarter"; the AI dashboard builder can make them ("average score of tier 1 vendors for each quarter", "...for vendor Acme for each quarter"). Scores come from FairTPRM's new `GET /api/v2/vendors/score-history` (every dated UpGuard, Shodan and custom score), so past quarters are exact; until a FairTPRM offers it, CTEM records each vendor's combined percentage once a day from its vendor record, and keeps asking for the history.
- Dashboard widget options can now be a checked free-text value (a vendor's name), edited as a text box.
- **Mean time to remediate by calendar quarter** (a dashboard card, `risk.mttr_quarter`): pick Q1 (Jan 1 to Mar 31), Q2, Q3, Q4 of the current year or "This quarter"; it shows the average days from detection to fix for findings fixed in that quarter, how many were fixed, and the change from the quarter before (Q1 against last year's Q4). A quarter still running says "so far"; one not started yet says so. Stock widgets "MTTR Q1" to "MTTR Q4", and a starter dashboard "Mean time to remediate by quarter" with one card per quarter and the monthly trend below. The AI dashboard builder can use it too ("a card for each quarter").
- **Shipper 1.5.0 runs its sources side by side.** Each source (LDAP, Rapid7 console, CrowdStrike, Splunk) has its own systemd instance (`open-ctem-collector-source@<kind>`), lock and state file, so a long console pass (software, the daily vulnerability catalog) no longer holds the EDR or the directory back: CrowdStrike keeps its 5-minute schedule. The 5-minute cron starts each instance; one still running is left alone. Each source records its run and reports its own error as soon as it finishes, so a stopped or failed source loses only its own run. Docker mode starts each source as its own process. `run-now` still runs every due source in turn, skipping any already running, and `logs` / `status` include the instances. The console's long steps log their progress ("software, 3,000 of 10,000 assets read", "vulnerability catalog, 40,000 read"). Upgrading during a run from an older shipper waits for that run to finish instead of running beside it; existing state carries over.
- **Cloud findings get their own type.** Cloud configuration findings from a CSPM tool (InsightCloudSec: buckets, roles, security groups, accounts...) are a new **Cloud** type next to Infrastructure, Code and Web apps, with its own tab on the Vulnerabilities page, the Vulnerability Dashboard and the fix queue. The resources they're on are a new **cloud resource** asset type: kept out of host counts, the default Devices list, asset widgets, host merging, scoring tabs and the CMDB export, and listed when you pick the type. A finding on an instance CTEM already has from AWS or OCI lands on that instance, so its exposure and posture are one asset.
- **Vulnerability page details for Code and Web apps** show what the tool gives: the grade, the advisory and its CVSS, EPSS and KEV when known, GCR's risk score, reachability, package and fixed version, and validation. Empty host-scanner fields (CVSS vector, KEV added, attack vector) are left out.
- **Vuln Dashboard: Horizon3 (NodeZero) in the Source filter**, and in dashboard widgets' source options.
- **Exploited by a pentest, surfaced first.** A vulnerability an autonomous pentest (NodeZero) exploited, on a finding still open, is marked EXPLOITED (a Pentest column on the Vulnerabilities page, sorted to the top by default, then by CVSS), with an "Exploited" filter. Proof comes from every pentest, however old: NodeZero's own proved weaknesses of each completed pentest, so an exploit from months ago counts while NodeZero still has it open, and clears when it closes. It marks that CVE from every source, so the scanner's entry for the same CVE is marked too.
- **NodeZero: every weakness it still has open, not just the last 30 days' pentests.** CTEM read only the weaknesses of pentests completed in the last 30 days, so a confirmed weakness on a host no newer pentest went back to (a camera found months earlier, say) never showed up, so many open NodeZero weaknesses were missing. CTEM now reads NodeZero's weakness series (each weakness tracked across pentests, open until a pentest shows it fixed): every open one is a finding on its host, whichever pentest last saw it, with its ports, first and last seen, attack paths and CISA KEV; one NodeZero no longer has open is closed. NodeZero found them from inside the network, so they count as reachable, marked exploited when a pentest proved it, and the same CVE on that host from another source counts as reachable too. A host only NodeZero knows becomes an asset. A tenant whose API has no weakness series keeps the pentest-by-pentest reading, with a note. Errors NodeZero's API returns now show its own reason instead of "400 Bad Request".
- **Pentest tab: what NodeZero found on the asset.** The weaknesses NodeZero has open there (score, CVE, KEV, ports, exploited or reached, attack paths, last seen, each linked to the vulnerability), the open services it found (port and protocol), then the attack paths, credentials and data stores as before. An asset only an older pentest reached gets the tab too.
- **NodeZero on the Vulnerabilities page.** The Source filter lists "NodeZero (pentest)", to see every open NodeZero finding together.

### Changed
- **InsightCloudSec: rebuilt on the documented API, GET only.** The connector searched every Insight with a POST to `resource/query`, which the live API answered with HTTP 500 every time, and the run still said "success, 0 findings". It now reads each cloud account's Insight findings with GET `findings-per-cloud` (every page), keeps Insights at or above the severity floor (a custom severity wins), and never sends anything but GET. A finding the tenant stops listing in an account it read in full is closed, and so is one in an account the tenant no longer has; an account that fails is skipped and named in a warning on the sync card, and its findings are left alone. If every account fails, or the key is refused, the run fails. Disabling the integration stops a run in progress. Any connector can now put warnings on a successful run's card.
- **Usernames sign in whatever their case.** `PDoe`, `pdoe` and `PDOE` are the same account at the sign-in page, shipper enrollment and "Runs as" on API tokens. New accounts can't take a name that differs from an existing sign-in only by case. If old data holds two sign-ins that differ only by case, each still needs its exact name, so neither can land in the other.
- **Main dashboard: "Suspicious activity" is now "Serious findings".**
- **Host firewall tab: FQDN rules and logged rules shown as Falcon has them.** A rule that matches on domain names (an FQDN block such as `*.badsite.example`) showed only its remote address, "Any", so it looked like it blocked all traffic in that direction; it now has an FQDN column. A rule limited to one program shows "Program: ..." under its name. Rules with Falcon's monitoring on were shown as "Watch"; monitoring only logs matches, so they show their real action (Allow, Block) marked "Logged". FQDN and program need shipper 1.5.1; the Watch fix applies to what 1.5.0 already sent.

### Fixed
- **Username sign-in tests pass with MFA required.** They checked that a password sign-in redirects, but with two-factor required it opens MFA enrollment first; they now test the username step on its own.
- **Upgrades restart the worker and beat too.** Compose sometimes left the Celery worker and beat on the old image after `install.sh --upgrade` rebuilt it; they are now always recreated. The pre-upgrade backup is the new encrypted full backup instead of an unencrypted `pg_dump`.
- **Describing a dashboard to the AI: rows as asked, up to 24 widgets.** The AI was told to make at most 12 widgets, so a request for four rows of four quarterly cards came back asking which row to drop. It now builds up to 24, keeps every row the request lays out (one card per quarter named, rows in order, never merged), and uses a metric's device type option for rows about servers or workstations. Requests can be up to 2,000 characters (was 1,000), and the AI has room to answer a large dashboard in full.
- **GitHub Code Review: exclusions with an end date** count as open again once it passes, like waivers.
- **GitHub Code Review: each repository keeps its own grade.** An advisory in several repositories took the worst grade GCR gave it anywhere, so a repository where GCR graded it Info (not reachable, validated low) showed as high. An advisory graded differently in a repository is now its own vulnerability ("GHSA-... in urllib3 (graded info here)"), so every count, chart, SLA and score uses that repository's grade. A finding whose grade changes moves to its new row instead of being closed and opened again, so trends show no fake fixes, and exceptions on it stay. Updates at the next GCR sync.
- **GitHub Code Review: an expired waiver counts as open again.** GCR keeps a finding "waived" after its waiver ends; CTEM now checks the end date.
- **GitHub Code Review: severity follows the current grade.** A dependency finding took its score from the advisory's CVSS, so one GCR had regraded (a rule-level severity rule, or a person's grade for that finding) kept its original severity in CTEM: an advisory scored 9.8 that GCR now grades Info showed as critical. The score now follows GCR's current grade; the advisory's CVSS is kept only when it falls in that grade (a 9.8 still graded critical), and otherwise the description says "Advisory CVSS 9.8; Code Review grades it info". Scores update at the next GCR sync.
- **Integration cards no longer show raw database errors.** A sync that failed while saving its results (a deadlock, a timeout) put the database's message on the card, SQL and row data included. The card now says what kind of failure it was and that the next sync retries; the details go to the worker log. Connector errors (a rejected key, an API error) still show as before.
- **Host firewall scoring: a rule limited to some sources only decides those.** A block rule for one remote address, a domain name or one program was read as blocking the port for everyone, so a host with an emergency block rule first earned "host firewall blocks inbound" on every port. Rules like that are now passed over for everyone else, an allow rule limited to some addresses or domains is noted and evaluation goes on, and the verdict comes from the first rule that applies to any source, or the default inbound action. Logged rules count like any other rule. Scores update at the next rescore.
- Horizon3: a sync could end in a database deadlock while writing the attacker view to thousands of assets as a directory or EDR upload updated the same assets. The view is written in id order in batches of 200, and a pentest that still hits a deadlock is retried.

## [1.4.0] - 2026-11-22

### Added
- **Email integration** (Settings > Integrations > Email): outgoing mail by SMTP (STARTTLS, SSL/TLS or none, with or without a login) or Microsoft 365 through the Graph API (an app with the Mail.Send application permission), stored encrypted like the other integrations. Test signs in without sending; "Send test email" sends one (admins, audited). It's used for ticket and hunt hand-offs by email, and the server's `EMAIL_MODE` settings remain the fallback. SMTP on port 587 now uses STARTTLS (it used to attempt implicit TLS and fail).
- **NodeZero's attacker view on each asset** (a Pentest tab, admins and cyber): NodeZero's own rating of the host, whether it's a domain controller, open services, attack paths through it (impact, how, score, minutes to find), credentials it found there (account, type, cracked or proved, domain admin; never a password) and data stores it could read. A domain admin credential and a critical attack path (domain compromise, critical infrastructure, sensitive data...) raise alerts for the SIEM feed. NodeZero hosts are matched to assets by any of their IPs (an asset's own, or a cloud instance's private IP), then any of their names; a host NodeZero found something on becomes an asset if nothing else knows it, the rest are only matched.
- **Cloud Firewall tab** on the asset page: the cloud firewall rules (security groups, NSGs, security lists) moved from their own panel into a tab beside Software, to save room; the EDR's host firewall has its own Firewall tab.
- **Horizon3.ai NodeZero, rebuilt on its GraphQL API** (the old connector called endpoints the API doesn't have, and wasn't registered, so a sync said "No connector registered for vendor: 'horizon3'"). Settings > Integrations > Horizon3: region (US, EU, Australia) and API key; pentests completed in the last 30 days (`op_days`). Each weakness is a finding under its own source (CVE aliases, CISA KEV, proof, impact paths), on its host matched by IP then name; a host only NodeZero found becomes an asset too. A weakness NodeZero proved marks the same CVE on that host from every other source reachable (its score counts NodeZero's confirmed exploit). A network finding a scanner saw listening on a port, on a host NodeZero tested in that pentest without finding the port open, is not reachable from where an attacker would come: its likelihood is zero, with the reason ("Not reachable: NodeZero tested this host on 2026-11-20 and port 3389 wasn't open"), and the finding lists show NOT REACHABLE (NODEZERO); it counts again as soon as a pentest finds the port open. Weaknesses a newer pentest of the same host no longer finds close. Its open services come from `services_page` (confirmed against the live API; the API doesn't allow schema introspection), times without a zone are read as UTC, and a tenant that doesn't answer the services query skips the closed-port check with a log line.
- **CTEM alert feed for Splunk (and SOAR)**: few, specific alerts, each raised once with a stable key a playbook can dedupe on: a known-exploited (KEV) finding open on an internet-facing asset, a high or critical EDR alert (endpoint, identity and the rest), unauthorized software newly on an asset, a CTEM control check that starts failing, a threat intel match in endpoint telemetry, and a remote response session opened on a host. Raised every 15 minutes, kept 30 days. Two ways to deliver, either or both: CTEM posts to a Splunk HEC it can reach (Settings > Integrations > Splunk > HEC URL for CTEM alerts, e.g. Splunk Cloud; each integration keeps its place, nothing sent twice), or the shipper's Splunk source forwards them on the box to the local HEC and/or appends them to a file a Universal Forwarder monitors (`/var/lib/open-ctem-collector/alerts/ctem-alerts.json`, rolled at 50 MB), with `sourcetype=ctem:alert`. Turning it on starts from now, not history.
- **Threat Hunt > Telemetry** (admins and cyber): stack counting over endpoint telemetry from Falcon Data Replicator: each distinct process (by file and SHA-256), DNS lookup, remote address and port, logon and failed logon per day, with how many hosts did it, which (up to 200 a day), events, first and last seen; search by name, hash, domain, IP or user; Rare only (3 hosts or fewer) and Intel matches; open one to see its hosts (linked to the assets), a sample command line and parent, and the intel behind a match. An EDR events tab lists the real-time event stream (detections, remote response sessions, console and API activity). Raw telemetry stays in your own S3; CTEM keeps the stacks, events and indicators 30 days (`HUNT_RETENTION_DAYS`).
- **Falcon Intel indicators** (high confidence, updated in the last 30 days, then what changed) matched against the telemetry: a domain, IP or file hash that matches marks the stack and raises an `intel_match` alert naming the adversaries and malware.
- Shipper 1.4.0: the CrowdStrike source adds Intel, Event stream and Falcon Data Replicator options. FDR needs the SQS queue URL, region and access key ID (settings) and the secret key (sealed on the box); it reads the queue for up to 4 minutes a run, folds each file into stacks, and deletes a message only after it's shipped. boto3 is installed for it (optional). The Splunk source adds "Send CTEM alerts to Splunk" (HEC, file or both), the HEC host, port and index, and an HEC token secret. New destinations count toward the box's approval only once they're set, so upgrading doesn't ask for approvals again.
- **CrowdStrike products as options on the shipper's CrowdStrike source** (Shippers > edit the source): Policies (prevention, firewall, USB), Zero Trust Assessment, Spotlight vulnerabilities, Discover applications and Alerts, each On (skipped with a note on the integration card when it isn't licensed or the API client lacks the scope) or Off.
- **Falcon Spotlight vulnerabilities** (shipper 1.3.0): each one a finding on its host (matched by Falcon's host id, then hostname) under its own source, Spotlight, so it never merges with a scanner's; CVSS score and vector (attack vector), CISA KEV, exploit status, Falcon ExPRT rating, the applications it's in, and Falcon's remediation on the Fixes page. A full pass of open findings weekly (what Falcon no longer lists is closed), and only what changed in between (closed ones close). Spotlight counts as scanner coverage for the CTEM control checks.
- **Falcon Discover applications as a software source** (Discover): installed applications per host into the software inventory, once a day, with the install path and the last-used file hash (kept when it's a valid SHA-256 or MD5); a pass mirrors Falcon, so uninstalled applications drop out the next day.
- **Adversaries in the score**: a vulnerability Falcon Intelligence ties to tracked adversaries scores 20% higher, and the reason names them ("Exploited by adversaries threat intel tracks: ...").
- **Mitigation-aware scoring from the EDR's own policies** (shipper 1.2.0, CrowdStrike Falcon). A host's score now reflects what its policies actually do, and each lowered finding says why (a PROTECTED chip on the asset's findings, with the reasons as its hover text, and the asset's "Why this score"). The EDR's discount follows its prevention policy: -30% when it blocks (machine learning prevention, suspicious process blocking and the like, named), -10% when it only detects. Exploit mitigations (Force DEP, Force ASLR, heap spray...) take another -20% off memory corruption flaws (buffer overflows, use-after-free...). USB storage blocked takes -50% off flaws that need physical access. An enforced host firewall takes -50% off a listening finding whose port it blocks inbound (naming the rule, or the default inbound block), and -30% when the port is allowed only from given addresses; a port open to anyone, or a policy not enforced or in test mode, earns nothing. Hosts whose policies aren't reported keep the flat EDR discount as before.
- **Firewall tab on the asset page** (admins and cyber), when the EDR reports a host firewall policy: the effective ruleset like a traditional firewall: order, Allow or Block (marked Logged when Falcon logs matches), direction, protocol, remote and local addresses and ports, the rule's name, then the default inbound and outbound actions; disabled rules on request. Whether the policy is enforced, in test mode or off is shown.
- **USB tab on the asset page** (admins and cyber): the device control policy in effect (enforced, monitor only or off), what each device type may do (USB storage blocked, read only, can't run programs...) and the authorized devices: vendor and product (with their ids), serial number, access, end date and note.
- **Posture tab on the asset page** (admins and cyber): Falcon Zero Trust Assessment scores (overall, operating system, sensor settings) and every check it ran, whether the host meets it, failures first. Disk encryption checks (BitLocker, FileVault) lead, with a summary of whether they pass; Falcon has no BitLocker field of its own, so this shows whatever encryption checks its assessment reports.
- Shipper 1.2.0 reads the Falcon policies once per run (stored once per policy, hosts point at theirs): prevention settings, firewall rulesets (policy containers, rule groups and rules), device control (both the v1 and v2 formats) and Zero Trust Assessment every 6 hours. Each part is optional: a module that isn't licensed or a missing scope gives a note on the integration card naming the scope, and the rest of the run carries on.
- **Software: select several titles** and approve them, mark them unauthorized or clear their status at once, with one optional note (admins and cyber). Ticks are kept across pages, filters and searches (up to 500); a header box selects the page; marking unauthorized asks first and names what's selected. Each title is audited (`PUT /api/v1/software/bulk-status`).
- **Truncate an integration's data** (Settings > Integrations, admins). A Truncate button on each card that reports data removes what its source reported: findings, software installs, cached alerts, tag links and sync history (so the next sync is a full one), and the assets no other source reports, deleted with their assignments and history. Assets other sources also report are kept, minus this source's findings, software and fields (EDR status, AD details). Kept on purpose: software review decisions, tags and the access rules on them, and vulnerabilities that carry an exception. A warning lists the counts and, because data is tagged by source rather than integration, names any other integration of the same vendor whose data goes too; the integration's name must be typed to confirm. It runs in the background, pauses that source's syncs and shipper uploads until done, rescores afterwards and is audited (requested and finished).
- **Shipper warnings on the integration card.** A shipper run that succeeds but skips something (for example software the console account can't read, or a console that returned no software at all) sends a warning, kept on the run and shown on the card in amber; a failure's reason shows in red, and a truncate's note in gray.
- **Software exceptions, asset by asset.** On an asset's Software tab, admins and cyber can allow a title on that asset although it's unauthorized elsewhere ("Allow here"), or not allow it there although it's approved ("Not allowed here"), with a reason and an optional end date (up to 2 years). The tab shows each title's status on this asset, the exception and who made it; the software inventory's asset lists mark them too. The Unauthorized software control check honors them (and counts installs allowed by exception), and they stop counting once they end. Audited.
- **File details for installed software**: the publisher (code-signing signer), install path, SHA-256 and MD5, kept per install whenever a source sends them and shown under Details on the asset's Software tab. The InsightVM console reports names and versions only; endpoint tools such as privilege management agents report these, and the ingest is ready for them.
- **CTEM control check: Unauthorized software installed** (`ctem_unauthorized_software`). Fails when any asset runs a software title marked Unauthorized (Software > Mark unauthorized); warning tolerance is a threshold, and a curated rule can leave assets out (say, a lab). The report lists each asset, title, vendor, version, when it was last reported and the reason it's unauthorized; the evidence also counts inventoried assets and third-party titles not reviewed yet. With no software inventory at all it's an error, never a pass. Suggested mappings: CIS 2.3 and 2.5, NIST 800-53 CM-7(4) and CM-11, ISO 27001 A.8.19, PCI DSS 2.2.4, NIST CSF PR.PS-02.
- **Software tab on the asset page**, next to Findings: each title installed on the asset, its vendor, the versions there, review status (unauthorized first) and when it was last reported, with a switch for OS and system components. The tab is kept in the link (#software).
- **Software inventory** (Software, in the menu). Every product is one title however many versions, editions, languages and architectures sources report ("Mozilla Firefox (x64 en-US) 128.0.3" and "Firefox ESR 115" are Mozilla Firefox; "Office Professional Plus 2016" and "Office 2019" are Microsoft Office; vendors lose their company suffixes). Each row shows the title and its version count, "Google Chrome (14 versions)", which opens every version with how many assets run it, and each version opens its assets. Third-party software shows by default; the operating system, its updates, runtimes (Visual C++, .NET) and distribution packages are behind "OS and system components". Admins and cyber approve a title or mark it unauthorized, with an optional note (audited); filter by Unreviewed, Approved or Unauthorized. Counts follow each person's access.
- **Software from the InsightVM console** (shipper 1.1.0): after the assets, the console's software list once a day (Software every, in the console source's settings; 0 turns it off), each version with the assets it's on, in upload-sized batches. A console account without software access is skipped with a message, never a failed run. Installs no source has reported for 30 days stop counting and are removed. Redeploy the shipper to start collecting; Tanium and other sources can feed the same inventory.
- **Run schedule for CTEM control checks** (GRC > CTEM Control Checks > Run schedule, admins): every check every 1, 2, 4, 6, 8, 12 or 24 hours (daily by default), and any check its own interval. The panel says how often they run. Audited.
- **Control testing and attestations** (GRC > Controls). Click a control to see when it was last tested, when the next test is due (or that it's overdue or never tested), and its test history, and to record a test: what was tested, the expected result, the outcome, pass or fail, and a failure reason when it fails. The person signed in is the tester; recording needs GRC write access (admins and GRC analysts). The newest test sets the control's tested date and effectiveness (effective on a pass, ineffective on a fail). Each test is sent to FairTPRM: the full record to `POST /api/v2/grc/controls/{id}/tests` (idempotent by the test's id), or, when FairTPRM doesn't have that endpoint yet, the control's last tested date, next due date and effectiveness through its existing control update. Each test shows whether FairTPRM got it, and can be sent again. The test texts are encrypted at rest; tests are audited. The controls list adds a Testing column (due, overdue, never tested, last result).
- **Testing rules** (GRC > Controls > Testing rules, admins): how often controls must be tested, by risk level (critical 30, high 90, medium 180, low 365 days by default), a default, the control's own FairTPRM frequency (monthly, quarterly...) when it has one, and per-control overrides. Audited.
- **CTEM control check: Account deprovisioning** (`ctem_deprovisioning`), from AD/LDAP: disabled accounts still in groups (beyond Domain Users and the like), enabled accounts sitting in a leaver OU (Disabled, Terminated, Leavers...), and enabled people accounts with no logon in 90 days. Suits controls such as "Automated deprovision of account triggers"; map it to them with a FairTPRM monitor. Suggested mappings: NIST 800-53 AC-2(3) and PS-4, ISO 27001 A.5.18, SOC 2 CC6.2, CIS 5.3 and 6.2.
- **CTEM control check: Admin accounts signing in to computers** (`ctem_admin_local_logons`). Workstations and servers where an admin or service account signed in interactively, from the EDR's sign-in history (the last sign-in and the recent ones): `adm*`, `svc_*` and a local admin account prefix by default, matched without the domain (`ACME\adm.pat` is `adm.pat`), case-insensitive. Thresholds: how recently the EDR saw the computer (30 days), servers too or workstations only, and computers tolerated as a warning (0). The report lists each computer with the admin accounts seen and whether one was the last sign-in. A curated rule can change the account names looked for (`account_patterns`) and leave out computers where admin sign-ins are expected, such as jump servers. Suggested mappings: NIST 800-53 AC-6(5) and AC-6(9), CIS 5.4, ISO 27001 A.8.2, MITRE ATT&CK T1078.003.
- **Conditional thresholds in curated rules** (`account_overrides`). A rule for an account check can give accounts matching a name pattern their own thresholds, first match wins, while every other account keeps the rule's: for example dormant accounts after 180 days, but `svc_*` accounts after 365. The dormant accounts check reports each group's idle period and counts, and the report shows each account's limit. The rule AI writes these from requests like "180 days, and 365 for accounts with the svc_ prefix". Overrides come only from saved, validated rules, never from request parameters.
- **Favicon upload** (Admin > Branding). A PNG or ICO up to 128 KB, checked by its bytes (never SVG, which can carry script), shown in browser tabs on every page and the sign-in page. It is served from `/brand/favicon` as its own type with `nosniff`, versioned so a new icon shows at once. Remove goes back to the browser default.
- **Asset trend.** An asset's Details panel shows a small square 30-day chart of its open findings in the lower right (its label above it), in the organization's Header Accent Color (Admin > Branding), with today's count and the change. It takes the last free cell of the details grid (or sits in the panel header when the last row is full), so the panel never gets taller. Clicking it opens a larger chart of open, critical and high findings, plus the risk score where there is history, for 30, 90, 180 days or a year; the dialog closes only from its Close button. Built from the asset's own findings (first found until fixed), so it covers any range from day one (`GET /api/v1/devices/{id}/trend?days=30`, with the same access as the asset's findings).
- **Posture dashboard widgets**, available in the builder and to Edit with AI:
  - **Domain scorecard** (`posture.scorecard`): one area's issues as rows with Count, Avg age and Max age, like a compliance scorecard, for servers and vulnerabilities (critical/high, KEV, past SLA, end-of-life software, hosts no scanner covers), endpoint protection (missing EDR, EDR not reporting, contained hosts, open detections), identity (stale AD computers and users), code (repositories in scope and with findings, critical/high, credentials found in code, past SLA), web apps (sites, critical/high, internet-facing, past SLA) or ownership and coverage (assets without a technical owner, executive owner or application, and not seen in 30 days). Counts that need attention and ages over 90 days are colored; each row links to the list behind it.
  - **Priority action queue** (`vuln.action_queue`): the highest-risk open findings to work first (known exploited, then severity, then oldest) with severity, issue, asset, application, technical owner, age, due date from the SLA (or Overdue) and source, one row per vulnerability (with how many more assets) or per finding.
  - **Vulnerability age** (`vuln.age`): how many open findings with their average and oldest age, or either age as the number, by type, severity, KEV and source.
  - **Control checks passing** (`grc.compliance`): overall compliance as the share of evaluated CTEM control checks passing (or passing or warning).
  - **Hosts reporting** (`assets.reporting`): data coverage as the share of active workstations and servers a scanner, an EDR, either or both report on.
  All honor the viewer's access and the dashboard and widget filters (executive owner, technical owner, application, environment and the rest), and tables can show colored cells (exported to CSV as plain values).
- **CTEM control check: Vulnerability age** (`ctem_vuln_age`). Grades the share of open findings older than allowed, for Infrastructure, Code and Web apps. By default each finding is held to the install's SLA for its severity (Change SLAs), so lowering the SLAs tightens the check; `max_age_days` sets one ceiling instead. Thresholds: lowest severity counted (default medium and up), pass and warning percentages (0% and 5%), type (all, Infrastructure, Code or Web apps) and reachable only. The evidence keeps the age profile for trends and dashboards: open and too-old counts, the oldest finding's age, too old by severity and by type, and age buckets (0-30, 31-90, 91-180, 181-365, 365+ days). The report lists each too-old finding, oldest first, with its type, severity, first-found date, age and allowed days. Suggested mappings: NIST 800-53 SI-2 and RA-5, ISO 27001 A.8.8, CIS 7.2, PCI DSS 6.3.3, NIST CSF ID.RA-01.
- **Change SLAs** (Vulnerabilities, admins). Days to fix an open finding by severity (defaults critical 15, high 30, medium 90, low 180; 1 to 365, each no longer than the next lower severity's) are now one install-wide setting. It drives age colors and past-SLA flags, the Vulnerability Dashboard's past-SLA count and aging, and the remediation SLA control check's defaults (a curated rule that sets that check's own days still wins). Changes are audited, apply at once where saved and within a minute everywhere else, and the dashboard rebuilds with them. `GET /api/v1/sla` shows the current days to anyone who can read vulnerabilities; `PUT` is admin only.
- **Age of vulnerabilities**, for Infrastructure, Code and Web apps alike: days from when it was first found until today (or until it was fixed), from each source's own first-found date (InsightVM, Rapid7 AppSec, GitHub Code Review; for GCR site scans, the earliest scan CTEM has seen). The Vulnerabilities list shows each vulnerability's age (its oldest open finding), and the affected-assets and device findings tables show each finding's, all sortable, colored green within the SLA for the severity, amber in its last quarter and red past it (critical 15, high 30, medium 90, low 180 days), with the first-found date on hover. The API returns `first_found`, `age_days`, `sla_days` and `past_sla`, the Vulnerabilities list filters with `min_age_days`, and the CSV exports add First found, Age (days) and Past SLA, ready for a control check or dashboard. Each vulnerability's oldest open first-found date is kept with its affected count, so sorting and filtering by age stays fast. A source that sends no first-found date ages from when CTEM first stored the finding.
- **Data access per person** (Admin > Users > Edit > Data access). Give someone the assets, findings and dashboards where a tag role matches any of several values, for example executive owner is `Elmer Fudd` or `elmer.fudd@acme.example`, on top of what their roles give. Roles and values are picked from what is in use; matching goes through the tag mapping (so every tool's owner tags count), ignores case, accepts wildcards (`*@acme.example`, `app:*`) and picks up tags that appear later. **All assets** (`all = "*"`) gives complete visibility, tagged or not, for a CISO or an audit team, while what they can change still comes from their roles. Each user's rules show as copyable rule text (`executive_owner = "Elmer Fudd" OR executive_owner = "elmer.fudd@acme.example"`) that can be pasted on another user and applied, then adjusted. A live preview shows how many tags and assets the rules match. Changes are audited.
- **Dashboards that show everyone all the data, with approval and a time limit.** Every widget still shows each viewer only what they may see. A dashboard's Data shown can be set to Everything, so people limited to their own assets see the whole picture there. Admins and cyber set it directly, for 1 day, 7, 30, 90 or 365 days, or no end. Anyone else asks for it: the dashboard keeps each viewer's own access until cyber or an admin approves it for a time (from a bar on the dashboard, which approvers can open even when it is private) or denies it. When the time runs out it goes back to each viewer's own access by itself, and if anyone other than an admin or cyber changes or publishes it after approval, it goes back too and asks again. It applies only to the widgets as published: the server runs its stored copy, never one a browser sends. Requests and decisions are audited, and the dashboards list marks the ones waiting.
- **Count by Findings, Unique or Fixes** on the Vulnerability Dashboard. Unique counts each vulnerability once however many assets have it; Fixes counts each patch, upgrade or rollup once (a fix counts as critical, KEV or exploitable when any finding it resolves is). The headline tiles follow the switch, and the choice is remembered and kept in the link.
- **Fixes.** Findings now carry the fix their source recommends: InsightVM's solution for each finding (including rollups that supersede many older patches) and, for open-source packages, one upgrade per package to the version that resolves all its advisories. The dashboard shows the fixes that remove the most risk, and a new Fixes page (`/vulns/fixes`) ranks every fix (known exploited, then critical, then high, then volume), filters by KEV, critical or exploit available, searches, and shows each fix's steps, links and the vulnerabilities it resolves, with a link to the assets that need it (`/devices?fix=`). Steps are stored as plain text with http(s) links only. Existing findings get their fix on each source's next full sync.
- **Search assets by tag.** The Assets search box also matches tag names and values, so `payroll` finds assets tagged `app:PAYROLL` and `pat@` finds those with `app_owner:pat@acme.example`. It searches within what the viewer can already see.
- **Why this score, everywhere.** Every asset page shows the reason beside its grade: for hosts, which findings the score averages and what drives the worst one (CVSS, EPSS, known exploited, criticality, EDR, exposure); for repositories and sites, the worst finding, the breadth bonus and the arithmetic. Each Code and Web app finding's Details shows its own reason.
- **Owners an asset's source doesn't give** (say, a site whose scanner sends no application owner) are filled in from other assets of the same application, labeled as such, read through the tag mapping. When nobody has one, the page says the source didn't provide it and where to add it.
- **Risk for Code and Web apps on their own terms.** Repositories and sites no longer use the host formula, whose EPSS weight (only CVEs have it), "no EDR" and "offline" adjustments meant nothing for them (every site with one critical finding scored 49.5). A finding's score is how bad it is (the geometric mean of severity and the strongest exploitation evidence: known exploited, EPSS, the tool's likelihood, a secret confirmed live, a scanner's proof, a package the code reaches; much lower when the code is unlikely to reach it), scaled by where it lives (0.5 to 1.0 from impact: a criticality tag, the data held or the environment; and exposure: a live public site, or code behind one). Context scales rather than adds, so a minor finding stays minor on a production site. The tool's own rating is averaged in when there is one (GCR's 0-100 risk for code, its risk level for site scans), and a known-exploited finding is never below 80. An asset scores its worst finding plus a point for each further serious one (at most 10). The asset page shows **Why this score**, including the arithmetic. Host scoring is unchanged.
- **Exceptions and false positives reach the tool the finding came from.**
  - Exceptions have a kind: **Exception** (the risk is accepted until its end date) or **False positive** (not real; checked again on its end date). Covered findings become risk accepted or false positive.
  - The vulnerability and asset pages have a **False positive** button beside the exception button. Admin and cyber create either straight away; anyone else who can see the findings sends a request that cyber or an admin approves (the vulnerability page now lets them request too).
  - When an exception or false positive is approved in CTEM, each GitHub Code Review finding it covers gets the same in GCR: a code finding gets an exception request (approved there too when the token has GCR's approve scope; otherwise it waits for a GCR admin), and a site finding gets an exception or false-positive decision. Each finding records what was sent and shows it in Details; nothing is sent twice, failures are retried after the next sync, and a setting turns it off. A GCR sync never reopens a finding CTEM has accepted.
- **Scanner telemetry in CTEM, so nobody has to open the scanner's portal.**
  - Rapid7 AppSec findings now carry the root cause (URL, method, parameter), the original and attack values, the scanner's message and proof, CWE and OWASP references, the score and vector, the request it sent and the response it got (cookies, authorization headers and token-like values removed), and the attack's description and recommendation (fetched once per attack). The portal link stays as an optional button.
  - GitHub Code Review code findings carry GCR's own risk score with the impact and likelihood reasons, the AI validation (rating, confidence, summary, why, what to check, compensating controls), supply-chain signals, reachability with direct or transitive and runtime or dev, the description, branches, who committed it (name only), links to the file and commit, and what the repository holds.
  - GitHub Code Review site findings carry every affected URL, references, the engine, and GCR's risk with its reasoning.
  - A vulnerability's page has a **What the scanner found** panel for Code and Web app findings (the write-up, how to fix it, the proof and evidence), and each finding's **Details** view shows the same plus the request and response.
- **Findings by type: Infrastructure, Code and Web apps.**
  - Every finding and vulnerability has a type (`domain`): infrastructure (hosts, network devices, cloud), code (repositories: SAST, open-source packages, secrets, IaC) or web (DAST and web app scanning). Connectors set it as they write (GitHub Code Review splits by asset: a repository's findings are Code, a site's are Web); anything else takes its source's type, and an hourly job brings older rows in line.
  - The Vulnerability Dashboard and the Vulnerabilities list have four pressed-in tabs, Infrastructure (default), Code, Web apps and All, remembered per browser. The source list follows the tab. On the dashboard, All shows the three side by side and never adds them together; the list adds a Type column and the export a Type field.
  - Asset pages for repositories and sites show what matters for them (application, owners, live sites in front of a repository, the code behind a site, URL, environment, grade) instead of IP, OS and EDR, and their findings show kind, where (file and line, or package and version, or URL), the fix, reachability and a **Details** view with the branch, rule, weakness, advisory, fixed version, evidence and a link back to the tool. Secret values are never stored.
  - The Security Overview has the same four tabs: Infrastructure (grade, known-exploited and total cards for hosts, top risk devices, exposure by environment, identity tiles), Code (the same for repositories, how many sit behind a live site, top risk repositories with open findings, exposure by application) and Web apps (sites, internet facing, exposure by environment), and All side by side. Cards, Top risk and the known-exploited list follow the tab and keep it when clicked through.
  - Repositories and sites are not devices: the inventory is now **Assets** with Hosts (default), Repositories, Web apps and All tabs, each with its own title, search hint and columns (a repository's application, owner and whether a live site is in front of it; a site's environment, IP and whether it faces the internet). The device API, summary and export take `asset` (hosts, repositories, sites) and the summary `by` (environment or application) and reports `internet_exposed`.
  - A vulnerability's page says Affected repositories or Affected sites for Code and Web findings and lists where in each. Repositories and sites keep their full names instead of the shortened host name.
- **GitHub Code Review integration (SAST and DAST)**: reads the platform's token API (`reports` scope, plus `external` for DAST).
  - Repositories become **Code** assets (`code_repository`) with their code, dependency (CVE, KEV, EPSS, reachability), credential and misconfiguration findings, the AI review's fix, and approved exceptions as risk accepted.
  - External sites become **Web application** assets (`website`) with telemetry (IP, grade), owners and environment and the findings of their latest finished DAST scan.
  - Application, owners, environment and visibility arrive as tags in CTEM's neutral forms (`app:`, `exec_owner:`, `tech_owner:`, `app_owner:`, `env:`), so Admin > Tag mapping, dashboard filters and owner views pick them up. A **tag map** in the integration settings tags repositories and sites by name pattern (`acme/claims-portal* = app:Claims Portal, exec_owner:Jane Doe`), checked when saved.
  - Code behind a live site counts as internet exposed, and a device CTEM knows that answers on a live site's IP is marked internet exposed.
  - Findings GCR no longer reports are marked remediated after a complete read; nothing is written back to GCR. Only the configured https host is called, through the SSRF-safe client, with bounded paging.

### Changed
- GRC: the framework cards (CIS, HIPAA...) have a 2px white border, twice the panel default, so they stand out on the gray background.

### Fixed
- Integration cards managed by a shipper pushed the Truncate button off the card (the "Managed by a shipper" chip, Open Shippers and Truncate didn't fit on one line). The card's buttons wrap to a second line now.
- Software titles split by a bracketed server name or install id ("BeyondTrust Remote Support Jump Client 23.3.5 [remotesupport.acme.example] [673DECE6]") are one title now. The regroup also re-keys stored titles by their own name under the current rules (safe without the reported names, since the rules leave a name they produced alone), so titles that merge keep their installs and exceptions, and the strictest review decision stays (unauthorized over approved).
- CrowdStrike USB status could read "not blocked" for hosts whose USB storage is blocked: device control v1 calls a full block FULL_BLOCK (v2 calls it BLOCK_ALL), and only BLOCK_ALL was recognized. Both are now, as is allow-list only (WHITELIST); a policy that doesn't say what happens to USB storage is unknown rather than "not blocked". Firewall rule watch counts arrive as text and are read as such.
- CrowdStrike firewall and USB status stayed blank without a word in CTEM when Falcon refused its policy APIs (the reason was only in the shipper's own log). Shipper 1.1.3 sends it to the integration card as a warning, with Falcon's HTTP status and the API client scope to add (Firewall management: Read, Device control policies: Read).
- The first software regroup split titles instead of merging them: uploads group by the console's product family, but only the product name was stored, so the regroup re-derived titles from it and gave hundreds of built-in Windows components (Microsoft.AAD.BrokerPlugin, Windows.PrintDialog...) their own titles, several of them shown as third-party on nearly every Windows asset. Each install now keeps everything the source reported (vendor, product, family, type, CPE), and a regroup moves only installs that have it, so it gives exactly what an upload would; older rows are regrouped by their next upload. Windows' own app packages (names like `Microsoft.AAD.BrokerPlugin` or `MicrosoftWindows.Client.CBS`) count as system components. To clean up at once, the console was asked for software sooner: "Software every" is shortened for one run and puts itself back to its old value as soon as a run delivers software.
- Software names from real inventories: company suffixes such as "s.r.o." are dropped (JetBrains PyCharm), Hewlett-Packard and HP Inc. are one vendor (HP), a registry path left as the publisher no longer becomes the vendor, a vendor isn't put in front of a name that already says who makes it ("Reolink", not "Shenzhen Reolink Technology Reolink"; "LibreOffice"), and a server name an installer appends is dropped ("BeyondTrust Remote Support Jump Client"). Software already collected is regrouped automatically: the name rules carry a version, and the hourly maintenance job regroups what's stored once after it changes (never while a sync or shipper run is going), keeping review decisions and moving exceptions with their title. `python -m api.maintenance.renormalize_software` does it by hand.
- A console software pass now mirrors the console: when a run that reported software finishes, that source's installs it no longer reports (uninstalled, or now named differently) are removed at once instead of counting for another 30 days. A run that sent no software changes nothing.
- Software never arrived from the InsightVM console: shipper 1.1.0 asked the console for each software title's assets, a call the console API doesn't have, and its "not found" read as "no access", so the software step was skipped without a word. Shipper 1.1.2 reads each asset's software (`/api/3/assets/{id}/software`), groups it by product and version, sends it 200 assets at a time, and tells CTEM when software is skipped or the console returns none. A pass counts as done only when it sent software (one that sent none is retried 6 hours later, not a day), so the skip 1.1.0 recorded doesn't hold the first run back. "Software every (hours, 0 = off)" is now a setting on the console source (Shippers); the `software_hours` and `software: off` options were documented before but CTEM dropped them.
- Vuln Dashboard: someone who sees only some assets (an IT user, say) waited about 12 seconds on a blank, dimmed page the first time, with no sign anything was happening, while their view was built. The page now says it's loading (and, after a few seconds, why), keeps empty charts out of the way until the numbers arrive, gives up after two minutes with Try again, and shows a failure the same way. The views of anyone with scoped access who opened the dashboard in the last week are also rebuilt in the background every 15 minutes, so the first click is usually instant.
- Windows computers with WSL showed as "WSL 2.0" servers: the scanner fingerprints the Linux subsystem and its OS replaced the Windows one the EDR and directory reported. A scanner's WSL answer now keeps the host's own OS (or "Windows" when nothing else has reported), a new asset known only that way is a workstation, and Windows 10/11 and macOS are workstations whatever a feed assumed (Windows Server stays a server).
- CTEM control checks could go days without running ("not run yet"): the daily run was a 24-hour timer that started over whenever the scheduler restarted, as it does on every deploy, and checks added later waited for it. Every 15 minutes the scheduler now runs each check whose newest result is missing or a day old, one run at a time, so every check runs daily and a new one within 15 minutes.
- Fixes: the percentage divided by every open finding, so while most findings have no fix recorded yet (they arrive with each source's next full sync) a big fix read 0.05%. It is now % of fixable findings, the share of the open findings with a known fix, on the Vulnerability Dashboard and as a sortable column on the Fixes page, which also shows how many open findings have a known fix.
- IT users can open the Vulnerabilities list, the Vulnerability Dashboard and Fixes, with the numbers for the assets they have access to only (their data access rules, tags and assignments). They were refused before.
- The navigation shows only the pages a person can open, by the same rules that refuse the page itself, and a section heading hides when nothing under it is left. Someone without access to Cyber Threats no longer sees it (and its 404).
- People who see only some assets (data access rules, tags or assignments) see only vulnerabilities open on at least one of their assets, whatever "with affected" says; a vulnerability opened from a link says plainly when none of their assets have it, instead of an empty affected list.
- Rapid7 AppSec web applications were stored as servers, so they showed under Hosts and were scored like computers. New ones are web applications, and the existing ones were converted and rescored.
- Security Overview: switching tabs (Infrastructure, Code, Web apps) quickly could leave the page showing the previous tab until a browser refresh, because an earlier tab's slower answer landed after the new one. Only the latest answer for the cards, tables, KEV list and filter dropdowns is shown now, and a tab switch always reloads them.
- Vulnerabilities: on the Web apps tab, "With affected sites" starts unchecked (Infrastructure and Code keep "with affected devices/repositories" checked), and the label names the tab's assets. A link's own choice still wins.
- Tests: the stale AD widgets test counted every AD computer in the shared test database, so it failed once another test's computer aged past 21 days. It counts only its own now, and its file passes on its own.
- Vulnerability Dashboard: "Fixes that remove the most risk" moved under the graphs, shows 25 fixes, sorts by any column (click a header), and adds % of findings, each fix's share of the open findings in the view.
- An asset page's grade and its Why this score sat next to the name and wrapped awkwardly. They now sit together on the right of the header, with what drives the worst finding as a short list (and stack under the name on a phone). Public IP now sits right under IP address. A score set by one finding reads "its worst finding (of 12)".
- Vulnerability Dashboard: a device type picked on Infrastructure (say, server) stayed set on Code and Web apps, so they showed no data. The device type now follows the tab: Code shows code repository and Web apps shows website, locked, and Infrastructure keeps the host type you picked. With only one device type, the list just names it instead of offering All device types. The server also ignores a host type on those tabs, so older links work.
- Vulnerability Dashboard tabs could take 15 to 20 seconds, or seem not to load: every sync wiped the cached views, so the next visitor waited for a full rebuild, and a slow earlier click could replace a newer one. After a sync the views are now marked out of date instead: you get the last numbers at once while a fresh view rebuilds in the background (once, however many people look), and the three tabs' main views are rebuilt right after each sync. Only the latest tab click's answer is shown.
- Security: owners filled in from other assets of the same application could come from assets the viewer isn't allowed to open, showing tag-scoped users owner emails outside their scope. Owners are now read only from assets the viewer may open themselves.
- Creating many exceptions took minutes: each one rescored its device and recounted every vulnerability's affected devices (a pass over every finding) before answering. The form now sends them in one request (`POST /api/v1/exceptions/batch`, up to 200, each checked like a single one), and the rescoring, the count refresh and telling GitHub Code Review run once, in the background, so the form answers at once and you can leave the page. Approving, revoking and rule exceptions rescore in the background too.
- A sign-in lasted a fixed 15 minutes from login and never renewed, so people were signed out in the middle of work (a batch of exception requests failed with "Something went wrong"). A browser session now renews while it is used and ends only after 15 minutes idle, with a hard limit of 12 hours from sign-in (`SESSION_MAX_HOURS`). If a session does end, the exception form says so, saves nothing more, and links to sign in again.
- Creating an exception or marking a false positive gave little sign it was working. The form now grays out and can't be changed, the button spins and says Saving (or Saving 3 of 10 for several), and the other buttons wait until it's done.
- A site's page showed GCR's TLS and header grade as "Grade" next to CTEM's risk grade, so a D site could read as an A. It is now labeled Site configuration grade (TLS and headers, from GitHub Code Review).
- A sync that failed on a timeout or a dropped connection showed an empty reason. Failures now always say what happened (for example "GitHub Code Review didn't answer in time (/findings, page 23) after 3 tries"), and GitHub Code Review requests retry twice on a timeout, a dropped connection or a busy gateway (502/503/504), with a longer timeout for large pages, so one slow page no longer fails the whole sync.
- The exception write-back now finds GCR's reference for site findings stored before it was kept (from the site's latest scan), so those exceptions and false positives reach GCR too.
- Branding has a separate **Sign-in page logo** upload (with Remove); the sign-in page uses it, or the menu logo when none is set.
- The sign-in box is light gray with white fields, and the branding logo upload takes only PNG, JPEG, WebP or GIF images (checked by their bytes on the server, at most 512 KB) with clearer help; outside web addresses were never accepted, and the form no longer suggests them.
- A GitHub Code Review site finding marked as a false positive or an exception in GCR still showed as open in CTEM. GCR's decisions now apply: a false positive is a false positive, an exception is risk accepted until it ends, and a changed severity is the one that counts.
- A newly synced source could look empty on the Vulnerability Dashboard for up to 30 minutes, because filtered views were cached from before the sync. Every successful sync now clears the cached dashboard views once its rescoring finishes.
- The Security Overview's Executive owner, Technical owner and Application dropdowns listed a value twice when two tools tag it (for example `app:MuleSoft` and `r7:app:MuleSoft`, or a different case). Each value is now one entry that matches devices with any of those tags; choices in different dropdowns still all have to match. Tag filters on every page accept these grouped values, and the widget filter suggestions are de-duplicated the same way.
- The Vulnerability Dashboard's source list (and the source picker on dashboard widgets) offered every tool CTEM supports, such as Snyk, even when it wasn't set up. It now lists only sources with a configured integration, or with open findings left from one.
- Editing an integration asked for its credentials again even when only the schedule or a setting changed: a blank endpoint field counted as a new endpoint. Blank and missing now match (as do case and a trailing slash), a secret that was never saved isn't stored as a placeholder, and a real endpoint change still requires re-entering secrets.
- Integrations run by an on-prem shipper are managed on the Shippers tab only: their cards show "Managed by a shipper" with a link instead of Edit, Sync and Remove, and the integration API refuses to change or remove them while a shipper owns them (a leftover card can be removed once no shipper does).
- GitHub Code Review syncs failed on the first request (a duplicate HTTP client setting).

## [1.3.0] - 2026-11-21

### Added
- Dashboard data logic and AI follow-ups:
  - **Widget filters**: "only count devices where..." conditions on tags (is, is not, starts with), tag-mapping roles (for example Executive owner is Jane Doe; values compare as the dashboards show them), sources (reported or not reported by a tool), device type, OS family, criticality and risk grade, matched all (AND) or any (OR). Every device-based widget honors them; filtered widgets show a badge, and cards keep exact tag and source filters when they click through. Snapshot trends and non-device widgets (alerts, exceptions, GRC) aren't filterable.
  - **Conditions on any data source and value**: besides tags, a widget can filter on device values grouped by where they come from: Directory (AD OU, last AD logon, in AD), Vulnerability scanner (last seen, risk score, open and KEV findings, internet exposed), EDR (last seen, sensor working, contained, hidden, product, host firewall, USB blocking), Device (hostname, FQDN, OS, OS version, first seen) and Cloud. Text values take contains, starts or ends with and their negatives, equals and empty; numbers take over and under; dates take older than or within N days, or never. Columns and operators are allow-listed and values are bound.
  - **Filters you can see and change in edit mode**: a widget's conditions show as chips under its title, each with an x to remove it; click a chip or "+ Filter" to refine them. View mode shows the data without the filter controls.
  - **Dashboard-wide filters**: in edit mode a filter bar under the title applies conditions to every widget that counts devices, on top of each widget's own, saved with the dashboard (draft and publish like everything else). The data, CSV export and Explain use them, and Edit with AI sets dashboard filters for whole-dashboard requests ("leave out OU=Disabled_Computers").
  - **AD OU filter** ("leave out OU=Disabled_Computers", any depth, any case). The DN stays encrypted: each device keeps keyed hashes of its OU names (`ad_ou_keys`), filled on directory sync and backfilled hourly.
  - **The AI says when it changed nothing**: an AI edit that leaves the dashboard as it was now comes back as "The AI couldn't make that change: ..." instead of looking like it worked, and the AI is told which widgets can't be filtered.
  - **"Only devices I have access to"**: a filter that applies the viewer's tag grants and assigned devices even for roles that see everything, resolved per person on shared dashboards. Widgets already show each viewer only the devices they may see; per-user tag grants will plug into the same place.
  - **CSV export** on every table and chart widget, built on the server for the person exporting (their access and the widget's filters), formula-safe.
  - **Keep refining with the AI**: in edit mode an "Ask the AI" box applies one change after another to what's on screen (unsaved work included) and remembers what was already asked, so follow-ups like "now make the 44-day card red" build on it. A dashboard the AI drafted carries its first request over.
  - **The AI asks when unsure**: when a request is unclear in a way that changes the result (which threshold, which tool, whose devices), the AI asks one short question with suggested answers instead of guessing. The answer goes back with the request, and it won't ask about the same point again. Works for new dashboards, single widgets and Edit with AI.
- Dashboard builder, easy enough to use without the AI:
  - **Widget library to drag from**: in edit mode a side panel lists about 50 stock widgets grouped by topic (risk overview, remediation, environment, asset inventory, coverage and tagging, vulnerability trends, operations) plus every catalog metric. Drag one onto the grid or click it to add it; move, resize (corner or edges) and duplicate widgets in place.
  - **Switch chart types on the widget**: each widget shows its chart types as one-click icons, color dots and a transparency setting while editing.
  - **New chart types**: gauge, stacked bars, columns, pie, scatter and bubble, and bars with a line on a second axis (for example open findings with the risk score). Number cards show the change from a month ago (green when it's good news) and a sparkline. Charts show a one-line takeaway such as "12.4% decrease in open findings over the last month".
  - **Transparency** per widget (solid down to 25%) and soft gradient fills on areas.
  - **Themes**: Default, Ocean glass, Sunset, Forest, Violet glass, Slate outline and Neon glass. A theme changes the non-severity colors and the card style (solid, see-through glass, or outline); severity colors never change meaning. Everything is drawn from the site's color tokens and redraws when you switch between light and dark.
  - **Starter dashboards**: Risk overview, Remediation progress, Environment trends, Asset coverage, Asset inventory and Vulnerability trends, in the New dashboard dialog.
  - **Draft, publish and share**: new dashboards are private drafts. Once published, edits save as a draft that only the owner and admins see, while everyone else keeps the published version until the owner publishes again. You can also discard the draft or unpublish. Share sets the name, who can see it and gives a link to copy.
  - **Responsive**: the grid drops to 6 columns on tablets and 1 on phones, and charts resize with their widget.
- Risk and asset widgets (vendor generic):
  - **Risk**: average risk score (gauge, with a month-ago comparison), vulnerabilities vs risk score over time (optionally cloud vs on-prem), new and remediated vs risk score, remediated share, mean time to remediate (with the change from the period before), mean time to remediate cloud vs on-prem, accepted risk and its trend, assets over time by their worst severity, top vulnerabilities split cloud vs on-prem, and a CVSS-by-EPSS bubble map sized by affected devices.
  - **Assets**: counts by type and OS family, optionally only those without EDR or a vulnerability scanner; operating system families; newly seen assets; obsolete or unsupported software (gauge); assets with critical vulnerabilities; certificate problems from scanner findings; assets over time cloud vs on-prem; EDR and scanner coverage over time; tag coverage (criticality, any owner, application, location...) using Admin > Tag mapping; and a device risk map.
  - **Trend history**: open, new and fixed counts are rebuilt from finding dates, so they have history from day one. The risk score, severity mix, accepted risk and coverage come from a daily fleet snapshot (hourly job, heavy counts once a day) and fill in from now on. Snapshot trends are shown to people who can see every device.
  - Asset cards click through to the same devices: the device list, summary and export take `os_family`, `missing` (edr, scanner, either), `active_days`, `new_days` and `compute`, shown as removable chips.
- Dashboards, built to what people ask for:
  - **Directory widgets**: stale AD computer objects and stale AD user accounts at any threshold (1 to 3650 days without a logon), the stalest computers as a list (last logon, OU), and stale objects over time at 21, 30 and 90 days. The stale-computer card opens the device list filtered to exactly those objects (`/devices?ad_stale_days=N`, shown as a removable chip; the device API, summary and export take `ad_stale_days`).
  - **Trends for counts with no history of their own**: an hourly job records today's stale counts per threshold (`metric_snapshots`), so the trend fills in from now on rather than being guessed from last-logon dates.
  - **Per-widget style**: a color (blue, green, red, orange, yellow, purple, teal, gray) and, for single numbers, amber and red thresholds with "higher is worse". Set in the widget editor, cleaned on the server like every widget field.
  - **Edit with AI**: describe a change ("make the stale trend blue", "add a 14-day card", "turn the donut into bars"); the AI's version opens in edit mode with a note of what changed, and nothing is saved until Save. Owners and admins only.
  - **AI drafting composes instead of refusing**: it sees every widget's options and the style choices, uses a metric several times with different options (for example three cards for 90, 30 and 21 days), builds the closest match with a note on anything it assumed, and refuses only when nothing in the catalog is close.
- **Cloud Inventory** (Cloud in the menu; admin and cyber): every AWS, Azure and OCI instance with what makes it breachable. Cards that filter: cloud instances by provider, **Breachable now** (reachable from the internet with a KEV finding or grade F), internet exposed, not scanned, no EDR, and cloud only (in no other tool). Each row: the instance and its CTEM device, provider, account and region, public IPs, reachability (ports open to the internet, rules limited to specific sources), the attached firewalls, scanner and EDR coverage, open and KEV findings, grade and owner (from Tag mapping). Filters by provider, account, region and condition, search by name, hostname, IP or resource ID, sortable, CSV export. API under `/api/v1/cloud`.
- Cloud tags: AWS instance tags, Azure VM tags and OCI freeform and defined tags become device tags (`aws:ITOwner:Jane Doe`, `azure:Environment:Prod`, `oci:Ops.Owner:...`), so Tag mapping can read them (its suggestions pick up owner, application, environment and cost-center keys). Each provider's tags are kept in step with the cloud on every sync; AWS's reserved `aws:*` keys are skipped.
- Device detail, visibility for real exposure: **Public IP** lists every public address observed for the device and where it was seen (the cloud integrations today); **Host firewall** (renamed from "Firewall (EDR policy)", also in the device list and CSV) shows Active or Off with the EDR policy it comes from; **Cloud firewall** shows whether the cloud lets the internet in and on which ports, and names the attached firewalls (AWS security groups and network ACLs, Azure NSGs on the interface and subnet, OCI security lists and NSGs). **View effective rules** opens a dialog (it closes only from its own button) with, per cloud record, the attached firewalls, every effective inbound rule (port, who can reach it, exact sources, the rule that allows it), the implicit deny for everything else, and how that cloud's rules were combined. Cloud syncs now record the attached firewalls.
- **Admin > Utilization** (admins only): CPU, memory and disk gauges for this server, refreshed every 5 seconds; a storage breakdown (the disk, every database on the PostgreSQL server, CTEM's biggest tables with data and index sizes, the write-ahead log, Redis); and history charts from an hour to a year. A banner warns at 80% disk (red at 90%) and estimates how many days until the disk fills from the past week's trend, since a full disk stops PostgreSQL from accepting writes. A beat job records a row a minute (kept 2 days) rolled into hours (kept 400 days). Numbers come from /proc, the filesystem and PostgreSQL's own size functions; no Docker socket is used.
- **Cloud exposure: AWS, Azure and Oracle Cloud (OCI) integrations** (read-only). Each reads every instance's private and public IPs and what its cloud firewalls let in: AWS security groups and network ACLs, Azure NIC and subnet network security groups (evaluated by priority; both must allow), OCI security lists and NSGs. Every open port gets a reach: *internet* (a public IP and a rule open to any address), *any address but no public IP*, or *listed sources only* (CIDRs, other security groups, prefix lists). Instances match their CTEM device by private IP (by name when an IP repeats across networks), or become new cloud-instance devices; the device's *Internet exposed* now comes from these facts, and terminated instances are forgotten. Scoring reads the ports per finding: a finding on a port open to the internet isn't discounted, one reachable only from listed sources (a bastion, an admin IP) is ×0.6, and one no rule allows is ×0.4, each with its reason on the **Reach** chip. Device detail has a **Cloud exposure** panel (public IPs, open ports, who can reach them, the rule). Credentials: AWS access key (plus an optional role to assume for other accounts; EC2 Describe calls only), Azure app registration with Reader, OCI API signing key with read access. Only the providers' own endpoints are called, from allow-listed region and cloud names; secrets are stored encrypted. `boto3` is now a direct dependency (it was already installed through the Bedrock SDK).
- **Rule exceptions** (admin only): on the Exceptions page, **+ Rule exception** creates an exception for every device and vulnerability a rule describes (`open-ctem/exception-rule@1`), for example "device names starting with CAN with an OS starting with Cisco IOS" for legacy gear reachable only through a bastion. Devices use the curated-rule filters (hostname pattern, OS starts with or contains, device type, tags, sources, criticality...); vulnerabilities are optional (CVE IDs, title words, CVSS range, KEV or not, source), and leaving them out covers every vulnerability on those devices. Describe it in plain words and the AI drafts the rule (it never writes the reason or controls), or edit it; **Check** previews the devices, open findings and any KEV findings it covers before **Create** unlocks. It stays dynamic: each rescore covers new matching findings and releases findings on devices that stop matching. Same rules as every exception: a reason, compensating controls (required here) and an end date at most a year out. It can cover up to 100,000 devices; above 50 hosts (or with any KEV finding) the preview warns how many hosts it will exclude, and creating asks you to confirm that number. Revoking releases everything. API under `/api/v1/exceptions/rule` (`/preview`, `/draft`, create).
- **Admin > Tag mapping**: say what your tags mean. Built-in roles (Executive owner, Technical owner, Application owner, Application, Environment, Location, Business unit) and your own each take prefixes ("starts with") or exact tags, case-insensitive; when several match a tag the longest wins, and the value shown is the tag without the prefix (optionally title-cased). A live preview shows how many devices and which values a role matches, and **Suggested from your tags** proposes prefixes found in your real tags (for example a scanner's `owner:E-O:` or a cloud `itowner:` tag) to add in one click. The dashboard's tag filters (one per role marked as a filter), the tag-focus chips, and the CMDB Owner, Environment and Location read the mapping; the code ships with neutral defaults only (`exec_owner:`, `tech_owner:`, `app_owner:`, `app:`, `env:`, `location:`, `bu:`). Admin only, versioned and audited (`tag_role.*`); your tags are never changed. API under `/api/v1/tag-roles`.
- GRC > CTEM Control Checks, four inventory-hygiene checks, each with a remediation list that says what to fix and where. A record counts as stale after 21 days (adjustable):
  - **Stale records in security tools** (`ctem_stale_tool_records`): devices still listed in a vulnerability scanner, EDR or directory that nothing (scan, EDR heartbeat or directory logon) has seen in 21 days, with counts per category and, per device, which tools still hold it (R7, QL, CS, S1, AD...) and each category's last date, so someone retires them there.
  - **Stale directory computers in no other tool** (`ctem_orphan_ad_computers`): directory (AD) computer objects with no logon (`lastLogonTimestamp`) in 21 days that no scanner or EDR has ever reported, with their DN, to disable or delete.
  - **On the network, EDR silent** (`ctem_edr_silent_on_network`): workstations and servers the scanner saw in the last 7 days whose EDR agent hasn't checked in for 21 days (on the network but probably not getting EDR policy), including hosts hidden in the EDR console. Devices with no EDR at all stay under EDR coverage.
  - **Active, not scanned** (`ctem_scan_gap`): workstations and servers with an EDR heartbeat or directory logon in the last 7 days that the vulnerability scanner hasn't seen in 21 days, or ever (a scanner, agent or credential failure, or a coverage gap).
  All four are written per tool category, so any supported scanner (Rapid7, Qualys, Tanium, Defender), EDR (CrowdStrike, SentinelOne, Defender, Cortex XDR, Tanium) or directory counts. They are device-scoped (curated rules apply), show on the GRC page and are available to FairTPRM monitors. AD's logon time replicates with up to about 14 days of lag, so keep AD-based windows at 14 days or more.
- Device inventory and device detail: **Last seen** is the freshest sign of life from any tool (Rapid7 scan, CrowdStrike heartbeat or AD logon), shown as days ago with the tool that saw it; the hover lists each tool's date, and sorting uses the same value. The API adds `last_seen_by`, `seen_by` and `scan_last_seen` (the scanner's own date).
- Tag focus: an owner, application or environment filter picked on the dashboard (or a `/devices?tag=...` link) follows you in that browser tab: the Devices list and the sidebar link keep it, device detail shows it with a back link to the filtered list, the Vulnerabilities list and a vulnerability's affected devices, count and CSV export include only those devices, and the dashboard restores it. Each page shows the focus as chips; removing a chip clears it everywhere. `GET /api/v1/vulns`, `/vulns/{id}`, `/vulns/{id}/findings` and their exports take `tag` (repeatable, at most 10), on top of the viewer's own device scope.
- Reachability, first step: each Rapid7 finding records where it was found: on a listening network service (with its ports, for example `443/tcp 8443/tcp`) or by a local check with no listening service tied to it. With the CVSS attack vector (now read from CVSS v2 when v3 is missing), this sets one reachability factor per finding: physical access ×0.3, local access ×0.5, adjacent network ×0.8, local check ×0.75; listening services and NodeZero-confirmed findings are not discounted. Device and vulnerability finding lists have a **Reach** column whose hover text is the reason. Device and finding scores change on the next rescore; filled in by the next full InsightVM Cloud sync.
- Device detail: more than 5 tags show the first 5 and a "+N more" toggle, which reads "Show fewer" while open.
- Shipper 1.0.9: `open-ctem-collector set-url https://new-host` points a shipper at CTEM's new address when the hostname changes, with no re-enrollment and nothing re-entered. It switches only when the new address answers as open-ctem over verified HTTPS, accepts the shipper's own token and returns its own profile (a different CTEM install is refused); the box key, approved destinations and sealed passwords stay as they are. Every shipper command, its log and the installer now print the agent version first, and `--version` prints it.
- **Dashboards**: build your own from a catalog of 26 widgets across vulnerabilities, devices and EDR, exceptions, GRC and Cyber Threats, on a drag-and-resize grid. Widgets are computed per viewer (scoped users see only their devices; threat and GRC widgets follow page access). Share privately, with roles or with everyone; only the owner and admins edit, others view, star or copy; admins see all dashboards. Favorites (star) appear in the menu. AI help when enabled: describe a widget, describe a dashboard, or explain one (numbers only are sent). GridStack.js 14.1.1 vendored and served locally.
- Vulnerability dashboard (*Vuln Dashboard*): headline tiles, open findings over time by severity with KEV, new vs fixed per day, aging against SLA, mean time to remediate, open findings by device type, and top vulnerabilities and devices, filterable by range, source and device type. Trends are rebuilt from finding dates (history from day one); the unfiltered view is rebuilt every 15 minutes. Charts use Apache ECharts 6.1.0, vendored and served locally.
- Vulnerabilities list: admin and cyber can tick vulnerabilities (with select-all; picks survive paging and searches) and create exceptions for them in one go, for every device or for a tag. Exceptions page: a Revoke button on each active exception, and select-all with Revoke selected on the Active tab; one required note covers them all.
- Device findings and a vulnerability's affected devices: a select-all box in the header of the selection column picks every row on the page (it shows partly checked when only some are); picks carry across pages and searches, and the exception button shows the running count.
- Vulnerabilities: **Proof** on affected devices and device findings shows the scanner's evidence (what and where, port, fix), fetched live from Rapid7 for that finding, in a dialog that only closes from its own buttons.
- **Exceptions**: a new page and workflow. Admin and cyber create exceptions (in effect at once) and approve or reject IT users' requests; scopes are one finding, chosen devices, all devices, or a tag. A reason and an end date (at most a year) are required. Active exceptions mark their findings risk accepted, so they drop out of risk, SLA and the GRC checks, and new matching findings are covered after each sync; expiry and revoke restore them. Requesters see their approved and rejected requests. The old GRC "Risk Exceptions" panel (which allowed permanent exceptions with no effect) now shows the new exceptions.
- Curated rules: an `os_starts_with` filter (case-insensitive start of the OS name, for example "VMware ESXi"). Draft with AI is friendlier: when the fields can express a request closely, it builds that rule and adds a short note saying what it assumed, instead of refusing, and its messages suggest a way to phrase a request that works.
- CrowdStrike: hidden hosts are pulled too (shipper 1.0.7 and the direct connector, `/devices/queries/devices-hidden/v1`, same *Hosts: Read* scope). They show as having CrowdStrike with their containment state, a *Hidden* chip, and a "Hidden in EDR" inventory filter. A hidden record for a name a different, live Falcon host holds (the old copy from a reimage) doesn't overwrite it. *EDR last seen* now comes from Falcon's `last_seen` instead of the pull time. The direct connector now pages through every host instead of the first 500.
- AI: Claude on Amazon Bedrock as an AI provider, through the official Anthropic SDK's Bedrock client. Pick a region, a model and a sign-in (IAM access key, Bedrock API key, or the server's AWS credentials); the endpoint comes from the region alone. Hunt, curated rule drafts and threat analysis all use it, with the same rate limit, monthly budget and metering. Threat analysis now goes through the shared AI connector instead of calling Anthropic directly, and its failures are no longer cached for a day.

### Changed
- EDR-contained devices count nothing, like Not In Scope ones: a host the EDR has network-isolated (Falcon *contained* or *lift containment pending*) can't be reached, so its open and KEV findings are 0, it is left out of vulnerability affected counts, the Vulnerabilities list, the Vuln Dashboard and dashboard widgets, the KEV, SLA and internet-facing GRC checks, and attack paths. Its findings stay stored and shown (dimmed, as info) and count again as soon as containment is lifted. Risk was already 0 while contained.
- Tags are shown in uppercase everywhere in the GUI (device list and detail chips, dashboard filters, CMDB owner, environment and location, exception tag picker and "Tag:" scope), whatever their case in the database, so Rapid7's mixed-case tags read uniformly. Stored names and filters are unchanged. The exception tag picker lists every tag on a device instead of the first 500 alphabetically.

### Fixed
- Stale AD computer widgets counted computers a scanner or EDR still reports. An AD object with an old logon is now left out when any vulnerability scanner or EDR has reported the machine in the last 21 days (configurable per widget, or off); the list shows the last scanner or EDR contact, the card's link and the device list (`ad_tools_quiet_days`) apply the same rule, and the trend has a matching daily snapshot.
- Startup migration: a new column whose default is set in Python (`default=list`) was added as `DEFAULT <function list ...>`, which PostgreSQL refused, so the column was skipped (this broke the cloud sync once cloud firewalls were added). Python-side defaults no longer go into the SQL.
- OCI integration: a passphrase given for an unencrypted private key is ignored instead of failing the sync, and a private key that doesn't match the fingerprint is refused on save and on sync with the key's real fingerprint, instead of an unexplained 401 from Oracle.
- UI review fixes (every page checked in light, dark and phone width):
  - Attack paths: the pivot-points panel failed with a server error on every load (it read a device field that doesn't exist).
  - Hidden elements could still show when their class set a display style (for example an empty badge next to Exceptions in the menu); `hidden` now always hides.
  - Discovered Users: AD groups showed as full distinguished names (CN=...,OU=...,DC=...), which made the page scroll sideways; they now show the group name, with the full list on hover. The Privileged accounts count compared full DNs against group names and so missed members; it now matches either.
  - Dashboard: Exposure by environment now uses the Environment role from Tag mapping instead of only `env:` tags (everything showed as Unknown); filters share one width; the summary cards fit one row.
  - Phones: two- and three-column sections (dashboard, GRC, attack paths, CMDB, profile) fold to one column, and tables scroll inside their panel instead of pushing the page sideways.
  - Device detail: the grade and score sit next to the device name; long tags show on one line with an ellipsis. CVE IDs and chips no longer wrap across lines.
  - Dashboard: the known-exploited table (renamed from "Active Exploits & Attack Chains", which showed no chains) lists each CVE once, using the scanner check on the most devices with a note when several checks find it, adds the title, and drops the In Chain and Score columns that were always empty.
  - GRC: long lists (risk register, controls, evidence, exceptions, suppliers) show their first rows with a "Show all" button, so the page is no longer ten screens tall. Any table body can opt in with `data-collapse`.
- Layout: text placed straight in a panel (without the padded body wrapper) touched the panel's left edge in many places (for example the Utilization storage lists, Tag mapping, curated rules, Hunt results). Panels now inset such content like their body (20px), and tables in full-width panels line their first and last columns up with the panel title. Explicit padding still wins.
- Dashboard: the KEV Exposed card was green even with devices exposed, which read as "OK". It's now red whenever any device has a known-exploited finding, and green only at zero.
- Dashboard: with an owner, application or environment filter set, clicking a card opened the Devices list without that filter (for example every Medium-risk device instead of the few the card showed). The Devices list now takes `tag` from the link, shows each as a removable chip, and keeps it in paging, sorting and the CSV export.
- Attack paths: the "KEV reachable" count counted every reachable finding, KEV or not.
- Rapid7 owner, application and environment tags were missing from most devices. The InsightVM console feed (through the shipper) replaced each device's Rapid7 tags and criticality every 15 minutes with what the console's tag API returned, which leaves out most of what the Cloud API returns, so it wiped what the Cloud feed brought in. With an enabled InsightVM Cloud integration, the console feed now leaves tags and criticality to it.
- Dashboard: the Executive Owner, Technical Owner, Application and Environment filters were always empty. They looked for `exec_owner:`, `tech_owner:`, `app:` and `env:` tags; they now also list Rapid7's `owner:E-O:`, `owner:T-O:`, `r7:app:` and `location:ENV:` tags, only ones on at least one device. A new Application Owner filter lists `owner:A-O:` (and `app_owner:`) tags. The tag list (`GET /api/v1/tags`) takes `prefix` (repeatable) and `in_use`, and `limit` is capped at 2000.
- Integration syncs that clear their session between pages (InsightVM Cloud) never recorded how they ended: jobs stayed "running" and the integration's last sync time froze. The outcome is now written by id.
- Vuln Dashboard: read-only (and other scoped) users saw fleet-wide numbers. They now see numbers for the devices they can access, cached per person, and no fleet-wide exception counts.
- GRC: the top of the page showed FairTPRM's requirement tracker at 0% for every framework. It now shows the latest assessment's results by framework, and the tracker only when a framework has progress.
- CrowdStrike shipper (1.0.8): every pull since 1.0.4 failed with a bare `HTTP 400` before any host was sent, because Falcon refused an optional extra call (login history) and that error stopped the whole run. Login history, the firewall and USB policy lookups, and hidden hosts are now extras: a refused call turns only that feature off, says why in the shipper's log, and the pull goes on (login history also falls back from v2 to v1). Shipper errors now include the API's own one-line reason, so the next failure shows what Falcon objected to.
- Database: new enum values (such as a new integration vendor) were never added on Postgres at boot, because `ALTER TYPE ... ADD VALUE` was sent with a bind parameter, which Postgres rejects; the failure was logged only at debug level. Values are now checked against a strict identifier pattern and added, and a failure is logged as an error.

## [1.2.0] - 2026-11-20

### Security
- SSO ID tokens are now verified against the provider's signing keys (asymmetric algorithms only) with issuer, audience, authorized party, expiry and nonce checks; every endpoint in the discovery document must be https on the issuer's host. SSO sign-ins never attach to an existing local or directory account with the same name
- Device visibility for tag-scoped users came from `owner_user_id`; with owners now detected from sign-ins, anyone who logged into a machine would have gained access to it. Access now comes only from tags or a person's assignment
- Collector API: hashed, IP-pinned push tokens scoped to one profile's integrations; single-use, atomically claimed enrollment codes; rate-limited enrollment and sign-in; payloads parsed only after auth, with nothing echoed back or logged
- Directory pushes (and direct LDAP syncs) no longer overwrite local break-glass accounts
- Hunt never tries live SPL against a shipper-fed Splunk

### Added
- Cyber Threats: CrowdStrike alerts carry their full detail, so the Falcon console isn't needed. The alert page adds a "What happened" summary, what Falcon did (killed, quarantined, blocked, contained), a timeline (process starts, files, network connections, DNS lookups, the detection, other alerts on the host, the last status change), the process tree with command lines, users and hashes, indicators and quarantined files, network and DNS tables, other alerts on the host, and CTEM's view of the device. Needs shipper 1.0.6 (one parser, `collector_cs_alert.py`, shared with CTEM); the detail is encrypted at rest and kept out of hunting and AI prompts. The direct CrowdStrike connector moved from the retired Detects API to the Alerts API (scope *Alerts: Read*).
- Devices: admin and cyber can mark a device Not in scope with a justification and a last day (at most a year ahead). Until it ends, the device's vulnerabilities don't count: risk 0, no open findings, left out of vulnerability affected counts and the KEV, SLA and internet-facing GRC checks; the findings stay visible, dimmed. It ends on its own (audited as `device.scope_expired`), and the inventory has a "Not in scope" status filter and chip.
- Curated rules and custom checks: `inventory_status` (in_use, shipped, lost, stolen, returned) and `seen_within_days` filters, so a check can flag devices marked shipped, lost, stolen or returned that were online in the last day. `not_seen_days` and `seen_within_days` count any sign of life: a scan, an EDR heartbeat or an AD logon.
- Curated rules: `exclude` can be a list of blocks, so a combination can be left out (a device meeting every condition of one block). New filters `sources_only` (reported by those sources and no other) and `not_seen_days` (no source has seen it for N days), for example to stop old Rapid7 scan records that are waiting for the 45-day cleanup from counting against EDR coverage.
- Curated rules can create a control check: a new `open-ctem/custom-check@1` document ("+ New check" in Admin > Curated Rules, or ask the AI to "create a check ...") defines a device population, a condition, and a count or percent with thresholds. It becomes `ctem_custom_<id>` on the GRC page (marked custom, with its remediation list) and in the check catalog FairTPRM monitors use. New filters for rules and checks: `ad_joined`, `ad_stale_days` and `sources_only` (for example, computers only AD knows about).
- Curated rules: a new `edr_contained` filter, so "not contained by CrowdStrike" can be written (it used to be misread as "not reported by CrowdStrike"). Source names are accepted in any case and by common names (`CrowdStrike`, `InsightVM`, `Defender`), and the AI is told the difference between a source and containment.
- GRC > CTEM Control Checks: click a check to open its remediation list (for EDR coverage, the active devices without healthy EDR; for KEV and SLA, the overdue findings), with search, sorting, the site's paging, links to each device and the signed CSV; the list is cached for two minutes so paging a large one stays fast. Viewing it needs `grc:read`, like the report download, and is audited.
- Device Inventory: the "Any status" menu has a Contained option that lists devices the EDR has network-isolated.
- Curated rules: an `exclude` block now leaves out a device that matches any one of its conditions (it used to need all of them), so "network devices or printers" works as written. AI drafting failures now say why (out of credit, bad key, unknown model, rate limited) and the AI is told that printers and firewalls are often typed unknown. Saving, enabling, disabling or deleting a rule re-runs its check at once, so the GRC page and FairTPRM show the new result without waiting for the daily run.
- Curated rules (Admin > Curated Rules): JSON rules in the `open-ctem/curated-rule@1` standard that scope which devices a control check counts (device type, OS text, hostname pattern, tags, sources, criticality, internet-facing; include and exclude) and move its thresholds inside the check's own bounds. With AI enabled, type the rule in plain English and AI drafts the JSON; every draft is validated and previewed (result now vs with the rule, devices kept and left out) before saving. Rules are allow-listed filters, never code or SQL, and never change stored data. Each result and each FairTPRM evidence record lists the rules that shaped it; a rule that stops validating turns its check into an error. Admin only, versioned and audited. API under `/api/v1/rules` with the schema at `/api/v1/rules/schema`
- Shadow SaaS and Shadow AI checks (v2) accept FairTPRM's Shadow SaaS inventory as well as Grip, through FairTPRM's new `GET /api/v2/shadow-saas/apps`; an app seen by both counts once, Grip AI agents still count, and FairTPRM only counts as a source once its data actually arrives
- Internet-facing critical exposure (v2) counts Rapid7 AppSec web apps: an app is internet-facing when a scanned URL points at a public host, not a private IP, single-label name, internal suffix or a domain in the integration's new **Internal domains** setting
- Risk register edits go to FairTPRM: admins and the `grc` role can change a risk's status, review date and treatment plan from the GRC page, on any risk, including ones people created in FairTPRM. CTEM sends who made the change; FairTPRM keeps the before and after values. Other fields stay FairTPRM-only. Refusals (read-only token, older FairTPRM, missing risk) are explained on the page and change nothing. API: `PUT /api/v1/grc/risks/{id}/review`. The mirrored risk now keeps its treatment plan, encrypted at rest
- GRC page shows FairTPRM assessment results: the latest completed assessment's FairScore, compliance, progress, per-domain scores against maturity targets and per-framework compliance, a list of every assessment (each opens to a searchable gap list) and audits with their findings. Gaps and findings are encrypted at rest; assessor notes, remediation text and report PDFs are never pulled. API: `GET /api/v1/grc/assessments`, `/grc/assessments/{id}`, `/grc/audits`. Needs FairTPRM's new `GET /api/v2/grc/assessments`; an older FairTPRM's 404 there doesn't fail the sync
- Cyber Threats rebuilt on the standard table: search (alert, host, MITRE ID, tactic), severity / status / source filters, sortable columns with the worst severity first, the site's paging and rows-per-page, and shareable URLs. Sources show as short codes (CS, R7, SPL, S1, MDE, XDR...). Each alert opens its own page with device, source, detected time, status, MITRE tactic and technique (linked to attack.mitre.org), description and an **Open in Falcon** link; the device links to its CTEM device page. `GET /api/v1/threat/alerts` gains `q`, `status`, `sort`, `order` and `offset` with a real total, and `GET /api/v1/threat/alerts/detail?id=` returns one alert
- CrowdStrike shipper 1.0.5 sends each alert's title, detection time, status, MITRE tactic and technique IDs, Falcon device ID and console link, and pulls every alert from the last 30 days in any status (it used to pull only new ones), so closed and in-progress alerts update. Alerts stored before this show "new" and their first-seen time (marked *) until the next pull
- Single sign-on setup wizard (**Settings > Single sign-on**, admin): pick Okta, Auth0, Ping Identity (PingOne) or Microsoft 365 (Entra ID) and get current step-by-step setup instructions with CTEM's redirect URI filled in; enter the provider's details, client ID and secret (encrypted at rest, never shown again), test the provider's live discovery document, issuer, signing keys and PKCE support, and choose SSO-and-local or SSO-only sign-in. `OIDC_*` and `AUTH_MODE` environment variables still win as the break-glass
- New `no_access` role: people signing in through SSO for the first time get the wizard's default role (No Access unless changed). Anyone whose only role is No Access sees a custom message set in the wizard and gets no session; admins pin real roles in Admin > Users, and sign-in never changes them
- Links survive sign-in: opening a CTEM page (for example from an email) while signed out returns you to it after password, MFA or SSO sign-in. Only same-site paths are accepted
- FairTPRM GRC in CTEM: the FairTPRM sync now mirrors frameworks with compliance, internal controls, the risk register, evidence status, monitors and the GRC dashboard (read-only; `pull_grc` toggle, default on). The GRC page shows real per-framework compliance, controls, evidence that's expired or expiring in 30 days, and the risk register with **risk drift**: risks treated as mitigated whose controls are ineffective, whose CTEM checks fail, that have no controls, or whose review is overdue. REST: `GET /api/v1/grc/frameworks`, `/controls`, `/risks?drift_only=`, `/evidence-status`, `/overview`
- CTEM as an evidence source for FairTPRM continuous monitors: 16 control checks (EDR coverage, host hardening, asset inventory, stale AD computers, KEV deadlines, remediation SLA, internet-facing criticals, attack paths, risk exceptions, dormant accounts, password expiry, privileged access, ITDR alerts, shadow AI, shadow SaaS, monitoring health). Each returns pass/warning/fail/error with counts only, and **never passes on stale or missing source data**. REST: `GET /api/v1/grc/checks`, `/checks/{type}` (bounded threshold overrides), `/checks/{type}/report?format=csv|json` (detail rows, Ed25519-signed, formula-safe CSV, audited), `/checks/{type}/history?from=&to=` (daily roll-up up to 400 days), `/evidence-key`
- Every check runs daily and results are kept 400 days, so audit-period evidence has no gaps
- Admins issue FairTPRM's token from the GRC page (**FairTPRM access**): a password-less `svc-fairtprm-grc` service account with the new read-only `grc_integration` role, IP-bound (whole-internet ranges refused), rate-limited, one active token at a time. REST: `POST/DELETE /api/v1/grc/fairtprm-token`
- Device assignment and status, kept in a new `device_assignments` table that syncs never write: assign a device to the person who should use it (or confirm the detected user in one click), and mark it **Shipped** (UPS, FedEx, USPS or DHL plus tracking number, linked to the carrier), **Lost**, **Stolen** or **Returned**. The inventory shows a check mark for the assigned user, flags when someone else signed in last, shows status chips and filters by status; the device page has the editors; the CSV export gains Assigned to and Status; every change is audited. REST: `PUT/DELETE /api/v1/devices/{id}/assignment`, `PUT /api/v1/devices/{id}/status`, `GET /api/v1/devices/assignable-users`, `?status=` on device lists
- New `inventory` role (and `inventory:write` permission, also held by admin): sees every device but no findings, and is the only role besides admin that can change assignment or status
- Devices link to the directory user CrowdStrike saw signing in last (`DOMAIN\user`, `user@domain`, and admin-alias prefixes in `ACCOUNT_ALIAS_PREFIXES`, such as `localadm_`). Discovered Users shows assigned and detected device counts, and user risk now counts assigned devices first, then detected ones nobody assigned. `backfill_sources` links existing devices
- REST API docs at `/api/docs` for signed-in admins and cyber analysts (Swagger UI pinned on cdnjs with Subresource Integrity); still hidden from anonymous visitors
- Inventory search matches people by partial username, whether the device is assigned to them or they were seen signing in, and finds admin-alias sign-ins by the bare name (`jdoe` finds `localadm_jdoe`)
- CrowdStrike login history (shipper 1.0.4, *Hosts: Read*): each host's last 10 distinct sign-ins, newest first, stored encrypted and listed on the device page. The detected user is the last sign-in if it's a directory user, else the newest real account in the history, with admin aliases only as a last resort, so service-agent (`agentsvc_…`) and kiosk (`kioskUser0`) sign-ins no longer hide the owner. Runs from an older shipper and `backfill_sources` keep what the history found
- User principal name (UPN) from AD (`userPrincipalName`, encrypted at rest with a search hash). Sign-ins in UPN form (`jane.doe@ad.acme.example`) link to that person even when the name part isn't their username; device inventory and Discovered Users search accept a full UPN (any case); the device page shows the assigned and detected user's UPN and job title, and Discovered Users shows the UPN under the username. Needs the shipper upgrade below (re-run its installer); the in-app LDAP connector reads it too
- Shipper 1.0.3: reads `userPrincipalName`. The version was still 1.0.2 after the name/title/phone fields were added, so 1.0.3 is also the first that reports it sends them
- Admin-alias sign-ins that use a first name (`localadm_jane`) link to the one active directory user with that first name; if two people share it, nobody gets linked
- AD user profile: first name, last name, title, office phone and mobile from the directory (encrypted at rest), shown on **Discovered Users**. Phone numbers are normalized to E.164 (`+15550100199`, with `;ext=N` for extensions) using the user's AD country, falling back to `PHONE_DEFAULT_REGION` (default US); anything that isn't a real number is kept as entered. New dependency: `phonenumbers` (SBOM updated)
- Rapid7 InsightVM asset tags (cloud API and console shipper) become CTEM device tags: custom tags as `r7:<name>`, plus `location:`, `owner:` and `criticality:`. Each sync replaces them, so tags removed in Rapid7 disappear here; tags from other sources are untouched. Criticality (Very High to Very Low) sets the device's asset-criticality weight in risk scoring, and the CMDB gains Location and Criticality columns, takes Owner from the Rapid7 owner tag before the last signed-in user, and reads Environment from Rapid7 custom tags like "Production". A console account that can't read tags leaves existing tags alone
- CrowdStrike containment: a host Falcon has network-contained is marked **Contained** in the inventory, on its device page (with a banner) and in each vulnerability's affected-device list. While contained its findings can't be exploited, so they show as **info**, grayed out, and score 0 / grade A; the original score and grade stay visible beside the adjusted one, e.g. `(F 87.3 → A 0)`. Lifting containment restores normal scoring at the next sync. Device finding exports gain a Severity column
- AD account health from the shipper: last logon (`lastLogonTimestamp`), password last set, password expiry (`msDS-UserPasswordExpiryTimeComputed`), expired, never-expires, locked out, and disabled. Shown on **Discovered Users** (AD status chips, AD last logon, password set) and fed into user risk: dormant enabled accounts (no logon in 90 days; doubled for privileged ones), passwords older than a year, never-expiring and expired passwords, and lockouts add risk; disabled accounts count for 30%. Values an older shipper doesn't send are kept, not blanked
- CrowdStrike firewall and USB storage telemetry: each host's applied Falcon firewall policy (enabled and enforcing) and device-control policy (enforced with mass storage set to block all) show as **FW** and **USB block** columns, on the device page, and in the CSV export. Needs *Firewall management: Read* and *Device control policies: Read* on the API client; without them the columns stay blank instead of guessing
- Per-source shipper schedules: each source (LDAP, Rapid7 console, CrowdStrike, Splunk) has its own **Run every** (5 minutes to 1 day, validated server-side; blank uses the shipper default). The box checks in every 5 minutes and ships only the sources that are due; Splunk's look-back follows its own schedule. Schedule changes need no approval on the box
- Running a shipper installer on a box that already has one now upgrades in place instead of re-enrolling, so the key, sealed passwords, approvals and source settings all survive; `--reinstall` forces a fresh enrollment. Upgrades also move the box's cron check-in to every 5 minutes
- Device inventory shows one normalized, uppercase short host name per device (DESKTOP001); the FQDN (also uppercase) is on the device page, in a tooltip, and in its own CSV column
- Sources column lists every feed that reported a device (CS, R7, AD, QL, MDE, ...), and the source filter matches any of them. `python -m api.maintenance.backfill_sources` fills it for existing devices
- Type column shows a server / workstation / network / cloud icon. CrowdStrike's product type (Server, Domain Controller, Workstation) and server operating systems now set the device type; before, every CrowdStrike and AD host was a workstation
- `--upgrade` for the shipper installer: replaces the shipper code (local or Docker mode) and keeps the box key, sealed passwords and approved destinations, so no re-enrollment
- CrowdStrike now records each host's last signed-in user (direct connector and shipper), so the device inventory's User column fills in and Hunt can find a user's computers
- On-prem shippers: an agent for an internal box that reads LDAP / AD, the Rapid7 InsightVM Security Console, CrowdStrike Falcon, and a local Splunk, then pushes to CTEM over outbound HTTPS. Managed under **Settings > Shippers**
- One-file installer generated per shipper (one-time enrollment code, optional CIDR lock), with local script mode (systemd + cron) or a self-contained Docker container, plus a generic installer that enrolls with an admin sign-in
- Central shipper config: sources, hosts, SPL, and schedule are edited in CTEM and picked up at the next 15-minute check-in
- End-to-end sealed secrets: source passwords are encrypted in the browser to the shipper's own key; CTEM stores them but can't read them. Rotate once in the GUI
- Destination changes (host, port, TLS, cert pin, SPL, Falcon cloud) need `open-ctem-collector approve` on the box before use
- Staged batches are deleted as soon as CTEM confirms receipt; unsent ones retry next run
- `PUBLIC_URL` setting for installer defaults
- The shipper's LDAP reader pages through the whole directory (AD stops a single search at 1,000 entries) and selects users with `objectCategory=person`, so computer accounts aren't counted as users. The direct LDAP connector still does a single search
- AI usage metering: every AI call records provider, model, purpose, and token counts (input, output, cache read/write; never prompt text). Admin > AI Usage shows month-to-date cost and tokens against the limits, a month-end forecast, a daily chart, and breakdowns by model and feature
- Monthly AI limits in dollars and/or tokens (blank = no limit, 0 = AI off). When reached, hunts fall back to keyword searches and alert analysis is skipped until the 1st (UTC)
- Claude models are priced from Anthropic list prices per model; custom and OpenAI-compatible providers use admin-entered input/output/cache prices. Cost is computed on read, so a price change reprices past usage
- InsightVM incremental sync: after a full baseline, each sync asks Rapid7 only for assets scanned since the last success and only their new and remediated findings, and fetches vulnerability details only for ones not already stored. A full refresh runs weekly (`full_sync_days`, default 7); remediated findings are now closed
- After a sync, only devices that changed are rescored; the full rescore runs daily instead of every 2 hours
- Ticket dialog: copy the ticket subject and text for a manual email; only configured delivery methods (ServiceNow API, inbound email) are offered, and with none set up the dialog says so. Affected devices on a vulnerability page have a Ticket button for that exact finding
- Audit log CSV export (downloads as a file; the export itself is audited)
- Search engines and AI crawlers are kept out: `X-Robots-Tag: noindex, nofollow, noarchive, nosnippet, noimageindex, noai, noimageai` on every response, a robots meta tag on every page, and a `/robots.txt` that disallows everything (with the major AI crawlers named)
- Device detail page: details, owner/last user, and every finding with status filter, search, sort, paging, and CSV export
- Vulnerability detail page: click a CVE or title to see every affected device (scoped to what you may see), with search, sort, paging, and CSV export
- Device list: User column, open and KEV finding counts, last seen, source; sortable columns; paging at top and bottom with page jump and page size; filters kept in the URL
- Vulnerability list: partial, case-insensitive search across title, CVE, and scanner ID; KEV, CVSS, source, and affected-only filters; sortable columns including affected count
- CSV export for the device list, vulnerability list, a device's findings, and a vulnerability's affected devices. Exports follow the current filters and sort, include every matching row, and neutralize spreadsheet formulas (CWE-1236)
- Dashboard risk cards link to the matching filtered device list
- Vulnerability affected-device counts are stored per vulnerability and refreshed by each scoring run, so sorting thousands of vulnerabilities by affected count stays fast; tag-restricted users still get a live count of only their devices
- Daily CISA KEV and FIRST EPSS enrichment (fixed feed URLs through the SSRF-guarded client); set `THREAT_FEEDS_ENABLED=false` for air-gapped installs
- Rapid7 InsightVM cloud mode (Insight Platform v4 Integration API): assets, per-asset Critical/Severe findings, remediation tracking; the on-prem console mode stays
- Rapid7 region picker (us, us2, us3, eu, ca, au, ap) and per-product form fields for InsightAppSec, InsightVM, and InsightCloudSec

### Changed
- Shippers moved from the sidebar to a tab on Integrations, and Single sign-on to a tab in Admin; the old URLs still work. Admin tabs are links (`/admin#roles`) so they can be bookmarked
- GRC compliance cards come from FairTPRM's frameworks instead of three hardcoded frameworks with fixed control totals; `/api/v1/grc/compliance-status` returns FairTPRM control effectiveness (optionally `?framework=`), and `/api/v1/grc/risk-export` returns the latest CTEM check results
- Removed `POST /api/v1/grc/evidence`, which stored evidence in app settings and had no callers; evidence now lives in FairTPRM and CTEM reports
- Device inventory's User column is just the name (a check mark when assigned); assigning, status and last sign-in details live on the device page
- Device page: long FQDNs wrap at the dots instead of spilling into the next column
- GRC Risk Register uses alternating rows (very light gray, then white) with no rule lines, and marks drifting risks with an orange bar on the left instead of tinting the whole row. The striped look is a reusable `data-table--striped` style with its own dark-mode shade
- Device page: Assigned to and Inventory status show just the value with an **(edit)** link; the Change/Remove/Assign buttons and the status, carrier, tracking and note fields appear only after clicking it
- Device page shows every source as a short chip instead of the raw `rapid7_insightvm` name, and chips everywhere read in one order: AD, R7, CS, then the rest

### Fixed
- Cyber Threats showed blank Alert, Device, MITRE, Detected and Status columns: the page read field names no connector wrote. The list also kept only the first 200 CrowdStrike alerts of each batch and its paging ignored the page number
- The SSO authorize request wasn't URL-encoded, and IdP error replies (for example access denied) or failed callbacks showed raw errors instead of the sign-in page
- `ctem_exposed_criticals` passed when no device was marked internet-facing; with no exposure data it now reports an error
- Admin > Users listed every person discovered in AD/LDAP (the Discovered Users page read from the admin endpoint). Admin > Users now shows only accounts that sign in to CTEM: local accounts, token-only service accounts, and SSO sign-ins
- Discovered Users reads from a new `GET /api/v1/directory/users` (admin and cyber), which lists only directory people, with search applied to the total
- API tokens with an expiry date failed with a server error on SQLite (timezone-naive comparison)
- `install.sh --upgrade` pulled new code but never rebuilt the app, worker and beat images, so a server kept running the old code while reporting success. It now rebuilds them (and does the same on rollback), and honors a local `docker-compose.override.yml`
- CrowdStrike shipper: a firewall or device-control policy API that returns 404 now leaves that column blank instead of failing the whole CrowdStrike run
- A slow Rapid7 console (or a proxy in front of it) failed the whole run with "The read operation timed out": the shipper asked for 500 assets per page with a 2-minute limit. It now starts at 200 per page with a 5-minute limit and, on a timeout, retries the same position with 100, 50, then 25 rows instead of giving up
- CMDB looked empty: the hostname sort put bare-IP scanner assets (no FQDN, no OS) first, Owner only used an explicit owner (never set), and Environment only read `env:` tags. Named hosts now sort before bare IPs, Owner falls back to the last signed-in user, Environment comes from an `env:` tag or the AD OU path (Prod, Dev, QA, Stg, UAT, Test), and the FQDN is filled from Rapid7's full host name where it was missing (`backfill_sources` repairs existing rows)
- CMDB showed only the first 200 devices and reported that as the total. The page now pages server-side (25 to 200 per page) with the real total, search (hostname, FQDN, OS), type filter and sorting; tag-scoped users no longer see devices counted twice; the ServiceNow JSON export is no longer cut off at 10,000 CIs and carries the normalized name, FQDN, sources, firewall and USB fields
- Devices were duplicated across sources because every connector matched on the exact host name: CrowdStrike and AD report `DESKTOP001`, Rapid7 reports `desktop001.ad.acme.example`. The Rapid7 copy showed EDR as missing and no user. Devices now match on a normalized host key (short name, case-insensitive; parent and child domains count as one, a bare short name goes to the AD-joined record or the main domain, unrelated domains stay apart), Rapid7 fills in the FQDN, and `python -m api.maintenance.merge_devices` folds existing duplicates together (dry run by default)
- CrowdStrike hosts under network containment were shown as having no working EDR
- Shipper batches over the load balancer's body limit (a 500-user AD batch with group memberships easily passes 1 MB) failed with HTTP 413 and stayed spooled, so every later run hit the same wall. Batches, including ones already spooled, are now split to stay under 768 KB per request
- Shipper LDAP read Active Directory as plain OpenLDAP (ldap3 files `supportedCapabilities` under `supported_features`), so it searched for `inetOrgPerson`/`device` and shipped zero users and computers while reporting success. AD is now detected correctly, and `open-ctem-collector test` fails when the bind works but no users are visible
- Local-mode shipper installs on boxes where the installer's `umask 077` left `/opt/open-ctem-collector/venv` root-only, so the service user failed with `203/EXEC Permission denied` and nothing ever shipped. The venv is now built world-readable (root-owned), re-running the installer repairs an existing one, and the install stops if the service user can't run it
- Two syncs of the same integration could run at once (Sync Now during a scheduled run) and insert duplicate rows; a per-integration lock now makes the second one skip. FairTPRM suppliers without a security rating show as "unrated" instead of grade A
- FairTPRM integration imported nothing while reporting success: it called a `/api/v1/suppliers` endpoint with an `X-API-Key` header, but FairTPRM's API is `/api/v2` with Bearer tokens. The connector now uses `/api/v2/vendors`, takes the latest security rating per vendor (risk score, grade, open high/critical issues) and FAIR loss estimates, accepts a base URL with or without `/api/v2`, and fails the sync with a clear reason on 401/403 (bad token or CTEM's IP not on the token's whitelist)
- Grip's `fairtprm_grip_passthrough` option silently skipped the Grip sync on the assumption FairTPRM relays Grip data; it doesn't, so the option is now ignored. ITDR, posture, shadow SaaS and shadow AI come from CTEM's Grip integration only
- Admin audit log never loaded (the page called a URL that does not exist) and its "Load more" paging used random ids as a time cursor
- Browsers kept day-old JavaScript and CSS after a deploy (static files are cached for a day); every static URL now carries a content hash
- Startup schema migration raced when app, worker, and beat booted together, and one failed `ALTER TABLE` aborted the whole boot transaction; migrations now take a Postgres advisory lock and run each statement in a savepoint
- Device list pager restyled to match the app: right-aligned numbered pages, rows-per-page, and inherited fonts
- Device and vulnerability lists: paging never worked (the API ignored the page offset and returned no total), search was ignored, and the IP and OS columns were always blank
- Dashboard counted only the first 200 devices it loaded; totals, grade cards, and the environment table now come from server-side counts, and the owner/app/environment filters (which sent parameters the API never read) now filter by tag
- Device links went to a missing page (404)
- Risk scores never appeared after a sync: scoring only ran on a 2-hour timer that restarts with the containers; it now also runs after every successful sync
- Nothing set the CISA KEV or EPSS fields, so the KEV panel was always empty and scores ignored exploit data
- Per-finding scores were computed but never saved
- Vulnerability affected-device list was cut to 50 before the access check, so restricted users got a short, wrong total
- InsightVM cloud sync held every asset and finding in memory and refetched vulnerability details it had already trimmed; it now streams page by page and records each asset's last assessment time
- Rapid7 connectors no longer cap records by default (assets, findings, insights); a limit is optional
- Rapid7 connectors were never registered, so every Rapid7 test and sync failed
- InsightAppSec: pulled every vulnerability once per app and overflowed the CVE column; now one filtered search, findings tied to an app device with triage status (false positive, ignored, remediated)
- InsightCloudSec: rewritten against the public v2 API (Insights list + resource query per Insight, cursor paging). It used a bogus base URL and endpoint, sent the wrong auth header, crashed on an unknown device type, and counted a login-page redirect as a passing connection test
- InsightCloudSec: examples and errors now show the Command Platform tenant host form (`https://us1.cloudsec.insight.rapid7.com`)

## [1.1.0] - 2026-11-19

### Security
- Client IPs can no longer be spoofed with `X-Forwarded-For`; API token IP binding and sign-in rate limits use the address nginx vetted. Upstream load balancers get a dedicated listener (`LB_BIND_IP:8085`)
- CSRF: Origin check on every cookie-authenticated write
- MFA: self-enrollment needs a verified code before it turns on, replacing an authenticator needs a current code, and MFA/password changes are browser-session only
- `MFA_REQUIRED=true` now enrolls users without TOTP at sign-in instead of locking them out
- Per-account cool-off after 10 failed passwords; no timing difference between unknown users and wrong passwords
- Locked accounts can no longer use their API tokens
- Stored XSS closed in hunt results, dashboard, CMDB, admin, and token views
- SSRF: AI model lookup goes through the guarded client; the vetted IP is pinned for every hop
- XML from Qualys and Palo Alto is parsed with defusedxml
- Ticket creation requires `findings:write`; vulnerability findings honor device-level access
- Integration secrets masked by name pattern; changing an endpoint requires re-entering credentials
- Errors no longer echo exception text or internal IPs; API docs hidden unless `DEBUG=true`
- Input validation on users, roles, branding, profile, hunt, and integration schedules
- Dependencies upgraded to clear all known advisories (FastAPI/Starlette, Authlib, cryptography, Pillow, Jinja2, python-multipart); python-jose replaced with PyJWT

### Added
- Cyber Threat module (cyber role only): aggregates alerts from all connected tools and uses AI to surface active threats
- GRC / FairTPRM integration: outbound risk export and inbound compliance evidence ingestion
- Zscaler ZIA/ZPA connector: network segmentation data feeds compensating control scoring
- Dashboard filter bar: Executive Owner, Technical Owner, Application, Environment all driven by tags
- Threat analysis AI endpoint: async Celery task, batched and cached to minimize token usage
- Push-to-SIEM endpoint: push enriched risk context back to Splunk or any configured SIEM via webhook
- Tanium connector: endpoint inventory, patch status, and Comply finding sync
- Splunk connector: notable event pull and HEC push for enriched risk data
- CrowdStrike connector: device sync and detection alert caching for the threat module
- LDAP connector: full user, computer, and group sync with tag assignment
- Vulnerabilities API: list, filter by KEV/CVSS, finding status updates with object-level authz
- Routes: auth, admin, devices, vulns, integrations, cmdb, threat, grc -- all wired into main.py
- Web UI templates: base layout with topbar/sidebar, login page, executive dashboard
- CSS theme system: fully customizable accent color via CSS variable, light/dark mode

### Changed
- Test and SBOM tooling moved to `requirements-dev.txt` so they no longer ship in the image
- CycloneDX SBOM added at `sbom.cdx.json`
- Example credentials declared in `.github/secret_scanning.yml` and `.gitleaks.toml`
- LDAPS now validates server certificates by default; "Skip certificate check (lab only)" opts out

### Fixed
- Celery worker had no database connection, so integrations never synced
- Splunk sync crashed on blank form fields; blank connector settings now mean "use the default"
- Threat page showed no alerts from any connector; Hunt catalog and AI answers never displayed
- Token revoke, GRC exceptions, and vulnerability/device findings returned 500s
- Sign-in after a typo failed CSRF; MFA users could not sign in at all
- Profile password change silently did nothing; profile and admin form fields were unstyled
- Chain scores pinned at 100, hiding pentest confirmation
- Beat container healthcheck always failed

## [1.0.1] - 2026-11-19

### Added
- Initial release of open-ctem
- FastAPI REST API with auto-generated OpenAPI docs at `/api/docs`
- OIDC/PKCE authentication supporting Okta, Entra ID, Keycloak, Google
- Break glass auth modes: `oidc_only`, `local_only`, `both` (env-controlled)
- Local login with Argon2id password hashing and TOTP (RFC 6238)
- TOTP brute force protection with progressive lockout and admin unlock
- Role-based access control with tag-scoped permissions
- Custom role creation and duplication
- AES-256-GCM column-level encryption for all PII and credentials
- HMAC-SHA256 indexed search on encrypted fields
- PostgreSQL 16 + TimescaleDB for telemetry and risk history
- Celery + Redis task queue for async integration sync jobs
- Security headers middleware (HSTS, CSP, X-Frame-Options, etc.)
- Timing-safe CSRF token protection
- Redis-backed rate limiting per IP and per user
- SSRF-safe outbound HTTP client with DNS pinning
- Risk scoring engine: composite score (EPSS + KEV + CVSS + reachability + controls)
- A-F risk grades for users and devices with percentage display
- CVE chain detection with MITRE ATT&CK technique correlation
- Compensating control score modifiers (firewall, EDR, NodeZero validation)
- Tag system pulling from LDAP OUs, Qualys groups, CrowdStrike host groups, manual
- Tag-based RBAC scope: groups see only assets matching their assigned tags
- ServiceNow integration: ticket creation, search, CMDB JSON export
- CMDB export endpoint for ServiceNow import sets
- Integration framework with connectors for 18+ security vendors
- Responsive web UI with light/dark theme
- Fully customizable branding: name, logo, favicon, accent color
- Docker Compose deployment with PostgreSQL, Redis, Celery, Nginx
- CycloneDX SBOM generation
- Pre-commit security and functional validation script
