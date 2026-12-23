# Security Policy

open-ctem holds sensitive data (vulnerabilities, identities, credentials for the tools it connects to), so security
is a top priority. This page says which versions get security fixes, how to report a vulnerability, and what you can
expect from us afterwards.

## Supported versions

| Version | Status | Security fixes |
|---|---|---|
| Latest release | Current release | Yes |
| Any earlier release | End of life | No: upgrade to the latest release |

Fixes go into the latest release only, on the `main` branch of this repository. Keep installations current with
`upgrade_ctem.sh`, and please confirm a finding against the latest release before you report it.

## Reporting a vulnerability

Report it privately, in either of two ways:

- **GitHub:** use **Report a vulnerability** on the repository's **Security** tab (private vulnerability reporting), or
- **Email:** **tim.j.rice@hackrange.com** with the subject "open-ctem security".

Please do not open a public issue, pull request or discussion for a suspected vulnerability, and do not post details
anywhere public until a fix is released.

A useful report contains:

- the version (`app_version` in `api/core/config.py`, or the release you installed);
- the affected page, endpoint or component;
- the account you used: no account, or which role, and whether its access covers every asset or only some;
- step-by-step instructions that reproduce the issue, with the exact requests or a short proof of concept;
- what an attacker gains: which data or function, and whose;
- any configuration that matters (sign-in mode, SSO, a load balancer in front, integrations in use).

If the report contains sensitive data, say so in a first short message and we will agree on a way to send the details.

## What to expect

| Step | Target |
|---|---|
| We acknowledge your report | within 3 business days |
| We tell you whether we could reproduce it, and how severe we rate it | within 10 business days |
| Fix for a Critical or High severity issue | within 30 days |
| Fix for a Medium or Low severity issue | in a regular release, normally within 90 days |

We keep you informed while we work on it, and we tell you when the fix is released. We credit reporters by name under
[Cyber Security Disclosure Credits](#cyber-security-disclosure-credits) below, unless they prefer not to be named. We
ask for coordinated disclosure: please give us up to 90 days from your report, or until the fix is released if that is
sooner, before you publish. If we need longer we will say why and agree on a date with you.

## What's in scope

The application in `api/`, the Docker deployment in `docker/`, the installer and upgrader scripts, and the on-prem
shipper (`api/collector/agent/`). Problems in the products open-ctem connects to (identity providers, EDR, scanners)
belong with those vendors.

## Rules for testing

Testing in good faith under these rules is welcome, and we will not take legal action against you for it.

- Test only an installation that you own or operate, for example one you installed yourself from this repository. Do
  not test installations that belong to anyone else, and do not test any service we host without written permission.
- Do not access, change or delete data that is not yours. If you come across such data, stop, do not keep it, and
  tell us.
- No denial of service, no load or stress testing, no social engineering, no phishing, and no physical attacks.
- Do not use a finding for anything beyond showing that it exists.

## No bug bounty

This project does not run a bug bounty program and gives no financial reward for reports. What we offer is
recognition: a valid report is credited under
[Cyber Security Disclosure Credits](#cyber-security-disclosure-credits) below. Please do not ask for payment, a reward
or a "bounty" as a condition of sharing details. A message that announces a vulnerability but holds back the details
until payment is agreed is not answered.

## Reports we do not act on

To keep time for real issues, the following are out of scope unless you show a concrete, working attack against the
latest release. Reports of this kind, and unedited scanner output in general, may not receive a reply.

- Missing or "weak" HTTP security headers, cookie flags or TLS settings with no demonstrated exploit.
- SPF, DKIM, DMARC, DNSSEC, CAA or other DNS and email configuration of any domain.
- Version numbers, banners, software names or stack traces being visible.
- Clickjacking on pages that have no state-changing action, and self-XSS that needs the victim to paste code into
  their own browser.
- CSRF on forms that change nothing.
- Missing rate limiting or account lockout with no demonstrated impact.
- User or email enumeration on sign-in or password reset pages.
- Open ports, directory listings of public files, robots.txt contents, or "information disclosure" of data that is
  public by design.
- Findings that need a rooted device, an outdated browser, physical access, or an administrator attacking their own
  installation.
- A dependency that has a published CVE, with no evidence that the vulnerable code can be reached in this product.
  Every component is listed in the software bills of materials, [sbom.cdx.json](sbom.cdx.json) and
  [sbom-collector.cdx.json](sbom-collector.cdx.json).
- Reports about third-party services, or about installations that someone else operates and has configured.
- Output of an automated scanner or tool that was not checked by a person and reproduced against a real installation.

## Published advisories

We publish every vulnerability reported to us that we fix in our own code, with what was affected, for how long, and
how to update. The full text of each advisory is in [SECURITY-ADVISORIES.md](SECURITY-ADVISORIES.md).

| ID | Published | Title | Affects | Severity |
|---|---|---|---|---|
| [CTEM-2026-001](SECURITY-ADVISORIES.md#ctem-2026-001) | 2026-12-23 | Broad Exception and RFI records readable for assets outside a user's access | 1.53.0 to 1.134.2 | Medium |

## Cyber Security Disclosure Credits

We thank the people listed here for reporting a vulnerability privately and giving us time to fix it. A reporter is
listed once the fix is released, with the name or handle they choose, unless they ask not to be named.

| Reporter | Issue | Fixed in |
|---|---|---|
| [Idan Amos](https://www.linkedin.com/in/idan-amos-6555aa235/) ([LinkedIn](https://www.linkedin.com/in/idan-amos-6555aa235/)) | [CTEM-2026-001](SECURITY-ADVISORIES.md#ctem-2026-001): Broad Exception and RFI records readable for assets outside a user's access | 1.134.3 (2026-12-22) |

## Security evidence

Every release passes, before it ships: a secrets scan, static analysis (Bandit), a dependency audit (pip-audit), the
SBOM check (both [sbom.cdx.json](sbom.cdx.json) and [sbom-collector.cdx.json](sbom-collector.cdx.json) match what
ships), and the full automated test suite. Base images are pinned to exact versions. The app connects to its database
as an ordinary role, not a superuser (an install from before 1.134.3: run `install.sh --db-role` once), and every
container runs without the Linux capabilities it doesn't need.
