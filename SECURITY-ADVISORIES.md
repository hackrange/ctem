# Security Advisories

Every security advisory for open-ctem, newest first, in full. How to report a vulnerability is in
[SECURITY.md](SECURITY.md).

| ID | Published | Title | Affects | Severity |
|---|---|---|---|---|
| [CTEM-2026-001](#ctem-2026-001) | 2026-12-23 | Broad Exception and RFI records readable for assets outside a user's access | 1.53.0 to 1.134.2 | Medium (CVSS 3.1: 4.3) |

---

## CTEM-2026-001

**Broad Exception and RFI records readable for assets outside a user's access**

| | |
|---|---|
| Identifier | `CTEM-2026-001` |
| Published | December 23, 2026 |
| Severity | Medium, CVSS 3.1 base score 4.3 (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`). The reporter rated it 6.5 (confidentiality High); see Severity below. |
| Weakness | CWE-639 (authorization bypass through a user-controlled key), CWE-285 (improper authorization) |
| Affected | Releases 1.53.0 (December 2, 2026) to 1.134.2 |
| Fixed in | Release 1.134.3 (December 22, 2026) |
| Credit | [Idan Amos](https://www.linkedin.com/in/idan-amos-6555aa235/) ([LinkedIn](https://www.linkedin.com/in/idan-amos-6555aa235/)) |

### Impact

A signed-in user whose access covers only some assets (a role confined to device tags by a data-access rule, without
"See every device") could read Broad Exception requests and requests for information (RFI) about assets outside that
access. The asset itself stayed hidden from them everywhere else in the product.

For an infrastructure vulnerability, such a user could list every request and open any of them, and read:

- the affected hostnames;
- the questions and the owner's answers;
- the attestation: the name and email address of the person who answered, and the address they answered from;
- the request as a PDF.

The affected requests were `GET /api/v1/rfi-links`, `GET /api/v1/rfi-links/{id}`, `GET /api/v1/rfi-links/{id}/pdf` and
`GET /api/v1/vulns/{vuln_id}/rfi-links`, and the submitted request behind an exception. They checked that the user
could open the vulnerability, which for infrastructure vulnerabilities does not depend on which assets the user can
see, and did not check the assets the request names.

Reading requires a signed-in account that may view vulnerabilities.

The same missing check applied to two actions on a request, `POST /api/v1/rfi-links/{id}/withdraw` and
`POST /api/v1/rfi-links/{id}/resend`. An account that may also change vulnerabilities (the service role, or a custom
role with "Change a finding's status and open tickets") and whose access covers only some assets could withdraw a
request about an asset outside that access, or have its link sent again. Nothing else could be changed, and making a
request was already limited to the assets the account can see.

 Vulnerabilities, findings,
devices and exceptions themselves were not affected: they applied the user's own access. An installation where every
account sees every asset is not affected.

### Severity

We rate confidentiality as Low, which gives 4.3: one kind of record was exposed, to an account that is already signed
in and may already view the vulnerability, and what it holds (hostnames, answers, a name, an email address and a
network address) does not by itself give an attacker further access. The reporter rated confidentiality High, which
gives 6.5, because the list returned every such record and the records hold personal data. Both scores are Medium.

For an account that may also change vulnerabilities, withdrawing or re-sending a request adds integrity Low: 5.4 on
our rating (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N`), about 7.1 on the reporter's. Still Medium on ours.

### Patches

Fixed in release 1.134.3. A user whose access covers only some assets now reads, withdraws or re-sends a request only
when they made it or own it, or can see every asset it names. Anything else is answered as not found, the same as a request that does not
exist. The same release stops the exceptions list from returning a request's attested answers to such a user, and
limits the PDF and the findings snapshot to the assets the request names.

Upgrade on the server, in the installation directory:

```
sudo ./upgrade_ctem.sh
```

No other action is needed for this advisory.

### Workarounds

Until you upgrade, remove "View vulnerabilities, findings and their proof" from roles whose access covers only some assets, or give
vulnerability access only to accounts that may see every asset.

### Affected versions

Releases 1.53.0 to 1.134.2. Releases before 1.53.0 have no Broad Exception links and are not affected.

### Credit

Reported privately by [Idan Amos](https://www.linkedin.com/in/idan-amos-6555aa235/)
([LinkedIn](https://www.linkedin.com/in/idan-amos-6555aa235/)) under our vulnerability disclosure policy. Thank you.

### References

- Changelog: [CHANGELOG.md](CHANGELOG.md), 1.134.3, Security
