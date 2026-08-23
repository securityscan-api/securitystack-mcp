# Terms of Service — SecurityStack
> Version 1.1 | Draft — effective upon publication.
> ⚠️ **This is a template drafted by a non-lawyer and CALIBRATED against the public Terms
> of five comparable services (see the methodology note at the end). It MUST still be
> reviewed by a technology lawyer familiar with the U.S. Computer Fraud and Abuse Act
> (CFAA) and the equivalent in your jurisdiction before you accept paying customers or
> operate publicly.** The EXECUTIVE_PLAN flags this 1-hour / ~$200–500 review as
> non-optional.

---

## 1. Acceptance

By using any SecurityStack service (the "Service") — including the unified MCP server,
ActiveScanner, SecurityScan, DepScan, SecretScan, or the audit engines — you ("you",
"the User") agree to these Terms of Service ("Terms"). If you do not agree, do not use
the Service. If you are using the Service on behalf of an organization, you represent
that you are authorized to bind that organization.

## 2. The most important rule — Authorized scanning only

**You represent and warrant that: (i) you own or have been granted explicit written
permission to perform all scans you configure through the Service; (ii) you have the
legal authority to authorize security testing of all scans; and (iii) such testing
complies with all applicable laws and regulations in your jurisdiction.**

- Every active scan request requires `authorized: true` (or the `authorized` /
  `network_authorized` parameter set to `true` via the MCP interface). By setting it,
  you make the representation above. The Service **cannot and does not** verify whether
  you are in fact authorized; the attestation is your legally binding representation.
- The free tier is restricted to private/LAN (RFC 1918) targets. External targets require
  a paid tier and, where requested, proof of ownership via the verification challenge
  (DNS TXT or HTTP `.well-known/` token).

> **Legal context (not a substitute for legal advice):** Unauthorized scanning may
> violate the U.S. Computer Fraud and Abuse Act (18 U.S.C. § 1030), the U.K. Computer
> Misuse Act 1990, and analogous laws elsewhere. Under *Van Buren v. United States*
> (2021), the CFAA turns on whether access was *authorized* — which is precisely why the
> `authorized: true` attestation matters. You are solely responsible for ensuring your
> use of the Service is lawful in the relevant jurisdiction.

## 3. Transfer of liability

You agree that you are solely responsible for (and that the Service operator has no
responsibility to you or to any third party for) any breach of your obligations under
Section 2, and for the consequences (including any loss or damage which the operator
may suffer) of any such breach. You agree to **defend, indemnify, and hold harmless**
the Service operator against any third-party claims, damages, or costs arising from
your scans, your data, your breach of these Terms, or your violation of applicable law.

## 4. Acceptable use

You agree NOT to:
- Scan any target you do not own or are not authorized to test.
- Use the Service to attack, disrupt, or degrade any system, network, or service.
- Generate excessive load or scans designed to overwhelm any target or the Service.
- Attempt to overwhelm, abuse, or bypass the Service's rate limits, quotas, or access controls.
- Resell or redistribute API access without written permission.
- Use the Service to violate any applicable law.

**Any violation of this Acceptable Use policy will result in immediate termination of your
account and this Agreement, and may result in referral to law enforcement authorities.**

## 5. No warranty; "as is"

The Service is provided "as is" and "as available," without warranty of any kind,
express or implied, including merchantability, fitness for a particular purpose, or
non-infringement. Security scanning is inherently imperfect; the Service may produce
false positives, false negatives, or incomplete results. **The Service is an aid to
security assessment, not a guarantee of security.**

## 6. Limitation of liability

To the maximum extent permitted by law, the Service operator shall not be liable for
any indirect, incidental, special, consequential, or punitive damages, or any loss of
data, revenue, profits, or goodwill, arising out of your use of (or inability to use)
the Service, whether or not the operator was advised of the possibility of such damages.
The operator's total aggregate liability shall not exceed the greater of (A) the total
amounts you paid for the Service in the **three (3) months** preceding the claim, or
(B) **$100.00**. *(Liability cap aligned with the hosted-scanning industry standard.)*

## 7. Data handling

- **SecretScan** receives payloads (prompts, text) to scan/redact. It does **not**
  persist the raw payload — only a redacted, summary audit record (counts and
  truncated finding snippets).
- **ActiveScanner** persists an audit log of targets, scan type, findings, and the
  API key used, for liability and abuse-monitoring purposes.
- See the Privacy Policy for details on retention and your data-subject rights.

## 8. Accounts and API keys

You are responsible for safeguarding your API key. The free tier requires no payment
instrument; paid tiers are billed via the provider's billing system. Fees are
non-refundable except where required by law.

## 9. Suspension and termination

The operator may suspend or terminate access immediately, without notice, for any
violation of these Terms, suspected unauthorized scanning, or abuse of the Service.

## 10. Changes to these Terms

The operator may update these Terms. Material changes will be notified via the
Service or by email to registered users. Continued use after changes constitutes
acceptance.

## 11. Governing law

[To be specified by operator upon legal review — typically the operator's jurisdiction.]

---

## Contact

For questions about these Terms, abuse reports, or authorization verification:
[operator contact — configure before publication]

---

## Methodology note — how these Terms were calibrated (v1.1)

This document was drafted against the public legal terms of five comparable services,
reviewed on 2026-07-31. The comparison revealed **two distinct industry models**;
SecurityStack follows the **hosted active-scanner** model (like HostedScan / Nessus),
not the passive-indexer model (Shodan / Censys).

| Provision | Passive indexers (Shodan, Censys) | Hosted active scanners (HostedScan, Nessus) | SecurityStack (these Terms) |
|---|---|---|---|
| Target-authorization clause | Absent | Present (explicit warranty) | **Present** — aligned to HostedScan's wording |
| Named-law reference (CFAA) | None ("applicable law" only) | None | Educational note only; binding clause uses "applicable law" |
| Indemnification | Generic | Generic + scan-specific | Generic + scan-specific |
| Liability cap | Censys: 3 months or $100 | Varies | **3 months or $100** (aligned to Censys) |
| Violation consequence | Termination | Termination + law-enforcement referral | Termination + law-enforcement referral |
| Out-of-scope testing | Not addressed | Addressed via scope/safe-harbor (HackerOne) | Addressed via the authorization warranty |

**Key deviations a reviewer should confirm:**
1. We keep an *educational* reference to *Van Buren v. United States* (2021) and the
   CFAA in §2 because it explains *why* the `authorized: true` attestation matters
   (authorization is the CFAA's trigger). The binding language itself uses "applicable
   law" per industry norm — naming a statute in the binding clause can narrow defenses.
2. Our warranty clause (§2) names three warranties verbatim from HostedScan's AUP, which
   is the most defensive phrasing found among the analogues.
3. HackerOne's safe-harbor carve-out for "good-faith security research" was considered
   but **not adopted** — it fits a bug-bounty platform better than a self-serve scanner.

This note documents the basis for the clauses so a lawyer can review efficiently rather
than drafting from scratch.
