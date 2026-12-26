# HackerOne

HackerOne is a crowdsourced security platform. It connects organizations with a community of external security researchers who find and report vulnerabilities. The platform manages the programs, the incoming reports, and the workflow that turns a report into a tracked fix.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Application security and vulnerability management teams who run, tune or assess HackerOne

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 10 min (2,293 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running HackerOne for crowdsourced vulnerability discovery, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md), [Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md), [Snyk](/platforms/snyk.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-25, added the Professional, Enterprise and Enterprise Plus editions and a $500,000 AWS Marketplace contract price, corrected severity to researcher-selected with CVSS 3.0, 3.1 and 4.0, and replaced the report-state list with the five open and five closed states ([#569](https://github.com/TeamStarWolf/TeamStarWolf/pull/569))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

HackerOne brings outside testers to an organization's attack surface. Where internal scanning and testing find what known tools detect, a researcher community finds issues that come from human creativity and from attacker-style thinking.

It fits the program as a channel for findings that originate outside the organization. A bug bounty program rewards researchers for valid reports. A vulnerability disclosure program gives anyone a defined, safe way to report a flaw they found.

The platform also offers managed services. Triage services help validate and prioritize incoming reports. Pentest-as-a-service runs structured, time-boxed tests by vetted researchers against a defined scope, with results delivered through the same platform. HackerOne's documentation calls the managed triage offering Hai Triage Services, a paid add-on to a bounty or disclosure program that pairs its in-house analysts with automated Agentic Validation. Its pentest product is H1 Pentest (How Hai Triage Works and H1 Pentest docs, read December 2026).

Licence tier and program type decide which features and services are in force. Confirm what a given program includes before assuming triage support, pentest delivery, or a particular integration is available.

HackerOne's pricing page names three H1 Platform editions, Professional, Enterprise and Enterprise Plus, each shown as Talk to Sales with no price (HackerOne pricing page, read December 2026). The page's FAQ says it does not list prices publicly and instead scopes an itemized quote to each program's size, asset footprint and the products it runs. Products such as H1 Bounty and H1 Pentest are activated on the chosen edition. The FAQ adds that always-on vulnerability disclosure coverage is included in every edition's subscription rather than sold as a separate add-on. It lists managed triage and validation among optional expert and managed services confirmed in the quote. Agentic products draw on a prepaid pool of Agentic Credits, and every edition includes a credit allotment. A bounty program carries a rewards service fee, while the customer sets the reward table and approves every payout (HackerOne pricing page and FAQ, read December 2026).

A vendor-sold AWS Marketplace listing, sold by HackerOne, shows a 12-month contract. Its contract table lists the dimension HackerOne Platform at $500,000.00 for 12 months, and a second table lists a Rewards overage fee at $0.01 per unit (HackerOne AWS Marketplace listing, read December 2026). The listing also offers a Request private offer option, and it does not define the unit the overage fee applies to.

## Architecture and how it works

HackerOne is a hosted platform. An organization configures one or more programs, each with a scope that states which assets are in bounds and which are not, and the rules researchers must follow.

Researchers submit reports through the platform. Each report describes a vulnerability, how to reproduce it, and its impact. The researcher selects a severity rating, by hand or with a CVSS calculator, so findings are rated on a common scale rather than by prose alone. HackerOne's documentation lists the ratings None, Low, Medium, High and Critical, and offers its own implementation of CVSS 3.0 alongside standard CVSS 3.1 and 4.0. From 21 September 2026 a severity is required on reports to Bug Bounty, Vulnerability Disclosure and Challenge programs unless the program opts out (Severity and Defining Severity docs, read December 2026).

Incoming reports pass through triage. HackerOne's Duplicate Detection console searches reports across a customer's programs. Its Agentic Duplicate Detection compares an incoming report with the program's history to find earlier reports that describe the same underlying issue, and surfaces a recommendation naming a proposed original. A reviewer then closes the report as Duplicate, so a team does not pay out or work the same flaw twice (Duplicate Detection and Agentic Duplicate Detection docs, read December 2026). A triager, whether internal or from HackerOne's Hai Triage service, validates the report and confirms it is real and in scope. Under that service, HackerOne's in-house analysts and automated Agentic Validation suggest a severity and bounty (How Hai Triage Works docs, read December 2026).

Valid findings move into a workflow. The platform tracks each report from open states to closed states. HackerOne's documentation lists the open states New, Pending Program Review, Triaged, Retesting and Needs More Info, and the closed states Resolved, Informative, Duplicate, Not Applicable and Spam. Resolved is itself a closed state, and Pending Program Review applies only to programs that use HackerOne's triage services (Report States docs, read December 2026). Integrations push findings into the organization's own tracking and monitoring tools so remediation happens in the normal engineering process.

For bug bounty programs, the platform handles reward payments to researchers for valid, in-scope reports. The customer sets the reward table and approves every payout (HackerOne pricing FAQ, read December 2026). Bounties are paid from a prepaid deposit or charged to a credit card on the account (Billing docs, read December 2026). For pentest-as-a-service, it coordinates the engagement and delivers structured results through the same interface.

## Key capabilities

- Bug bounty programs that reward researchers for valid reports.
- Vulnerability disclosure programs that provide a safe reporting channel.
- Triage services that validate and prioritize incoming reports.
- A researcher community that brings varied skills to the attack surface.
- Pentest-as-a-service for structured, scoped, time-boxed testing.
- Severity and CVSS scoring for consistent rating of findings.
- Duplicate detection to flag and close repeated reports of one issue.
- Workflow integrations with issue trackers, log or SIEM delivery through Splunk, Sumo Logic, webhooks and the API, and a findings exchange with AWS Security Hub.

The vulnerability disclosure program is the channel for outside reports. It complements internal scanning by giving external finders a clear, authorized path, so a discovered flaw reaches the security team rather than going public or unreported.

Severity scoring and duplicate detection keep the incoming stream manageable. A team sees rated, deduplicated findings instead of a raw queue, which makes prioritization against other work practical.

## Deployment and operations

HackerOne is a hosted platform, so there is no scanner or server for a team to deploy. Getting started means defining a program, writing its scope and rules, and deciding whether it is a private invited program or a public one. HackerOne's documentation says all programs begin as private, visible only to invited researchers, and that going public can raise report volume five to ten times (Private vs. Public Programs docs, read December 2026).

Scope definition is the central operational task. It states which assets researchers may test and which they may not, which keeps testing authorized and protects systems that are out of bounds. A clear scope also reduces out-of-scope reports that waste triage time.

Running a program means handling the report stream: triaging new reports, communicating with researchers, deciding rewards where a bounty applies, and moving valid findings into remediation. Teams can run triage themselves or use HackerOne's triage service.

Operations also include managing who has access to the program, keeping integrations authorized, and reviewing program metrics such as time to triage and time to resolve. HackerOne's Response Target Metrics page defines four response-efficiency metrics: time to first response, time to triage, time to bounty and time to close (Response Target Metrics docs, read December 2026). That page names no time to resolve; its time to close stops at any closed state, Resolved included. These measures show whether the program is keeping pace with incoming reports.

## Integrations and data flow

HackerOne integrates with issue trackers so a valid report becomes a work item in the team's backlog. Findings can also flow to a SIEM or other systems that an organization uses to centralize security data, through dedicated integrations as well as the API. The integrations HackerOne documents include a Splunk integration, which its page says is only available to Enterprise programs, and a Sumo Logic integration built on webhooks; both log HackerOne events. They also include webhooks themselves and an AWS Security Hub integration that exchanges vulnerability findings with that service (Splunk, Sumo Logic, Webhooks, AWS Security Hub and Supported Integrations docs, read December 2026). HackerOne notes that not all integrations are available to all product and platform editions, and points to an entitlement overview that requires a login (not read).

The main data flow starts with a researcher submitting a report. The report is triaged and scored on the platform, then, once valid, pushed to the issue tracker where engineering works it. State changes can sync so the platform and the tracker stay aligned.

The API is the extension point for anything beyond the built-in integrations. It lets an organization pull reports, program data, and state into its own tooling, including a SIEM for correlation with other security events.

Data flowing out includes vulnerability detail and reproduction steps, which are sensitive. Route that flow only to the organization's own authorized systems and recipients, and keep the integration scoped to what the program needs.

## Adversary perspective

HackerOne is a disclosure channel rather than a control on an asset, so the adversary angle is abuse of scope and triage and the sensitivity of the report data it holds, kept honest. The defensive steps are in the "Hardening and secure use" section that follows.

### Scope, triage, and report-data risk

- Scope and authorization edges: a vague or over-broad scope can draw testing against systems the organization did not mean to expose, and a bad-faith reporter may probe out-of-bounds assets under cover of the program. A precise, current scope is what keeps activity authorized.
- Triage and disclosure pressure: duplicate and low-value noise can bury a real report, and a reporter may push for premature public disclosure or inflate severity for a larger reward, so triage integrity and consistent scoring matter.
- Sensitive report data: a valid report contains a working vulnerability and reproduction steps for an unpatched flaw. That detail is sensitive until a fix ships, and a leaked API token, for example one hard-coded into a script or committed to a repository ([CWE-798](https://cwe.mitre.org/data/definitions/798.html)), or over-broad access could expose the backlog of live weaknesses.

### Residual risk and own exposure

The platform finds issues but does not fix them, so an unpatched report is a known, documented exposure for as long as it stays open. Report data and program access concentrate sensitive detail, so tokens and roles belong in the review and monitoring scope, and findings should flow only to the organization's own authorized systems.

### Why it matters

Keep scope tight and current, protect report detail until remediation, and move valid findings into the same prioritization as internal results. See [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md) for tracking findings to closure and [the penetration testing methodology](/PENETRATION_TESTING_METHODOLOGY.md) for scope and authorization.

## Hardening and secure use

Protect the platform's API tokens. A token can read reports and program data and drive integrations, so scope each token to only what its integration needs. Administrative users create API tokens under Organization Settings, and each token inherits the permissions of its groups, so a token with no group selected has no access rights (API Tokens docs, read December 2026). The REST API authenticates with the token identifier and value over HTTP Basic, and a request the current plan's API access does not cover returns 403 (HackerOne API getting-started, read December 2026). Placing a token in a script or committing it to a repository risks exposure, a case of use of hard-coded credentials (CWE-798). Store tokens in a secrets manager and rotate them.

Define program scope precisely so testing stays authorized. Scope is what makes researcher activity legal and bounded. A vague or overly broad scope can invite testing against systems the organization did not intend to expose. State in-bounds and out-of-bounds assets clearly and keep the scope current.

Use role-based access so that managing programs, reading reports, and changing integrations are limited to the right people. Report detail is sensitive until a fix ships, and access to it should match that sensitivity.

HackerOne's documentation provides default Admin and Standard groups plus custom groups with configurable permissions (Groups and Permissions docs, read December 2026). Two-factor authentication has been mandatory since 29 July 2025 for users who do not sign in through SSO (Two-Factor Authentication docs, read December 2026). SAML single sign-on is set up by an organization administrator (Single Sign-On via SAML docs, read December 2026). IP allowlists restrict platform access to approved addresses and are configured by contacting HackerOne Support, and an audit log records changes and actions on a program (IP Allowlists and Audit Logs docs, read December 2026). HackerOne's pricing page lists role-based access control and SSO under the Professional edition and SCIM provisioning under Enterprise (HackerOne pricing page, read December 2026).

Treat the researcher relationship as part of secure use. Clear rules, prompt communication, and consistent reward decisions keep a program healthy and keep findings coming through the authorized channel rather than elsewhere.

## Where it fits in the program

HackerOne is the external-findings layer of the program. It adds human, attacker-style testing that automated scanners do not provide, and it gives outside finders a route that ends in the security team's queue rather than in public.

Its reports feed vulnerability management as rated, deduplicated findings that join the same prioritization and tracking process as internal results. Pentest-as-a-service adds structured testing on demand without standing up an in-house red team for every engagement.

HackerOne does not replace continuous internal scanning or static and dynamic application testing. It complements them by covering the issues that come from people probing the live attack surface, and its disclosure program is the standing channel for outside reports.

## Resources

- HackerOne Documentation
- HackerOne Help Center
- HackerOne API documentation

## Related pages

- [Platforms index](/platforms/README.md)
- [Vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Scanner platforms reference](/SCANNER_PLATFORMS_REFERENCE.md)
- [Incident response reference](/INCIDENT_RESPONSE_REFERENCE.md)
- [Snyk](/platforms/snyk.md)
- [Invicti](/platforms/invicti.md)

<!-- hub-links:start (written by scripts/build_hub_links.py from data/hub/tag_counts.json; do not edit) -->

On the Intelligence Hub: [HackerOne entries](https://teamstarwolf.github.io/intelligence-hub/#/explore?vendor=hackerone)

<!-- hub-links:end -->
