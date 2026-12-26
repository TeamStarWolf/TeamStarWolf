# Invicti

*Invicti Security (PE-backed: Summit Partners majority since Oct 2021 $625M investment; Turn/River Capital remaining shareholder) · Application security testing (DAST/IAST) expanding to a full AppSec/ASPM platform*

Invicti is the umbrella brand uniting two pioneering DAST scanners - Netsparker (rebranded Invicti in 2022) and Acunetix - plus the Kondukto ASPM engine acquired in 2025. Its signature is proof-based scanning: when it finds a likely vulnerability it safely auto-exploits it to confirm the finding is real, cutting false positives. In 2025 it broadened from pure web-app scanning into a unified application security platform spanning DAST, SAST, IAST, SCA, API security, container and secrets scanning, and ASPM.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Vulnerability management leads, and the application security engineers who run Invicti

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 10 min (2,241 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are working out what Invicti can do in the first days of a critical CVE, you need its telemetry to show a mitigation is holding, or you need its official documentation and repositories

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Vulnerability-mitigation role](#vulnerability-mitigation-role), [Validation & telemetry](#validation-amp-telemetry), [Documentation & repositories](#documentation-amp-repositories)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md), [Application Security Testing](/APPSEC_TESTING_REFERENCE.md), [Web Application Security Reference](/WEB_APPLICATION_SECURITY_REFERENCE.md), [Snyk](/tools/snyk.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-16, restored the statement that the Praetorian integration filters on issue state, processing new and confirmed and excluding fixed and ignored, marking the four state names unverified as of December 2026 ([#543](https://github.com/TeamStarWolf/TeamStarWolf/pull/543))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## Capabilities & architecture

**Core capabilities**
- DAST - black-box dynamic scanning of web apps and APIs (both Invicti and Acunetix engines)
- Proof-Based Scanning / automated vulnerability verification - safely exploits to confirm real issues and minimize false positives
- IAST - Invicti 'Shark' and Acunetix 'AcuSensor' runtime agents that confirm which findings reach vulnerable code
- API security scanning (REST, SOAP, GraphQL)
- SAST (static analysis), SCA (software composition analysis / open source), container security, secrets scanning
- ASPM (Application Security Posture Management) powered by Kondukto - correlates and orchestrates findings across tools
- Authenticated scanning, CI/CD and issue-tracker integration, discovery/crawling of unknown web assets

**Architecture & deployment.** Delivered as SaaS (cloud) and on-prem/self-hosted. Core DAST scans from outside the application like an attacker (black-box). Optional IAST sensors (Shark/AcuSensor) deploy as lightweight agents inside the app runtime to improve coverage and confirmation. Scanners integrate into CI/CD pipelines and ticketing. The ASPM/Kondukto layer ingests and correlates findings from Invicti's own engines plus third-party AppSec tools. No inline production proxy - it is a testing tool, not a runtime WAF.

**Editions & licensing.** Commercial subscription. Invicti (ex-Netsparker) is pitched at enterprise scale/automation; Acunetix at smaller teams wanting a hands-on approach. Licensing is typically per-target/per-website or per-app-seat, tiered by number of targets and features; enterprise licensing for the broader platform. Pricing is quote-based (not publicly posted).

**Key integrations.** CI/CD: Jenkins, GitHub Actions, GitLab, Azure DevOps, Bamboo; Issue trackers: Jira, GitHub Issues, Azure Boards, ServiceNow; SIEM; WAF: can export virtual-patch rules to some WAFs; ASPM (Kondukto): ingests third-party SAST/SCA/DAST tools for consolidated posture.

**Differentiators**
- Proof-Based Scanning: auto-confirms exploitable vulns, dramatically reducing false positives and triage load
- Two mature, complementary DAST engines under one brand (Invicti + Acunetix) covering enterprise and SMB
- IAST (Shark/AcuSensor) adds grey-box confirmation and code-location detail to black-box findings
- 2025 expansion into DAST-first ASPM (Kondukto) correlating runtime-validated findings with broader AppSec data
- Strong at discovering and scanning large, sprawling web/API estates

**Limitations & considerations**
- DAST inherently covers only reachable/running app surface - gaps vs pure SAST for non-executed code paths
- Reviewers report friction configuring authenticated/complex SPA scans
- Two engines (Invicti vs Acunetix) can create overlap/confusion about which to deploy
- ASPM/SAST/SCA breadth is newer (post-2025 Kondukto) and less proven than the core DAST
- As a testing tool it finds and verifies vulns but does not itself block exploitation in production (needs WAF integration for virtual patching)

## Vulnerability-mitigation role

Invicti's VM role is Assess/Scan-Prioritize-Validate for the web/API layer: it finds application vulnerabilities, proves they are real (reducing noise), and pinpoints the vulnerable code via IAST so remediation is targeted. As a compensating control it supports virtual patching by exporting rules to integrated WAFs so a confirmed vuln can be blocked at the WAF while developers prepare a code fix - mitigating the exposure window before the patch ships. Re-scanning validates the fix or virtual patch.

**VM lifecycle:** Discover · Assess/Scan · Prioritize · Mitigate · Validate

**Framework mapping:** NIST CSF 2.0: Identify (app/API inventory), Protect, Detect; CIS Controls v8: 16 (Application Software Security), 7 (Continuous Vulnerability Management), 18 (Penetration Testing); MITRE ATT&CK mitigations: M1050 Exploit Protection, M1051 Update Software, M1016 Vulnerability Scanning; OWASP Top 10 / ASVS alignment for web findings

**In a critical-CVE scenario.** First 24-72h on a critical CVE in an internet-facing app: (1) run targeted Invicti/Acunetix DAST across the affected web apps and APIs to detect whether the vulnerable condition is present and reachable; (2) use Proof-Based Scanning and Shark/AcuSensor IAST to confirm exploitability and locate the vulnerable code; (3) prioritize confirmed, exploitable findings over theoretical ones; (4) export a virtual-patch/WAF rule to block exploitation while developers fix the code; (5) re-scan to validate the fix and feed results into ASPM for posture tracking. Cloud workload coverage is limited to its web/API surface - pair with a VM/CNAPP tool.

## Adversary perspective

Invicti finds vulnerabilities; it does not block them, so an adversary treats it as something to blind or outrun rather than evade at runtime, and the scanner itself holds stored application credentials and broad authenticated access, which makes it a target in its own right. The detection and tuning guidance is in the "Validation & telemetry" section that follows.

### Evasion and coverage gaps

- Unscanned surface: a DAST sees only what it can reach and crawl; single-page-app routes, unlinked endpoints, states behind complex workflows, and APIs absent from the provided schema go untested, so an absent finding is not proof of safety.
- Authenticated blind spots: areas behind a login are tested only when the scan's credentials and session handling hold; a dropped session or an un-provided role leaves that surface unexamined.
- Logic the scanner cannot model: proof-based scanning confirms injection-class flaws well, but business-logic abuse, broken access control, and authorization gaps ([CWE-862](https://cwe.mitre.org/data/definitions/862.html)) are largely outside what an automated crawler asserts; attackers also pace requests to resemble normal traffic.

### Residual risk and own exposure

A finding is not a fix: the vulnerability remains exploitable until code is changed or a compensating control is added, and a quiet or stale scanner leaves fresh exposure unseen. The scanner stores privileged scan credentials and its results are a map of exactly where the weak spots are ([CWE-798](https://cwe.mitre.org/data/definitions/798.html)), so its credential store, service account, and findings belong in the patch and monitoring scope.

### Why it matters

Knowing that coverage depends on crawl reach and valid authentication, and that logic flaws slip past automation, tells a tester to probe by hand where the scanner is blind and a defender not to read a clean report as a clean application. See [web application pentesting](/WEB_APPLICATION_PENTESTING.md) for the manual method and [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md) for turning findings into tracked remediation.

## Validation & telemetry

**Log sources**
- Invicti Platform / Invicti Enterprise (cloud or on-prem) and Invicti Standard (desktop).
- Invicti Enterprise REST API (HTTP Basic auth: user ID and API token) for scans and issues; a documented Scan REST API accepts OpenAPI3/Swagger2/RAML/WADL/Postman definitions for API scanning.
- Webhooks and send-to integrations (Jira, ServiceNow, etc.); report exports with a 'confirmed issues only' option (PDF/HTML, not JSON).
- Third-party pull (e.g. the Praetorian integration) reads scan results via the REST API and filters on issue state, processing 'new'/'confirmed' and excluding 'fixed'/'ignored'. These four state names are unverified: Praetorian's integration article and changelog require a sign-in (checked 2026-12-16).

**Telemetry format / transport.** JSON over REST API + webhook POST payloads; report exports (PDF/HTML/XML/JSON). The /api/1.0/ paths are the Invicti Enterprise API, whose definition is public (netsparkercloud.com/swagger/docs/v1, HTTP Basic auth). The newer Invicti Platform API (base platform.invicti.com, with EU and CA regions, X-Auth header) manages vulnerabilities through its Inventory API (GET /api/inventory/v1/vulnerabilities, filtered by status). For the Platform API, Invicti keeps request and response details in the interactive Swagger opened from the API-key page.

**Control-presence check (present & configured?).** DAST confirms an app-layer control is present by actually exercising it. Invicti's Proof-Based Scanning issues a safe exploit and attaches PROOF (e.g. echoed command output / extracted data) when a finding is Confirmed. Issue statuses (Invicti Enterprise): Present (default on discovery), Accepted Risk, False Positive, Fixed (Unconfirmed), Fixed (Confirmed), Fixed (Can't Retest), Ignored; on Invicti Platform, Present, Fixed (Confirmed), Fixed (Unconfirmed), Revived, Ignored and False Positive map to open, fixed, fixedUnconfirmed, reDiscovered, ignored and falsePositive, while Accepted Risk, Fixed (Can't Retest) and Scanning have no Invicti Platform status of the same name. A WAF / input-validation / auth control being present and effective shows up as Invicti's attack being neutralized so the issue is NOT confirmed (or moves to Fixed (Confirmed) on retest).

**Validation signals (actually working?)**
- Retest -> 'Fixed (Confirmed)': when an issue is marked Fixed (Unconfirmed), Invicti Enterprise retests the fix automatically; if the vulnerability is gone it closes as Fixed (Confirmed) = the fix / WAF rule actually stops the attack (verified, not merely deployed); otherwise the task is reassigned to the original user and the status returns to Present.
- 'Rediscovered' / 'Revived' status = a previously-fixed issue reappears on a later scan = the mitigation regressed or was removed.
- 'Confirmed'=true + a proof artifact on a still-OPEN (Present) issue = the control is absent or ineffective at the app layer.
- CONFIGURED vs VERIFIED line: Fixed (Unconfirmed) = remediation reported but NOT retested; Fixed (Can't Retest) = Invicti could not verify - neither should be treated as mitigated. Only Fixed (Confirmed) is proof.

**Key events / fields / tables / APIs**
- Issue State strings (Invicti Enterprise API definition, IssueSummaryListModel State enum): Present, FixedUnconfirmed, FixedCantRetest, FixedConfirmed, Revived, Scanning, Ignored, AcceptedRisk, FalsePositive.
- Per-issue: confirmed flag, severity, vulnerability type / CWE, proof/evidence content, retest scan status.
- Scan REST API (scan create/status, API-definition import). A scan retest is launched via the API (Enterprise POST /api/1.0/scans/retest, Platform POST /api/inventory/v1/retest); an issue-level retest is triggered in the UI by marking an issue Fixed (Unconfirmed) under the Issues menu.
- Field names are documented: the IE-to-IP API upgrade reference maps Enterprise FirstSeenDate/LastSeenDate/State/LatestVulnerabilityIsConfirmed to Platform firstSeen/lastSeen/status/confirmed (and confirmedByHuman); beyond the endpoints and mapped fields it documents, the Platform Swagger is the source of truth for request and response details.

**Example queries**

*List issues and keep those still in an exploitable state - State Present and confirmed - to show controls are NOT yet effective* (Invicti Enterprise REST API; paths and fields per the public API definition, read 2026-12-16)

```
GET https://<enterprise-host>/api/1.0/issues/allissues?page=1&pageSize=200
  (Authorization: Basic <base64 of USERID:API-TOKEN>)
  page through AllIssuesApiResult (increment page while HasNextPage is true)
  and from each List keep issues whose State is "Present" and
  LatestVulnerabilityIsConfirmed is true
```

*Validate a fix for one vulnerability (Fixed (Confirmed) if verified gone, otherwise reassigned and back to Present)* (Native UI)

```
Issues > To Do (or All Issues) > open the issue > set status to
Fixed (Unconfirmed); Invicti Enterprise retests automatically (the issue
moves to Issues > Waiting for Retest). If the vulnerability is gone it is
closed as Fixed (Confirmed); otherwise the task is reassigned to the original
user and the status returns to Present. Non-retestable issues cannot be
retested and can be set to Fixed (Can't Retest).
```

*Alert when a confirmed issue regresses after a reported fix* (SPL (over forwarded Invicti webhook/issue JSON))

```
index=appsec sourcetype=invicti:issues (state="Revived" OR state="Rediscovered") | stats latest(_time) as seen by target_url vuln_type severity
```

**How it mitigates (mechanism).** Invicti is an active oracle at the application layer: a retest fires the same proof-based attack through the live app/WAF, so an issue moving to Fixed (Confirmed) means the attack path is now blocked inline (WAF signature, input validation, or patched code). The observable is the state transition plus the disappearance of the proof artifact, not a configuration claim.

**Logging gotchas**
- Fixed (Unconfirmed) and Fixed (Can't Retest) are NOT verification - only Fixed (Confirmed) proves the control works. Auth-gated apps often fall into Can't Retest when login/logout isn't set for the retest profile.
- A WAF that blocks only the specific probe can produce Fixed (Confirmed) while the underlying code is still vulnerable (virtual patch vs real fix) - DAST confirms the attack PATH is closed, not that the bug is gone.
- Invicti publishes the Platform API sections (Inventory, DAST, Reports and more), regional base URLs and the Enterprise-to-Platform field and status mapping. The Enterprise vulnerability schema and field names are in its public definition; for Invicti Platform the mapped fields are documented and the Swagger is the source of truth for the rest of its request and response details. A Platform webhook that fires specifically on 'confirmed issue' is not clearly documented; Invicti Standard's send-to webhook is a manual per-issue action.
- The 'confirmed issues only' report export is PDF/HTML, not a JSON feed.

## Documentation & repositories

_Official documentation & manuals_
- [Invicti documentation site](https://docs.invicti.com)
- [Invicti Platform docs (Invicti Platform 'ip' section)](https://docs.invicti.com/ip/)
- [Acunetix product manual (Standard & Premium)](https://www.acunetix.com/support/docs/wvs)
- [Invicti AppSec (ASPM / Acunetix integration guides)](https://docs.invicti.com/appsec/)
- [Invicti Support / Help Center](https://www.invicti.com/support)

_API & developer docs_
- [Invicti Platform API: getting started](https://docs.invicti.com/ip/category/platform-api)
- [Get your Invicti Platform API key](https://docs.invicti.com/ip/s1-get-your-api-key)
- [Access API documentation (Swagger UI from user settings)](https://docs.invicti.com/ip/access-api-documentation)
- [Acunetix API usage articles: (examples; no formal standalone REST reference published)](https://www.acunetix.com/blog/)

_GitHub (official)_
- [Invicti Security GitHub organization](https://github.com/Invicti-Security)
- [brainstorm: LLM-assisted web fuzzing (ffuf wrapper)](https://github.com/Invicti-Security/brainstorm)
- [netsparker-custom-security-checks: custom checks for Netsparker/Invicti](https://github.com/Invicti-Security/netsparker-custom-security-checks)
- [netsparker-cloud-scan-plugin: Jenkins plugin to trigger Enterprise scans](https://github.com/Invicti-Security/netsparker-cloud-scan-plugin)
- [invicti-platform-onprem-tools: on-prem deployment tooling](https://github.com/Invicti-Security/invicti-platform-onprem-tools)

_Community / integration / detection repos_
- Acunetix/Invicti CI integrations are mostly first-party (Jenkins, Azure DevOps, GitHub) under the Invicti-Security org; few notable independent community repos exist for this commercial DAST.
- [jenkinsci/netsparker-cloud-scan-plugin (upstream Jenkins plugin index)](https://plugins.jenkins.io/netsparker-cloud-scan/)

_Learning & reference_
- [Invicti blog](https://www.invicti.com/blog/)
- [Acunetix blog](https://www.acunetix.com/blog/)
- [Invicti web security resources / learning center](https://www.invicti.com/learn/)

> Note: Invicti Security owns both Acunetix and Netsparker; 'Netsparker' was rebranded to 'Invicti'. Documentation is split: docs.invicti.com covers the modern Invicti Platform (the 'ip' path), while acunetix.com/support/docs covers the standalone Acunetix scanner. The Platform API is OpenAPI/Swagger and the full reference is only reachable after authenticating and generating an API key (Inventory, DAST, Reports API sections; regional base URLs for SaaS). Acunetix tokens are shown only once on generation; default on-prem port is 3443.

## Current state (2025-26)

Invicti acquired Kondukto (announced August 14 2025), which Invicti calls the pioneer of the first ASPM solution, to deliver proof-based ASPM, and now markets a unified platform spanning DAST, SAST, IAST, SCA, API security, secrets, container security and ASPM. Ownership: Summit Partners majority (since Oct 2021 $625M growth investment), Turn/River Capital remains a shareholder - NOT Third Rock (that is an unrelated biotech VC). Netsparker->Invicti rebrand was March 2022; Acunetix remains a distinct SMB-oriented product line under Invicti.

## Related pages

- [Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md)
- [Application Security Testing](/APPSEC_TESTING_REFERENCE.md)
- [Web Application Security Reference](/WEB_APPLICATION_SECURITY_REFERENCE.md)
- [Snyk](/tools/snyk.md)
- [HackerOne](/tools/hackerone.md)
- [Vendor Tool Pages](/tools/README.md)
- [Security Tool Documentation & Repositories](/SECURITY_TOOL_DOCUMENTATION.md)

---
*Generic reference. Confirm product facts, event IDs, fields and URLs against current vendor sources. Descriptive, not an endorsement.*
