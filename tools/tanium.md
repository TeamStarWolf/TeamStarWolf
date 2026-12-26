# Tanium

*Tanium Inc. · Converged / Autonomous Endpoint Management (XEM/AEM): unified IT operations, patching, compliance and endpoint security on one real-time platform*

Tanium is a single-agent platform that unifies IT operations and security operations, giving real-time visibility and control over every managed endpoint at enterprise scale. Its linear-chain peer-to-peer architecture lets a central server query and act on hundreds of thousands of endpoints in seconds, which is the basis for its vulnerability, patch and compliance capabilities. Tanium's current positioning is Autonomous Endpoint Management (AEM), evolving the earlier Converged Endpoint Management (XEM) brand toward AI-driven, recommendation-and-automation-led operations. It solves the fragmentation and stale-data problem of running separate discovery, patch, vuln-scan, compliance and EDR tools.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Vulnerability management leads, and the endpoint management and security operations teams who run Tanium

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 13 min (3,035 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are working out what Tanium can do in the first days of a critical CVE, you need its telemetry to show a mitigation is holding, or you need its official documentation and repositories

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Vulnerability-mitigation role](#vulnerability-mitigation-role), [Validation & telemetry](#validation-amp-telemetry), [Documentation & repositories](#documentation-amp-repositories)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Endpoint Security Reference](/ENDPOINT_SECURITY_REFERENCE.md), [Enterprise Security Controls](/ENTERPRISE_SECURITY_CONTROLS.md), [Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Windows Hardening GPO Reference](/WINDOWS_HARDENING_GPO.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-16, added the November 2025 solution bundles and AWS Marketplace list prices (Core $5,250, Endpoint Management $3,000 and others), and dated Tanium Ask (15 October 2025), Tanium Atlas (GA 22 June 2026) and the ServiceNow integration ([#552](https://github.com/TeamStarWolf/TeamStarWolf/pull/552))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## Capabilities & architecture

**Core capabilities**
- Tanium Patch: OS patching for Windows, macOS and Linux with real-time deployment status
- Tanium Comply: vulnerability scanning (CVE) and configuration/compliance assessment (CIS, DISA STIG, custom benchmarks)
- Tanium Deploy: third-party application deployment and continuous software updating
- Tanium Discover: active and passive discovery of managed and unmanaged assets
- Tanium Asset: hardware/software inventory, auditing and CMDB enrichment
- Tanium Threat Response: EDR: detection, live investigation, hunting and response
- Tanium Enforce: endpoint policy/configuration enforcement (firewall, BitLocker, AppLocker, etc.)
- Tanium Impact: lateral-movement / privilege-exposure mapping
- Tanium Reveal: sensitive-data discovery (DLP-style)
- Tanium Integrity Monitor, Benchmark, Certificate Manager, SBOM: file integrity, config scoring, cert and software-bill-of-materials visibility
- Tanium Automate: no-code orchestration/workflow automation
- Tanium Ask: agentic AI assistant for natural-language troubleshooting and remediation (announced 15 October 2025 as Tanium Ask Agent, available to eligible Tanium Cloud customers in the U.S. Commercial and UK regions; presented at Converge 2025 in November 2025 as Tanium Ask)
- Tanium Performance: digital employee experience / endpoint performance monitoring
- Autonomous Endpoint Management (AEM) engine: AI recommendations, peer-success benchmarking and automated/zero-touch actions driven by customer risk thresholds

**Architecture & deployment.** Agent-based. A lightweight Tanium Client on each endpoint forms a dynamic 'linear chain' peer-to-peer ring per network segment, so queries and actions propagate endpoint-to-endpoint rather than each agent calling home: this is what delivers 15-second-scale answers across very large estates with minimal bandwidth and few collectors. Delivered as Tanium Cloud (vendor-hosted SaaS, now the default) or as a customer-managed on-prem/private-cloud Core Platform server. Modules are activated on the same agent/console (no per-capability agent). Zones/edge servers relay to endpoints that cannot reach the core directly.

**Editions & licensing.** Licensed per endpoint (seat), with modules grouped into solution bundles; included modules vary heavily by contract. Tanium's documentation publishes the current packaging (docs.tanium.com, "Tanium Solutions & Bundles (as of November 2025)", read 16 December 2026): the solutions are Core, Endpoint Management, Exposure Management, Security Operations and Endpoint Expansion, several with Standard/Plus tiers (Exposure Management also has an EASM tier, Endpoint Expansion covers Mobile and Operational Technology). For example, Endpoint Management Standard covers Patch, Deploy, Performance and the Connector for Microsoft Intune, and Plus adds Provision, Enforce and Investigate; Exposure Management Standard covers Comply and SBOM, and Plus adds Integrity Monitor and Reveal; Security Operations covers Threat Response and Impact. The "Client Management" bundle (Discover, Patch, Deploy, Asset, Performance, Enforce and Provision) is Tanium's pre-September 2023 packaging (docs.tanium.com, "Tanium Suites & Bundles (prior to September 2023)"). AEM / Autonomous IT is the overarching subscription framing, and new customers typically require a mandatory onboarding/deployment service.

Pricing is usually quote-based via sales/channel, but Tanium publishes list prices on AWS Marketplace (sold by Tanium Inc, as SaaS; read 16 December 2026). Two listings are priced per unit (the pricing tables give no unit size; AWS's generated listing summaries say a unit maps to a managed endpoint - confirm the unit with Tanium) on 1-, 12-, 24- or 36-month contracts, with longer terms billed as exact multiples of the monthly rate: "Tanium Inc Cloud" lists Tanium Core $5,250, Endpoint Management $3,000, Risk & Compliance $1,875 and Incident Response $1,875 per month, and "Tanium Inc On-Prem" lists $4,750, $2,750, $1,687.50 and $1,687.50 for the same four dimensions. A third listing, "Tanium Inc Atlas - Cloud - 0 to 1k EPs" (for organizations with 1,000 endpoints or fewer), is offered on 1- or 12-month terms at one set price for up to 1,000 endpoints with no per-device fees; its dimension cells show only token amounts (for example $0.001 per month), so the set price is not given on the listing. These marketplace dimension names (Core, Endpoint Management, Risk & Compliance, Incident Response) predate the current solution families above.

On the Microsoft Azure Marketplace, Tanium's 6 April 2022 announcement said customers could purchase and provision Tanium there and apply the spend to a Microsoft Azure Consumption Commitment (MACC). As of 16 December 2026 the marketplace's search on marketplace.microsoft.com lists several Tanium offerings - for example Tanium UK Cloud, Tanium Inc Cloud Appliance and Tanium Inc Cloud for Security - marked Azure-benefit (MACC) eligible.

**Key integrations.** ServiceNow (deep bi-directional ITSM/CMDB; Tanium Patch Management for ServiceNow IT Operations, announced 26 September 2024, enables end-to-end patch workflows - plan, schedule, approve and deploy patches directly from ServiceNow change records - and patches assets recorded in the ServiceNow CMDB, reporting through ServiceNow; the Tanium AI Agent for ServiceNow embedded in ServiceNow Now Assist, and zero-touch patching, were announced at Converge 2025, November 2025); Microsoft: Intune connector (added at Converge 2025, November 2025), Sentinel, Defender, Entra; SIEM/SOAR: Splunk, Microsoft Sentinel, Palo Alto Cortex XSOAR; Cloud: AWS, Azure, GCP asset/data flows; Identity: Active Directory / Entra ID; Flexera, Qualys and other vuln/asset tools via connect/feed.

**Differentiators**
- Real-time data at scale: seconds-fresh answers and actions across 100k+ endpoints via the linear-chain architecture, versus the stale snapshots of poll-and-aggregate tools
- Single agent, single platform converging ITOps + SecOps (discovery, inventory, patch, config, compliance, EDR, DEX): removes tool and data silos
- Acts as both the scanner and the remediator: it can patch/deploy/enforce on the same endpoints it assesses, closing the find-to-fix loop natively
- AEM: AI recommendations with peer-success rates and risk-threshold-gated automation for zero-touch patching and self-healing

**Limitations & considerations**
- Heavy, consultative deployment: the linear-chain model, network zoning and tuning demand expertise and services; not a quick turn-up
- Cost and packaging complexity: premium pricing and module bundling make it hard to know exactly what you are entitled to
- Not a dedicated best-of-breed vuln scanner: Comply covers CVE/config assessment but lacks the depth, breadth of signatures and app-level/DAST coverage of Tenable/Qualys/Rapid7 for some use cases
- EDR (Threat Response) is capable but generally rated behind CrowdStrike/Defender as a standalone best-of-breed EDR
- Agent-only: unmanaged/unagentable devices (many IoT/OT, appliances) need Discover plus other tooling; OT/PLC coverage (HMIs and PLCs seen through existing Tanium-managed endpoints, with no new hardware) is newer, added at Converge 2025 (November 2025)

## Vulnerability-mitigation role

Tanium is the fast-acting compensating/remediation control in the mitigation window: once a critical CVE is known, Comply identifies every affected (and crucially, every unknown/unmanaged) asset in near real time, and Patch/Deploy/Enforce apply the fix or a compensating configuration (disable a service, close a port via Enforce, remove/block a vulnerable app, deploy a vendor workaround script via Automate) across the whole estate within the same session, often hours, not weeks. Before a patch exists, Enforce and Automate deliver virtual-patch-style mitigations (config hardening, feature/registry changes, service disablement) and Threat Response detects exploitation attempts. The real-time loop means you can also validate that the mitigation actually landed on every endpoint.

**VM lifecycle:** Discover · Assess/Scan · Prioritize · Mitigate · Remediate/Patch · Validate · Monitor/Detect

**Framework mapping:** NIST CSF 2.0: IDENTIFY (asset/vuln inventory), PROTECT (patch, config enforcement), DETECT (Threat Response), RESPOND (remediation/containment); CIS Controls v8: 1 (Inventory of Enterprise Assets), 2 (Software Assets), 4 (Secure Configuration), 7 (Continuous Vulnerability Management), 10 (Malware Defenses), 12 (Network Infrastructure); MITRE ATT&CK mitigations: M1051 Update Software, M1053 Data Backup (n/a), M1042 Disable or Remove Feature/Program, M1035 Limit Access to Resource Over Network, M1026 Privileged Account Management, M1038 Execution Prevention

**In a critical-CVE scenario.** Hour 0-6: Comply runs an on-demand query to find every asset with the vulnerable software/version (including shadow/unmanaged devices surfaced by Discover), giving an exact, real-time blast radius for both the internet-facing app and cloud workloads. Hour 6-24: Enforce/Automate push an immediate compensating control (disable the vulnerable feature, block the port, remove the component, apply the vendor workaround), while Threat Response deploys IOCs/hunt queries to catch active exploitation. Hour 24-72: Patch/Deploy roll out the vendor patch in risk-ordered rings (internet-facing first) with live success telemetry, feeding ServiceNow change records; Comply re-scans to validate remediation reached 100% and flags stragglers for auto-remediation.

## Adversary perspective

Tanium drives real-time action across the whole estate at high privilege, so adversaries treat its agent both as a control to subvert and as a far-reaching foothold if the platform itself is taken. The detection and health-check guidance is in the "Validation & telemetry" section that follows.

### Evasion and tampering

- Agent tampering: with local admin, attackers try to stop the Tanium Client, block its registration, or degrade module tools so an endpoint stops answering while still appearing managed (ATT&CK T1685, Disable or Modify Tools).
- Abuse of the platform's own reach: Tanium can run commands, deploy packages and change config fleet-wide, so a compromised console, package path or operator account becomes a mass-execution capability an attacker covets.
- Blending with legitimate activity: exploitation can be timed to resemble normal Patch, Deploy and Enforce traffic, and Threat Response coverage depends on module tools being current.

### Residual risk

Real-time questions reflect only online endpoints, so offline or unagentable devices (much OT and IoT) under-count exposure. A platform able to act on every host is a concentration of privilege whose compromise is high-impact, which is why its servers and operator accounts belong in the patch and monitoring scope.

### Why it matters

A tester targets the console, package and operator access, not just individual agents; a defender guards those and watches for silent agents. See [the red team reference](/RED_TEAM_REFERENCE.md) and [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md).

## Validation & telemetry

**Log sources**
- Architecture: endpoints run the Tanium Client + module 'client extensions' (CX tools). Real-time answers come from linear-chain 'questions'; results that need history are kept in the Tanium Data Service (TDS) as registered/saved questions. Comply, Patch and Enforce each push their own sensors/questions.
- Comply: compliance findings (OpenSCAP / CIS-CAT / embedded engine against a SCAP or CIS benchmark) and vulnerability findings (CVE). Surfaced as Comply sensors and as the 'Tanium Comply (Findings)' Connect source.
- Patch: applicable / installed / needed patch lists, deployment (success/failure) status, and reboot status per endpoint.
- Enforce: per-policy enforcement status and policy 'Health' pages; 'action lock' condition shown in enforcement status since Enforce 1.6.
- Egress/collection: Tanium Connect is the forwarder. A connection is a scheduled job: SOURCE (Saved Question, Comply (Findings), Client Status, Question Log, Audit, Event) -> DESTINATION (syslog TCP/UDP, Socket Receiver, HTTP, Amazon S3, SIEM: Splunk via the Tanium app/add-on + HEC, Microsoft Sentinel, ArcSight, etc.). Audit Log -> SIEM is the STIG-expected path.
- SIEM add-ons: 'Tanium' app + 'Tanium Add-On (TA)' for Splunk; Chronicle/Sentinel default parsers exist for Tanium Comply.

**Telemetry format / transport.** JSON or CSV rows carried over syslog (RFC 5424-style header with bracketed structured data / key=value), Socket Receiver, HTTP, or S3; to Splunk via HEC. Column customization in Connect needs a current Connect version. Check the Connect documentation for your version (docs.tanium.com/connect) before planning on native CEF/LEEF output; a common pattern is to emit JSON/syslog and convert to CEF/LEEF in a stream processor (e.g. Cribl).

**Control-presence check (present & configured?).** Agent present/healthy: Tanium Client service ('Tanium Client' / TaniumClient) running and recently registered: check the 'Client Status' sensor / last-registration time (an endpoint that answers questions is online). Module capability present: the Comply/Patch/Enforce CX tools must be deployed to the endpoint (check tool version via sensors; Comply 2.22 explicitly warns vuln findings stop reporting until CX tools are upgraded). Control configured: Comply = a benchmark/SCAP assessment assigned to the computer group on a schedule and returning findings; Patch = patch lists + deployment schedules/maintenance windows assigned; Enforce = policy assigned to the group with enforcement status populated. Query route: ask a Saved Question in-console, or via the Tanium REST API (/api/v2 questions, saved_questions, results), the Tanium GraphQL API (Core 7.5+), or the Enforce API (documented since Enforce 1.5). Confirm the Patch/Enforce REST field, sensor and endpoint names for your version in your own console before coding against them.

**Validation signals (actually working?)**
- Comply (effective config): a finding for a specific Test ID / Rule ID (CCE) flips state=fail -> pass (compliant) with Expected vs Actual value columns matching and First Found vs Last Scan timestamps advancing. Those investigation columns (Test ID, expected, actual) were added to the Comply (Findings) Connect source in Comply 2.17: they are what distinguishes 'benchmark assigned' from 'setting actually applied on the box'.
- Patch (reachability removed): deployment status = Installed/success for the KB that fixes the CVE, reboot-pending satisfied, AND the KB drops out of the endpoint's 'needed patches' list. 'Deployed in a schedule' is NOT the effective signal; Installed + rebooted + no-longer-needed is.
- Enforce (enforced not pending): enforcement status = Enforced (not Pending/Failed) for the policy on that endpoint; the per-policy Health page / 'action lock' condition confirms the policy is actually applied, not merely targeted.

**Key events / fields / tables / APIs**
- Comply sensors / Connect columns (confirm exact names in console): 'Comply - Compliance Findings', 'Comply - Vulnerability Findings'; columns Test ID, Rule ID, State (pass/fail), Expected Value, Actual Value, First Found, Last Scan.
- Patch sensors (confirm names): 'Patch - Applicable Patches', 'Patch - Installed Patches', 'Patch - Needed Patches', reboot/pending-reboot status.
- Enforce: enforcement status field + action-lock condition; per-policy Health.
- Collection sources in Connect: Saved Question, Tanium Comply (Findings), Client Status, Question Log, Audit, Event.
- APIs: Tanium REST /api/v2 (questions/saved_questions/results), Tanium GraphQL API (Core 7.5+), Enforce API (since 1.5), Comply API. Splunk CIM target models: Change (patch state), Vulnerabilities, Compliance. Exact field/endpoint names drift by version; verify.

**Example queries**

*Presence + effectiveness of a benchmark control: which machines still FAIL a given CIS rule (non-compliant = control not applied).* (tanium)

```
Get Comply - Compliance Findings containing "fail" from all machines with Computer Group equals "Windows Servers"   // then drill the specific Test ID; sensor name may differ in your console
```

*Over Connect-forwarded Comply findings in Splunk: confirm a specific CIS rule moved from fail to pass fleet-wide (effective config).* (spl)

```spl
index=tanium sourcetype="tanium:comply:findings" rule_id="CCE-XXXXX" | stats latest(state) as state latest(actual_value) as actual by computer_name | where state="pass"
```

*Patch mitigation validation: endpoints that still NEED the KB fixing the CVE (non-empty = still vulnerable / patch not effective).* (tanium)

```
Get Patch - Needed Patches matching "KB5040000" from all machines   // empty result for a host = patch installed and no longer needed; confirm sensor name
```

**How it mitigates (mechanism).** Comply enforces/attests a secure configuration state (the OS setting that neutralizes the weakness) and Patch removes the vulnerable code by installing the vendor fix (reachability removal); Enforce pushes and continuously re-applies the policy. The observable proof is the finding flipping to compliant, the KB leaving the 'needed' list after a reboot, and enforcement status = Enforced.

**Logging gotchas**
- 'Findings returned' depends on CX/module tools being current: Comply 2.20.x and earlier can silently stop reporting vuln findings until tools are upgraded; a quiet feed can look like 'compliant' when it is actually 'not assessed'.
- Connect exports have known null First Found/Last Found dates and (in some releases) Remote Authenticated Scan findings exporting 0 rows: a blind spot that mimics 'no findings'.
- No verified native CEF: if your SIEM needs CEF/LEEF you must transform JSON/syslog downstream; mapping errors here corrupt the rule id/CVE fields analysts key on.
- Patch 'deployed' != 'installed+rebooted'; a pending-reboot host is still exploitable. Always pair deployment status with the needed-patch and reboot sensors.
- Real-time questions reflect only currently-online endpoints; use TDS/saved questions for an offline host's last-known state or you will under-count exposure.

## Documentation & repositories

_Official documentation & manuals_
- [Tanium Documentation Portal (current product docs)](https://docs.tanium.com)
- [Tanium Patch module guide](https://docs.tanium.com/patch/patch/index.html)
- [Tanium Knowledge Base (now hosts release notes, which are also available on docs.tanium.com; a site notice read 16 December 2026 states it will be decommissioned at the end of 2026)](https://kb.tanium.com)

_API & developer docs_
- [Tanium Developer Hub](https://developer.tanium.com)
- [Tanium API documentation (GraphQL API Gateway + Platform REST API; the full reference needs a Tanium login)](https://developer.tanium.com/apis/api_intro)

_GitHub (official)_
- [Tanium GitHub organization (github.com/tanium, four public repositories; GitHub does not mark it as a verified organization)](https://github.com/Tanium)

_Community / integration / detection repos_
- [pytan3 (newer Python client, docs on Read the Docs)](https://pytan3.readthedocs.io)

_Learning & reference_
- [Tanium blog and Tech Talks series](https://www.tanium.com/blog)
- [Tanium company / product overview](https://www.tanium.com/about)

> Note: Product documentation and user guides are consolidated on docs.tanium.com; kb.tanium.com is still live (read 16 December 2026), now hosting release notes, and carries a notice that both it and the release-notes link on the Tanium Resource Center (help.tanium.com) will be decommissioned at the end of 2026. Tanium now positions the GraphQL API Gateway as the preferred integration path over the older Platform REST API; module-specific REST docs are reached via help links inside the Tanium Console (auth required). Console and most API docs require a customer login. The pytan3 documentation links to github.com/tanium/pytan3, which is no longer a public repository; the tanium GitHub organization lists four public repositories.

## Current state (2025-26)

Tanium's current brand framing is Autonomous Endpoint Management (AEM), which it now extends as "Autonomous IT"; both evolve the prior Converged Endpoint Management (XEM) category. Tanium introduced the AEM category at its Converge conference (roadmap in November 2023, platform unveiled at Converge 2024 in November 2024) and reached general availability in early 2025. At Converge 2025 (November 17-20, 2025) Tanium debuted Tanium Ask (agentic AI for troubleshooting and remediation; first announced 15 October 2025 as Tanium Ask Agent); introduced the Tanium AI Agent for ServiceNow embedded in ServiceNow Now Assist; added, in a separate Tanium-ServiceNow partnership announcement, zero-touch patching and self-healing; added a Microsoft Intune connector; expanded Apple device coverage (Macs, iPhones and iPads); and added PLC/OT ICS management.

In 2026 Tanium introduced Tanium Atlas, its agentic "autonomous operating system" (first introduced May 2026; generally available 22 June 2026 for all commercial cloud and US Government customers), and its AWS Marketplace listing now describes the platform as "powered by Tanium Atlas"; Tanium's Atlas announcement does not state whether the Tanium Ask name continues within Atlas. Tanium Cloud (SaaS) is the default delivery. The company remains privately held, with co-founder Orion Hindawi reappointed CEO in August 2026. Exact per-contract module bundles still vary; verify specific entitlements against the customer's order form.

## Related pages

- [Endpoint Security Reference](/ENDPOINT_SECURITY_REFERENCE.md)
- [Enterprise Security Controls Reference](/ENTERPRISE_SECURITY_CONTROLS.md)
- [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Windows Hardening and GPO Reference](/WINDOWS_HARDENING_GPO.md)
- [Microsoft Defender for Endpoint & Vulnerability Management](/tools/microsoft-defender-endpoint.md)
- [CrowdStrike Falcon](/tools/crowdstrike-falcon.md)
- [Vendor Tool Pages](/tools/README.md)
- [Security Tool Documentation & Repositories](/SECURITY_TOOL_DOCUMENTATION.md)

---
*Generic reference. Confirm product facts, event IDs, fields and URLs against current vendor sources. Descriptive, not an endorsement.*
