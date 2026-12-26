# Zafran Security

*Zafran Security (Israeli startup; backed by Sequoia, Cyberstarts, Menlo Ventures, Cisco Investments, American Express Ventures) · Threat/continuous exposure management (CTEM) with control-aware risk mitigation*

Zafran is a Threat Exposure Management platform built around a core thesis that most risk assessments ignore the compensating controls an organization already owns. It correlates vulnerabilities and exposures with existing security controls (EDR, WAF, firewall, IPS, email security, etc.) to determine what is actually exploitable and reachable, then mobilizes those existing controls to mitigate risk in the window before a patch lands. It is positioned as agentless and tool-agnostic, sitting on top of the stack a customer already has.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Vulnerability management leads, and the exposure management analysts who run Zafran Security

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 10 min (2,404 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are working out what Zafran Security can do in the first days of a critical CVE, you need its telemetry to show a mitigation is holding, or you need its official documentation and repositories

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Vulnerability-mitigation role](#vulnerability-mitigation-role), [Validation & telemetry](#validation-amp-telemetry), [Documentation & repositories](#documentation-amp-repositories)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Vulnerability Prioritization Reference](/VULNERABILITY_PRIORITIZATION_REFERENCE.md), [CTEM Reference](/CTEM_REFERENCE.md), [Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Tenable](/tools/tenable.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-16, the September 2024 round corrected from about $70M to a $40M round led by Sequoia, AWS Marketplace add-on prices added ($10,000 and $5,000 a month), Google Threat Intelligence confirmed via the August 2026 Attack Chain Killswitch, and the GitHub org corrected to four repos ([#541](https://github.com/TeamStarWolf/TeamStarWolf/pull/541))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## Capabilities & architecture

**Core capabilities**
- AI-native Exposure Graph - maps relationships among assets, weaknesses, controls and attacker movement; surfaces choke points where attack paths converge
- Exploitability analysis weighing runtime presence, internet reachability, exploitation-in-the-wild, asset criticality, and existing control mitigations
- Mitigate module - uses already-deployed controls to reduce exploitability; maps exposures to compensating controls and can push/adjust mitigation policies to those controls
- Aggregation of vuln/finding data from existing scanners (Tenable, Qualys, Rapid7, CrowdStrike, Wiz, etc.)
- Threat intelligence enrichment via Google Threat Intelligence (Zafran's Attack Chain Killswitch, launched in collaboration with Google Threat Intelligence in August 2026)
- Agentic Exposure Management (2025) - autonomous agents to identify vulnerabilities and take mitigation steps, reducing remediation from weeks to hours
- Exposure-window shrinking / prioritization before patching begins

**Architecture & deployment.** SaaS, agentless. Connects via API/read integrations to existing scanners, cloud providers, EDR/XDR, network and email security controls. It ingests findings and control configurations rather than deploying its own sensors, then builds the Exposure Graph in the cloud. For mitigation it can push policy changes to the customer's existing controls. No appliance, no inline proxy of its own.

**Editions & licensing.** Enterprise SaaS subscription sold to large enterprises (multiple Fortune 500 customers). On AWS Marketplace (sold by Zafran) the core Zafran Exposure Management is custom-quoted ('Request a private offer'), while the two add-ons are contract-priced - Zafran Autonomous Workflows at $10,000/month and Zafran Discover at $5,000/month (1-month list prices). Discover's 12/24/36-month contracts are marked 'save up to 17%'; Autonomous Workflows' longer terms show no discount. Zafran's listing says Discover specifically is 'priced on scanned assets rather than total inventory'; the exact per-unit entitlement is not stated and AWS leaves it to the vendor. zafran.io itself shows only a demo request, no pricing (checked 2026-12-16).

**Key integrations.** Vulnerability scanners: Tenable, Qualys, Rapid7; CNAPP/cloud: Wiz and cloud-native services; EDR/XDR: CrowdStrike and others; Network/perimeter controls: WAF, firewall, IPS; Email security controls; Threat intel: Google Threat Intelligence (via the Attack Chain Killswitch collaboration); SIEM/SOAR and ticketing for remediation workflow.

**Differentiators**
- Control-aware risk: explicitly factors in compensating controls the org already owns, so a 'critical' CVE already blocked by EDR/WAF is deprioritized
- Mitigation-first rather than patch-first - actively mobilizes existing controls to close exposure windows
- Exposure Graph choke-point analysis to break many attack paths with one mitigation
- Agentless, fast time-to-value; no new sensors
- Zafran positions itself as the only vendor covering the full exposure-management lifecycle in one platform and cites Gartner's 'Emerging Tech: Top Funded Startups for Preemptive Exposure Management' (April 2026); the 'full lifecycle' wording is Zafran's own, not Gartner's

**Limitations & considerations**
- Young company (emerged from stealth 2024) - smaller install base and less independent validation than incumbents
- Much positioning is vendor-published; independent performance benchmarks are scarce
- Depends entirely on the quality/coverage of the customer's existing tools and controls it reads - blind spots propagate
- Pushing mitigation policies to third-party controls requires trust and change-management maturity; risk of misconfiguration
- Not a scanner or patch engine itself - it is an analytics/orchestration overlay

## Vulnerability-mitigation role

This is the case-study exemplar for mitigation-as-compensating-control. Zafran's entire model is to mitigate exposure in the window before/if a patch lands by identifying which existing controls already neutralize a vulnerability and by pushing new mitigating policies (block rules, EDR policy, segmentation, WAF virtual patch) to those controls. It reframes VM from 'patch everything' to 'what is truly exploitable given my controls, and what mitigation closes it fastest.'

**VM lifecycle:** Discover · Assess/Scan · Prioritize · Mitigate · Validate · Monitor/Detect

**Framework mapping:** NIST CSF 2.0: Identify, Protect (compensating controls), Detect, Respond (mitigation); CIS Controls v8: 7 (Continuous Vulnerability Management), 4 (Secure Configuration), 13 (Network Monitoring/Defense), 12 (Network Infrastructure); MITRE ATT&CK mitigations: M1031 Network Intrusion Prevention, M1037 Filter Network Traffic, M1030 Network Segmentation, M1050 Exploit Protection, M1051 Update Software (one option among mitigations)

**In a critical-CVE scenario.** First 24-72h on a critical CVE in an internet-facing app + cloud workload: (1) Exposure Graph instantly identifies affected assets from already-ingested scanner/cloud data; (2) determines true exploitability via internet reachability, runtime presence and in-the-wild exploitation; (3) checks which existing controls (WAF, EDR, IPS, cloud SG) already mitigate it and flags residual exposure; (4) for still-exposed assets, recommends or (agentically) pushes a mitigating policy to existing controls - a virtual patch/block rule - to close the window before the vendor patch is deployed; (5) tracks the shrinking exposure and validates mitigation.

## Adversary perspective

Zafran reads from every security control in the stack and can push mitigation policy back to them, so to an adversary it is a concentrated map of exposure and a lever over other controls rather than something to defeat directly. The detection and validation guidance is in the "Validation & telemetry" section that follows.

### Evasion and bypass

- Credential and access theft: the platform holds API read access to scanners, EDR, WAF, firewalls and identity providers, and can write policy to them, so stealing its API key or connector credentials yields a broad view and, potentially, control (ATT&CK T1552, Unsecured Credentials; T1078, Valid Accounts).
- Blind-spot abuse: Zafran's verdict is only as good as the controls it ingests, so a stale or missing connector shows "no mitigation available" or a false coverage gap an attacker can exploit.
- Trusting detect-only: a control that is present but not in block mode does not reduce real exploitability, even where the graph might imply coverage.

### Residual risk

Zafran enforces nothing itself: it correlates and recommends, so a mis-synced control or an un-pushed mitigation leaves the exposure open. Its aggregated findings and its write access to other tools make it a high-value target that belongs in the patch and monitoring scope.

### Why it matters

A tester goes after the platform's keys and the controls it trusts; a defender vaults those credentials, keeps connectors fresh, and verifies block mode rather than mere presence. See [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md) and [the red team reference](/RED_TEAM_REFERENCE.md).

## Validation & telemetry

**Log sources**
- Agentless, API-based platform: inbound connectors pull from vulnerability scanners (Tenable, Qualys, etc.), EDR/XDR (CrowdStrike Falcon, Trend Micro XDR, Microsoft Defender), WAF/network controls, and identity providers (Okta, Entra ID).
- Outbound/consumption: Zafran REST API (requires a Zafran API key + active SaaS subscription), and the ServiceNow store app that matches Zafran Assets to the CMDB and imports Zafran findings as Vulnerable Items; plus ticketing/SOAR routing.
- Primary analyst surface for control evidence = the Zafran console + Zafran API; secondary = ServiceNow VR fields it writes.

**Telemetry format / transport.** JSON over REST API (API-key auth); ServiceNow records via the certified Zafran VR app (the ServiceNow Store shows a 'Certified App' badge, sold by Zafran Security Inc). Zafran publishes no syslog/CEF/OCSF schema - its docs are behind a customer login (docs.zafran.io, checked 2026-12-16) - so treat output as API/JSON pulled into ITSM/SOAR.

**Control-presence check (present & configured?).** Zafran's entire purpose is answering 'is a compensating control present and covering this asset?'. Per asset/finding it exposes: Mitigative Factors (which deployed control mitigates the finding), security-control COVERAGE-GAP detection (assets missing an EDR agent or running an outdated/vulnerable agent), Internet-Facing Evidence (reachability), and identity misconfigurations (e.g. a root user without MFA, read from the connected IdP). Query the Zafran API (or the Zafran fields in ServiceNow) to see whether a given asset/CVE has a mapped mitigative control vs a coverage gap.

**Validation signals (actually working?)**
- Recalculated 'Applicable Risk Score' that drops when a connected control is in BLOCK/PREVENT mode for that CVE's technique - this is Zafran's explicit 'configured vs actually enforcing' signal (a detect-only control is 'present' but does NOT reduce applicable risk).
- 'Mitigative Factors' evidence naming the specific enforcing control (e.g. Trend Micro XDR virtual-patch / EDR exploit-prevention) covering the CVE - one control action can be shown mitigating many findings/assets at once (Zafran markets ~1,251 findings mitigated by a single XDR action).
- Coverage-gap findings closing once an asset gains the missing agent/control = control now present.
- Zafran Remediation Items (ZRIs) consolidating many vulnerabilities into one remediation unit, written to ServiceNow Vulnerable Items.

**Key events / fields / tables / APIs**
- ServiceNow-surfaced objects (documented): Zafran Assets (CMDB match), Zafran findings carrying 'Mitigative Factors', 'Internet-Facing Evidence', and a recalculated 'Applicable Risk Score'; Zafran Remediation Items (ZRIs) -> ServiceNow Vulnerable Items (VIT).
- Auth: Zafran API key.
- Zafran publishes no public REST API reference: docs.zafran.io and api.zafran.io require a customer login (Descope auth gate, checked 2026-12-16), so endpoint paths and JSON field names come from the tenant's authenticated API docs, not a public source.

**Example queries**

*Pull findings that have a mitigative control so you can report mitigated-by-control vs needs-patch* (API/REST; illustrative shape only - Zafran publishes no public API reference, so paths and parameters are not canonical)

```
GET https://<tenant>.zafran.io/api/.../findings
  ?has_mitigative_factor=true&applicable_risk=lt:medium
  (Authorization: Bearer <ZAFRAN_API_KEY>)
  -- illustrative only: Zafran publishes no public API reference, so the
  -- path and parameter names are not canonical
```

*List Vulnerable Items whose applicable risk was reduced by a block-mode control* (ServiceNow (query the imported Zafran VR data))

```
sn_vul_vulnerable_item:
  zafran_mitigative_factors ISNOTEMPTY
  ^ zafran_applicable_risk_score < zafran_base_risk_score
  -- field names are illustrative: the Zafran VR app's import mapping is
  -- not publicly documented; confirm in the instance dictionary
```

**How it mitigates (mechanism).** Zafran blocks nothing itself; it correlates your already-deployed controls to each exposure to prove reachability removal or compensating-control coverage. When a connected EDR/WAF is actively enforcing (block mode) against the CVE's exploitation technique, Zafran flags the finding as mitigated and lowers its applicable risk, so the observable is the mitigative-factor evidence + the risk delta, not a patch on the host.

**Logging gotchas**
- A control shown as 'present' in detect-only mode does NOT reduce applicable risk - the block/prevent mode check is exactly the 'configured != enforcing' line, so always verify the control's enforcement mode, not just its deployment.
- Accuracy is entirely a function of integration depth; a missing or stale upstream connector creates a blind spot that can look like 'no mitigation available' or a false coverage gap.
- No public API schema and no independent validation of the risk-scoring math exist (public material is vendor marketing plus the ServiceNow app listing), so field names are not canonical in public and should come from the tenant.
- Zafran reflects the state of the controls it ingests, so its 'mitigated' verdict is only as fresh as the last sync from the EDR/WAF/scanner it reads.

## Documentation & repositories

_Official documentation & manuals_
- [Zafran Threat Exposure Management Platform (product overview)](https://zafran.io/platform)
- [Zafran homepage](https://zafran.io)
- [Zafran resource library (whitepapers, briefs)](https://www.zafran.io/whitepaper)

_API & developer docs_
- [Zafran Security API profile (third-party index, API Evangelist)](https://providers.apievangelist.com/providers/zafran-security/) - no public first-party API reference: docs.zafran.io and api.zafran.io require a customer login (Descope, checked 2026-12-16)

_GitHub_
- [github.com/ZafranSecurity](https://github.com/ZafranSecurity): a public org (created 2022-11-20, 4 public repos as of 2026-12-16). It is **not** a GitHub-verified org and is not linked from zafran.io, so its provenance is content-based (one repo describes itself as "the official source of Zafran Security's Collector Helm chart"); treat as likely-official but unverified.
- zafran-custom-integrations-public (dated record): this repo was public on 2026-10-13 (when this library's commit e1b3cf90 recorded the details below) and returned 404 on 2026-12-16; no archived copy was found (the Wayback Machine's availability lookup has no snapshot for it), so the details below are a dated record that can no longer be checked. As read on 2026-10-13 the repo (MIT-licensed) held the Starlark runner for Zafran custom integrations, and its README and `genericimport.proto` were the closest thing to a public Zafran API/data-model reference - the `zafran` module (`collect_instance` / `collect_vulnerability` / `flush`, 100k and 1M per-flush limits), the `IdentifierType` enum (AWS_EC2_INSTANCE_ID, TENABLE_UUID, CROWDSTRIKE_AID, WIZ_GRAPH_ENTITY_ID, TANIUM_ID, ZSCALER_DEVICE_ID, DEFENDER_MACHINE_ID, QUALYS_ASSET_ID, …), and the `ScanType` taxonomy (INFRASTRUCTURE, SCA, EASM, CLOUD_MISCONFIGURATIONS, SAST, DAST_WAS, SECRETS, IAC, DSPM, COMPLIANCE, PENTEST_BUG_BOUNTY).
- [zafran-collector-helm-chart](https://github.com/ZafranSecurity/zafran-collector-helm-chart) (MIT): the collector Helm chart (self-described as the official source).
- [securingthefrontier](https://github.com/ZafranSecurity/securingthefrontier): a Zafran-run "Securing the Frontier" content site (GitHub Pages, served at securingthefrontier.com).
- The org's other two repos are a fork of OWASP Juice Shop and a copy of Chainlit, not Zafran product.

_Community / integration / detection repos_
- No notable community repositories specific to Zafran were found (product is closed/SaaS with marketplace-based integrations rather than open-source tooling).

_Learning & reference_
- [Zafran blog & resources](https://www.zafran.io/learn)
- [AWS Marketplace listing](https://aws.amazon.com/marketplace/pp/prodview-3fcfd4kifsf7k)
- CrowdStrike Marketplace / Trend Micro partner platform listings (integration references)

> Note: Zafran is a newer (venture-backed) AI-native Continuous Threat Exposure Management (CTEM) / mitigation platform. There is no public developer documentation site and no public first-party API reference: docs.zafran.io and api.zafran.io load a customer login (Descope auth gate, checked 2026-12-16), and integration setup requires vendor engagement. A public integration data-model repo (zafran-custom-integrations-public, with a schema and a Starlark runner) existed when this page was first written, but it now returns 404 and the ZafranSecurity org holds only four repos (the collector Helm chart, the Securing the Frontier site, a fork of Juice Shop and a copy of Chainlit), so that artifact is no longer public. Integrations (Cyera, CrowdStrike, Trend Micro, Jira, ServiceNow VR, SOAR) are configured in-product rather than via open-source repos. Treat vendor exploitability/mitigation claims (e.g. '90% of critical vulns not exploitable') as marketing until validated.

## Current state (2025-26)

Series C of $60M led by Menlo Ventures announced Dec 2 2025 (Sequoia and Cyberstarts participated), bringing total funding to $130M. Zafran's own site carries no announcement for the September 2024 round, but it was reported as a $40M round led by Sequoia Capital's growth fund with all existing investors (CTech, 8 Sep 2024); with the March 2024 'emerges from stealth' round (over $30M, Sequoia and Cyberstarts) and this Series C, the three make up the $130M total. Cisco Investments (July 2026) and American Express Ventures (February 2026) later made separate strategic investments. A 2025 'State of Threat Exposure Management' report was published, and a 2026 edition, 'The 2026 State of Threat Exposure Management', followed. The platform is now marketed as 'Agentic Exposure Management' built on the AI-native Exposure Graph; the Series C release says Zafran doubled its valuation and more than tripled ARR since the prior round. Zafran's Attack Chains feature is enriched with Google Threat Intelligence (launched as the Attack Chain Killswitch in collaboration with Google Threat Intelligence, August 2026).

## Related pages

- [Vulnerability Prioritization Reference (SSVC, KEV, EPSS)](/VULNERABILITY_PRIORITIZATION_REFERENCE.md)
- [Continuous Threat Exposure Management (CTEM) Reference](/CTEM_REFERENCE.md)
- [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Tenable](/tools/tenable.md)
- [Wiz](/tools/wiz.md)
- [Vendor Tool Pages](/tools/README.md)
- [Security Tool Documentation & Repositories](/SECURITY_TOOL_DOCUMENTATION.md)

---
*Generic reference. Confirm product facts, event IDs, fields and URLs against current vendor sources. Descriptive, not an endorsement.*
