# Tenable

Tenable is an exposure management vendor whose products scan for vulnerabilities, misconfigurations, and exposures across endpoints, web applications, cloud, and identity. The portfolio centers on Tenable One, an exposure management platform that aggregates findings from the individual products. Licence tier and module entitlement decide which products and data sources are in force for a given account. This page describes the products at a general level and does not describe any specific organization's deployment.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Vulnerability management leads and analysts who run, tune or assess Tenable

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 6 min (1,457 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Tenable for vulnerability and exposure management, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md), [Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Qualys](/platforms/qualys.md), [Rapid7 InsightVM](/platforms/rapid7-insightvm.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-16, the Tenable One Vulnerability Management name history rested on the release notes (formerly Tenable.io) rather than a redirect, the alternate name Tenable Vulnerability Management noted, and Nessus Agents renamed to Tenable Agents (the renamed Nessus Agent) ([#526](https://github.com/TeamStarWolf/TeamStarWolf/pull/526))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Tenable sits in the vulnerability management and exposure management part of a security program. It identifies weaknesses before an attacker can use them, then helps rank and track remediation. The products share a finding model built on plugins, so results from different scan types read consistently.

Tenable One is the platform layer. It pulls asset and finding data from the operational products into a shared asset inventory and exposure view. Teams use it to prioritize across many asset classes rather than one scan at a time.

The operational products include Tenable One Vulnerability Management (formerly Tenable.io; Tenable also uses the name Tenable Vulnerability Management), the Tenable Nessus scanner, Tenable One Web App Scanning, Tenable One Cloud Exposure (formerly Tenable Cloud Security), and Tenable One Identity Exposure. Each covers a different surface, and each feeds the shared model.

## Architecture and how it works

Tenable One Vulnerability Management runs as a cloud-hosted service. Data collection happens through scanners and agents that report findings back to the platform. Scanners can be cloud-hosted by Tenable or deployed as on-premises scanner appliances for internal networks.

Nessus is the scan engine. It runs the plugin checks that detect vulnerabilities, missing patches, and misconfigurations. Tenable Agents (the renamed Nessus Agent) install on hosts and scan locally, which suits laptops and systems that are not always reachable over the network.

Tenable One Web App Scanning performs dynamic testing of running web applications. Tenable One Cloud Exposure reads cloud provider configuration and workloads. Tenable One Identity Exposure analyzes Active Directory and Entra ID for weaknesses in identity infrastructure.

Findings from these products normalize into assets and vulnerability instances. Each asset carries attributes such as network address, operating system, and tags. The platform tracks the state of each finding over time.

## Key capabilities

Detections are expressed as plugins. Each plugin checks for one condition and belongs to a plugin family, such as a product vendor or a check category. A scan result is a set of plugin outputs tied to specific assets.

The Vulnerability Priority Rating (VPR) scores how likely a vulnerability is to be exploited and how severe the impact would be. VPR draws on threat and exploit data and updates as that data changes. It gives a ranking that differs from the static base severity of a CVE.

Asset criticality lets teams weight findings by how important the affected asset is. A high VPR on a business-critical asset rises above the same score on a low-value host. This pairing drives remediation order.

Authenticated scanning produces deeper results than unauthenticated scanning. With valid credentials, Nessus can read installed packages, patch levels, and local configuration. Agents provide similar depth without needing network credentials at scan time.

The platform tracks finding state across rescans. A vulnerability that no longer appears after remediation is marked `fixed`. A vulnerability that reappears is marked reopened, which flags remediation that did not hold.

## Deployment and operations

A common pattern mixes scanner appliances for data center and network ranges with agents for roaming endpoints. Web App Scanning targets application URLs. Cloud Security connects to cloud accounts through provider roles.

Scan schedules balance coverage against load on the target environment. Authenticated scans need managed credentials, which raises the operational importance of credential handling. Scan windows and throttling settings keep scanning from disrupting production systems.

Operations teams maintain scan policies, credential sets, and asset tags. Tags drive dynamic asset groups, which in turn drive scan scope and reporting. Keeping tags accurate keeps prioritization accurate.

## Integrations and data flow

Findings flow out to downstream systems. Tenable integrates with ServiceNow so that vulnerabilities can open and update records in ServiceNow Vulnerability Response, where remediation is assigned and tracked. The integration keeps ticket state aligned with scan state.

SIEM integration sends vulnerability and asset data to log analytics platforms. This lets detection teams correlate exposure data with alerts and telemetry. Export APIs and connectors move bulk finding data for reporting and data warehousing.

The direction of flow is Tenable as the source of vulnerability truth, with ServiceNow and the SIEM as consumers. Keeping asset identity consistent across these systems is what makes the join reliable.

## Adversary perspective

Because a scanner holds privileged scan credentials and a broad read map of the estate, adversaries treat Tenable as both something to blind and a target worth stealing from. The steps to lock the deployment down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Stealing scan credentials (ATT&CK T1078, Valid Accounts): authenticated-scan credentials are often privileged across many hosts, so a leaked Nessus credential or API key gives an attacker the same broad reach the scanner has ([CWE-269](https://cwe.mitre.org/data/definitions/269.html)).
- Blending with scans: an attacker who learns the scan schedule can time activity to coincide with it, so probing traffic reads as routine scanning rather than an intrusion.
- Suppressing findings (ATT&CK T1685, Disable or Modify Tools): with console access an attacker can mark findings fixed or accepted, drop assets from scope, or stop a scan, creating a blind spot that looks like clean coverage.
- Reading the findings: the finding set is a ranked map of where the estate is weakest, so copying it is reconnaissance in itself.

### Residual risk and own exposure

A scanner only reports what it reaches, so unscanned assets, scope gaps, and point-in-time timing leave real exposure the tool never sees. The scanner appliances, agents, and cloud tenant run with high privilege and broad network reach, so a flaw in the product is high-impact and belongs in the patch and monitoring scope like any other software.

### Why it matters

A tester goes after the scan credentials and the console rather than the hardened hosts the scanner already reports on. A defender monitors the scanner's own account use, scope changes, and suppressed findings as signals in their own right. See [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md) for keeping the control itself in scope and [the red team reference](/RED_TEAM_REFERENCE.md) for the credential and evasion techniques.

## Hardening and secure use

Scan credentials are a high-value secret. Store them in Tenable's credential management or an integrated vault rather than embedding them in scan policies as plain values. Avoid hard-coded credentials in automation that drives the API (CWE-798). Rotate credentials on a schedule and scope them to the least access a scan needs.

Role-based access control limits who can view findings, run scans, and manage configuration. Grant users the narrowest role that fits their job. Separate scan operators from administrators who manage credentials and integrations.

API keys authenticate programmatic access. Treat them as secrets, store them outside source code, and rotate them. Scope keys to specific users and review them when staff change roles. A leaked key with broad scope exposes the whole tenant.

Tenant configuration matters for multi-team use. Use access groups and tags to keep teams scoped to their own assets. Review integration connectors, since each one is a path that carries finding data outside the platform.

## Where it fits in the program

Tenable supplies the detection and prioritization layer of vulnerability management. It answers what is vulnerable, how urgent each finding is, and whether remediation held on rescan. The VPR and asset criticality pairing turns a long finding list into an ordered work queue.

In a mature program, Tenable findings open tickets in ServiceNow Vulnerability Response and feed metrics such as mean time to remediate. The scan state machine, with its fixed and reopened tracking, is what lets those metrics reflect real closure rather than ticket closure alone.

## Resources

- Tenable One Vulnerability Management documentation
- Nessus User Guide
- Tenable One documentation
- Tenable One Web App Scanning documentation
- Tenable One Cloud Exposure documentation
- Tenable One Identity Exposure documentation
- Tenable products page: the Tenable One domains, including Tenable One Cloud Exposure (read 25 November 2026)
- Tenable: the former /products/tenable-cloud-security address redirects to the "Tenable One Cloud Exposure Management (CNAPP)" page, so the earlier name was Tenable Cloud Security (observed 25 November 2026)
- Tenable: the current name is "Tenable One Vulnerability Management", which Tenable's release notes give as "(formerly Tenable.io)" (docs.tenable.com/release-notes/Content/vulnerability-management/tenableio.htm; also the page title at tenable.com/products/vulnerability-management); Tenable's documentation also uses the name "Tenable Vulnerability Management" (e.g. its user guide Tenable_Vulnerability_Management-User_Guide.pdf) (read 16 December 2026)

## Related pages

- [Security platforms](/platforms/README.md)
- [Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md)
- [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Qualys](/platforms/qualys.md)
- [Rapid7 InsightVM](/platforms/rapid7-insightvm.md)
- [ServiceNow Vulnerability Response](/platforms/servicenow-vr.md)

<!-- hub-links:start (written by scripts/build_hub_links.py from data/hub/tag_counts.json; do not edit) -->

On the Intelligence Hub: [Tenable entries](https://teamstarwolf.github.io/intelligence-hub/#/explore?vendor=tenable) · [Tenable entries linked to CISA KEV](https://teamstarwolf.github.io/intelligence-hub/#/explore?kev=1&vendor=tenable)

<!-- hub-links:end -->
