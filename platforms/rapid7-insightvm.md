# Rapid7 InsightVM

Rapid7 Vulnerability Management (InsightVM) is a vulnerability management product on Rapid7's Command Platform (Insight Platform). It draws on Rapid7's vulnerability research from Nexpose, which Rapid7 still sells as an on-premises scanner, and uses Rapid7 Scan Engines and the Rapid7 Agent (Insight Agent) to find and track vulnerabilities across hosts and networks. It sits alongside other Rapid7 products, including Incident Command, Rapid7's next-generation SIEM, for detection and response and InsightConnect for automation; Rapid7 now presents InsightVM as part of its Exposure Command exposure-management offering. Licence tier and module entitlement decide what is in force; this page does not describe any specific organization's deployment.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Vulnerability management leads and analysts who run, tune or assess Rapid7 InsightVM

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 7 min (1,521 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Rapid7 InsightVM for vulnerability and exposure management, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md), [Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Tenable](/platforms/tenable.md), [Qualys](/platforms/qualys.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-15, Real Risk corrected to Active Risk (0 to 1000 scale, Real Risk deprecated 21 January 2026), and the product names updated to Rapid7 Vulnerability Management, Command Platform, Rapid7 Agent, Scan Engine and Incident Command (launched July 2025) ([#518](https://github.com/TeamStarWolf/TeamStarWolf/pull/518))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

InsightVM covers the vulnerability management part of a security program. It identifies vulnerabilities and misconfigurations, scores them by Active Risk, and tracks remediation to closure. It is built for ongoing management rather than one-off scanning.

Rapid7's Command Platform (Insight Platform) is the shared cloud layer. InsightVM lives on it alongside Incident Command and InsightConnect, a SOAR product for automation and orchestration. Incident Command is the next-generation SIEM Rapid7 launched in July 2025; Rapid7's documentation still names the product SIEM (InsightIDR). Shared platform data lets these products reference the same assets.

InsightVM fits alongside ticketing and SIEM systems as the source of vulnerability findings. Those findings flow out to where remediation is assigned and where telemetry is correlated.

## Architecture and how it works

InsightVM combines three parts: Scan Engines, the Rapid7 Agent, and a Security Console that the organization installs and runs on-premises. The console coordinates scans, stores results, and presents dashboards and reports. Scan Engines run the detection work against targets.

The Scan Engine runs the vulnerability checks. Scan Engines deploy inside the environment to reach internal networks and can be distributed across sites. Authenticated scans use managed credentials to read deeper host state than unauthenticated scans.

The Rapid7 Agent installs on hosts and collects data locally, then reports to the platform. Agents suit endpoints that move between networks and systems not always reachable for network scanning. They provide continuous data between full scans.

Data from engines and agents normalizes into assets and vulnerability instances on the platform. Each asset carries attributes and tags. The platform tracks the state of each vulnerability over time, which supports live dashboards.

## Key capabilities

Detections produce vulnerability findings against assets. Each finding ties a specific weakness to the host where it was found, with the evidence the check used. Authenticated results add installed-package and patch-level detail.

The Active Risk score ranks vulnerabilities on a 0 to 1000 scale, a wider range than base CVSS's 0 to 10. It compounds the latest CVSS base metrics with exploit and malware-exposure intelligence, drawn from threat feeds such as AttackerKB, Metasploit, ExploitDB, Project Lorelei, and the CISA KEV list, so the order reflects how likely a weakness is to be exploited and what an attacker would gain, not severity alone. Active Risk replaced the legacy Real Risk strategy, which Rapid7 deprecated on 21 January 2026.

Remediation projects group vulnerabilities into tracked work for the teams that own them. A project sets a scope and a goal, then tracks progress as findings close. That turns a finding list into assigned, measurable work.

Live dashboards update as scan and agent data arrives. They show current risk, trends, and remediation progress without waiting for a scheduled report. Query-based cards let teams build views for their own scope.

Finding state tracks across scans. A vulnerability that no longer appears after remediation closes, and one that reappears is flagged. This supports metrics on whether remediation actually held.

## Deployment and operations

A common pattern pairs distributed Scan Engines for network ranges with the Rapid7 Agent on endpoints and servers. The console and platform coordinate both. Agents reduce reliance on scan windows for roaming systems.

Authenticated scans need managed credentials, which makes credential handling an operational priority. Scan schedules and engine placement balance coverage against load on target networks. Agent configuration controls collection frequency.

Operations teams maintain scan templates, credential sets, asset tags, and remediation projects. Tags drive dynamic asset groups, scan scope, and dashboard queries. Accurate tagging keeps Active Risk prioritization aligned with business context.

## Integrations and data flow

Findings flow to downstream systems. InsightVM integrates with ServiceNow so vulnerabilities open and update records in ServiceNow Vulnerability Response, where work is assigned and tracked. The integration keeps ticket state aligned with finding state.

SIEM integration sends vulnerability and asset data to log analytics platforms, and InsightVM data can feed Incident Command within the same platform. Detection teams correlate exposure with alerts and telemetry. InsightConnect can automate response steps across these systems.

InsightVM is the source of vulnerability truth, and ServiceNow and the SIEM consume it. Consistent asset identity across the systems keeps the join reliable.

## Adversary perspective

Because a scanner holds privileged scan credentials and a broad read map of the estate, adversaries treat InsightVM as both something to blind and a target worth stealing from. The steps to lock the deployment down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Stealing scan credentials (ATT&CK T1078, Valid Accounts): authenticated-scan credentials and API keys reach many hosts, so a leaked credential gives an attacker the scanner's own broad access ([CWE-269](https://cwe.mitre.org/data/definitions/269.html)).
- Blending with scans: an attacker who learns the scan window times activity to it, so engine probing traffic masks malicious requests.
- Suppressing findings (ATT&CK T1685, Disable or Modify Tools): with console access an attacker can close findings, exclude assets, or edit scan templates to create a blind spot that still looks covered.
- Reading the findings: the finding set and Active Risk ordering rank where the estate is weakest, which is direct reconnaissance.

### Residual risk and own exposure

A scanner only reports what its engines and agents reach, so scope gaps and point-in-time timing leave real exposure unseen. The Scan Engines, Rapid7 Agent, and console run with high privilege and broad network reach, so a flaw in the product is high-impact and belongs in the patch and monitoring scope like any other software.

### Why it matters

A tester targets the scan credentials and the console rather than the hosts the scanner already reports on. A defender monitors the scanner's own account use, template and scope changes, and suppressed findings as signals in their own right. See [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md) for keeping the control itself in scope and [the red team reference](/RED_TEAM_REFERENCE.md) for the credential and evasion techniques.

## Hardening and secure use

Scan credentials are a high-value secret. Store them in the platform's credential management or an integrated vault rather than embedding them in scan templates or scripts. Avoid hard-coded credentials in automation that calls the API (CWE-798). Rotate them on a schedule and scope each credential to the least access a scan needs.

Role-based access control limits who can view findings, run scans, and change configuration. Assign the narrowest role that fits each job. Separate scan operators from administrators who manage credentials and integrations.

API keys authenticate programmatic access to the platform. Treat them as secrets, keep them out of source code, and rotate them (CWE-798). Scope keys to specific use and review them when staff change roles. A leaked key with broad scope exposes the account.

Tenant and console configuration govern multi-team use. Use asset groups and tags to scope teams to their own assets. Review integration connectors, since each one carries finding data outside the platform.

## Where it fits in the program

InsightVM supplies the detection and prioritization layer of vulnerability management, with remediation projects and live dashboards built in. It answers what is vulnerable, how risky each finding is under Active Risk, and whether the fix held on rescan. The project model turns findings into assigned work.

In a mature program, InsightVM findings open tickets in ServiceNow Vulnerability Response and feed metrics such as mean time to remediate. Its place on the Command Platform (Insight Platform) lets vulnerability data connect to detection in Incident Command and automation in InsightConnect.

## Resources

- Rapid7 Vulnerability Management (InsightVM) documentation
- Rapid7 Agent documentation
- Rapid7 Command Platform (Insight Platform) documentation
- Rapid7 Scan Engine documentation
- Rapid7: the InsightVM product page is titled "InsightVM Vulnerability Management | Rapid7 Exposure Command" and says InsightVM is now part of Exposure Command. Rapid7's documentation names the product "Vulnerability Management (InsightVM)", the agent the "Rapid7 Agent (Insight Agent)", the scanning component the "Scan Engine", and the cloud layer the "Command Platform (Insight Platform)". Its SIEM is documented as "SIEM (InsightIDR)" (docs.rapid7.com/insightidr/) while the /products/insightidr/ address redirects in one hop to the Incident Command SIEM page at /products/siem/; Rapid7's press release of 29 July 2025 announced the launch of Incident Command as its next-generation SIEM. InsightConnect is documented as "Automation (InsightConnect)", a SOAR (security orchestration, automation, and response) solution (docs.rapid7.com/insightconnect/), and the /products/insightconnect/ address redirects to Rapid7's SOAR capabilities page. Nexpose remains on sale as an on-premises scanner (rapid7.com/products/nexpose/). Active Risk is documented on a 0 to 1000 scale and the legacy Real Risk strategy was deprecated on 21 January 2026 (observed 15 December 2026)

## Related pages

- [Security platforms](/platforms/README.md)
- [Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md)
- [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Tenable](/platforms/tenable.md)
- [Qualys](/platforms/qualys.md)
- [ServiceNow Vulnerability Response](/platforms/servicenow-vr.md)
