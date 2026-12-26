# Zafran

Zafran is a threat exposure management platform that prioritizes risk by whether an exposure is actually exploitable and whether existing controls already mitigate it, then drives high-impact mitigations at scale. It sits between vulnerability scanning and remediation: rather than add another queue of findings, it reduces the queue to what is reachable and not already covered, and it recommends mitigations that use controls the organization already owns. It is described at a product level as generally available in 2026; licence tier and connected integrations decide what is in force.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Vulnerability management leads and analysts who run, tune or assess Zafran

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 8 min (1,906 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Zafran for vulnerability and exposure management, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[CTEM Reference](/CTEM_REFERENCE.md), [Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md), [Tenable](/platforms/tenable.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

A scanner tells you what is vulnerable. Zafran tries to answer the next two questions: can this be reached and exploited in this environment, and is a control already in the path that reduces the risk. By joining scanner findings with the configuration of the security controls around an asset, it separates the exposures that matter from the much larger set that do not, and it points at the fastest mitigation. This is the mitigation-versus-remediation model: a preventive control enabled now while the patch is pending, often in a plane other than the one the vulnerability lives in. See [CTEM Reference](/CTEM_REFERENCE.md) and [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md).

Zafran does not publish a price. On AWS Marketplace the core Zafran Exposure Management listing, sold by Zafran, shows no price table and offers a private offer for a custom quote (Zafran Exposure Management, AWS Marketplace, read 25 December 2026). The Zafran Discover add-on lists a one-month contract at 5,000 US dollars a month and is priced on scanned assets rather than total inventory (Zafran Discover (add on), AWS Marketplace, read 25 December 2026). The Zafran Autonomous Workflows add-on lists a one-month contract for a dimension named Zafran Agentic Exposure Management at 10,000 US dollars a month (Zafran Autonomous Workflows (add on), AWS Marketplace, read 25 December 2026).

## Architecture and how it works

Zafran is delivered as a hosted service that connects to the existing stack through APIs rather than a new agent. It ingests findings and asset context from vulnerability scanners, endpoint and cloud security, and network and web controls, and it reads the configuration of those controls. It then models exploitability and control coverage for each exposure, and it expresses the remaining risk as a measurable exposure over time. The result is a set of mitigation recommendations, each tied to a specific control product and a mitigation type.

Zafran also sells its own detection. A Zafran post, Introducing the Zafran Detector, says the Detector needs no new agent and plugs into an existing EDR, cloud or endpoint-management tool through one API key (Introducing the Zafran Detector, zafran.io, 5 August 2025). That post names CrowdStrike, SentinelOne, Tanium, Intune, Jamf and AWS SSM as the tools it rides on (Introducing the Zafran Detector, zafran.io, 5 August 2025). On AWS Marketplace the Zafran Discover add-on describes scanning through existing CrowdStrike, SentinelOne, Defender, Tanium, Intune and SCCM agents by native API (Zafran Discover (add on), AWS Marketplace, read 25 December 2026). The Discover listing adds external discovery, unauthenticated network scanning and PCI ASV scanning (Zafran Discover (add on), AWS Marketplace, read 25 December 2026). The two tool lists do not match, so each is given with its own source.

A recurring concept in the platform is upstream mitigation: applying a change at a control that sits in front of many affected assets, so one action reduces exposure across the set rather than one host at a time. This is the compensating-control idea at scale, and it is why the platform ranks mitigations by how much exposure each one removes. In the Cortex XSOAR pack, the export command returns a context object named Zafran.UpstreamMitigation (zafran-mitigations-export, demisto/content at 85c52fc, pack version 1.0.6). Zafran's Mitigate Risk page lists Preemptive mitigations as one of its mitigation types (Mitigate Risk, zafran.io, read 25 December 2026).

## Key capabilities

- Exploitability-aware prioritization that narrows findings to what is reachable in the environment. The Prioritize What's Exploitable page lists seven factors: runtime presence, network reachability, context mismatch, threat intelligence, business criticality, compensating control analysis and attack chain mapping (Prioritize What's Exploitable, zafran.io, read 25 December 2026).
- Control-efficacy analysis that checks whether an existing control already mitigates an exposure before any new work is assigned.
- Mitigation recommendations, each with a title, a recommendation, a mitigation type, a named control product, and the count of assets and vulnerabilities it affects. These are the fields of the export command's Zafran.UpstreamMitigation output (zafran-mitigations-export, demisto/content at 85c52fc, pack version 1.0.6).
- Exposure expressed as a quantity, including exposure measured in days, so mitigations can be ranked by risk removed. The export output includes an exposure field described as exposure in days (zafran-mitigations-export, demisto/content at 85c52fc, pack version 1.0.6).
- A query language (ZQL) for filtering exposures and mitigations. The Cortex XSOAR export command takes an optional filter argument labelled ZQL filter, which covers mitigations (zafran-mitigations-export, demisto/content at 85c52fc, pack version 1.0.6). No public source read for this page describes a ZQL filter over exposures (unverified, as of 25 December 2026).
- Mitigation lifecycle tracking, with states such as new, pending approval, rejected, in progress, and completed, and links to an external ticket. These states and the external ticket identifier and URL are arguments of the pack's update commands (zafran-mitigation-performed, demisto/content at 85c52fc, pack version 1.0.6).

## Deployment and operations

Deployment is connecting the platform to the data sources and controls through API credentials; there is no endpoint agent to roll out. Operations center on reviewing the ranked mitigations, approving and assigning them, and recording the outcome. Because the platform reads control configuration, keeping its connectors current with the live stack is the main upkeep.

## Integrations and data flow

Zafran integrates with the surrounding stack, and its Cortex XSOAR content pack is a clear example of the data flow. The XSOAR integration connects to the Zafran API with a server URL and an API key, and it provides commands to export recommended mitigations (with an optional ZQL filter) and to push mitigation status back to Zafran, carrying a state and optional external ticket identifier and URL. That pattern, pull the prioritized mitigations into the workflow engine and write the result back, is how the platform fits a security-operations pipeline alongside [Cortex XSOAR](/platforms/cortex-xsoar.md), ticketing, and a SIEM.

The pack's integration instance takes a Server URL and an API Key (Zafran API, demisto/content at 85c52fc, pack version 1.0.6). The API token is obtained from the Zafran support team (Zafran API description, demisto/content at 85c52fc, pack version 1.0.6). The pack provides two update commands. The command zafran-mitigation-performed updates one mitigation by identifier and carries the state and the optional external ticket identifier and URL (zafran-mitigation-performed, demisto/content at 85c52fc, pack version 1.0.6). The command zafran-mitigations-performed updates one or more mitigations by identifier and carries a state only, with no ticket arguments (zafran-mitigations-performed, demisto/content at 85c52fc, pack version 1.0.6). The Mobilize Remediation page names a Jira and ServiceNow bidirectional sync (Mobilize Remediation, zafran.io, read 25 December 2026).

## Adversary perspective

Because Zafran connects to and reads the configuration of many other security controls and holds a ranked map of what is exploitable, adversaries treat it as both a reconnaissance prize and a place to steer mitigation away. The steps to lock the deployment down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Stealing connector credentials (ATT&CK T1078, Valid Accounts): the platform holds an API key and read credentials for every data source and control it connects to, so a stolen key reaches that whole set ([CWE-522](https://cwe.mitre.org/data/definitions/522.html)). The link is CWE-522, Insufficiently Protected Credentials, which covers a product that stores or transmits credentials by an insecure method open to retrieval (CWE-522, cwe.mitre.org, read 25 December 2026). It names the weakness such an attack relies on, not a finding that Zafran stores credentials insecurely.
- Reading the exposure model: the ranked list of what is reachable and uncovered is a precise map of where to attack and which controls are absent, which is direct reconnaissance.
- Suppressing or rejecting mitigations (ATT&CK T1685, Disable or Modify Tools): console access lets an attacker reject or stall mitigations so a real exposure stays open while the queue still looks managed. The pack's update commands accept the states rejected and completed, so a stolen API key can change a mitigation's state (zafran-mitigation-performed, demisto/content at 85c52fc, pack version 1.0.6).
- Trusting the model too far: an attacker who knows a control is credited as mitigating an exposure can target the gap the model assumes is closed.

### Residual risk and own exposure

Zafran reasons from the findings and control configuration it is given, so it inherits the blind spots of its sources and can misjudge coverage when a control is misconfigured in a way its connector does not see. Its read access across the control stack is privileged, so the connectors belong in the patch and monitoring scope like any other software.

### Why it matters

A tester targets the connector credentials and the exposure model rather than the assets the model ranks. A defender monitors connector use, mitigation rejections, and changes to control-efficacy assumptions as signals in their own right. See [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md) for keeping the control itself in scope and [the red team reference](/RED_TEAM_REFERENCE.md) for the credential and evasion techniques.

## Hardening and secure use

The connector credentials are the sensitive element: the API key and the credentials for every data source it reads. Store them in the platform's or the orchestrator's secret store rather than hardcoding them (CWE-798), scope each connected account to read-only where the workflow allows, and apply role-based access and least privilege in the console (CWE-862). Because the platform reads the configuration of other security controls, treat its access to those systems as privileged and audit it. The console's role-based access controls were not checked for this page, since Zafran's product documentation is behind a sign-in (not checked as of 25 December 2026).

## Where it fits in the program

Zafran is a process-plane control: it changes which exposures the program works on and how fast, by ranking them on exploitability and existing coverage rather than CVSS alone. In a vulnerability management program it reduces the remediation backlog to the exposures that are both reachable and uncovered, and it surfaces the compensating control that closes the window now. It complements the authoritative scanners in [Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md) rather than replacing them. Zafran's Replace Your Scanner in 30 Days page instead presents Zafran as replacing a legacy scanner, with a fourth week titled Legacy scanner decommission (Replace Your Scanner in 30 Days, zafran.io, read 25 December 2026). The core AWS listing says the Exposure Graph aggregates findings from every connected scanner and security tool (Zafran Exposure Management, AWS Marketplace, read 25 December 2026).

## Resources

- The Zafran product documentation.
- The Cortex XSOAR content pack and integration documentation for Zafran, which document the commands, the ZQL filter, and the mitigation fields.
- The Cortex XSOAR content pack for Zafran, at commit 85c52fc (demisto/content, pack version 1.0.6, read 25 December 2026).
- The Zafran Exposure Management, Zafran Discover and Zafran Autonomous Workflows listings on AWS Marketplace (read 25 December 2026).
- The Zafran platform and use-case pages at zafran.io, including Prioritize What's Exploitable, Mitigate Risk and Mobilize Remediation (read 25 December 2026).
- Introducing the Zafran Detector, a company post dated 5 August 2025 (zafran.io).

## Related pages

- [Security platforms](/platforms/README.md)
- [CTEM Reference](/CTEM_REFERENCE.md)
- [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md)
- [Tenable](/platforms/tenable.md), [Wiz](/platforms/wiz.md), [Cortex XSOAR](/platforms/cortex-xsoar.md)
