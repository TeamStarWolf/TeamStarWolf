# CrowdStrike Falcon

*CrowdStrike · Cloud-native single-agent endpoint/XDR platform with integrated, scanless Exposure Management (risk-based vulnerability management)*

CrowdStrike Falcon is a cloud-native platform delivered through a single lightweight agent that spans endpoint protection (NGAV), EDR/XDR, identity protection, cloud security and IT/exposure management. Falcon Exposure Management (FEM) is its unified exposure/vulnerability offering, built on the long-standing Falcon Spotlight scanless vulnerability-management engine plus Falcon Surface (external attack surface management), Falcon Discover (asset/account/app discovery) and, since 2025, AI-powered Network Vulnerability Assessment. It solves real-time, agent-based vulnerability and exposure visibility with no scan windows, correlated against CrowdStrike's threat intelligence and the same telemetry that powers its EDR. FEM positions vulnerability data inside a prioritized, exploitation-aware exposure view rather than a flat CVE list.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Vulnerability management leads, and the endpoint security engineers and SOC analysts who run CrowdStrike Falcon

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 13 min (3,076 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are working out what CrowdStrike Falcon can do in the first days of a critical CVE, you need its telemetry to show a mitigation is holding, or you need its official documentation and repositories

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Vulnerability-mitigation role](#vulnerability-mitigation-role), [Validation & telemetry](#validation-amp-telemetry), [Documentation & repositories](#documentation-amp-repositories)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Endpoint Security Reference](/ENDPOINT_SECURITY_REFERENCE.md), [Enterprise Security Controls](/ENTERPRISE_SECURITY_CONTROLS.md), [Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md), [Threat Intelligence Reference](/THREAT_INTELLIGENCE_REFERENCE.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-16, added the published per-device bundle list prices and AWS Marketplace usage rates, corrected the bundle count to four current, dated Network Vulnerability Assessment GA to March 2025, and rewrote the Detects API deprecation note to direct to the Alerts collection ([#548](https://github.com/TeamStarWolf/TeamStarWolf/pull/548))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## Capabilities & architecture

**Core capabilities**
- Falcon Prevent: next-gen antivirus (NGAV) / EPP
- Falcon Insight XDR: EDR/XDR with real-time detection, threat graph and response
- Falcon Spotlight: scanless, real-time vulnerability management with CVE-to-endpoint mapping and ExPRT.AI exploit-prediction prioritization
- Falcon Exposure Management (FEM): unified exposure platform consolidating Spotlight (vuln), Surface (EASM) and Discover (asset/app/account discovery)
- Falcon Surface: external attack surface management (internet-facing exposure); CrowdStrike's current capability page names the capability "CrowdStrike EASM" (External Attack Surface Management)
- Falcon Discover: IT hygiene: unmanaged asset, application and account discovery; CrowdStrike's current capability page presents this as CAASM (Cyber Asset Attack Surface Management)
- Network Vulnerability Assessment (GA March 2025): scanless, agentless assessment of network devices (routers, switches, firewalls) with no extra scanners/hardware
- Falcon Next-Gen Identity Security: identity threat detection and response (ITDR); CrowdStrike's current product page is titled "CrowdStrike Falcon Next-Gen Identity Security"
- Falcon Cloud Security (CNAPP/CWPP/CSPM) and Falcon Data Security (DLP/DSPM)
- Falcon Fusion SOAR: workflow automation/orchestration
- Falcon LogScale (SIEM/next-gen logging) and Falcon Next-Gen SIEM
- Falcon for IT: IT automation/remediation on the same agent
- Charlotte AI: agentic/generative AI analyst for triage, prioritization and response
- Falcon Complete: fully managed MDR service
- Falcon Adversary OverWatch: managed threat hunting (24/7, cross-domain)

**Architecture & deployment.** 100% cloud-native SaaS with a single lightweight Falcon sensor (agent) per endpoint; all modules are activated on that one agent (no additional agent per capability). Telemetry streams to the CrowdStrike Security Cloud / Threat Graph for correlation and analytics. Vulnerability assessment is 'scanless': derived continuously from sensor telemetry, so there are no scan jobs, scan windows or credentialed scan infrastructure for covered endpoints. Network Vulnerability Assessment extends coverage to network devices without additional scanners, agents or hardware. Covers Windows, macOS, Linux, cloud workloads/containers and, via agentless methods, cloud and network assets.

**Editions & licensing.** CrowdStrike has historically sold five tiered bundles (Falcon Go, Pro, Enterprise, Elite and Complete). Its pricing page now lists four (read December 2026): Go, Pro, Enterprise and Complete, with Elite named only in the Express Support FAQ answer (the old /products/bundles/falcon-elite/ address redirects to the pricing page). Go, Pro and Enterprise are self-serve with published per-device list prices: $59.99, $99.99 and $184.99 per device billed annually, or $7.99, $14.99 and $19.99 billed monthly, with Go capped at 100 devices; Complete's price cell reads "Contact sales". Licensing is largely per-endpoint or per-asset with module entitlements, plus separately-priced optional bundle add-ons that vary by bundle type (pricing FAQ).

Spotlight vulnerability management has typically sat in the Enterprise tier and higher (unverified as of December 2026: neither the pricing page's Enterprise card nor the Falcon Enterprise page names Spotlight or Exposure Management in what is included; the Falcon Enterprise page lists next-gen antivirus, device control, mobile device protection, firewall management, Adversary OverWatch threat intelligence and hunting, Insight XDR and Express Support). CrowdStrike also offers Falcon Flex, a consumption/commit model that lets customers draw down against a committed spend and adopt, expand or swap modules without new procurement cycles; Flex for Services (launched March 2026) extends this to its managed and expert services. Complete and Flex are not self-serve: Complete is bought via "Contact sales" and Flex through sales or channel.

On AWS Marketplace the CrowdStrike-sold "CrowdStrike Falcon Platform" listing is custom (private-offer) priced, while the "CrowdStrike Falcon Next-Gen SIEM for AWS (pay-as-you-go)" listing publishes usage rates (both read December 2026): $0.00595 per MB of non-Falcon data ingested, and Falcon Cloud Security runtime at $0.023 per host-hour, $0.054 per worker-node-hour and $0.01 per Fargate-instance-hour.

**Key integrations.** SIEM: Splunk, Microsoft Sentinel, plus CrowdStrike's own Falcon Next-Gen SIEM / LogScale; ITSM/ticketing: ServiceNow, Jira; Cloud: AWS, Azure, GCP (via Falcon Cloud Security, agentless); Identity: Microsoft Entra ID, Active Directory, Okta; SOAR: Falcon Fusion (native) and third-party; CrowdStrike Marketplace / Store: large third-party integration ecosystem; ingests third-party vulnerability scan data into Exposure Management.

**Differentiators**
- Single lightweight agent for EPP, EDR/XDR, identity, cloud and exposure, and scanless vulnerability assessment from that same telemetry means no scan windows, no separate vuln agent, always-current data
- Exploitation-aware prioritization (ExPRT.AI) that ranks CVEs by real-world exploit likelihood using CrowdStrike's adversary/threat intelligence, not just CVSS
- Exposure Management unifies internal vuln, external attack surface and asset discovery into one adversary-centric risk view, with the ability to ingest third-party scan data
- Fast time-to-value and operational simplicity of a pure-SaaS, single-agent platform; Charlotte AI and Fusion SOAR add agentic automation; named a Leader in the 2025 IDC MarketScape for Exposure Management

**Limitations & considerations**
- Not a native patch-deployment engine: Falcon finds, prioritizes and (via Falcon for IT / Fusion / integrations) can orchestrate remediation, but patch rollout generally relies on Intune/SCCM/Tanium/ServiceNow or Falcon for IT scripting rather than a mature, dedicated patch module
- Scanless model depends on the Falcon sensor being present: unagentable devices, many OT/IoT and appliances need the newer agentless network assessment or third-party scan ingestion, which is narrower than Tenable/Qualys deep network/web coverage
- No deep DAST/web-application vulnerability scanning: FEM is infrastructure/host/network and attack-surface focused
- Cost and packaging complexity: premium pricing, many add-on modules, and Flex commit models require careful sizing
- Reputational/operational memory of the July 2024 global sensor-update outage keeps change-control and sensor-update rigor top of mind for adopters

## Vulnerability-mitigation role

Falcon's primary mitigation value in the pre-patch window is detection-and-response as a compensating control plus exploitation-aware prioritization: the same sensor that reports the vulnerability (Spotlight) will detect and block exploitation attempts (Prevent/Insight/behavioral IOAs), effectively covering the exposure until a patch lands. FEM/Spotlight pinpoints every affected host in real time and ranks by ExPRT.AI exploit likelihood so teams fix what adversaries will actually hit first; Fusion SOAR and Falcon for IT can push scripted compensating actions (disable a service, apply a config/registry workaround, isolate a host via network containment) and orchestrate the patch through integrated tools. Network containment and USB/device control provide immediate blast-radius reduction. It is a 'detect-and-contain while you prioritize and remediate' control rather than an inline virtual patch.

**VM lifecycle:** Discover · Assess/Scan · Prioritize · Mitigate · Monitor/Detect · Validate

**Framework mapping:** NIST CSF 2.0: IDENTIFY (exposure/asset/vuln), PROTECT (NGAV, device/USB control, config workarounds), DETECT (EDR/XDR, threat intel), RESPOND (containment, Fusion SOAR), GOVERN (risk prioritization); CIS Controls v8: 1 (Asset Inventory), 2 (Software Inventory), 7 (Continuous Vulnerability Management), 10 (Malware Defenses), 13 (Network Monitoring & Defense), 17 (Incident Response); MITRE ATT&CK mitigations: M1051 Update Software, M1040 Behavior Prevention on Endpoint, M1038 Execution Prevention, M1042 Disable or Remove Feature or Program, M1030 Network Segmentation / M1035 Limit Access, M1049 Antivirus/Antimalware

**In a critical-CVE scenario.** Hour 0-6: Spotlight/FEM instantly identifies every endpoint and cloud workload running the vulnerable version from existing sensor telemetry (no scan), and ExPRT.AI plus CrowdStrike threat intel flag whether the CVE is being actively exploited in the wild, ranking it to the top. For the internet-facing app, Falcon Surface confirms the external exposure. Hour 6-24: EDR/IOA detections and custom hunts are deployed to catch exploitation; affected or high-value hosts can be network-contained immediately; Fusion SOAR/Falcon for IT pushes a scripted compensating control (disable feature, apply workaround) as a stopgap. Hour 24-72: remediation is orchestrated via Falcon for IT or hand-off to Intune/SCCM/ServiceNow to deploy the vendor patch, prioritized internet-facing-first; Spotlight continuously re-confirms remediation in real time and Charlotte AI summarizes residual exposure and response actions.

## Adversary perspective

An EDR sensor is the control an intruder most wants gone, so adversaries treat it as both an obstacle to disable and a high-privilege foothold to abuse. The detection and health-check guidance is in the "Validation & telemetry" section that follows.

### Evasion and tampering

- Sensor tampering and unloading: with local admin or SYSTEM, attackers try to stop the service, remove the sensor, or push it into Reduced Functionality Mode so it reports while no longer preventing (ATT&CK T1685, Disable or Modify Tools).
- Bring-your-own-vulnerable-driver and user-mode unhooking: a signed but flawed driver, or patching the sensor's user-mode hooks, lets malicious code run below or around the behavioral sensors.
- Credential and token theft from the host turns a managed endpoint into a pivot, and stolen console sessions or API keys can reach the Falcon tenant itself.

### Residual risk

The sensor sees only what it is configured to see: a policy in Detect-only mode logs but does not block, and unagentable OT, IoT and appliances fall outside it. A kernel-level agent on every host is also a large trusted codebase, and a faulty sensor update can cause fleet-wide impact, as the July 2024 outage showed, so the platform itself belongs in the patch and monitoring scope.

### Why it matters

For a tester, the agent's tamper protection and RFM state are the first things to probe; for a defender they are the first things to monitor. See [the red team reference](/RED_TEAM_REFERENCE.md) and [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md).

## Validation & telemetry

**Log sources**
- Spotlight (Falcon Exposure Management) vulnerability data via the Spotlight Vulnerabilities API: combined endpoint /spotlight/combined/vulnerabilities/v1 (combinedQueryVulnerabilities, returns full entities), ID query /spotlight/queries/vulnerabilities/v1 (queryVulnerabilities), entities /spotlight/entities/vulnerabilities/v2. A filter is MANDATORY on these endpoints.
- EDR/sensor telemetry: bulk via Falcon Data Replicator (FDR, gzipped NDJSON to an S3 bucket, keyed on event_simpleName/aid/cid: must be enabled by CrowdStrike support); real-time via the Event Streams API; queried in Falcon Next-Gen SIEM / Falcon LogScale using CQL. Third-party SIEM via the CrowdStrike FDR technical add-on (Splunk/Humio).
- Host/sensor inventory: Hosts (Devices) API /devices/queries/devices-scroll/v1 + /devices/entities/devices/v2 (fields agent_version, last_seen, status, reduced_functionality_mode, device_policies).
- Detections/policy: alerts API /alerts/aggregates/alerts/v2 (CrowdStrike's Developer Center marks the whole Detects service collection deprecated and directs developers to the Alerts collection; as read December 2026 it still words the shutdown as upcoming: "These endpoints will be decommissioned on September 30, 2025"); prevention-policy API.
- Microsoft Sentinel: CrowdStrikeVulnerabilities table (Aid, Cve dynamic, HostInfo dynamic, Status) via the CrowdStrike data connector.

**Telemetry format / transport.** REST JSON with FQL filters (string values single-quoted, multi-values in [ ], + = AND, comma = OR, dates UTC, no wildcards); FDR = gzip NDJSON in S3; Event Streams = JSON; LogScale/Next-Gen SIEM query language = CQL; Splunk via the FDR add-on. OCSF alignment for exposure (Vulnerability Finding) in newer integrations.

**Control-presence check (present & configured?).** Sensor present/healthy on device: Windows service CSFalconService + CSAgent driver running. Version on-box: Linux 'sudo /opt/CrowdStrike/falconctl -g --version'; macOS 'sysctl cs.version'; Windows via CSSensorSettings.exe --version (installer/version command has changed across releases; verify for your build). Cloud connectivity / protection state: 'sudo /opt/CrowdStrike/falconctl -g --rfm-state': expect rfm-state=false (true = Reduced Functionality Mode: installed but NOT fully protecting). This is community-documented; verify. Via API (fleet-wide): Hosts API device entity -> status, last_seen (recent), agent_version, reduced_functionality_mode=false, and device_policies showing an assigned Prevention policy. Spotlight present: tenant licensed for Spotlight/FEM and the API key holds spotlight-vulnerabilities:read; the endpoint returns data. Prevention actually set to block: prevention-policy settings (e.g. credential-dumping, suspicious-process, exploit-mitigation toggles) = Enabled/Prevent, not Detect-only.

**Validation signals (actually working?)**
- Vulnerability remediated: Spotlight record status open -> closed with a populated closed_timestamp (and per-app sub_status closed). That proves the exposure was removed. Do NOT count status=expired as remediation: that is set when a host is deleted or inactive 45 days, then dropped 3 days later, and is visible only in API responses (not console/reports).
- Prevention actually BLOCKED vs merely detected: a Prevention policy in Prevent mode produces a detection/alert where an action was taken (process killed/blocked); the same activity under a Detect-only policy produces telemetry with no block. This Detect-vs-Prevent distinction is the configured-vs-effective line. Confirm the FDR event_simpleName for a prevention block (an EppDetectionSummary-style event) and its PatternDisposition bits in your own tenant's FDR schema before alerting on them.
- Sensor effective, not just installed: Hosts API status normal + reduced_functionality_mode=false. RFM=true is the key trap: the sensor is present and reporting but its prevention/collection is degraded.

**Key events / fields / tables / APIs**
- Spotlight API fields: cve.id, cve.severity, cve.exprt_rating (ExPRT.AI), status (open|closed|expired), sub_status, closed_timestamp, apps.remediation.ids (filterable, supports negation), host_info.*, host_last_seen_timestamp (populated ONLY when a host is offline >=3 days, resets to null on reconnect), suppression_info.is_suppressed. Scope: spotlight-vulnerabilities:read.
- Hosts API: /devices/queries/devices-scroll/v1, /devices/entities/devices/v2 -> agent_version, last_seen, status, reduced_functionality_mode, device_policies.
- FDR / Next-Gen SIEM / LogScale: event_simpleName, aid, cid, ComputerName; CQL for queries. PSFalcon cmdlet Get-FalconVulnerability; FalconPy spotlight_vulnerabilities (combined_query_vulnerabilities).
- Sentinel: CrowdStrikeVulnerabilities(Aid, Cve [dynamic], HostInfo [dynamic], Status). On-box: CSFalconService, falconctl -g --version / --rfm-state.

**Example queries**

*Presence of exposure: open critical CVEs (first) and remediation validation: the same CVE now closed (second) for a host group.* (fql)

```
GET /spotlight/combined/vulnerabilities/v1?filter=status:'open'+cve.severity:'CRITICAL'&limit=400
// validate remediation:
GET /spotlight/combined/vulnerabilities/v1?filter=cve.id:'CVE-2024-38063'+status:'closed'&facet=host_info&facet=remediation
```

*PSFalcon: pull open, non-suppressed vulns and their remediation IDs to measure what is actually exposed.* (powershell)

```powershell
Get-FalconVulnerability -Filter "status:'open'+cve.exprt_rating:['HIGH','CRITICAL']" -Facet cve,host_info,remediation -Detailed -All
```

*Next-Gen SIEM / LogScale over FDR: confirm a sensor is alive and reporting (heartbeat present): presence/health.* (cql)

```
#event_simpleName=/.*/ | aid="<agentID>" | groupBy([#event_simpleName], function=count()) | sort(limit=50)   // confirm event_simpleName values for your tenant; a silent aid may be RFM or a dropped-telemetry pipeline
```

*Sentinel: join CrowdStrike vuln status to open exposures by host/agent (validate closed vs still-open).* (kql)

```kql
CrowdStrikeVulnerabilities
| summarize arg_max(TimeGenerated, Status) by Aid, CveId=tostring(Cve.id)
| summarize Open=countif(Status=='open'), Closed=countif(Status=='closed') by Aid
```

**How it mitigates (mechanism).** Spotlight/FEM measures reachable exposure and confirms removal (status open->closed = the vulnerable software/config no longer present); the Falcon sensor's Prevention policy performs inline process/exploit blocking at the kernel level. The observable proof is the Spotlight status flip with closed_timestamp plus an EDR alert showing an action was taken under a Prevent-mode policy.

**Logging gotchas**
- Reduced Functionality Mode (RFM): the sensor can show as installed/present while prevention and collection are degraded: always check reduced_functionality_mode / rfm-state, not just 'sensor installed'.
- status=expired is API-only (host deleted or inactive 45d, removed after a further 3d) and never appears in the console/reports: comparing API counts to UI counts without excluding expired produces phantom 'remediations'. Also exclude suppression_info.is_suppressed when measuring real risk.
- Detect-only vs Prevent: a policy in Detect mode logs the behaviour but does NOT block it; a detection record alone does not prove mitigation: confirm the policy mode and that an action was taken.
- FDR must be enabled by CrowdStrike support, and SIEM ingestion pipelines commonly DROP sensor-health/telemetry-only events as low-signal: a 'silent' host may be a filtered pipeline, not a dead sensor.
- Spotlight endpoints REQUIRE a filter and reject wildcards; host_last_seen_timestamp is only populated after >=3 days offline, so it is not a general 'last seen' field (use the Hosts API last_seen for that).
- Spotlight exposes vulnerabilities at GET /spotlight/combined/vulnerabilities/v1 (full records from an FQL filter) and GET /spotlight/queries/vulnerabilities/v1 (IDs only), per the [CrowdStrike Developer Center Spotlight reference](https://developer.crowdstrike.com/api-reference/collections/spotlight/). The following are not in that public reference as read 16 December 2026, so they are unverified here and should be confirmed in CrowdStrike's in-console documentation: the sub_status and host_last_seen_timestamp fields, the status value 'expired' and its 45-day/3-day behaviour, and whether apps.remediation.ids is filterable or supports negation (it is a response field, read by PSFalcon). Before operationalizing, confirm the base URL for your Falcon cloud region, the Windows sensor version command for current builds, and the FDR prevention event_simpleName against the Falcon API reference in your console.

## Documentation & repositories

_Official documentation & manuals_
- [CrowdStrike Falcon product documentation (in-console, auth required)](https://falcon.crowdstrike.com/documentation)
- [CrowdStrike resources / tech center](https://www.crowdstrike.com/resources/)

_API & developer docs_
- [CrowdStrike Developer Center (public API/SDK reference)](https://developer.crowdstrike.com)
- [FalconPy official project documentation](https://www.falconpy.io)

_GitHub (official)_
- [CrowdStrike GitHub organization](https://github.com/CrowdStrike)
- [FalconPy: official Python SDK](https://github.com/CrowdStrike/falconpy)
- [PSFalcon: official PowerShell SDK](https://github.com/CrowdStrike/psfalcon)
- [gofalcon: official Go SDK](https://github.com/CrowdStrike/gofalcon)
- [falcon-scripts: official sensor install/uninstall scripts](https://github.com/CrowdStrike/falcon-scripts)

_Community / integration / detection repos_
- [rusty-falcon: Rust SDK](https://github.com/CrowdStrike/rusty-falcon)
- [falcon-helm: Kubernetes Helm charts for Falcon sensors](https://github.com/CrowdStrike/falcon-helm)
- [falcon-operator: Kubernetes operator](https://github.com/CrowdStrike/falcon-operator)
- [CrowdStrike community samples](https://github.com/CrowdStrike/community)
- [helpful-links: curated index of CrowdStrike open-source projects & resources](https://github.com/CrowdStrike/helpful-links)
- [Sigma detection rules](https://github.com/SigmaHQ/sigma)
- [Atomic Red Team (ATT&CK test content)](https://github.com/redcanaryco/atomic-red-team)

_Learning & reference_
- [CrowdStrike University (training/certification)](https://www.crowdstrike.com/en-us/crowdstrike-university/)
- [FalconPy documentation site & wiki](https://www.falconpy.io)
- [CrowdStrike blog](https://www.crowdstrike.com/blog/)

> Note: CrowdStrike has a strong, verified official GitHub presence at github.com/CrowdStrike (falconpy, psfalcon, gofalcon, rusty-falcon, falcon-scripts, falcon-operator, falcon-helm, community, helpful-links all confirmed). The SDKs are open-source and community-supported, not formal CrowdStrike products. In-console docs at falcon.crowdstrike.com require authentication; developer.crowdstrike.com is the public API reference. Falcon API uses OAuth2 with regional base URLs. A Terraform provider (CrowdStrike/terraform-provider-crowdstrike) manages Falcon console resources as infrastructure as code. crowdstrike-falconpy is the PyPI package name. falconpy.io now redirects to the Python SDK page on developer.crowdstrike.com (/sdks/python/), and falcon.crowdstrike.com/documentation redirects to the console login.

## Current state (2025-26)

Falcon Exposure Management (FEM) is CrowdStrike's current umbrella for exposure and vulnerability management, combining scanless vulnerability management with the capabilities CrowdStrike's current pages present as External Attack Surface Management (EASM) and Cyber Asset Attack Surface Management (CAASM) (the CrowdStrike EASM and CAASM capability pages, read December 2026). The names Falcon Spotlight, Falcon Surface and Falcon Discover are no longer the product-page names for these capabilities: Spotlight and Discover remain live Developer Center API collection names, and Falcon Surface still appears in CrowdStrike data sheets. Spotlight remains the scanless vulnerability engine inside FEM; whether CrowdStrike has formally renamed it is unverified as of December 2026.

AI-powered Network Vulnerability Assessment reached general availability in March 2025, free for existing FEM customers for up to 10% of licensed managed assets and capped at 10,000 assets (CrowdStrike press release, March 24, 2025). Charlotte AI (agentic AI) and Falcon Next-Gen SIEM are current platform components, and CrowdStrike was named a Leader in the 2025 IDC MarketScape: Worldwide Exposure Management (CrowdStrike press release, August 25, 2025).

Falcon Flex consumption licensing is the current commercial model, extended to CrowdStrike's managed and expert services as Flex for Services in March 2026. The Go, Pro and Enterprise bundles carry published per-device list prices (see the Editions and licensing note); Complete is quote-based ("Contact sales") and Flex is arranged through sales or channel. Confirm exact tier contents and per-asset pricing with CrowdStrike or a reseller, as bundle composition and Flex entitlements vary by contract.

## Related pages

- [Endpoint Security Reference](/ENDPOINT_SECURITY_REFERENCE.md)
- [Enterprise Security Controls Reference](/ENTERPRISE_SECURITY_CONTROLS.md)
- [Incident Response Reference Library](/INCIDENT_RESPONSE_REFERENCE.md)
- [Threat Intelligence Reference Library](/THREAT_INTELLIGENCE_REFERENCE.md)
- [Microsoft Defender for Endpoint & Vulnerability Management](/tools/microsoft-defender-endpoint.md)
- [Tanium](/tools/tanium.md)
- [Vendor Tool Pages](/tools/README.md)
- [Security Tool Documentation & Repositories](/SECURITY_TOOL_DOCUMENTATION.md)

---
*Generic reference. Confirm product facts, event IDs, fields and URLs against current vendor sources. Descriptive, not an endorsement.*
