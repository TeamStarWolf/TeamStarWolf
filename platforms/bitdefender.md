# Bitdefender GravityZone

Bitdefender GravityZone is an endpoint protection and detection platform from Bitdefender. It combines layered prevention, endpoint detection and response, risk analytics, and hardening controls in one agent-based product. A single console manages policy, detections, and reporting, with an optional managed detection and response service.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Endpoint security engineers and SOC analysts who run, tune or assess Bitdefender GravityZone

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 14 min (3,105 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Bitdefender GravityZone for endpoint protection, detection and response, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md), [SentinelOne Singularity](/platforms/sentinelone.md), [Sophos](/platforms/sophos.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-31, corrected the hardening role citation from CWE-862 to CWE-269 Improper Privilege Management for an over-broad console role, keeping the sentence's authorization-weakness wording; named the agent, the console, and the Risk Management feature with its 0-to-100 company risk score, noted which documentation set the page cites and that EDR capabilities can differ with a company's plan; added the feature list's cloud-only and on-premises-only markings, the named prevention layers with the Windows-and-Linux limits for HyperDetect and Advanced Anti-Exploit, the documented incident response actions (including kill, quarantine, and isolate), the user-account-action sensor conditions, that the incident view shows automatic and analyst actions, the XDR sensor types and the Remote Shell add-on or managed-service license routes, how risk scans are started and the CSV Export view of the Findings and Vulnerabilities pages, the Device Control, Application Control (on-premises), Blocklist, and Content Control controls, the MDR models and Pre-Approved Actions, the Relay-role install in GravityZone Cloud and policy assignment, the default-or-clone policy start and the two recommended policies created where the MDR service is enabled, the exclusion types and folder-exclusion scope, the Event Push Service, the SIEM integrations, the Sekoia and Cyware marketplace entries, the Public API transport, its Reports and Network APIs, and its per-key rate limit, the IntelliZone and VirusTotal incident pivots, Bitdefender's own advisories covering the agent, the console, and the update server, the on-premises appliance roles across one to four appliances, the user activity log's policy records, the console roles, the Tamper Protection and Uninstall Password markings and the Anti-tampering module, the two kinds of API key, and the GravityZone Cloud two-factor-authentication and SAML single-sign-on facts ([#595](https://github.com/TeamStarWolf/TeamStarWolf/pull/595))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

GravityZone sits in the endpoint protection (EPP), endpoint detection and response (EDR), and extended detection and response (XDR) categories. It adds risk analytics that score endpoint and user configuration weaknesses, which connects prevention to exposure reduction. Bitdefender documents this capability as Risk Management (Risk Management, bitdefender.com, read 2026-12-31). Its company risk score runs from 0 to 100 and reflects risk from misconfigured system settings, from known vulnerabilities in installed applications, and from user behavior (Company risk score calculation, bitdefender.com, read 2026-12-31). The platform targets security operations teams that want prevention, detection, and response from one agent and console.

For a vulnerability management and security operations program, GravityZone provides endpoint prevention plus a view of misconfigurations and risky behavior that raise exposure. Its risk analytics complement scanner-based vulnerability data with endpoint and human risk signals. Licence tier and module entitlement decide what is in force, including EDR and XDR depth, risk analytics, and the managed service. The capabilities available in the EDR feature can differ with a company's current plan (Endpoint Detection and Response (EDR), bitdefender.com, read 2026-12-31). XDR sensors are licensed separately, by sensor type (eXtended Detection and Response (XDR), bitdefender.com, read 2026-12-31).

## Architecture and how it works

Each protected endpoint runs the GravityZone agent, which carries the prevention and detection layers locally. Bitdefender's endpoint agent is Bitdefender Endpoint Security Tools (Security agents, bitdefender.com, read 2026-12-31). The agent reports to a central console, available as a cloud service or an on-premises deployment. The console is GravityZone Control Center (Understanding GravityZone architecture, bitdefender.com, read 2026-12-31). In Bitdefender's feature list, extended detection and response, Risk Management, and email security are marked available on the cloud platform only, and Application Control (Whitelisting) is marked on-premises only (Features by endpoint type, bitdefender.com, read 2026-12-31). Where this page cites Bitdefender's documentation, it is the GravityZone Cloud documentation unless the sentence says on-premises. Policy flows from the console to agents, and detections and telemetry flow back for review.

Prevention is layered. Pre-execution controls score files before they run, machine-learning models classify unknown samples, and behavioral monitoring watches process activity during execution. HyperDetect is an added pre-execution layer: Bitdefender says it uses heuristics built on machine learning and artificial intelligence to detect advanced attacks before they execute (HyperDetect, bitdefender.com, read 2026-12-31). Advanced Threat Control is the behavioral layer: it scores the actions of running processes and, when a process's overall score reaches a threshold, treats it as harmful and tries to disinfect the detected file (Advanced Threat Control, bitdefender.com, read 2026-12-31).

Anti-exploit and anti-ransomware layers target specific attack techniques. The anti-exploit layer is Advanced Anti-Exploit, which targets exploits that abuse memory-corruption flaws in common applications (Advanced Anti-Exploit, bitdefender.com, read 2026-12-31). The anti-ransomware layer is Ransomware Mitigation, which detects abnormal encryption, blocks the process, and restores files from backup copies (Ransomware Mitigation, bitdefender.com, read 2026-12-31). It runs on Windows and needs the Advanced Threat Control and Antimalware modules, which are available when the agent runs in Detection and prevention mode (Ransomware Mitigation, bitdefender.com, read 2026-12-31). Bitdefender's feature list marks HyperDetect and Advanced Anti-Exploit for Windows and Linux and not for macOS (Features by endpoint type, bitdefender.com, read 2026-12-31). This defense in depth aims to stop threats at whichever layer catches them first.

EDR and XDR add detection correlation, investigation, and response across endpoints and connected sources. XDR correlates data from sensors for cloud, identity, network, and productivity sources (eXtended Detection and Response (XDR), bitdefender.com, read 2026-12-31). Detections link related activity so an analyst reviews a chain rather than isolated events.

Response actions include isolation, process termination, and remediation, run by policy or on analyst command. In an incident, documented response actions include isolating an endpoint and removing it from isolation, killing a process, quarantining a file, and scanning for indicators of compromise (IOCs) (Investigating Incidents, bitdefender.com, read 2026-12-31). The user-account actions, such as disabling an account or forcing a credentials reset, each require one of the sensors listed for the action, for example Active Directory or Office 365 (Investigating Incidents, bitdefender.com, read 2026-12-31). For a process, the incident view shows the actions GravityZone took automatically and the ones an analyst can still take (Investigating Incidents, bitdefender.com, read 2026-12-31). Analysts can also open a remote shell session on an endpoint involved in an incident (Remote shell, bitdefender.com, read 2026-12-31). It needs a Remote Shell add-on license with a product that includes EDR or XDR, or a Bitdefender MDR (managed detection and response), MDR Plus, MXDR, or MXDR Plus license (Remote shell, bitdefender.com, read 2026-12-31).

Risk analytics scan endpoint and user configuration for weaknesses such as misconfigurations and risky settings. Risk Management scans run on demand or on a schedule set in policy (Risk Management, bitdefender.com, read 2026-12-31). The result is a risk score that highlights where hardening would reduce exposure. Hardening controls, including application and device control, limit what can run and connect. Device Control applies blocking rules and exceptions, by policy, to external devices such as USB flash drives and Bluetooth devices (Device Control, bitdefender.com, read 2026-12-31). On-premises, Application Control lets an administrator allowlist applications (Application Control, bitdefender.com, read 2026-12-31). Blocklist stops chosen files, applications, or network connections (Blocklist, bitdefender.com, read 2026-12-31), and Content Control has an Application Blacklisting section (Content Control, bitdefender.com, read 2026-12-31).

## Key capabilities

- Layered prevention combining pre-execution scoring, machine learning, and behavioral monitoring.
- Anti-exploit and anti-ransomware layers targeting specific attack techniques.
- EDR and XDR for detection correlation, investigation, and response.
- Risk analytics that score endpoint and human misconfigurations and risky behavior.
- Hardening controls, including application control, device control, and policy enforcement.
- Managed detection and response as an optional service run by Bitdefender analysts. Bitdefender describes it as a human-led service that keeps its analysts in the response loop and gives them Pre-Approved Actions to respond with (Bitdefender Managed Detection and Response (MDR + SOC), bitdefender.com, read 2026-12-31).
- Single console management for policy, detections, and reporting.
- Flexible deployment as a cloud service or on-premises console.

Feature availability follows the licensed tier. A tenant may run endpoint protection alone or add EDR, XDR, risk analytics, and the managed service. The managed service comes in several models, among them Bitdefender MDR and Bitdefender MDR Plus, with MDR Premium, MDR Enterprise, and MDR Foundations listed as legacy models (MDR service, bitdefender.com, read 2026-12-31).

## Deployment and operations

Agents deploy from the GravityZone console, a deployment package, or standard software distribution tools. In GravityZone Cloud, the first endpoint in a network to receive the agent must hold the Relay role; without a Relay, the agent cannot be installed remotely on the other endpoints in that network (Install security agents - standard procedure, bitdefender.com, read 2026-12-31). Policies apply to groups of endpoints, each with its own prevention, detection, and hardening settings. Policies are assigned to endpoints or groups from the Network page (Assigning policies, bitdefender.com, read 2026-12-31). Begin with recommended policy, confirm the baseline in the environment, then tighten application and device control. A new policy starts from the default policy template, and a policy can also be cloned from an existing one (Creating policies, bitdefender.com, read 2026-12-31). Where the MDR service is enabled, GravityZone also creates two recommended policies automatically, a workstation policy and a server policy (Creating policies, bitdefender.com, read 2026-12-31).

Operational work includes reviewing detections, acting on risk analytics findings, and tuning exclusions. Scope exclusions narrowly to a path, process, or hash rather than a broad folder, because wide exclusions create blind spots. GravityZone supports several antimalware exclusion types, including file, folder, process, and file hash, and a folder exclusion covers every file and process in that folder and all of its subfolders (Exclusions, bitdefender.com, read 2026-12-31). Monitor agent health so every endpoint reports in and runs current protection.

Risk analytics adds a recurring task: review the highest risk findings and drive hardening changes that lower the score. Coordinate these changes with configuration and patch owners so endpoint risk reduction aligns with the broader program. Where the managed service is licensed, define response authorization and escalation paths in advance.

## Integrations and data flow

GravityZone exports detections and events to SIEM platforms for correlation and archival. The API and connectors forward endpoint and XDR events into a central store. GravityZone pushes event notifications to a receiving web service, and the Event Push Service API sets which notifications are sent (Push, bitdefender.com, read 2026-12-31). Documented SIEM integrations include Splunk, in a procedure written for Bitdefender partners (Integrate GravityZone Cloud with Splunk, bitdefender.com, read 2026-12-31), Microsoft Sentinel (Integrate GravityZone with Microsoft Sentinel, bitdefender.com, read 2026-12-31), and a generic connector for SIEM platforms without an HTTPS listener (Generic integrations for SIEM platforms without HTTPS listeners, bitdefender.com, read 2026-12-31). Verify the supported connector and event format for the entitled tier before relying on it.

SOAR platforms consume GravityZone alerts and call the API to drive automated response playbooks. The Sekoia entry in Bitdefender's Technology Alliances Marketplace says Sekoia.io ingests GravityZone events and alerts through the Push Service and can respond automatically through the Public API, for example by isolating a host (Sekoia, bitdefender.com, read 2026-12-31). The Cyware entry describes an app for Cyware Orchestrate that retrieves information from a GravityZone deployment and can change blocklists and isolate endpoints; the entry says Cyware's platform integrates SOAR technology (Cyware, bitdefender.com, read 2026-12-31).

The API also supports custom reporting and bulk device management. The Public API uses JSON-RPC 2.0 over HTTP POST, and the APIs it exposes include a Reports API and a Network API (Public API, bitdefender.com, read 2026-12-31). It limits the request rate for each API key and returns HTTP 429 with a Retry-After header when the limit is passed (Public API, bitdefender.com, read 2026-12-31). The Public API page's HTTP status table gives ten requests per second, and its error table says limits can vary by method and subscription tier (Public API, bitdefender.com, read 2026-12-31). Treat the API as a control plane because it can change policy and isolate hosts across the estate.

Risk analytics findings can feed exposure reporting so endpoint misconfiguration risk sits beside scanner-based vulnerability data. After a risk scan, Risk Management shows the network's risk status on a dashboard in the console (Risk Management, bitdefender.com, read 2026-12-31). Its Findings page has an Export view option that saves up to 1,500 rows of the view to a CSV file (Findings, bitdefender.com, read 2026-12-31), and its Vulnerabilities page has the same option (Vulnerabilities, bitdefender.com, read 2026-12-31). External threat intelligence enriches detections with context. Where the IntelliZone integration is set up, an analyst investigating an XDR incident can pivot to Bitdefender's IntelliZone threat intelligence portal for more on a threat actor or an IOC (Integrating with IntelliZone Portal and accessing Threat Intelligence data, bitdefender.com, read 2026-12-31). The incident graph also offers lookups of IP addresses and domains on VirusTotal (Investigating Incidents, bitdefender.com, read 2026-12-31). This flow links prevention, detection, and exposure into one program view.

## Adversary perspective

Because GravityZone is the prevention and detection control on the host, adversaries treat it as something to blind or disable, and its agent and console are themselves an attack surface. The steps to lock the platform down are in the "Hardening and secure use" section that follows.

### Evasion and tampering

- Impairing the agent (ATT&CK T1685, Disable or Modify Tools): with local administrator rights an attacker tries to stop or uninstall the agent, cut its connectivity to the console, or move it into a weaker policy. Tamper protection and tight exclusion scoping are the countermeasures. Bitdefender's feature list marks Tamper Protection (self protect) and Uninstall Password for Windows and macOS and not for Linux (Features by endpoint type, bitdefender.com, read 2026-12-31). The uninstall password can be set in the installation package (Install security agents - standard procedure, bitdefender.com, read 2026-12-31).
- Running below or around the agent: bring-your-own-vulnerable-driver (BYOVD) and user-mode unhooking aim to act outside the agent's visibility, and a broad path or process exclusion becomes a safe harbor to run from. GravityZone's Anti-tampering module has two technologies for Windows: Vulnerable drivers, which detects exploitable drivers and denies access to them by default, and Callback evasion, which detects when the agent's callback functions have been removed or disabled (Anti-tampering, bitdefender.com, read 2026-12-31).
- Console and API abuse: a stolen API key or a hijacked console session lets an attacker change policy, isolate hosts, or pull telemetry across the estate, which turns the control into a foothold ([CWE-269](https://cwe.mitre.org/data/definitions/269.html)).

### Residual risk and own exposure

The agent runs with high privilege on every host, so a flaw in the agent or the console is high-impact, and endpoint agents across the industry have carried privilege-escalation and remote issues. Bitdefender publishes its own security advisories, and the list includes entries for the agent, the GravityZone Console, and the GravityZone Update Server (Security Advisories, bitdefender.com, read 2026-12-31). Where the console runs on-premises, the server and its database are additional targets. An on-premises deployment needs one instance of each of four roles (Database Server, Update Server, Web Console, and Communication Server), spread over one to four GravityZone appliances (GravityZone VA, bitdefender.com, read 2026-12-31). The agent version and the console belong in the patch and monitoring scope, and no agent catches every technique on its own.

### Why it matters

Treating the endpoint control as infallible is the mistake. A mature program monitors the control's own health, including uninstalls, policy changes, and reporting gaps, as a detection signal, and keeps the agent current. The console's user activity log records policy creation, edits, renames, assignments, and deletions (User activity log, bitdefender.com, read 2026-12-31). See [the red team reference](/RED_TEAM_REFERENCE.md) for the evasion techniques and [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md) for keeping the control itself in scope.

## Hardening and secure use

Apply role-based access so each console operator holds only the scope their duties need. Separate read-only analyst roles from administrators who can change policy or run response. GravityZone provides built-in roles including Company Administrator, Network Administrator, and Security Analyst, where the Security Analyst role is read-only (User roles, bitdefender.com, read 2026-12-31). Review role assignments on a schedule and remove access that is no longer needed, because over-broad roles are an authorization weakness (CWE-269, improper privilege management).

Protect API keys as secrets. A GravityZone API key embedded in a script or pipeline is a credential exposure risk (CWE-798, use of hard-coded credentials). A personal API key is tied to a user account, and a service API key works through a dedicated service account that does not depend on the user who created it (Service API keys, bitdefender.com, read 2026-12-31). Service API keys use the `X-API-Key` HTTP header, are shown only once at creation, and are capped at 50 active keys per company with a maximum one-year expiration (Service API keys, bitdefender.com, read 2026-12-31). Personal API keys are scoped to the chosen APIs when generated and are shown once (Your account, bitdefender.com, read 2026-12-31). Personal API keys have no mandatory expiration and work with the Event Push Service, which service API keys do not (Service API keys, bitdefender.com, read 2026-12-31). Store keys in a secrets manager, scope them to the minimum needed, and rotate them on a defined cadence. Revoke keys that are unused.

Enable tamper protection so an attacker with local privileges cannot disable or remove the agent. Keep tamper-protection settings and recovery options under controlled access in the console.

Enforce multi-factor authentication for console sign-in and prefer federation through the organization's identity provider. For GravityZone Cloud, two-factor authentication has been mandatory since April 2022 for all accounts except those that log in through another identity provider, where it cannot be enabled in GravityZone and is not enforced (Enforcing two-factor authentication (2FA) in GravityZone Cloud FAQ, bitdefender.com, read 2026-12-31). For a federated account, multi-factor authentication therefore has to be enforced at the identity provider. Single sign-on through a third-party identity provider uses Security Assertion Markup Language (SAML) 2.0, and Bitdefender lists AD FS, Okta, and Entra ID as the identity providers it has tested (Configuring GravityZone Control Center single sign-on using a 3rd party identity provider, bitdefender.com, read 2026-12-31). An administrator who enables single sign-on for other accounts cannot enable it for their own account and keeps using two-factor authentication (Enforcing two-factor authentication (2FA) in GravityZone Cloud FAQ, bitdefender.com, read 2026-12-31).

Keep tenant configuration consistent so no endpoint group drifts into a weaker policy than intended. Audit exclusions, application control, and device control regularly. Where the console runs on-premises, harden the server, restrict access to it, and protect its database.

## Where it fits in the program

GravityZone is the endpoint prevention and detection layer, with risk analytics that tie it to exposure reduction. In a vulnerability management program, it provides execution-level visibility that scanner findings cannot, plus a view of endpoint and user misconfiguration risk. A scanner reports exposure; GravityZone reports whether a host is under attack and where its configuration is weak.

Risk analytics help rank hardening work alongside patching, because a misconfiguration can be as exploitable as a missing patch. Feeding GravityZone detections into the SIEM and SOAR links exposure data to detection and response. The optional managed service lets a lean team sustain monitoring without building a full in-house watch.

## Resources

- Bitdefender GravityZone product documentation
- GravityZone administrator guide
- Bitdefender GravityZone API documentation
- Bitdefender managed detection and response service documentation
- Understanding GravityZone architecture, Security agents, Features by endpoint type, HyperDetect, Advanced Threat Control, Advanced Anti-Exploit, Ransomware Mitigation, and Anti-tampering (bitdefender.com, GravityZone Cloud documentation, read 2026-12-31)
- Endpoint Detection and Response (EDR), eXtended Detection and Response (XDR), Investigating Incidents, Remote shell, Risk Management, Findings, Vulnerabilities, and Company risk score calculation (bitdefender.com, GravityZone Cloud documentation, read 2026-12-31)
- Device Control, Blocklist, Content Control, Exclusions, Creating policies, Assigning policies, and Install security agents - standard procedure (bitdefender.com, GravityZone Cloud documentation, read 2026-12-31)
- Push, Integrate GravityZone Cloud with Splunk, Integrate GravityZone with Microsoft Sentinel, Generic integrations for SIEM platforms without HTTPS listeners, Public API, Integrating with IntelliZone Portal and accessing Threat Intelligence data, Service API keys, Your account, User roles, User activity log, MDR service, Enforcing two-factor authentication (2FA) in GravityZone Cloud FAQ, and Configuring GravityZone Control Center single sign-on using a 3rd party identity provider (bitdefender.com, GravityZone Cloud documentation, read 2026-12-31)
- Application Control and GravityZone VA (bitdefender.com, GravityZone on-premises documentation, read 2026-12-31)
- Bitdefender Managed Detection and Response (MDR + SOC) and Security Advisories (bitdefender.com, read 2026-12-31)
- Sekoia and Cyware (bitdefender.com, Technology Alliances Marketplace, read 2026-12-31)
- Disable or Modify Tools (attack.mitre.org, read 2026-12-31)
- CWE-269: Improper Privilege Management and CWE-798: Use of Hard-coded Credentials (cwe.mitre.org, read 2026-12-31)

## Related pages

- [Platforms index](/platforms/README.md)
- [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md)
- [SentinelOne Singularity](/platforms/sentinelone.md)
- [Sophos](/platforms/sophos.md)
- [Trellix](/platforms/trellix.md)
