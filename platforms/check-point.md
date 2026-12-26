# Check Point

Check Point is a network and cloud security vendor. Its gateways enforce access policy, inspect traffic, and apply threat prevention across data center, perimeter, and cloud boundaries. This page describes the product line as generally available in 2026. The licence tier an organization holds decides which capabilities are in force. The product details on this page were checked against Check Point's R82.20 administration guides; the guide pages cited here are dated between 28 September and 6 December 2026.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Network security engineers who run, tune or assess Check Point

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 13 min (2,969 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Check Point for network firewalling and threat prevention, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md), [Fortinet](/platforms/fortinet.md), [Citrix NetScaler](/platforms/citrix-netscaler.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-25, the residual-risk citation corrected from CWE-306 to CWE-287, AWS Marketplace prices added, six CISA KEV CVE ids (catalogue 2026.12.23) and the ATT&CK T1078 Valid Accounts mapping added, and product detail checked against the R82.20 administration guides ([#572](https://github.com/TeamStarWolf/TeamStarWolf/pull/572), ATT&CK v20.2)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Check Point sells security enforcement points and the management plane that controls them. The core enforcement product is the Check Point Network Security line of security gateways (formerly Quantum), which act as firewalls, intrusion prevention sensors, and threat prevention inspection points. Workspace Security (formerly Harmony) covers endpoint and email protection. Cloud Security (formerly CloudGuard) extends enforcement and posture checking into public cloud accounts and workloads.

The Cyber Security Platform (formerly Infinity) is the vendor name for tying these products to one shared policy and threat intelligence model. The intent is that a protection written once can apply at the gateway, the endpoint, and the cloud boundary, and that logs from each flow to one place.

For a network and security team, Check Point sits at the boundary between trust zones. It is where network segmentation is enforced, where inbound and outbound traffic is inspected, and where a network-layer virtual patch can hold a line while a host-level fix is scheduled.

Check Point does not publish a price list on the pages read; its products page sends a Get Pricing link to a partner locator (Cyber Security Products - Check Point Software, read 25 December 2026). The next-generation firewall page offers a Firewall-as-a-Subscription model: hardware firewalls paid monthly or annually (AI-Powered Next Generation Firewalls- Check Point Software, read 25 December 2026). The same page says one subscription includes the firewall, AI-powered threat prevention, cloud management and policy migration.

Check Point also sells on AWS Marketplace, where five listings were read, all sold by Check Point Software Technologies and not all that exist (AWS Marketplace, read 25 December 2026). The Cloud Firewall listing (formerly CloudGuard Network Security) is a machine image priced by usage per hour, with a 30-day free trial and a choice of pay-as-you-go or bring-your-own-licence. Its usage-costs table lists 291 per-hour rows, of which the first ten were read, ranging from $0.84 to $12.08 by instance type, with the recommended four-vCPU instance (c6in.xlarge) at $0.96, and additional AWS infrastructure costs may apply. A 365-day contract paid upfront is offered as an alternative to the usage pricing. The Multi-Domain Security Management listing is pay-as-you-go per hour. The Email Security listing (formerly Harmony Email & Collaboration) is a 12-month contract of five per-user dimensions from $10.70 to $109.14. The Security Solutions listing (formerly Infinity Platform and Services) is a one-month contract of three dimensions at $10,000.00 each that the descriptions mark as private offers. A WAF listing (formerly CloudGuard WAF) showed no price table.

## Architecture and how it works

A Check Point deployment separates the gateway from the management server. The gateway enforces the policy and inspects packets. The management server stores the policy, compiles it, and pushes an installed policy to each gateway. This split means an administrator edits policy centrally and then installs it to selected gateways. The word "compile" (here and in the residual-risk note) is unverified as of 25 December 2026: the R82.20 Security Management guide pages read do not use it for what the management server does at installation.

Gateways run a set of inspection functions called blades. A firewall blade handles stateful access control. An IPS blade inspects for known attack patterns. Threat Prevention blades add anti-bot, antivirus, and sandboxing checks. HTTPS inspection decrypts traffic so the inspection blades can read inside an encrypted session. The guide's Threat Prevention Components section lists these protections as IPS, Anti-Bot & Advanced DNS, Anti-Virus, and a SandBlast group of Threat Emulation, Threat Extraction and Zero Phishing (The Check Point Threat Prevention Solution, Threat Prevention guide, 10 November 2026). The same page says Threat Emulation inspects files and runs them in a virtual sandbox. The IPS profile guidance says IPS protections are enforced on HTTPS traffic only when HTTPS Inspection is enabled (Configuring IPS Profile Settings, Threat Prevention guide, 10 November 2026).

SmartConsole is the administrator client for editing policy and reviewing configuration. SmartEvent is the log and event analysis component, where security events from gateways are correlated and searched. Policy installation is a deliberate step: a change in SmartConsole does not take effect until it is installed to the gateway. An administrator's changes stay in a private session and must be published before they can be included in a policy installation (Session Flow for Administrators, Security Management guide, 6 December 2026). The Logging and Monitoring guide describes a SmartEvent Server with a SmartEvent Correlation Unit enabled alongside it (Deploying SmartEvent, Logging and Monitoring guide, 1 November 2026).

## Key capabilities

- Access policy: stateful rules that permit or deny traffic by source, destination, service, application, and user identity.
- IPS: signature and protocol-based intrusion prevention. Individual protections can target a specific CVE, which lets a gateway block exploitation of a named vulnerability at the network layer. This is a form of network virtual patching while the affected host is remediated.
- Threat Prevention: anti-bot detection, antivirus scanning, and sandbox analysis of files for unknown threats.
- HTTPS inspection: decryption of outbound and inbound TLS so content inspection can examine the payload rather than only the handshake.
- Suspicious Activity Monitoring: rules that block traffic matching an operator-defined condition without a full policy install, useful for a fast response to an active incident. The Logging and Monitoring guide says these rules are applied immediately and do not require a policy installation (Suspicious Activity Monitoring Rules, Logging and Monitoring guide, 1 November 2026). Starting in R82.20 they are integrated into the Access Control policy as a Dynamic Layer updated through the Gaia API (Suspicious Activity Monitoring Rules, Security Management guide, 6 December 2026). The same page says the older command line and SmartView Monitor are kept for backward compatibility.
- Identity awareness: binding access rules to users and groups rather than only to IP addresses.
- Logging and events: forwarding to SmartEvent and to external log collectors.

Each IPS and Threat Prevention protection carries an action. A protection set to Detect logs a match and allows the traffic. A protection set to Prevent blocks it. Confusing the two is a common gap, so profile action should be verified rather than assumed. The profile's Activation Settings table also defines Ask, which holds the file or traffic until the user decides, and Inactive, which deactivates a protection (Threat Prevention Profiles, Threat Prevention guide, 10 November 2026).

## Deployment and operations

Gateways deploy as physical appliances, virtual machines, or cloud instances. Clusters of two or more gateways provide failover for availability. Check Point describes a cluster as gateways configured as one logical object, adding redundancy through High Availability or Load Sharing (Gateway Cluster, Security Management guide, 6 December 2026). A glossary note in the ClusterXL guide gives a maximum of five members for a ClusterXL cluster (Introduction to ClusterXL, ClusterXL guide, 28 September 2026). The management server can be a dedicated appliance, a virtual machine, or a hosted service depending on licence. Check Point's AI Security Management page names the management platforms as Smart-1 Cloud, Smart-1 Appliances, or a Check Point Management Software perpetual licence (AI Security Management - Check Point Software, read 25 December 2026). Its FAQ says customers need not move management to Smart-1 Cloud and can keep it on-premises.

A Security Management Server activates its licence automatically when it connects to the User Center, on Check Point appliances (Managing Licenses, Security Management guide, 6 December 2026). The same page says changes to that server's Management Software Blade licences made in the User Center are synchronized to it.

Day-to-day work runs through SmartConsole: editing the rule base, assigning IPS and Threat Prevention profiles, and installing policy. Software and signature updates arrive from the vendor and are applied on a schedule. By default IPS, Anti-Virus and Anti-Bot protection updates run every two hours (Threat Prevention Scheduled Updates - Custom Threat Prevention, Threat Prevention guide, 10 November 2026). The same page says Threat Emulation engine updates run daily at 05:00 and image updates daily at 04:00 by default. IPS protection updates are frequent because new protections map to newly disclosed vulnerabilities.

Operationally, the team tracks which gateways run which policy version, which IPS profile is assigned to each gateway, and whether protections for current high-risk CVEs are set to Prevent. Change control matters because a policy install affects live traffic.

## Integrations and data flow

Check Point forwards logs to SIEM platforms over syslog or through dedicated log exporters, which supports detection and investigation workflows. Log Exporter supports syslog over TCP or UDP, formats including CEF, LEEF and JSON, mutual TLS authentication and export of security logs, audit logs or both (Log Exporter, Logging and Monitoring guide, 1 November 2026). Identity sources such as a directory service feed the identity awareness feature. The Identity Sources page names Browser-Based Authentication, AD Query, Identity Agents, Terminal Servers, RADIUS Accounting, Identity Collector, Identity Web API and Remote Access (Identity Sources, Identity Awareness guide, 26 November 2026). Threat intelligence feeds, both vendor and third party, can supplement the built-in protections. External custom intelligence feeds carry a per-feed action. For the Check Point, STIX and custom CSV formats this is Prevent, Detect or Inactive; for the Snort format it is According to Profile or Inactive (Importing External Custom Intelligence Feeds in SmartConsole, Threat Prevention guide, 10 November 2026). Check Point's own ThreatCloud continuously updates the Anti-Virus and Anti-Bot blades (The Check Point Threat Prevention Solution, Threat Prevention guide, 10 November 2026).

An API on the management server lets automation read and change policy, add objects, and install policy. This supports infrastructure-as-code patterns and ticket-driven firewall change automation. The API Server runs on the Management Server, and its access setting offers three options: the Management Server only, the addresses usable for GUI clients, or all addresses (Managing Security through API, Security Management guide, 6 December 2026). The same page says automatic start is on by default when the Management Server has more than 4 GB of RAM, and off when it has less. Cloud Security reads cloud provider APIs to discover assets and assess configuration posture. Check Point's Cloud Security Services page describes managing cloud security posture and detecting misconfigurations (Cloud Security Services - Check Point Software, read 25 December 2026). The reading of cloud provider APIs to discover assets is unverified as of 25 December 2026: that page covers posture and misconfigurations but does not state it.

Event data from SmartEvent supports the incident response process by giving responders a searchable record of what each gateway blocked or allowed.

## Adversary perspective

Check Point gateways enforce access, inspect traffic, and often terminate remote-access VPN, so adversaries treat them as appliances to compromise as much as policy to evade. The steps to lock the platform down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Edge and VPN exploitation: internet-facing gateways and their remote-access components are a standing target for this device class (ATT&CK T1190, Exploit Public-Facing Application). Six Check Point CVEs sit in CISA's Known Exploited Vulnerabilities catalogue (version 2026.12.23): CVE-2024-24919 (Quantum Security Gateways), CVE-2026-50751 (Security Gateway), CVE-2026-16232 (SmartConsole), and CVE-2026-85102, CVE-2026-93616 and CVE-2026-123039 (each listed against Multiple Products). The library covers [the Security Gateway VPN flaw](/case-studies/CHECK_POINT_VPN_CVE_2026_50751.md) and [the Gaia flaw](/case-studies/CHECK_POINT_GAIA_CVE_2026_123039.md).
- IPS set to Detect: a protection left in Detect logs a match and allows the traffic, so coverage is only apparent, and signatures can be evaded by encoding or fragmentation ([CWE-693](https://cwe.mitre.org/data/definitions/693.html)). Check Point's documentation shows several ways protections end up not blocking. Newly updated protections can sit in staging mode, whose default action is Detect (Configuring IPS Profile Settings, Threat Prevention guide, 10 November 2026). A gateway's IPS Activation Mode can be set to Detect only, which sets all its IPS protections to Detect only (Optimizing IPS - Custom Threat Prevention, Threat Prevention guide, 10 November 2026). Under heavy load, Adaptive IPS can let traffic bypass IPS inspection between configured high and low CPU and memory thresholds, resuming protection when resources recover (Optimizing IPS - Custom Threat Prevention, Threat Prevention guide, 10 November 2026).
- Inspection gaps: traffic excluded from HTTPS inspection is not examined inside the session. Check Point's HTTPS Inspection guidance says a connection that matches no inspection rule is not intercepted, so it passes without inspection (HTTPS Inspection, Security Management guide, 6 December 2026).
- Management and API abuse: the management server controls every gateway, so a stolen management credential or API key is high impact (ATT&CK T1685, Disable or Modify Tools). Using the stolen credential or key is Valid Accounts (ATT&CK T1078); T1685 covers disabling or modifying the security tooling once inside.

### Residual risk and own exposure

The management plane compiles and pushes policy to every gateway, so its compromise is a high-impact event, and internet-facing gateways and VPN endpoints are among the most-targeted assets. A gateway only enforces the installed policy and only inspects what it decrypts. Software currency and the management plane belong in the patch and monitoring scope ([CWE-287: Improper Authentication](https://cwe.mitre.org/data/definitions/287.html)). CISA's catalogue assigns CWE-287 to two of the six Check Point entries, CVE-2026-16232 (SmartConsole) and CVE-2026-50751 (Security Gateway).

### Why it matters

For a tester, gateway exposure, VPN endpoints, and IPS profile actions are the first things to characterize. For a defender, confirming protections are set to Prevent, isolating the management server, and keeping software current are what make the control real. See [the red team reference](/RED_TEAM_REFERENCE.md) and [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md).

## Hardening and secure use

- Administrator role separation: grant each operator the least privilege needed. Policy editors, read-only reviewers, and full administrators should hold distinct roles so a single account cannot both change and approve policy. Check Point ships three permission profiles (Read Only All, Read Write All and Super User) that cannot be edited or deleted but can be cloned (Assigning Permission Profiles to Administrators, Security Management guide, 6 December 2026). The same page names separate permissions, "Publish sessions without an approval" and "Approve / reject other sessions". A session approval cycle lets one administrator approve another's changes (Session Flow for Administrators, Security Management guide, 6 December 2026).
- API key handling: the management API uses keys and credentials for automation. Do not embed these in scripts, pipelines, or repositories. Hardcoded credentials are a recognized weakness (CWE-798: Use of Hard-coded Credentials). Store them in a secret manager and rotate them. Check Point's documentation describes an API key as a token used in place of an administrator name and password for API calls (Creating an Administrator Account with API Key Authentication, Security Management guide, 6 December 2026). The same page notes such an administrator can use only the API and not SmartConsole, and that the account has a configurable expiration date.
- Management-plane isolation: restrict access to the management server and SmartConsole to a dedicated administrative network. The management plane controls every gateway, so exposure of it is a high-impact event. Check Point's Trusted Clients feature limits access to the Security Management Server to a defined list of hosts, by address, range or netmask, with "Any" meaning all hosts (Defining Trusted Clients, Security Management guide, 6 December 2026). The API's "All IP addresses that can be used for GUI clients" access setting draws its permitted callers from that same Trusted Clients list (Managing Security through API, Security Management guide, 6 December 2026).
- IPS profile verification: confirm that protections for relevant vulnerabilities are set to Prevent, not Detect. A profile left in Detect gives the appearance of coverage while allowing the traffic through.
- HTTPS inspection governance: decryption exposes session content, so scope it carefully and exclude categories where inspection is inappropriate. Protect the inspection keys.
- Logging assurance: verify that gateways actually forward logs and that SmartEvent is receiving them, so an investigation is not missing records.

## Where it fits in the program

Check Point is a network enforcement and virtual-patching control in the program. When a vulnerability is disclosed and a host patch cannot be applied immediately, a Check Point IPS protection set to Prevent can reduce exposure at the network boundary. This connects vulnerability management to a concrete compensating control.

The gateway logs feed detection and incident response. Access policy supports segmentation goals. Cloud Security posture findings feed the cloud security review. The team should track IPS profile state as part of mitigation reporting, because a network virtual patch only counts when it is set to block.

## Resources

- Check Point Quantum Security Gateway Administration Guide
- Check Point IPS Administration Guide
- Check Point Threat Prevention Administration Guide
- Check Point SmartConsole documentation
- Check Point Management API Reference
- Check Point Cloud Security documentation (formerly CloudGuard)
- Check Point: its product pages read Network Security (formerly Quantum), Workspace Security (formerly Harmony), Cloud Security (formerly CloudGuard) and the Cyber Security Platform (Formerly Infinity) (read 25 November 2026)
- Check Point: the Cyber Security Products page's section headings are Hybrid Mesh Network Security, Workforce Security, Exposure Management, AI Security, and Security Operations & Platform (read 25 December 2026). Workspace Security is not a section heading there but appears in the page footer and as the title of the /harmony/ page
- Check Point: the Cloud Security Services page announces a partnership with Wiz for cloud-native application protection (Cloud Security Services - Check Point Software, read 25 December 2026)
- Check Point: the R82.20 guides' glossary defines "Check Point Firewall" with "Formerly: Security Gateway", while the guides' own titles and text still say Security Gateway (read 25 December 2026)
- Check Point R82.20 administration guides (Threat Prevention, Security Management, Logging and Monitoring, Identity Awareness, ClusterXL), at sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/ (read 25 December 2026)

## Related pages

- [Platforms index](/platforms/README.md)
- [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md)
- [Fortinet](/platforms/fortinet.md)
- [Citrix NetScaler](/platforms/citrix-netscaler.md)
- [Zscaler](/platforms/zscaler.md)

<!-- hub-links:start (written by scripts/build_hub_links.py from data/hub/tag_counts.json; do not edit) -->

On the Intelligence Hub: [Check Point entries](https://teamstarwolf.github.io/intelligence-hub/#/explore?vendor=check-point) · [Check Point entries linked to CISA KEV](https://teamstarwolf.github.io/intelligence-hub/#/explore?kev=1&vendor=check-point)

<!-- hub-links:end -->
