# Cisco ISE

Cisco Identity Services Engine (ISE) is a network access control platform. It decides whether a device may join the network, what it may reach once admitted, and whether it should be quarantined. This page describes the product as generally available in 2026. Release 3.5, with a release date of 22 September 2025, is the newest release on Cisco's support page (Cisco Identity Services Engine, cisco.com, read 2026-12-31). The licence tier decides which features are in force. The tiers are named Essentials, Advantage, and Premier (Licensing, "Tier Licenses", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Network and identity engineers who run, tune or assess Cisco ISE

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 15 min (3,525 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Cisco ISE for network access control, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md), [Cisco Duo](/platforms/cisco-duo.md), [Cisco Secure Access](/platforms/cisco-secure-access.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-31, ATT&CK T1556 corrected to T1200 (Hardware Additions) for MAC Authentication Bypass spoofing; and Release 3.5, the Essentials, Advantage, and Premier licence tiers, the node personas, identity sources and authentication protocols, the profiling probes, the posture types, the Change of Authorization settings, Adaptive Network Control and pxGrid 2.0 detail, the appliances and virtual platforms, node failover, the internal certificate authority, certificate-expiry alarms, live logs, audit reports, role-based admin access, the pxGrid separate-certificate rule, Cisco's own advisories and the Known Exploited Vulnerabilities catalog entries, and the switch-side host-mode and inaccessible authentication bypass behaviors added ([#596](https://github.com/TeamStarWolf/TeamStarWolf/pull/596), ATT&CK v20.2)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Network access control governs admission to the network itself, at the switch port and the wireless connection, before a device reaches application services. Cisco ISE is the policy decision point for this. It authenticates devices and users, evaluates their state, and tells the network device what access to grant. Cisco describes it as "an identity-based network access control and policy enforcement system" and as a shared policy engine for controlling endpoint access and administering network devices (Overview of Cisco ISE, "Introduction to Cisco ISE", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).

ISE sits between the directory and identity sources on one side and the network access devices, switches and wireless controllers, on the other. A switch or controller asks ISE whether to admit a connecting device, and ISE answers with an access decision: permit, deny, or a constrained access such as a guest or quarantine profile. The identity sources are an internal user database, an internal endpoint database, and external sources, among them Active Directory, Lightweight Directory Access Protocol (LDAP), RADIUS token servers, and RSA (Asset Visibility, "Internal and External Identity Sources", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31). Cisco ISE treats a network access device such as a switch or router as an authentication, authorization, and accounting (AAA) client (Secure Access, "Define Network Devices in Cisco ISE", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31), and it supports third-party devices through network device profiles (Secure Access, "Third-Party Network Device Support in Cisco ISE", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).

For a network and security team, ISE is where identity and device posture turn into enforced segmentation at the access layer. It is also a lever during incident response, because it can quarantine a device already on the network.

## Architecture and how it works

ISE deploys as a set of nodes with distinct roles. A policy administration node holds configuration. Policy service nodes make the live authentication and authorization decisions for network devices. Monitoring nodes collect logs and reporting data. In a distributed deployment these roles spread across several nodes for scale and availability. Cisco calls these roles personas and names four: Administration, Policy Service, Monitoring, and pxGrid (Deployment of Cisco ISE, "Cisco ISE deployment terminology", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31). Its guide abbreviates the nodes as PAN (Policy Administration Node), PSN (Policy Service Node), and MnT (Monitoring and Troubleshooting node) (Deployment of Cisco ISE, "High availability for administrative node", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).

A network access device, such as a switch, sends an authentication request to a policy service node. ISE evaluates the request against its policy set and returns an authorization result. That result can be a permit, a denial, a dynamic VLAN assignment, a downloadable ACL, or a security group tag. The result comes from an authorization profile, which the permission element of an authorization rule maps to (Segmentation, "Authorization Policies", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31); a profile's common tasks include a downloadable ACL, a VLAN, and a security group tag (Segmentation, "Authorization Profile Settings", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).

Because ISE speaks to the network devices themselves, enforcement happens at the port and the wireless session, not at a later inspection point. A Change of Authorization message lets ISE change an active session after the fact, which is how a device already connected can be moved to quarantine. The profiling service's global Change of Authorization (CoA) setting is No CoA, Port Bounce, or Reauth; under Port Bounce, a wireless endpoint is sent a Packet-of-Disconnect and a wired port with several active sessions is reauthenticated instead (Asset Visibility, "Change of Authorization Issued for Each Type of CoA Configuration", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).

## Key capabilities

- 802.1X access control: standards-based port authentication where the device or user presents credentials or a certificate before the port is opened. A network access policy set can use Extensible Authentication Protocol (EAP) methods, among them EAP-TLS, PEAP, and EAP-FAST (Segmentation, "Supported Network Access Policy Set Protocols", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31), and the Essentials tier enables 802.1X (Licensing, "Tier Licenses", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).
- MAC Authentication Bypass: admission of devices that cannot do 802.1X, such as printers and some IoT devices, by their hardware address, usually with tighter authorization. Cisco ISE treats a request whose RADIUS Service-Type is Call-Check as MAC Authentication Bypass (MAB) (Asset Visibility, "Anomalous behavior detection in Cisco ISE", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31), and with Process Host Lookup selected Cisco ISE processes such a PAP or CHAP request when its user name equals the Calling-Station-ID (Segmentation, "Allowed Protocols", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31). The Essentials tier enables MAB (Licensing, "Tier Licenses", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).
- Posture assessment: checking an endpoint's state, such as patch level or agent presence, and granting access according to the result. Posture types include Agent and Agent Stealth, which stay on the client, and Temporal Agent and Agentless Posture, which remove themselves when they finish (Compliance, "Posture Types", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31), and the Premier tier enables posture (Licensing, "Tier Licenses", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).
- Endpoint profiling: identifying what a connecting device is, by its attributes, so policy can treat a phone differently from a laptop. The profiling service classifies devices using network probes, among them the DHCP, RADIUS, HTTP, SNMP, and DNS probes (Asset Visibility, "Network Probes Used by Profiling Service", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31), and the Advantage tier enables it (Licensing, "Tier Licenses", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).
- TrustSec security group tags: assigning a tag to a session so downstream enforcement can permit or deny by group rather than by IP address. TrustSec classifies each packet at the network edge from the device and user identity established at authentication, and a tag on the packet carries that classification along the path (Segmentation, "TrustSec Architecture", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31), and the Advantage tier enables it (Licensing, "Tier Licenses", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).
- Downloadable ACLs: pushing an access control list to the switch port for a specific session. A downloadable ACL is configured in Cisco ISE and used in its authorization policies, and a policy enforcement point such as a switch applies an ACL's entries to a resource (Segmentation, "Downloadable ACLs", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).
- Change of Authorization: changing or terminating an active session, which is the mechanism behind quarantine.
- Adaptive Network Control: operator or automation-driven actions to quarantine, shut, or re-authenticate an endpoint. Adaptive Network Control (ANC) runs on the Administration node and supports wired and wireless deployments (Maintain and Monitor, "Adaptive Network Control", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31); its policy actions also include a port bounce (Maintain and Monitor, "Configure Network Access Settings", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31), and the Advantage tier enables it (Licensing, "Tier Licenses", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).
- pxGrid context sharing: publishing session and identity context to partner platforms and consuming their input. pxGrid 2.0 works over REST and WebSocket interfaces, and Cisco says integrations built on the older XMPP-based pxGrid 1.0 have stopped working (Cisco pxGrid, "Cisco pxGrid and ISE", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31); the Advantage tier enables it (Licensing, "Tier Licenses", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31). A client can use pxGrid services only after it registers and its account is approved (Cisco pxGrid, "pxGrid Client Management", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).

## Deployment and operations

ISE runs on dedicated appliances or virtual machines, deployed as policy administration, policy service, and monitoring nodes. Cisco supplies the appliance as the Cisco Secure Network Server (SNS), and it documents requirements for running Cisco ISE on VMware, Linux KVM, Microsoft Hyper-V, Nutanix AHV, and Red Hat OpenShift (Cisco ISE hardware and virtual appliance requirements, Installation Guide, Release 3.5, cisco.com, read 2026-12-31). Cisco's support page lists the SNS 3700 Series with an end-of-life mark and the SNS 3800 Series without one (Cisco Identity Services Engine, cisco.com, read 2026-12-31). Cisco's notice for the SNS 3715, 3755, and 3795 gives an end-of-sale date of 30 December 2025 and a last date of support of 31 December 2030 (End-of-Sale and End-of-Life Announcement for the Cisco Secure Network Server 3715, 3755 and 3795, cisco.com, read 2026-12-31).

Policy service nodes are placed near the network access devices they serve. Redundancy across nodes keeps authentication working if one node fails, which matters because a failed decision point can block legitimate access. Once the automatic failover feature is enabled, which needs two Administration nodes and a health check node, the secondary PAN is promoted automatically if the primary fails (Deployment of Cisco ISE, "Support for Automatic Failover for the Administration Node", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31). Policy Service Nodes placed in a node group detect a failed member and reset its URL-redirected sessions (Deployment of Cisco ISE, "Policy Service Node", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31), and two Monitoring nodes can form a primary and secondary pair (Deployment of Cisco ISE, "Configure MnT Nodes for Automatic Failover", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).

Operational work includes maintaining the policy sets, the identity source connections, and the certificates used for 802.1X and for the administrative interfaces. Cisco ISE identifies its nodes with certificates, which may be self-signed or signed by an external certificate authority (CA) (Basic Setup, "Certificate Management in Cisco ISE", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31). Certificate expiry is a common operational failure, because an expired certificate breaks authentication for every device that relies on it. Cisco ISE raises expiration alarms 90, 60, and 30 days before a system certificate expires, and then every day for the last 30 (Basic Setup, "Validity of X.509 Certificates", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).

Monitoring nodes hold the live log of authentication and authorization decisions, which the team uses to troubleshoot why a device was admitted, denied, or quarantined. The Live Logs window shows recent RADIUS authentications, though it can be viewed only on the Primary PAN (Maintain and Monitor, "RADIUS Live Logs", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).

## Integrations and data flow

ISE integrates with directory and identity sources to authenticate users and with certificate authorities for certificate-based access. Cisco ISE includes an internal certificate authority that issues and manages certificates for endpoints, with the Primary PAN as the root and the Policy Service Nodes as subordinate authorities (Basic Setup, "Cisco ISE CA Service", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31). pxGrid is the integration bus: partner platforms subscribe to session and identity context, and some can request actions such as quarantine. A partner system connected through pxGrid can have Cisco ISE quarantine a user or a device with an Adaptive Network Control action (Cisco pxGrid, "Cisco pxGrid and ISE", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).

ISE forwards logs to SIEM platforms, which supports detection and investigation. Cisco ISE sends these logs to remote syslog targets following the syslog protocol (RFC 3164), which the guide notes runs over UDP and is not secure (Maintain and Monitor, "Configure Remote Syslog Collection Locations", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31). UDP syslog is the default type for a remote logging target, and the target type can instead be set to TCP syslog or secure syslog (Basic Setup, "Remote Logging Targets settings", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31). A SIEM or SOAR workflow can in turn drive an Adaptive Network Control action through the integration, so a detection can trigger a quarantine.

The data flow during an incident runs both ways: ISE publishes who and what is on the network, and it accepts an instruction to change a session for a device of concern.

## Adversary perspective

ISE is the access-layer policy decision point, so adversaries work to slip past admission or to neutralize its quarantine, and the ISE nodes themselves are a high-value target. The steps to lock it down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- MAC Authentication Bypass spoofing (ATT&CK T1200): because MAB trusts a hardware address, an attacker spoofs the MAC of an admitted printer or IoT device to inherit its access. Tightly scoped MAB authorization limits the gain. T1200 (Hardware Additions) covers physically bringing a device into a network to gain access, and one of its mitigations names 802.1X network access control (Hardware Additions, attack.mitre.org, read 2026-12-31). Cisco ISE's anomalous behavior detection marks a suspicious endpoint and, with enforcement enabled, sends a Change of Authorization that re-authenticates or quarantines it; Cisco names MAC address spoofing among the risks this helps mitigate (Asset Visibility, "Anomalous behavior detection in Cisco ISE", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).
- Rogue device behind an authenticated port: a hub or a device placed behind an already-authenticated endpoint can ride its session where port security does not re-check. On Cisco Catalyst 9600 switches, a port in multiple-hosts mode grants network access to every attached client once one of them is authorized (Configuring IEEE 802.1x Port-Based Authentication, "802.1x Host Mode", Security Configuration Guide, Cisco IOS XE 26.x.x (Catalyst 9600 Switches), cisco.com, read 2026-12-31). The switch port procedure in the Cisco ISE guide enables Multi-Auth host mode, which allows one authenticated phone and any number of authenticated data devices on a port (Integration, "Enable Switch Ports for 802.1X and MAB", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).
- Quarantine evasion: a Change of Authorization or Adaptive Network Control action that applies on wired but not wireless, or the reverse, lets a device reconnect on the uncovered medium. A switch-port shutdown applies only to wired media, the port then has to be reinstated by hand, and Cisco says some devices may not support the shutdown, though most switches should (Maintain and Monitor, "ANC NAS Port Shutdown Flow", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31). Where a quarantined endpoint does not reauthenticate after a policy change, Cisco lists a wrongly set authentication timer on the client or authentication interval on the switch as possible causes (Maintain and Monitor, "Quarantined Endpoints Do Not Renew Authentication Following Policy Change", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).
- Admin and credential abuse ([CWE-798](https://cwe.mitre.org/data/definitions/798.html), [CWE-269](https://cwe.mitre.org/data/definitions/269.html)): stolen identity-source or integration credentials, or a hijacked admin session, let an attacker rewrite policy and admit themselves.

### Residual risk and own exposure

ISE decides admission but does not inspect what an admitted device then does, and a fail-open design admits everything when a node is unreachable. Fail-open is a switch setting: Cisco Catalyst 9600 switches call it inaccessible authentication bypass, or critical authentication (Configuring IEEE 802.1x Port-Based Authentication, "802.1x Authentication with Inaccessible Authentication Bypass", Security Configuration Guide, Cisco IOS XE 26.x.x (Catalyst 9600 Switches), cisco.com, read 2026-12-31). On a port configured for it, the switch grants a host network access when every RADIUS server is unavailable, and a newly connected host is placed in the critical VLAN, an access VLAN the administrator chose (Configuring IEEE 802.1x Port-Based Authentication, "802.1x Authentication with Inaccessible Authentication Bypass", Security Configuration Guide, Cisco IOS XE 26.x.x (Catalyst 9600 Switches), cisco.com, read 2026-12-31).

Network access and management appliances have carried pre-authentication flaws, so the ISE nodes belong in the patch and monitoring scope like any internet-adjacent management surface. A Cisco advisory first published on 25 June 2025 covers three flaws, two in Releases 3.3 and 3.4 and one in Release 3.4 only, that let an unauthenticated remote attacker run code as root (Cisco Identity Services Engine Unauthenticated Remote Code Execution Vulnerabilities, sec.cloudapps.cisco.com, read 2026-12-31). It says the Cisco Product Security Incident Response Team (PSIRT) learned in July 2025 of attempted exploitation of two of the three (Cisco Identity Services Engine Unauthenticated Remote Code Execution Vulnerabilities, sec.cloudapps.cisco.com, read 2026-12-31). Another Cisco advisory, published on 16 September 2026, covers an application programming interface (API) flaw that lets an unauthenticated remote attacker bypass authentication (Cisco Identity Services Engine Authentication Bypass Vulnerability, sec.cloudapps.cisco.com, read 2026-12-31). It lists a fix for each of Releases 3.1 through 3.5 and says the PSIRT is aware of active exploitation (Cisco Identity Services Engine Authentication Bypass Vulnerability, sec.cloudapps.cisco.com, read 2026-12-31). Three Cisco ISE vulnerabilities appear in the Cybersecurity and Infrastructure Security Agency (CISA) Known Exploited Vulnerabilities (KEV) catalog as of catalog version 2026.12.31 (Known Exploited Vulnerabilities Catalog, cisa.gov, read 2026-12-31).

### Why it matters

A tester tries MAB spoofing, tests quarantine on both media, and checks fail-state behavior; a defender monitors authentication logs and alerts on policy changes. Among Cisco ISE's audit reports, Change Configuration Audit details configuration changes, Operations Audit covers operational changes such as backups and node registration, and Administrator Logins lists administrator login events (Maintain and Monitor, "Available Reports", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31). See [the network protocols security reference](/NETWORK_PROTOCOLS_SECURITY.md) and [the red team reference](/RED_TEAM_REFERENCE.md).

## Hardening and secure use

- Administrator role-based access: use distinct administrative roles so operators hold only the privilege they need, and separate those who change policy from those who only read it. Cisco ISE sets administrator permissions at two levels, menu access and data access (Overview of Cisco ISE, "Role-based permissions", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31), and its role-based access control policies grant or deny them by administrator group (Overview of Cisco ISE, "RBAC policies", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31). The administrator groups the guide lists include Super Admin, Policy Admin, and Read-Only Admin, among others (Overview of Cisco ISE, "Cisco ISE administrator groups", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).
- Certificate and credential handling: ISE relies on certificates for 802.1X and on credentials for identity-source and device connections. Do not hardcode credentials in scripts or integrations. Hardcoded credentials are a recognized weakness (CWE-798: Use of Hard-coded Credentials). Store them in a secret manager, protect private keys, and track certificate expiry. Cisco tells administrators to give the Cisco ISE pxGrid server and its pxGrid clients different certificates (Cisco pxGrid, "Generate Cisco pxGrid Certificate", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).
- Quarantine coverage on both media: verify that quarantine and Change of Authorization policies apply on wired and wireless alike. A quarantine that works only on wired leaves a device free to reconnect over wireless, and the reverse is equally a gap.
- Fail-state behavior: decide and test what happens when a policy service node is unreachable, so a failure neither opens the network nor locks everyone out beyond intent.
- Management isolation: restrict administrative access to the ISE nodes to a dedicated administrative network. Cisco ISE can allow connections only from listed IP addresses, set separately for the administrator web interface and command line, for administrative services such as the External RESTful Services (ERS) API, and for user services such as guest and posture (Basic Setup, "Allow Administrative Access to Cisco ISE from Select IP Addresses", Administrator Guide, Release 3.5, cisco.com, read 2026-12-31).
- MAB scoping: because MAC Authentication Bypass trusts a spoofable hardware address, give MAB-admitted devices tightly scoped authorization rather than full access.

## Where it fits in the program

ISE is the access-layer enforcement and quarantine control in the program. It turns identity and posture into admission decisions, which supports network segmentation and a least-access posture. Its profiling data contributes to asset inventory by identifying what is actually connecting.

During incident response, ISE is the control that isolates a compromised endpoint through Change of Authorization and Adaptive Network Control. Posture assessment connects to vulnerability management by gating access on endpoint state. The team confirms that quarantine actually holds across wired and wireless before relying on it in a response plan.

## Resources

- Cisco Identity Services Engine Administrator Guide
- Cisco ISE Installation Guide
- Cisco TrustSec documentation
- Cisco pxGrid documentation
- Cisco ISE Posture documentation
- Overview of Cisco ISE, Licensing, Deployment of Cisco ISE, Basic Setup, Maintain and Monitor, Asset Visibility, Secure Access, Segmentation, Compliance, Cisco pxGrid, and Integration (cisco.com, Cisco Identity Services Engine Administrator Guide, Release 3.5, read 2026-12-31)
- Cisco ISE hardware and virtual appliance requirements (cisco.com, Cisco Identity Services Engine Installation Guide, Release 3.5, read 2026-12-31)
- Configuring IEEE 802.1x Port-Based Authentication (cisco.com, Security Configuration Guide, Cisco IOS XE 26.x.x (Catalyst 9600 Switches), read 2026-12-31)
- Cisco Identity Services Engine, the product support page, and End-of-Sale and End-of-Life Announcement for the Cisco Secure Network Server 3715, 3755 and 3795 (cisco.com, read 2026-12-31)
- Cisco Identity Services Engine Unauthenticated Remote Code Execution Vulnerabilities and Cisco Identity Services Engine Authentication Bypass Vulnerability (sec.cloudapps.cisco.com, Cisco Security Advisories, read 2026-12-31)
- Hardware Additions (attack.mitre.org, read 2026-12-31)
- CWE-798: Use of Hard-coded Credentials and CWE-269: Improper Privilege Management (cwe.mitre.org, read 2026-12-31)
- Known Exploited Vulnerabilities Catalog (cisa.gov, read 2026-12-31)

## Related pages

- [Platforms index](/platforms/README.md)
- [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md)
- [Cisco Duo](/platforms/cisco-duo.md)
- [Cisco Secure Access](/platforms/cisco-secure-access.md)
- [Entra ID](/platforms/entra-id.md)

<!-- hub-links:start (written by scripts/build_hub_links.py from data/hub/tag_counts.json; do not edit) -->

On the Intelligence Hub: [Cisco ISE entries](https://teamstarwolf.github.io/intelligence-hub/#/explore?product=cisco-ise) · [Cisco ISE entries linked to CISA KEV](https://teamstarwolf.github.io/intelligence-hub/#/explore?kev=1&product=cisco-ise)

<!-- hub-links:end -->
