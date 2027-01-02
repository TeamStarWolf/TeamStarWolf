# Cisco Secure Access

Cisco Secure Access is Cisco's security service edge. It combines several cloud-delivered security functions behind one policy model and one client. It grew in part from the DNS-layer security that Cisco Umbrella provided. Cisco publishes an upgrade guide for Cisco Umbrella Secure Internet Gateway customers moving to Secure Access (Welcome to Cisco Secure Access, Cisco Umbrella SIG Upgrade Guide to Cisco Secure Access, securitydocs.cisco.com, read 2026-12-31).

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Network and cloud security engineers who run, tune or assess Cisco Secure Access

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 21 min (4,731 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Cisco Secure Access for security service edge, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md), [Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md), [Zscaler](/platforms/zscaler.md), [Cisco ISE](/platforms/cisco-ise.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-31, CWE-862 corrected to CWE-732 (Incorrect Permission Assignment for Critical Resource) for an over-broad allow rule; and Cisco Secure Client and its modules, the network tunnels and client-less paths, resource connectors and the second connection method, the network DNS route, posture by connection type, and the capability detail for Zero Trust Access, the secure web gateway, cloud access security broker, and intrusion prevention, the deployment, connector-operations, and decryption detail, the access policy structure, the Web Reputation category of app risk profiles, and packages, the SAML providers, SCIM provisioning, posture signals, logging, and API keys, the evasion, session, and connector-vulnerability detail, and the hardening detail for roles, API keys, default rules, decryption logging, sign-on, and audit logging added; DNS-first rollout marked unverified ([#599](https://github.com/TeamStarWolf/TeamStarWolf/pull/599))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Cisco Secure Access is a cloud-delivered service that controls how users reach the internet and private applications. It brings together access brokering, web inspection, cloud application control, and DNS-layer filtering into a single service. Cisco describes Secure Access as its cloud-based platform for layered defense against internet-based threats, and says users connect through it securely to the internet, software-as-a-service applications, and private resources, on the organization's network or off it (Welcome to Cisco Secure Access, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

The goal is to replace a stack of separate appliances and point products with one cloud service. Policy references user identity and device posture rather than network location, which is the core of a zero-trust approach. An internet access rule's reusable source types extend beyond users and groups to network-based sources, among them network objects, registered networks, sites, and network tunnel groups (Reusable Sources in Internet Access Rules, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). A geolocation source, a list of continents and countries, is also available on internet and private access rules (Geolocation Sources and Internet Access Rules, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

For a security operations and network team, the platform fills two roles:

- An enforcement layer for outbound and private-application traffic.
- A telemetry source covering access decisions, web inspection, and DNS activity.

Because DNS-layer filtering is part of the service, the platform can also give early visibility into where endpoints try to resolve names, which is useful well before a full web session is established.

## Architecture and how it works

Cisco Secure Access is cloud-delivered. Users connect through a unified client on the endpoint, which steers traffic to the service. The unified client is Cisco Secure Client, previously named AnyConnect (Manage Internet Security Bypass, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Its Umbrella Roaming Security module provides DNS-layer security and web security (Manage Internet Security on Cisco Secure Client, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Separate client modules provide Zero Trust Access (ZTA) (Manage Private Resources, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31) and virtual private network (VPN) access (Manage Virtual Private Networks on Cisco Secure Client, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Sites and data centers can also forward traffic through tunnels where a client is not practical. A network tunnel group links a network to Secure Access data centers through IPsec tunnels that use IKEv2 (Network Tunnels in Secure Access, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

Traffic can also reach the service in ways that do not use the unified client, among them a proxy auto-config (PAC) file for browsers (Manage Internet Security, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31) and browser-based Zero Trust Access, which needs no installed client (Comparison of Client-Based and Browser-Based Zero Trust Access Connections, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

Private applications are reached through connectors deployed near the application:

- The connector makes outbound connections to the cloud. An organization provisions these resource connectors in Secure Access as virtual machine instances and manages them in connector groups, and outbound connections from the network are the only ones they require (Resource Connectors in Secure Access, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Cisco documents four supported platforms for them: Amazon Web Services (AWS), Microsoft Azure, VMware ESXi, and a Docker container (Requirements and Guidelines for Connectors, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). What a resource connector exposes is limited to the private resources an administrator has defined (Resource Connectors in Secure Access, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).
- The application is not published on the public network.
- Users reach it only through a brokered session after policy checks pass.

Cisco documents a second way to route users' traffic to private destinations: network tunnels, which are deployed in network tunnel groups (Comparison of Network Connection Methods, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Unlike a connector, a network tunnel extends the network into the Secure Access cloud rather than exposing only named resources (Comparison of Network Connection Methods, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

DNS-layer security intercepts name resolution and can block requests to known-bad or disallowed destinations before a connection is ever made. This is the lineage carried forward from Umbrella. A network reaches this filtering when its DNS settings point to the Secure Access name servers, and requests from it then get the policy's security settings (Point Your DNS to Cisco Secure Access, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Cisco's workflow for a network also has the organization register the network's public IP address or range as a network resource, by which Secure Access identifies its traffic, and apply a policy rule to that resource (Add Network Resources, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Web traffic that proceeds is handled by the secure web gateway, which can decrypt and inspect sessions.

Policy decisions draw on identity from the identity provider, device posture, destination, and application. The cloud fabric applies these checks close to the user, so enforcement is consistent across office, remote, and roaming devices. For roaming web protection, DNS-based discovery returns the closest suitable data center, and Cisco's geographic load balancing can override that choice; Cisco calls keeping traffic within a country a best-effort feature (Roaming Web Protection (Secure Web Gateway), Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Posture is applied differently by connection type: an endpoint that fails the profile makes a zero-trust private access rule not match, whereas VPN posture is evaluated when the device connects (About Endpoint Requirements in Access Rules, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Zero Trust Access posture profiles have built-in timeouts, a posture refresh rate of five minutes and a fifteen-minute limit after which a posture is rejected as stale, and these timeouts do not apply to mobile Zero Trust Access (Manage Zero Trust Access Posture Profiles, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

## Key capabilities

The platform groups several functions that once needed separate products:

- Zero-trust network access brokers connections to named private applications. It removes broad network reachability and grants access to specific applications after verifying identity and posture. Zero Trust Access can be client-based or browser-based (Comparison of Client-Based and Browser-Based Zero Trust Access Connections, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31), and an administrator can allow Zero Trust Access, VPN, or both for each private resource (Comparison of Zero Trust Access and VPN, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).
- The secure web gateway inspects web and internet-bound traffic. It applies URL filtering, content categories, and threat inspection, and it can decrypt encrypted sessions where policy allows. A security profile for internet access holds settings and security controls, among them decryption, single sign-on (SSO) authentication, and security and acceptable-use controls (Functionality Included in a Security Profile for Internet Access, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).
- The cloud access security broker governs use of cloud applications. It can discover which applications are in use and apply controls to sanctioned and unsanctioned services. Its App Discovery report aggregates this data once a day and requires traffic logging to be enabled (App Discovery Report, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Tenant controls limit access to approved tenants on a set of platforms, among them Microsoft 365, Google G Suite, and Slack (Manage Tenant Control Profiles, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).
- DNS-layer security filters at name resolution. It is a lightweight first line that blocks requests to disallowed or malicious destinations early.
- The cloud firewall applies network-layer policy to outbound traffic, including control over ports and protocols. Secure Access intrusion prevention (IPS) uses signature-based detection, and when enabled it applies to the whole environment, network tunnels included (How IPS Works, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

The unified client ties these functions together on the endpoint so a single agent handles steering, rather than stacking several agents that can conflict. Support is ending for the standalone Secure Access Roaming Client, which a module in Cisco Secure Client replaces, and Cisco says the two must never run at the same time (Migration from Secure Access Roaming Client, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). On certain mobile devices client-based Zero Trust Access uses a platform-native app (Get Started and Manage Client-based Zero Trust Access from Mobile Devices, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

## Deployment and operations

Deployment typically begins with the unified client on managed endpoints and tunnel forwarding for sites. Cisco's getting-started workflow covers provisioning network connections, users and groups, and identity-provider integrations (Get Started, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). DNS-layer policy is often the first control enabled because it is simple to roll out and low-risk. That DNS-layer policy is often the first control enabled is unverified as of 31 December 2026: Cisco's getting-started and quickstart topics set out a workflow but name no first control.

Private-application access requires connectors near each application. With Cisco's other method, network tunnels, private destinations are reached through IPsec-capable network devices rather than connector instances (Comparison of Network Connection Methods, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Cisco's connector guidelines say to put connectors where the private resources they serve are, whether that is a data center, a branch office, or a security zone (Requirements and Guidelines for Connectors, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). When a connector group is added, Secure Access suggests a number of connectors on stated assumptions and includes one for redundancy (Capacity Requirements, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Operators keep connectors healthy and sized for the load they broker, and they monitor for connector outages that would break access.

Connector software is updated over the air while it has not reached its last date of support, and within a group the updates go to a single connector at a time (Maintain and Monitor Resource Connectors and Connector Groups, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Monitoring shows per-connector status labels (Monitor Connector Status, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31), and a connector alert is raised only if the condition still holds after a ten-minute delay (Add and Edit Alert Rules for Resource Connectors, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Where a tunnel group and a connector group serve one resource, a connector carries Zero Trust Access traffic by default and the tunnel takes over only if all connectors are unreachable, not if a reachable connector's request fails (Comparison of Network Connection Methods, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

Decryption for the secure web gateway needs a trusted certificate on endpoints. Devices can trust the certificate Secure Access presents in one of two ways, depending on the features needed: install its self-signed certificate, or sign it with the organization's own certificate authority; Cisco allows only the first for displaying notifications (Certificates for Internet Decryption, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Operators maintain a list of destinations that are not decrypted, for privacy-sensitive or certificate-pinned services. Cisco calls this a Do Not Decrypt list, which IPS and security profiles use differently (Important Information About Do Not Decrypt Lists, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Cisco's list of traffic that should not be decrypted includes confidential destinations, sites with pinned certificates, and sources such as printers on which certificates cannot be installed (Internet Traffic That Should Not Be Decrypted, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

Policy is authored in the cloud console:

- Access rules reference identity groups and named application objects. Cisco's terms for the named objects are private resources and private resource groups (Manage Private Resources, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).
- Web rules reference destination categories and reputations. Destination components Cisco names for an internet access rule include content categories, destination lists, and application lists (Components for Internet Access Rules, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Cisco documents a reputation criterion for applications: Web Reputation is one of the categories from which an administrator chooses business risks to include in or exclude from an app risk profile (Add an App Risk Profile, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Applied in an internet access rule, the profile restricts the controllable applications that rule affects (Manage App Risk Profiles, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).
- DNS rules block or allow resolution by category and threat data. Cisco's upgrade guide says an upgraded Umbrella DNS policy can become several internet access rules: an allow rule, a block rule, and in some cases a default allow rule (Umbrella DNS Policies to Internet Access Rules: What You Need to Know, Cisco Umbrella SIG Upgrade Guide to Cisco Secure Access, securitydocs.cisco.com, read 2026-12-31). Threat categories reach an internet access rule through its security profile, or directly where the rule's action is Isolate (About Configuring Threat Categories on Internet Access Rules, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

In Cisco's terms, an organization's access policy is made up of two kinds of rule, internet access and private access, together with rule defaults and global settings (About the Access Policy, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Traffic is handled by whichever matching rule sits highest on the Access Policy page (Rule Order, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

The licence tier decides which functions are in force, so operators confirm which capabilities the subscription includes before relying on them in a control or a detection. An administrator sees the current package and each feature's subscription status on the Subscription page (Determine Your Current Package, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Cisco names packages including Secure Access Essentials and Secure Access Advantage (Secure Access Package Support for RBI and Isolation Rules, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

## Integrations and data flow

The platform integrates with identity providers through `SAML` and `SCIM` so policy can reference real users and groups. Cisco lists six SAML 2.0 identity providers: Microsoft Entra ID, Duo, Okta, Ping Identity, Active Directory Federation Services, and OpenAM (Configure Integrations with SAML Identity Providers, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Cisco's onboarding task lists four ways to provision users and groups: a CSV file, Okta, Microsoft Entra ID, and Active Directory (Task 2 – Provision Users and Groups, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Provisioning from Microsoft Entra ID uses a `SCIM` token and is limited to 1,000 groups (Provision Users and Groups from Microsoft Entra ID, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Device posture can use signals from Cisco and third-party endpoint tools. Cisco lists six Zero Trust Access posture attributes: operating system, firewall, endpoint security agent, system password, disk encryption, and browser (Manage Zero Trust Access Posture Profiles, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). A client-based posture profile can also draw on Microsoft Intune (Windows and macOS) or Jamf (macOS), device managers configured in Security Cloud Control (Add a Client-Based Zero Trust Access Posture Profile, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

Logs flow to a SIEM for correlation with endpoint, identity, and network data. Secure Access keeps its logs as compressed CSV, saved every ten minutes, and activity logs go by default to its data warehouse (Manage Logging, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Logs can also be stored in a self-managed or Cisco-managed Amazon S3 bucket, from which a SIEM can ingest them, though Cisco warns that some SIEM integration types may not work with a Cisco-managed bucket (Manage Logging, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Cisco also documents integrating a self-managed bucket with the Cisco Cloud Security App for Splunk (Integrate AWS S3 Bucket with Splunk App, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Access events, web inspection results, and DNS decisions give a security operations team a record of what each user and device attempted, which supports both detection and investigation.

APIs allow configuration, reporting, and log retrieval to be automated, which supports change review and integration with existing workflows and orchestration. An API key is exchanged for a short-lived access token and carries scopes that limit what it can reach (About Secure Access API Keys, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

## Adversary perspective

Cisco Secure Access is an enforcement point for outbound and private-application traffic, so adversaries work to avoid being steered through it or to slip past its filters, and its connectors and admin console are themselves an attack surface. The steps to lock it down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Avoiding the steer (ATT&CK T1685): traffic from an endpoint where the unified client is disabled, removed, or never installed never reaches the service, so the policy is simply not applied. On Windows, a lockdown installer property for Cisco Secure Client keeps users from stopping or disabling the client's services (Customize Windows Installation of Cisco Secure Client, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Backoff settings an administrator selects work the other way: the client stops forwarding DNS traffic to the service in stated contexts, among them a trusted network, a detected Secure Access virtual appliance, and an active full-tunnel Cisco VPN session (DNS Backoff Settings, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Cisco says the VPN detection setting does not currently work with Secure Access's own remote access VPN, though it does with other Cisco full-tunnel VPN products (DNS Backoff Settings, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Comparable backoff settings exist for web traffic (Secure Web Gateway Backoff Settings, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).
- Filter and DNS evasion: encrypted DNS to an alternate resolver, domain fronting, fast-flux, and newly registered domains sidestep DNS and web categorization before a session is classified. Cisco defines its Newly Seen Domains category by a domain's first query through the service, and the definition does not mention registration date; related categories include Dynamic DNS and DNS Tunneling VPN (Threat Category Descriptions, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).
- Decryption gaps: destinations on the no-decrypt bypass list pass uninspected, so an attacker who reaches one moves data without content inspection. Cisco's Help makes the same point, that threat inspection is not effective on traffic left encrypted (Important Information About Do Not Decrypt Lists, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31), though threat-category enforcement never needs decryption, and sites that use HTTP need none for the features that otherwise require it (Internet Access Features That Require Decryption, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).
- Over-broad allow rules and session theft (T1550): a wide allow rule or a stolen brokered session undermines the zero-trust intent and reaches private applications the attacker should not ([CWE-732](https://cwe.mitre.org/data/definitions/732.html)). CWE-732, Incorrect Permission Assignment for Critical Resource, is the weakness of setting permissions on a security-critical resource so loosely that actors never meant to have access can read or change it (CWE-732, cwe.mitre.org, read 2026-12-31). It names the weakness a wide allow rule creates, not a finding about the product. An administrator can set a user authentication interval, which fixes how often users of client-based Zero Trust Access must prove their identity again; it can be disabled, and iOS clients do not support it (Zero Trust Access: User Authentication Interval, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). An idle client session that times out reconnects automatically, without involving the user (Timeout Intervals for Zero Trust Access Sessions, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

### Residual risk and own exposure

The service filters and brokers but cannot see traffic that never transits it, and identity-aware policy is only as strong as the identity provider behind it. Connectors and the admin tenant are targets, and cloud-edge security services belong in the monitoring and change-control scope.

Unlike connector software, the operating system of a VM-based connector is not upgraded automatically: the organization must replace the connector with one deployed from the latest image, and when vulnerabilities are reported Cisco publishes an updated connector image (Maintain and Monitor Resource Connectors and Connector Groups, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). A VM-based connector left on an unsupported operating system version also stops receiving software updates (Maintain and Monitor Resource Connectors and Connector Groups, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). For a container-based connector, the automatic software upgrade also upgrades the container's operating system, and the organization updates the host operating system itself (Maintain and Monitor Resource Connectors and Connector Groups, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). The console marks a connector whose operating system version may have vulnerabilities, and for container deployments Cisco makes the organization's administrators responsible for the host or virtual machine, both its vulnerabilities and its access control (Connector Operating System (OS) Version has Security Vulnerabilities, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

### Why it matters

A tester checks for un-steered paths, DNS and decryption bypasses, and over-broad rules; a defender alerts on client tamper, policy edits, and connector outages. Secure Access alert rules can monitor changes to access rules (Monitor Secure Access with Alert Rules, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31) and the status of resource connectors (Add and Edit Alert Rules for Resource Connectors, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). Alert rules also cover IPsec tunnels, API key and API usage, and users' interactions with online applications, and send alerts to a webhook or to email recipients (Monitor Secure Access with Alert Rules, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). See [the network protocols security reference](/NETWORK_PROTOCOLS_SECURITY.md) and [the red team reference](/RED_TEAM_REFERENCE.md).

## Hardening and secure use

- Use role-based access for administrators. Assign the smallest role that fits each person's duties and separate policy authoring from audit where possible. Cisco Secure Access provides three account roles, Full Admin, Read-Only, and Security Administrator, of which Read-Only can only view pages and reports (Add a New Account, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).
- Protect API credentials and administrator secrets. Credentials embedded in scripts or stored in plain configuration are hardcoded credentials, which maps to `CWE-798` (Use of Hard-coded Credentials). Keep them in a secret manager and rotate them. An API key is created with a name, an optional expiry date, and up to ten network restrictions, and the procedure has the administrator copy and save the key and key secret when the key is created (Add an API Key, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). If no expiry date is set, the key never expires (About Secure Access API Keys, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). From 15 May 2025, a Cisco-managed S3 bucket's key must be rotated every ninety days, which does not apply to a self-managed bucket (Best Practices for Rotating an S3 Bucket Key, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).
- Review policy for overly broad allow rules. A rule that permits a wide user group to reach a wide set of applications or destinations undermines zero trust. Scope rules to specific applications and groups, and record the reason for each exception. Cisco's default internet access rule allows unmatched traffic and its default private access rule blocks it, and neither action can be changed (Default Access Rules in Your Policy, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31). A per-rule hit count over a selected time range helps review which rules traffic actually matches (View the hit count for an access policy rule, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).
- Audit the decryption bypass list so that encrypted traffic is not left uninspected without cause. Decryption logging can be turned on or off in the access policy's global settings, and the logs are viewed in reports (Manage Traffic Decryption, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).
- Enforce strong authentication for the admin console and tie it to the identity provider. Administrators sign in with Cisco Security Cloud Sign On, through which Cisco Duo Security provides their SSO authentication (Sign into Secure Access with Security Cloud Sign On, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31), and the accounts list shows whether each account has two-factor authentication enabled (Accounts Overview, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).
- Monitor admin activity for unexpected changes, and alert on edits to access and decryption policy. The admin audit log records administrative changes, with fields for the value before and after a change (Admin Audit Log Formats, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31), and an alert rule can monitor additions, modifications, deletions, and priority changes to access rules (Add and Edit Alert Rules for Changes on Access Rules, Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31).

## Where it fits in the program

Cisco Secure Access is an enforcement point and a telemetry source. It narrows the attack surface by removing network reachability to private applications and by filtering outbound traffic at several layers, from DNS up through web content.

Its DNS, web, and access logs support detection and incident response by showing what a user or device tried to reach. The access decisions it records help an investigation reconstruct activity and scope a compromise. Because the service is identity-aware, its events tie network behavior to named users, which speeds triage.

## Resources

- Cisco Secure Access documentation
- Cisco Secure Access user guide
- Cisco Umbrella documentation
- Cisco Secure Client documentation
- Cisco Secure Access API reference
- Welcome to Cisco Secure Access (Cisco Secure Access Help, https://securitydocs.cisco.com/docs/csa/olh/119038.dita, read 2026-12-31)
- Integrate AWS S3 Bucket with Splunk App (Cisco Secure Access Help, https://securitydocs.cisco.com/docs/csa/olh/121232.dita, read 2026-12-31)
- About Configuring Threat Categories on Internet Access Rules; About Endpoint Requirements in Access Rules; About Secure Access API Keys; About the Access Policy; Accounts Overview; Add Network Resources; Add a Client-Based Zero Trust Access Posture Profile; Add a New Account; Add an API Key; Add an App Risk Profile; Add and Edit Alert Rules for Changes on Access Rules; Add and Edit Alert Rules for Resource Connectors; Admin Audit Log Formats; App Discovery Report; Best Practices for Rotating an S3 Bucket Key; Capacity Requirements; Certificates for Internet Decryption (Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31)
- Comparison of Client-Based and Browser-Based Zero Trust Access Connections; Comparison of Network Connection Methods; Comparison of Zero Trust Access and VPN; Components for Internet Access Rules; Configure Integrations with SAML Identity Providers; Connector Operating System (OS) Version has Security Vulnerabilities; Customize Windows Installation of Cisco Secure Client; DNS Backoff Settings; Default Access Rules in Your Policy; Determine Your Current Package; Functionality Included in a Security Profile for Internet Access; Geolocation Sources and Internet Access Rules; Get Started; Get Started and Manage Client-based Zero Trust Access from Mobile Devices; How IPS Works; Important Information About Do Not Decrypt Lists; Internet Access Features That Require Decryption (Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31)
- Internet Traffic That Should Not Be Decrypted; Maintain and Monitor Resource Connectors and Connector Groups; Manage App Risk Profiles; Manage Internet Security; Manage Internet Security Bypass; Manage Internet Security on Cisco Secure Client; Manage Logging; Manage Private Resources; Manage Tenant Control Profiles; Manage Traffic Decryption; Manage Virtual Private Networks on Cisco Secure Client; Manage Zero Trust Access Posture Profiles; Migration from Secure Access Roaming Client; Monitor Connector Status; Monitor Secure Access with Alert Rules; Network Tunnels in Secure Access; Point Your DNS to Cisco Secure Access (Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31)
- Provision Users and Groups from Microsoft Entra ID; Requirements and Guidelines for Connectors; Resource Connectors in Secure Access; Reusable Sources in Internet Access Rules; Roaming Web Protection (Secure Web Gateway); Rule Order; Secure Access Package Support for RBI and Isolation Rules; Secure Web Gateway Backoff Settings; Sign into Secure Access with Security Cloud Sign On; Task 2 – Provision Users and Groups; Threat Category Descriptions; Timeout Intervals for Zero Trust Access Sessions; View the hit count for an access policy rule; Zero Trust Access: User Authentication Interval (Cisco Secure Access Help, securitydocs.cisco.com, read 2026-12-31)
- Welcome to Cisco Secure Access (Cisco Umbrella SIG Upgrade Guide to Cisco Secure Access, https://securitydocs.cisco.com/docs/secure-access/umbrella-sig-upgrade/129604.dita, read 2026-12-31)
- Umbrella DNS Policies to Internet Access Rules: What You Need to Know (Cisco Umbrella SIG Upgrade Guide to Cisco Secure Access, https://securitydocs.cisco.com/docs/secure-access/umbrella-sig-upgrade/130525.dita, read 2026-12-31)
- Disable or Modify Tools and Use Alternate Authentication Material (attack.mitre.org, read 2026-12-31)
- CWE-732: Incorrect Permission Assignment for Critical Resource and CWE-798: Use of Hard-coded Credentials (cwe.mitre.org, read 2026-12-31)

## Related pages

- [Security platforms](/platforms/README.md)
- [Incident Response Reference Library](/INCIDENT_RESPONSE_REFERENCE.md)
- [Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md)
- [Zscaler](/platforms/zscaler.md)
- [Cisco ISE](/platforms/cisco-ise.md)
