# Tanium

Tanium is an endpoint management and security platform from Tanium. It uses a linear-chain, peer-to-peer architecture so that a single server can query and act on large endpoint estates in near real time. The platform spans vulnerability and compliance assessment, patching, software deployment, asset discovery, and threat response. Module availability depends on the licence and the modules entitled.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Endpoint management and security operations teams who run, tune or assess Tanium

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 10 min (2,389 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Tanium for endpoint management and security, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md), [Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md), [CrowdStrike Falcon](/platforms/crowdstrike-falcon.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-25, corrected the client topology to a linear chain and the Module Server's role, added AWS Marketplace prices and the five solution bundles, expanded the hardening guidance, and corrected the access-control citation CWE-862 to CWE-269 ([#570](https://github.com/TeamStarWolf/TeamStarWolf/pull/570))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Tanium gives operations and security teams real-time visibility and control over endpoints at scale. One lightweight client runs on each endpoint, and the platform answers questions and runs actions across the estate in seconds rather than through slow, server-by-server polling. It fits where both IT operations and security need the same current state of every managed host.

The product is a set of modules on a shared client and server. A team's capabilities depend on which modules are licensed, so confirm module entitlement before relying on a function such as patching or threat response.

No price was found on Tanium's own website in December 2026, but Tanium sells the platform on AWS Marketplace. Three Tanium Inc listings were read, and two give monthly list prices (AWS Marketplace, read December 2026). A Tanium Inc Cloud listing's one-month contract table prices four dimensions a month: Tanium Core $5,250.00, Endpoint Management $3,000.00, Risk & Compliance $1,875.00 and Incident Response $1,875.00. A Tanium Inc On-Prem listing prices the same four dimensions at $4,750.00, $2,750.00, $1,687.50 and $1,687.50. A third listing, Tanium Inc Atlas - Cloud - 0 to 1k EPs, shows six dimensions each at a Cost/month of $0.001, so its table gives no meaningful set price. The pricing tables do not define the unit each dimension counts, and these are the listings read, not necessarily all of them.

Tanium's documentation publishes the current packaging as solution bundles. Its Solutions and Bundles page (as of November 2025) groups the modules into Core, Endpoint Management, Exposure Management, Security Operations and Endpoint Expansion, most with Standard and Plus tiers. Exposure Management also has an EASM tier, and Endpoint Expansion covers Mobile and Operational Technology. The page marks each solution's included modules in a table and dates its packaging, so check entitlement against the current table (Tanium Solutions and Bundles docs, read December 2026).

## Architecture and how it works

The distinguishing feature is the linear chain. Clients form a peer-to-peer linear chain based on network proximity, and a query passes along the chain rather than every client answering the server directly. Tanium's documentation describes one forward leader and one backward leader at opposite ends of each chain; outside registration, only the leaders connect to the server side. Peering settings set the subnet boundaries of the chains, with a default /24 address mask (Tanium Client concepts and Configuring peering docs, read December 2026). Results aggregate as they travel back, so one server can collect current data from many endpoints with little network and server load. This is how Tanium answers live questions across the estate quickly.

The core server components are the Tanium Server and the Tanium Module Server. The Tanium Server runs the Console and API services and distributes questions and actions. The Module Server runs application services and stores files for the solution modules, and by default communicates directly only with the Tanium Server (Tanium Core Platform for Windows Deployments overview, 2026h2 edition, read December 2026). The exception is Tanium Direct Connect, which opens a direct session between the Module Server and a single endpoint (Tanium Direct Connect overview, 2026h2 edition, read December 2026). A Zone Server sits in a DMZ so that clients on untrusted networks or outside the perimeter can connect without exposing the main server. The Zone Server reaches the Tanium Server through a Zone Server Hub on the internal network. The Tanium Client runs on each endpoint, answers questions using sensors, and runs packaged actions.

Tanium's documentation lists three infrastructure options: Tanium Cloud, which it marks recommended; a hardened physical or virtual Tanium Appliance; and a Windows installation on customer hardware (same overview). Tanium Cloud needs no customer-run server infrastructure for most customers, though some add on-premises infrastructure, for example where endpoints cannot reach an internet-hosted service; a separate Tanium Cloud for U.S. Government also exists (Tanium Cloud overview, read December 2026).

Questions use sensors to gather data; actions deliver packages that run on the endpoint. Both sensors and packages are content that the platform distributes to clients.

## Key capabilities

Tanium delivers its functions as modules on the shared client. This list is a selection; the Solutions and Bundles page lists more (Tanium Solutions and Bundles docs, read December 2026):

- Comply: vulnerability and compliance assessment. It evaluates endpoints against vulnerability definitions and configuration benchmarks and produces findings on each host.
- Patch: operating-system and application patch assessment and deployment, with ring-based rollout for Windows endpoints.
- Deploy: software distribution and installation across the estate.
- Discover: network discovery that finds managed and unmanaged devices.
- Threat Response: endpoint detection and response, live investigation, and recorded endpoint activity for hunting.
- Enforce: central management of host configuration and security policy, including firewall and encryption settings.
- Provision: operating-system provisioning and imaging of endpoints.

For vulnerability management, Comply produces the primary findings: per-host vulnerability and compliance results evaluated against definitions and benchmarks, with current state because the data is collected live. Threat Response produces detections and the recorded activity used for investigation and hunting. Tanium's documentation says Comply evaluates endpoints for security configuration exposures and software vulnerabilities, using DISA and CIS standards and custom checks, across Windows, macOS, Linux, AIX and Solaris endpoints (Tanium Comply overview, read December 2026). It says Threat Response detects threats using configurable threat intelligence from reputable sources and searches endpoints for known indicators of compromise (Tanium Threat Response overview, read December 2026).

## Deployment and operations

Deployment is the server infrastructure (Tanium Server and Module Server, with a Zone Server for external or DMZ clients) plus the client on each endpoint, or the cloud-hosted service in place of on-prem servers. The client is distributed through existing software tooling or an image, and registers to the server.

Operations run in the Tanium console through module workbenches. Because questions and actions reach the whole estate quickly, teams scope actions carefully with targeting and approvals. Patch and Deploy use ring deployment plans and maintenance windows so changes roll out in controlled stages; Patch's rings apply to Windows endpoints (Tanium Patch and Deploy overviews, read December 2026). Content (sensors and packages) is managed centrally, and action approval workflows keep high-impact actions under review.

## Integrations and data flow

Tanium provides connectors that send its data to other systems and pull context in. Connect sends endpoint data, findings, and events to a SIEM for correlation and retention. In Connect, a connection is the link between a connection source and a connection destination, and a connection run is a single iteration of sending data, timed with cron schedules (Tanium Connect overview, read December 2026). Documented destinations include Socket (SIEM), HTTP, Elasticsearch, Microsoft Azure Monitor, cloud storage and SQL Server; in Tanium Cloud each destination needs a network egress allow-list rule (same overview). Integrations with ServiceNow synchronize asset inventory and vulnerability findings so that remediation is tracked in the CMDB and the ticketing workflow. Tanium's dependencies overview lists each integration with the Tanium modules, the Tanium RBAC permissions it needs (such as Asset Report Reader or Comply Operator) and the ServiceNow modules involved (Tanium and ServiceNow Integrations dependencies overview, read December 2026).

The platform exposes an API for querying data and running actions programmatically, which SOAR and automation tooling use; its full reference is on Tanium's developer portal, behind a login (developer.tanium.com, not read). Vulnerability and compliance findings from Comply feed the vulnerability management workflow, while asset data from the client keeps the inventory current for other tools.

## Adversary perspective

Because Tanium runs actions across the whole estate in near real time, it is both a control an attacker wants to blind and a high-value foothold if its console or content is subverted, so the client and server are themselves an attack surface. The steps to lock the platform down are in the "Hardening and secure use" section that follows.

### Evasion and tampering

- Impairing the client (ATT&CK T1685, Disable or Modify Tools): with local administrator rights an attacker tries to stop or remove the client, or cut its connection so an endpoint stops answering questions and drops out of the live view.
- Abusing package execution: the ability to author and run packages across the estate is effectively remote code execution, so a hijacked console session, a stolen API token, or compromised signing keys lets an attacker push a malicious action to many hosts at once, which turns the platform into a mass foothold ([CWE-269](https://cwe.mitre.org/data/definitions/269.html)).
- Blending in: an attacker who gains access times activity to look like routine patching or deployment so it hides among legitimate estate-wide actions.

### Residual risk and own exposure

The client runs with high privilege on every host and the server can execute code across the estate, so a flaw in the client, the server, or the Zone Server is high-impact, and endpoint-management platforms are attractive targets for exactly this reach. The Zone Server sits in a DMZ and faces untrusted clients, so it belongs in the internet-facing patch and monitoring scope along with the signing keys and API tokens.

### Why it matters

Treating the management platform as trusted infrastructure that needs no watching is the mistake. A mature program monitors Tanium's own audit trail, including questions, actions, approvals, and content changes, as a detection signal, and keeps the server tier current. See [the red team reference](/RED_TEAM_REFERENCE.md) for the techniques and [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md) for keeping the control itself in scope.

## Hardening and secure use

Securing the platform itself centers on access and content control. Use role-based access control together with content set permissions so that users can run only the sensors and packages, and target only the computer groups, that their role allows ([CWE-269: Improper Privilege Management](https://cwe.mitre.org/data/definitions/269.html)). The ability to run arbitrary packages across the estate is effectively remote code execution, so restrict package authoring and action approval to a small, trusted group.

Tanium's RBAC assigns permissions through roles and computer groups given to users, personas and user groups, and assigns sensors, packages and saved questions to content sets (RBAC overview, read December 2026). Tanium's documentation calls the approval control two-person integrity. Once action approval is enabled, an action a user initiates cannot deploy until another user approves it. Approvers hold the Admin reserved role or a role with the Approve Action and Sensor read permissions (Managing action approval docs, read December 2026). A Bypass Action Approval permission can exempt a role, and Tanium Endpoint Configuration automatically bypasses approval for client configuration and manifest packages, so watch who holds that bypass.

Require signing of packages and sensors so that only approved, signed content runs on endpoints, and protect the signing keys. With a production license, Tanium's documentation says content you import requires a digital signature by default (Authenticating content files docs, 2026h2 edition, read December 2026). The Tanium Server validates the signature against the public key of a trusted signer, whose public keys you maintain on the Server, and importing needs the Import Signed Content permission. No cloud edition of that page was found in December 2026; this gating of imports is separate from message signing.

Message signing is built into the platform: a message-signing key pair signs the messages Tanium sends to clients, such as action packages, under a root key pair (Securing connections and operations through keys docs, read December 2026). In Tanium Cloud, Tanium manages these keys and certificates automatically. In an on-premises deployment the Tanium Server generates the root key pair at install, and the platform's components generate new subordinate key pairs automatically when it is time to rotate them (same docs, cloud and 2026h2 editions). The customer protects the keys, optionally in a hardware security module.

Treat API tokens as privileged secrets: issue tokens with the least scope, rotate them, and store them in a secret manager rather than in scripts or configuration (CWE-798: Use of Hard-coded Credentials). Tanium's documentation describes the mechanism behind least scope: a token authenticates only the service account, user or persona chosen for it and carries that account's role permissions (Enabling long-lived sessions through API tokens docs, read December 2026). The same page says a token has a configurable expiration and must be rotated, can be limited to trusted IP addresses, and is best tied to a dedicated service account.

Place the Zone Server correctly in the DMZ and lock down its exposure so external clients connect without reaching the core server directly.

Enable and review the audit trail, which records questions, actions, approvals, and configuration changes, and require multi-factor authentication on console access. Tanium documents exporting the Tanium Server audit log through Connect (Reference: Tanium Audit Source data, read December 2026).

Identity providers are configured separately for the Tanium Account and for the Tanium Cloud service instance (Configuring your identity provider for your Tanium Cloud service instance, read December 2026). The service-instance provider guides include a Tanium Console URL among the values copied to the identity provider, and a step listing the domains allowed Tanium Cloud sign-in access (Configuring Okta for your Tanium Cloud service instance, read December 2026). On-premises, the Console authenticates through SAML SSO, LDAP or smart card (Enabling SSO through SAML, Importing and authenticating users through LDAP and Configuring smart card authentication docs, read December 2026). Those pages do not require multi-factor authentication themselves, so enforce it at the identity provider; SAML or LDAP support alone does not make sign-in multi-factor.

## Where it fits in the program

A vulnerability management and security operations team uses Tanium for live, estate-wide state and action. Comply supplies current vulnerability and compliance findings, Patch and Deploy carry out remediation, and Threat Response gives the SOC detection and investigation on the same hosts. Because one client serves both operations and security with real-time data, the team assesses, prioritizes, and remediates without waiting on stale inventory, and tracks the work through ServiceNow and the SIEM.

## Resources

- Tanium Core Platform documentation
- Tanium Comply user guide
- Tanium Patch user guide
- Tanium Threat Response user guide
- Tanium Connect documentation

## Related pages

- [Security platforms](/platforms/README.md)
- [Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md)
- [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Incident Response Reference Library](/INCIDENT_RESPONSE_REFERENCE.md)
- [CrowdStrike Falcon](/platforms/crowdstrike-falcon.md)
- [ServiceNow Vulnerability Response](/platforms/servicenow-vr.md)

<!-- hub-links:start (written by scripts/build_hub_links.py from data/hub/tag_counts.json; do not edit) -->

On the Intelligence Hub: [Tanium entries](https://teamstarwolf.github.io/intelligence-hub/#/explore?vendor=tanium)

<!-- hub-links:end -->
