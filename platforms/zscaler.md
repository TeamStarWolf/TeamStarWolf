# Zscaler

Zscaler delivers security as a cloud service that sits between users and the destinations they reach. The platform is branded the Zscaler Zero Trust Exchange. It inspects traffic inline in the cloud rather than on appliances at each site. On 23 November 2026 CrowdStrike announced an agreement to acquire Zscaler; as of 16 December 2026 the deal has not closed, and the two operate independently until it does.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Network and cloud security engineers who run, tune or assess Zscaler

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 7 min (1,588 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Zscaler for security service edge, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md), [Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md), [Cisco Secure Access](/platforms/cisco-secure-access.md), [Forcepoint](/platforms/forcepoint.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-16, acquisition announcement date corrected to 23 November 2026 and the as-of date to 16 December 2026, and the single Nanolog Streaming Service description split into NSS for Internet Access logs and the Log Streaming Service for Private Access logs ([#531](https://github.com/TeamStarWolf/TeamStarWolf/pull/531))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Zscaler is a cloud security service edge. It moves the inspection and access-control functions that once lived in branch firewalls and web proxies into a shared cloud fabric. Users connect to the nearest Zscaler data center, and policy follows the user and the device instead of the network location.

The Zero Trust Exchange is the name for the combined service. It groups several products that address different flows. Each product applies policy before traffic reaches its destination, so there is no implicit trust based on being inside a corporate network.

For a security operations and network team, Zscaler plays two roles:

- An enforcement point that decides which destinations a user or device may reach.
- A telemetry source that records what was allowed, blocked, inspected, or sandboxed.

The split matters. The same deployment that reduces the attack surface also produces the logs a detection and response team relies on. Treating Zscaler only as a gateway, and ignoring its telemetry, leaves value on the table.

## Architecture and how it works

Traffic is forwarded to the Zscaler cloud for inspection. The main forwarding methods are:

- The Zscaler Client Connector, an endpoint agent that steers traffic to the service.
- Tunnels such as `GRE` or `IPSec` from a site router or firewall.
- Proxy configuration, including `PAC` files, that points browsers and systems at the service.

Once traffic reaches a Zscaler data center, the service applies policy. For encrypted sessions, SSL inspection decrypts the traffic, inspects the content, and re-encrypts it before forwarding. Policy decisions use user identity, device posture, destination, and content category.

Private applications are reached through a different path. Lightweight software connectors, called App Connectors, sit next to the application and establish outbound connections to the cloud. The application is never exposed to the public network. The user reaches it only through the brokered session, and only after identity and posture checks pass.

The cloud fabric is distributed across many data centers. This keeps inspection close to the user and avoids backhauling traffic to a central location. Because enforcement is in the cloud, policy is consistent whether the user is in an office, at home, or traveling.

## Key capabilities

Zscaler Internet Access is the secure web gateway. It covers outbound internet traffic and provides:

- Inline inspection of web and internet-bound traffic.
- A cloud firewall for network-layer control over ports and protocols.
- URL and content filtering by category and reputation.
- A sandbox that detonates suspicious files in isolation before delivery.

It applies this policy regardless of where the user sits, so a laptop off the corporate network is inspected the same way as one inside it.

Zscaler Private Access provides zero-trust network access. It removes network reachability to internal applications:

- Users are brokered to a named application, not placed on a network segment.
- Applications stay dark to anyone without an authorized session.
- Access is granted after identity and device-posture checks.

Zscaler Digital Experience monitors the path between the user and the application. It measures latency, loss, and performance across the device, network, and application. This helps a team separate a security block from a performance fault during triage.

Deception plants decoy assets and credentials. When an attacker interacts with a decoy, the activity is high-signal, because legitimate users have no reason to touch it. These signals can feed detection workflows.

## Deployment and operations

Deployment starts with traffic forwarding. Most teams roll out the Zscaler Client Connector to managed endpoints and configure forwarding profiles that decide which traffic goes to the cloud. Branch and data-center forwarding uses tunnels or proxy settings.

SSL inspection requires a trusted certificate on endpoints so the service can decrypt and re-inspect sessions. Operators maintain a bypass list for destinations that must not be decrypted, such as certain banking or health endpoints, and for applications that pin certificates.

Policy is authored in the admin console:

- Internet Access rules reference user groups, destination categories, and device posture.
- Private Access rules name the specific applications a group may reach.
- Firewall rules control ports and protocols for non-web traffic.

Day-to-day operations include reviewing blocked and allowed traffic, tuning categories, keeping App Connectors healthy, and watching for forwarding gaps where traffic escapes inspection. The licence tier decides which products and inspection features are in force, so operators confirm what the subscription includes rather than assuming a capability is active.

## Integrations and data flow

Zscaler integrates with identity providers through `SAML` and `SCIM` so that policy can reference real user and group identity. Device posture can draw on signals from endpoint tools to gate access.

Logging to a SIEM uses two services, one for each access product. Internet Access logs are held in the Zscaler cloud and streamed out by the Nanolog Streaming Service (NSS): either a VM-based NSS server in the organization's network or Cloud NSS, a cloud HTTPS feed, delivers them to the SIEM. Private Access logs, such as user activity and connector status, are streamed by the Log Streaming Service (LSS): an App Connector in the organization's environment receives the stream and forwards it to a log receiver, the destination that captures the log types for the SIEM. Either stream lets a security operations team correlate Zscaler events with endpoint and identity data, and build detections on blocked destinations, sandbox verdicts, and anomalous access.

APIs allow configuration and reporting to be automated. Administrators can pull policy, read logs, and manage objects programmatically, which supports version control and change review.

## Adversary perspective

Zscaler decides which destinations a user or device may reach, so adversaries work to route around its inspection and to compromise the admin tenant that controls policy. The steps to lock the platform down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Forwarding bypass: traffic that escapes the Client Connector, a disabled agent, or a path that is not steered to the cloud is never inspected, so finding an unsteered route defeats the gateway (ATT&CK T1685, Disable or Modify Tools).
- SSL-inspection bypass list: an overly broad bypass or an exclusion for a pinned-certificate destination leaves that encrypted traffic uninspected, and an attacker will prefer those channels.
- Over-broad access policy: a Private Access rule that grants a broad application group to a broad user group recreates the flat network that zero trust is meant to remove.
- Admin tenant and token abuse: a leaked API key or a compromised admin login can weaken inspection and open access policy.

### Residual risk and own exposure

The admin tenant holds identity-aware policy and sees decrypted traffic, so its compromise is high impact, and the Client Connector and App Connectors are targets like any remote-access software. The service inspects only what is steered to it and decrypted, so forwarding and bypass gaps are the real residual risk. Admin access, API tokens, and connector health belong in the monitoring scope.

### Why it matters

For a tester, unsteered paths and broad bypass or access rules are the first things to look for. For a defender, closing forwarding gaps, keeping the bypass list small and documented, and hardening the admin tenant are what make the control real. See [the red team reference](/RED_TEAM_REFERENCE.md) and [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md).

## Hardening and secure use

- Restrict administrative access with role-based administration. Give each administrator the narrowest role that fits the job, and separate policy authors from auditors where the tier allows.
- Protect API keys and administrator credentials. API keys embedded in scripts or configuration are a form of hardcoded credential, which maps to `CWE-798` (Use of Hard-coded Credentials). Store them in a secret manager and rotate them on a schedule.
- Review the SSL inspection policy and the bypass list regularly. An overly broad bypass list leaves encrypted traffic uninspected, which defeats the purpose of the gateway. Each bypass entry should have a recorded reason.
- Audit Private Access policy for scope. A rule that grants a broad application group to a broad user group recreates the flat network that zero trust is meant to remove. Name applications narrowly.
- Enforce strong authentication for the admin console and tie it to the identity provider.
- Monitor admin activity logs for unexpected policy changes, and alert on changes to inspection and bypass rules.

## Where it fits in the program

Zscaler is a control point that shapes what users and devices can reach, and a telemetry source that feeds detection. For a network and security operations team, it reduces the attack surface by removing network reachability to private applications and by inspecting outbound traffic inline.

Its logs support incident response by showing what a compromised account or device attempted to reach. Its sandbox and category data support threat detection. The access decisions it records help an investigation reconstruct user activity and scope a compromise. Because enforcement is identity-aware, Zscaler data ties network events back to specific users, which shortens investigations.

## Resources

- Zscaler Help Portal
- Zscaler Internet Access Administration documentation
- Zscaler Private Access Administration documentation
- Nanolog Streaming Service documentation
- Log Streaming Service documentation
- Zscaler API reference
- Zscaler newsroom: CrowdStrike to acquire Zscaler (announced 23 November 2026, not yet closed)

## Related pages

- [Security platforms](/platforms/README.md)
- [Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md)
- [Incident Response Reference Library](/INCIDENT_RESPONSE_REFERENCE.md)
- [Cisco Secure Access](/platforms/cisco-secure-access.md)
- [Forcepoint](/platforms/forcepoint.md)
- [CrowdStrike Falcon](/platforms/crowdstrike-falcon.md)
