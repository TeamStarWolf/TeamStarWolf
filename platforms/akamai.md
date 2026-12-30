# Akamai

Akamai is a global edge platform that delivers and protects web applications and APIs from servers close to the user, and its security products run at that same edge: a web application and API firewall, bot management, distributed-denial-of-service protection, and microsegmentation. Not all of the listed products run on those edge servers. The Prolexic product page describes incoming traffic being routed to Prolexic in-cloud, on-premises, or hybrid rather than to edge servers (Prolexic Solutions, akamai.com, read 2026-12-30). The Akamai Guardicore Segmentation product page describes microsegmentation enforced across a hybrid-cloud workload estate (Akamai Guardicore Segmentation, akamai.com, read 2026-12-30). Akamai's product list is also longer than these four. The vendor's products page lists more than a dozen security and delivery products, among them App & API Protector, Bot Manager, API Security, and Akamai Guardicore Segmentation (Explore all Akamai Products and Trials, akamai.com, read 2026-12-30).

For a security program, the edge is where the fastest network-plane mitigation lives, because a rule can be enforcing within minutes across all traffic to a property. A security policy evaluates only requests that meet its hostname and match-target scope, and requests outside that scope are not evaluated (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30). That a rule is enforcing within minutes is unverified as of 30 December 2026: no public Akamai page read for this review gives a time for how quickly an activated change takes effect. Products and tiers are described at a product level as generally available in 2026; what is in force depends on the subscription and the configuration.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Network, application delivery and web security engineers who run, tune or assess Akamai

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 9 min (2,073 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Akamai for web application and API delivery and protection, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Web Application Security Reference](/WEB_APPLICATION_SECURITY_REFERENCE.md), [API Security Reference](/API_SECURITY_REFERENCE.md), [Internet-Facing Services and External Exposure](/INTERNET_FACING_SERVICES_REFERENCE.md), [Check Point](/platforms/check-point.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-30, corrected the product name to App & API Protector, and added the Advanced Security Management and Advanced Security Module tiers, Prolexic scrubbing-service routing and Guardicore host-based workload enforcement, the Bot Manager Premier split, the security-configuration and match-target model, the Adaptive Security Engine rule terms, the rapid rules default action, the Alert-on setup default, the SIEM Security Events Collector mechanics, the 8, 16, or 32 kilobyte request body inspection limit, Site Shield and Origin IP Access Control List origin allowlisting, and marked the within-minutes activation timing unverified ([#591](https://github.com/TeamStarWolf/TeamStarWolf/pull/591))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Traffic to a protected property is proxied through Akamai's edge network, so inspection and controls happen before requests reach the origin. App & API Protector provides the web application firewall and API protections, Bot Manager addresses automated abuse, Prolexic handles volumetric denial-of-service, and Guardicore Segmentation (from the Guardicore acquisition) provides host-based microsegmentation. This makes Akamai a network-plane control in front of the services covered by [Internet-Facing Services and External Exposure](/INTERNET_FACING_SERVICES_REFERENCE.md) and [Web Application Security Reference](/WEB_APPLICATION_SECURITY_REFERENCE.md).

Akamai's documentation says the bot protections included with App & API Protector cover basic bot visibility and mitigation (About bots, techdocs.akamai.com, read 2026-12-30). Bot Manager Premier adds behavioral detection for sophisticated adversarial bots and can be added on to App & API Protector or purchased alone (Handle adversarial bots, techdocs.akamai.com, read 2026-12-30). The documentation marks behavioral detection as available in Premier only (Detection methods, techdocs.akamai.com, read 2026-12-30). Prolexic routes incoming traffic to its scrubbing service, in-cloud, on-premises, or hybrid, so that only clean traffic reaches the customer's systems (Prolexic Solutions, akamai.com, read 2026-12-30). The Akamai Guardicore Segmentation product page describes the microsegmentation as enforced across a hybrid-cloud workload estate (Akamai Guardicore Segmentation, akamai.com, read 2026-12-30).

## Architecture and how it works

A property is onboarded by pointing its hostname at the Akamai edge, usually through a CNAME, so requests resolve to edge servers that apply the configured security policy and then forward allowed traffic to the origin. An Akamai edge hostname maps requests for a property to Akamai edge servers (Key concepts and terms, techdocs.akamai.com, read 2026-12-30), and that edge hostname is a CNAME record in DNS (Manage edge hostnames, techdocs.akamai.com, read 2026-12-30).

Policies hold the firewall rules, rate controls, and bot and reputation settings. Akamai's documentation calls the building blocks a security configuration, security policies, match targets, and shared resources such as network lists, rate policies, and client reputation profiles (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30).

The firewall's adaptive security engine ships managed rule groups, and custom rules can be written as virtual patches for a specific vulnerability. Akamai's Application Security API reference calls the engine the Adaptive Security Engine and names its rule collections attack groups and web application firewall (WAF) rules (Application Security API Documentation, techdocs.akamai.com, read 2026-12-30). The documentation describes custom rules as a way to handle scenarios not covered by standard rules and to quickly patch new website vulnerabilities (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30).

Rapid Rules push protection for a newly published CVE quickly. Akamai's reference describes rapid rules as WAF rules it is actively testing and refining, usable while being revised, that become WAF rules once fine-tuning ends (List rapid rules, techdocs.akamai.com, read 2026-12-30). The reference documents a default action for all rapid rules, with alert shown as the example value and alert, deny, or akamai_managed as the available actions (Get rapid rules' default action, techdocs.akamai.com, read 2026-12-30). A separate status enables or disables all rapid rules (Get rapid rules' status, techdocs.akamai.com, read 2026-12-30).

## Key capabilities

- A web application and API firewall with managed rule groups, rate controls, client reputation, and custom rules used as virtual patches. The documentation marks client reputation controls as part of Advanced Security Management only (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30).
- Rapid Rules to protect against a published CVE at the edge within minutes. That the rule takes effect within minutes is unverified as of 30 December 2026: no public Akamai page read for this review gives a change-effect time.
- API discovery and protection for the API attack surface. Akamai's documentation says APIs are registered in the API Definitions app by import, by hand, or by discovery (Protect APIs with App & API Protector, techdocs.akamai.com, read 2026-12-30). Enforcing API request body and resource constraints uses the Advanced Security Module tier, and a separate, platform-agnostic API Security service is documented whose user guide is login-required (API Security service, techdocs.akamai.com, read 2026-12-30).
- Bot Manager for automated-traffic abuse, and Account Protector for account-takeover defense. The Account Protector documentation says the purchase also includes Bot Manager Premier and that it calculates a user risk score for login requests (Prevent account abuse, techdocs.akamai.com, read 2026-12-30).
- Prolexic distributed-denial-of-service protection. Prolexic routes incoming traffic to its scrubbing service in-cloud, on-premises, or hybrid (Prolexic Solutions, akamai.com, read 2026-12-30).
- Guardicore Segmentation for host-based microsegmentation and lateral-movement containment. The product page describes microsegmentation enforced across a hybrid-cloud workload estate (Akamai Guardicore Segmentation, akamai.com, read 2026-12-30).

## Deployment and operations

Deployment is onboarding properties and assigning a security policy, then tuning. A common pattern is to run a new rule in alert or count mode first to measure false positives, then promote it to deny once it is clean. Operationally, the work is policy tuning, reviewing security events, and writing or pushing rules when a CVE lands. Akamai's documentation says setup creates a security configuration with all protections on and actions set to Alert, and recommends monitoring traffic for a few weeks before tuning (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30). It also describes an evaluation mode that previews how a new hostname would fare under the current setup, logging an alert when a control triggers (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30).

## Integrations and data flow

Security events stream to a SIEM through the Akamai SIEM connector, so edge detections and blocks land alongside the rest of the telemetry. Akamai's documentation describes a Security Events Collector that captures security events across edge servers and exposes a RESTful SIEM API (SIEM Integration, techdocs.akamai.com, read 2026-12-30). A SIEM connector installed behind the customer's firewall makes periodic calls to that API, at a configurable interval, to collect events as JSON and forward them to the SIEM software (SIEM Integration, techdocs.akamai.com, read 2026-12-30). The documentation says the Security Events Collector retains event data for 12 hours and provides sample connectors for Splunk and CEF syslog (SIEM Integration, techdocs.akamai.com, read 2026-12-30). The firewall also integrates with the vulnerability workflow as the place an emergency virtual-patch rule is written for an internet-facing CVE.

## Adversary perspective

Akamai is a network-plane control in the request path, so adversaries work to slip past its firewall or make it irrelevant, and the edge configuration and management API are themselves an attack surface. The steps to lock the platform down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Signature and normalization gaps: an encoded or fragmented payload, or a parsing difference between the edge and the origin, can read as benign to the managed rules yet execute at the application ([CWE-693](https://cwe.mitre.org/data/definitions/693.html)).
- Reaching the origin directly: if the origin accepts traffic from anywhere, an attacker who learns its address connects straight to it and the firewall, rate controls, and Prolexic never see the request.
- Body and size limits: inspection can skip or truncate very large bodies, so an attack in an oversized request passes. Akamai's reference caps request body inspection at a set size, settable to 8, 16, or 32 kilobytes through the account team (Modify request body size settings for a security policy, techdocs.akamai.com, read 2026-12-30). The reference gives the default as Akamai's best-practice value (Modify request body inspection limit settings for a configuration, techdocs.akamai.com, read 2026-12-30).
- Logic and bot abuse: credential stuffing, scraping, and business-logic flaws look like valid traffic no signature matches.
- Disabling the control (ATT&CK T1685, Disable or Modify Tools): a stolen management credential can move a rule from deny back to alert or weaken a policy.

### Residual risk and own exposure

Internet-facing edge and delivery platforms are among the most-targeted assets, and this product class has a history of pre-authentication flaws exploited in the wild. The firewall also only sees traffic routed through it and only blocks what its rules express, so an alert-mode rule is not a control. The edge configuration and its API credentials belong in the patch and monitoring scope.

### Why it matters

For a tester, the edge is a filter to characterize and route around, not a wall. For a defender, it must be paired with a locked origin, rules confirmed in deny, and monitoring of configuration changes. See [the red team reference](/RED_TEAM_REFERENCE.md) and [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md).

## Hardening and secure use

The main control integrity concern is that the origin must not be reachable except through Akamai; an origin that accepts direct traffic bypasses every edge control. Lock the origin to Akamai edge addresses, protect the management API credentials in a secret store rather than hardcoding them (CWE-798), apply role-based access in the console, and verify that a firewall rule is actually in deny rather than alert before counting it as a control (treating alert mode as prevention is a common false-assurance gap).

Akamai documents two mechanisms for restricting the origin to its network. Site Shield allowlists a defined set of CIDR ranges for edge-to-origin traffic and is explicitly not a substitute for authentication (Welcome to Site Shield, techdocs.akamai.com, read 2026-12-30). Origin IP Access Control List is a small, stable list of Akamai CIDR ranges to use in the origin firewall (Welcome to Origin IP ACL, techdocs.akamai.com, read 2026-12-30). Management API credentials are created through an API client as an HMAC-SHA-256 key pair and downloaded as an .edgerc file, with permissions based on the user's role (EdgeGrid, techdocs.akamai.com, read 2026-12-30). The Identity and Access Management reference describes custom roles built from grantable roles and the management of API client credentials (Identity and Access Management API Documentation, techdocs.akamai.com, read 2026-12-30).

## Where it fits in the program

Akamai is a network-plane preventive and corrective control. For an internet-facing web or API vulnerability it provides the fastest compensating control, a virtual-patch rule in minutes, while the code fix or vendor patch is prepared. Akamai's documentation describes custom rules as a way to quickly patch new website vulnerabilities (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30). That the virtual-patch rule takes effect in minutes is unverified as of 30 December 2026: no public Akamai page read for this review gives a change-effect time. It complements, rather than replaces, the scanners that find the vulnerability; see [Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md).

## Resources

- The Akamai documentation (Akamai TechDocs), including App & API Protector, Bot Manager, Prolexic, and Guardicore Segmentation.
- Welcome to Web Application Security (techdocs.akamai.com, read 2026-12-30)
- Mitigate threats against your web applications, the App & API Protector overview (techdocs.akamai.com, read 2026-12-30)
- Protect APIs with App & API Protector, and API Security service (techdocs.akamai.com, read 2026-12-30)
- About bots, Detection methods, Handle adversarial bots, and Prevent account abuse (techdocs.akamai.com, read 2026-12-30)
- Application Security API Documentation, including List rapid rules and the request body inspection limit reference (techdocs.akamai.com, read 2026-12-30)
- SIEM Integration, Welcome to Site Shield, and Welcome to Origin IP ACL (techdocs.akamai.com, read 2026-12-30)
- EdgeGrid, Key concepts and terms, and the Identity and Access Management API Documentation (techdocs.akamai.com, read 2026-12-30)
- Prolexic Solutions, and Akamai Guardicore Segmentation (akamai.com, read 2026-12-30)

## Related pages

- [Security platforms](/platforms/README.md)
- [Web Application Security Reference](/WEB_APPLICATION_SECURITY_REFERENCE.md)
- [API Security Reference](/API_SECURITY_REFERENCE.md)
- [Internet-Facing Services and External Exposure](/INTERNET_FACING_SERVICES_REFERENCE.md)
- [Check Point](/platforms/check-point.md), [Citrix NetScaler](/platforms/citrix-netscaler.md), [Zscaler](/platforms/zscaler.md)
