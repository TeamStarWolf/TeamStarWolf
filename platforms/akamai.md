# Akamai

Akamai is a global edge platform that delivers and protects web applications and APIs from servers close to the user, and its security products run at that same edge: a web application and API firewall, bot management, distributed-denial-of-service protection, and microsegmentation. Two of these, Prolexic and Guardicore Segmentation, also run outside the edge. The Prolexic page describes cloud, on-premises, and hybrid forms (Prolexic Solutions, akamai.com, read 2026-12-30), and the Guardicore FAQ describes deployment in the cloud or on premises (Akamai Guardicore Segmentation FAQ, akamai.com, read 2026-12-30). Akamai's product list is also longer than these four; the products page lists several dozen products across security, content delivery, and cloud computing (Explore all Akamai Products and Trials, akamai.com, read 2026-12-30).

For a security program, the edge is where the fastest network-plane mitigation lives, because a rule can be enforcing within minutes across all traffic to a property. Akamai's Terraform provider documentation gives an average processing time of five to seven minutes for activating a security configuration version (Activations, techdocs.akamai.com, read 2026-12-30). A security policy evaluates only requests that meet its hostname and match-target scope, and requests outside that scope are not evaluated (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30).

Products and tiers are described at a product level as generally available in 2026; what is in force depends on the subscription and the configuration. The App & API Protector overview describes two products (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30). The base product keeps a single security configuration and updates its protections itself (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30). The second adds multiple security configurations, match targets, per-rule actions and exceptions, client reputation controls, and a manual engine-update mode (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30). Akamai's pages call this second product both Advanced Security Management (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30) and Advanced Security Module (Overview, techdocs.akamai.com, read 2026-12-30).

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Network, application delivery and web security engineers who run, tune or assess Akamai

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 11 min (2,592 words at 230 words a minute)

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

2026-12-30, corrected the product name to App & API Protector; added the two App & API Protector products and the Advanced Security Management and Advanced Security Module naming, Prolexic's cloud, on-premises, and hybrid forms with always-on and on-demand options, Guardicore's agent-based and agentless options, the Bot Manager Premier split, the security-configuration and match-target model, the Adaptive Security Engine and web application firewall attack-groups operation, the rapid rules definition and default-action setting, that setup starts with every protection on and set to Alert, and evaluation mode, the SIEM Security Events Collector mechanics, the 8, 16, or 32 kilobyte request body inspection limit, the CNAME cutover, the property-activation times, the five-to-seven-minute security-configuration activation time, Akamai's three-hour release target for a rapid rule, and Site Shield, Origin IP Access Control List, and EdgeGrid hardening detail; and marked the Rapid Rules within-minutes timing unverified ([#591](https://github.com/TeamStarWolf/TeamStarWolf/pull/591))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Traffic to a protected property is proxied through Akamai's edge network, so inspection and controls happen before requests reach the origin. App & API Protector provides the web application firewall and API protections, Bot Manager addresses automated abuse, Prolexic handles volumetric denial-of-service, and Guardicore Segmentation (from the Guardicore acquisition) provides host-based microsegmentation. This makes Akamai a network-plane control in front of the services covered by [Internet-Facing Services and External Exposure](/INTERNET_FACING_SERVICES_REFERENCE.md) and [Web Application Security Reference](/WEB_APPLICATION_SECURITY_REFERENCE.md).

Akamai's documentation says the bot protections included with App & API Protector cover basic bot visibility and mitigation (About bots, techdocs.akamai.com, read 2026-12-30). Bot Manager Premier adds behavioral detection for sophisticated adversarial bots and can be added on to App & API Protector or purchased alone (Handle adversarial bots, techdocs.akamai.com, read 2026-12-30). The documentation marks behavioral detection as available in Premier only (Detection methods, techdocs.akamai.com, read 2026-12-30). The Prolexic page says inbound traffic is sent to Prolexic first, and only clean traffic goes on to the customer's systems (Prolexic Solutions, akamai.com, read 2026-12-30). The Akamai Guardicore Segmentation FAQ says the product offers both agent-based and agentless options and recommends agents for the fullest visibility (Akamai Guardicore Segmentation FAQ, akamai.com, read 2026-12-30). It describes the agentless option as suited to cloud platform-as-a-service, Internet-of-Things, and operational-technology environments (Akamai Guardicore Segmentation FAQ, akamai.com, read 2026-12-30).

## Architecture and how it works

A property is onboarded by pointing its hostname at the Akamai edge, usually through a CNAME, so requests resolve to edge servers that apply the configured security policy and then forward allowed traffic to the origin. An Akamai edge hostname maps requests for a property to Akamai edge servers (Key concepts and terms, techdocs.akamai.com, read 2026-12-30). Going live means repointing the site's DNS entry at that edge hostname with a CNAME, which sends requests for the site to Akamai's edge network (5. Test and go live, techdocs.akamai.com, read 2026-12-30).

Akamai's Property Manager documentation gives times for activating a property: a staging activation usually finishes within three minutes (How activation works, techdocs.akamai.com, read 2026-12-30). On the production network, the first phase updates the servers handling live traffic, generally in under four minutes, and the whole activation takes up to fifteen minutes (How activation works, techdocs.akamai.com, read 2026-12-30). The page lists exceptions that can take up to sixty minutes, among them an activation that adds, removes, or reconfigures more than ten hostnames at once (How activation works, techdocs.akamai.com, read 2026-12-30).

Policies hold the firewall rules, rate controls, and bot and reputation settings. Akamai's documentation calls the security configuration the basic building block, and lists what else goes into the setup: security policies, match targets, and shared resources such as network lists, rate policies, and client reputation profiles (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30). The same page marks match targets as part of Advanced Security Management only (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30).

The firewall's adaptive security engine ships managed rule groups, and custom rules can be written as virtual patches for a specific vulnerability. Akamai's reference calls this engine the Adaptive Security Engine (Modify adaptive intelligence settings, techdocs.akamai.com, read 2026-12-30). Its Application Security API reference documents an operation that returns a security policy's attack groups with their actions (List WAF attack groups, techdocs.akamai.com, read 2026-12-30). Akamai's documentation presents a custom rule as a way to cover cases the standard rules miss and to patch a new vulnerability fast (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30).

Rapid Rules push protection for a newly published CVE quickly. Akamai's reference describes rapid rules as web application firewall (WAF) rules it is actively testing and refining, usable while being revised, that become WAF rules once fine-tuning ends (List rapid rules, techdocs.akamai.com, read 2026-12-30). The reference documents a default action that applies to all rapid rules, with `alert` as the example value; its predefined actions are `alert`, `deny`, `none`, and `akamai_managed`, and it also accepts configurable actions, among them a custom deny written as `deny_custom_{custom_deny_id}` (Get rapid rules' default action, techdocs.akamai.com, read 2026-12-30). A separate operation reports whether rapid rules are enabled or disabled for a security policy (Get rapid rules' status, techdocs.akamai.com, read 2026-12-30).

## Key capabilities

- A web application and API firewall with managed rule groups, rate controls, client reputation, and custom rules used as virtual patches. The documentation marks client reputation controls as part of Advanced Security Management only (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30).
- Rapid Rules to protect against a published CVE at the edge within minutes. An Akamai blog post dated April 7, 2025 says Rapid Rules are designed to let Akamai "release security updates in three hours" for high-profile vulnerabilities and threats (Speed with Precision: Early and Accurate Response to Apache Camel CVEs, akamai.com, read 2026-12-30). That Rapid Rules protect against a published CVE at the edge within minutes is unverified as of 30 December 2026: no public page read gives a figure in minutes for a rapid rule, and the rapid rules product help requires a sign-in.
- API discovery and protection for the API attack surface. Akamai's documentation says APIs are registered in the API definitions app by import, by hand, or by discovery (Protect APIs with App & API Protector, techdocs.akamai.com, read 2026-12-30). Enforcing API request body and resource constraints uses App & API Protector with Advanced Security Management (Protect APIs with App & API Protector, techdocs.akamai.com, read 2026-12-30). A separate API Security service is platform-agnostic (Overview, techdocs.akamai.com, read 2026-12-30), and its user guide requires a sign-in (API Security service, techdocs.akamai.com, read 2026-12-30).
- Bot Manager for automated-traffic abuse, and Account Protector for account-takeover defense. The Account Protector documentation says the purchase also includes Bot Manager Premier and that it calculates a user risk score for login requests (Prevent account abuse, techdocs.akamai.com, read 2026-12-30).
- Prolexic distributed-denial-of-service protection.
- Guardicore Segmentation for host-based microsegmentation and lateral-movement containment.

## Deployment and operations

Deployment is onboarding properties and assigning a security policy, then tuning. A common pattern is to run a new rule in alert or count mode first to measure false positives, then promote it to deny once it is clean. Operationally, the work is policy tuning, reviewing security events, and writing or pushing rules when a CVE lands. Akamai's documentation says setup leaves a new security configuration with every protection active but set only to Alert, so requests show up in reports, and it suggests a few weeks of traffic review before tuning (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30). It also describes an evaluation mode that tests a new hostname against the active protections and only records an alert when a control would act (Mitigate threats against your web applications, techdocs.akamai.com, read 2026-12-30).

## Integrations and data flow

Security events stream to a SIEM through the Akamai SIEM connector, so edge detections and blocks land alongside the rest of the telemetry. Akamai's documentation describes a Security Events Collector that gathers events from the edge servers and makes them available through a RESTful SIEM API (SIEM Integration, techdocs.akamai.com, read 2026-12-30). A SIEM connector installed behind the customer's firewall makes periodic calls to that API, at a configurable interval, to collect events as JSON and forward them to the SIEM software (SIEM Integration, techdocs.akamai.com, read 2026-12-30). The documentation says the Security Events Collector retains event data for 12 hours and provides sample connectors for Splunk and common event format (CEF) syslog (SIEM Integration, techdocs.akamai.com, read 2026-12-30). The firewall also integrates with the vulnerability workflow as the place an emergency virtual-patch rule is written for an internet-facing CVE.

## Adversary perspective

Akamai is a network-plane control in the request path, so adversaries work to slip past its firewall or make it irrelevant, and the edge configuration and management API are themselves an attack surface. The steps to lock the platform down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Signature and normalization gaps: an encoded or fragmented payload, or a parsing difference between the edge and the origin, can read as benign to the managed rules yet execute at the application ([CWE-693](https://cwe.mitre.org/data/definitions/693.html)).
- Reaching the origin directly: if the origin accepts traffic from anywhere, an attacker who learns its address connects straight to it and the firewall, rate controls, and Prolexic never see the request. The Prolexic FAQ describes an always-on option that routes all inbound traffic through Prolexic and an on-demand option that routes traffic only during an attack (Prolexic Solutions FAQ, akamai.com, read 2026-12-30). The same FAQ sets requirements for the Prolexic Routed GRE option: an advertisable network block of at least a /24 (IPv4) or a /48 (IPv6), the ability to advertise it over Border Gateway Protocol (BGP), and support for generic routing encapsulation (GRE) (Prolexic Solutions FAQ, akamai.com, read 2026-12-30). For customers who lack such a block, among others, the FAQ names the Prolexic IP Protect option, which uses IP anycast (Prolexic Solutions FAQ, akamai.com, read 2026-12-30).
- Body and size limits: inspection can skip or truncate very large bodies, so an attack in an oversized request passes. Akamai's reference caps request body inspection at a set size, settable to 8, 16, or 32 kilobytes through the account team (Modify request body size settings for a security policy, techdocs.akamai.com, read 2026-12-30). The reference names the default only as Akamai's best-practice value and gives no figure for it (Modify request body inspection limit settings for a configuration, techdocs.akamai.com, read 2026-12-30).
- Logic and bot abuse: credential stuffing, scraping, and business-logic flaws look like valid traffic no signature matches.
- Disabling the control (ATT&CK T1685, Disable or Modify Tools): a stolen management credential can move a rule from deny back to alert or weaken a policy.

### Residual risk and own exposure

Internet-facing edge and delivery platforms are among the most-targeted assets, and this product class has a history of pre-authentication flaws exploited in the wild. The firewall also only sees traffic routed through it and only blocks what its rules express, so an alert-mode rule is not a control. The edge configuration and its API credentials belong in the patch and monitoring scope.

### Why it matters

For a tester, the edge is a filter to characterize and route around, not a wall. For a defender, it must be paired with a locked origin, rules confirmed in deny, and monitoring of configuration changes. See [the red team reference](/RED_TEAM_REFERENCE.md) and [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md).

## Hardening and secure use

The main control integrity concern is that the origin must not be reachable except through Akamai; an origin that accepts direct traffic bypasses every edge control. Lock the origin to Akamai edge addresses, protect the management API credentials in a secret store rather than hardcoding them (CWE-798), apply role-based access in the console, and verify that a firewall rule is actually in deny rather than alert before counting it as a control (treating alert mode as prevention is a common false-assurance gap).

Akamai documents two mechanisms for restricting the origin to its network. Site Shield supplies a defined set of classless inter-domain routing (CIDR) ranges that the customer allowlists on the perimeter firewall, and it is not a substitute for authentication (Welcome to Site Shield, techdocs.akamai.com, read 2026-12-30). Origin IP Access Control List is a small, stable list of Akamai CIDR ranges for the origin firewall, supported with the products the page lists, among them Adaptive Media Delivery, Ion, and Download Delivery (Welcome to Origin IP ACL, techdocs.akamai.com, read 2026-12-30).

Akamai says most of its APIs authenticate with a hash-based message authentication code (HMAC-SHA-256) created through an API client, whose credentials are saved to an `.edgerc` file (EdgeGrid, techdocs.akamai.com, read 2026-12-30). The EdgeGrid page lists three client types: a basic client whose permissions follow the user's role, a managed client with configurable permissions across multiple accounts, and an advanced client whose permissions can be scoped more narrowly (EdgeGrid, techdocs.akamai.com, read 2026-12-30). The Identity and Access Management reference describes a custom role as a combination of grantable roles (Create a role, techdocs.akamai.com, read 2026-12-30). Creating an API client's credential returns a client secret that is shown only at creation, and the credential expires after two years by default (Create your credential, techdocs.akamai.com, read 2026-12-30).

## Where it fits in the program

Akamai is a network-plane preventive and corrective control. For an internet-facing web or API vulnerability it provides the fastest compensating control, a virtual-patch rule in minutes, while the code fix or vendor patch is prepared. It complements, rather than replaces, the scanners that find the vulnerability; see [Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md).

## Resources

- The Akamai documentation (Akamai TechDocs), including App & API Protector, Bot Manager, Prolexic, and Guardicore Segmentation.
- Mitigate threats against your web applications, the App & API Protector overview (techdocs.akamai.com, read 2026-12-30)
- Overview, Protect APIs with App & API Protector, and API Security service (techdocs.akamai.com, read 2026-12-30)
- About bots, Detection methods, Handle adversarial bots, and Prevent account abuse (techdocs.akamai.com, read 2026-12-30)
- List rapid rules, Get rapid rules' default action, Get rapid rules' status, List WAF attack groups, Modify adaptive intelligence settings, Modify request body size settings for a security policy, and Modify request body inspection limit settings for a configuration (techdocs.akamai.com, read 2026-12-30)
- SIEM Integration, Welcome to Site Shield, and Welcome to Origin IP ACL (techdocs.akamai.com, read 2026-12-30)
- Key concepts and terms, 5. Test and go live, and How activation works (techdocs.akamai.com, read 2026-12-30)
- Activations, in the Terraform provider documentation (techdocs.akamai.com, read 2026-12-30)
- EdgeGrid, Create a role, and Create your credential (techdocs.akamai.com, read 2026-12-30)
- Explore all Akamai Products and Trials, Prolexic Solutions, Prolexic Solutions FAQ, Akamai Guardicore Segmentation FAQ, and Speed with Precision: Early and Accurate Response to Apache Camel CVEs (akamai.com, read 2026-12-30)

## Related pages

- [Security platforms](/platforms/README.md)
- [Web Application Security Reference](/WEB_APPLICATION_SECURITY_REFERENCE.md)
- [API Security Reference](/API_SECURITY_REFERENCE.md)
- [Internet-Facing Services and External Exposure](/INTERNET_FACING_SERVICES_REFERENCE.md)
- [Check Point](/platforms/check-point.md), [Citrix NetScaler](/platforms/citrix-netscaler.md), [Zscaler](/platforms/zscaler.md)
