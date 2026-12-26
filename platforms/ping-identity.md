# Ping Identity

Ping Identity is an enterprise identity platform for single sign-on, multi-factor
authentication, and identity orchestration. It spans cloud services and deployable
software, which suits large and hybrid environments.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Identity and access engineers who run, tune or assess Ping Identity

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 11 min (2,502 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Ping Identity for identity, sign-in and access, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Identity Security Reference](/IDENTITY_SECURITY_REFERENCE.md), [Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md), [Okta](/platforms/okta.md), [Microsoft Entra ID](/platforms/entra-id.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-26, ATT&CK T1556 corrected to T1557 for the real-time phishing-proxy case, and sourced PingOne, PingFederate, PingAccess, PingID, DaVinci and Protect detail, version and Java and TLS requirements, audit, certificate and key-rotation detail, and current subscription and AWS Marketplace pricing added ([#578](https://github.com/TeamStarWolf/TeamStarWolf/pull/578), ATT&CK v20.2)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Ping Identity provides the components an organization uses to authenticate people and
federate access to applications. It is often chosen where identity must work across a
mix of cloud and on-premises systems, and where existing federation infrastructure
needs to stay in place.

The platform is a set of products rather than a single service:

- PingOne, a set of cloud identity services including sign-on, MFA, and risk signals.
- PingFederate, a federation server that issues and consumes SAML and OpenID Connect,
  deployable on-premises or in a private cloud.
- PingAccess, an access control gateway that enforces policy in front of web
  applications and APIs.

Together these act as the identity control point for the applications they front. As
with any identity provider, the components are high-value targets, so admin
protection, key management, and careful federation trust matter.

PingOne's introduction calls it a multi-tenant cloud identity as a service
(IDaaS) platform that uses an organization-based model, where an organization
holds one or more environments (Introduction to PingOne,
docs.pingidentity.com). The Licensing Guide's PingOne Multi-tenant SaaS page
names the services under it, among them PingOne SSO, PingOne MFA, PingOne
Protect, PingOne DaVinci and PingOne Directory (PingOne Multi-tenant SaaS,
docs.pingidentity.com).

PingFederate's introduction describes an enterprise federation server and
identity bridge for user authentication and standards-based single sign-on
across employee, partner and customer identities (Introduction to
PingFederate, docs.pingidentity.com). Its supported-standards page lists SAML
1.0 and 2.0, WS-Federation, WS-Trust, OAuth 2.0, OpenID Connect and SCIM
(Supported standards, docs.pingidentity.com). The Licensing Guide lists
PingFederate and PingAccess among the self-managed products, deployed
on-premise or in the customer's own cloud (Advanced Identity Software,
docs.pingidentity.com).

PingAccess documents three deployment models, gateway, agent and sideband (How
do I choose a deployment model?, docs.pingidentity.com).

## Architecture and how it works

The platform mixes cloud services with software you run yourself, and the two can work
together.

PingFederate is the federation engine. It acts as an identity provider for
applications that trust it, and as a service provider or broker toward upstream
identity providers. It issues signed SAML assertions and OpenID Connect tokens and
validates incoming ones. Adapters and connectors integrate it with directories,
authentication methods, and downstream systems.

PingOne delivers identity as cloud services. It offers sign-on, a directory, MFA, and
risk evaluation that other components and applications can call. PingOne can front
applications directly or work alongside PingFederate in a hybrid design.

PingAccess sits in the request path for web applications and APIs. It intercepts
requests, checks for a valid session or token, and applies access rules before the
request reaches the protected resource. It relies on PingFederate or PingOne for the
actual authentication.

PingAccess names its supported token providers as PingFederate, PingOne,
PingOne Advanced Identity Cloud or PingAM, and common OpenID Connect providers
(Token provider, docs.pingidentity.com).

Identity orchestration ties these together into flows. A flow can branch on risk,
step up to a stronger factor, call an external service, and route the user through the
right authentication path without custom code in each application.

PingOne DaVinci is the orchestration platform; its introduction describes
building flows from logically linked nodes and connectors, each node drawing
on a connector capability (Introduction to PingOne DaVinci,
docs.pingidentity.com). A completed flow is added to an application and
governed by a flow policy that controls how and when the flow is used
(Introduction to PingOne DaVinci, docs.pingidentity.com).

## Key capabilities

- Single sign-on across SAML and OpenID Connect, with brokering between multiple
  identity providers.
- Multi-factor authentication, including phishing-resistant factors such as FIDO2 and
  WebAuthn, mobile push, and one-time codes.
- Identity orchestration, building authentication and registration flows with
  branching logic and external calls.
- Access control for web applications and APIs through PingAccess, enforcing policy at
  the gateway.
- Directory services through PingOne and integration with existing enterprise
  directories.
- Risk signals that feed adaptive decisions during a flow.
- Token and session management, issuing scoped OAuth 2.0 tokens and governing session
  lifetime.

PingOne's FIDO2 page states that the PingOne FIDO2 server is a FIDO2 certified
product, supporting FIDO2 biometrics and security keys (FIDO2,
docs.pingidentity.com). An MFA policy defines and configures the
authentication methods a PingOne authentication policy then calls (MFA
policies, docs.pingidentity.com). PingID, a cloud-based authentication
service, binds user identities to mobile devices for authentication
(Introduction to PingID, docs.pingidentity.com).

PingOne Directory is the platform's cloud directory service (PingOne
Multi-tenant SaaS, docs.pingidentity.com). A PingOne LDAP gateway
authenticates and authorizes user identities stored in an external directory
(LDAP gateways, docs.pingidentity.com). The Gateways page lists LDAP, RADIUS
and Authorize gateway types, and an LDAP gateway can authenticate users with
Kerberos (Gateways, docs.pingidentity.com). The Licensing Guide lists
PingDirectory as a high-performance LDAP directory server and PingDS as an
LDAP directory and proxy (Advanced Identity Software, docs.pingidentity.com).

PingOne Protect is a cloud-based service that applies machine learning and
configurable security policies to score identity risk (Introduction to PingOne
Protect, docs.pingidentity.com). Its predictors include
adversary-in-the-middle, bot detection, IP and email reputation, geovelocity
anomaly, and user location and velocity anomalies (Introduction to PingOne
Protect, docs.pingidentity.com).

## Deployment and operations

Ping Identity supports cloud, on-premises, and hybrid deployments, which is a reason
large organizations select it. The operational model depends on which components are
self-run.

For PingFederate and PingAccess run as software, operational work includes patching
the servers, managing the Java runtime, clustering for availability, and rotating
signing and TLS keys and certificates. Configuration is held in the server and should
be under change control and version tracking where possible.

PingFederate's release notes date version 13.2 to December 2026 (PingFederate
13.2 release notes, docs.pingidentity.com). PingAccess's release notes date
version 9.2.0 to December 2026 (PingAccess 9.2 release notes,
docs.pingidentity.com).

PingFederate's system requirements list Amazon Corretto, OpenJDK and Oracle
JDK at versions 17, 21 and 25, with TLS 1.2 and 1.3 (System requirements,
docs.pingidentity.com). PingAccess's installation requirements list the same
three JDKs at 17, 21 or 25, 64-bit (Installation requirements,
docs.pingidentity.com).

PingFederate documents cluster management for availability (Cluster
management, docs.pingidentity.com). PingAccess documents clustering for
scalability and availability (Clustering, docs.pingidentity.com).

For PingOne cloud services, the vendor runs the platform and the work is
configuration, connector management, and policy.

Across both, operators onboard applications, build and test orchestration flows,
manage certificates and keys, and review logs. Signing certificate expiry is a common
cause of federation outages, so certificate lifecycle needs tracking. Flows and policy
changes should be tested against a pilot before wide release.

PingFederate's certificate events page sends email notifications for the
creation, update and expiration of certificates, and for a new pending
certificate when automatic rotation of self-signed certificates is enabled
(Certificate events, docs.pingidentity.com).

Ping's pricing page bills all contracts annually and labels three deployment
models, multi-tenant cloud (PingOne), dedicated-tenant cloud (PingOne Advanced
Identity Cloud) and self-managed software (Ping Advanced Identity Software)
(Ping Identity Pricing, pingidentity.com).

On its Workforce Identity tab the human-identity price is $8.60 per user a
month for multi-tenant cloud, $9.50 for dedicated-tenant cloud and $5.50 for
self-managed software (Ping Identity Pricing, pingidentity.com). Its Customer
Identity tab prices human identities at $1.45, $1.75 and $0.90 per user a
month across the same three models, and its B2B Identity tab at $4.75, $5.70
and $3.30 (Ping Identity Pricing, pingidentity.com).

Each tab shows an annual-contract starting point, from $50,000 for
multi-tenant cloud up to $150,000 for dedicated-tenant cloud and $25,000 for
self-managed software (Ping Identity Pricing, pingidentity.com). The Agentic
Identity tab prices consumer, workforce and B2B agents at $0.80, $3.15 and
$1.90 per user a month, with per-card minimums of 2,000, 500 and 500 users and
a 10,000-user footnote minimum (Ping Identity Pricing, pingidentity.com).

On AWS Marketplace, sold by Ping Identity, the PingOne for Customers listing
prices an Essential tier at $20,000 and a Plus tier at $40,000 for twelve
months (PingOne for Customers, AWS Marketplace). The PingOne for Workforce
listing prices Essential at $4,500 and Plus at $9,000 per month for 1,000
users (PingOne for Workforce, AWS Marketplace). The PingOne Advanced Services
listing prices a Passwordless dimension at $73,000 for twelve months (PingOne
Advanced Services, AWS Marketplace). The PingOne Advanced Identity Cloud
listing prices a CIAM Plus dimension at $40,000 for twelve months (PingOne
Advanced Identity Cloud, AWS Marketplace).

The Licensing Guide measures PingOne by active users counted annually or
monthly (PingOne Multi-tenant SaaS, docs.pingidentity.com). It measures
self-managed software by managed, stored identities (Advanced Identity
Software, docs.pingidentity.com).

## Integrations and data flow

- Federation. Applications trust PingFederate or PingOne through SAML or OpenID
  Connect. A signed assertion or token carries the user identifier and claims to the
  application, which validates the signature before trusting the contents.
- Brokering. The platform can consume an upstream identity provider and re-assert to
  downstream applications, so one trust fabric spans several sources.
- Access enforcement. PingAccess passes identity and token context to protected
  applications after it validates the session.
- Directory and provisioning. The platform reads from enterprise directories and can
  provision accounts to downstream systems.
- Logging. Server and service logs can stream to a SIEM for correlation with other
  security telemetry.

Send only the claims an application needs, and keep signing keys and client secrets
out of application configuration files.

PingFederate records a security audit log of runtime transactions for security
auditing and compliance (Security audit logging, PingFederate,
docs.pingidentity.com). It can write that audit log in Common Event Format
(Writing audit log in CEF, docs.pingidentity.com). It can also write the audit
log in a Splunk format (Writing audit log for Splunk, docs.pingidentity.com).
PingAccess records its own runtime security audit log (Security audit logging,
PingAccess, docs.pingidentity.com).

PingOne keeps audit data up to 14 days old available at once, requires older
data to be requested, and offers none beyond two years (Audit,
docs.pingidentity.com). PingOne webhooks push subscribed events to a
monitoring system such as Splunk or another SIEM (Webhooks,
docs.pingidentity.com). DaVinci SIEM streaming sends flow events to a PingOne
webhook and is not a real-time service (Configuring SIEM Streaming,
docs.pingidentity.com).

## Adversary perspective

Ping Identity is the identity control plane for the applications it fronts, so adversaries treat it as the prize and work to bypass it; its federation trust, signing keys, and the self-run servers are themselves an attack surface. The steps to lock it down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Phishing and MFA fatigue (ATT&CK T1621, T1557): real-time phishing proxies and push prompts defeat weaker factors, so phishing-resistant factors matter for administrators and high-risk flows. T1557, Adversary-in-the-Middle, covers an attacker positioning between networked devices and intercepting user credentials, access tokens and session cookies from that position (T1557, attack.mitre.org).
- Session and token theft (T1539, T1550): a stolen session or OAuth token replays an authenticated session without re-authentication.
- Signing-key theft and assertion forging (T1606.002): a stolen PingFederate signing key, or weak signature and audience validation, lets an attacker mint or inject assertions golden-SAML style ([CWE-287](https://cwe.mitre.org/data/definitions/287.html)).
- Orchestration-flow bypass: a flow branch that skips a factor or accepts weak input is a logic gap the signature checks never see.

### Residual risk and own exposure

The identity provider is the keys to the kingdom, so a forged assertion or a compromised admin reaches every fronted application. PingFederate and PingAccess are self-run software with their own update cycle, and internet-facing federation and access-gateway components are high-value targets, so unpatched versions, expired keys, and loose trust belong in the patch and monitoring scope.

### Why it matters

A tester probes signature and audience validation, flow branches, and unpatched self-run servers; a defender tracks certificate lifecycle and watches server logs for trust changes and anomalous assertions. See [the identity security reference](/IDENTITY_SECURITY_REFERENCE.md) and [the red team reference](/RED_TEAM_REFERENCE.md).

## Hardening and secure use

- Use role-based administration. Give each administrator only the rights their role
  requires, and keep the set of high-privilege admins small. Over-broad rights are
  missing or weak authorization (CWE-862).
- Manage tokens and keys carefully. Rotate signing keys, set short token lifetimes,
  and store client secrets and API credentials in a vault rather than in files or
  source. Hardcoded credentials map to CWE-798.
- Verify federation trust and signatures. Validate assertion and token signatures,
  pin trusted issuers, and check audience and expiry. Accepting an unverified or
  wrongly scoped assertion is improper authentication (CWE-287).
- Require phishing-resistant MFA for administrators and for high-risk flows, and use
  step-up in orchestration rather than a single static factor.
- Keep self-run servers patched. PingFederate and PingAccess are software with their
  own update cycle, so apply vendor fixes and track end-of-support versions.
- Track certificate expiry for signing and TLS, and alert before certificates lapse.
- Review orchestration flows for branches that skip a factor or accept weak input, and
  test them as part of change control.

PingFederate's administrative accounts page states two account types and four
administrative roles, yet its table lists five Admin-type roles, User Admin,
Admin, Expression Admin, Crypto Admin and Data Collection Admin, plus a
view-only Auditor type (Administrative accounts, docs.pingidentity.com).
PingOne documents built-in and custom roles and states that it has no global
or super administrator role (Roles, docs.pingidentity.com).

PingFederate documents static signing keys for tokens (Configuring static
signing keys, docs.pingidentity.com). It also documents dynamically rotating
signing keys (Configuring dynamic signing keys, docs.pingidentity.com).
PingOne's key rotation policies apply a default rotation period of 90 days
(Key rotation policies, docs.pingidentity.com).

PingFederate's administrative accounts page lists five console authentication
schemes, native, LDAP, RADIUS, certificate-based and OIDC-based
(Administrative accounts, docs.pingidentity.com). PingAccess controls
administrator access through basic authentication, API authentication and
admin UI single sign-on (Admin authentication, docs.pingidentity.com).

Ping's End of Life Policy, effective 18 June 2026, defines Short-Term Support
and Long-Term Support versions moving through Active Maintenance, End of
Maintenance, End of Support and End of Life stages (End of Life Policy,
pingidentity.com). A Long-Term Support version can add one year of Extended
Limited Support between End of Support and End of Life (End of Life Policy,
pingidentity.com). Its Security Note advises responding to advisories,
upgrading to a supported version and staying current with maintenance releases
(End of Life Policy, pingidentity.com).

## Where it fits in the program

Ping Identity is the identity control plane in environments that are large, hybrid, or
tied to existing federation. It centralizes authentication and access policy and lets
a team build custom flows where off-the-shelf policy is not enough.

For vulnerability management, both the configuration and, for self-run components, the
server software are in scope. Unpatched PingFederate or PingAccess instances, expired
or weak signing keys, and loose federation trust are findings. For incident response,
server and service logs show how identities were authenticated and which resources
PingAccess allowed, which supports reconstruction of an access path.

The platform works with privileged access management for high-risk accounts and with
SIEM and endpoint tooling for the risk signals and investigation data it draws on.

## Resources

- Ping Identity documentation (docs.pingidentity.com, read 2026-12-26)
- PingFederate administration documentation (PingFederate 13.2, docs.pingidentity.com, read 2026-12-26)
- PingAccess documentation (PingAccess 9.2, docs.pingidentity.com, read 2026-12-26)
- PingOne cloud services documentation (Introduction to PingOne, docs.pingidentity.com, read 2026-12-26)
- Ping Identity pricing (pingidentity.com, read 2026-12-26)
- Ping Identity End of Life Policy (pingidentity.com, read 2026-12-26)

## Related pages

- [Platforms index](/platforms/README.md)
- [Identity security reference](/IDENTITY_SECURITY_REFERENCE.md)
- [Incident response reference](/INCIDENT_RESPONSE_REFERENCE.md)
- [Okta](/platforms/okta.md)
- [Entra ID](/platforms/entra-id.md)
- [SailPoint](/platforms/sailpoint.md)
