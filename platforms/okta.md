# Okta

Okta is a cloud identity provider for workforce and customer identity. It federates
access to applications, directories, and APIs so that one account and one set of
policies control sign-in across many services.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Identity and access engineers who run, tune or assess Okta

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 13 min (2,890 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Okta for identity, sign-in and access, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Identity Security Reference](/IDENTITY_SECURITY_REFERENCE.md), [Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md), [Microsoft Entra ID](/platforms/entra-id.md), [Cisco Duo](/platforms/cisco-duo.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-25, ATT&CK T1556 to T1557 and CWE-287 to CWE-1462 corrected, the 2023 Okta support-system incident and its 29 November scope update added, and current Workforce, Customer Identity, Auth0 and AWS pricing added ([#576](https://github.com/TeamStarWolf/TeamStarWolf/pull/576), ATT&CK v20.2)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Okta sits between people and the applications they use. Instead of each application
holding its own password store, the application trusts Okta to authenticate the user
and assert who they are. This makes Okta the control point for access decisions
across a tenant.

Two product lines exist. Workforce Identity covers employees, contractors, and
partners. Customer Identity (built on the Auth0 platform) covers the people who use
an organization's own applications. Both share the same idea of a central identity
provider, but the policies and user populations differ. As of 25 December 2026
Okta's site presents two platforms, Okta and Auth0, and lists two customer-identity
offerings, Auth0 and Okta Customer Identity (Okta Customer Identity, okta.com).
Okta's pricing page prices Okta Customer Identity (Plans and Pricing, okta.com), and
Auth0 publishes its own prices (Pricing, auth0.com). Okta describes Okta Customer
Identity as built on the same platform as Okta Workforce Identity, so "built on the
Auth0 platform" describes the Auth0 offering, not Okta Customer Identity (Okta Customer
Identity, okta.com). Okta's November 2023 incident update paired Auth0 with the name
Customer Identity Cloud, written as Auth0/CIC (October Customer Support Security
Incident - Update and Recommended Actions, Okta Security, 29 November 2023).

Because so much access routes through it, the identity provider is a high-value
target. Compromise of an administrator account or a weak factor can expose every
connected application at once. For that reason, phishing-resistant factors and strong
admin protection are not optional extras. They are the baseline.

## Architecture and how it works

Okta runs as a multi-tenant cloud service. Each customer has a tenant, reached at a
tenant-specific domain, that holds users, groups, applications, and policies. Okta's
documentation calls this container an org and gives it an org URL, the tenant
subdomain on an Okta domain, which can be aliased to a custom domain (Okta
organizations, Okta Developer). Okta's trust page describes its architecture as
highly multi-tenant (Okta Trust, trust.okta.com).

The core building blocks are:

- Universal Directory, the user and group store, with custom attributes and profile
  sourcing from upstream directories.
- Single sign-on, which federates applications through SAML and OpenID Connect so a
  user signs in once and reaches many applications.
- Adaptive multi-factor authentication, which chooses the required factors based on
  signals such as device, network, and risk.
- Lifecycle management, which creates, updates, and deactivates accounts in
  downstream applications as people join, move, and leave.
- API access management, which issues OAuth 2.0 tokens so services can call APIs on a
  user's behalf under scoped grants.

For federation, Okta acts as the identity provider and the application acts as the
service provider or relying party. When a user reaches an application, the
application redirects to Okta, Okta authenticates the user and evaluates policy, then
returns a signed SAML assertion or an OpenID Connect token. The application validates
the signature and reads the claims to establish the session.

Okta can also act as a broker, trusting an upstream identity provider for the actual
authentication while still applying its own policy and routing. Inbound federation
and directory integrations let Okta source users from an existing directory rather
than owning every account directly.

## Key capabilities

- Single sign-on across SAML and OpenID Connect applications, plus password-vaulting
  connectors for applications that do not support those protocols. Okta's name for
  this is Secure Web Authentication (SWA), which stores each app's credentials and
  posts them to the app's sign-in page over SSL (SWA app integrations, Okta Help).
- Universal Directory as a flexible profile store with attribute mapping and
  transformation between sources and targets.
- Adaptive multi-factor authentication with factors that include FIDO2 and WebAuthn
  security keys, platform authenticators, Okta Verify push, one-time codes, and
  others. Phishing-resistant factors bind the login to the real domain. Okta names
  Passkey (FIDO2 WebAuthn), Smart Card and Okta FastPass as phishing-resistant
  (Phishing-resistant authentication, Okta Help). FastPass counts only when it uses
  local device loopback, and falls back to a non-phishing-resistant method if
  loopback is blocked, unless the policy requires phishing resistance
  (Phishing-resistant authentication, Okta Help). The Multifactor authentication page
  groups authenticators into possession, knowledge and biometric factor types
  (Multifactor authentication, Okta Help).
- Lifecycle management and provisioning through SCIM and application connectors, so
  joiner, mover, and leaver events flow automatically.
- API access management, issuing and validating OAuth 2.0 access tokens with scopes
  and custom authorization servers. Every org has a built-in org authorization
  server, and a custom authorization server needs the API Access Management product,
  which the docs call an optional add-on in production (Authorization servers, Okta
  Developer).
- Policy engine for sign-on, password, and authenticator rules, evaluated per
  application and per group.
- Reporting and a system log that records authentication, administration, and policy
  events for review and export. System Log events are retained for 90 days (System
  Log filters and search, Okta Help), and the System Log query guide covers reading
  them through the API (System Log query, Okta Developer).

## Deployment and operations

Okta is delivered as a service, so there is no server software to patch for the core
platform. Operational work centers on configuration, integration agents, and policy.

Common operational components:

- Directory integration agents that run on-premises to sync with an existing
  directory and to delegate authentication to it. Okta's names for these are the Okta
  AD agent (Active Directory integration, Okta Help) and the Okta LDAP Agent (Get
  started with LDAP integration, Okta Help). Okta issues and manages the API tokens
  these agents use (Manage Okta API tokens, Okta Help).
- Provisioning connectors to downstream applications, configured per application.
- Administrator roles, which should be scoped so that each admin holds only the rights
  their job needs.

Day-to-day work includes onboarding applications, writing and testing policies,
reviewing the system log, and rotating API tokens and signing keys. Policy changes
should be tested against a pilot group before they reach the whole tenant, because a
mistaken rule can lock users out or weaken a control for everyone.

Tenant configuration is itself sensitive. Changes to authentication policy, admin
roles, or trusted identity providers should go through change control and be logged.

Okta publishes Workforce Identity pricing in suites. As of 25 December 2026 the
pricing page lists Starter at $6, Core Essentials at $14, and Essentials at $17 per
user per month, with Professional and Enterprise shown as inquire for pricing (Plans
and Pricing, okta.com). Suites are billed annually, and the page states a $1,500
annual contract minimum for Okta Workforce Identity (Plans and Pricing, okta.com).
The page's FAQ words the Starter and Essentials figures as the prices at which those
suites begin.

The page's Compare Plans table has five suite columns: Starter, Core Essentials,
Essentials, Professional and Enterprise (Plans and Pricing, okta.com). Single
Sign-On, Universal Directory and Integrations are marked included in all five.
Adaptive MFA and Lifecycle Management are add-ons in Starter and included from Core
Essentials up. Identity Governance is included from Essentials up, and Device Access
and Identity Threat Protection from Professional up. API Access Management, Secure
Partner Access and Access Gateway are included in Enterprise and are add-ons in the
other four. Workflows are listed as 5 flows in Starter and Core Essentials and 50 in
Essentials, and a footnote gives Professional and Enterprise unlimited active flows.

Okta prices Customer Identity apart from Workforce. Its pricing page states that Okta
Customer Identity starts with a required Enterprise base product at $3,000 per month,
billed annually, with add-ons priced by usage such as monthly active users (Plans and
Pricing, okta.com). The page's Customer Identity block also lists a B2C Suite and a
B2B Suite, each shown as inquire for pricing. The page's Customer Identity FAQ
describes the Okta Integrator Free Plan as a non-production environment for up to 10
active users, and a card on the same page words the limit as up to 10 monthly active
users. The FAQ says the plan does not expire but that orgs deactivate after 180 days
of inactivity unless an app is submitted to the Okta Integration Network. It gives
the free plan a default rate limit of 100 authentications per minute and paid plans
600, which the DynamicScale add-on can raise (Plans and Pricing, okta.com).

Auth0, the other customer-identity platform, shows a free plan at $0 for up to 25,000
monthly active users (Pricing, auth0.com, read 25 December 2026). With the B2C use
case and monthly billing selected, the page shows Essentials at $35 and Professional
at $240 per month for up to 500 monthly active users, and Enterprise as contact for
pricing (Pricing, auth0.com).

Okta, Inc also sells editions on AWS Marketplace. As of 25 December 2026 its Okta
Platform listing prices a 100-user Starter tier at $7,200 for twelve months and a
1,000-user Essentials tier at $204,000 (Okta Platform: Workforce Identity, Governance
& Privileged Access, AWS Marketplace). Each tier is also offered for twenty-four and
thirty-six months, and the listing offers custom pricing by private offer. A separate
listing is $72 per user per year with a 20-user minimum order, and its description
sends Professional, Enterprise and volume pricing to a private offer
(Okta Workforce - Starter, AWS Marketplace). Okta, Inc also lists the Auth0 Platform
there at $40,250 for twelve months for 10,000 monthly active users and 5 enterprise
connections (Auth0 Platform: Customer Identity & Authentication for Developers, AWS
Marketplace). It also
sells a custom professional-services package (Okta Custom Professional Services
Package 1, AWS Marketplace) and a Starter suite bundled with professional services
(Okta Platform - Starter Workforce Suite + Professional Services, AWS Marketplace).

## Integrations and data flow

The main integration patterns are federation, provisioning, and logging.

- Federation. Applications trust Okta through SAML or OpenID Connect. The data that
  flows is the signed assertion or token containing the user's identifier and claims.
- Provisioning. Okta pushes account create, update, and deactivate operations to
  downstream applications, usually over SCIM. Attributes map from Universal Directory
  to each target schema.
- Directory sourcing. Okta reads users and groups from an upstream directory and can
  delegate authentication back to it.
- Logging. The system log can stream to a SIEM so that identity events sit alongside
  endpoint and network telemetry for correlation and alerting. The Log streaming
  page names Amazon EventBridge and Splunk Cloud as supported targets (Log streaming,
  Okta Help).

Keep the data in these flows minimal. Send only the attributes an application needs,
and avoid placing sensitive personal data in claims that downstream systems do not
require.

## Adversary perspective

Okta is the identity control plane, so adversaries treat it both as the prize and as something to bypass, and its admin console and federation trust are themselves an attack surface. The steps to lock it down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Phishing and MFA fatigue (ATT&CK T1621, T1557): real-time phishing proxies relay a login, and repeated push prompts wear a user into approving. Phishing-resistant factors such as FIDO2 are the counter. T1557, Adversary-in-the-Middle, covers an attacker positioning between two or more networked devices, and its page includes intercepting user credentials, access tokens and session cookies from that position (T1557, attack.mitre.org).
- Session and token theft (T1539, T1550): stealing a live session cookie or OAuth token lets an attacker replay an authenticated session without touching MFA at all.
- Federation and token forging (T1606.002): a stolen signing key or an added trusted identity provider lets an attacker mint or accept assertions in golden-SAML style and impersonate any user ([CWE-287](https://cwe.mitre.org/data/definitions/287.html)).
- Admin and help-desk abuse (T1098): social-engineering a factor reset, or hijacking an admin session, turns the identity provider into a foothold ([CWE-269](https://cwe.mitre.org/data/definitions/269.html)).

### Residual risk and own exposure

The identity provider is the keys to the kingdom, so its own compromise is catastrophic: one forged assertion or stolen admin session can reach every connected application. Identity platforms have themselves been targeted through support systems and session theft, so the tenant configuration, admin accounts, and integration agents belong in the patch and monitoring scope. Okta has reported such an incident itself: on 20 October 2023 it said a stolen credential reached its support case management system, separate from production (Tracking Unauthorized Access to Okta's Support System, Okta Security, 20 October 2023). Its root-cause report said the actor reached files of 134 customers, under 1% of its customers (Unauthorized Access to Okta's Support Case Management System: Root Cause and Remediation, Okta Security, 3 November 2023). Some were HAR files holding session tokens, which the actor used to hijack the Okta sessions of five customers. A later update said the actor had also downloaded a report of the names and email addresses of all users of Okta's customer support system (October Customer Support Security Incident - Update and Recommended Actions, Okta Security, 29 November 2023).

### Why it matters

Treating the identity provider as trusted by default is the mistake. A tester probes factor downgrade, stale OAuth grants, and recoverable admin paths; a defender watches the system log for factor changes, new trusted providers, and impossible-travel sign-ins. See [the identity security reference](/IDENTITY_SECURITY_REFERENCE.md) and [the red team reference](/RED_TEAM_REFERENCE.md).

## Hardening and secure use

- Separate administrator roles. Grant scoped admin roles rather than super admin, and
  keep the number of super admins small. Over-broad roles are a case of missing or
  weak authorization (CWE-862). The Org-wide settings table on Okta's Standard
  administrator roles and permissions page sets permissions against 14 admin-role
  columns, among them Super Admin, Org Admin, Help Desk Admin and Read-only Admin
  (Standard administrator roles and permissions,
  Okta Help). Super admin is the only role that can manage other admins (Learn about
  administrators, Okta Help).
- Require phishing-resistant MFA. FIDO2 and WebAuthn factors bind the login to the
  real domain and resist credential phishing and push fatigue. Weak or bypassable
  authentication paths map to improper authentication (CWE-287).
- Scope API tokens tightly. Issue tokens with the least privilege required, set
  expiry, and rotate them. Treat tokens as secrets and store them in a vault, never in
  source or configuration files. Hardcoded credentials map to CWE-798. A token
  carries the permissions of the user who created it and changes with them, and is
  valid for 30 days, renewing on each use (Manage Okta API tokens, Okta Help). A
  token is revoked after 30 days of inactivity, its calls can be limited to set
  network zones, and its rate limit defaults to 50 percent of each API limit (Manage
  Okta API tokens, Okta Help). The same page advises generating tokens with a service
  account that will not be deactivated and whose super admin permissions will not
  change. A service app can instead use scoped OAuth 2.0 access tokens with assigned
  admin roles and defined scopes (Implement OAuth for Okta with a service app, Okta
  Developer).
- Apply session and device policy. Set session lifetimes, require re-authentication
  for sensitive actions, and gate access on device posture where available. Loose
  session handling widens the window for a stolen session (CWE-1462). CWE-1462,
  Improper Session Management, covers not setting up or handling user sessions safely
  across their lifetime (CWE-1462, cwe.mitre.org). Its child CWE-1463, Insufficient
  Session Timeout Value, is the narrower entry for a timeout set too long or not set
  at all (CWE-1463, cwe.mitre.org). Okta's HealthInsight page gives the default
  session lifetime as two hours and has admins set it in a rule of the Okta sign-on
  policy (Enforce a limited session lifetime for all policies, Okta Help). The global
  session policy page lists a maximum Okta global session idle time among the
  conditions of its default rule (Edit a global session policy, Okta Help).
- Protect the admin console with its own strong authentication policy, network
  restrictions where feasible, and alerting on admin-role changes. The Admin Console
  has its own app sign-in policy, and super admins can require MFA for every admin who
  reaches it (MFA for the Admin Console, Okta Help). A separate protected-actions
  setting re-prompts admins for critical tasks, and the page lists the full set
  (Protected actions in the Admin Console, Okta Help). Those include assigning the
  super admin role, creating or modifying an external IdP, and updating an app
  sign-in policy or the global session policy.
- Monitor the system log for factor enrollment changes, policy edits, and new trusted
  identity providers, and send those events to the SIEM.
- Review third-party application grants and remove ones no longer in use, since each
  OAuth grant is standing access.

## Where it fits in the program

Okta is the identity control plane. For an identity and security team it is where
authentication policy, MFA enforcement, and joiner-mover-leaver automation live. It
reduces local password stores and gives one place to enforce access rules.

For vulnerability management, the Okta configuration itself is in scope. Weak MFA
policy, over-privileged admins, and stale application grants are findings even when no
software CVE is involved. For incident response, the system log is a primary source
for reconstructing how an identity was used and which applications were reached.

Okta pairs with privileged access management for high-risk accounts and with endpoint
and SIEM tooling for the signals that feed adaptive policy and investigation.

## Resources

- Okta Help Center
- Okta Developer documentation
- Okta Integration Network catalog
- Okta trust and security documentation
- Okta Plans and Pricing (okta.com, read 25 December 2026)
- Okta Security articles (sec.okta.com/articles, read 25 December 2026)

## Related pages

- [Platforms index](/platforms/README.md)
- [Identity security reference](/IDENTITY_SECURITY_REFERENCE.md)
- [Incident response reference](/INCIDENT_RESPONSE_REFERENCE.md)
- [Entra ID](/platforms/entra-id.md)
- [Cisco Duo](/platforms/cisco-duo.md)
- [Ping Identity](/platforms/ping-identity.md)
