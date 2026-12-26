# Microsoft Entra ID

Microsoft Entra ID is a cloud identity and access management service. It was formerly named Azure Active Directory. It authenticates users and services, issues tokens, and applies access policy for cloud and on-premises applications.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Identity and access engineers who run, tune or assess Microsoft Entra ID

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 5 min (1,158 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Microsoft Entra ID for identity, sign-in and access, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md), [Cisco Duo](/platforms/cisco-duo.md), [CyberArk](/platforms/cyberark.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-25, named the licence each feature needs (Conditional Access on Entra ID P1, risk-based policies on Entra ID Protection, Privileged Identity Management on P2 or Entra ID Governance) and updated product names including Identity Protection to Entra ID Protection ([#564](https://github.com/TeamStarWolf/TeamStarWolf/pull/564))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Entra ID is the identity provider for Microsoft 365 and for applications that federate to it. It holds user accounts, groups, service principals, and application registrations. It sits in front of resources and decides who signs in, under what conditions, and with which roles.

For an identity and security team, Entra ID is the control point for authentication and authorization. Sign-in policy, multi-factor requirements, and privileged role assignment are all expressed here. Its sign-in and audit logs are a primary source for identity monitoring.

A licence tier decides which features are in force. On Microsoft's Entra licensing page (read December 2026) Conditional Access requires Microsoft Entra ID P1, while the free tier gets security defaults instead, the preconfigured settings Microsoft makes available to all customers. Risk-based Conditional Access, which varies access by sign-in or user risk, requires Microsoft Entra ID Protection. Microsoft Entra ID Protection's own overview puts the risk policies and the full risk reports at P2; Free and P1 tenants get only limited risky-user and risky-sign-in reports, and P1 a limited risk-detections report. Privileged Identity Management needs either Microsoft Entra ID P2 or Microsoft Entra ID Governance licences. Confirm the tier before assuming a control is available.

## Architecture and how it works

Entra ID is a multi-tenant directory. Each tenant is an isolated instance with its own users, groups, and application objects. Applications trust the tenant as an identity provider and redirect users to it for sign-in.

Authentication uses industry protocols. Web and mobile applications use OpenID Connect and OAuth 2.0. Older enterprise applications use SAML. After a user authenticates, Entra ID issues signed tokens that the application validates.

Policy is evaluated at sign-in. Conditional Access reads signals such as user, group, device state, location, and risk level. It then grants, blocks, or requires an extra control such as multi-factor authentication. Directory synchronization can import accounts from on-premises Active Directory.

## Key capabilities

- Single sign-on so a user authenticates once and reaches many applications without re-entering credentials.
- Conditional Access, which evaluates sign-in signals and enforces grant, block, or step-up decisions.
- Multi-factor authentication through authenticator app, passkeys, FIDO2 security keys, and other factors.
- Privileged Identity Management for just-in-time activation of privileged roles with approval and time limits.
- Entra ID Protection risk policies that act on risky users and risky sign-ins.
- Access reviews that ask owners to confirm whether members still need their access.
- Controls to block legacy authentication protocols that cannot carry a second factor.

## Deployment and operations

Entra ID is delivered as a service, so there is no server to install. Operational work is configuration, policy design, and monitoring. Directory synchronization is set up when on-premises accounts must appear in the tenant.

Policy should move through rings. A new Conditional Access policy starts in report-only mode, is measured against sign-in logs, and is then enforced once the effect is understood. Exclusions are documented and reviewed.

Operations teams watch sign-in logs, audit logs, and Entra ID Protection detections. They forward these logs to a monitoring platform for correlation. Emergency-access accounts are tested on a schedule so they work when normal sign-in paths fail.

## Integrations and data flow

Applications integrate through SAML and OpenID Connect, either from the application gallery or through custom registration. Each application trusts the tenant and relies on it for authentication and claims.

Device compliance state flows in from Microsoft Intune. Conditional Access can then require a compliant or Microsoft Entra hybrid joined device before granting access. This ties the identity decision to device posture.

Sign-in and audit logs flow out to monitoring and SIEM platforms. See `/platforms/splunk.md` and `/platforms/servicenow-vr.md` for downstream consumers of identity events. Group membership and role assignment can be driven by an external governance system.

## Adversary perspective

Entra ID is the authentication and authorization boundary for cloud resources, so adversaries treat it as the prize and work to bypass its controls; the tenant, its admin roles, and its application trust are themselves an attack surface. The steps to lock it down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Phishing and MFA fatigue (ATT&CK T1621, T1556): adversary-in-the-middle phishing and repeated push prompts defeat push and one-time codes. Passkeys and FIDO2 resist them.
- Token and session theft (T1539, T1550): a stolen session cookie or primary refresh token lets an attacker replay an authenticated session and skip MFA.
- Token forging and trust abuse (T1606.002): a stolen token-signing key or a federated-trust change enables golden-SAML-style impersonation, and added credentials on a service principal grant standing access ([CWE-287](https://cwe.mitre.org/data/definitions/287.html)).
- Consent and application abuse (T1098, T1528): illicit consent grants and over-scoped app registrations give an attacker persistent API access that no interactive sign-in reveals.

### Residual risk and own exposure

The identity provider is the keys to the kingdom, so a forged token or a compromised Global Administrator reaches every federated resource. Conditional Access only blocks what its rules cover, and a report-only policy blocks nothing; directory-sync and hybrid-identity components widen the attack surface and belong in scope.

### Why it matters

A tester checks for legacy-authentication paths, risky consent grants, and standing privileged roles; a defender monitors sign-in and audit logs for new service-principal credentials, trust changes, and risky sign-ins. See [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md) and [the red team reference](/RED_TEAM_REFERENCE.md).

## Hardening and secure use

Enforce Conditional Access rather than leaving policies in report-only mode indefinitely. A report-only policy records intent but blocks nothing.

Require phishing-resistant multi-factor authentication where the application and user population support it. Passkeys and FIDO2 security keys resist the real-time phishing that defeats push and one-time codes.

Use Privileged Identity Management instead of standing privilege. Roles should be eligible and activated just in time, with approval and expiry, so an account is not permanently privileged.

Maintain emergency-access accounts that are excluded from policies which could lock everyone out. Store their credentials securely, monitor their use, and test them regularly.

Govern application registration and consent. Over-broad application roles and unreviewed consent grants are a form of missing authorization, which maps to CWE-862 Missing Authorization. Restrict who can register applications and who can consent to permissions on behalf of others.

## Where it fits in the program

Entra ID is the authentication and authorization boundary for cloud resources. Identity hygiene here, least privilege, strong factors, and no standing admin, reduces the blast radius of a compromised credential.

Its logs feed detection and vulnerability management. A sign-in from an impossible location or a sudden role elevation is an input to incident response. Access reviews support the recurring attestation that governance frameworks expect.

## Resources

- Microsoft Entra documentation
- Microsoft Entra Conditional Access documentation
- Microsoft Entra Privileged Identity Management documentation
- Microsoft Entra ID Protection documentation

## Related pages

- [Security platforms](/platforms/README.md)
- [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Incident Response Reference Library](/INCIDENT_RESPONSE_REFERENCE.md)
- [Cisco Duo](/platforms/cisco-duo.md)
- [CyberArk](/platforms/cyberark.md)
- [SailPoint](/platforms/sailpoint.md)
