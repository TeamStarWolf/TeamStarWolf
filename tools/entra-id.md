# Microsoft Entra ID

*Microsoft · Cloud identity & access management (IDaaS) / identity governance / Zero Trust identity control plane*

Microsoft Entra ID is Microsoft's cloud identity and access management service and the identity control plane for Microsoft 365, Azure, and tens of thousands of integrated SaaS and on-prem apps. It solves the problem of authenticating and authorizing human, workload, and device identities while enforcing adaptive, risk-aware access policy at sign-in. It is the former Azure Active Directory (renamed Microsoft Entra ID: announced 11 July 2023, rolled out across Microsoft experiences from 15 August 2023) and sits at the center of the broader Microsoft Entra product family. For vulnerability mitigation it is a front-line compensating control: Conditional Access and risk-based policy can block or step up access to an exposed app or identity faster than any patch can ship.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Vulnerability management leads, and the identity and access engineers who run Microsoft Entra ID

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 13 min (2,969 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are working out what Microsoft Entra ID can do in the first days of a critical CVE, you need its telemetry to show a mitigation is holding, or you need its official documentation and repositories

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Vulnerability-mitigation role](#vulnerability-mitigation-role), [Validation & telemetry](#validation-amp-telemetry), [Documentation & repositories](#documentation-amp-repositories)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Identity & Access Management Reference](/IDENTITY_ACCESS_MANAGEMENT_REFERENCE.md), [Identity Security Reference](/IDENTITY_SECURITY_REFERENCE.md), [Zero Trust Reference](/ZERO_TRUST_REFERENCE.md), [Active Directory Security Reference](/ACTIVE_DIRECTORY_SECURITY_REFERENCE.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-16, added exact per-user list prices for P1, P2, Governance and the Entra Suite, corrected the Azure AD rename dates and the Entra Suite GA to 11 July 2024, revised tier feature splits, and updated the Global Secure Access client version ([#550](https://github.com/TeamStarWolf/TeamStarWolf/pull/550))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## Capabilities & architecture

**Core capabilities**
- Single sign-on (SSO) and federation (SAML, OIDC, WS-Fed, OAuth 2.0) to M365, Azure, and ~many thousands of pre-integrated SaaS apps via the app gallery
- Multi-factor authentication (MFA): Authenticator app (push, passwordless, number matching), FIDO2/passkeys, Windows Hello for Business, certificate-based auth, OATH tokens; phishing-resistant MFA enforcement
- Conditional Access (P1): policy engine evaluating user/group, app, device compliance, location/named networks, client app, and (with P2) sign-in/user risk to grant, block, require MFA, require compliant device, or limit session
- Entra ID Protection (P2): machine-learning risk detection (leaked credentials, password spray, anonymous IP, impossible travel, malware-linked IP, token anomalies) with risk-based Conditional Access and automated remediation
- Privileged Identity Management (PIM, P2): just-in-time, time-bound role activation for Entra and Azure RBAC roles and PIM for Groups, with approval workflows, justification, MFA-on-activation, and access reviews
- Self-service password reset (SSPR) and password protection (banned-password lists, on-prem password protection)
- Entra ID Governance: entitlement management (access packages), access reviews, lifecycle workflows (joiner/mover/leaver), separation-of-duties
- Device identity: Entra join / hybrid join / registration, device-based Conditional Access in concert with Intune compliance
- Application management: app registrations, enterprise apps, SSO config, Application Proxy for on-prem web apps, App governance
- Workload identities: service principals and managed identities, Conditional Access for workload identities, workload identity risk detections
- External identities: B2B collaboration, B2C / External ID (CIAM), cross-tenant access settings
- Global Secure Access (SSE): Entra Internet Access (secure web gateway) and Entra Private Access (ZTNA) delivering identity-centric network access
- Verified ID: decentralized/verifiable credentials

**Architecture & deployment.** Delivered as a multi-tenant global SaaS identity provider; no customer-run servers for the core directory. Hybrid identity is bridged from on-prem Active Directory via Entra Connect Sync (or Cloud Sync), with options for password hash sync, pass-through authentication, or AD FS federation. Authentication is cloud-terminated at Microsoft's global network; apps redirect users to Entra for token issuance (OIDC/SAML). Conditional Access evaluates signals inline at token issuance. Device signal flows from Intune/Entra-registered devices; on-prem app publishing uses the lightweight Application Proxy connector (outbound-only). Global Secure Access adds a client agent plus cloud edge for SWG/ZTNA. Logs flow to the Entra admin center and can stream to Log Analytics, Event Hub, or a SIEM.

**Editions & licensing.** Per-user subscription. Free tier (basic directory, SSO, security defaults) included with Azure/M365 subscriptions. On Microsoft's Entra pricing page (read December 2026) P1 lists at USD 7, P2 at USD 10, Entra ID Governance at USD 7, and the Entra Suite at USD 12, each per user per month billed annually. Entra ID P1 (adds Conditional Access, dynamic groups, SSPR with on-prem writeback, Application Proxy, Entra Connect Health) is sold standalone or with Microsoft 365 E3, E5, or E7 and Business Premium. Entra ID P2 (adds Identity Protection risk-based Conditional Access and PIM) is sold standalone or with Microsoft 365 E5 or E7.

Access reviews and entitlement management split by tier in the Entra licensing feature table: P2 carries the sets previously generally available in P2 (access-package assignment, self-service requests, groups and apps in access packages, multi-stage approvals, separation of duties, and access reviews scoped to active and inactive users). Entra ID Governance, a separate per-user add-on for P1 and P2 customers, adds Lifecycle Workflows and the fuller sets (catalog access reviews, ML-assisted certifications, auto-assignment policies, custom extensions, and Verified ID / ID Protection integration). The Entra Suite (GA 11 July 2024) bundles ID Protection, ID Governance, Verified ID, Internet Access, and Private Access on a required P1 foundation; it is sold standalone and is also included in Microsoft 365 E7. Global Secure Access components and Verified ID are also licensed separately: the Entra pricing page's add-on tab lists Global Secure Access at USD 10 per user per month billed annually and Verified ID as pay-as-you-go. Common pattern: P1 for all users, P2 scoped to admins/privileged and high-risk users.

**Key integrations.** Microsoft Sentinel and any SIEM (Splunk, QRadar, Chronicle) via diagnostic log streaming to Event Hub / Log Analytics; Microsoft Intune (device compliance signal for Conditional Access) and Microsoft Defender XDR / Defender for Cloud Apps (risk signal, session control); ServiceNow and other ITSM/ticketing for access requests, access package fulfillment, and lifecycle workflows; Thousands of SaaS apps via SAML/OIDC app gallery (Salesforce, ServiceNow, AWS, GCP, Workday, SAP, etc.); Cross-cloud federation to AWS IAM Identity Center and Google Cloud via SAML/OIDC; On-prem AD via Entra Connect; SCIM provisioning to downstream apps; Partner MFA/identity tools and FIDO2 security keys; works alongside Cisco Duo as an external MFA or as a federated IdP in some topologies.

**Differentiators**
- Default identity plane for the entire Microsoft 365 / Azure estate: unmatched reach and native signal depth for organizations already on Microsoft
- Rich ML-driven risk engine (Identity Protection) trained on Microsoft's trillions of daily signals, feeding risk directly into Conditional Access
- Tight native loop between identity (Entra), device (Intune), and threat (Defender XDR) for a unified Zero Trust posture
- Continuous Access Evaluation for near-real-time token revocation rather than waiting for token expiry
- Breadth: AuthN/AuthZ, governance (IGA), PAM-lite (PIM), CIAM (External ID), and SSE (Global Secure Access) under one license family

**Limitations & considerations**
- Licensing complexity: key controls (risk-based CA, PIM, full access reviews) are gated behind P2/E5 or add-ons; easy to under-license and lose protections
- PIM is time-bound elevation, not full PAM: no credential vaulting, session recording/isolation, or secrets management; not a replacement for CyberArk for infrastructure/privileged-session control
- Strongest when the estate is Microsoft-centric; governing non-Microsoft and multi-cloud identities well often needs add-ons or third-party IGA
- Conditional Access policy sprawl is a real operational risk: misconfiguration can lock out admins or create gaps; requires disciplined change control, report-only mode, and break-glass accounts
- Identity Protection risk detections can lag or generate false positives; tuning and E5 licensing needed for full fidelity
- Global Secure Access (SSE) is comparatively young versus incumbent SSE/ZTNA vendors

## Vulnerability-mitigation role

Acts as an identity-layer compensating / virtual-patching control during the exposure window. When a critical CVE hits an internet-facing or SaaS app, Conditional Access can immediately require phishing-resistant MFA, require a compliant/managed device, restrict to named locations, block legacy authentication protocols, or block the app outright for all or high-risk users, cutting off the exploitation path for identity- and access-dependent vulnerabilities (credential theft, token replay, session hijack, auth bypass) without touching the vulnerable code. Identity Protection auto-remediates compromised credentials (force password reset, block sign-in) that attackers would use post-exploit. PIM shrinks the standing-privilege blast radius so that even if a workstation or app is compromised, few accounts hold exploitable persistent admin rights. Continuous access evaluation (CAE) revokes tokens near-real-time when risk changes. It does not patch the CVE but materially reduces exploitability and blast radius until the vendor patch lands.

**VM lifecycle:** Prioritize · Mitigate · Monitor/Detect · Validate

**Framework mapping:** NIST CSF 2.0: PR (Protect), PR.AA Identity Management, Authentication, and Access Control (primary); DE (Detect): DE.CM continuous monitoring via Identity Protection; RS (Respond): automated remediation; GV (Govern): access governance; CIS Controls v8: 5 (Account Management), 6 (Access Control Management: esp. 6.3/6.4 MFA, 6.5 unique admin), 4 (Secure Configuration), 8 (Audit Log Management), 12 (Network, via Global Secure Access); MITRE ATT&CK mitigations: M1032 Multi-factor Authentication, M1036 Account Use Policies, M1018 User Account Management, M1026 Privileged Account Management, M1047 Audit, M1017 User Training (adjacent)

**In a critical-CVE scenario.** Hour 0-24: identify affected app(s) in Entra enterprise apps; create (report-only then enforced) Conditional Access policies to require phishing-resistant MFA and a compliant device for the exposed app, and block legacy auth. For a high-severity identity-exploitable flaw, scope a block or session-limit policy to all users or to Identity Protection high-risk users. Raise PIM so no standing admin access is active; require approval+MFA on activation. Hour 24-72: review Entra sign-in and audit logs (and Sentinel) for anomalous sign-ins, token anomalies, and risky users tied to the CVE; force credential reset / sign-in block on compromised accounts via Identity Protection; tighten named-location and device filters. For a cloud workload, constrain the relevant workload identity / managed identity with Conditional Access for workload identities and rotate associated secrets. Validate via report-only insights and sign-in telemetry; keep policies until the patched version is deployed and confirmed.

## Adversary perspective

Entra ID is the identity control plane for the whole Microsoft estate, so adversaries treat it as the keys to the kingdom: a control to evade at sign-in and the most consequential system to compromise outright. The detection and validation guidance is in the "Validation & telemetry" section that follows.

### Evasion and bypass

- Phishing and MFA fatigue: adversary-in-the-middle kits and repeated push prompts defeat non-phishing-resistant MFA (ATT&CK T1621, Multi-Factor Authentication Request Generation; T1566, Phishing).
- Token and session theft: stealing refresh tokens or session cookies lets an attacker replay an already-authenticated session and skip Conditional Access (T1539, Steal Web Session Cookie).
- Federation and token forging: control of signing keys or a trusted federation enables golden-SAML-style token forgery, and legacy or basic authentication bypasses most grant controls.
- Consent phishing: a malicious OAuth app or over-privileged service principal grants durable access without a password.

### Residual risk

Conditional Access decides only what reaches it: report-only policies, un-collected non-interactive and service-principal sign-ins, and legacy-auth paths leave gaps. A directory this central is itself the highest-value target, so its admin roles, signing keys and app registrations belong in the patch and monitoring scope.

### Why it matters

A tester hunts for the non-phishing-resistant factor, the stealable token and the over-consented app; a defender enforces phishing-resistant MFA and watches token and consent events. See [the identity and access management reference](/IDENTITY_ACCESS_MANAGEMENT_REFERENCE.md) and [the red team reference](/RED_TEAM_REFERENCE.md).

## Validation & telemetry

**Log sources**
- Native: Entra admin center > Sign-in logs, Audit logs, and Identity Protection reports (Risky users / Risk detections / Risky sign-ins).
- Diagnostic Settings export to Microsoft Sentinel / Log Analytics tables: SigninLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs, AADManagedIdentitySignInLogs, AuditLogs, AADRiskyUsers, AADUserRiskEvents, AADRiskyServicePrincipals, AADProvisioningLogs. Each category must be ticked individually in the diagnostic setting.
- Microsoft Graph API: /auditLogs/signIns, /auditLogs/directoryAudits, /identityProtection/riskDetections, /identityProtection/riskyUsers, plus config endpoints /identity/conditionalAccess/policies and /policies/authenticationMethodsPolicy.
- Microsoft Defender XDR Advanced Hunting: AADSignInEventsBeta (Entra interactive sign-ins), AADSpnSignInEventsBeta, IdentityLogonEvents (Defender for Identity / cloud).
- SIEM collection: Splunk via the Microsoft Entra ID / Azure Monitor add-ons (Event Hub), Sentinel data connector (native).

**Telemetry format / transport.** JSON records exposed as Log Analytics/KQL columns (many are nested dynamic JSON). Emitted natively in the Entra admin center; exported via Diagnostic Settings to Microsoft Sentinel/Log Analytics, Event Hub (JSON), or Storage; and read via Microsoft Graph REST (JSON). Normalized downstream to Sentinel ASIM Authentication (imAuthentication/_Im_Authentication) and Splunk CIM (Authentication, Change data models).

**Control-presence check (present & configured?).** Confirm the control exists and is correctly configured via Microsoft Graph rather than any on-device key (Entra is a cloud IdP). Conditional Access: `GET https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies` (PowerShell: Get-MgIdentityConditionalAccessPolicy; perm Policy.Read.All) and assert state == 'enabled' (NOT 'enabledForReportingButNotEnforced' = report-only, NOT 'disabled'), that conditions match the intended users/apps, and grantControls.builtInControls contains 'mfa' or grantControls.authenticationStrength is set, or 'block'. MFA method config: GET /policies/authenticationMethodsPolicy and .../authenticationMethodConfigurations/{id} (e.g. fido2, microsoftAuthenticator) with state=='enabled'. User registration posture: GET /reports/authenticationMethods/userRegistrationDetails (Get-MgReportAuthenticationMethodUserRegistrationDetail) → isMfaRegistered / isMfaCapable. Catch config drift in AuditLogs OperationName 'Update Conditional Access policy' / 'Add conditional access policy'.

**Validation signals (actually working?)**
- SigninLogs.ConditionalAccessStatus with values success / failure / notApplied, combined with AuthenticationRequirement == 'multiFactorAuthentication' and AuthenticationDetails showing MFA was satisfied: proves a policy fired AND how it resolved.
- Per-policy result inside the ConditionalAccessPolicies (a.k.a. AppliedConditionalAccessPolicies) dynamic array: each object's result == 'success' | 'failure' | 'notApplied' | 'notEnabled' | 'reportOnlySuccess/Failure/NotApplied', with enforcedGrantControls (e.g. 'Mfa','Block'). result=='notApplied'/'notEnabled' means the policy did NOT act: distinguishes configured-but-idle from actually enforcing.
- ResultType codes that PROVE an enforcement action blocked or stepped up a sign-in (not just that a policy exists): 53003 (access blocked by Conditional Access), 50074 (strong auth required), 50076/50079 (MFA required / proof-up required), 530031 (blocked by a CA/security-defaults policy), 50158 (external security challenge not satisfied).
- Identity Protection: AADUserRiskEvents RiskEventType/RiskLevel/RiskState and risk-based CA outcomes; RiskState transition atRisk → remediated (user did MFA/password reset) proves the remediation control actually ran, not merely that risk was detected.

**Key events / fields / tables / APIs**
- Tables: SigninLogs, AADNonInteractiveUserSignInLogs, AuditLogs, AADRiskyUsers, AADUserRiskEvents.
- SigninLogs fields: ConditionalAccessStatus; ConditionalAccessPolicies / AppliedConditionalAccessPolicies (dynamic array of {id, displayName, result, enforcedGrantControls, enforcedSessionControls}); AuthenticationRequirement; AuthenticationDetails; MfaDetail; ResultType; ResultDescription; Status; RiskLevelDuringSignIn; RiskState; ClientAppUsed; IPAddress; UserPrincipalName; AppDisplayName.
- AuditLogs fields: OperationName (e.g. 'Update Conditional Access policy'), Category ('Policy'), ActivityDisplayName 'User registered security info' (listed in Microsoft's audit activities reference under 'Microsoft Entra (Azure MFA) multifactor authentication'; the exact LoggedByService string 'Azure MFA' is from a community-observed record, so verify in-tenant), InitiatedBy, TargetResources[].modifiedProperties (oldValue/newValue JSON).
- AADUserRiskEvents fields: RiskEventType, RiskLevel (low/medium/high/none), RiskState (atRisk/confirmedCompromised/remediated/dismissed), RiskDetail, Source, UserPrincipalName, CorrelationId.
- Graph endpoints for the same data: /auditLogs/signIns, /auditLogs/directoryAudits, /identityProtection/riskDetections, /identityProtection/riskyUsers, /identity/conditionalAccess/policies, /policies/authenticationMethodsPolicy, /reports/authenticationMethods/userRegistrationDetails.
- ResultType reference values: 0 success, 50074/50076/50079 MFA, 53003 blocked-by-CA, 530031 blocked, 50158 external challenge.

**Example queries**

*Validation: separate policies that actually enforced ('success'/'failure') from idle ones ('notApplied'/'notEnabled'/report-only) for a named MFA policy.* (KQL (Sentinel/Log Analytics))

```
SigninLogs
| where TimeGenerated > ago(7d)
| mv-expand policy = parse_json(ConditionalAccessPolicies)
| where tostring(policy.displayName) == "Require MFA for All Users"
| extend caResult = tostring(policy.result), grant = tostring(policy.enforcedGrantControls)
| summarize count() by caResult, grant, ConditionalAccessStatus
```

*Validation: prove the control actively blocked or forced MFA (hard enforcement evidence), not just that it was configured.* (KQL (Sentinel/Log Analytics))

```
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType in (53003, 50074, 50076, 50079, 530031)
| project TimeGenerated, UserPrincipalName, AppDisplayName, ResultType, ResultDescription, ConditionalAccessStatus, IPAddress
```

*Presence / drift: detect changes to the enforcing CA policy and who made them.* (KQL (Sentinel/Log Analytics))

```
AuditLogs
| where OperationName in ("Update Conditional Access policy","Add conditional access policy","Delete conditional access policy")
| project TimeGenerated, OperationName, InitiatedBy=tostring(InitiatedBy.user.userPrincipalName), TargetResources
```

**How it mitigates (mechanism).** Conditional Access is an inline policy decision point evaluated at token issuance: for every auth request it grants, requires an additional control (MFA, compliant/hybrid-joined device, authentication strength), or blocks, so credential-theft / phishing / legacy-auth vulnerabilities are mitigated by refusing or step-up-challenging the token. The observable proof is the per-policy result plus the ResultType on each sign-in event.

**Logging gotchas**
- Entra portal retains sign-in/audit logs ~30 days and Identity Protection risk data 30 days (P1) / 90 days (P2); only data exported via Diagnostic Settings persists longer. Enable retention before you need it.
- Report-only policies (state 'enabledForReportingButNotEnforced') log appliedConditionalAccessPolicies with result 'reportOnly*' and DO NOT block: presence of a policy object or an applied entry is NOT proof of enforcement.
- Non-interactive and service-principal sign-ins live in SEPARATE, high-volume tables (AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs) that must be enabled explicitly; token-theft/replay on service principals is missed if only SigninLogs is collected.
- Column naming drifts: AppliedConditionalAccessPolicies vs ConditionalAccessPolicies differs across ingestion paths: use column_ifexists(); and KQL '==' is case-sensitive, so match the documented casing 'Update Conditional Access policy' or use `=~`/`in~`.
- Legacy/basic auth (ClientAppUsed == 'Other clients') bypasses most grant controls unless a policy explicitly blocks legacy auth; those sign-ins can show MFA 'notApplied' while still succeeding.

## Documentation & repositories

_Official documentation & manuals_
- [Microsoft Entra ID documentation (Microsoft Learn)](https://learn.microsoft.com/en-us/entra/identity/)
- [Microsoft Entra documentation hub (all Entra products)](https://learn.microsoft.com/en-us/entra/)
- [What is Microsoft Entra ID? (overview)](https://learn.microsoft.com/en-us/entra/fundamentals/whatis)
- [Microsoft Entra admin center (console)](https://entra.microsoft.com/)

_API & developer docs_
- [Microsoft identity platform documentation](https://learn.microsoft.com/en-us/entra/identity-platform/)
- [Microsoft Graph API reference (overview)](https://learn.microsoft.com/en-us/graph/api/overview)
- [Microsoft Graph Azure AD / Entra resources overview](https://learn.microsoft.com/en-us/graph/api/resources/identity-network-access-overview?view=graph-rest-1.0)
- [Microsoft identity platform code samples (auth libraries)](https://learn.microsoft.com/en-us/entra/identity-platform/sample-v2-code)
- [Terraform azuread provider (HashiCorp Registry)](https://registry.terraform.io/providers/hashicorp/azuread/latest/docs)
- [HashiCorp tutorial: Manage Microsoft Entra ID users and groups](https://developer.hashicorp.com/terraform/tutorials/azure/entra-id)

_GitHub (official)_
- [AzureAD GitHub organization (MSAL + identity libraries)](https://github.com/AzureAD)
- [MSAL for JavaScript](https://github.com/AzureAD/microsoft-authentication-library-for-js)
- [MSAL for .NET](https://github.com/AzureAD/microsoft-authentication-library-for-dotnet)
- [MSAL for Python](https://github.com/AzureAD/microsoft-authentication-library-for-python)
- [microsoft-identity-web (.NET web app auth)](https://github.com/AzureAD/microsoft-identity-web)
- [Microsoft Graph SDKs organization](https://github.com/microsoftgraph)
- [Azure-Samples (identity/auth code samples)](https://github.com/Azure-Samples)

_Community / integration / detection repos_
- [Microsoft Sentinel detection content (Entra sign-in/audit analytics)](https://github.com/Azure/Azure-Sentinel)
- [SigmaHQ detection rules (Azure/Entra sign-in & audit logs)](https://github.com/SigmaHQ/sigma)
- [Azure AD Incident Response PowerShell Module](https://github.com/AzureAD/Azure-AD-Incident-Response-PowerShell-Module)
- [ROADtools (Entra/Azure AD recon & enumeration)](https://github.com/dirkjanm/ROADtools)
- [AADInternals (Entra/Azure AD admin & offensive toolkit)](https://github.com/Gerenios/AADInternals)
- [Atomic Red Team (T1098 cloud account manipulation / Azure AD)](https://github.com/redcanaryco/atomic-red-team)

_Learning & reference_
- [Microsoft Learn training (browse Entra products)](https://learn.microsoft.com/en-us/training/browse/?products=entra)
- [Microsoft Entra blog (Tech Community)](https://techcommunity.microsoft.com/t5/microsoft-entra-blog/bg-p/Identity)
- [Microsoft Entra admin center (hands-on console)](https://entra.microsoft.com/)

> Note: Microsoft renamed Azure Active Directory (Azure AD) to Microsoft Entra ID; service plan display names changed on October 1, 2023, and existing login URLs, APIs, PowerShell cmdlets and the Microsoft Authentication Libraries (MSAL) stay the same ([New name for Azure Active Directory](https://learn.microsoft.com/en-us/entra/fundamentals/new-name)). Old learn.microsoft.com/azure/active-directory paths redirect to learn.microsoft.com/entra. The MSAL repositories still live under the [AzureAD GitHub organization](https://github.com/AzureAD). The Terraform provider keeps the name azuread (hashicorp/azuread 3.10.0, published 2026-09-24); confirm the resource schema for your provider version on the registry page.

## Current state (2025-26)

Azure AD was renamed Microsoft Entra ID (announced 11 July 2023, rolled out from 15 August 2023); naming is stable in 2025-2026 with no new rebrand. The Entra Suite reached GA on 11 July 2024, bundling ID Protection, ID Governance, Verified ID, Internet Access, and Private Access over a P1 base. Global Secure Access (Entra Internet Access SWG + Entra Private Access ZTNA) continued maturing through 2025-2026; Microsoft's release notes list the current Windows client as v2.35.136 (released 16 November 2026) and say the client will begin receiving upgrades through Windows Update starting January 2027. Microsoft Purview's network data security extends DLP and classifiers to network and web traffic through Global Secure Access. Standalone P2 lists at USD 10 and the Entra Suite at USD 12 per user per month, billed annually (Microsoft Entra pricing page, read December 2026). Passkey/phishing-resistant MFA and passwordless remain the push direction.

## Related pages

- [Identity & Access Management (IAM) Reference](/IDENTITY_ACCESS_MANAGEMENT_REFERENCE.md)
- [Identity Security Reference](/IDENTITY_SECURITY_REFERENCE.md)
- [Zero Trust Reference](/ZERO_TRUST_REFERENCE.md)
- [Active Directory Security Reference](/ACTIVE_DIRECTORY_SECURITY_REFERENCE.md)
- [Cisco Duo](/tools/cisco-duo.md)
- [CyberArk](/tools/cyberark.md)
- [Vendor Tool Pages](/tools/README.md)
- [Security Tool Documentation & Repositories](/SECURITY_TOOL_DOCUMENTATION.md)

---
*Generic reference. Confirm product facts, event IDs, fields and URLs against current vendor sources. Descriptive, not an endorsement.*
