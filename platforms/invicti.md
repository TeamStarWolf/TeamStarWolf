# Invicti

Invicti is a dynamic and interactive application security testing platform. It scans running web applications and APIs for exploitable vulnerabilities and confirms many of them automatically. Invicti is the platform that brought together the Netsparker and Acunetix product lines. Invicti's AWS Marketplace listing describes the vendor as having combined the Netsparker and Acunetix lines into one application security platform (Invicti, AWS Marketplace, read 25 December 2026). Invicti's comparison page lists Invicti (formerly Netsparker) and Acunetix as two products from Invicti Security (Acunetix vs. Invicti (formerly Netsparker), invicti.com, read 25 December 2026).

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Application security engineers who run, tune or assess Invicti

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 16 min (3,591 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Invicti for dynamic application security testing, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md), [Secure Coding Reference](/SECURE_CODING_REFERENCE.md), [Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Snyk](/platforms/snyk.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-25, corrected the credential-theft citation CWE-798 to CWE-522, named the Invicti Platform, and added the four pricing packages, Acunetix and Invicti Enterprise figures, seven-dimension AWS Marketplace prices, and sourced scanning, retest and integration detail ([#573](https://github.com/TeamStarWolf/TeamStarWolf/pull/573))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Invicti tests applications from the outside, the way an attacker reaches them, rather than reading source. This dynamic approach finds issues that appear only when the application is running, such as injection flaws reachable through a live endpoint.

It fits the application security program alongside static tools. Static analysis reads code and infrastructure-as-code reads configuration, while Invicti exercises the deployed application. Together they cover different stages of the same risk.

The platform combines dynamic application security testing with an interactive mode that uses a sensor inside the application. The dynamic engine crawls and attacks from outside. The interactive sensor observes the application during the scan to improve accuracy and coverage. In Invicti Enterprise on-premises the interactive sensor is Invicti Shark, and the Invicti IAST Bridge relays the sensor's data to the scanner agent (Configure Invicti IAST Bridge, Invicti Enterprise and Standard, 30 October 2025). The Java, .NET, and Node.js sensors use that bridge, but the PHP sensor does not (Configure Invicti IAST Bridge, Invicti Enterprise and Standard, 30 October 2025). The comparison page lists IAST agents for Invicti and Acunetix for PHP, .NET, Java, and Node.js (Acunetix vs. Invicti (formerly Netsparker), invicti.com, read 25 December 2026). The Differences between Invicti Enterprise and Invicti Platform table lists IAST in Invicti Enterprise and in Invicti Platform on-demand and on-premises (Differences between Invicti Enterprise and Invicti Platform, Invicti Platform, 18 December 2026).

Licence tier decides which engines, how many targets, and which governance features are in force. Confirm the active tier before you assume interactive testing, a given integration, or a reporting feature is available.

On Invicti Platform the licence counts targets by fully qualified domain name, and deleting a target does not free its FQDN at once (Invicti Platform Licensing, Invicti Platform, 21 August 2025). That page says retired FQDNs are released only at subscription renewal, on the licence anniversary. Under a proof-of-concept licence the FQDN quota is a hard limit, and exceeding it returns a blocking "Max FQDNs reached" error (Invicti Platform Licensing, Invicti Platform, 21 August 2025).

License management describes a 20 percent buffer on top of the licensed count, not applied to proof-of-concept accounts, so a ten-target licence shows twelve slots (License management, Invicti Platform, 3 February 2026). It states that a target still in Pending can be deleted and its slot made available again (License management, Invicti Platform, 3 February 2026). A target deleted after a scan has started instead enters a WaitingToExpire state, its FQDN reserved for 12 months from the licence anniversary before the slot is freed (License management, Invicti Platform, 3 February 2026). On-premises overview names advanced and compliance reports as depending on the licence package (On-premises overview, Invicti Platform, 15 December 2026). The on-demand and on-premises comparison marks SCIM provisioning as depending on the licence (Invicti Platform on-demand and on-premises comparison, Invicti Platform, 15 December 2026).

On the pricing page Invicti lists no per-package figure except the Agentic Pentest offer; it presents four packages: Agentic Pentest, Web + API, AppSec Core, and AppSec Flex (Pricing and Packages, invicti.com, read 25 December 2026). The FAQ describes Web + API for securing running applications and APIs, and AppSec Core for extending that across code, runtime and the software supply chain (Pricing and Packages, invicti.com, read 25 December 2026). It describes AppSec Flex as building on AppSec Core with enterprise capabilities and deployment flexibility, and Agentic Pentest as agentic pentesting aimed at a single application and its APIs (Pricing and Packages, invicti.com, read 25 December 2026).

The only figure shown is on the Agentic Pentest card: $5,000 a year for 4,000 credits, marked as an offer ending December 31 (Pricing and Packages, invicti.com, read 25 December 2026). The pricing FAQ ties on-premises, Bring Any Cloud, and air-gapped deployment to AppSec Flex, while the Web + API card shows on-premises as coming soon (Pricing and Packages, invicti.com, read 25 December 2026). The pricing page lists Custom Roles under AppSec Flex (Pricing and Packages, invicti.com, read 25 December 2026).

Invicti's AWS Marketplace listing, sold by Invicti Security, prices a 12-month contract across seven dimensions, each with a cost for the term (Invicti, AWS Marketplace, read 25 December 2026). Acunetix Online Premium covers 5 FQDN targets at $7,000, and the Acunetix MSSP License, a managed-security-service-provider licence, is $15,960 (Invicti, AWS Marketplace, read 25 December 2026). The listing abbreviates Enterprise to Ent: Invicti Ent On Demand and Invicti Ent On Premise each cover 50 FQDN targets at $37,000 (Invicti, AWS Marketplace, read 25 December 2026).

Premium Support is $150,000, and Prem SPT & Guided Suc, Premium Support with Guided Success, is $300,000 (Invicti, AWS Marketplace, read 25 December 2026). Invicti ASPM, a licence for 150 users and targets, is $60,000 (Invicti, AWS Marketplace, read 25 December 2026). The listing also offers 24- and 36-month terms (Invicti, AWS Marketplace, read 25 December 2026).

## Architecture and how it works

Invicti is offered as a cloud service or as an on-premises deployment, with scan agents that reach the targets under test. The agents run near the applications so internal systems can be scanned without exposing them externally.

The dynamic engine starts by crawling the application to map its pages, forms, parameters, and endpoints. It then sends crafted requests designed to trigger vulnerable behavior. The engine covers web applications and APIs, including those described by a machine-readable definition. On Invicti Platform the engine scans REST, SOAP, and GraphQL APIs from OpenAPI and Swagger, RAML, WADL, WSDL, Postman, and GraphQL specifications (Technical reference, Invicti Platform, 15 December 2026). Invicti Enterprise and Standard import API definition files from a file or a URL (Import links and API definitions, Invicti Enterprise and Standard, 29 October 2025).

Proof-based scanning is the distinctive part of the engine. When the scanner finds a candidate vulnerability, it attempts a safe confirmation step that demonstrates the issue is real. A finding that is confirmed this way is marked as proven, which cuts the false positives a team must triage. In Invicti Enterprise and Standard the scanner exploits an identified vulnerability in a read-only and safe way in order to confirm it (What is Invicti?, Invicti Enterprise and Standard, 29 September 2025). It prefixes a finding it cannot automatically confirm with "[Possible]" and a Certainty value (What is Invicti?, Invicti Enterprise and Standard, 29 September 2025). The Proofs Node page lists the classes it extracts proof for, including SQL injection, command injection, remote and local file inclusion, XML external entity injection, and server-side template injection (Proofs Node, Invicti Enterprise and Standard, 27 November 2025). On Invicti Platform a Verified badge marks vulnerabilities detected with 100 percent confidence (Invicti OOB and Verified Badge, Invicti Platform, 9 September 2026).

Interactive testing adds a sensor deployed with the application. The sensor reports what happens inside the application as the dynamic engine attacks it. This inside view helps confirm findings and reach code paths that a purely external scan might miss.

Authenticated scanning lets Invicti test the parts of an application that sit behind a login. The scanner is given credentials and a defined scope so it can exercise authenticated functionality while staying inside the area the team intends to test. On Invicti Platform, authentication credentials are stored once as named secrets whose values are write-only and cannot be retrieved, with access set per secret (Secrets, Invicti Platform, 7 September 2026). In Invicti Enterprise, credentials are saved in each scan profile, whereas Invicti Platform stores a credential once as a secret and reuses it across targets (Differences between Invicti Enterprise and Invicti Platform, Invicti Platform, 18 December 2026).

## Key capabilities

- Dynamic scanning of web applications for common and complex vulnerability classes.
- API scanning driven by machine-readable API definitions.
- Proof-based scanning that confirms exploitability to cut false positives.
- Interactive testing with a sensor inside the running application.
- Authenticated scanning that reaches functionality behind a login.
- Continuous-integration gating that can act on scan results in a pipeline.
- Retest and verification to confirm a reported issue is fixed.
- Web application firewall rule export where the integration supports it.
- Role-based access control over scans, targets, and reports.

Proof-based scanning changes how a team spends triage time. A confirmed finding needs no manual reproduction, so analysts can focus review on the findings that the engine could not prove on its own.

Retest and verification close the loop after remediation. When a developer reports a fix, Invicti reruns the relevant checks against the target to confirm the issue is gone rather than relying on the claim alone. On Invicti Platform, selecting Retest triggers a targeted scan with a custom profile (Retest vulnerabilities, Invicti Platform, 13 November 2026). A vulnerability no longer found is marked Fixed, a Fixed (Unconfirmed) one found again is listed as Rediscovered, and one that was Open remains Open (Retest vulnerabilities, Invicti Platform, 13 November 2026). A user runs a retest one vulnerability at a time from the scan results, all at once with Scan again then Retest found vulnerabilities, or in bulk from the Vulnerabilities page (Retest vulnerabilities, Invicti Platform, 13 November 2026). Separately, setting the Scanning option Automatically rescan vulnerabilities when marked as Fixed (Unconfirmed) to Yes makes Invicti rescan those findings automatically (Retest vulnerabilities, Invicti Platform, 13 November 2026). Retesting all vulnerabilities a scan found, through the Retest found vulnerabilities option, needs Full Access to Vulnerabilities in the user's role and access to the scanned target (Retest vulnerabilities, Invicti Platform, 13 November 2026).

## Deployment and operations

Invicti can run as a cloud service or be deployed on-premises. Both models use scan agents to reach the applications under test. The choice depends on where the targets live and what network access policy allows.

On Invicti Platform, on-demand is hosted and operated by Invicti on Amazon Web Services (Invicti Platform on-demand and on-premises comparison, Invicti Platform, 15 December 2026). Invicti sets the region (United States, Europe, or Canada) at purchase, and data is stored and processed there (Invicti Platform on-demand and on-premises comparison, Invicti Platform, 15 December 2026). On-premises is hosted by the customer on Kubernetes, installed with a Helm chart or the Windows installer (Invicti Platform on-demand and on-premises comparison, Invicti Platform, 15 December 2026).

On-demand scans run from cloud agents on Invicti-hosted infrastructure or from internal agents inside the network; on-premises, scans run on the scan engines in the customer's cluster and on internal agents (On-premises overview, Invicti Platform, 15 December 2026). Internal agents can run as an autoscaling agent on Kubernetes (Invicti Platform on-demand and on-premises comparison, Invicti Platform, 15 December 2026). Introduction to internal site scanning says enhanced crawl coverage, AI-aided login, and AI recovery for failed login-sequence-recorder (LSR) playback are not available for DAST scans on an internal agent (Introduction to internal site scanning, Invicti Platform, 7 December 2026).

On-premises overview lists PCI ASV scanning, AI-aided DAST, agentic pentests, and cloud agents as not available on-premises (On-premises overview, Invicti Platform, 15 December 2026). The on-demand and on-premises comparison adds the vulnerability-management and application-security-posture group as on-demand only, and says air-gapped installations are available for eligible customers (Invicti Platform on-demand and on-premises comparison, Invicti Platform, 15 December 2026). Invicti Enterprise also has an on-premises edition, documented in the Invicti Enterprise and Standard set (Configure Invicti IAST Bridge, Invicti Enterprise and Standard, 30 October 2025).

Setting up a scan means defining the target, its scope, and any authentication the scanner needs to log in. Scope control keeps the scanner on the intended application and away from systems that are out of bounds. Scheduling and concurrency are tuned so scans do not overload a target.

Operations work includes maintaining authenticated-scan configurations as applications change, reviewing results, and routing confirmed findings into the team's tracking process. Credentials used for authenticated scans need periodic review because they grant the scanner real access.

Because dynamic scans send active requests, coordinate with application owners so a scan against a sensitive or production-like environment is expected. Run against staging or test environments where the program requires it.

## Integrations and data flow

Invicti connects to issue trackers, continuous-integration and delivery systems, and web application firewalls. These integrations move findings out of the scanner and into the places where teams act on them. On Invicti Platform the issue-tracker integrations are Azure Boards, GitHub Issues, GitLab Issues, Jira, ServiceNow Incident Management, and webhooks (Differences between Invicti Enterprise and Invicti Platform, Invicti Platform, 18 December 2026). It also integrates ServiceNow Vulnerability Response, Slack, Microsoft Teams, and the Azure Key Vault, CyberArk Vault, and HashiCorp Vault secret managers (Differences between Invicti Enterprise and Invicti Platform, Invicti Platform, 18 December 2026). That page says Invicti Platform supports a smaller set of issue-tracker and project-management integrations than Invicti Enterprise, and adds that it has integrations Invicti Enterprise does not (Differences between Invicti Enterprise and Invicti Platform, Invicti Platform, 18 December 2026).

Issue-tracker integration turns a confirmed finding into a work item in the team's backlog, with the detail a developer needs to reproduce and fix it. Pipeline integration lets a scan run as part of delivery and gate a release on its result. On Invicti Platform, CI-driven DAST runs the Invicti Scan CLI Docker image in the pipeline and can break the pipeline and fail builds on findings (Continuous integration overview, Invicti Platform, 20 October 2026). It works with any Docker-capable CI system, including Azure Pipelines, GitLab CI/CD, Jenkins, and CircleCI (Continuous integration overview, Invicti Platform, 20 October 2026).

Where supported, Invicti can export rules for a web application firewall. This gives a team a temporary mitigation for a confirmed issue while a code fix is developed, shortening the window of exposure. On Invicti Platform the WAF export turns a scan result into a rule file the team imports into the firewall (WAF export introduction, Invicti Platform, 17 November 2025). That page covers F5 BIG-IP ASM, Imperva SecureSphere, Fortinet FortiWeb, and Citrix Web App Firewall (WAF export introduction, Invicti Platform, 17 November 2025).

Invicti Enterprise and Standard export WAF rules to a file or create them through a WAF's REST API (Web application firewall support in Invicti, Invicti Enterprise and Standard, 25 November 2025). For Invicti Enterprise the page lists F5 BIG-IP ASM and ModSecurity (Web application firewall support in Invicti, Invicti Enterprise and Standard, 25 November 2025). For Invicti Standard it lists Amazon Web Services, FortiWeb, Imperva SecureSphere, Cloudflare, F5 BIG-IP, and ModSecurity (Web application firewall support in Invicti, Invicti Enterprise and Standard, 25 November 2025). The features page describes automated WAF rules that activate a firewall when findings meet set criteria, such as high-risk and proof-confirmed, without saying which Invicti product (WAF Integrations, invicti.com, read 25 December 2026).

Data flows from the scanned application to the platform, which stores findings, scan history, and reports. Confirmed findings then flow outward to trackers and pipelines. Keep that flow scoped to the applications and environments the program intends to test. On Invicti Platform on-demand, data is stored and processed in the region Invicti sets at purchase on Amazon Web Services; on-premises, it stays entirely within the customer's infrastructure (Invicti Platform on-demand and on-premises comparison, Invicti Platform, 15 December 2026). Scan logs are available automatically on-premises but must be turned on by contacting Invicti Support on-demand, and are retained for 60 days after the scan finishes (Invicti Platform on-demand and on-premises comparison, Invicti Platform, 15 December 2026).

## Adversary perspective

Because Invicti is an active scanner that holds real login credentials for the applications it tests, adversaries treat it as both something to misdirect and a credential store worth stealing from. The steps to lock the deployment down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Stealing authenticated-scan credentials (ATT&CK T1078, Valid Accounts): the scanner stores working logins for target applications, so a leaked credential gives an attacker direct application access ([CWE-522: Insufficiently Protected Credentials](https://cwe.mitre.org/data/definitions/522.html)). CWE-522 covers a product that stores or transmits credentials by a method open to interception or retrieval; it names the weakness such an attack relies on and is not a finding that Invicti stores credentials insecurely.
- Blending with scans: dynamic scans send active attack traffic, so an attacker who times activity to a scan window can hide real exploitation among expected scanner noise.
- Suppressing or re-scoping findings (ATT&CK T1685, Disable or Modify Tools): console access lets an attacker narrow scope, mute confirmed findings, or stop scans so an exploitable endpoint is never reported.
- Abusing the scan engine: the ability to launch active scans against chosen targets is itself an attack primitive if it is granted too widely.

### Residual risk and own exposure

A dynamic scanner only tests the scope and endpoints it is pointed at, so unmapped routes, business-logic flaws, and out-of-scope systems stay unseen, and a proven finding is a point-in-time result. The agents and platform hold target credentials and findings, so they are high value and belong in the patch and monitoring scope like any other software. On Invicti Platform, whether the platform holds the credential itself or only a reference depends on whether a secret manager is configured (Secret managers overview, Invicti Platform, 11 December 2026).

### Why it matters

A tester goes for the stored application credentials and the console rather than re-finding what the scanner already proved. A defender monitors credential use, scope and target changes, and who can launch scans as signals in their own right. On Invicti Platform the Audit log records sign-ins, changes to targets and scans, and permission changes (Audit log, Invicti Platform, 25 May 2026). The Audit log page says the Owner, Security Manager, Security Analyst, or a custom role with Audit log permission can read it (Audit log, Invicti Platform, 25 May 2026). The Default roles table instead marks Read audit logs for the Owner and Administrator roles only (Default roles, Invicti Platform, 4 November 2026). The two pages do not agree on the Administrator, Security Manager, and Security Analyst roles. Default roles adds that the Audit logs permission appears only when the feature is enabled for the organization, such as through a licence add-on (Default roles, Invicti Platform, 4 November 2026). See [the web application pentesting reference](/WEB_APPLICATION_PENTESTING.md) for the application attack surface and [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md) for keeping the control itself in scope.

## Hardening and secure use

Handle scan credentials carefully. Authenticated scans require real login details for the target application, and those stored credentials grant access. Embedding them in a script or a shared configuration file risks exposure, a case of use of hard-coded credentials (CWE-798). Store them in the platform's credential store or a secrets manager and rotate them. On Invicti Platform the supported secret managers are HashiCorp Vault, Azure Key Vault, and CyberArk Vault, and only a reference to the secret is stored, not its value (Secret managers overview, Invicti Platform, 11 December 2026). Their authentication methods are token or TLS certificate for HashiCorp, Microsoft Entra ID client credentials for Azure, a client certificate for CyberArk EPV, and client credentials for CyberArk Privilege Cloud (Secret managers overview, Invicti Platform, 11 December 2026).

Control authenticated-scan scope deliberately. A scan given broad credentials and a loose scope can reach functionality or data the team did not mean to test. Define the scope so the scanner stays within the intended application and does not act against out-of-bounds systems.

Use role-based access so that starting scans, viewing results, and changing configuration are limited to the right people. A dynamic scanner is an active tool, and the ability to launch scans against targets should be granted only to those who need it. On Invicti Platform there are five default roles, Owner, Administrator, Security Manager, Security Analyst, and Viewer, with a sixth, Pentester, available when the feature is enabled (Default roles, Invicti Platform, 4 November 2026). Owners can also create custom roles, including by cloning a default role (Create and manage roles, Invicti Platform, 18 November 2026).

Protect the scanner's own deployment. The agents and the platform hold target credentials and findings, so treat them as sensitive infrastructure with restricted access and current patching.

## Where it fits in the program

Invicti is the dynamic testing layer of the application security program. It validates that a deployed application resists the attacks that static and composition tools can only predict from code. A proven finding is direct evidence of exploitable risk.

Its confirmed findings feed vulnerability management as high-confidence items that need remediation and tracking. Its web application firewall export gives the program a mitigation path while a fix is built. Its retest feature provides the verification step that closes a finding.

Invicti does not read source or dependency trees, so it complements rather than replaces static analysis and software composition analysis. The program uses both to cover code and running behavior.

## Resources

- Invicti Documentation
- Invicti Help Center
- Invicti Support documentation
- Invicti Platform documentation set (docs.invicti.com/ip), read 25 December 2026
- Invicti Enterprise and Standard documentation set (docs.invicti.com/ie-is), read 25 December 2026
- Invicti pricing and packages (invicti.com/pricing), read 25 December 2026
- Invicti, AWS Marketplace listing sold by Invicti Security (prodview-cene4t3k5k5wm), read 25 December 2026

## Related pages

- [Platforms index](/platforms/README.md)
- [Scanner platforms reference](/SCANNER_PLATFORMS_REFERENCE.md)
- [Secure coding reference](/SECURE_CODING_REFERENCE.md)
- [Vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Snyk](/platforms/snyk.md)
- [HackerOne](/platforms/hackerone.md)
