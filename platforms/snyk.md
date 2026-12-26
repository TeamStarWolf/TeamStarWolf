# Snyk

Snyk is a developer-first application security platform. It scans code, open-source dependencies, container images, and infrastructure-as-code definitions, and it surfaces findings inside the tools developers already use. The aim is to find and fix issues early in the software lifecycle rather than after release.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Developers and application security engineers who run, tune or assess Snyk

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 12 min (2,738 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Snyk for application security testing in the developer workflow, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md), [Secure Coding Reference](/SECURE_CODING_REFERENCE.md), [Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Invicti](/platforms/invicti.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-25, added Snyk's plans and prices (Free $0, Team from $25 per contributing developer a month, Enterprise credits), per-product data-handling detail, reachability release status, the Broker, service-account and role names, and the Secrets and API and Web products ([#568](https://github.com/TeamStarWolf/TeamStarWolf/pull/568))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Snyk sits in the application security and software supply-chain part of a security program. It targets the build and development stages, where fixing a flaw is cheaper than fixing it in production. Instead of waiting for a late-stage scan, Snyk runs checks in editors, source-control pull requests, and continuous-integration pipelines.

The platform groups its testing into several products. Snyk Open Source performs software composition analysis on third-party dependencies. Snyk Code performs static analysis on first-party source. Snyk Container inspects container images and their base layers. Snyk Infrastructure as Code checks declarative infrastructure definitions for misconfiguration. Snyk Secrets detects hard-coded secrets, and Snyk API & Web is a dynamic application security testing (DAST) product for running web applications and APIs (Snyk Secrets and Snyk API & Web docs, read December 2026). The Snyk Essentials page lists Snyk Essentials, for application asset discovery and security-coverage management, as included in the Snyk Enterprise plan (Snyk Essentials docs, read December 2026).

Licence tier decides which products and which governance controls are in force. Entitlements such as reachability analysis, policy management, and reporting depth vary by plan. Confirm the active tier before you assume a capability is available to a given team.

Snyk's pricing page lists a Free plan at $0 a month and a Team plan shown as starting at $25 a month. The Snyk Team sign-up page gives the unit: starting at $25 per contributing developer a month, a minimum of 5 and up to 10 contributing developers, or $1,375 a year (Snyk Team sign-up page, read December 2026). Enterprise is the Snyk Platform Subscription, bought as pre-purchased credits spent against a published rate card, with pricing from Snyk Sales (Snyk plans page, read December 2026).

On the plans page the Free card lists access to SCA, SAST, IaC and Container. The Free-versus-Team comparison has rows for Projects, Snyk Code, Open Source, IaC and Container, while Snyk Secrets and API and Web appear on the Enterprise Platform Rate Card. That comparison caps the Free plan at 5 projects and 100 Snyk Code tests a month and the Team plan at 100 projects and 1,000 tests, with Open Source, IaC and Container scanning on both. The plans-page FAQ puts the Free plan's test limits at 200 Open Source, 100 Snyk Code, 300 IaC and 100 Container tests (Snyk plans page, read December 2026).

Snyk's docs describe policy management, platform reporting, service accounts, custom user roles and the Snyk Broker as Enterprise-plan features, each on its own documentation page (read December 2026). Which plan or tier includes reachability analysis is not stated on any Snyk page read (unverified as of December 2026).

## Architecture and how it works

Snyk is delivered as a hosted service with local components that run close to the code. Developers interact with it through integrated development environment plugins, a command-line interface, source-control integrations, and a web application for policy and reporting.

For Snyk Open Source, the platform reads a project's manifest and lockfile to build a dependency tree. It compares that tree against a vulnerability database maintained by Snyk. Direct and transitive dependencies are both considered, so a flaw introduced several layers deep is still reported.

Snyk Code applies static analysis to first-party source without needing a full build. It identifies patterns associated with common weakness classes, such as injection and insecure data handling. Results are presented with the file and line involved.

Snyk Container reads image layers and the packages inside them. It maps known vulnerabilities to those packages and ties findings back to the base image. Snyk Infrastructure as Code parses templates and configuration to flag insecure settings before they are applied.

Reachability analysis, where the tier supports it, narrows open-source findings to those whose vulnerable function the application actually calls. This helps teams prioritize dependencies that pose real exposure over ones that are not reached on any path the analysis found. Snyk's reachability page (read December 2026) lists it as generally available for Java, JavaScript, TypeScript and Python, and in Early Access for C#. The same page lists it as generally available through source-control integrations and brokered connections, and in Early Access through the Snyk CLI and CI/CD integrations. Snyk notes a limit: a code element not marked reachable may still be accessible under conditions the analysis did not consider, so treat an unreached label as a prioritization signal, not proof the code cannot be reached. No Snyk page read states which plan or tier includes reachability analysis (unverified as of December 2026; Snyk reachability and plans pages). The data page adds that the opt-in add-ons, among them Reachable Vulnerabilities, are subject to contract terms that might restrict enabling them (Snyk data docs, read December 2026).

## Key capabilities

- Software composition analysis across direct and transitive open-source dependencies.
- Static analysis of first-party code for common weakness classes.
- Container image scanning that ties findings to base layers.
- Infrastructure-as-code checks for insecure declarative configuration.
- Pull-request checks that comment on the change under review.
- Continuous-integration gates that can fail a build on policy breach.
- Automated fix pull requests that propose a dependency upgrade.
- Base-image upgrade advice that suggests a lower-risk image.
- Reachability analysis to prioritize dependencies the code calls.
- Licence policy to flag open-source licences that violate program rules.

Fix pull requests and base-image advice reduce the manual work of remediation. Rather than only reporting a problem, Snyk proposes a specific version bump or image change that a developer can review and merge.

Licence policy is separate from vulnerability findings. Open-source components carry licence obligations, and Snyk can flag licences that conflict with an organization's stated policy so legal and engineering teams see them early. Snyk's licence-policies page describes licence policies as set by Group administrators, with a default policy created automatically (read December 2026). Three Snyk pages describe its plan availability differently. The Snyk License Compliance Management page marks the feature as available only with Enterprise plans and lists being part of a Snyk paid plan as a prerequisite. The Team sign-up page lists open-source licence compliance among Team features. The dependencies-and-licenses page says Free users see dependencies per project, Team users also see licence information in that view, and the cross-project licence report is not available on the Free and Team plans (all three pages read December 2026).

## Deployment and operations

Snyk runs as a cloud service, so there is no scanner infrastructure for a team to host for the core platform. Onboarding a project means connecting a source-control organization, a registry, or a pipeline and letting Snyk import the relevant targets. To reach source control or registries on a private network, Snyk offers the Snyk Broker. The customer installs the Broker client in its own infrastructure, while the Broker Server runs on Snyk's SaaS backend, so SCM tokens stay within the network perimeter. Snyk documents the Broker as an Enterprise-plan component (Snyk Broker docs, read December 2026).

Day-to-day operation centers on the pull-request and pipeline integrations. Developers see findings where they already work, and security teams set the policies that decide what blocks a merge or a build. The web application holds reporting, project inventory, and policy configuration.

Operations work includes keeping integrations authorized, reviewing which projects are imported, and tuning gate severity so pipelines fail on the issues that matter without blocking on noise. Ignore handling is part of this: a finding can be suppressed with a reason and, where configured, an expiry.

Account structure matters at scale. Organizations and groups control who sees which projects and who can change policy. Keep that structure aligned with how engineering teams are organized so ownership of findings is clear.

## Integrations and data flow

Snyk connects to source control, continuous-integration and delivery systems, container registries, and ticketing tools. A typical flow starts in source control, where a pull request triggers a check and Snyk posts results back to the change.

In a pipeline, the command-line interface or a plugin runs a test and returns a pass or fail result against policy. Container findings flow from registry imports. Infrastructure-as-code findings flow from the repositories or pipelines that hold the templates.

Ticketing integration lets a finding become a tracked work item in the team's issue tracker. This keeps remediation visible in the same backlog as other engineering work rather than in a separate security queue.

Data flows from the scanned assets to the hosted platform for analysis and back to the developer surfaces. What the platform accesses and stores depends on the product. Snyk's data-handling page gives the full lists, and the main items follow. For Snyk Open Source, Snyk accesses manifest, lock and configuration files. In the standard product it accesses source code in only two cases. With Workspaces for SCM integrations enabled, it ingests a short-lived, shallow clone of a Git reference. With the unmanaged CLI option, it converts source files to file signatures (hashes) and stores the signatures and file names. Separately, three opt-in add-ons access repository contents beyond the standard product. The Reachable Vulnerabilities add-on builds a call graph, deletes the code when analysis completes, and keeps only the call graph and function names. The Go Modules full source code analysis and improved .NET scanning add-ons also store the repository contents until their analysis completes.

For Snyk Code, Snyk accesses the repository code for a one-time analysis and caches the source code for the cloud provider's storage-minimum period, after which only the issue location, issue ID and explanations are kept and the code is removed.

For Snyk Container, Snyk accesses and stores image metadata, package versions and the image ID. For container registry integrations it also stores a short-term copy of the image unless a Broker is used, and removes that copy after analysis. For Snyk Infrastructure as Code, source-control tests store the IaC files for the duration of the analysis and then delete them, retaining parsed resource configurations. IaC CLI tests run locally, and resource configurations are included when results are shared with the platform. Snyk IaC+ (Snyk Cloud) scans AWS and Google Cloud provider APIs and retains the resource-configuration state it finds to provide context, without storing secrets or sensitive values. For Snyk API & Web, Snyk accesses and stores the website and API credentials a scan needs, target configurations, and a sample of crawler and scanner requests and responses, among other items. Responses can contain customer data when production systems are scanned, so Snyk strongly recommends staging and testing sites instead (How Snyk handles your data, read December 2026).

Because that data leaves the local environment, scope the integration to the repositories and registries that the program intends to cover. For Snyk API & Web and IaC+, extend that discipline to the web and API targets and the cloud accounts a scan reaches.

## Adversary perspective

Because Snyk holds tokens that read source across an organization and a map of every unpatched dependency, adversaries treat it as both a reconnaissance prize and a possible supply-chain foothold. The steps to lock the deployment down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Stealing API tokens or service accounts (ATT&CK T1078, Valid Accounts): a token that can import projects and read source gives broad read of the codebase, and a committed token is a common exposure ([CWE-798](https://cwe.mitre.org/data/definitions/798.html)).
- Reading the findings: the finding set lists which dependencies and code paths are known-vulnerable before a fix ships, which is target selection for the window between disclosure and deploy.
- Abusing the ignore workflow (ATT&CK T1685, Disable or Modify Tools): with policy access an attacker suppresses findings with a plausible reason, or loosens a continuous-integration gate so a vulnerable build passes.
- Integration abuse: write access to source-control integrations is a path to introduce or approve a malicious change, a software supply-chain concern.

### Residual risk and own exposure

Snyk reports on source and build artifacts, so a merged fix can still leave a vulnerable version running until the artifact is rebuilt and redeployed, and reachability analysis is not on every tier. That tier statement is unverified as of December 2026: no Snyk page read states a plan or tier for reachability analysis. The hosted platform and its source-reading tokens are high value, so the integration belongs in the patch and monitoring scope like any other software.

### Why it matters

A tester targets the tokens and the source-control integrations rather than the code the scanner already reports on. A defender monitors token use, ignore and gate changes, and fix-pull-request activity as signals in their own right. See [the supply chain security reference](/SUPPLY_CHAIN_SECURITY_REFERENCE.md) for the supply-chain attack surface and [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md) for keeping the control itself in scope.

## Hardening and secure use

Treat Snyk's service accounts and API tokens as sensitive credentials. A token that can import projects and read source should be scoped to only what an integration needs. Snyk documents a service account as a special type of system user whose creation generates the only API token associated with it. Snyk documents service accounts as an Enterprise-plan feature, while Free and Team plans use personal tokens tied to a user (Snyk service accounts and user-role-management docs, read December 2026). Hard-coding a token in a pipeline file or committing it to a repository risks exposure, a case of use of hard-coded credentials (CWE-798). Store tokens in a secrets manager and rotate them.

Govern the ignore and expiry workflow. An ignored finding is an accepted risk, so require a reason and, where the tier allows, an expiry date so suppressions are revisited rather than left open forever. That tier condition on an expiry is unverified as of December 2026: no Snyk page read states a plan condition on an ignore expiry. In Snyk's web UI the ignore dialog asks how or why to ignore an issue and for how long, and an ignore lasts until its period expires or the vulnerability becomes fixable. A command-line ignore created without an expiry is written with 30 days, while a policy-file or API ignore left without an expiry is permanent. Under an Organization's ignore settings, Snyk can limit ignoring to Group and Org Admin users and require a reason for each ignore, though Snyk warns that enabling Consistent Ignores disregards that admin-only configuration (Snyk Ignore issues docs, read December 2026). Periodically review the list of active ignores.

Verify that a fix reached the deployed artifact, not only the default branch. A merged fix pull request closes the finding in source control, but the vulnerable version can still be running until the build is rebuilt and redeployed. Confirm remediation against what is actually shipped.

Use role-based access so that changing policy, managing ignores, and administering integrations are limited to the right people. Snyk's pre-defined roles page lists Organization Admin and Collaborator, the Group Admin, Viewer and Member roles, and five Tenant roles (Admin, Viewer, Viewer with Evo access, Member and Member with Evo access). Defining custom roles is an Enterprise-plan feature (Snyk pre-defined roles and user-role-management docs, read December 2026). Align Snyk organizations with engineering ownership so each team sees and acts on its own findings.

## Where it fits in the program

Snyk is the shift-left layer of the application security program. It catches dependency, code, container, and infrastructure issues during development, before they reach the environments that runtime scanners and the vulnerability-management process watch.

Its findings feed the broader vulnerability-management workflow. Open-source and container results describe software risk that belongs in the same prioritization and tracking process as findings from other scanners. Its code results reinforce secure-coding practice by showing developers concrete weaknesses in their own changes.

The code, open-source, container and infrastructure products this page describes do not replace dynamic testing of running applications or network-level scanning. Snyk offers dynamic application security testing through Snyk API & Web, which the plans page lists as a capability drawn from Enterprise Platform Subscription credits (Snyk plans page, read December 2026). These products complement that testing by addressing the source and build stages, where the earliest and cheapest fixes live.

## Resources

- Snyk Documentation
- Snyk User Docs
- Snyk CLI reference
- Snyk Open Source documentation
- Snyk Code documentation
- Snyk Container documentation
- Snyk Infrastructure as Code documentation

## Related pages

- [Platforms index](/platforms/README.md)
- [Scanner platforms reference](/SCANNER_PLATFORMS_REFERENCE.md)
- [Secure coding reference](/SECURE_CODING_REFERENCE.md)
- [Vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Invicti](/platforms/invicti.md)
- [HackerOne](/platforms/hackerone.md)
- [Wiz](/platforms/wiz.md)

<!-- hub-links:start (written by scripts/build_hub_links.py from data/hub/tag_counts.json; do not edit) -->

On the Intelligence Hub: [Snyk entries](https://teamstarwolf.github.io/intelligence-hub/#/explore?vendor=snyk)

<!-- hub-links:end -->
