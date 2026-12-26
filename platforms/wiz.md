# Wiz

Wiz is an agentless cloud-native application protection platform (CNAPP). It connects to cloud environments through provider APIs and builds a model of resources, configurations, identities, and exposures. Its defining feature is the Security Graph, which relates these elements so that combinations of risk become visible. Licence tier and module entitlement decide which capabilities are in force; this page does not describe any specific organization's deployment. Google completed its acquisition of Wiz on 11 March 2026; Wiz joined Google Cloud and, in Google's words, maintains its brand.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Cloud security and platform engineers who run, tune or assess Wiz

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 7 min (1,631 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Wiz for cloud and workload security, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md), [Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Tenable](/platforms/tenable.md), [Qualys](/platforms/qualys.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-25, added the plans (Wiz Go, Wiz One, Custom Plan) and their contents, named the Wiz Sensor and the Wiz Admission Controller as a separately installed Helm-chart component, sourced agentless coverage of stopped and short-lived workloads, and corrected CWE-862 to CWE-250 ([#567](https://github.com/TeamStarWolf/TeamStarWolf/pull/567))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Wiz sits in the cloud security part of a program, covering posture, workloads, identities, data, and code. It gives security teams one view of risk across cloud accounts without installing agents on every workload. The scope spans infrastructure, containers, and the pipelines that build them.

A CNAPP combines several cloud security functions that were once separate tools. Wiz brings posture management, workload vulnerability scanning, entitlement analysis, data security, and secrets detection into one platform. The Security Graph is the shared layer that ties them together.

Wiz fits alongside ticketing and SIEM systems. It is the source of cloud risk findings, and those findings flow out to where remediation and correlation happen.

Wiz's pricing page gives no price and takes quote requests (read December 2026). It sets out three ways to buy the platform. Wiz Go is a bundle for smaller teams, sized for up to 300 workloads. Wiz One is one agreement that covers the whole platform. The à la carte option, which the page's plan comparison calls the Custom Plan, is licensed by line item.

In that comparison, agentless workload scanning, CIEM, and DSPM are included in every plan. Wiz Code, Wiz Defend, and the Wiz Runtime Sensor come with Wiz Go, up to set limits, and with Wiz One. In the Custom Plan each is an add-on with its own unit: developer seats, gigabytes of logs a month, and sensor units (read December 2026). Because licence tier and module entitlement set what is switched on, confirm the plan and the modules in a deployment before assuming a capability is present.

## Architecture and how it works

Wiz connects to cloud providers through their APIs using a connector with a scoped read role. It reads configuration, inventory, identities, and workload metadata. Because collection is API-based, no agent runs on the scanned workloads.

Agentless vulnerability scanning reads workload disk snapshots through the cloud provider rather than running code inside each instance. This finds operating system and package vulnerabilities without an install on the host. It covers running, stopped, and short-lived workloads. Wiz's Academy articles say agentless scanning reaches virtual machines even when they are stopped, and that Wiz's agentless architecture covers ephemeral resources such as containers and serverless (read December 2026). A separate Academy article on scan reports still advises watching for blind spots such as containers that live under five minutes; that is general guidance, not a statement about Wiz's own scanner.

Agentless collection does not run on the workload, so for real-time detection Wiz offers the Wiz Sensor, an optional lightweight eBPF-based sensor deployed on the host (Wiz Sensor, Wiz Defend and Wiz Academy pages, read December 2026).

The Security Graph stores resources and the relationships between them. Nodes represent assets, identities, and findings. Edges represent relationships such as network reachability, permission grants, and trust. Queries over the graph find paths and combinations rather than isolated facts.

Wiz Code extends the platform into the development pipeline. The Wiz Admission Controller is a separately installed component, deployed to a Kubernetes cluster from a Helm chart (Wiz's wiz-sec/charts repository, wiz-admission-controller chart at commit 20df5a25, read December 2026). It can evaluate workloads against policy before they are admitted to a cluster, and Wiz's container security page places it at the deploy stage, where it blocks resources and images that carry security risks (read December 2026). This moves some checks to deploy time rather than after the fact.

## Key capabilities

The Security Graph is the core. It lets analysts see how a low-severity finding on one resource combines with an exposed path and an over-permissioned identity into a real attack path. This is toxic-combination analysis: the risk is in the combination, not any single item.

Cloud security posture management (CSPM) checks cloud configuration against policies and benchmarks. It flags misconfigurations such as public storage, weak logging, or missing encryption. Findings tie back to the specific resource and account.

Cloud infrastructure entitlement management (CIEM) analyzes identities and permissions. It finds over-permissioned roles, unused privileges, and risky access paths. This narrows the blast radius if an identity is compromised.

Agentless vulnerability scanning produces vulnerability findings against workloads, keyed to the affected resource. Data security posture management (DSPM) locates sensitive data and flags where it is exposed. Secrets detection finds exposed keys and tokens in workloads and code.

Findings carry severity and context from the graph. A vulnerability on an internet-facing resource with access to sensitive data ranks above the same vulnerability on an isolated one. The context, not the base severity alone, drives priority.

## Deployment and operations

Deployment starts by connecting cloud accounts through the connector role. Onboarding a new account is an API connection rather than an agent rollout, so coverage can expand quickly. The connector's role scope sets what Wiz can read.

Because scanning is agentless, operations teams do not manage an agent fleet for core coverage. They manage connectors, policies, and the graph queries and rules that define risk. Wiz Code and the admission controller add pipeline and cluster integration points to maintain.

Teams tune policies and risk rules to their environment and review new findings as cloud resources change. Keeping connector roles scoped and current is an ongoing operational task.

## Integrations and data flow

Findings flow to downstream systems. Wiz integrates with ticketing systems so that risks open and update tickets where remediation is assigned and tracked. This routes findings to the owning teams.

SIEM integration sends cloud risk and finding data to log analytics platforms. Detection teams correlate cloud posture with alerts and telemetry. APIs and the graph query interface export data for reporting and custom workflows.

Wiz is the source of cloud risk truth, and ticketing and SIEM systems consume it. Consistent resource identity across the systems keeps the join reliable.

## Adversary perspective

Because an agentless CNAPP holds a broad read role across cloud accounts and a map of every exposure, adversaries treat Wiz as both something to blind and a target worth stealing from. The steps to lock the deployment down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Stealing the connector role or API token (ATT&CK T1078, Valid Accounts): the connector reads across accounts, so a stolen token or assumed role gives an attacker the same cross-account read the platform has ([CWE-269](https://cwe.mitre.org/data/definitions/269.html)).
- Blending with the platform: because collection is API-based and continuous, attacker API calls can be lost among the platform's own reads of the provider.
- Suppressing or re-scoping findings (ATT&CK T1685, Disable or Modify Tools): tenant access lets an attacker mute risks, change policy, or narrow connector scope so a toxic combination stops surfacing.
- Reading the Security Graph: the graph is an attack-path map of the environment, so copying it hands an attacker the reachable paths and over-permissioned identities ready-made.

### Residual risk and own exposure

Agentless scanning reads snapshots and control-plane state, so it can miss in-memory and runtime-only activity, and it reports only what the connector role can see. The connector role, tokens, and tenant are high value because they span many accounts, so the integration belongs in the patch and monitoring scope like any other software.

### Why it matters

A tester targets the connector role and the tenant rather than the workloads Wiz already reports on. A defender monitors connector-role use, policy and scope changes, and graph exports as signals in their own right. See [the cloud security reference](/CLOUD_SECURITY_REFERENCE.md) for the cloud attack paths and [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md) for keeping the control itself in scope.

## Hardening and secure use

The connector role is the most sensitive configuration. Scope it to the least privilege the platform needs, which is read access to the resources in scope. An over-broad connector role runs the integration with more privilege than it needs, which widens exposure if the integration is abused ([CWE-250](https://cwe.mitre.org/data/definitions/250.html)). Review the role grant when cloud environments change.

Role-based access control limits who can view findings and change configuration inside Wiz. Assign the narrowest role that fits each job. Separate users who view findings from administrators who manage connectors and policies.

API tokens authenticate programmatic access. Treat them as secrets, keep them out of source code, and rotate them. Scope tokens to specific use and review them when staff change roles. A leaked token with broad scope exposes the tenant.

Tenant configuration governs multi-team and multi-account use. Scope teams to their own accounts and projects. Review each integration, since every connector and export carries finding data outside the platform.

## Where it fits in the program

Wiz supplies the cloud risk layer of a program. It answers what is misconfigured, what is vulnerable, which identities are over-permissioned, where sensitive data sits, and how these combine into attack paths. The Security Graph is what turns separate findings into prioritized, context-aware risk.

In a mature program, Wiz findings open tickets for the owning cloud teams and feed metrics on cloud risk reduction. The agentless model means coverage tracks the cloud inventory closely, since new accounts connect through APIs rather than agent rollout.

## Resources

- Wiz documentation
- Wiz Security Graph documentation
- Wiz Code documentation
- Google: Google completes acquisition of Wiz (blog.google, 11 March 2026): "Wiz will join Google Cloud and maintain its brand" (read 25 November 2026)

## Related pages

- [Security platforms](/platforms/README.md)
- [Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md)
- [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Tenable](/platforms/tenable.md)
- [Qualys](/platforms/qualys.md)

<!-- hub-links:start (written by scripts/build_hub_links.py from data/hub/tag_counts.json; do not edit) -->

On the Intelligence Hub: [Wiz entries](https://teamstarwolf.github.io/intelligence-hub/#/explore?vendor=wiz)

<!-- hub-links:end -->
