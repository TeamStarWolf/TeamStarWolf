# Aqua Security

Aqua Security is a cloud-native security platform centered on containers and Kubernetes. The platform also protects virtual machines, serverless functions, and AI workloads (Runtime Security, aquasec.com, read 2026-12-30). It covers image assurance, admission control, runtime protection, and cloud security posture. That product list is partial. The vendor's pages also cover code security (Code Security, aquasec.com, read 2026-12-30) and vulnerability management with a virtual-patching control Aqua calls vShield (Vulnerability Management, aquasec.com, read 2026-12-30). They describe a sandbox Aqua calls Dynamic Threat Analysis (Container Security, aquasec.com, read 2026-12-30) and an AI security product (Secure AI, aquasec.com, read 2026-12-30).

The project also maintains the open-source Trivy scanner. Trivy scans container images, filesystems, remote Git repositories, virtual-machine images, and Kubernetes (README.md, aquasecurity/trivy at commit acbef9ad, read 2026-12-30). Its scanners look for operating-system packages and software dependencies in use (a software bill of materials), known vulnerabilities, infrastructure-as-code issues and misconfigurations, sensitive information and secrets, and software licenses (README.md, aquasecurity/trivy at commit acbef9ad, read 2026-12-30). It is licensed under Apache-2.0 (LICENSE, aquasecurity/trivy at commit acbef9ad, read 2026-12-30). Aqua also maintains other open-source projects, among them Tracee, a runtime security and forensics tool, and kube-bench, a CIS Kubernetes Benchmark checker (Open source security tools driving cloud native innovation, aquasec.com, read 2026-12-30). Aqua says Trivy is the default scanner for GitLab's Container Scanning, Artifact Hub, and Harbor (Aqua Trivy: Vulnerability and Misconfiguration Scanning, aquasec.com, read 2026-12-30).

The sections below describe the generally available product in 2026. The licence tier a team holds decides which modules are in force. Aqua's pricing page groups the platform's capabilities under two offerings, Dev Security and Cloud Security, and lists a further set as available across the platform (Aqua Platform Pricing, aquasec.com, read 2026-12-30). Aqua's own listing on AWS Marketplace has three plans: a Standard plan named Aqua Platform Shift Left, an Advanced plan named Aqua Platform Protect, and an Ultimate plan named Aqua Platform Ultimate (Aqua Cloud Native Application Protection Platform, aws.amazon.com, read 2026-12-30). That a team's licence tier decides which modules are in force is unverified as of 30 December 2026: the pricing page lists capabilities by offering, but Aqua's own text on neither page says which modules each Marketplace plan includes.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Cloud security and platform engineers who run, tune or assess Aqua Security

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 15 min (3,388 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Aqua Security for cloud and workload security, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Container Security Reference](/CONTAINER_SECURITY_REFERENCE.md), [Cloud Security Reference](/CLOUD_SECURITY_REFERENCE.md), [Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Sysdig](/platforms/sysdig.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-30, corrected the admission-timing wording from at scheduling time to at admission time against the Kubernetes admission and scheduler docs; added the SaaS and self-hosted editions and the Console, Gateway, and Database server components, the Aqua Enforcer, KubeEnforcer, VM Enforcer, and MicroEnforcer types, the KubeEnforcer admission webhooks and one-per-cluster Deployment and the Open Policy Agent basis of Kubernetes Assurance Policies, that image scanning also flags malware and sensitive data, checks unchanged images against new CVEs without a full rescan, and scans only changed layers on update, that assurance policies act as CI/CD gates and admission control, Trivy as the platform's open-source scanning foundation and the fork that lags open-source Trivy, the Aqua Enforcer DaemonSet, kernel-layer, local-decision, and Drift Prevention runtime facts, the cloud and Kubernetes posture split, the named Slack, PagerDuty, ServiceNow, Jira, Splunk, IBM QRadar, ArcSight, Sumo Logic, and Datadog integrations, the trivy-plugin-aqua connection, the Cloud Connector role, vShield as a compensating control, the kube-enforcer default failurePolicy Ignore fail-open behavior and the enforcer chart privileged, hostPID, and fourteen-capability defaults, the Terraform role, permission set, application scope, and API key resources and the empty-permission-list global admin, the single-account AWS onboarding posture role and its Lambda write actions and per-principal conditions, the CVE-2026-33634 KEV entry with Aqua's statement that it had no indication its commercial products were affected and the TeamPCP case-study link, Aqua's self-described CNAPP, the Palo Alto Networks Cortex Cloud successor to Prisma Cloud, and Aqua's two pricing-page offerings and three AWS Marketplace plans; and marked the licence-tier-to-module, promoted-through-environments, and posture-read-access claims unverified ([#592](https://github.com/TeamStarWolf/TeamStarWolf/pull/592))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Aqua Security protects workloads from the image through to runtime. Its focus is the container lifecycle, so it scans images before they ship, decides what is allowed into a cluster, and watches containers while they run.

The platform treats the container as the unit of work. It builds assurance around images, enforces policy at the admission boundary, and applies controls to running containers and their hosts. Posture management extends the view to the cloud accounts and Kubernetes clusters those workloads run in.

A cloud security team uses Aqua when containers and Kubernetes are the heart of its estate. It answers which images are safe to run, which should be blocked at admission, and what a running container is permitted to do.

## Architecture and how it works

Aqua is available as a vendor-hosted service and in self-managed forms. Aqua's deployments repository describes these as a SaaS edition and a self-hosted edition (README.md, aquasecurity/deployments at commit 47c90c4d, read 2026-12-30). In the SaaS edition a team does not deploy an Aqua server; it deploys only the components for build and runtime protection, which the README lists as enforcers, scanners, and the Cloud Connector (README.md, aquasecurity/deployments at commit 47c90c4d, read 2026-12-30). The self-hosted edition also runs the server in the team's own datacenter, with a separate CyberCenter component for air-gapped sites (README.md, aquasecurity/deployments at commit 47c90c4d, read 2026-12-30). A central management plane holds policy, findings, and reporting. In the self-hosted edition the server consists of the Console, the Gateway, and the Database (README.md, aquasecurity/deployments at commit 47c90c4d, read 2026-12-30). Enforcement components run close to the workloads, in the clusters and on the hosts that need them. The vendor's enforcer types include the Aqua Enforcer for containers and selected host functions, the KubeEnforcer for Kubernetes workloads and infrastructure, the VM Enforcer for hosts and Kubernetes nodes, and the MicroEnforcer for container-as-a-service environments such as AWS Fargate (enforcers/README.md, aquasecurity/deployments at commit 47c90c4d, read 2026-12-30).

Image assurance runs during build and in registries. Aqua scans images for vulnerabilities, misconfigurations, and secrets, then applies assurance policy that marks an image as compliant or not. Aqua says it uses assurance policies to gate images in CI/CD pipelines, and that the KubeEnforcer uses the same policies to decide admission in Kubernetes (Container Security, aquasec.com, read 2026-12-30). Image scanning also flags malware and sensitive data (Container Security, aquasec.com, read 2026-12-30). When a new CVE is disclosed, real-time scanning checks unchanged registry images against it without a full rescan, and when an image is updated it scans only the changed layers (Container Security, aquasec.com, read 2026-12-30). A rescan can also be triggered on demand from the console or the API (Container Security, aquasec.com, read 2026-12-30). Trivy, the open-source scanner Aqua maintains, underpins much of this scanning and is widely used on its own.

Aqua's Vulnerability Management page describes open-source Trivy as the foundation for scanning vulnerabilities, misconfigurations, secrets, licenses, and software bills of materials (Vulnerability Management, aquasec.com, read 2026-12-30). It says the platform adds centralized management, policy, prioritization, and a connection to runtime controls, among other things (Vulnerability Management, aquasec.com, read 2026-12-30). An Aqua post dated 1 April 2026 says the commercial platform uses a fork of Trivy that lags the open-source releases through a controlled integration process (Update: Ongoing Investigation and Continued Remediation, aquasec.com, read 2026-12-30).

Admission control sits at the Kubernetes boundary. An admission controller checks each workload against assurance and policy before it is scheduled, so an image that fails policy can be stopped from running rather than caught later. The admission component is the KubeEnforcer, which uses two native Kubernetes admission webhooks: a mutating webhook that applies security controls to deployments and a validating webhook that enforces assurance policies on newly deployed workloads (enforcers/kube_enforcer/README.md, aquasecurity/deployments at commit 47c90c4d, read 2026-12-30). The KubeEnforcer runs as a Deployment, one to a cluster, and does not need an Aqua Enforcer for this (enforcers/kube_enforcer/README.md, aquasecurity/deployments at commit 47c90c4d, read 2026-12-30). Aqua says its Kubernetes Assurance Policies use Open Policy Agent, and that the KubeEnforcer's decision to admit a workload draws on built-in rules, custom Rego rules, and the results of image assurance policies (Posture Management, aquasec.com, read 2026-12-30).

Runtime protection uses an enforcer deployed to clusters and hosts. It observes container behavior such as process, file, and network activity, and can enforce controls that limit a container to expected behavior. The Aqua Enforcer runs as a DaemonSet in Kubernetes (enforcers/aqua_enforcer/README.md, aquasecurity/deployments at commit 47c90c4d, read 2026-12-30). Aqua's Runtime Security page places the enforcer at the kernel layer and adds privilege activity to the process, file, and network activity it watches (Runtime Security, aquasec.com, read 2026-12-30). The same page says the enforcer makes policy decisions locally, without a continuous connection to a central system (Runtime Security, aquasec.com, read 2026-12-30). The control Aqua calls Drift Prevention blocks executables that were not in the container's approved image (Runtime Security, aquasec.com, read 2026-12-30). That is a different thing from the configuration drift that posture management looks for.

Posture management reads cloud and cluster configuration to find misconfiguration and drift. The posture product splits cloud security posture management, for cloud accounts and services, from Kubernetes security posture management, for clusters, workloads, and access (Posture Management, aquasec.com, read 2026-12-30). It connects through cloud-provider APIs across AWS, Azure, Google Cloud, and Oracle Cloud Infrastructure, and runs both scheduled and event-driven assessments (Posture Management, aquasec.com, read 2026-12-30).

## Key capabilities

- Image scanning and assurance for vulnerabilities, misconfigurations, and secrets, built on the Trivy scanner.
- Admission control that enforces assurance policy at the Kubernetes boundary before a workload runs.
- Runtime protection for containers and hosts, covering process, file, and network behavior.
- Kubernetes security posture management across clusters and their configuration.
- Cloud security posture management for the accounts that host the clusters and workloads.
- Secret detection in images and configuration. Trivy's scanners include one for sensitive information and secrets (README.md, aquasecurity/trivy at commit acbef9ad, read 2026-12-30).
- Policy as code so assurance and runtime rules can be versioned and promoted through environments. Aqua's posture product accepts custom Open Policy Agent Rego rules (Posture Management, aquasec.com, read 2026-12-30), and the Aqua Terraform provider documents policy resources, among them image, Kubernetes, host, and function assurance policies and container, host, and function runtime policies (docs/resources/, aquasecurity/terraform-provider-aquasec at commit a15a0e3d, read 2026-12-30). That assurance and runtime rules can be promoted through environments is unverified as of 30 December 2026: the pages read document policy as Rego and as Terraform resources but not a promotion path between environments.

## Deployment and operations

Image assurance is wired into build and registry workflows first. A team adds scanning to CI and to its registries, defines assurance policy, and decides which results warn and which block. Trivy can be adopted on its own as a starting point and later connected to the platform. The trivy-plugin-aqua project describes itself as a Trivy plugin for integration with the Aqua SaaS platform (README.md, aquasecurity/trivy-plugin-aqua at commit 14571485, read 2026-12-30). A user sets the environment variable `TRIVY_RUN_AS_PLUGIN=aqua` and supplies an `AQUA_KEY` and an `AQUA_SECRET`, and the README's usage examples scan infrastructure-as-code targets (README.md, aquasecurity/trivy-plugin-aqua at commit 14571485, read 2026-12-30).

Admission control and runtime protection require components in the clusters. The admission controller is installed to evaluate workloads at admission time, and the enforcer is deployed to the nodes that need runtime coverage. Both are sized to the clusters in scope. The Kubernetes documentation places admission control before the API server persists an object, after the request is authenticated and authorized (Admission Control in Kubernetes, kubernetes.io, read 2026-12-30). Scheduling happens later, when the scheduler assigns a node to a newly created pod (Kubernetes Scheduler, kubernetes.io, read 2026-12-30).

Operations split between pipeline findings and runtime events. On the pipeline side, a team keeps assurance policy current, triages new image findings, and tracks fixes back to the source. On the runtime side, it reviews behavioral alerts, tunes policy to the workload, and confirms that enforcement does not break legitimate activity.

Policy management is continuous. Assurance and runtime rules are refined as workloads change, with suppressions documented and routing set so findings reach owners.

## Integrations and data flow

Data flows into Aqua from CI systems, registries, clusters, and connected cloud accounts. Scanners report image findings, the admission controller reports policy decisions, and enforcers report runtime behavior back to the management plane.

Outbound, findings and events reach the team's wider tooling. Alerts and tickets route to messaging and work-tracking systems. The integrations page lists notification and ticketing tools, among them Slack, PagerDuty, ServiceNow, and Jira (Integrations, aquasec.com, read 2026-12-30). Runtime and policy events can feed a SIEM for correlation and retention. The integrations page also lists destinations for security events, among them Splunk, IBM QRadar, ArcSight, Sumo Logic, and Datadog (Integrations, aquasec.com, read 2026-12-30). An API and automation hooks let findings drive pipeline gates and response workflows. Aqua's Terraform provider documents API key, notification, and response policy resources (docs/resources/, aquasecurity/terraform-provider-aquasec at commit a15a0e3d, read 2026-12-30).

Because Trivy is open source, its output also flows through standalone and third-party pipelines, which gives a team a consistent scanner across tooling.

## Adversary perspective

Because Aqua gates what runs and watches containers at runtime, adversaries work to slip past its admission policy or blind its enforcer, and the enforcer and cloud connector are themselves an attack surface. Aqua also has a component it names Cloud Connector, which, used with the SaaS edition, gives the platform remote access to resources on clusters where the platform is not deployed (cloud_connector/README.md, aquasecurity/deployments at commit 47c90c4d, read 2026-12-30). The deployments README says private image registry integrations no longer need that component, though other integrations, on-premises ServiceNow and Splunk among them, may (README.md, aquasecurity/deployments at commit 47c90c4d, read 2026-12-30). That component is not the posture connection to cloud accounts, which is what the lower-case "cloud connector" means on this page. The steps to lock the platform down are in the "Hardening and secure use" section that follows.

### Evasion and tampering

- Impairing the enforcer (ATT&CK T1685, Disable or Modify Tools): with node privilege an attacker tries to stop or remove the enforcer so runtime controls and visibility go dark. Running the enforcer with protected, least-privilege access is the countermeasure. The Aqua Enforcer chart's default values set `privileged: false` but `hostPID: "true"` and add 14 Linux capabilities, among them `SYS_ADMIN`, `SYS_PTRACE`, and `SYS_MODULE` (enforcer/values.yaml, aquasecurity/aqua-helm at commit b445ad63, read 2026-12-30).
- Slipping past admission: an image that only warns rather than blocks, a workload scheduled through a path the admission controller does not cover, or a rule set tuned too loosely lets a non-compliant image run. Admission coverage and clear block-versus-warn policy are the openings an attacker probes. In the kube-enforcer chart the admission webhooks default to `failurePolicy: Ignore`, which fails open: if the webhook is unreachable, the workload is admitted without the check (kube-enforcer/values.yaml, aquasecurity/aqua-helm at commit b445ad63, read 2026-12-30).
- Connector and credential abuse: a stolen registry token, scanner credential, or platform API key lets an attacker read findings, push a trusted-looking image, or quiet a gate, which exposes the defense and can turn it into a foothold ([CWE-798](https://cwe.mitre.org/data/definitions/798.html)).

### Residual risk and own exposure

The enforcer runs with deep host and cluster visibility, so a flaw in it is high-impact, and a container escape that reaches the node can undercut the layer meant to contain it. The connector holds cloud read access, so its credential is high value. The enforcer, the connector, and their credentials belong in the patch and monitoring scope, and image assurance does not stop a vulnerability already running in production. For that case Aqua offers vShield, which its Vulnerability Management page calls "a compensating control, not a substitute for patching" (Vulnerability Management, aquasec.com, read 2026-12-30).

The open-source supply chain is part of this exposure. On 19 March 2026 an attacker holding compromised credentials published a malicious Trivy release, v0.69.4, and moved version tags of the trivy-action and setup-trivy GitHub Actions to malicious commits (Trivy ecosystem supply chain temporarily compromised, aquasecurity/trivy security advisory GHSA-69fq-xp46-6x23, github.com, read 2026-12-30). That advisory carries the identifier CVE-2026-33634, which CISA added to its Known Exploited Vulnerabilities catalog on 26 March 2026, listed for vendor Aquasecurity and product Trivy (CISA Catalog of Known Exploited Vulnerabilities, version 2026.12.29, cisa.gov, read 2026-12-30). In a post dated 1 April 2026, Aqua stated that there was no indication its commercial products were affected, including Trivy as delivered within the Aqua Platform (Update: Ongoing Investigation and Continued Remediation, aquasec.com, read 2026-12-30). The post says that statement does not cover open-source Trivy used on its own, and it directs those users to its remediation guidance (Update: Ongoing Investigation and Continued Remediation, aquasec.com, read 2026-12-30). The library's case study on the incident, [the Trivy supply-chain compromise](/case-studies/TEAMPCP_TRIVY_SUPPLY_CHAIN_2026.md), covers the timeline and remediation in detail.

### Why it matters

Treating admission and scanning as complete coverage is the mistake. A mature program monitors the enforcer's own health and reporting gaps as a signal, reviews admission and assurance policy changes as control changes, and keeps the components current. See [the red team reference](/RED_TEAM_REFERENCE.md) for the techniques and [the container security reference](/CONTAINER_SECURITY_REFERENCE.md) for the admission and escape context.

## Hardening and secure use

Run the enforcer and the cloud connector with least privilege. The runtime enforcer needs only the access required to observe and control the containers in scope, and the cloud connector needs only read access for posture. Granting either more than it needs widens the blast radius if a component is compromised. On AWS, the single-account path of Aqua's onboarding Terraform module gives the role it creates for posture management the AWS-managed `SecurityAudit` policy and two inline policies (modules/single/modules/lambda/main.tf, aquasecurity/terraform-aws-onboarding at commit c80957fe, read 2026-12-30). Most of the inline actions are `List`, `Get`, and `Describe` calls, but one inline policy also allows Lambda write actions, among them `lambda:UpdateFunctionConfiguration` (modules/single/modules/lambda/main.tf, aquasecurity/terraform-aws-onboarding at commit c80957fe, read 2026-12-30). Four of the five principals that may assume the role must present an external ID and come from the source address the module is given; the fifth, a worker role, has no such condition (modules/single/modules/lambda/main.tf, aquasecurity/terraform-aws-onboarding at commit c80957fe, read 2026-12-30). That the cloud connector needs only read access for posture is unverified as of 30 December 2026: Aqua's AWS onboarding module gives its posture role Lambda write actions too, and no page read says which actions posture assessment uses.

Use role-based access inside the platform. Separate responders, cluster owners, auditors, and administrators so routine work does not require platform-wide control. Review membership regularly and remove access that is no longer needed. The Aqua Terraform provider models access with role, permission set, and application scope resources: a role is built from a permission set of allowed actions and one or more application scopes (docs/resources/role.md, docs/resources/permissions_sets.md, and docs/resources/application_scope.md, aquasecurity/terraform-provider-aquasec at commit a15a0e3d, read 2026-12-30).

Protect API credentials as sensitive secrets (CWE-798). Keep registry tokens, platform API keys, and scanner credentials out of source, images, and pipeline definitions. Store them in a secrets manager, scope them narrowly, rotate them, and revoke any that are unused. Hard-coded credentials are a frequent cause of pipeline and cluster compromise. The Aqua Terraform provider's API key resource sets an expiry, the roles or permission IDs the key carries, and the IP addresses it may be used from (docs/resources/aqua_api_key.md, aquasecurity/terraform-provider-aquasec at commit a15a0e3d, read 2026-12-30). The same page says a key whose permission list is empty has global admin permissions (docs/resources/aqua_api_key.md, aquasecurity/terraform-provider-aquasec at commit a15a0e3d, read 2026-12-30).

Treat admission policy as a security control. Decide clearly what blocks and what only warns, and review changes to those rules the way a firewall change is reviewed.

## Where it fits in the program

Aqua Security is the container and Kubernetes backbone for a team whose estate runs on those technologies. It feeds the container security program with image assurance and runtime findings, and it feeds vulnerability management with image and workload data.

Alongside a broad CNAPP such as Wiz, Prisma Cloud, or Orca Security, Aqua often provides the deep container and admission coverage, while the CNAPP provides cross-cloud breadth. Aqua describes its own platform as a cloud-native application protection platform, or CNAPP (Aqua Trivy: Vulnerability and Misconfiguration Scanning, aquasec.com, read 2026-12-30). Trivy also serves teams that want a shared open-source scanner independent of the platform. On 13 February 2025 Palo Alto Networks introduced Cortex Cloud as the next version of Prisma Cloud, describing it as a merger of Prisma Cloud and Cortex CDR into one product (Palo Alto Networks Introduces Cortex Cloud, the Future of Real-Time Cloud Security, prnewswire.com, read 2026-12-30). The [Prisma Cloud](/platforms/prisma-cloud.md) page records the same change.

## Resources

- Aqua Security platform documentation
- Trivy scanner documentation
- Aqua Enforcer and admission controller deployment guides
- Aqua Security API reference
- Container Security, Runtime Security, Posture Management, Vulnerability Management, Code Security, Aqua Trivy: Vulnerability and Misconfiguration Scanning, Secure AI, Integrations, Open source security tools driving cloud native innovation, Aqua Platform Pricing, and Update: Ongoing Investigation and Continued Remediation (aquasec.com, read 2026-12-30)
- README.md and LICENSE (aquasecurity/trivy at commit acbef9ad, github.com, read 2026-12-30)
- README.md, enforcers/README.md, enforcers/kube_enforcer/README.md, enforcers/aqua_enforcer/README.md, and cloud_connector/README.md (aquasecurity/deployments at commit 47c90c4d, github.com, read 2026-12-30)
- enforcer/values.yaml and kube-enforcer/values.yaml (aquasecurity/aqua-helm at commit b445ad63, github.com, read 2026-12-30)
- docs/resources/, docs/resources/role.md, docs/resources/permissions_sets.md, docs/resources/application_scope.md, and docs/resources/aqua_api_key.md (aquasecurity/terraform-provider-aquasec at commit a15a0e3d, github.com, read 2026-12-30)
- README.md (aquasecurity/trivy-plugin-aqua at commit 14571485, github.com, read 2026-12-30)
- modules/single/modules/lambda/main.tf (aquasecurity/terraform-aws-onboarding at commit c80957fe, github.com, read 2026-12-30)
- Trivy ecosystem supply chain temporarily compromised (aquasecurity/trivy security advisory GHSA-69fq-xp46-6x23, github.com, read 2026-12-30)
- Admission Control in Kubernetes and Kubernetes Scheduler (kubernetes.io, read 2026-12-30)
- CISA Catalog of Known Exploited Vulnerabilities, version 2026.12.29 (cisa.gov, read 2026-12-30)
- Palo Alto Networks Introduces Cortex Cloud, the Future of Real-Time Cloud Security (prnewswire.com, read 2026-12-30)
- Aqua Cloud Native Application Protection Platform (aws.amazon.com, read 2026-12-30)

## Related pages

- [Security platforms](/platforms/README.md)
- [Container Security Reference](/CONTAINER_SECURITY_REFERENCE.md)
- [Cloud Security Reference Library](/CLOUD_SECURITY_REFERENCE.md)
- [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Sysdig](/platforms/sysdig.md)
- [Prisma Cloud](/platforms/prisma-cloud.md)
- [Snyk](/platforms/snyk.md)

<!-- hub-links:start (written by scripts/build_hub_links.py from data/hub/tag_counts.json; do not edit) -->

On the Intelligence Hub: [Aqua Security entries](https://teamstarwolf.github.io/intelligence-hub/#/explore?vendor=aqua-security) · [Aqua Security entries linked to CISA KEV](https://teamstarwolf.github.io/intelligence-hub/#/explore?kev=1&vendor=aqua-security)

<!-- hub-links:end -->
