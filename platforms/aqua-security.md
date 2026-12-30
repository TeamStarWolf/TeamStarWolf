# Aqua Security

Aqua Security is a cloud-native security platform centered on containers and Kubernetes. The platform also protects virtual machines, serverless functions, and AI workloads (Runtime Security, aquasec.com, read 2026-12-30). It covers image assurance, admission control, runtime protection, and cloud security posture. That product list is partial. The vendor's pages also cover code security (Code Security, aquasec.com, read 2026-12-30) and vulnerability management with a virtual-patching control it calls vShield (Vulnerability Management, aquasec.com, read 2026-12-30). They describe a sandbox it calls Dynamic Threat Analysis (Container Security, aquasec.com, read 2026-12-30) and an AI security product (Secure AI, aquasec.com, read 2026-12-30).

The project also maintains the open-source Trivy scanner. Trivy scans container images, filesystems, remote Git repositories, virtual-machine images, and Kubernetes (Trivy, aquasecurity/trivy, acbef9ad). On those targets it runs scanners for operating-system packages and software dependencies as a software bill of materials, known vulnerabilities, infrastructure-as-code misconfigurations, secrets, and software licenses (Trivy, aquasecurity/trivy, acbef9ad). It is licensed under Apache-2.0 (Trivy, aquasecurity/trivy, acbef9ad). Aqua also maintains other open-source projects that bear on this page, among them Tracee, a runtime security and forensics tool, and kube-bench, a CIS Kubernetes Benchmark checker (Open source security tools driving cloud native innovation, aquasec.com, read 2026-12-30). Aqua says Trivy is the default scanner for GitLab's Container Scanning, Artifact Hub, and Harbor (Aqua Trivy, aquasec.com, read 2026-12-30). The sections below describe the generally available product in 2026. The licence tier a team holds decides which modules are in force. The deployment repository describes a SaaS edition and a self-hosted edition and which components each deploys (Aqua Platform Product Deployment, aquasecurity/deployments, 47c90c4d). That a team's licence tier decides which modules are in force is unverified as of 30 December 2026: the pages read describe the two editions and their components but do not map licence tiers to modules.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Cloud security and platform engineers who run, tune or assess Aqua Security

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 12 min (2,690 words at 230 words a minute)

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

2026-12-30, corrected the admission-timing wording from at scheduling time to at admission time against the Kubernetes admission and scheduler docs; added the SaaS and self-hosted editions and the Console, Gateway and Database server components, the Aqua Enforcer, KubeEnforcer, VM Enforcer and MicroEnforcer types, the KubeEnforcer mutating and validating webhooks and the Open Policy Agent basis of Kubernetes Assurance Policies, that image scanning also flags malware and sensitive data and rescans only changed layers, that assurance policies act as CI/CD gates and admission control, the Aqua Enforcer DaemonSet, kernel-layer and local-decision runtime facts, the CSPM and KSPM split and four supported clouds, the named Slack, ServiceNow, Jira, Splunk, IBM QRadar, Sumo Logic, ArcSight and Datadog integrations, the trivy-plugin-aqua connection, the kube-enforcer default failurePolicy Ignore fail-open behavior and the enforcer chart privileged, hostPID and capability defaults, the Terraform role, permission set, application scope and API key resources, the CVE-2026-33634 KEV entry with Aqua's not-affected statement and the TeamPCP case-study link, Aqua's self-described CNAPP, and the Palo Alto Networks Cortex Cloud successor to Prisma Cloud; and marked the licence-tier-to-module, promoted-through-environments and posture read-access claims unverified ([#592](https://github.com/TeamStarWolf/TeamStarWolf/pull/592))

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

Aqua is available as a vendor-hosted service and in self-managed forms. The deployment repository describes these as a SaaS edition and a self-hosted edition (Aqua Platform Product Deployment, aquasecurity/deployments, 47c90c4d). In the SaaS edition a team deploys only enforcers and scanners, while the self-hosted edition also runs the server in the team's own datacenter, with a separate CyberCenter component for air-gapped sites (Aqua Platform Product Deployment, aquasecurity/deployments, 47c90c4d). A central management plane holds policy, findings, and reporting. In the self-hosted edition the server deploys the Console, the Gateway, and the Database (Aqua Platform Product Deployment, aquasecurity/deployments, 47c90c4d). Enforcement components run close to the workloads, in the clusters and on the hosts that need them. The vendor's enforcer types include the Aqua Enforcer, the KubeEnforcer, the VM Enforcer, and the MicroEnforcer (Enforcers, aquasecurity/deployments, 47c90c4d).

Image assurance runs during build and in registries. Aqua scans images for vulnerabilities, misconfigurations, and secrets, then applies assurance policy that marks an image as compliant or not. Image scanning also flags malware and sensitive data (Container Security, aquasec.com, read 2026-12-30). Real-time scanning rescans only the changed layers when a new CVE is disclosed, and a rescan can be triggered on demand from the console or an API (Container Security, aquasec.com, read 2026-12-30). Assurance policies act as acceptance gates in CI/CD pipelines, and the KubeEnforcer applies them as Kubernetes admission control (Container Security, aquasec.com, read 2026-12-30). Trivy, the open-source scanner Aqua maintains, underpins much of this scanning and is widely used on its own.

Admission control sits at the Kubernetes boundary. An admission controller checks each workload against assurance and policy before it is scheduled, so an image that fails policy can be stopped from running rather than caught later. The admission component is the KubeEnforcer, which registers two native Kubernetes webhooks: a mutating webhook that applies security controls to deployments and a validating webhook that enforces assurance policies on newly deployed workloads (KubeEnforcer, aquasecurity/deployments, 47c90c4d). Kubernetes Assurance Policies are built on Open Policy Agent and combine built-in rules, custom Rego, and image assurance results to decide what the KubeEnforcer admits (Posture Management, aquasec.com, read 2026-12-30).

Runtime protection uses an enforcer deployed to clusters and hosts. It observes container behavior such as process, file, and network activity, and can enforce controls that limit a container to expected behavior. The Aqua Enforcer runs as a DaemonSet in Kubernetes (Aqua Enforcer, aquasecurity/deployments, 47c90c4d). The runtime-security page places the enforcer at the kernel layer and adds privilege activity to the process, file, and network activity it watches (Runtime Security, aquasec.com, read 2026-12-30). The same page says the enforcer makes policy decisions locally, without a continuous connection to a central system (Runtime Security, aquasec.com, read 2026-12-30).

Posture management reads cloud and cluster configuration to find misconfiguration and drift. The posture product splits cloud security posture management, for cloud accounts and services, from Kubernetes security posture management, for clusters, workloads, and access (Posture Management, aquasec.com, read 2026-12-30). It connects through cloud-provider APIs across AWS, Azure, Google Cloud, and Oracle Cloud Infrastructure, and runs both scheduled and event-driven assessments (Posture Management, aquasec.com, read 2026-12-30).

## Key capabilities

- Image scanning and assurance for vulnerabilities, misconfigurations, and secrets, built on the Trivy scanner.
- Admission control that enforces assurance policy at the Kubernetes boundary before a workload runs.
- Runtime protection for containers and hosts, covering process, file, and network behavior.
- Kubernetes security posture management across clusters and their configuration.
- Cloud security posture management for the accounts that host the clusters and workloads.
- Secret detection in images and configuration.
- Policy as code so assurance and runtime rules can be versioned and promoted through environments. The posture page supports custom rules as Open Policy Agent Rego (Posture Management, aquasec.com, read 2026-12-30), and the Aqua Terraform provider documents image, Kubernetes, host, and function assurance policy resources and container, host, and function runtime policy resources among them (Aqua Terraform provider, aquasecurity/terraform-provider-aquasec, a15a0e3d). That these rules are promoted through environments is unverified as of 30 December 2026: the pages read document policy as Rego and as Terraform resources but not a promotion path between environments.

## Deployment and operations

Image assurance is wired into build and registry workflows first. A team adds scanning to CI and to its registries, defines assurance policy, and decides which results warn and which block. Trivy can be adopted on its own as a starting point and later connected to the platform. The trivy-plugin-aqua project connects open-source Trivy to the Aqua SaaS platform: a user sets the environment variable `TRIVY_RUN_AS_PLUGIN=aqua` with an Aqua key and secret (trivy-plugin-aqua, aquasecurity/trivy-plugin-aqua, 14571485).

Admission control and runtime protection require components in the clusters. The admission controller is installed to evaluate workloads at admission time, and the enforcer is deployed to the nodes that need runtime coverage. The Kubernetes documentation places admission control before the API server persists an object, after the request is authenticated and authorized (Admission Control in Kubernetes, kubernetes.io, read 2026-12-30). Scheduling happens later, when the scheduler assigns a node to a newly created pod (Kubernetes Scheduler, kubernetes.io, read 2026-12-30). Both are sized to the clusters in scope.

Operations split between pipeline findings and runtime events. On the pipeline side, a team keeps assurance policy current, triages new image findings, and tracks fixes back to the source. On the runtime side, it reviews behavioral alerts, tunes policy to the workload, and confirms that enforcement does not break legitimate activity.

Policy management is continuous. Assurance and runtime rules are refined as workloads change, with suppressions documented and routing set so findings reach owners.

## Integrations and data flow

Data flows into Aqua from CI systems, registries, clusters, and connected cloud accounts. Scanners report image findings, the admission controller reports policy decisions, and enforcers report runtime behavior back to the management plane.

Outbound, findings and events reach the team's wider tooling. Alerts and tickets route to messaging and work-tracking systems. The integrations page names Slack for messaging and ServiceNow and Jira for work tracking (Integrations, aquasec.com, read 2026-12-30). Runtime and policy events can feed a SIEM for correlation and retention. Named SIEM integrations include Splunk, IBM QRadar, Sumo Logic, ArcSight, and Datadog (Integrations, aquasec.com, read 2026-12-30). An API and automation hooks let findings drive pipeline gates and response workflows.

Because Trivy is open source, its output also flows through standalone and third-party pipelines, which gives a team a consistent scanner across tooling.

## Adversary perspective

Because Aqua gates what runs and watches containers at runtime, adversaries work to slip past its admission policy or blind its enforcer, and the enforcer and cloud connector are themselves an attack surface. The vendor's Aqua Cloud Connector is a defined component that links local clusters to the SaaS console, and it is no longer required for private image registry integrations (Aqua Cloud Connector, aquasecurity/deployments, 47c90c4d). Cloud posture itself connects through cloud-provider APIs (Posture Management, aquasec.com, read 2026-12-30). The steps to lock the platform down are in the "Hardening and secure use" section that follows.

### Evasion and tampering

- Impairing the enforcer (ATT&CK T1685, Disable or Modify Tools): with node privilege an attacker tries to stop or remove the enforcer so runtime controls and visibility go dark. Running the enforcer with protected, least-privilege access is the countermeasure. The Aqua Enforcer chart's default values set `privileged: false` but `hostPID: true` and add a list of Linux capabilities, among them `SYS_ADMIN` (Aqua Enforcer chart values, aquasecurity/aqua-helm, b445ad63).
- Slipping past admission: an image that only warns rather than blocks, a workload scheduled through a path the admission controller does not cover, or a rule set tuned too loosely lets a non-compliant image run. Admission coverage and clear block-versus-warn policy are the openings an attacker probes. In the kube-enforcer chart the admission webhooks default to `failurePolicy: Ignore`, which fails open: if the webhook is unreachable, the workload is admitted without the check (kube-enforcer chart values, aquasecurity/aqua-helm, b445ad63).
- Connector and credential abuse: a stolen registry token, scanner credential, or platform API key lets an attacker read findings, push a trusted-looking image, or quiet a gate, which exposes the defense and can turn it into a foothold ([CWE-798](https://cwe.mitre.org/data/definitions/798.html)).

### Residual risk and own exposure

The enforcer runs with deep host and cluster visibility, so a flaw in it is high-impact, and a container escape that reaches the node can undercut the layer meant to contain it. The connector holds cloud read access, so its credential is high value. The enforcer, the connector, and their credentials belong in the patch and monitoring scope, and image assurance does not stop a vulnerability already running in production.

The open-source supply chain is part of this exposure. In March 2026 a threat actor published malicious releases of open-source Trivy (Update: Ongoing Investigation and Continued Remediation, aquasec.com, read 2026-12-30). CISA added CVE-2026-33634, listed for vendor Aquasecurity and product Trivy, to its Known Exploited Vulnerabilities catalog on 26 March 2026 (CISA Known Exploited Vulnerabilities catalog, version 2026.12.29, cisa.gov, read 2026-12-30). In a post dated 1 April 2026, Aqua stated that its commercial products, including the Trivy build delivered inside the Aqua Platform, showed no sign of being affected, and it directed teams that use open-source Trivy directly to follow its published remediation steps (Update: Ongoing Investigation and Continued Remediation, aquasec.com, read 2026-12-30). The library's case study on the incident, [the Trivy supply-chain compromise](/case-studies/TEAMPCP_TRIVY_SUPPLY_CHAIN_2026.md), covers the timeline and remediation in detail.

### Why it matters

Treating admission and scanning as complete coverage is the mistake. A mature program monitors the enforcer's own health and reporting gaps as a signal, reviews admission and assurance policy changes as control changes, and keeps the components current. See [the red team reference](/RED_TEAM_REFERENCE.md) for the techniques and [the container security reference](/CONTAINER_SECURITY_REFERENCE.md) for the admission and escape context.

## Hardening and secure use

Run the enforcer and the cloud connector with least privilege. The runtime enforcer needs only the access required to observe and control the containers in scope, and the cloud connector needs only read access for posture. Granting either more than it needs widens the blast radius if a component is compromised. The Aqua Enforcer chart ships with elevated host access by default, so tightening it means dropping the host namespaces and Linux capabilities a deployment does not need (Aqua Enforcer chart values, aquasecurity/aqua-helm, b445ad63). That the cloud connector needs only read access for posture is unverified as of 30 December 2026: the posture pages read describe connecting through cloud-provider APIs but do not state the permissions requested.

Use role-based access inside the platform. Separate responders, cluster owners, auditors, and administrators so routine work does not require platform-wide control. Review membership regularly and remove access that is no longer needed. The Aqua Terraform provider models access with role, permission set, and application scope resources: a role is built from a permission set of allowed actions and one or more application scopes (Aqua Terraform provider, aquasecurity/terraform-provider-aquasec, a15a0e3d).

Protect API credentials as sensitive secrets (CWE-798). Keep registry tokens, platform API keys, and scanner credentials out of source, images, and pipeline definitions. Store them in a secrets manager, scope them narrowly, rotate them, and revoke any that are unused. Hard-coded credentials are a frequent cause of pipeline and cluster compromise. The Aqua Terraform provider's API key resource sets an expiry, the roles or permission IDs the key carries, and the IP addresses it may be used from (Aqua Terraform provider, aquasecurity/terraform-provider-aquasec, a15a0e3d).

Treat admission policy as a security control. Decide clearly what blocks and what only warns, and review changes to those rules the way a firewall change is reviewed.

## Where it fits in the program

Aqua Security is the container and Kubernetes backbone for a team whose estate runs on those technologies. It feeds the container security program with image assurance and runtime findings, and it feeds vulnerability management with image and workload data.

Alongside a broad CNAPP such as Wiz, Prisma Cloud, or Orca Security, Aqua often provides the deep container and admission coverage, while the CNAPP provides cross-cloud breadth. Aqua describes its own platform as a cloud-native application protection platform, or CNAPP (Aqua Trivy, aquasec.com, read 2026-12-30). On 13 February 2025 Palo Alto Networks introduced Cortex Cloud as the next version of Prisma Cloud, describing it as a merger of Prisma Cloud and Cortex CDR into one product (Palo Alto Networks Introduces Cortex Cloud, prnewswire.com, read 2026-12-30). The [Prisma Cloud](/platforms/prisma-cloud.md) page records the same change. Trivy also serves teams that want a shared open-source scanner independent of the platform.

## Resources

- Aqua Security platform documentation
- Trivy scanner documentation
- Aqua Enforcer and admission controller deployment guides
- Aqua Security API reference
- Aqua Security product pages (aquasec.com), read 30 December 2026: the Container Security, Runtime Security, Posture Management, Vulnerability Management, Code Security, Aqua Trivy, Secure AI, Integrations, and Open source security tools driving cloud native innovation pages, and the open-source security advisory Update: Ongoing Investigation and Continued Remediation (1 April 2026).
- Aqua Security repositories on GitHub, read 30 December 2026: aquasecurity/trivy (commit acbef9ad), the Trivy README and its Apache-2.0 LICENSE; aquasecurity/deployments (commit 47c90c4d), the Aqua Platform Product Deployment, Enforcers, KubeEnforcer, Aqua Enforcer, and Aqua Cloud Connector READMEs; aquasecurity/aqua-helm (commit b445ad63), the Aqua Enforcer chart values and the kube-enforcer chart values; the Aqua Terraform provider, aquasecurity/terraform-provider-aquasec (commit a15a0e3d); and aquasecurity/trivy-plugin-aqua (commit 14571485).
- Kubernetes documentation (kubernetes.io), read 30 December 2026: Admission Control in Kubernetes and Kubernetes Scheduler.
- CISA Known Exploited Vulnerabilities catalog, version 2026.12.29 (cisa.gov), read 30 December 2026.
- Palo Alto Networks Introduces Cortex Cloud (prnewswire.com, 13 February 2025), read 30 December 2026.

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
