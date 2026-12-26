# Sysdig

Sysdig is a cloud-native security and monitoring platform built on the open-source Falco project. Sysdig Secure provides runtime threat detection, cloud detection and response, vulnerability management, and posture, with deep visibility drawn from system calls. The sections below describe the generally available product in 2026. The licence tier a team holds decides which modules are in force.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Cloud security and platform engineers who run, tune or assess Sysdig

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 8 min (1,825 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Sysdig for cloud and workload security, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Cloud Security Reference](/CLOUD_SECURITY_REFERENCE.md), [Container Security Reference](/CONTAINER_SECURITY_REFERENCE.md), [Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [Aqua Security](/platforms/aqua-security.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-26, the stolen-credential citation corrected from CWE-798 to CWE-522, and Falco maintainership, agent-driver, Host Shield supersession and component-version, Kubernetes deployment, SaaS-region, self-hosted, event-forwarding, data-retention, team-role, custom-role, SSO and token detail added ([#579](https://github.com/TeamStarWolf/TeamStarWolf/pull/579))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Sysdig watches what workloads actually do at runtime. Its roots are in deep system visibility, and it reads activity at the system-call level to see processes, files, network connections, and container behavior as they happen.

Sysdig Secure applies that visibility to security. It detects threats at runtime, supports cloud detection and response, manages vulnerabilities with runtime context, and checks posture across clouds and clusters. Falco, the open-source engine Sysdig created and maintains, supplies the detection core and is widely used on its own. Sysdig originally developed Falco as open source and contributed it to the Cloud Native Computing Foundation in 2018; the project reached incubating status in 2020 and graduated status in 2024 (What is Falco?, falco.org). The project's maintainers list, generated on 27 November 2026, names 41 maintainers, 17 of them with Sysdig as their company (maintainers.yaml, falcosecurity/evolution at commit 31dcb9e).

A cloud security team uses Sysdig when it wants strong runtime evidence. It answers what a workload is doing right now, whether that behavior matches a known threat, and which of its vulnerabilities are actually exercised at runtime.

## Architecture and how it works

Sysdig pairs a vendor-hosted backend with components deployed close to the workloads. The backend holds policy, findings, and analytics. Collection happens where the workloads run, on the hosts and clusters in scope.

Runtime visibility comes from system-call instrumentation. A Sysdig agent observes kernel-level events on each host, which gives a detailed view of process, file, and network activity inside containers and on the host itself. This is the same foundation Falco uses to evaluate detection rules. The docs name three agent drivers, Universal eBPF, the kernel module (kmod) and a legacy eBPF driver, and give Universal eBPF as the preferred driver (Understand Agent Drivers, docs.sysdig.com). In the classic agent's container install, the agent uses the kernel module unless the SYSDIG_AGENT_DRIVER variable names another driver (Sysdig Agent, docs.sysdig.com). The Shield install guide for Linux nodes sets the host driver to universal_ebpf in its example values (Install Shield on Linux Nodes, docs.sysdig.com). The legacy eBPF driver was retired on 4 December 2026 (Understand Agent Drivers, docs.sysdig.com).

Threat detection evaluates that activity against rules. Falco rules describe suspicious behavior, and the platform adds managed rule content and analytics. When activity matches, Sysdig raises an event with the runtime context that explains it.

Cloud detection and response extends the view beyond the host. Sysdig ingests cloud provider activity logs and evaluates them for suspicious actions, so detection spans both workload behavior and control-plane events. Vulnerability management uses runtime insight to show which vulnerable packages are actually loaded and in use, and posture management checks configuration across clouds and clusters.

## Key capabilities

- Runtime threat detection built on Falco, driven by system-call visibility into process, file, and network activity.
- Cloud detection and response over provider activity logs, correlating control-plane events with workload behavior.
- Vulnerability management with runtime context that highlights which vulnerable packages are in use.
- Cloud and Kubernetes security posture management across accounts and clusters.
- Container and host visibility deep enough to support incident investigation.
- Managed and custom detection rules, with Falco rules portable across environments.
- Forensics and response data captured from the runtime record.

## Deployment and operations

Deployment begins with the agent. A team installs the Sysdig agent on the hosts or into the clusters it wants to cover, which gives runtime visibility and feeds the detection engine. Falco can be adopted on its own first and later connected to the platform.

Sysdig's Release Notes mark the Linux Agent as superseded by Host Shield for Linux and the Windows Agent as superseded by Host Shield for Windows (Release Notes, docs.sysdig.com). The last Linux Agent release listed there is 13.9.0, dated 1 May 2025 (Release Notes, docs.sysdig.com). Each component follows its own release schedule; on 26 December 2026 the latest listed were Cluster Shield 1.28.1 and Host Shield for Linux 14.9.1, both dated 17 December 2026 (Release Notes, docs.sysdig.com). Host Shield for Linux combines four functions, runtime threat detection, host vulnerability scanning, KSPM for the host and Rapid Response (Install Host Shield on Linux, docs.sysdig.com). On Kubernetes, one Helm chart deploys Cluster Shield as a deployment and Host Shield as a daemonset (Install Shield on Linux Nodes, docs.sysdig.com).

Cloud detection and posture need connected accounts. A team grants a scoped role per cloud account so Sysdig can read activity logs and configuration. Vulnerability management ties into image and workload data so findings carry runtime context.

Operations center on runtime events and vulnerability findings. A team tunes detection rules to its workloads to keep noise down, triages events with the captured context, and investigates incidents using the runtime record. On the vulnerability side, runtime context helps a team fix the packages that are actually used first.

Rule and policy management is ongoing. Teams maintain their Falco and managed rule sets, document suppressions, and route events to messaging, ticketing, and a SIEM so work reaches owners and records are retained.

Sysdig runs as SaaS in nine data center regions, among them US East (Virginia), EU Central (Frankfurt), Middle East (Dammam) and AP Japan (Tokyo) (SaaS Regions and IP Ranges, docs.sysdig.com). Sysdig also ships a self-hosted on-premises platform, with release 7.11.0 published in December 2026 (Sysdig On-Premises Release Notes, docs.sysdig.com).

## Integrations and data flow

Data flows into Sysdig from agents on hosts and clusters and from connected cloud accounts. Agents stream runtime events, and cloud connectors deliver activity logs and configuration. Image and workload data feed vulnerability analysis.

Outbound, events and findings reach the team's response stack. Alerts and tickets route to messaging and work-tracking systems. Runtime and cloud events feed a SIEM for correlation and retention. An API and automation hooks let detections drive response workflows. Sysdig Secure forwards security data to third-party SIEM and logging platforms, among them Splunk, QRadar and Elastic, with open-ended Syslog and Webhook integrations (SIEM and Data Platforms, docs.sysdig.com). Its Data Retention policy keeps Sysdig Platform Audit records for 90 days, while Activity Audit network and file records follow the smaller of seven days and the runtime data-retention subscription (Data Retention, docs.sysdig.com).

Because Falco is open source, its detections also flow through standalone and third-party pipelines, which gives a team a consistent runtime detection engine across tooling.

## Adversary perspective

Because Sysdig is the runtime detection control on hosts and clusters, adversaries treat its agent as something to blind, and the agent and cloud connector are themselves an attack surface. The steps to lock the platform down are in the "Hardening and secure use" section that follows.

### Evasion and tampering

- Impairing the agent (ATT&CK T1685, Disable or Modify Tools): with host or node privilege an attacker tries to stop or remove the agent, or disrupt its kernel-level instrumentation so system-call visibility goes dark. Running the agent with protected, least-privilege access is the countermeasure.
- Evading the rules: an attacker who understands the Falco and managed rule set works to stay within behavior the rules do not flag, and an over-broad suppression becomes a blind spot. Detection depends on rule coverage, so gaps and silenced rules are the openings.
- Connector and API abuse: a stolen cloud connector credential or platform API key lets an attacker read findings and activity, or quiet detections, which exposes the defense and can turn it into a foothold ([CWE-522](https://cwe.mitre.org/data/definitions/522.html)).

### Residual risk and own exposure

The agent runs with deep host and kernel visibility, so a flaw in it is high-impact, and a container escape that reaches the node can undercut the very layer meant to watch it. The connector holds read access to cloud accounts, so its credential is high value. The agent, the connector, and their credentials belong in the patch and monitoring scope, and runtime detection alone does not prevent the initial compromise.

### Why it matters

Treating runtime detection as complete coverage is the mistake. A mature program monitors the agent's own health and reporting gaps as a signal, reviews rule and suppression changes as control changes, and keeps the agent current. See [the red team reference](/RED_TEAM_REFERENCE.md) for the techniques and [the container security reference](/CONTAINER_SECURITY_REFERENCE.md) for the runtime and escape context.

## Hardening and secure use

Run the agent and cloud connector with least privilege. The agent needs the access required to observe the hosts in scope, and the cloud connector needs only read access to activity logs and configuration. Granting either more than it needs widens the blast radius if a component is compromised.

Use role-based access inside the platform. Separate responders, auditors, and administrators so routine triage and investigation do not require platform-wide control. Review membership regularly and remove access that is no longer needed. Sysdig Secure has five default team roles, Standard User, Advanced User, Service Manager, View Only and Team Manager, and a system-level Admin role (Detailed Role Permissions, docs.sysdig.com). Administrators can also define custom roles when the default ones do not fit (Manage Custom Roles, docs.sysdig.com). Platform sign-on supports SAML, Google OAuth and OpenID Connect, with certified identity providers including Okta, OneLogin and Entra ID (Authentication and Authorization (SaaS), docs.sysdig.com).

Protect API credentials as sensitive secrets (CWE-798). Keep platform API keys and connector credentials out of source, images, and pipeline definitions. Store them in a secrets manager, scope them narrowly, rotate them, and revoke any that are unused. Hard-coded credentials are a common path to platform compromise. Sysdig notes that service-account tokens are not retrievable after they are generated and carry a preset retention time (Manage Teams, Roles, and Service Accounts, docs.sysdig.com). A user's own API token is shown under User Profile in Settings, where it can be copied or reset, and a reset invalidates the old token at once (Retrieve the Sysdig API Token, docs.sysdig.com).

Treat detection rules and suppressions as security controls. Changes to what is detected or silenced shape visibility, so review them with the same care given to other control changes.

## Where it fits in the program

Sysdig is the runtime visibility and detection layer for a team that wants strong evidence of what workloads are doing. It feeds detection and response with runtime and cloud events, and it feeds vulnerability management with runtime-aware findings.

Alongside a posture-focused CNAPP such as Wiz, Prisma Cloud, or Orca Security, Sysdig often provides the runtime depth, while the CNAPP provides broad posture and entitlement coverage. Falco also serves teams that want a shared open-source detection engine independent of the platform.

## Resources

- Sysdig Secure product documentation (docs.sysdig.com, read 2026-12-26)
- Falco project documentation (falco.org, read 2026-12-26)
- Sysdig agent deployment guides (docs.sysdig.com, read 2026-12-26)
- Sysdig API reference (docs.sysdig.com, read 2026-12-26)

## Related pages

- [Security platforms](/platforms/README.md)
- [Cloud Security Reference Library](/CLOUD_SECURITY_REFERENCE.md)
- [Container Security Reference](/CONTAINER_SECURITY_REFERENCE.md)
- [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [Aqua Security](/platforms/aqua-security.md)
- [Wiz](/platforms/wiz.md)
- [CrowdStrike Falcon](/platforms/crowdstrike-falcon.md)
