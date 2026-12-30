# Azure Backup

Azure Backup is the native backup service for Microsoft Azure. It protects Azure virtual machines, databases, file shares, and other workloads using Recovery Services vaults and Backup vaults. The service's own list of protected workloads is longer, naming among them SQL Server, SAP HANA and SAP ASE databases, Azure Cosmos DB, and on-premises workloads (What is the Azure Backup service?, learn.microsoft.com, read 2026-12-30). Immutability, soft delete, and multi-user authorization defend the backups themselves against tampering. For a security team it is the corrective control that restores cloud data after a destructive attack or a rogue administrator.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Backup administrators, infrastructure engineers and incident responders who run, tune or assess Azure Backup

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 10 min (2,274 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Azure Backup for backup and cyber recovery, you are hardening its deployment, or you need to see where it fits in the program

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Ransomware Defense & Resilience](/RANSOMWARE_DEFENSE_REFERENCE.md), [Cyber Resilience & BCDR Reference](/CYBER_RESILIENCE_BCDR_REFERENCE.md), [Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md), [AWS Backup](/platforms/aws-backup.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-30, corrected the hardening CWE mapping so missing authorization maps to CWE-862 Missing Authorization and excessive authorization to CWE-269 Improper Privilege Management; added that the protected-workload list is longer, the Recovery Services vault and Backup vault workload names, vault data isolation and encryption with a TLS 1.2 floor, that a backup policy defines schedule, frequency, and retention, the three built-in roles and their limits, that soft delete is on by default for both vault types in Azure public regions with a 14-day default window extendable to 180 and cannot be disabled through any client, cross-region restore at the vault level with geo-redundant-storage replication, the immutable vault's three states and write-once storage and its policy-based and fixed-duration options, the Resource Guard mechanism and that disabling immutability is a protected operation, the logically air-gapped vault's four layers, the security overview's four-level rating and its top requirements, the built-in Azure Monitor alert scenarios, preview threat detection that does not scan stored recovery points, the ransomware FAQ isolated-restore steps, Azure Advisor's unbacked-up-VM flag, and the two Backup vault managed-identity kinds; and marked the policy-compliance reporting and suspicious-restore alert claims unverified ([#593](https://github.com/TeamStarWolf/TeamStarWolf/pull/593))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Azure Backup centralizes backup for Azure workloads through two vault types. Recovery Services vaults cover virtual machines, SQL and SAP in Azure VMs, and Azure Files. The support matrix names these as SQL and SAP HANA in Azure VMs and Azure File shares, and adds on-premises workloads through the Azure Backup Agent, Azure Backup Server, and System Center DPM (Support matrix for Azure Backup, learn.microsoft.com, read 2026-12-30). Backup vaults cover newer workloads such as Azure Blobs, disks, and PostgreSQL. The Backup vaults overview names Azure Blob and Azure Database for PostgreSQL among those newer workloads (Backup vaults overview, learn.microsoft.com, read 2026-12-30), and Azure Disk Backup is configured in a Backup vault (Overview of Azure Disk Backup, learn.microsoft.com, read 2026-12-30).

It fits teams running production on Azure that need consistent retention and recovery without per-resource scripting. Policy defines schedule and retention for each protected resource.

In a security program it is a corrective control. When ransomware, a stolen credential, or a malicious administrator destroys data, Azure Backup holds the retained copies used to recover. Licence and pricing follow usage, and the features in force depend on the vault type and configuration. Which protections apply by vault type, including immutability, is set out in the per-vault-type support matrices (Immutable vault for Azure Backup, learn.microsoft.com, read 2026-12-30).

## Architecture and how it works

A vault is the management and storage boundary for backups. It holds recovery points, backup policies, and the access controls over them. Vaulted data sits in storage that Azure Backup manages in a Microsoft-managed subscription and tenant, reached through backup management operations such as restore rather than the underlying storage accounts (Overview of security and cyber recovery in Azure Backup, learn.microsoft.com, read 2026-12-30). Azure Backup encrypts data at rest by default with Microsoft-managed keys, offers customer-managed keys in Azure Key Vault for supported Recovery Services vault workloads, and protects data in transit with HTTPS and TLS 1.2 or later (Overview of security and cyber recovery in Azure Backup, learn.microsoft.com, read 2026-12-30).

A backup policy sets the schedule and retention for protected items. The service's overview describes a backup policy as defining the schedule, frequency, and retention (What is the Azure Backup service?, learn.microsoft.com, read 2026-12-30). Items are enrolled against a policy per workload type.

Azure Backup integrates with Azure Resource Manager and Azure role-based access control. Permissions on vaults and backup operations are granted through Azure RBAC roles. Azure Backup provides three built-in roles. Backup Contributor manages backups but cannot delete the Recovery Services vault or grant others access, Backup Operator runs backup operations but cannot remove backups or manage policies, and Backup Reader only views backup management operations (Use Azure role-based access control to manage Azure Backup recovery points, learn.microsoft.com, read 2026-12-30).

Soft delete retains deleted backup data for a period after a delete request. This gives a window to recover from accidental or malicious deletion before the data is gone. In Azure public regions soft delete is enabled by default for both vault types, with a default retention of 14 days that you can extend up to 180, and it cannot be disabled through any client or API version (Secure by default with soft delete for Azure Backup, learn.microsoft.com, read 2026-12-30).

Cross-region restore lets you recover to a paired Azure region. This supports recovery when the primary region is unavailable. Enabled at the vault level, it lets you restore replicated data in the secondary region at any time, without waiting for Azure to declare a disaster (Recovery Services vaults overview, learn.microsoft.com, read 2026-12-30).

## Key capabilities

Immutable vaults prevent backup data from being modified or deleted before retention expires. A locked immutable vault keeps this protection even against a privileged account, because locking immutability is irreversible and preserves backups even if an attacker gains administrative access (Overview of security and cyber recovery in Azure Backup, learn.microsoft.com, read 2026-12-30).

Soft delete holds deleted backups for a retention window of 14 days by default (Secure by default with soft delete for Azure Backup, learn.microsoft.com, read 2026-12-30). It defends against a delete-then-encrypt pattern by keeping the data recoverable for a time after deletion.

Multi-user authorization, MUA, adds a second approver for sensitive operations. Built on Azure Resource Manager, it requires a separate security principal to approve actions such as disabling soft delete or reducing retention. MUA uses a separate Azure resource called a Resource Guard, owned by a different user and optionally placed in another subscription or tenant (Multiuser authorization using Resource Guard, learn.microsoft.com, read 2026-12-30). The backup admin must obtain a time-limited role on the Resource Guard, which Azure Resource Manager checks before a protected operation runs (Multiuser authorization using Resource Guard, learn.microsoft.com, read 2026-12-30).

Cross-region restore provides recovery in a paired region. This separates recovery from a single region's availability.

Alerting and monitoring report job status, policy compliance, and security operations against vaults. Alerts surface failed jobs and suspicious changes. Azure Backup provides built-in Azure Monitor alerts for critical scenarios, among them deletion of backup data, disabling of soft delete, backup failures, and restore failures (Monitoring and Reporting solutions for Azure Backup, learn.microsoft.com, read 2026-12-30). That alerting and monitoring report policy compliance is unverified as of 30 December 2026: the monitoring pages read describe built-in alerts for job and security scenarios and reports for backup and restore activity, not reporting on policy compliance.

## Deployment and operations

Start from recovery objectives for each workload. Recovery time objective and recovery point objective drive the backup schedule and retention in each policy.

Choose the vault type that matches the workload. Use Recovery Services vaults and Backup vaults according to the resource being protected.

Enable immutability, soft delete, and multi-user authorization at vault setup, not after an incident. These controls protect you only when they are in place before the attack.

Separate the roles that manage backup from those that manage production. Grant Azure RBAC on vaults using least privilege.

Monitor job success and backup security alerts regularly. Investigate failed jobs and any attempt to weaken vault protections.

## Immutability, air-gap, and ransomware recovery

Immutable vaults are the core immutability control. The setting has three states: disabled, enabled (which can be switched off again), and enabled and locked, which uses write-once storage and cannot be disabled (Immutable vault for Azure Backup, learn.microsoft.com, read 2026-12-30). When locked, the setting cannot be reversed, so backups cannot be deleted or shortened before retention expires. That holds for the default option, where recovery points stay immutable for the policy retention; you can instead set immutability for a fixed duration, after which recovery points are no longer immutable though the policy still retains them (Immutable vault for Azure Backup, learn.microsoft.com, read 2026-12-30).

Soft delete and multi-user authorization together blunt the rogue-admin path. Soft delete keeps deleted data for a window, and MUA requires a second principal before protections can be removed. Disabling immutability is one of the critical operations a Resource Guard can protect for either vault type (Multiuser authorization using Resource Guard, learn.microsoft.com, read 2026-12-30). Microsoft describes the result as a logically air-gapped vault, combining tenant isolation, indelibility, authorization controls, and data encryption (Overview of security and cyber recovery in Azure Backup, learn.microsoft.com, read 2026-12-30).

Cross-region restore provides a geographically separate copy for recovery. Combined with immutability, it gives a protected copy away from the primary region. Azure Backup replicates backups to the paired region with geo-redundant storage, and cross-region restore lets you restore from the secondary region even when the primary has no outage (Backup vaults overview, learn.microsoft.com, read 2026-12-30).

Follow the 3-2-1-1-0 rule in cloud terms. Keep multiple copies across regions, with at least one immutable copy, and confirm zero recovery errors through testing.

Anomaly detection comes from the surrounding services. Use Microsoft Defender for Cloud and Azure Monitor alerts to flag mass deletions, suspicious restores, or attempts to disable soft delete. Azure Backup threat detection, in preview, uses Defender for Servers Plan 1 and Plan 2 alerts on the source virtual machine to flag potentially affected Azure VM backup recovery points, and does not itself scan the stored recovery points (Threat detection in Azure Backup with Microsoft Defender for Cloud integration (preview), learn.microsoft.com, read 2026-12-30). That Microsoft Defender for Cloud and Azure Monitor alerts flag suspicious restores is unverified as of 30 December 2026: the alert scenarios read cover deletion of backup data, disabling soft delete, and job failures, not restores flagged as suspicious.

Test restores on a schedule. Recover virtual machines, databases, and file shares into an isolated environment to confirm the recovery points are usable. The ransomware FAQ advises restoring to an isolated, secure environment, scanning the restored data for infection, and validating the workloads before returning them to production (Frequently asked questions - Protect backups from ransomware, learn.microsoft.com, read 2026-12-30).

## Adversary perspective

Because Azure Backup is the recovery of last resort, ransomware actors and rogue administrators treat it as something to neutralize before they detonate, and the vaults, their policies, and the identities over them are themselves an attack surface. The steps to lock the service down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Destroying recovery before impact (ATT&CK T1490, Inhibit System Recovery): with a stolen or malicious admin identity an attacker tries to delete recovery points or shorten retention before encrypting production. Soft delete keeps deleted data for a window, and a locked immutable vault cannot be weakened early, which blunts this path.
- Disabling the protections first (ATT&CK T1685, Disable or Modify Tools): the attacker's precursor step is to turn off soft delete or lower retention. Multi-user authorization requires a second principal to approve those sensitive changes, so one compromised account is not enough.
- Abusing the backup identity (ATT&CK T1078, Valid Accounts): over-broad Azure RBAC on vaults, or a compromised privileged account, lets an attacker alter policy or destroy copies ([CWE-269](https://cwe.mitre.org/data/definitions/269.html)).

### Residual risk and own exposure

Azure Backup cannot prevent a compromise and cannot recover workloads that were never enrolled, so unprotected resources are a silent gap. Azure Advisor flags virtual machines that are not backed up, so these gaps can be found and closed (Recovery Services vaults overview, learn.microsoft.com, read 2026-12-30). The service runs with high privilege over backup data, and backup software across the industry has been a notable exploitation target, so its control plane and the identities over it belong in the patch and monitoring scope.

### Why it matters

A tester probes whether soft delete can be disabled or retention weakened with the access at hand, and whether multi-user authorization is actually enforced. A defender alarms on attempts to disable soft delete, retention changes, and mass deletion as incidents in their own right. See [the ransomware defense reference](/RANSOMWARE_DEFENSE_REFERENCE.md) for how immutable and isolated copies fit, and [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md) for keeping the control itself in scope.

## Hardening and secure use

Give backups their own identity boundary. Separate the principals that run and manage backup from production administrators.

Apply least privilege through Azure RBAC. Grant only the backup and restore permissions required, and limit who can change or delete vaults.

Require multi-user authorization against a rogue administrator. MUA means a single compromised admin account cannot disable soft delete or destroy retained data without a second approval.

Treat the backup control plane as a top target. Missing authorization maps to CWE-862 Missing Authorization, excessive authorization maps to CWE-269 Improper Privilege Management, and embedded credentials map to CWE-798 Use of Hard-coded Credentials. Prefer managed identities over stored secrets. A Backup vault supports system-assigned and user-assigned managed identities for the access it needs (Backup vaults overview, learn.microsoft.com, read 2026-12-30).

Test restores as a security control. Confirm recovered data is clean and complete within the recovery time objective, and keep an audit trail of every restore.

## Where it fits in the program

Azure Backup is the corrective control after destructive exploitation in the cloud. It does not prevent a compromise. It assumes compromise is possible and keeps an immutable, recoverable copy.

Pair it with the preventive and detective controls in `/RANSOMWARE_DEFENSE_REFERENCE.md`. Those aim to stop or detect an attack, while Azure Backup provides recovery when they do not.

Place its objectives inside the continuity plan in `/CYBER_RESILIENCE_BCDR_REFERENCE.md`. Backup schedule, region strategy, and retention should follow the business impact analysis.

## Resources

- Azure Backup documentation
- Azure Backup immutable vault documentation
- Azure Backup soft delete documentation
- Azure Backup multi-user authorization documentation
- Azure Backup cross-region restore documentation
- Microsoft Learn, Azure Backup pages read for this review (learn.microsoft.com), read 2026-12-30:
  - What is the Azure Backup service?
  - Overview of security and cyber recovery in Azure Backup
  - Recovery Services vaults overview
  - Backup vaults overview
  - Support matrix for Azure Backup
  - Secure by default with soft delete for Azure Backup
  - Immutable vault for Azure Backup
  - Multiuser authorization using Resource Guard
  - Use Azure role-based access control to manage Azure Backup recovery points
  - Monitoring and Reporting solutions for Azure Backup
  - Threat detection in Azure Backup with Microsoft Defender for Cloud integration (preview)
  - Overview of Azure Disk Backup
  - Frequently asked questions - Protect backups from ransomware

## Related pages

- [Security platforms](/platforms/README.md)
- [Ransomware Defense & Resilience Reference](/RANSOMWARE_DEFENSE_REFERENCE.md)
- [Cyber Resilience & BCDR Reference](/CYBER_RESILIENCE_BCDR_REFERENCE.md)
- [Incident Response Reference Library](/INCIDENT_RESPONSE_REFERENCE.md)
- [AWS Backup](/platforms/aws-backup.md)
- [Microsoft Entra ID](/platforms/entra-id.md)
- [Veeam](/platforms/veeam.md)
