# Azure Native Security (Defender for Cloud, Sentinel, Policy, Firewall)

*Microsoft Azure · Native control plane for posture, detection, policy, network inspection, secrets, and patching*

Azure does not ship one security product. The native stack is a set of services that share Entra ID, Azure Resource Manager, and Log Analytics. [Microsoft Defender for Cloud](/tools/microsoft-defender-for-cloud.md) is the CNAPP (CSPM, workload plans, attack paths, and the integrated vulnerability scanner). [Microsoft Entra ID](/tools/entra-id.md) is the identity plane. This page is the rest of the control plane those two sit in, and how the pieces map onto vulnerability management and CTEM. Product names and SKUs move. Confirm the current name on the linked Microsoft Learn page before you buy or automate.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Vulnerability management leads, and the cloud security engineers who run Azure Native Security

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 8 min (1,949 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are working out what Azure Native Security can do to mitigate a vulnerability before the fix lands, you need its telemetry to show a mitigation is holding, or you need its official documentation and repositories

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Vulnerability-mitigation role](#vulnerability-mitigation-role), [Validation and telemetry](#validation-and-telemetry), [Documentation and repositories](#documentation-and-repositories)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Microsoft Defender for Cloud](/tools/microsoft-defender-for-cloud.md), [Microsoft Entra ID](/tools/entra-id.md), [CTEM Reference](/CTEM_REFERENCE.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-25, corrected the Defender pricing-list query to use value[], qualified the Update Manager no-charge waiver with its two conditions, and corrected the Activity Log caller for a denied deployment to the identity that started it (category Policy) ([#560](https://github.com/TeamStarWolf/TeamStarWolf/pull/560))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## Capabilities and architecture

**What each service is for**

| Service | Job | What it is not |
|---|---|---|
| Microsoft Defender for Cloud | Posture, workload alerts, attack paths, agentless and agent-based vulnerability assessment | The SIEM. Export alerts onward. |
| Microsoft Sentinel | Analytics rules, incidents, hunting, and Logic Apps playbooks on a Log Analytics workspace | A patching tool |
| Azure Policy | Deny, Audit, Modify, DeployIfNotExists, and AuditIfNotExists against Resource Manager | A runtime EDR |
| Azure Firewall | Hub firewall. Threat intelligence filtering on Standard. IDPS and TLS inspection on Premium. | A WAF. Application Gateway and Front Door carry the WAF. |
| Azure DDoS Protection | Volumetric protection for public IPs. A per-IP plan and a virtual-network plan. | An application-layer WAF |
| Azure Key Vault | Keys, secrets, and certificates. Prefer the Azure RBAC data-plane permission model. Turn on purge protection. | A general database |
| Azure Update Manager | Assess and install OS updates on Azure VMs and Arc-enabled machines | An application-dependency scanner |
| Defender EASM | Internet-facing asset discovery from seeds you supply | A substitute for an internal CMDB |
| Azure Bastion | RDP and SSH through the control plane, with no public IP on the VM | A user VPN |
| Azure Private Link | A private IP in your VNet for a PaaS service | A firewall rule |

**How it is wired.** Management groups hold Policy and Defender plans. Subscriptions hold resources. Diagnostic settings on the subscription ship the Activity Log to a Log Analytics workspace the workload team does not own. Sentinel is that workspace plus the SecurityInsights solution. Defender for Cloud continuous export sends alerts and recommendations to the same workspace or to an Event Hub. Arc extends Update Manager, Policy guest configuration, and Defender for Servers to machines outside Azure.

**What you pay for.** Foundational CSPM in Defender for Cloud is free. Defender plans, Sentinel ingestion, Firewall SKUs, DDoS plans, and Update Manager on Arc machines are billed separately. Defender for Servers Plan 2 includes Update Manager for those Arc servers, as the Defender for Cloud page records. That waiver applies where Plan 2 is enabled on the subscription hosting the Arc machine; an Arc machine reached only through a multicloud security connector is still billed (Update Manager FAQ, read December 2026). Model the bill before you enable every plan in every subscription.

**Integrations.** Entra ID for the identities Policy and Defender CIEM reason about. GitHub Advanced Security and Azure DevOps for the code-to-cloud path inside Defender CSPM. ServiceNow and Jira through Logic Apps. AWS and GCP connectors plus Arc for resources that are not Azure.

## Vulnerability-mitigation role

The native VM loop on Azure is: discover with Defender for Cloud inventory, Defender EASM, and Resource Graph; assess with the integrated vulnerability assessment and agentless scanning; prioritize with attack-path analysis and secure score, not with CVSS alone; mobilize with Update Manager for the OS fix and with Policy `DeployIfNotExists` or `Deny` for the misconfiguration; validate by a sub-assessment moving to Healthy and, for a control that should block, by an alert or a denied ARM call in the Activity Log.

A Healthy recommendation means the control is present. It does not mean an attacker tried it. That distinction is the CTEM validation stage, and it is written up in the [CTEM reference](/CTEM_REFERENCE.md).

**In a critical CVE.** Identify affected VMs and images from Defender vulnerability sub-assessments. Rank the ones on an attack path or with a public IP. Cut reachability with JIT VM access, an NSG change, or Firewall rules while Update Manager deploys the fix. Re-run the assessment. Close the finding only when the vulnerable package is gone.

## Adversary perspective

This control plane detects, governs, and records; it does not stand between the attacker and the workload, so an adversary treats it as something to blind, starve of coverage, or quietly live alongside. The services run with broad, privileged read through Azure Resource Manager and Entra ID, which makes their roles, policy, and logs a target in their own right. The detection and tuning guidance is in the "Validation and telemetry" section that follows.

### Evasion and tampering

- Blinding the plane: an attacker with sufficient RBAC can stop or redirect diagnostic settings, delete or stop ingestion into the Log Analytics workspace that Sentinel reads, disable Defender plans, or weaken Azure Policy assignments (ATT&CK T1685 Disable or Modify Tools, T1685.002 disable cloud logs), so the portal looks clean while activity continues.
- Coverage gaps: findings and alerts exist only where plans are enabled and subscriptions are onboarded; an unmanaged subscription, a workspace with no connector, or a resource outside policy scope is unseen.
- Blending in: attackers time activity to look like normal automation and management traffic, and detection is after the fact, not a preventive gate.

### Residual risk and own exposure

An alert or a non-compliant finding is not a fix: the exposure remains until someone remediates it, and preventive guardrails only bind where assigned. The plane holds privileged read and its findings map the weak spots ([CWE-862](https://cwe.mitre.org/data/definitions/862.html)), so the management roles, policy assignments, and log workspaces belong at the front of the patch and monitoring scope.

### Why it matters

Knowing that logging can be redirected, onboarding can be partial, and detection lags the event tells a tester where to look and a defender to monitor the monitors and protect the log and policy plane. See [the cloud security reference](/CLOUD_SECURITY_REFERENCE.md) for the control model and [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md) for turning findings into tracked remediation.

## Validation and telemetry

**Logs that prove the control ran**

- Activity Log: control-plane writes (`Microsoft.Authorization/policyAssignments/write`, `Microsoft.Security/pricings/write`, Key Vault management). Retained in the portal for 90 days. Diagnostic settings extend that.
- `securityresources` in Azure Resource Graph: assessments and sub-assessments. `properties.status.code` is Healthy, Unhealthy, or NotApplicable.
- SecurityAlert in the Log Analytics workspace, after Defender continuous export or the Sentinel connector.
- Sentinel: the SecurityInsights solution on the workspace, then analytics rules and incidents.
- Azure Firewall diagnostic logs (AzureFirewallApplicationRule, AzureFirewallNetworkRule, and the IDPS log on Premium) once you enable them. They are off until a diagnostic setting exists.
- Key Vault diagnostic logs for secret access. Management-plane Activity Log does not show data-plane reads.

**Presence checks**

Defender plans:

```bash
az security pricing list \
  --query "value[].{name:name, tier:pricingTier}" -o table
```

`Standard` means the paid plan is on. `Free` means only foundational CSPM for that resource type.

Policy assignments (enforcement mode Default means the effect is on; DoNotEnforce is a dry run):

```bash
az policy assignment list --query "[].{name:displayName, enforcement:enforcementMode}" -o table
```

Sentinel is present when the workspace carries the SecurityInsights solution:

```bash
az graph query -q "resources | where type =~ 'microsoft.operationsmanagement/solutions' | where name startswith 'SecurityInsights' | project name, resourceGroup"
```

Key Vault purge protection:

```bash
az keyvault show -n VAULT -g RG --query "{rbac:properties.enableRbacAuthorization, purge:properties.enablePurgeProtection, softDelete:properties.enableSoftDelete}"
```

Firewall SKU:

```bash
az network firewall show -g RG -n FW --query "{sku:sku.tier, threatIntel:threatIntelMode}"
```

**What "working" means**

- Configured: the plan tier is Standard, the Policy assignment enforcement mode is Default, the diagnostic setting exists.
- Effective for a vulnerability: the sub-assessment leaves Unhealthy after the patch, and Update Manager reports the machine compliant for that update.
- Effective for a guardrail: a denied deployment appears in the Activity Log (`status` Failed, category Policy; the caller is the identity that started the deployment). An Audit effect that stays green while the bad configuration exists is not enforcement.
- Effective for detection: a SecurityAlert or a Sentinel incident for the technique you expected. No alert during a quiet week does not prove the rule works.

Field names on SecurityAlert differ by workspace schema. Check them against the table in your workspace before you alert on a column.

**Logging gaps that look like a quiet tenant**

- The Activity Log in the portal is 90 days. A diagnostic setting on the subscription, aimed at a workspace the workload team does not own, is what you will have in month four.
- Firewall logs (application rule, network rule, threat intelligence, and the IDPS log on Premium) do not exist until that diagnostic setting exists. Threat intelligence mode `Alert` records a match. `Deny` blocks it. `Off` does neither.
- Key Vault data-plane reads are not in the Activity Log. They are in the Key Vault diagnostic category, and only after you enable it.
- A Policy assignment in `DoNotEnforce` evaluates and does not deny. Count it as a dry run.
- Defender continuous export and the Sentinel connector are two paths into the workspace. An alert that exists only in the Defender portal has not reached the incident queue.

## Differentiators

- Entra ID is the principal both Policy and Defender reason about, so a role assignment and a CIEM finding can name the same object.
- Policy `Deny` and `DeployIfNotExists` act at deployment time. A recommendation that stays `Unhealthy` does not stop the next identical deployment.
- Sentinel is an analytics layer on a Log Analytics workspace you choose. Defender alerts become incidents there without a second vendor SIEM, once the connector or the continuous export is on.
- Update Manager and Policy guest configuration extend to Arc machines, so the same mobilization path covers a server that is not an Azure VM. Defender for Servers Plan 2 includes Update Manager for those Arc servers, as the [Defender for Cloud page](/tools/microsoft-defender-for-cloud.md) records. The waiver needs Plan 2 on the Arc machine's subscription, and an Arc machine Defender sees only through a multicloud connector is still charged (Update Manager FAQ, read December 2026).

## Limitations

- `Free` in the pricing list is foundational CSPM for that resource type. Attack-path analysis and agentless scanning are paid plans. A tenant with every plan on `Free` does not have the vulnerability inventory this page describes.
- IDPS and TLS inspection are Firewall Premium. A Standard firewall does not gain them because threat intelligence is on.
- DDoS Protection has a per-IP plan and a virtual-network plan. The names and the meter have changed before. Read the pricing page for the plan you enable.
- Update Manager reports OS update compliance. It does not rebuild a container image or bump a library inside an application you compiled.
- Purge protection on a Key Vault, once set, stays set. Soft delete alone still allows a privileged caller to purge.
- An exemption is not a failed deployment. If the workload team can write `Microsoft.Authorization/policyExemptions`, they can step around a Deny without generating the Activity Log failure you are watching for.

## A reading against the frameworks

This mapping is the page's own reading, for routing a control to a catalog. It is not a Microsoft attestation.

| Catalog | Where these services sit |
|---|---|
| NIST CSF 2.0 | Identify: Resource Graph and Defender inventory. Protect: Policy Deny, Key Vault, Firewall. Detect: Defender plans and Sentinel. Respond: Logic Apps on an incident. |
| CIS Controls v8 | 1 and 2 inventory, 4 secure configuration, 7 continuous vulnerability management, 8 audit logs |
| ATT&CK mitigations | M1051 Update Software (Update Manager), M1030 Network Segmentation (Firewall and NSGs), M1047 Audit (Activity Log and diagnostic settings) |

## Documentation and repositories

- [Microsoft Defender for Cloud](https://learn.microsoft.com/en-us/azure/defender-for-cloud/defender-for-cloud-introduction)
- [Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/overview)
- [Azure Policy](https://learn.microsoft.com/en-us/azure/governance/policy/overview)
- [Azure Firewall](https://learn.microsoft.com/en-us/azure/firewall/overview)
- [Azure DDoS Protection](https://learn.microsoft.com/en-us/azure/ddos-protection/ddos-protection-overview)
- [Azure Key Vault](https://learn.microsoft.com/en-us/azure/key-vault/general/overview)
- [Azure Update Manager](https://learn.microsoft.com/en-us/azure/update-manager/overview)
- [Defender EASM](https://learn.microsoft.com/en-us/azure/external-attack-surface-management/overview)
- [Azure Bastion](https://learn.microsoft.com/en-us/azure/bastion/bastion-overview)
- [Azure Private Link](https://learn.microsoft.com/en-us/azure/private-link/private-link-overview)
- [Azure Landing Zones](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/)

Plan-level telemetry and the KQL for assessments are on the [Defender for Cloud tool page](/tools/microsoft-defender-for-cloud.md). Identity is on the [Entra ID tool page](/tools/entra-id.md).

## Current state

Checked against Microsoft Learn page titles in December 2026. SKU names for DDoS Protection and Firewall, and which Defender plan includes Update Manager, have changed before and will change again. Read the pricing page for the service you enable. This page does not claim a feature is in a given plan unless the Defender for Cloud page already records it.
