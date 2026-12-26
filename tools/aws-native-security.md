# AWS Native Security (Inspector / GuardDuty / Security Hub / Config)

*Amazon Web Services (AWS) · Cloud-native security services suite (CSPM/CWPP + vulnerability assessment + threat detection + patch orchestration)*

AWS's first-party security services collectively provide continuous vulnerability assessment (Inspector), threat detection (GuardDuty), unified findings aggregation and cloud risk/exposure management (Security Hub), and OS/application patch orchestration (Systems Manager Patch Manager) for AWS accounts and workloads. Rather than a single product, they are composable, account-native services that together cover the discover-assess-prioritize-mitigate-remediate lifecycle for AWS estates. They solve the problem of getting vulnerability, misconfiguration, and threat visibility plus remediation for cloud workloads without deploying third-party agents everywhere. How the same services sit on a CTEM cycle, next to the Azure and GCP suites, is in the [CTEM reference](/CTEM_REFERENCE.md). The landing-zone placement is in [Cloud Architecture](/CLOUD_ARCHITECTURE_REFERENCE.md).

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Vulnerability management leads, and the cloud security engineers who run AWS Native Security

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 12 min (2,858 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are working out what AWS Native Security can do in the first days of a critical CVE, you need its telemetry to show a mitigation is holding, or you need its official documentation and repositories

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Vulnerability-mitigation role](#vulnerability-mitigation-role), [Validation & telemetry](#validation-amp-telemetry), [Documentation & repositories](#documentation-amp-repositories)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[CTEM Reference](/CTEM_REFERENCE.md), [Cloud Architecture Reference](/CLOUD_ARCHITECTURE_REFERENCE.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-25, corrected billing units for Inspector, GuardDuty and Patch Manager, added trial lengths, dated the GuardDuty EKS support to 17 June 2025, the Security Hub no-charge change to 16 December 2026, and Inspector fix pull requests to 19 November 2026 ([#558](https://github.com/TeamStarWolf/TeamStarWolf/pull/558))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## Capabilities & architecture

**Core capabilities**
- Amazon Inspector: continuous, automated vulnerability scanning of EC2 instances, container images in Amazon ECR, Lambda functions and Lambda layers, and (expanded) code repositories; CVE matching against OS packages and programming-language dependencies; Inspector risk score (contextualized CVSS factoring network reachability and exploitability); agentless EC2 scanning option via EBS snapshots in addition to SSM-agent-based scanning
- Amazon GuardDuty: agentless threat detection from VPC Flow Logs, DNS logs, CloudTrail management/data events; Malware Protection; S3 Protection; EKS/Kubernetes Protection; RDS Protection; Lambda Protection; Runtime Monitoring (agent-based) for EC2/ECS/EKS; GuardDuty Extended Threat Detection correlating multi-stage attack sequences (EKS support added June 17, 2025)
- AWS Security Hub: aggregation and normalization of findings (ASFF format) from Inspector, GuardDuty, Macie, IAM Access Analyzer, and partners; security standards/compliance checks (CIS AWS Foundations, AWS Foundational Security Best Practices, PCI DSS, NIST 800-53); the re-launched exposure-based Security Hub (generally available December 2, 2025, announced at re:Invent 2025) adding automated correlation of threats+vulnerabilities+misconfigurations, attack path visualization, and asset inventory
- AWS Systems Manager Patch Manager: patch baselines (approval rules by classification/severity/age plus explicit approve/reject lists), patch groups (PatchGroup tag), maintenance windows for scheduling, AWS-RunPatchBaseline document in scan-only or scan-and-install modes, override lists in S3, patch compliance reporting, cross-platform (Windows/Linux/macOS) and hybrid/on-prem/multicloud via SSM Agent
- AWS Macie (data security), IAM Access Analyzer, and AWS Config (configuration drift/compliance) feed Security Hub as adjacent posture signals

**Architecture & deployment.** Cloud-native, account-resident AWS services enabled per-region and aggregated via AWS Organizations (delegated administrator model) for multi-account estates. GuardDuty is primarily agentless (log-based) with an optional runtime agent; Inspector uses the SSM Agent for EC2 or agentless EBS-snapshot scanning and scans ECR/Lambda from the control plane; Patch Manager requires the SSM Agent plus an instance profile with AmazonSSMManagedInstanceCore. Data stays within AWS; findings flow into Security Hub as the single pane. Security Hub has expanded to multicloud (native Azure resource monitoring announced July 7, 2026, and Google Cloud Platform monitoring announced November 17, 2026) and GovCloud (US) regions (US-East and US-West, March 30, 2026).

**Editions & licensing.** Consumption/usage-based pricing per service, no seats. Inspector bills by the average number of EC2 instances and of Lambda functions scanned in the month, and per ECR container image for the first scan on push and for each rescan. GuardDuty bills CloudTrail management event analysis per million events, VPC Flow Logs and DNS query log analysis per GB, and Runtime Monitoring by the vCPUs of the protected workloads.

Security Hub is now two services. Security Hub CSPM, the posture and standards service, is priced by security checks, finding ingestion events and automation rule evaluations per month. AWS Security Hub, the unified console, aggregates findings from CSPM, GuardDuty and Inspector in OCSF format at no additional charge in commercial Regions; outside them those core capabilities come only with the Essentials plan.

The optional paid Essentials plan adds correlation, exposure findings, attack paths, inventory, network scanning, unused-access findings and Azure and Google Cloud coverage at one resource-based price with a 30-day free trial; it includes, at one per-resource price, Amazon Inspector's vulnerability scanning of EC2 instances, ECR container images and Lambda functions along with its CIS benchmark assessments, plus Security Hub CSPM, so Essentials accounts do not enable or pay for Inspector or CSPM separately. Optional capabilities stay separately metered as add-ons (Lambda code scanning powered by Inspector, EC2 AMI scanning, and threat analytics powered by GuardDuty), and GuardDuty and Inspector capabilities that no Security Hub plan includes keep their own service billing. Accounts without Essentials are billed by Inspector and Security Hub CSPM directly. A separate Extended plan offers curated partner solutions, priced per partner.

Systems Manager Patch Manager has no additional charge on Amazon EC2 instances. On hybrid and multicloud nodes, patching that relies on Run Command is charged per invocation: AWS removed the Advanced Instances Tier on June 30, 2026, and per-use pricing for Run Command on those nodes is effective from September 30, 2026. The Generate Report option runs an Automation document, which is billed at Automation pricing. Free trials run 30 days for GuardDuty and 15 days for Amazon Inspector; Inspector's Azure and Google Cloud scanning has its own 30-day trial, and CIS Benchmark assessments and on-demand AMI scans are outside the 15-day trial.

**Key integrations.** Security Hub as native aggregation hub (ASFF); Amazon EventBridge for automation and SOAR/ticketing hand-off; AWS Organizations for multi-account governance; Third-party SIEM/SOAR (Splunk, Sumo Logic, Datadog); ITSM (ServiceNow, Jira) via EventBridge/partners; Inspector findings consumable by Wiz and other CNAPPs; Chainguard/hardened images reduce Inspector/ECR findings; CloudWatch, S3 (compliance exports), Lambda (automated remediation).

**Differentiators**
- Deepest native integration with AWS control plane - no third-party agent sprawl, uses existing SSM Agent and log sources
- Largely agentless posture (GuardDuty log-based, Inspector EBS-snapshot and ECR/Lambda control-plane scanning) lowering operational friction
- Inspector risk score contextualizes CVSS with network reachability and exploit data, reducing noise
- Patch Manager closes the loop to actual remediation natively - rare among cloud-native security tools which usually stop at detection
- Pay-as-you-go consumption model with no upfront licensing; tight IAM and Organizations governance

**Limitations & considerations**
- AWS-centric: native depth is for AWS workloads; multicloud/on-prem coverage is comparatively shallow despite the 2026 additions of native Azure and Google Cloud monitoring
- Multiple services must be composed and governed individually; no single turnkey CNAPP experience out of the box compared to Wiz/Defender for Cloud
- Consumption pricing can be unpredictable at scale (GuardDuty log-volume costs, Security Hub CSPM per-finding/per-check fees)
- Inspector agentless EBS scanning and runtime coverage have gaps vs dedicated CWPP; container runtime depth weaker than specialist CNAPPs
- No true virtual-patching/WAF-rule generation inside these services (AWS WAF/Shield are separate); mitigation is via network controls and patch orchestration, not inline shielding
- Cross-account/region aggregation requires disciplined Organizations and delegated-admin setup

## Vulnerability-mitigation role

Acts across the full detect-and-remediate axis within AWS. Inspector continuously discovers and assesses CVEs and scores exploitability/reachability so teams can prioritize; Security Hub correlates those vulnerabilities with misconfigurations and active GuardDuty threats to surface genuinely exploitable exposure (attack paths) during the patch window; Systems Manager Patch Manager is the actual remediation/virtual-patch-adjacent control, pushing approved patches through maintenance windows or applying tightened patch baselines fast. In the pre-patch window, compensating mitigation is achieved via security-group/NACL changes, AWS WAF/Shield rules (separate services), SSM automation to isolate or reconfigure, and GuardDuty-triggered EventBridge response - reducing reachability and detecting exploitation until the patch lands.

**VM lifecycle:** Discover · Assess/Scan · Prioritize · Mitigate · Remediate/Patch · Validate · Monitor/Detect

**Framework mapping:** NIST CSF 2.0: Identify (asset/vuln inventory - Inspector, Config), Protect (Patch Manager, baselines), Detect (GuardDuty, Security Hub), Respond (EventBridge automation); CIS Controls v8: 1-2 (inventory), 4 (secure config), 7 (continuous vulnerability management - Inspector), 8 (audit logs - GuardDuty), 12 (network), 13 (monitoring); MITRE ATT&CK mitigations: M1051 Update Software (Patch Manager), M1030 Network Segmentation (SGs/NACLs), M1047 Audit, M1049 Antivirus/Antimalware (GuardDuty Malware Protection), M1026 Privileged Account Management (IAM Access Analyzer)

**In a critical-CVE scenario.** First 24-72h of a critical internet-facing-app CVE: Inspector re-scans EC2/ECR/Lambda to identify every affected package and image across accounts; Security Hub exposure view (and attack-path visualization) ranks which affected assets are internet-reachable and already targeted by GuardDuty, producing a prioritized remediation list. As compensating mitigation, tighten security groups/NACLs and add AWS WAF rules to cut reachability, and enable/verify GuardDuty Runtime Monitoring to detect exploitation. Then build or update a Patch Manager baseline approving the fix, target the affected patch group, and push it via an emergency maintenance window in scan-and-install mode; Inspector re-scan and Security Hub compliance checks validate closure.

## Adversary perspective

These services detect, assess, and aggregate risk; they do not stand between the attacker and the workload, so an adversary treats them as something to blind, starve of coverage, or quietly live alongside. They also run with broad, privileged read across the account, which makes their roles and findings a target in their own right. The detection and tuning guidance is in the "Validation & telemetry" section that follows.

### Evasion and tampering

- Blinding the service: an attacker with sufficient IAM can disable GuardDuty, suppress or archive findings, stop Inspector scans, or delete the Config recorder and CloudTrail trail they feed on (ATT&CK T1685 Disable or Modify Tools, T1685.002 disable cloud logs), so the console looks clean while activity continues.
- Coverage gaps: findings exist only where the services are enabled and the member accounts are enrolled; a region, account, or resource type left out of the delegated-admin configuration is simply unseen, and agentless assessment can miss what only shows at runtime.
- Blending with scans: attackers time enumeration and access to look like normal assessment and automation traffic, and GuardDuty is detective, not preventive, so a finding is after the fact.

### Residual risk and own exposure

A finding is not a fix: these services surface misconfiguration, vulnerable software, and suspicious behavior, but the exposure remains until someone remediates it, and prioritization still depends on the operator. The services hold privileged read across the estate and their findings reveal exactly where the weak spots are ([CWE-862](https://cwe.mitre.org/data/definitions/862.html)), so their IAM roles, delegated-admin account, and finding stores belong in the patch and monitoring scope.

### Why it matters

Knowing that detection can be disabled, enrollment can be incomplete, and findings lag the event tells a tester where to look and a defender to monitor the monitors and protect the finding plane. See [the cloud security reference](/CLOUD_SECURITY_REFERENCE.md) for the control model and [the vulnerability management reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md) for turning findings into tracked remediation.

## Validation & telemetry

**Log sources**
- Amazon Inspector v2: continuously scans ECR images, EC2 (via SSM agent), Lambda for CVEs; findings via console/ListFindings API, EventBridge (source aws.inspector2, detail-type 'Inspector2 Finding'), and into Security Hub.
- Security Hub CSPM: aggregation layer that normalizes Inspector/GuardDuty/Macie/control-checks into ASFF (AWS Security Finding Format); re-emits to EventBridge detail-type 'Security Hub Findings - Imported' (one finding per event in detail.findings[]).
- GuardDuty: analyzes CloudTrail mgmt+data events, VPC Flow Logs, DNS logs, EKS audit logs, and (Runtime Monitoring) an eBPF agent; findings via API and EventBridge (source aws.guardduty, detail-type 'GuardDuty Finding').
- AWS Config: records configuration items, evaluates managed/custom rules and conformance packs (ComplianceType COMPLIANT|NON_COMPLIANT|INSUFFICIENT_DATA); delivers snapshots/history to S3, notifications to SNS, events to EventBridge.
- CloudTrail: control-plane audit log (management events always on, data events opt-in) to S3/CloudWatch Logs; also GuardDuty's primary input.
- SIEM collection: EventBridge->Firehose/Lambda, S3 pull, CloudWatch Logs subscription, Splunk Add-on for AWS; Security Hub findings also map to OCSF via the Security Lake integration.
- VERIFIED: aws.inspector2 'Inspector2 Finding' and aws.guardduty 'GuardDuty Finding' detail-types; Security Hub->ASFF normalization; Config ComplianceType enum; CloudTrail eventSource config.amazonaws.com for Config writes.

**Telemetry format / transport.** JSON throughout: ASFF JSON (Security Hub), service-native JSON (Inspector2/GuardDuty EventBridge detail), CloudTrail JSON records (gzip in S3), Config configuration-item/compliance-change JSON. Transport: EventBridge, S3, CloudWatch Logs, SNS. Security Hub findings also map to OCSF 1.x Parquet via Security Lake.

**Control-presence check (present & configured?).** Inspector: `aws inspector2 batch-get-account-status` -> state.status ENABLED and resourceState.ec2/ecr/lambda ENABLED; per-host coverage `aws inspector2 list-coverage` (SCANNED vs SSM unreachable). Security Hub: `aws securityhub describe-hub` + get-enabled-standards. GuardDuty: `aws guardduty list-detectors` then `get-detector --detector-id <id>` -> Status ENABLED and each Feature (CloudTrail/DNS/FlowLogs/RuntimeMonitoring) ENABLED. Config: `aws configservice describe-configuration-recorder-status` -> recording=true,lastStatus=SUCCESS, plus describe-config-rules/describe-conformance-pack-compliance. CloudTrail: `aws cloudtrail get-trail-status` -> IsLogging=true and get-event-selectors for data events. Agent health: `aws ssm describe-instance-information` PingStatus=Online for Inspector EC2 + GuardDuty runtime coverage status.

**Validation signals (actually working?)**
- CONFIGURED: recorder/detector ENABLED, Config rule present, trail IsLogging=true.
- EFFECTIVE (Inspector): finding status NEW->CLOSED with fixAvailable and resource installedVersion >= fixedInVersion after patch: CVE actually remediated, not just reported.
- EFFECTIVE (Config): rule ComplianceType flips NON_COMPLIANT->COMPLIANT and, if auto-remediation attached, a CloudTrail StartAutomationExecution of the SSM document (e.g. AWS-ConfigureS3BucketPublicAccessBlock): enforcement fired.
- EFFECTIVE (Security Hub): finding Workflow.Status RESOLVED and Compliance.Status PASSED.
- EFFECTIVE (GuardDuty): an exploitation/recon finding against the host (detective only) plus, if paired with EventBridge->Lambda, a quarantine-SG action logged in CloudTrail: that is the actual block.
- Distinguish: Inspector/Config prove the mitigation is PRESENT; a closed finding + patched version + executed-remediation CloudTrail event prove it WORKED.

**Key events / fields / tables / APIs**
- ASFF (Security Hub): Findings[].Vulnerabilities[].Id (CVE), .VulnerablePackages[].Name/Version, .FixAvailable; Compliance.Status (PASSED|FAILED|WARNING|NOT_AVAILABLE); Workflow.Status (NEW|NOTIFIED|RESOLVED|SUPPRESSED); RecordState; ProductName.
- Inspector2 EventBridge: detail.findingArn, detail.status, detail.packageVulnerabilityDetails.vulnerabilityId (CVE), .vulnerablePackages[].version/fixedInVersion, detail.inspectorScore.
- GuardDuty: detail.type (e.g. Recon:EC2/PortProbeUnprotectedPort, CryptoCurrency:EC2/BitcoinTool.B, Execution:Runtime/*), detail.severity (numeric; >=7 high/critical), detail.service.action.*, detail.resource.resourceType.
- Config: configRuleName, newEvaluationResult.complianceType, resourceId, configRuleInvokedTime.
- CloudTrail: eventSource, eventName, userIdentity.arn, requestParameters, responseElements, errorCode (AccessDenied = effective-block signal).
- Splunk CIM mapping: Vulnerabilities (Inspector), Intrusion_Detection (GuardDuty), Change/Compliance (Config), Authentication/Change (CloudTrail) via the Splunk Add-on for AWS.

**Example queries**

*Presence: confirm GuardDuty detector + all data sources/runtime monitoring enabled* (CLI)

```
aws guardduty list-detectors --query DetectorIds[0] --output text | xargs -I{} aws guardduty get-detector --detector-id {} --query '{Status:Status,Features:Features[].{Name:Name,Status:Status}}'
```

*Validation: Inspector CVE findings now CLOSED with fix applied (mitigation worked) vs still open* (SPL)

```spl
index=aws sourcetype="aws:securityhub:finding" ProductName="Inspector" | spath Vulnerabilities{}.Id output=cve | eval status=coalesce('Workflow.Status',RecordState) | stats latest(status) as status latest(FixAvailable) as fix by cve, Resources{}.Id | search status IN ("ARCHIVED","RESOLVED")
```

*Validation: prove Config rule enforcement: resources flipped to COMPLIANT + remediation ran in CloudTrail* (CLI)

```
aws configservice get-compliance-details-by-config-rule --config-rule-name <rule> --compliance-types COMPLIANT && aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=StartAutomationExecution
```

**How it mitigates (mechanism).** Config enforcement (non-compliant resource auto-remediated by an attached SSM Automation document, removing the exposure) and Inspector patch verification (installedVersion advancing past fixedInVersion removes CVE reachability) are the observable mitigations; GuardDuty is detective and only becomes a block when its finding triggers an EventBridge->Lambda isolation action, itself logged in CloudTrail.

**Logging gotchas**
- Inspector EC2 scanning needs a healthy SSM agent: hosts without it show UNSCANNED coverage, so an empty finding list can be a blind spot, not a clean host.
- GuardDuty is detection-only by default (no inline prevention).
- CloudTrail data events (S3 object-level, Lambda invoke) are OFF unless explicitly selected: data-plane exploitation can be invisible.
- Config records only enabled resource types; INSUFFICIENT_DATA rolls a conformance pack up as effectively compliant.
- Security Hub finding updates are throttled/deduplicated (UpdatedAt may lag); CloudTrail->S3 delivery can lag ~15 min, so real-time validation should use the EventBridge stream.
- Check specific type strings (for example Execution:Runtime/ReverseShell) against the [GuardDuty Runtime Monitoring finding types](https://docs.aws.amazon.com/guardduty/latest/ug/findings-runtime-monitoring.html) reference before alerting on them; the list grows as AWS adds detections.

## Documentation & repositories

_Official documentation & manuals_
- [Amazon Inspector User Guide](https://docs.aws.amazon.com/inspector/latest/user/what-is-inspector.html)
- [Amazon GuardDuty User Guide](https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html)
- [AWS Security Hub User Guide](https://docs.aws.amazon.com/securityhub/latest/userguide/what-is-securityhub.html)
- [AWS Config Developer Guide](https://docs.aws.amazon.com/config/latest/developerguide/WhatIsConfig.html)
- [AWS Prescriptive Guidance: Configure AWS security services (vulnerability management)](https://docs.aws.amazon.com/prescriptive-guidance/latest/vulnerability-management/configure-aws-security-services.html)

_API & developer docs_
- [Amazon Inspector2 API Reference](https://docs.aws.amazon.com/inspector/v2/APIReference/Welcome.html)
- [Amazon GuardDuty API Reference](https://docs.aws.amazon.com/guardduty/latest/APIReference/Welcome.html)
- [AWS Security Hub API Reference](https://docs.aws.amazon.com/securityhub/1.0/APIReference/Welcome.html)
- [AWS Config API Reference](https://docs.aws.amazon.com/config/latest/APIReference/Welcome.html)
- [AWS provider (hashicorp/aws) Terraform docs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs)
- [AWS SDK for Python (Boto3) documentation](https://boto3.amazonaws.com/v1/documentation/api/latest/index.html)

_GitHub (official)_
- [aws-samples org](https://github.com/aws-samples)
- [amazon-guardduty-multiaccount-scripts](https://github.com/aws-samples/amazon-guardduty-multiaccount-scripts)
- [Automated Security Response on AWS (Security Hub remediation solution)](https://github.com/aws-solutions/automated-security-response-on-aws)
- [AWS Config Rules (awslabs)](https://github.com/awslabs/aws-config-rules)
- [aws org (official)](https://github.com/aws)

_Community / integration / detection repos_
- [Prowler (AWS/multi-cloud security assessment, maps to Security Hub)](https://github.com/prowler-cloud/prowler)
- [ScoutSuite (NCC Group multi-cloud auditing)](https://github.com/nccgroup/ScoutSuite)
- [Steampipe AWS Compliance mod](https://github.com/turbot/steampipe-mod-aws-compliance)
- [Cloud Custodian (policy-as-code / Config-style rules)](https://github.com/cloud-custodian/cloud-custodian)

_Learning & reference_
- [AWS Workshop Studio catalog (Security Hub/GuardDuty workshops)](https://catalog.workshops.aws/)
- [AWS Skill Builder](https://skillbuilder.aws/)
- [AWS Security Blog](https://aws.amazon.com/blogs/security/)
- [AWS Security Maturity Model](https://maturitymodel.security.aws.dev/)

> Note: Doc landing URLs are the long-stable AWS entry points (Inspector = Inspector2/v2; Config lives under the Developer Guide). IMPORTANT: Security Hub now has two variants: classic Security Hub CSPM (ASFF format, APIReference 1.0) and the newer Security Hub (OCSF); confirm which your account uses before wiring automation. The aws-samples GuardDuty multi-account repo and aws-solutions ASR repo are the canonical official examples. AWS documentation is served from docs.aws.amazon.com.

## Current state (2025-26)

Security Hub was re-launched as an exposure-based risk management service with automated correlation, attack path visualization and asset inventory, generally available December 2, 2025 (announced at re:Invent 2025). GuardDuty Extended Threat Detection added Amazon EKS support on June 17, 2025; GuardDuty AI Protection for AWS AI workloads (including Amazon Bedrock and Amazon SageMaker) launched July 14, 2026. Security Hub reached AWS GovCloud (US-East/US-West) on March 30 2026 and added native multicloud monitoring for misconfiguration/vulnerability discovery (Microsoft Azure on July 7, 2026 and Google Cloud Platform on November 17, 2026). On December 16, 2026, AWS made the Security Hub core capabilities (the unified console and OCSF findings aggregation across accounts and Regions, automation rules, and Jira Cloud and ServiceNow ticketing) available at no additional charge and the Essentials plan optional, in all commercial Regions where Security Hub is available; the services that generate the findings (GuardDuty, Inspector, Security Hub CSPM, Macie) are still billed.

Inspector's generative-AI code remediation for Lambda code scanning dates from November 2023; Inspector Code Security added automatic fix pull requests, for high-confidence fixes to SAST findings, in public preview on November 19, 2026. No ownership change - all first-party AWS.

---
*Generic reference. Confirm product facts, event IDs, fields and URLs against current vendor sources. Descriptive, not an endorsement.*
