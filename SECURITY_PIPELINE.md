# Enterprise Security Pipeline

> A stage-by-stage model for building and operating enterprise security controls, from identity governance through detection and response. Each stage maps to NIST 800-53 control families, vendor tooling, and ATT&CK coverage.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Security architects and program leads building an enterprise control stack

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 6 min (1,482 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are planning or maturing an enterprise security stack stage by stage, you are picking open-source vs commercial tooling for a control area, or you are mapping vendors to NIST 800-53 controls and ATT&CK techniques

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Pipeline Overview](#pipeline-overview), [Enterprise Security Tool Integration Map](#enterprise-security-tool-integration-map), [Incident Response Pipeline Integration](#incident-response-pipeline-integration)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Controls Mapping](CONTROLS_MAPPING.md), [Coverage Gap Analysis](scores/coverage_gaps.md), [Black Hat Arsenal Crosswalk](research/BLACK_HAT_ARSENAL_CROSSWALK.md), [Coverage Schema](COVERAGE_SCHEMA.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-10-13, tactic coverage table replaced with the figures of the generated coverage report ([#120](https://github.com/TeamStarWolf/TeamStarWolf/pull/120), ATT&CK v19.2)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

---

## Pipeline Overview

```
Stage 1          Stage 2          Stage 3          Stage 4          Stage 5          Stage 6
Governance   →   Identity &   →   Endpoint &   →   Network &    →   Visibility &  →  Data &
& Risk           Access Mgmt      Workload         Boundary         Detection        Cloud
(GRC)            (IAM/PAM)        (EDR/AV)         (FW/ZT/Email)    (SIEM/SOAR)      (DSPM/CSPM)
```

Each stage builds on the previous. Gaps in Stage 2 (identity) compound into Stage 5 (detection): attackers abuse valid credentials that detections never see as anomalous.

---

## Stage 1: Governance, Risk & Compliance

Goal: Establish the policy, risk management, and compliance baseline that all other stages operate within.

### Core Controls (NIST 800-53)
| Control | Description |
|---|---|
| PL-1 | Policy and Procedures |
| RA-3 | Risk Assessment |
| CA-2 | Control Assessments |
| CA-7 | Continuous Monitoring |
| PM-9 | Risk Management Strategy |
| PM-30 | Supply Chain Risk Management |

### Vendor Tooling
| Category | Open Source | Commercial |
|---|---|---|
| GRC Platform | [OpenRMF](https://www.openrmf.io/), [OSCAL](https://pages.nist.gov/OSCAL/) | ServiceNow GRC, RSA Archer |
| Compliance Automation | [Wazuh](https://wazuh.com/) | Drata, Vanta, Thoropass |
| Risk Quantification | None | RiskLens, Safe Security |
| Policy Management | [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks) | OneTrust, LogicGate |

### Key Frameworks
- NIST Cybersecurity Framework (CSF) 2.0: Govern, Identify, Protect, Detect, Respond, Recover
- NIST RMF (SP 800-37): Authorization and continuous monitoring lifecycle
- ISO 27001: ISMS certification
- SOC 2: Trust services criteria for SaaS/cloud providers

### Discipline Pages
- [Governance, Risk & Compliance](disciplines/governance-risk-compliance.md)
- [Privacy Engineering](disciplines/privacy-engineering.md)

---

## Stage 2: Identity & Access Management

Goal: Ensure every user, device, and workload authenticates strongly, has only the access it needs, and that privileged access is tightly controlled.

### Core Controls (NIST 800-53)
| Control | Description |
|---|---|
| AC-2 | Account Management |
| AC-3 | Access Enforcement |
| AC-5 | Separation of Duties |
| AC-6 | Least Privilege |
| IA-2 | Identification and Authentication |
| IA-5 | Authenticator Management |
| IA-8 | Non-Organizational User Authentication |

### ATT&CK Coverage
Techniques mitigated: T1078 (Valid Accounts), T1110 (Brute Force), T1556 (Modify Authentication Process), T1621 (MFA Request Generation), T1098 (Account Manipulation), T1550 (Use Alternate Authentication Material), T1558 (Steal or Forge Kerberos Tickets)

### Vendor Tooling
| Category | Tool / Vendor |
|---|---|
| Identity Provider (IdP) | [Microsoft Entra ID](https://www.microsoft.com/en-us/security/business/identity-access/microsoft-entra-id), [Okta](https://okta.com/) |
| Privileged Access Management | [CyberArk](https://www.cyberark.com/), [BeyondTrust](https://www.beyondtrust.com/), [HashiCorp Vault](https://www.vaultproject.io/) |
| MFA / Passwordless | [Duo](https://duo.com/), [Yubico](https://www.yubico.com/) |
| AD Security | [BloodHound Enterprise](https://bloodhoundenterprise.io/), [Semperis](https://www.semperis.com/) |
| CIEM | [Ermetic](https://ermetic.com/), [Sonrai Security](https://sonraisecurity.com/) |

### Navigator Layer
Load the [Identity & Access Stage Layer](https://mitre-attack.github.io/attack-navigator/#layerURL=https://raw.githubusercontent.com/TeamStarWolf/TeamStarWolf/main/navigator/stages/stage2_identity_access.json) in ATT&CK Navigator.

### Discipline Pages
- [Identity & Access Management](disciplines/identity-access-management.md)

---

## Stage 3: Endpoint & Workload Protection

Goal: Prevent, detect, and respond to threats on endpoints, servers, and cloud workloads.

### Core Controls (NIST 800-53)
| Control | Description |
|---|---|
| SI-3 | Malicious Code Protection |
| SI-7 | Software, Firmware, and Information Integrity |
| CM-7 | Least Functionality |
| CM-8 | System Component Inventory |
| SC-3 | Security Function Isolation |
| SC-39 | Process Isolation |

### ATT&CK Coverage
Techniques mitigated: T1059 (Command and Scripting Interpreter), T1055 (Process Injection), T1486 (Data Encrypted for Impact), T1566 (Phishing), T1547 (Boot/Logon Autostart), T1543 (Create/Modify System Process), T1053 (Scheduled Task/Job), T1685 (Disable or Modify Tools), T1490 (Inhibit System Recovery)

### Vendor Tooling
| Category | Tool / Vendor |
|---|---|
| EDR / XDR | [CrowdStrike Falcon](https://www.crowdstrike.com/), [SentinelOne](https://www.sentinelone.com/), [Microsoft Defender for Endpoint](https://www.microsoft.com/en-us/security/business/endpoint-security/microsoft-defender-endpoint) |
| Open Source EDR | [Wazuh](https://wazuh.com/), [Velociraptor](https://www.velocidex.com/) |
| Application Control | Carbon Black App Control |
| Vulnerability Scanning | [Tenable](https://www.tenable.com/), [Qualys](https://www.qualys.com/) |

### Navigator Layer
Load the [EDR / Endpoint Layer](https://mitre-attack.github.io/attack-navigator/#layerURL=https://raw.githubusercontent.com/TeamStarWolf/TeamStarWolf/main/navigator/vendors/edr_crowdstrike_sentinelone.json) in ATT&CK Navigator.

### Discipline Pages
- [Malware Analysis](disciplines/malware-analysis.md)
- [Vulnerability Management](disciplines/vulnerability-management.md)
- [DevSecOps](disciplines/devsecops.md)
- [Supply Chain Security](disciplines/supply-chain-security.md)

---

## Stage 4: Network & Boundary

Goal: Control traffic flows, enforce Zero Trust network segmentation, filter threats at the perimeter, and protect email.

### Core Controls (NIST 800-53)
| Control | Description |
|---|---|
| SC-7 | Boundary Protection |
| SC-8 | Transmission Confidentiality and Integrity |
| AC-17 | Remote Access |
| AC-20 | Use of External Information Systems |
| SI-8 | Spam Protection |
| SC-5 | Denial-of-Service Protection |

### ATT&CK Coverage
Techniques mitigated: T1021 (Remote Services), T1133 (External Remote Services), T1048 (Exfiltration Over Alt Protocol), T1071 (Application Layer Protocol), T1040 (Network Sniffing), T1557 (Adversary-in-the-Middle), T1090 (Proxy), T1566 (Phishing, Email), T1114 (Email Collection)

### Vendor Tooling
| Category | Tool / Vendor |
|---|---|
| Next-Gen Firewall | [Palo Alto Networks NGFW](https://www.paloaltonetworks.com/network-security/next-generation-firewall), [Fortinet FortiGate](https://www.fortinet.com/products/next-generation-firewall) |
| Zero Trust Network Access | [Zscaler ZIA/ZPA](https://www.zscaler.com/), [Cloudflare Access](https://www.cloudflare.com/zero-trust/products/access/) |
| Email Security | [Proofpoint](https://www.proofpoint.com/), [Mimecast](https://www.mimecast.com/) |
| DNS Security | [Cisco Umbrella](https://umbrella.cisco.com/), [Infoblox](https://www.infoblox.com/) |
| NDR | [Darktrace](https://www.darktrace.com/), [ExtraHop](https://www.extrahop.com/) |
| Open Source | [Zeek](https://zeek.org/), [Suricata](https://suricata.io/) |

### Navigator Layers
- [Network & Boundary Stage Layer](https://mitre-attack.github.io/attack-navigator/#layerURL=https://raw.githubusercontent.com/TeamStarWolf/TeamStarWolf/main/navigator/stages/stage4_network_boundary.json)
- [Network / ZT Vendor Layer](https://mitre-attack.github.io/attack-navigator/#layerURL=https://raw.githubusercontent.com/TeamStarWolf/TeamStarWolf/main/navigator/vendors/network_zscaler_paloalto.json)
- [Email Security Vendor Layer](https://mitre-attack.github.io/attack-navigator/#layerURL=https://raw.githubusercontent.com/TeamStarWolf/TeamStarWolf/main/navigator/vendors/email_proofpoint_mimecast_defender.json)

### Discipline Pages
- [Network Security](disciplines/network-security.md)
- [Cryptography & PKI](disciplines/cryptography-pki.md)

---

## Stage 5: Visibility, Detection & Operations

Goal: Aggregate logs, correlate events, detect adversary behavior, and orchestrate response across the environment.

### Core Controls (NIST 800-53)
| Control | Description |
|---|---|
| AU-2 | Event Logging |
| AU-6 | Audit Record Review, Analysis, and Reporting |
| IR-4 | Incident Handling |
| IR-5 | Incident Monitoring |
| SI-4 | System Monitoring |
| RA-5 | Vulnerability Monitoring and Scanning |

### ATT&CK Coverage
Techniques mitigated: T1078 (Valid Accounts, anomaly detection), T1059 (Scripting, behavioral detection), T1003 (Credential Dumping, alert), T1055 (Process Injection, memory detection), T1486 (Ransomware, behavior block + response), T1685 (Disable or Modify Tools, integrity monitoring)

### Vendor Tooling
| Category | Tool / Vendor |
|---|---|
| SIEM | [Splunk Enterprise Security](https://www.splunk.com/en_us/products/enterprise-security.html), [Microsoft Sentinel](https://azure.microsoft.com/en-us/products/microsoft-sentinel/), [Elastic Security](https://www.elastic.co/security) |
| Open Source SIEM | [Wazuh](https://wazuh.com/), [OpenSearch Security Analytics](https://opensearch.org/platform/observability/) |
| SOAR | [Splunk SOAR](https://www.splunk.com/en_us/products/splunk-security-orchestration-and-automation.html), [Palo Alto XSOAR](https://www.paloaltonetworks.com/cortex/cortex-xsoar) |
| Threat Intelligence | [MISP](https://www.misp-project.org/), [OpenCTI](https://www.opencti.io/) |
| Detection Engineering | [Sigma](https://sigmahq.io/), [YARA](https://virustotal.github.io/yara/) |
| UEBA | [Microsoft Sentinel UEBA](https://learn.microsoft.com/en-us/azure/sentinel/identify-threats-with-entity-behavior-analytics), [Exabeam](https://www.exabeam.com/) |

### Navigator Layer
Load the [Visibility & Detection Stage Layer](https://mitre-attack.github.io/attack-navigator/#layerURL=https://raw.githubusercontent.com/TeamStarWolf/TeamStarWolf/main/navigator/stages/stage5_visibility_detection.json) in ATT&CK Navigator.

### Discipline Pages
- [Detection Engineering](disciplines/detection-engineering.md)
- [Incident Response](disciplines/incident-response.md)
- [Threat Intelligence](disciplines/threat-intelligence.md)
- [Security Operations](disciplines/security-operations.md)
- [Digital Forensics](disciplines/digital-forensics.md)

---

## Stage 6: Data & Cloud Security

Goal: Protect data at rest, in transit, and in use across cloud environments. Enforce classification, prevent exfiltration, and maintain posture visibility.

### Core Controls (NIST 800-53)
| Control | Description |
|---|---|
| MP-2 | Media Access |
| SC-28 | Protection of Information at Rest |
| SC-8 | Transmission Confidentiality and Integrity |
| RA-5 | Vulnerability Monitoring and Scanning |
| CM-6 | Configuration Settings |
| SA-9 | External System Services |

### ATT&CK Coverage
Techniques mitigated: T1530 (Data from Cloud Storage), T1552 (Unsecured Credentials in Cloud), T1580 (Cloud Infrastructure Discovery), T1619 (Cloud Storage Object Discovery), T1537 (Transfer Data to Cloud Account), T1190 (Exploit Public-Facing Application)

### Vendor Tooling
| Category | Tool / Vendor |
|---|---|
| CSPM | [Wiz](https://wiz.io/), [Orca Security](https://orca.security/), [Prisma Cloud](https://www.paloaltonetworks.com/prisma/cloud) |
| DSPM | [Varonis](https://www.varonis.com/), [Normalyze](https://normalyze.ai/) |
| DLP | [Microsoft Purview](https://www.microsoft.com/en-us/security/business/information-protection/microsoft-purview-information-protection), [Forcepoint](https://www.forcepoint.com/) |
| CASB | [Netskope](https://www.netskope.com/), [Microsoft Defender for Cloud Apps](https://www.microsoft.com/en-us/security/business/siem-and-xdr/microsoft-defender-cloud-apps) |
| Open Source | [Prowler](https://github.com/prowler-cloud/prowler), [ScoutSuite](https://github.com/nccgroup/ScoutSuite) |
| VM / Scanning | [Tenable One Vulnerability Management](https://www.tenable.com/products/vulnerability-management), [Qualys VMDR](https://www.qualys.com/apps/vulnerability-management-detection-response/) |

### Navigator Layer
Load the [VM / CSPM Vendor Layer](https://mitre-attack.github.io/attack-navigator/#layerURL=https://raw.githubusercontent.com/TeamStarWolf/TeamStarWolf/main/navigator/vendors/vuln_mgmt_tenable_qualys_wiz.json) in ATT&CK Navigator.

### Discipline Pages
- [Cloud Security](disciplines/cloud-security.md)
- [Cryptography & PKI](disciplines/cryptography-pki.md)
- [Privacy Engineering](disciplines/privacy-engineering.md)

---

## Full Stack ATT&CK Coverage

The combined coverage of all six pipeline stages across the TeamStarWolf vendor stack:

[Load Full Stack Navigator Layer](https://mitre-attack.github.io/attack-navigator/#layerURL=https://raw.githubusercontent.com/TeamStarWolf/TeamStarWolf/main/navigator/teamstarwolf_vendor_coverage.json)

### Known Coverage Gaps (Pre-Computed)

These figures are copied from the `tactic_summary` block of [`scores/coverage_gaps.json`](https://github.com/TeamStarWolf/TeamStarWolf/blob/main/scores/coverage_gaps.json), which `scripts/compute_coverage.py` generated against ATT&CK Enterprise v20.0 from these inputs (sha256, first 12 hex digits): `data/attack/technique_profiles.jsonl` `c5616b745e7c`, `data/attack/superseded_by.jsonl` `1a62bb53e0aa`, `data/vendor_to_technique.jsonl` `470288289449`. If the input hashes in the header of the [Coverage Gap Analysis](scores/coverage_gaps.md) differ from these, the data has changed since this table was copied, and the generated report is the current one. Tactics are sorted by coverage, lowest first. A technique in several tactics is counted in each.

| Tactic | Covered (of live techniques) | Coverage | Uncovered |
|---|---:|---:|---:|
| Resource Development | 0 of 51 | 0.0% | 51 |
| Reconnaissance | 6 of 46 | 13.0% | 40 |
| Discovery | 15 of 49 | 30.6% | 34 |
| Collection | 27 of 41 | 65.9% | 14 |
| Stealth | 103 of 151 | 68.2% | 48 |
| Impact | 25 of 33 | 75.8% | 8 |
| Defense Impairment | 44 of 57 | 77.2% | 13 |
| Execution | 55 of 66 | 83.3% | 11 |
| Persistence | 95 of 113 | 84.1% | 18 |
| Privilege Escalation | 81 of 96 | 84.4% | 15 |
| Command and Control | 39 of 45 | 86.7% | 6 |
| Exfiltration | 18 of 20 | 90.0% | 2 |
| Initial Access | 20 of 22 | 90.9% | 2 |
| Credential Access | 63 of 68 | 92.6% | 5 |
| Lateral Movement | 22 of 23 | 95.7% | 1 |

The generated report gives tactics no priority label: it lists the lowest-coverage tactics, and assigns gap priority to each uncovered technique by the number of ATT&CK groups documented using it (critical >= 20, high >= 10, medium >= 3). See the [Coverage Gap Analysis](scores/coverage_gaps.md) for what "covered" means there, the ranked gap list, and its recommended capability additions.

---

## Controls Mapping

This pipeline maps to NIST 800-53 R5 controls via the CTID framework. See [Controls Mapping](CONTROLS_MAPPING.md) for the full vendor -> control -> technique chain.

Data files:
- [`data/vendor_to_control.jsonl`](https://github.com/TeamStarWolf/TeamStarWolf/blob/main/data/vendor_to_control.jsonl): Vendor to NIST 800-53 control edges
- [`data/control_to_technique.jsonl`](https://github.com/TeamStarWolf/TeamStarWolf/blob/main/data/control_to_technique.jsonl): NIST control to ATT&CK technique edges
- [`data/vendor_to_technique.jsonl`](https://github.com/TeamStarWolf/TeamStarWolf/blob/main/data/vendor_to_technique.jsonl): Derived vendor to ATT&CK technique coverage

---

## Related Resources

- [Coverage Schema](COVERAGE_SCHEMA.md): JSONL schema documentation
- [ATT&CK Navigator](navigator/index.md): Interactive coverage visualization
- [Black Hat Arsenal Crosswalk](research/BLACK_HAT_ARSENAL_CROSSWALK.md): Open-source tools mapped to this pipeline

---

## Enterprise Security Tool Integration Map

This maps security tools to pipeline stages across the full enterprise security stack.

| Stage | Open Source Tools | Commercial Tools | Key Capability |
|---|---|---|---|
| Asset Inventory | Amass, Shodan CLI, Censys CLI, Nmap | Qualys AssetView, Tenable One Attack Surface Management, Axonius | Discover all assets including shadow IT |
| Vulnerability Scanning | OpenVAS, Nuclei | Tenable Nessus, Qualys VM, Rapid7 InsightVM | Identify vulnerabilities at scale |
| Patch Management | WSUS, Chocolatey, Ansible | Tanium Patch, SCCM/Intune, BigFix | Remediate vulnerabilities |
| Email Security | Rspamd, SpamAssassin, GoPhish | Proofpoint TAP, Microsoft Defender O365 | Block phishing, BEC, malware delivery |
| Endpoint Protection | Wazuh, OSSEC | CrowdStrike Falcon, SentinelOne, Microsoft Defender for Endpoint | Prevent, detect, respond on endpoints |
| Network Security | Suricata, Zeek, Snort | Palo Alto NGFW, Zscaler ZIA, Cisco Umbrella | Filter traffic, detect network attacks |
| Identity/Access | OpenLDAP, Keycloak | CyberArk, Okta, Azure Entra ID | Manage identities and privileged access |
| Cloud Security | Prowler, ScoutSuite, Trivy | Prisma Cloud, Wiz, Microsoft Defender for Cloud | Secure cloud environments |
| SIEM/Detection | Elastic Security, Wazuh | Splunk, Microsoft Sentinel, Chronicle | Correlate and detect threats |
| SOAR/Response | TheHive + Cortex, Shuffle | Splunk SOAR, XSOAR, Tines | Automate response workflows |
| Threat Intelligence | MISP, OpenCTI | Recorded Future, Mandiant Advantage, ThreatConnect | Contextualize threats with intel |
| Deception | OpenCanary, Cowrie, Canarytokens | Thinkst Canary, SentinelOne Singularity Identity (formerly Attivo) | Detect attackers in environment |
| Pentest/Validation | Atomic Red Team, Caldera | AttackIQ, Cymulate, SCYTHE | Validate controls continuously |

---

## Incident Response Pipeline Integration

End-to-end IR workflow integrating SIEM, SOAR, EDR, and threat intelligence platforms.

```
Alert fired in SIEM
    |
    v
Automated triage (SOAR):
  - Enrich: VirusTotal, Shodan, GreyNoise, Recorded Future
  - Asset lookup: CMDB (ServiceNow), CMDB criticality
  - User lookup: HR system (Workday), Active Directory
    |
    v
Risk score calculated:
  - High severity + critical asset + known bad IOC = P1 auto-page
  - High severity + non-critical + low confidence = P2 auto-ticket
    |
    v
If P1: Auto-contain (EDR network isolate)
        Create major incident ticket
        Page on-call analyst (PagerDuty)
        Start war room (Slack/Teams)
        |
        v
Analyst investigation:
  - EDR telemetry (process tree, network, file events)
  - Memory forensics if needed (Velociraptor)
  - Threat intel correlation (MISP/ThreatConnect)
        |
        v
Containment/Eradication:
  - Block IOCs in firewall/proxy/EDR
  - Remove malicious files/persistence
  - Reset compromised credentials
  - Patch exploited vulnerability
        |
        v
Recovery:
  - Restore from clean backup
  - Verify no re-infection
  - Re-enable systems
        |
        v
Post-incident:
  - Update detection rules
  - Improve playbooks
  - Report to leadership
  - Submit to threat intelligence (MISP/ISAC)
```

<!-- related:start (written by scripts/build_crosslinks.py; do not edit) -->

## Related pages

- Domain: [Threat-informed defense and ATT&CK](/hubs/threat-informed-defense.md)
- [Controls Mapping](/CONTROLS_MAPPING.md)
- [Coverage Gap Analysis: TeamStarWolf Vendor Stack](/scores/coverage_gaps.md)
- [Black Hat Arsenal Crosswalk](/research/BLACK_HAT_ARSENAL_CROSSWALK.md)
- [Coverage Schema](/COVERAGE_SCHEMA.md)

<!-- related:end -->
