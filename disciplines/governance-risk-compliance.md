# Governance, Risk & Compliance (GRC)

GRC is the backbone of every mature security program. Governance defines policies and accountability structures. Risk management identifies, assesses, and prioritizes threats to the business. Compliance maps those risks to regulatory and contractual obligations: NIST CSF, ISO 27001, SOC 2, HIPAA, PCI DSS, FedRAMP, and more. A GRC practitioner translates between the language of risk and the language of technical security controls, enabling the organization to make informed, documented decisions about acceptable risk.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

People entering GRC roles and practitioners building governance, risk, and compliance programs

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Beginner to advanced

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 8 min (1,867 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are picking which frameworks and standards to learn first for governance, risk and compliance work, and the certifications that go with them

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Where to Start](#where-to-start), [Frameworks & Standards Reference](#frameworks-amp-standards-reference), [Free Training](#free-training)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-02, PCI v4.0.1 and its 64 new requirements, CMMC/GDPR/SOC 2/FedRAMP framing, SP 800-53 control counts, COBIT 7, CIS v8.1, ROSI formula ([#475](https://github.com/TeamStarWolf/TeamStarWolf/pull/475))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

<!-- path-reference:start (written by scripts/build_crosslinks.py from docs/crosslinks.json; do not edit) -->

> Matching reference: [GRC Reference](/GRC_REFERENCE.md), the library's in-depth page on this subject.

<!-- path-reference:end -->

---

## Where to Start

GRC is framework-heavy but fundamentally about communication and process. Start with NIST CSF because it is the most accessible entry point into the risk and controls world, then branch into whichever compliance frameworks your organization requires.

1. Read the [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework): free, authoritative, and widely adopted
2. Work through [NIST SP 800-53 Rev 5](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final) to understand what security controls actually look like at depth
3. Practice with CISA's [Cross-Sector Cybersecurity Performance Goals (CPG 2.0)](https://www.cisa.gov/cross-sector-cybersecurity-performance-goals); CISA's older Cyber Resilience Review (CRR) service page now redirects there
4. Explore OpenRMF to see how control frameworks are operationalized in practice
5. Use the [CTID Mappings Explorer](https://center-for-threat-informed-defense.github.io/mappings-explorer/) to map NIST 800-53 controls to ATT&CK techniques; this connects compliance to threat reality

---

## Free Training

| Resource | What You Learn |
|---|---|
| [NIST CSF 2.0 Learning Resources](https://www.nist.gov/cyberframework/getting-started) | Official NIST learning path for the Cybersecurity Framework |
| [CISA Free Training Catalog](https://niccs.cisa.gov/training/catalog) | Federal GRC, risk assessment, and compliance training: free to the public |
| [ISACA GRC Fundamentals (free articles)](https://www.isaca.org/resources/isaca-journal) | Practitioner articles covering GRC concepts, audit, and risk management |
| [CompTIA Security+ Study Content](https://www.comptia.org/certifications/security) | Risk management and compliance concepts foundational to GRC |
| [ISO 27001 Toolkit Preview: IT Governance](https://www.itgovernance.co.uk/iso27001) | ISO 27001 overview and free implementation resources |
| [SOC 2 Academy: Thoropass](https://thoropass.com/learn/) | Free SOC 2 fundamentals, trust service criteria, and audit prep |
| [NIST Risk Management Framework (RMF) Course](https://csrc.nist.gov/projects/risk-management/rmf-overview) | Full RMF lifecycle: Categorize, Select, Implement, Assess, Authorize, Monitor |
| [FedRAMP Training](https://web.archive.org/web/20250122011947/https://www.fedramp.gov/training/) | Cloud compliance in the federal context |

---

## Tools & Repositories

| Tool | Purpose | Link |
|---|---|---|
| OpenRMF | Open-source RMF compliance automation and STIG tracking | Cingulara/openrmf-oss |
| OSCAL | NIST Open Security Controls Assessment Language: machine-readable compliance data | [usnistgov/OSCAL](https://github.com/usnistgov/OSCAL) |
| ComplianceAsCode / SCAP Security Guide | SCAP content and security baselines for automated compliance checking | [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) |
| CTID Mappings Explorer | Maps NIST 800-53, CSA CCM, CIS Controls -> ATT&CK techniques | [mappings-explorer](https://center-for-threat-informed-defense.github.io/mappings-explorer/) |
| Wazuh | Open-source SIEM with built-in PCI DSS, HIPAA, GDPR, NIST compliance dashboards | [wazuh/wazuh](https://github.com/wazuh/wazuh) |
| CIS-CAT Lite | Free CIS Benchmark assessment tool: scores system configs against CIS controls | CIS Downloads |
| MITRE ATT&CK Navigator | Map controls and coverage across ATT&CK techniques | [mitre-attack/attack-navigator](https://github.com/mitre-attack/attack-navigator) |
| py-erm | Python enterprise risk modeling library | ermsec/py-erm |
| GovReady-Q | Open-source compliance-as-code platform built on OSCAL | [GovReady/govready-q](https://github.com/GovReady/govready-q) |

---

## Commercial & Enterprise Platforms

| Platform | Category | Key Capabilities |
|---|---|---|
| ServiceNow GRC | Integrated Risk Management | Policy lifecycle, risk registers, third-party risk, audit management; deeply integrated with IT operations |
| RSA Archer | GRC Platform | Risk management, compliance workflows, vendor risk, BCM: widely deployed in regulated industries |
| MetricStream | GRC / IRM | Enterprise risk, audit management, regulatory compliance, ESG reporting |
| OneTrust | Privacy & GRC | Privacy program management, DPIA/PIA, consent management, third-party risk, ESG |
| Archer/IBM OpenPages | Financial Risk & GRC | Operational risk, financial regulatory compliance (Basel, SOX), audit |
| Diligent (formerly BoardEffect) | Board & ESG Reporting | Board-level governance, ESG metrics, executive risk reporting |
| Tugboat Logic / OneTrust Trust Center | Security Posture / Compliance | Automated evidence collection for SOC 2, ISO 27001, HIPAA |
| Drata | Continuous Compliance Automation | Automated SOC 2, ISO 27001, HIPAA, GDPR, PCI DSS monitoring and evidence collection |
| Vanta | Compliance Automation | Continuous compliance monitoring, automated control testing, trust center |
| Hyperproof | Compliance Operations | Multi-framework compliance management, control mapping, audit readiness |

---

## Frameworks & Standards Reference

| Framework | Use Case | Link |
|---|---|---|
| NIST CSF 2.0 | Universal risk-based cybersecurity framework | [nist.gov/cyberframework](https://www.nist.gov/cyberframework) |
| NIST SP 800-53 Rev 5 (current release 5.2.0, Aug 2025) | Federal and enterprise security controls catalog | [csrc.nist.gov](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final) |
| NIST RMF | Risk Management Framework: categorize through monitor | [csrc.nist.gov/projects/risk-management](https://csrc.nist.gov/projects/risk-management) |
| ISO/IEC 27001:2022 | ISMS certification standard: global | [iso.org/standard/27001](https://www.iso.org/standard/27001) |
| SOC 2 (AICPA) | CPA examination report against the Trust Services Criteria, for SaaS and cloud | [aicpa-cima.com](https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services) |
| CIS Controls v8.1 | Prioritized security controls mapped to common attack patterns | [cisecurity.org](https://www.cisecurity.org/controls) |
| COBIT 7 | IT governance and management framework (ISACA's latest; succeeds COBIT 2019) | [isaca.org/resources/cobit](https://www.isaca.org/resources/cobit) |
| PCI DSS v4.0.1 | Payment card data security requirements | [pcisecuritystandards.org](https://www.pcisecuritystandards.org) |
| HIPAA Security Rule | Healthcare data security requirements | [hhs.gov](https://www.hhs.gov/hipaa/for-professionals/security/index.html) |
| FedRAMP | Cloud security authorization (FedRAMP now calls the outcome a "Certification") for U.S. federal use | [fedramp.gov](https://www.fedramp.gov) |

---

## Books & Learning

| Resource | Focus |
|---|---|
| *How to Measure Anything in Cybersecurity Risk*: Douglas Hubbard & Richard Seiersen | Quantitative risk measurement using FAIR and Monte Carlo methods; the best book on security risk analysis |
| *The CISO’s Guide to an Effective Security Program*: Todd Fitzgerald | Practical program-building from a practitioner perspective |
| *IT Auditing: Using Controls to Protect Information Assets*: Davis, Schiller & Wheeler | Internal audit methodology and IT control frameworks |
| *NIST SP 800-30 Rev 1: Guide for Conducting Risk Assessments* | Authoritative NIST risk assessment methodology: free |
| *FAIR Analysis Handbook*: FAIR Institute | Factor Analysis of Information Risk (FAIR) model reference |
| *ISO 27001 Implementation Guide*: IT Governance Ltd | Step-by-step ISO 27001 certification guidance |

---

## Certifications

| Certification | Issuer | What It Validates |
|---|---|---|
| CRISC: Certified in Risk and Information Systems Control | ISACA | Risk identification, assessment, response, and monitoring: highly valued by GRC practitioners |
| CISM: Certified Information Security Manager | ISACA | Security management, governance, risk, and incident response |
| CGRC: Certified in Governance, Risk and Compliance (formerly CAP) | ISC² | U.S. federal RMF, FISMA, NIST control frameworks |
| CISSP: CISO / program-level credential | ISC² | Broad security knowledge including risk, governance, architecture |
| ISO 27001 Lead Implementer | PECB / BSI | ISMS implementation and audit according to ISO 27001 |
| ISO 27001 Lead Auditor | PECB / BSI | External and internal audit of ISO 27001 ISMS |
| CDPSE: Certified Data Privacy Solutions Engineer | ISACA | Privacy-by-design implementation and governance |
| GRCP / GRCA: GRC Professional / Auditor | OCEG | GRC program design and audit |

---

## YouTube Channels

| Channel | Focus |
|---|---|
| ISACA | GRC, audit, risk, and cybersecurity governance content from the association |
| [NIST](https://www.youtube.com/user/USNISTgov) | Official NIST framework explanations, RMF, OSCAL, and CSF updates |
| [Gerald Auger: Simply Cyber](https://www.youtube.com/@SimplyCyber) | Practitioner-level GRC, compliance, and security career content |
| [Cybersecurity Guide](https://www.youtube.com/@CybersecurityGuide) | Security management, compliance, and career guidance |

---

## Who to Follow

| Handle | Focus |
|---|---|
| [@GeraldAuger](https://twitter.com/GeraldAuger) | GRC, compliance, security careers: Simply Cyber founder |
| [@ISACA](https://twitter.com/ISACANews) | GRC and audit standards updates |
| [@NISTcyber](https://twitter.com/NISTcyber) | NIST framework and publication announcements |
| [@RiskQuantified](https://twitter.com/RiskQuantified) | Quantitative risk analysis, FAIR methodology |
| [@CISAgov](https://twitter.com/CISAgov) | Federal guidance, advisories, and compliance requirements |

---

## Key Resources

- [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework)
- [NIST SP 800-53 Rev 5: Full Control Catalog](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)
- [CTID Mappings Explorer: NIST 800-53 -> ATT&CK](https://ctid.mitre.org/mappings/external/nist/)
- [CIS Controls v8.1](https://www.cisecurity.org/controls/cis-controls-list)
- [FAIR Institute: Quantitative Risk Analysis](https://www.fairinstitute.org)
- [OSCAL: Machine-Readable Compliance Data](https://pages.nist.gov/OSCAL/)
- [FedRAMP Authorization Process](https://web.archive.org/web/20250118064134/https://www.fedramp.gov/program-basics/)
- [TeamStarWolf Controls Mapping](/CONTROLS_MAPPING.md): Vendor -> NIST 800-53 -> ATT&CK cross-reference
- [TeamStarWolf Security Pipeline](/SECURITY_PIPELINE.md): GRC in the enterprise security lifecycle

#### GRC Frameworks Side-by-Side

| Framework | Type | Certifiable? | Who Needs It | Key Controls |
|---|---|---|---|---|
| NIST CSF 2.0 | Voluntary | No (but widely assessed) | US organizations, critical infrastructure | 6 functions: Govern, Identify, Protect, Detect, Respond, Recover |
| NIST SP 800-53 R5 (release 5.2.0, Aug 2025) | Control catalog (baselines in 800-53B, assessment in 800-53A) | Not certified on its own; the control catalog behind FedRAMP Rev5 Certification and agency FISMA authorizations | Federal agencies and contractors | 20 control families; 300 base controls and 714 enhancements (release 5.2.0) |
| ISO 27001:2022 | International standard | Yes (third-party audit) | Global organizations seeking trust/compliance | 93 controls in Annex A across 4 themes (Organizational, People, Physical, Technological), 11 new in the 2022 edition |
| SOC 2 Type II | AICPA examination | No certification: a CPA attestation report | SaaS, cloud providers | 5 Trust Services Criteria (Security mandatory + Privacy/Availability/Confidentiality/Processing Integrity) |
| PCI DSS v4.0.1 | Payment standard | Validated, not certified: a Report on Compliance (QSA, or ISA where allowed) or an SAQ, as the acquirer or payment brand requires | Any entity storing/processing card data | 12 core requirements; v4.0 added 64 new requirements, 51 of them future-dated to 31 March 2025 and now in effect |
| CMMC 2.0 | US DoD standard | L1 self-assessment and affirmation (no certificate); L2 self-assessment or C3PAO certification assessment, as the solicitation specifies; L3 DCMA DIBCAC certification assessment after a Final Level 2 (C3PAO) status | Defense contractors (DIB) | L1:15 requirements (FAR 52.204-21; NIST mapped these to 17 in SP 800-171 Rev. 2, the count older CMMC material used), L2:110 (NIST 800-171), L3:+24 (NIST 800-172) |
| HIPAA Security Rule | US law | No certification, but auditable | Healthcare covered entities and BAs | Administrative, Physical, Technical safeguards |
| GDPR | EU law | Voluntary certification (Art 42); fines under Art 83 | Orgs established in the EU, or offering goods/services to or monitoring people in the EU (Art 3) | Data minimization, consent, DSAR; controller notifies the supervisory authority without undue delay, where feasible within 72h, unless the breach is unlikely to risk individuals' rights; processors notify the controller without undue delay (Art 33) |

#### Risk Management Process

NIST RMF (Risk Management Framework): 7 Steps
1. Prepare: Identify mission/business objectives, define risk tolerance, designate roles (ISSO, ISSM)
2. Categorize: FIPS 199 impact levels (Low/Moderate/High) for Confidentiality, Integrity, Availability
3. Select: Choose controls from NIST 800-53 baseline for impact level, tailor as needed
4. Implement: Deploy controls with evidence (policies, procedures, configurations, logs)
5. Assess: Third-party or independent assessment team validates controls (SP 800-53A)
6. Authorize: Authorizing Official (AO) reviews POA&M and issues ATO (Authority to Operate)
7. Monitor: Continuous monitoring (ConMon), update POA&M, re-assess on significant changes

Risk Register Template

Fields: Risk ID | Risk Description | Likelihood (1-5) | Impact (1-5) | Risk Score (L×I) | Treatment | Owner | Target Date | Status

Risk Treatment Options
- Accept: Risk within tolerance, no action (document with business owner sign-off)
- Avoid: Stop the activity that creates the risk
- Mitigate: Implement controls to reduce likelihood or impact
- Transfer: Cyber insurance, contractual liability transfer to vendor

Quantitative Risk (FAIR Model)
- LEF (Loss Event Frequency) = TEF (Threat Event Frequency) × Vulnerability
- LM (Loss Magnitude) = Primary Loss + Secondary Loss
- ALE = Annual Loss Expectancy = LEF × LM
- ROSI (Return on Security Investment) = (reduction in annual expected loss - annual control cost) / annual control cost, expressed as a percentage

#### Compliance Program Operations

Evidence Collection and Audit Readiness
- GRC platforms: ServiceNow GRC, Archer, OneTrust, Drata (automated evidence collection), Vanta (automated SOC 2/ISO compliance)
- Continuous compliance: Integrate automated evidence via API (cloud config states, access reviews, patch compliance); removes point-in-time scramble
- Evidence types: Screenshots, log exports, policy documents, signed attestations, configuration exports
- Audit cycle: Quarterly control self-assessments, annual internal audits, annual external audit/pentest

Third-Party Risk Management (TPRM)
- Vendor tiering: Tier 1 (critical, data access) -> full questionnaire + SOC 2 + onsite
- Tier 2 (important) -> questionnaire + SOC 2 review
- Tier 3 (low risk) -> self-attestation
- Assessment platforms: ProcessUnity, BitSight, SecurityScorecard (passive monitoring), CyberGRX
- Contract requirements: Security addendum with right-to-audit, breach notification SLA (e.g. 72hr, set to support your own notification obligations), data handling requirements, subprocessor approval

#### Policy Framework

Policy Hierarchy
- Information Security Policy (top-level): Signed by CEO/Board, sets tone and authority
- Standards: NIST/ISO-aligned specific requirements (password standard, encryption standard)
- Procedures: Step-by-step operational instructions
- Guidelines: Recommended practices (not mandatory)

Essential Policies (ISO 27001 Annex A aligned)
- Acceptable Use Policy (AUP)
- Access Control Policy
- Remote Work/BYOD Policy
- Incident Response Policy
- Business Continuity/Disaster Recovery Policy
- Vendor Management Policy
- Data Classification and Handling Policy
- Vulnerability Management Policy

#### GRC Career Path and Certifications

| Certification | Issuing Body | Focus | Recommended For |
|---|---|---|---|
| CISM | ISACA | Security management | Security managers/directors |
| CRISC | ISACA | IT risk management | Risk managers, GRC analysts |
| CGEIT | ISACA | IT governance | C-suite/governance roles |
| CISSP | ISC2 | Broad security management | Senior security professionals |
| CISA | ISACA | IS auditing | Internal auditors, compliance leads |
| CompTIA SecurityX (CASP+) | CompTIA | Advanced security practitioner | Technical GRC roles |
| ISO 27001 Lead Implementer/Auditor | PECB/BSI | ISO standard operations | ISO programs |
