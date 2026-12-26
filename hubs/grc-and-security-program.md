<!-- hub:start (written by scripts/build_site_nav.py from docs/site_nav.json; do not edit) -->

# GRC and security program

> Running a security program: governance, risk, compliance, architecture and controls, vulnerability and exposure management, careers, and reading lists.

Part of the [domain hubs](/hubs/README.md). 43 reference documents in this domain; reading time is the page's words at 230 words a minute.

## Governance, risk, and compliance

| Reference | What it covers | Reading time |
|---|---|---|
| [Security-Program Management / CISO Handbook](/SECURITY_PROGRAM_MANAGEMENT_REFERENCE.md) | Building & running a security program: first-90-days, org design, budget & headcount, risk prioritization, board reporting, metrics, strategy | 15 min |
| [GRC Reference](/GRC_REFERENCE.md) | Security governance, risk management (FAIR), SOC 2, ISO 27001, PCI DSS, TPRM, compliance program management | 19 min |
| [GRC Compliance Reference](/GRC_COMPLIANCE_REFERENCE.md) | NIST CSF 2.0, OSCAL, ComplianceAsCode/OpenSCAP, CIS Controls v8, PCI DSS v4.0, HIPAA/HITECH, SOC 2 Type II, ISO 27001:2022 | 34 min |
| [Frameworks Reference](/FRAMEWORKS.md) | Side-by-side comparison of NIST CSF, 800-53, ISO 27001, SOC 2, PCI DSS, CMMC, GDPR, and 10+ other frameworks | 14 min |
| [Regulatory Landscape Reference](/REGULATORY_LANDSCAPE_REFERENCE.md) | Global cyber-regulation & breach-notification map (NIS2, DORA, EU CRA, AI Act, SEC Item 1.05, CIRCIA, NYDFS 500, HIPAA, GDPR) as a jurisdiction × obligation × deadline matrix | 14 min |
| [Healthcare & Medical-Device Security](/HEALTHCARE_SECURITY_REFERENCE.md) | HL7/FHIR/DICOM security, IoMT segmentation & lifecycle, FDA premarket/postmarket cybersecurity, IEC 80001, HIPAA Security Rule | 14 min |
| [Security Metrics Reference](/SECURITY_METRICS_REFERENCE.md) | SOC KPIs, vulnerability management SLAs, detection coverage scoring, risk metrics, and executive reporting frameworks | 38 min |
| [Security Awareness Program](/SECURITY_AWARENESS_REFERENCE.md) | Program design & maturity, phishing simulation (methodology/metrics/ethics), human-risk measurement, culture change, role-based training | 11 min |
| [Insider Threat Program Reference](/INSIDER_THREAT_REFERENCE.md) | MITRE CTID Insider Threat TTP Knowledge Base v2.0, EO 13587/NITTF/NISPOM foundations, CISA mitigation guide, UAM detection, HR/legal/privacy guardrails, program metrics | 28 min |

## Architecture and controls

| Reference | What it covers | Reading time |
|---|---|---|
| [Security Architecture Reference](/SECURITY_ARCHITECTURE_REFERENCE.md) | Defense-in-depth, Zero Trust architecture, cloud security design, application security patterns, identity architecture, SecOps | 42 min |
| [Architecture Reference (General)](/ARCHITECTURE_REFERENCE.md) | Enterprise and solution architecture: the four architecture domains, frameworks, quality attributes, and how to record architecture decisions | 23 min |
| [Enterprise Security Controls](/ENTERPRISE_SECURITY_CONTROLS.md) | Vendor-specific config, policy tuning, and detection guidance for major enterprise security platforms | 11 min |
| [Enterprise Infrastructure Reference](/ENTERPRISE_INFRASTRUCTURE.md) | Every OS, server role, and network component encountered in enterprise environments, with security context and ATT&CK relevance | 14 min |

## Vulnerability and exposure management

| Reference | What it covers | Reading time |
|---|---|---|
| [Vulnerability Root Causes](/VULNERABILITY_ROOT_CAUSES.md) | The root-cause layer of the library: the recurring weakness classes beneath findings, grounded in the MITRE CWE pillars, sitting below attack vectors and above what a scan reports, each linked to its deep reference and control | 10 min |
| [Vulnerability Management](/VULNERABILITY_MANAGEMENT_REFERENCE.md) | CVSS v3.1/v4.0 scoring, EPSS prioritization, CISA KEV, scanning tools, patch management, and program KPIs | 16 min |
| [Vulnerability Prioritization Reference](/VULNERABILITY_PRIORITIZATION_REFERENCE.md) | SSVC decision models (CERT/CC trees, CISA Track/Track*/Attend/Act), KEV semantics and BOD 26-04 timelines, EPSS probability vs percentile, Vulnrichment, CSAF/VEX/OpenVEX, CTID KEV->ATT&CK mappings, SLA policy design | 23 min |
| [Scanner Platforms and Findings Catalog](/SCANNER_PLATFORMS_REFERENCE.md) | How enterprise scanners (Tenable, Qualys, Rapid7, Wiz, Defender VM, CrowdStrike, Snyk, Invicti, Nessus) are deployed, their finding and severity taxonomies, a cross-scanner catalog of finding types, and where findings land in ServiceNow Vulnerability Response | 9 min |
| [CTEM Reference](/CTEM_REFERENCE.md) | Continuous Threat Exposure Management: Gartner's 5-stage loop in operational depth, attack-path/choke-point analysis, the EASM/CAASM/BAS->AEV/EAP category taxonomy, validation governance, maturity, failure modes, metrics, and a 90-day plan | 34 min |
| [CVE Reference](/CVE_REFERENCE.md) | CVE program, CVSS v3.1/v4.0, EPSS scoring, CISA KEV catalog, vulnerability databases, patch prioritization | 20 min |
| [CPE Reference](/CPE_REFERENCE.md) | Common Platform Enumeration: the CPE 2.3 name, part a/o/h, NVD dictionary, CVE CPE applicability/match ranges, and CPE's role in vuln-mgmt / SBOM / CTEM | 4 min |

## Careers and learning

| Reference | What it covers | Reading time |
|---|---|---|
| [Career Paths](/CAREER_PATHS.md) | 15+ cybersecurity roles with skill maps, salary ranges, cert roadmaps, and career transition paths | 20 min |
| [IT Domains and Specializations](/IT_DOMAINS_REFERENCE.md) | A map of 100 IT domains across 15 categories, each pointing to where this library covers it, as an orientation aid for labs, research, and learning paths | 5 min |
| [Certifications Reference](/CERTIFICATIONS.md) | Detailed reference for 40+ security certifications: cost, difficulty, DoD 8140, and who should pursue each | Lookup page (13 min end to end) |
| [CISSP Domain Crosswalk](/CISSP_DOMAIN_CROSSWALK.md) | ISC2 CISSP 8 domains (April 2024 weights) mapped onto the library, with a 12-week plan and honest coverage gaps | 17 min |
| [CEH Domain Crosswalk](/CEH_DOMAIN_CROSSWALK.md) | EC-Council CEH v13 exam blueprint (9 domains) mapped onto the library, with study sequence, honest gaps, and legal-practice pointers | 12 min |
| [CCNA Domain Crosswalk](/CCNA_DOMAIN_CROSSWALK.md) | Cisco 200-301 CCNA exam topics (v1.1 and v2.0) mapped onto the library, with a per-domain depth grade, honest gaps, and a weight-based study order | 10 min |
| [Interview Prep](/INTERVIEW_PREP.md) | Common interview questions by role: SOC analyst, pentester, DFIR, cloud security, AppSec | Lookup page (20 min end to end) |
| [Hands-On Labs](/LABS.md) | Free lab environments, CTF platforms, and home lab builds mapped to each security discipline | Lookup page (7 min end to end) |
| [Home Lab Setup](/HOMELAB_SETUP.md) | Hardware, hypervisors, network architecture, and detection stacks for building a security lab | 27 min |
| [CTF Methodology](/CTF_METHODOLOGY.md) | Systematic approach to web, forensics, crypto, reverse engineering, binary exploitation, and OSINT challenges | 14 min |
| [Conferences and Community Events](/CONFERENCES_AND_COMMUNITY_EVENTS.md) | The main security conferences and community events: who runs each, when it usually runs, how to take part, and which stream or publish recordings | 5 min |
| [Security Glossary](/GLOSSARY.md) | 100+ cybersecurity terms, acronyms, and definitions from APT to ZTNA | Lookup page (13 min end to end) |

## Reading lists and tool catalogs

| Reference | What it covers | Reading time |
|---|---|---|
| [Resources](/RESOURCES.md) | Books, courses, YouTube channels, podcasts, CTF platforms, and communities | Lookup page (8 min end to end) |
| [Cybersecurity Book List](/CYBERSECURITY_BOOK_LIST.md) | Books, labs, and companion repos grouped for practical learning, with cert roadmaps and learning paths | 36 min |
| [Books](/BOOKS.md) | Every book the reading guide names, one entry each, grouped by topic and linked to its Open Library catalogue record; titles with no confident match are flagged unverified | 1 min |
| [YouTube Channel Library](/YOUTUBE_CHANNELS.md) | Active channels across multiple security disciplines | 7 min |
| [X / Twitter Follow List](/TWITTER_FOLLOW_LIST.md) | Vetted accounts that regularly share original research, tooling, or operational insight | 7 min |
| [Starred Repositories](/STARRED_REPOS.md) | Curated repos structured around Cybersecurity Technology | 15 min |
| [Open Source Toolkit](/OPEN_SOURCE_TOOLKIT.md) | Open source security tools and bookmarks, organized by category and discipline | Lookup page (14 min end to end) |
| [Security Tools Reference](/TOOLS.md) | Quick-reference matrices of 100+ security tools organized by category with OSS/commercial tags | Lookup page (14 min end to end) |
| [Security Tool Documentation](/SECURITY_TOOL_DOCUMENTATION.md) | Index of official documentation, API docs, GitHub repositories, and learning resources for a representative enterprise security stack | 21 min |
| [Security Tools Catalog](/SECURITY_TOOLS_CATALOG.md) | A map of the security tool landscape by category, the named tools in each, and where the library covers them in depth | 7 min |
| [Enterprise Technology Inventory](/ENTERPRISE_TECHNOLOGY_INVENTORY.md) | The enterprise technologies a security program inventories and protects, by domain, with a common inventory data model for vulnerability and asset management | 6 min |

## Learning paths

- [Governance, Risk & Compliance (GRC)](/disciplines/governance-risk-compliance.md)
- [Cyber Risk Quantification](/disciplines/cyber-risk-quantification.md)
- [Vulnerability Management](/disciplines/vulnerability-management.md)
- [Security Architecture](/disciplines/security-architecture.md)
- [Security Awareness](/disciplines/security-awareness.md)

## How-to guides

Time and difficulty are quoted in full from each guide's header table.

| Guide | Time | Difficulty |
|---|---|---|
| [Start a Vulnerability Management Program (First 90 Days)](/guides/START_A_VULN_MGMT_PROGRAM.md) | ~90 days elapsed; 2-4 hours to first scan | Intermediate |
| [Triage a New CVE in 30 Minutes](/guides/TRIAGE_A_CVE.md) | ~30 minutes | Intermediate |

## Platforms and developer reference

| Page | What it covers |
|---|---|
| [Security Platforms](/platforms/README.md) | Reference pages for the vendor platforms a security program runs on, grouped by role: endpoint, exposure management, SIEM and SOAR, network, identity, application, cloud, OT, and backup |
| [Tenable](/platforms/tenable.md) | Exposure management on Tenable One, with Nessus, VPR, and Identity Exposure |
| [Qualys](/platforms/qualys.md) | The Qualys Cloud Platform with VMDR and TruRisk |
| [Rapid7 InsightVM](/platforms/rapid7-insightvm.md) | Vulnerability management with Active Risk scoring on Rapid7's Command Platform |
| [ServiceNow Vulnerability Response](/platforms/servicenow-vr.md) | Turns scanner findings into owned, tracked remediation work mapped to the CMDB |
| [Zafran](/platforms/zafran.md) | Threat exposure management that prioritizes by exploitability and existing control coverage, and drives mitigations |

## See also

- [Vendor tool pages](/tools/README.md)
- [Tools research](/tools-research/README.md)
- [Research notes](/research/README.md)
- [Thirty days of exposure checks (KEV, October to November 2026): a lab case study](/case-studies/EXPOSURE_CHECKS_2026_11.md)
- [Able2Shell and the RMM attack surface (N-able N-central, November 2026): a case study](/case-studies/NABLE_NCENTRAL_ABLE2SHELL_2026.md)

<!-- hub:end -->
