# CISA KEV Additions of 22 December 2026: The ServiceNow AI Platform Sandbox Escape and the iOS MobileBackup Zero-Day

*A TeamStarWolf case study. Published 24 December 2026; every source checked as of that date. Reviewed and corrected on 24 December 2026, when every source was re-read and sources [11] to [14] were added.*

[All case studies](/case-studies/README.md) · Related: [CVE Reference](/CVE_REFERENCE.md), [CWE Reference](/CWE_REFERENCE.md), [Vulnerability Prioritization](/VULNERABILITY_PRIORITIZATION_REFERENCE.md), [Internet-Facing Services](/INTERNET_FACING_SERVICES_REFERENCE.md)

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Vulnerability management leads, ServiceNow platform owners, mobile device administrators, incident responders, and security engineers

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 19 min (4,399 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You run ServiceNow, you manage iPhones or iPads, or you need the facts behind CISA's 22 December 2026 KEV additions CVE-2026-138442 and CVE-2026-145459

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Executive summary](#executive-summary), [Part 1: ServiceNow AI Platform, CVE-2026-138442](#part-1-servicenow-ai-platform-cve-2026-138442), [Part 4: Find and fix it](#part-4-find-and-fix-it)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[CVE Reference](/CVE_REFERENCE.md), [Vulnerability Prioritization Reference](/VULNERABILITY_PRIORITIZATION_REFERENCE.md), [Internet-Facing Services Reference](/INTERNET_FACING_SERVICES_REFERENCE.md), [CWE Reference](/CWE_REFERENCE.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## Executive summary

On 22 December 2026, CISA added two vulnerabilities to its Known Exploited Vulnerabilities (KEV) catalog, each with a due date of 25 December 2026: CVE-2026-138442, an unauthenticated escape from the ServiceNow AI Platform's script sandbox that reaches code execution on an instance, and CVE-2026-145459, a flaw in the MobileBackup component of Apple iOS and iPadOS that turns a crafted SQLite database into code execution. CISA's SSVC entry lists exploitation as active and technical impact as total for both, with automatable yes for ServiceNow and no for Apple (Confirmed [1][2][3]).

The two share a KEV date and little else. The ServiceNow flaw is a network-reachable, no-credential path to code on a business platform that holds tickets, configuration data and stored integration credentials. The vendor has already fixed hosted instances, so the open exposure is self-hosted and partner-managed deployments, plus the question of whether any hosted instance was reached before the fix (Confirmed [2][6]). The Apple flaw is a local, user-interaction-scored bug that Apple says may have been used in an extremely sophisticated attack against specific targeted individuals (Confirmed [3][7]); that points to a narrow campaign rather than broad exposure (Inferred).

The public record on exploitation is thin for both. ServiceNow says it detected limited exploitation before remediation and told affected customers directly, and it has published no indicators, counts or technical details. Apple says it is aware of a report of exploitation and names no victim or actor. A researcher credited on the Apple fix describes it publicly as an in-the-wild zero-day, and no source reviewed attributes either flaw to a named group (Confirmed [2][6][7]; Reported [9]; Inferred for the absence of attribution). This study keeps the two CVEs distinct, and it keeps three questions apart for each: what the vulnerability is, whether a fix exists, and what is known about exploitation.

### Key facts at a glance

| Fact | ServiceNow CVE-2026-138442 | Apple CVE-2026-145459 | Grade |
|---|---|---|---|
| KEV date added and due date | 22 December 2026; due 25 December 2026 | 22 December 2026; due 25 December 2026 | Confirmed [1] |
| Product | ServiceNow AI Platform (the 2024 KEV entries name the product Utah, Vancouver, and Washington DC Now Platform) | iOS and iPadOS, MobileBackup component | Confirmed [1][2][3][7] |
| Weakness | CWE-470, use of externally controlled input to select classes or code | CWE-89, as listed by CISA in the KEV entry | Confirmed [1][2] |
| Impact stated by the source | An unauthenticated user bypasses script sandbox restrictions and executes arbitrary code on the instance | Processing a crafted SQLite database may lead to arbitrary code execution | Confirmed [2][7] |
| Scores | 9.3 CRITICAL under CVSS 4.0 (ServiceNow); 10.0 CRITICAL under CVSS 3.1 (NVD) | 7.0 HIGH under CVSS 3.1 (CISA ADP), with a local attack vector, high complexity and user interaction | Confirmed [2][3][4][5] |
| CISA SSVC | Exploitation active, automatable yes, technical impact total | Exploitation active, automatable no, technical impact total | Confirmed [2][3] |
| Fixed | Fixed builds across the Zurich, Australia and Brazil releases per the advisory; hosted instances already updated | iOS 27.3.1 and iPadOS 27.3.1, released 21 December 2026 | Confirmed [2][6][7] |
| Vendor statement on exploitation | Detected limited exploitation prior to remediation; notified the customers identified as affected | Aware of a report that it may have been exploited in an extremely sophisticated attack against specific targeted individuals on versions before iOS 27.3 | Confirmed [2][6][7] |
| Known ransomware campaign use | Unknown | Unknown | Confirmed [1] |
| Attribution, victims, counts | None published in the sources reviewed | None published in the sources reviewed | Inferred from [1][2][6][7][9] |

### Key findings

- **A vendor's fix for a hosted platform does not answer the exposure question.** ServiceNow patched hosted instances itself (Confirmed [2][6]), so a hosted customer's remaining question is whether the instance was reached before the fix, which only the vendor's direct notice or the customer's own logs can settle (Inferred from [2][6]; the Cloud Security Alliance note makes the same point [10]). A self-hosted customer's question is whether a fixed build is running (Confirmed [2][6]).
- **The record names no technique for ServiceNow, so mitigation by guesswork is weak.** The CVE record gives a weakness class and an impact, not an attack path, and the sources reviewed describe no public proof of concept (Confirmed for the record [2]; Reported for the absence of public details [10]).
- **The severity numbers disagree across systems.** ServiceNow scores the flaw 9.3 under CVSS 4.0 and NVD scores it 10.0 under CVSS 3.1 (Confirmed [2][4]). The vectors treat reach beyond the vulnerable component differently: the 4.0 vector records no subsequent-system impact, while the 3.1 vector marks the scope as changed (Confirmed [2][4]); that difference is the readable reason the 3.1 number is higher (Inferred). They describe the same flaw and should each be cited with its system.
- **The Apple flaw is serious for a few people and unremarkable by its score.** A local vector with high complexity scores 7.0, and Apple's own words describe targeted use against specific individuals. Prioritize by who is at risk, not by the number (Confirmed [3][7]; Inferred).
- **Exploitation was reported on versions before iOS 27.3, and the fix is in 27.3.1.** Apple does not say whether 27.3 itself was the target (Confirmed for the wording [3][7]). Its security pages for the older releases shipped the same day (iPadOS 26.7.5, iOS and iPadOS 18.7.13, and iPadOS 17.7.12) list only CVE-2026-114015 (Confirmed [11][12][13]); none carries a MobileBackup entry or any statement on whether those releases are affected.

### Top recommendations

1. For ServiceNow, establish whether each instance is vendor-hosted or self-hosted. Self-hosted and partner-managed operators should move to a build the vendor advisory lists as fixed. Because neither the advisory nor the CVE record gives a workaround, as read on 24 December [2][6], the upgrade cannot wait for a normal change window (Inferred; the Cloud Security Alliance note gives the same advice [10]).
2. Review instance activity up to the point each instance was fixed. For a vendor-hosted instance, confirm it now runs a build the advisory lists as fixed, and review up to the date that build was applied, taken from the customer's own records or from ServiceNow's written confirmation; where that date cannot be established, review up to the day a fixed build was first verified on the instance, which is the present for one never verified. For a self-hosted or partner-managed instance, review up to the date a fixed build was confirmed running on it, and up to the present where it is not yet upgraded. Rotate credentials held in the instance unless misuse can be excluded. Part 4 lists what to look for, following the Cloud Security Alliance note (Confirmed for the advisory's fixed-build check [6]; Inferred for the window; Reported for the review list [10]).
3. A hosted customer should get written confirmation from the vendor that a fixed build runs on every instance, clones used for development and testing included, and should treat any direct notice of exploitation as an incident to investigate rather than a message to file (Inferred from [2][6]; the Cloud Security Alliance note makes the same recommendation [10]).
4. Update every supported iPhone and iPad to iOS or iPadOS 27.3.1, including devices in management systems, and check compliance reports for devices that have not updated (Confirmed for the fix [7]).
5. For people who may be targeted, such as journalists, activists and officials, treat this as a priority update, and note that the KEV entry sets a forensic triage flag for both CVEs, which asks agencies to look for signs of compromise as well as to patch (Confirmed [1]; Inferred for the audience).

## Scope and evidence standard

This study uses the CISA KEV catalog entries, the CVE records with CISA's Vulnrichment data, the NVD records, the ServiceNow customer advisory KB3241765, Apple's security content pages for iOS 27.3.1 and iPadOS 27.3.1 and for the older releases shipped the same day, CISA's BOD 26-04 implementation guidance, and three secondary reports for exploitation facts the official records omit. It covers the two 22 December 2026 additions. CISA's catalog also listed other entries on 23 December 2026, which are out of scope. No exploit was executed, and no exploit code, request payload or credential material is reproduced. The ServiceNow advisory itself was read; two companion FAQ articles it points to, KB3241763 and KB3241764, require a Now Support login and were not read.

**Confirmed** means an official source (the CVE record, the vendor advisory, CISA, NVD) supports the claim. **Reported** means a third-party write-up stated it without an independent official record, including any account of how the flaws were found or used. **Demonstrated** marks a capability a finder says it proved under stated conditions; no such claim appears here. **Inferred** marks the author's interpretation.

A KEV entry establishes that CISA holds evidence of exploitation. It does not establish who exploited the flaw, how many systems were affected, or whether a given organization was.

## Part 1: ServiceNow AI Platform, CVE-2026-138442

### What the record establishes

ServiceNow's CVE record, published on 17 December 2026, describes a sandbox escape in the ServiceNow AI Platform. The issue could enable an unauthenticated user to bypass the script sandbox restrictions and execute arbitrary code on the affected instance. The weakness is CWE-470, and the vendor's CVSS 4.0 vector is network, low complexity, no privileges, no user interaction, with high confidentiality, integrity and availability impact and no subsequent-system impact, scoring 9.3 (Confirmed [2]). NVD, which has completed its analysis, adds a CVSS 3.1 score of 10.0 with scope changed (Confirmed [4]).

A sandbox here is the restricted environment in which the platform runs server-side JavaScript that less-trusted input can influence, and a sandbox escape breaks out of that restriction (Reported [10]). The CVE record states only that an unauthenticated user can bypass the script sandbox restrictions and execute arbitrary code on the affected instance (Confirmed [2]); it does not describe the privileges that code then runs with. The record's CWE-470 label points to attacker-controlled input steering the platform's choice of classes or code to load, and nothing more is published about the path (Confirmed for the label [2]; Inferred for what it implies).

### Affected and fixed builds

The CVE record gives the affected builds as those below fixed points in several release families (Yokohama, Zurich, Australia and Brazil); the advisory tabulates fixed builds for Zurich, Australia and Brazil, and the news report on the KEV listing says the record also shows Yokohama patches (Confirmed [2][6]; Reported [8]). The two do not line up build for build, and neither states whether releases earlier than Yokohama are in scope, so an operator should match the exact build to the advisory rather than to a family-level summary (Confirmed for the sources; Inferred for the advice, which the Cloud Security Alliance note also gives [10]).

### Hosted and self-hosted exposure

ServiceNow states that it deployed an update to hosted instances and provided it to partners and self-hosted customers, and that customers who took part in its November patching program received the update (Confirmed [2][6]). The ongoing exposure is therefore in self-hosted and partner-managed instances that have not moved to a fixed build. No source reviewed gives the split between hosted and self-hosted customers or a count of exposed instances, and this study states none (Inferred from [2][6][10]).

### Exploitation status

ServiceNow's CVE record and its advisory both say the company detected limited exploitation before remediation, and that customers identified as affected were notified directly. The advisory says it found no malicious exploitation tied to the other two flaws in the same December batch, CVE-2026-133518 and CVE-2026-129922 (Confirmed [2][6]). The record carries no researcher credit, and the advisory says its issues came from internal testing, customer assessments or disclosure and bug bounty reports without saying which applies here (Confirmed [2][6]).

The public signals did not line up at first. A Cloud Security Alliance research note of 19 December reports that CISA's SSVC entry then rated exploitation none and that the flaw was not yet in KEV, and says that secondary reports quoted the advisory as finding no evidence of malicious exploitation (Reported [10]). The advisory itself carries a publication date of 16 December and a last-modified date of 22 December, its change log records only a single version 1.0 on 16 December marked initial publication, and its text states that ServiceNow issued the three December CVEs on 17 December (Confirmed [6]). The CVE record is consistent in one respect: its ServiceNow container was last updated on 17 December, the day it was published, so the limited-exploitation statement has stood in the record since first publication (Confirmed [2]). As it reads on 24 December the advisory states that limited exploitation was detected for this CVE, the opposite of the no-evidence wording the December reports quoted, so the advisory text may have changed between its 16 December publication and its 22 December modification; the change log does not record such an edit and the sources reviewed do not confirm one (Confirmed for the current text and dates [6]; Inferred for the possible change). CISA's SSVC entry now reads active, dated 22 December, and the KEV entry was added the same day with a forensic triage flag (Confirmed [1][2]).

The vendor never states when the activity occurred, how far it spread, whether it succeeded, or who was responsible. It calls the exploitation limited and publishes no indicators, so a customer cannot independently check whether its own instance was affected (Confirmed for the statement [2][6]; Inferred for the consequence; the Cloud Security Alliance note makes the same point [10]).

### Earlier ServiceNow sandbox flaws

The Cloud Security Alliance note lists three earlier ServiceNow script sandbox escape flaws disclosed during 2026, CVE-2026-6875, CVE-2026-6876 and CVE-2026-103093, and says that third parties, not ServiceNow, reported exploitation of the first (Reported [10]). A search of the KEV catalog JSON (version 2026.12.23, checked 24 December 2026) finds none of the three listed; the only earlier ServiceNow KEV entries are CVE-2024-4879 and CVE-2024-5217, each added to the catalog in July 2024 (Inferred from [1]). This study does not assume that CVE-2026-138442 shares a root cause with any of them; the sources reviewed do not say.

## Part 2: Apple iOS and iPadOS, CVE-2026-145459

### What the record establishes

Apple's security content page for iOS 27.3.1 and iPadOS 27.3.1, released 21 December 2026, lists CVE-2026-145459 under MobileBackup. The stated impact is that processing a maliciously crafted SQLite database may lead to arbitrary code execution, and the fix restricts the folders where SQLite databases are processed during backup (Confirmed [7]). The CVE record marks versions below 27.3.1 as affected, and CISA lists the weakness as CWE-89, SQL injection (Confirmed [1][3]). Apple's page does not describe how a crafted database reaches the component, and neither does any other source reviewed.

### Scope and score

Apple lists the update for iPhone 11 and later and for the iPad Pro 12.9-inch 4th generation and later, iPad Pro 11-inch 2nd generation and later, iPad Air 4th generation and later, iPad 9th generation and later, and iPad mini 6th generation and later (Confirmed [7]). The CVE record shows no score from Apple. CISA's ADP entry scores it 7.0 under CVSS 3.1 with a local attack vector, high complexity, no privileges and required user interaction, and NVD shows the same score as a secondary source (Confirmed [3][5]). The score fits a flaw that is hard to reach and does not by itself describe the campaign Apple reports.

### Exploitation status

Apple's wording is that it is aware of a report that the issue may have been exploited in an extremely sophisticated attack against specific targeted individuals on versions of iOS before iOS 27.3 (Confirmed [7]). It gives no count, target, actor or indicator. Apple credits two researchers on the MobileBackup entry, Maddie Stone of OpenAI and Bill Marczak of The Citizen Lab at the University of Toronto's Munk School; its page does not say who made the report of exploitation (Confirmed [7]). SecurityWeek reports that Stone described the flaw publicly as an in-the-wild zero-day, that she said OpenAI's new GPT-6.2 Cyber model assisted the investigation, and that no spyware link has been confirmed; it adds that both researchers were credited in 2023 for iOS zero-days used in an attempt to deliver commercial spyware (Reported [9]). The post by Stone was not read for this study, so those statements stay Reported. They are context, not attribution.

Two limits matter for readers. First, the exploitation statement names versions before iOS 27.3, while the fix and the CVE record's affected range run to 27.3.1, so the sources do not say whether 27.3 was exploited (Confirmed for the wording [3][7]). Second, Apple's security pages for the older iOS and iPadOS releases it published the same day (iPadOS 26.7.5, iOS and iPadOS 18.7.13, and iPadOS 17.7.12) list only CVE-2026-114015 (Confirmed [11][12][13]); they do not state whether those releases are affected by the MobileBackup flaw. An owner of an older device should read Apple's page for that device and not assume either answer.

### The same release, kept separate

The same release fixes two other flaws: CVE-2026-114015, a certificate validation issue in BoringSSL that could let an attacker in a privileged network position intercept traffic, and CVE-2026-145443, a WebKit issue that could reveal a user's IP address with Private Relay on. Apple's page attaches the exploitation statement only to the MobileBackup entry (Confirmed [7]). Neither of the other two is in the KEV catalog version checked (Inferred from a search of the catalog JSON [1]).

## Part 3: What the two share, and what they do not

| Question | ServiceNow CVE-2026-138442 | Apple CVE-2026-145459 |
|---|---|---|
| Who must act | Self-hosted and partner-managed operators; hosted customers confirm and review | Every owner of a supported iPhone or iPad |
| Reach | Network, no credentials | Local vector, user interaction, crafted database |
| Fix status | Fixed builds available; hosted instances already updated | iOS and iPadOS 27.3.1 available |
| Exploitation account | Vendor: limited, before remediation, customers notified | Vendor: a report of use against specific individuals |
| Mechanism published | Weakness class only | Component and impact only |
| Attribution | None published | None published |

Both fixes predate the KEV listing, both vendors describe narrow exploitation and not mass use, and neither has published indicators. A KEV date is a calendar fact: two entries on one day are not one campaign, and CISA's catalog does not say who exploited either flaw (Confirmed [1]; Inferred).

## Part 4: Find and fix it

### ServiceNow

Start with an inventory: which instances you run, whether each is vendor-hosted, self-hosted or partner-managed, and the build each reports. For self-hosted and partner-managed instances, compare the build to the advisory's list of fixed builds and upgrade where it is not on it (Confirmed [6]). Neither the advisory nor the CVE record gives a workaround, as read on 24 December [2][6], so when an upgrade must wait, the main stopgap is to narrow who can reach the instance, with address allow-lists, access confined to a private network, or a front end that refuses unauthenticated requests; because the attack path is undisclosed, none of these can be shown to block this flaw, so treat them as exposure reduction and not a fix (Inferred from [2][6]; the Cloud Security Alliance note recommends the same interim measures [10]). Record any such control with an owner and a removal date.

Then look back. Because the vendor describes exploitation before remediation, the review should cover activity up to the point each instance was fixed. For a vendor-hosted instance, first confirm it now runs a build the advisory lists as fixed, which the advisory asks every customer to check (Confirmed [6]); then run the review up to the date that build was applied to the instance, taken from the customer's own records or from ServiceNow's written confirmation, which recommendation 3 asks for. The CVE record published on 17 December describes the hosted update as already deployed, and the advisory says customers in the November patching program received the update (Confirmed [2][6]); neither gives a rollout date for an individual instance. A hosted instance in that program was most likely fixed before 17 December (Inferred). Where that date cannot be established, review up to the day the customer first verified a fixed build on the instance, which is the present for an instance never verified. A self-hosted or partner-managed instance stayed exposed until its own upgrade, which can fall after 17 December and after public disclosure, so review up to the date a fixed build was confirmed running on it, or to the present if it is not yet upgraded (Inferred for the window).

Citing analysts who covered the disclosure, the Cloud Security Alliance note recommends looking for unexplained script runs and script errors, scripts or business rules that were added or changed, new scheduled jobs, altered access controls or integrations, accounts newly granted administrator rights or role grants nobody can explain, bulk reads or exports of tables, and unusual outbound traffic, including from the agents that bridge the instance to internal networks; where misuse cannot be excluded, it advises rotating the credentials the instance holds, among them integration, OAuth and agent credentials (Reported [10]).

That look-back is also what CISA's forensic-triage requirement expects: the KEV required action for both CVEs invokes Binding Operational Directive 26-04, whose implementation guidance sets out triage steps, scoping, evidence preservation, patching, containment, analysis and an escalation decision, that an agency works through when a KEV addition calls for triage, alongside remediation (Confirmed [1][14]).

### Apple

Update iPhones and iPads to 27.3.1, and use management tooling to find devices that have not applied it (Confirmed for the fix [7]). A device that cannot run 27.3.1 should be checked against Apple's page for its own release. The pages for the older releases Apple shipped the same day list only CVE-2026-114015 (Confirmed [11][12][13]); they do not say whether those releases are affected by the MobileBackup flaw. For people at higher risk of targeted attack, a prompt update is the main step; the sources reviewed describe no indicators and no check an individual can run, so absence of symptoms is not evidence of safety (Inferred).

### The vulnerability-management view

Rank by who is exposed and what the flaw reaches. A self-hosted ServiceNow instance reachable from the internet on a build that is not fixed is the more urgent case, since it needs no credentials and the vendor confirms use. The Apple update matters most for a small set of people and costs little for everyone else (Inferred). Record the preconditions in the ticket so that a later reader does not re-escalate a hosted instance that was never in the exposed set.

## Part 5: Weakness and technique mapping

The mapping below is this study's interpretation of public definitions, checked on 24 December 2026. It is deliberately small.

| Label | Case support | Boundary |
|---|---|---|
| CWE-470 (138442) | Assigned by ServiceNow in the CVE record | The authoritative weakness label [2] |
| CWE-89 (145459) | Listed by CISA in the KEV entry | The label as CISA lists it; Apple's page describes processing a crafted database and does not use the term [1][7] |
| [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) | Unauthenticated network reach to a vulnerable ServiceNow instance | High-confidence analytical mapping for ServiceNow only |
| Techniques for the Apple flaw | The delivery route and any post-exploitation are unpublished | Not mapped; no incident sequence is in evidence |
| Persistence, lateral-movement or exfiltration techniques | No incident sequence exists to map for either flaw | Not mapped |

## Cross-cutting themes

### What is overstated and what is understated

The easy overstatement is to read a KEV listing as proof of widespread compromise. For ServiceNow the vendor says limited, and for Apple the vendor says specific targeted individuals; no source gives a count of victims for either. The easy understatement is the opposite: reading limited as not mine. An unauthenticated path to code on a platform that stores credentials for other systems is a high-value target, and the vendor's own statement that it saw use before the fix means a hosted customer cannot treat a patched instance as proof of a clean one (Inferred from [2][6]).

### A fixed version is not a clean system

Both fixes came before the catalog listing, and in both cases the use described came first. For ServiceNow, the fix reached hosted instances after limited exploitation. For Apple, the exploitation report concerns versions before iOS 27.3, and the fix shipped later in 27.3.1. Patching closes the door; it does not show who came through it. That is why the KEV entries carry a forensic triage flag, and why the checks in Part 4 look backward as well as forward (Inferred from [1][2][7]).

## Sources

1. CISA, Known Exploited Vulnerabilities Catalog, entries for CVE-2026-138442 and CVE-2026-145459 (catalog version 2026.12.23, checked 24 December 2026). https://www.cisa.gov/known-exploited-vulnerabilities-catalog
2. CVE Program, CVE Record CVE-2026-138442 (ServiceNow CNA; CISA ADP Vulnrichment). https://www.cve.org/CVERecord?id=CVE-2026-138442
3. CVE Program, CVE Record CVE-2026-145459 (Apple CNA; CISA ADP Vulnrichment). https://www.cve.org/CVERecord?id=CVE-2026-145459
4. NVD, CVE-2026-138442 (REST API, checked 24 December 2026). https://nvd.nist.gov/vuln/detail/CVE-2026-138442
5. NVD, CVE-2026-145459 (REST API, checked 24 December 2026). https://nvd.nist.gov/vuln/detail/CVE-2026-145459
6. ServiceNow, Security Advisory: December 2026 CVE Advisory Notification, KB3241765. https://support.servicenow.com/kb?id=kb_article_view&sysparm_article=KB3241765
7. Apple, About the security content of iOS 27.3.1 and iPadOS 27.3.1, 21 December 2026. https://support.apple.com/en-us/150281
8. SecurityWeek, CISA Calls for Urgent Patching of ServiceNow Flaw Exploited as Zero-Day, 23 December 2026. https://www.securityweek.com/cisa-calls-for-urgent-patching-of-servicenow-flaw-exploited-as-zero-day/
9. SecurityWeek, Apple Resolves iOS Zero-Day Linked to Highly Targeted Attack, 22 December 2026. https://www.securityweek.com/apple-resolves-ios-zero-day-linked-to-highly-targeted-attack/
10. Cloud Security Alliance AI Safety Initiative, ServiceNow CVE-2026-138442: Vendor-Reported Exploitation, Conflicting Signals, 19 December 2026. https://labs.cloudsecurityalliance.org/research/csa-research-note-servicenow-cve-2026-138442-sandbox-escape/
11. Apple, About the security content of iPadOS 26.7.5, 21 December 2026 (checked 24 December 2026). https://support.apple.com/en-us/150282
12. Apple, About the security content of iOS 18.7.13 and iPadOS 18.7.13, 21 December 2026 (checked 24 December 2026). https://support.apple.com/en-us/150283
13. Apple, About the security content of iPadOS 17.7.12, 21 December 2026 (checked 24 December 2026). https://support.apple.com/en-us/150284
14. CISA, BOD 26-04: Implementation Guidance for Prioritizing Security Updates Based on Risk, updated 10 December 2026 (checked 24 December 2026); the KEV notes field labels it Forensics Triage Requirements. https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk

## Related references

- [CVE Reference](/CVE_REFERENCE.md) and [CWE Reference](/CWE_REFERENCE.md) for the identifiers used here.
- [Internet-Facing Services Reference](/INTERNET_FACING_SERVICES_REFERENCE.md) for treating a public business platform as a front-door attack surface.
- [Vulnerability Prioritization Reference](/VULNERABILITY_PRIORITIZATION_REFERENCE.md) for ranking exposure by precondition and context rather than base score.
