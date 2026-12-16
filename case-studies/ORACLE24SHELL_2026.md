# Oracle24Shell: A Pre-Authentication RCE in Oracle Database XML DB (CVE-2026-127507)

*A TeamStarWolf case study. Published 16 December 2026; this study describes the situation as of 16 December 2026 (UTC). Oracle's advisory, the CVE record and the Zero Day Initiative advisory were published on 15 December and the finders' technical write-up the next day; no in-the-wild exploitation is confirmed, so every claim carries its source and the date it was read, and what is not yet established is said plainly.*

[All case studies](/case-studies/README.md) · Related: [Database Security](/DATABASE_SECURITY_REFERENCE.md), [Vulnerability Prioritization](/VULNERABILITY_PRIORITIZATION_REFERENCE.md), [CVE Reference](/CVE_REFERENCE.md)

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Oracle DBAs and database platform teams, vulnerability management leads, incident responders, and security engineers who run or embed Oracle Database

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 21 min (4,769 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You run Oracle Database or a product that embeds it, you need the facts of Oracle24Shell (CVE-2026-127507) one day after disclosure, or you want to decide how to patch, restrict the listener, and tell Oracle's advisory language apart from the finders' demonstrated impact

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Executive summary](#executive-summary), [Part 4: the defender view](#part-4-the-defender-view), [MITRE mappings](#mitre-mappings)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Database Security Reference](/DATABASE_SECURITY_REFERENCE.md), [Vulnerability Prioritization Reference](/VULNERABILITY_PRIORITIZATION_REFERENCE.md), [CVE Reference](/CVE_REFERENCE.md), [Ghostcat (CVE-2020-1938)](/case-studies/GHOSTCAT_CVE_2020_1938.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## Executive summary

On 15 December 2026 Oracle published the fix for **CVE-2026-127507** in its December 2026 Critical Security Patch Update, alongside the CVE record and the Zero Day Initiative advisory ZDI-26-1268; the next day the finders at Xint published their technical write-up under the name **Oracle24Shell** (**Confirmed**: Oracle's advisory and CVE record, and ZDI, for the fix, the records and the date; **Reported**: Xint for the write-up and the name). It is a pre-authentication flaw in the **XML Database (XDB)** component of Oracle Database Server. Oracle scores it CVSS 9.8 and, in its own record, says an "unauthenticated attacker with network access via HTTPS" can "compromise XML Database" with a result of "takeover of XML Database" (**Confirmed**: Oracle); ZDI, the coordinating body, describes it as code execution "in the context of the service account" (**Confirmed**: ZDI). Xint demonstrates that impact concretely: a reverse shell as the `oracle` operating-system account on a default Oracle Database Free 23.26.3 for Linux x86-64 (**Demonstrated**: Xint, on a test server).

The flaw sits in a component that is present by default and reachable before any login, through the database's own network listener. According to Xint's code analysis the memory-safety bug has been there since Oracle 9.2.0.1 in 2002, which is the "24" in the name (**Reported**: Xint, from its code analysis; Tenable repeats Xint's 2002 origin rather than confirming it independently). The lesson for defenders is that the Oracle Net listener is not only a SQL endpoint: XDB's HTTP path is attack surface that many operators do not know they expose.

As of this writing there is no confirmed exploitation in the wild. Xint says it does not know whether the flaw has been used in real-world attacks, and its public demonstration used a test server (**Reported**: Tenable, quoting Xint). Oracle's advisory names no exploitation of this CVE (**Confirmed**: Oracle), the CVE record's CISA SSVC assessment of 15 December records Exploitation "none" (**Confirmed**: CISA, in the CVE record), and the CVE is not in CISA's Known Exploited Vulnerabilities catalog, version 2026.12.15 released at 17:48:53Z on 15 December (**Confirmed**: CISA, read 16 December 2026). Third-party code claiming to exploit the flaw had appeared on a public repository by 16 December; Tenable says it has not verified it, and this study neither links nor relies on it (**Reported**: Tenable). That the flaw is not being exploited at all is **Inferred** from these points one day in.

Evidence grade: **Confirmed** for the CVE, the CVSS score and vector, the affected versions, the fix and the 15 December records, and the KEV absence (Oracle's CVE record and advisory, ZDI, and CISA's catalog); the mechanism, the reachability detail, the 2002 origin and the mitigations are **Reported**, attributed to Xint or Tenable; the operating-system command execution is **Demonstrated** in Xint's lab; the report date (28 October 2026) and the Zero Day Initiative channel are **Confirmed** from the ZDI advisory; and the absence of in-the-wild use is **Inferred** one day in.

### Key facts at a glance

| Field | Oracle24Shell (CVE-2026-127507) |
|---|---|
| Oracle record | Vulnerability in the XML Database component of Oracle Database Server |
| Class | Memory corruption before authentication; Xint describes an integer underflow leading to a one-byte out-of-bounds write. Oracle assigns no CWE; CISA's ADP entry in the CVE record adds CWE-284 (Improper Access Control); CWE-191 to CWE-787 is this study's own mapping |
| CVSS (Oracle) | 9.8, vector `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (Confidentiality, Integrity and Availability all High) |
| Severity | Critical (the CVSS 9.8 band; Oracle publishes no separate severity label) |
| Reach | Pre-auth, over the network; Oracle says "via HTTPS", Xint reaches XDB's HTTP path through the default Oracle Net listener (TCP/1521), and on old releases through XDB HTTP on TCP/8080. The attacker must know the target database name (the service name is `<database>XDB`) |
| Impact | Oracle: "takeover of XML Database". ZDI: code execution "in the context of the service account". Xint: a reverse shell as the `oracle` account, demonstrated on a default Oracle Database Free 23.26.3 for Linux x86-64 |
| Affected (Oracle) | Oracle Database Server 19.3 to 19.32, 21.3 to 21.24, and 23.4.0 to 23.26.3 |
| Fixed | This CVE: 19.33 or later and 23.26.4 or later, and 21.x via the December 2026 CSPU (**Reported**: Xint). Apply the full December update: the companion CVE-2026-127506 reaches 19.33 and 23.26.4 (**Confirmed**: Oracle's matrix for the range; **Reported**: Tenable for the advice) |
| Origin | Present since Oracle 9.2.0.1 (2002) per Xint's code analysis (**Reported**) |
| Discovery | Taisic Yun (@taisic_), reported to Oracle through the Trend Micro Zero Day Initiative (ZDI-26-1268) on 28 October 2026 |
| In-the-wild (as of 16 Dec) | None confirmed; not in CISA KEV (2026.12.15); CISA SSVC Exploitation "none"; unverified third-party exploit code posted by 16 December |
| Fix | Oracle Critical Security Patch Update, December 2026 (released 15 December 2026) |

### Key findings

- **Pre-authentication, in the default configuration, through the listener.** Oracle's own record classes it as an unauthenticated, network-reachable compromise of the XML Database scored CVSS 9.8 (**Confirmed**: Oracle). Xint describes the reachable surface as XDB's HTTP path, present by default and exposed through the Oracle Net listener rather than only a separate web port (**Reported**: Xint).
- **A 24-year-old latent bug.** Xint's analysis places the flaw in code introduced with Oracle 9.2.0.1 in 2002 and present through 23.26.3; Tenable repeats Xint's 2002 origin rather than confirming it independently (**Reported**: Xint). The bug is an integer underflow in the parser that reads the request's authentication details before any login check.
- **Three records bound the impact differently.** Oracle's record describes "takeover of XML Database" reached "via HTTPS" (**Confirmed**: Oracle); ZDI, the coordinating body, describes code execution "in the context of the service account" (**Confirmed**: ZDI); and Xint demonstrates a reverse shell as the `oracle` account through the Oracle Net listener (**Demonstrated**: Xint, in a lab). Oracle's own wording does not spell out operating-system command execution; this study keeps the three apart and attributed.
- **No confirmed exploitation, but unverified exploit claims are circulating.** The CVE is not in CISA KEV (version 2026.12.15) and the CVE record's CISA SSVC assessment records Exploitation "none" (**Confirmed**: CISA); Tenable reports that Xint says it does not know whether the flaw has been used in real-world attacks, and that a third-party repository claiming exploit code, which Tenable has not verified, had appeared by 16 December (**Reported**: Tenable). This study does not link that code.
- **A named researcher, reported through the Zero Day Initiative.** Oracle credits "Taisic Yun of Xint working with Trend Micro Zero Day Initiative" and ZDI credits "Taisic Yun (@taisic_) of Theori, with Xint" (**Confirmed**: Oracle's advisory, ZDI). The flaw was reported to Oracle through the ZDI on 28 October 2026 (ZDI-26-1268); Xint named it, in its own words, "hidden for 24 years, exploitable 24 hours a day" (**Reported**: Xint).

### Top recommendations

1. Apply the full December 2026 update for your release now, not only the releases that fix this CVE (19.33 or later, 23.26.4 or later, or the December update for 21.x): the companion CVE-2026-127506 (CVSS 9.9) reaches 19.33 and 23.26.4, so stopping at those leaves it open. Confirm the installed patch id in each Oracle home rather than trusting the base version alone (**Confirmed**: Oracle publishes the fix in the December 2026 CSPU; **Reported**: Tenable on applying the full update and checking the patch id).
2. Where you cannot patch at once, narrow the surface: limit the Oracle Net listener (TCP/1521 by default) to trusted clients, and disable or block the unused XDB HTTP presentation path (**Reported**: Xint). Check which applications use XDB before blocking it, so the change does not break them (**Reported**: Tenable).
3. Inventory by network reachability, not only internet exposure. The listener is reachable on internal networks as well, and a review limited to public web servers could miss an affected database (**Reported**: Tenable).
4. For appliances and products that embed Oracle Database, do not wait for your own patch cycle: ask the supplier for an updated image or package that carries the December 2026 fix (**Reported**: Tenable).

## Scope and method

This study covers CVE-2026-127507 (Oracle24Shell), drawn from the primary records read on 16 December 2026: Oracle's CVE record and its December 2026 Critical Security Patch Update advisory, the Zero Day Initiative advisory ZDI-26-1268, Xint's write-up, Tenable's analysis, and CISA's catalog. The report date (28 October 2026), the 15 December records and the finders' 16 December write-up are kept apart, and the differing impact language of Oracle, ZDI and Xint is kept visible. This study does not reproduce the malformed header, the request sequence, the heap layout or the callback data, and it does not link third-party exploit code. Each claim carries one of four evidence grades.

| Grade | Meaning |
|---|---|
| Confirmed | A primary record states it: Oracle's CVE record or advisory, the ZDI advisory, or CISA's catalog |
| Reported | A single vendor or researcher states it and it is not independently corroborated here |
| Demonstrated | A research reproduction, with no in-the-wild use established at the time |
| Inferred | This study's reading where the sources are silent or do not agree; the basis is given |

## Part 1: the vulnerability

### What Oracle says

Oracle's record for CVE-2026-127507 places the flaw in the "XML Database component of Oracle Database Server" and scores it CVSS 3.1 base 9.8 with the vector `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, so confidentiality, integrity and availability are all rated High (**Confirmed**: Oracle, CVE record read 16 December 2026). In Oracle's own words it is an "easily exploitable vulnerability" that "allows unauthenticated attacker with network access via HTTPS to compromise XML Database", and "successful attacks of this vulnerability can result in takeover of XML Database" (**Confirmed**: Oracle). The supported versions Oracle lists as affected are Oracle Database Server 19.3 to 19.32, 21.3 to 21.24, and 23.4.0 to 23.26.3 (**Confirmed**: Oracle). Oracle's own container assigns no CWE; the CISA ADP container in the same CVE record adds CWE-284 (Improper Access Control) and an SSVC assessment dated 15 December 2026 with Exploitation "none", Automatable "yes" and Technical Impact "total" (**Confirmed**: CISA, in the CVE record).

### What the finders demonstrate

Xint, which disclosed the flaw, describes the bug in prose that this study summarizes without reproducing the header or any code. The vulnerable code is XDB's HTTP Authorization parser, which runs before the server checks any credentials. A malformed Authorization header makes the parser compute the user name length as minus one; stored in a 16-bit unsigned field that value becomes 65,535, and the code writes a single NUL byte at that offset, roughly 64 KiB past the user name buffer, with no bounds check. That is an integer underflow that leads to a one-byte out-of-bounds write (**Reported**: Xint; in CWE terms CWE-191 leading to CWE-787, which is this study's mapping rather than Oracle's).

After ordinary setup requests on the same connection, Xint reports that the single NUL write redirects a pointer so that code already present in the Oracle binary passes an attacker-supplied string to the C library's `system()` call; no injected shellcode is needed, and the command runs as the `oracle` operating-system account. Xint demonstrated this end to end as a reverse shell on a default Oracle Database Free 23.26.3.0.0 for Linux x86-64 (**Demonstrated**: Xint, on a test server). Two limits of the demonstration are worth noting: the attacker must know the target database name (the XDB service name is `<database>XDB`, `FREEXDB` by default), and the tested binary is non-PIE, so the memory addresses in Xint's chain are specific to that build (**Reported**: Xint; **Reported**: Tenable).

The reachability matters as much as the bug. On current 23.x releases Xint says XDB's HTTP path is reached through the default Oracle Net listener on TCP/1521, by asking for HTTP presentation with a service name of the form `<database>XDB` (on Oracle Database Free the default is `FREEXDB`); on the older 9.2 and 10.2 releases the XDB HTTP and WebDAV service listened on TCP/8080 by default in a standard install (**Reported**: Xint). In other words the HTTP endpoint Oracle's record reaches "via HTTPS" is, in a modern default install, exposed through the same listener that serves database connections.

### Three records of the same flaw, kept apart

Oracle, ZDI and Xint describe one bug but bound its impact differently, and the honest record keeps all three. Oracle's CVE record stops at "takeover of XML Database" reached "via HTTPS", with a 9.8 vector whose confidentiality, integrity and availability impacts are High (**Confirmed**: Oracle). ZDI, the coordinating body, states that an attacker can "execute code in the context of the service account" (**Confirmed**: ZDI). Xint demonstrates that concretely: a reverse shell as the `oracle` operating-system account, reached through the Oracle Net listener (**Demonstrated**: Xint). The three are consistent, and each is more specific than the last; Oracle's own wording does not itself say "operating-system command execution", so a reader who takes only Oracle's language would understate what ZDI states and Xint shows. This study treats the operating-system command execution as Demonstrated in a lab, not as a Confirmed property of every affected deployment.

### Timeline

| Date (2026 unless noted, UTC where given) | Event | Grade |
|---|---|---|
| 2001 | Oracle 9.0.1 predates the XDB Authorization handling that later introduces the flaw (Xint, from code analysis) | Reported |
| 2002 | Oracle 9.2.0.1 adds that handling and introduces the underflow; the flaw is present from then through 23.26.3 (Xint; Tenable repeats this origin) | Reported |
| 28 October | Taisic Yun reports the flaw to Oracle through the Trend Micro Zero Day Initiative (ZDI-26-1268, ZDI-CAN-36322) | Confirmed (ZDI) |
| 15 December | Oracle publishes the fix in its December 2026 CSPU; the CVE record is published at 20:25:27Z; ZDI publishes ZDI-26-1268 as the coordinated public release | Confirmed (Oracle, ZDI) |
| 15 December | CISA releases KEV catalog 2026.12.15 at 17:48:53Z, before the CVE record is published; it does not list CVE-2026-127507 | Confirmed (CISA) |
| 16 December | Xint publishes its technical write-up and the Oracle24Shell name; Tenable publishes its FAQ; unverified third-party exploit code has appeared by this date | Reported |

The ZDI advisory dates the report to Oracle to 28 October 2026 and the coordinated release to 15 December 2026: 48 days from report to public release (**Confirmed**: ZDI). The KEV catalogue that omits the CVE (2026.12.15) was released at 17:48:53Z on 15 December, before the CVE record was published at 20:25:27Z, so its silence predates the disclosure.

## Part 2: the listener is the attack surface

What makes Oracle24Shell notable is less the single-byte write than where the vulnerable code sits. XDB, the XML Database component, is installed with the database and its HTTP handler is present in a default configuration. On a modern release the handler is reachable through the Oracle Net listener itself, so an organization that exposes TCP/1521 for ordinary database clients may also be exposing the XDB HTTP path to the same unauthenticated callers, without having stood up a separate web server (**Reported**: Xint). On older releases the exposure was even plainer, with XDB HTTP and WebDAV listening on TCP/8080 by default (**Reported**: Xint).

This is a familiar shape. A protocol endpoint that an operator thinks of as internal plumbing turns out to be a pre-authentication code path reachable from the network. The 2020 Ghostcat flaw in Apache Tomcat was the same lesson on a different stack: the AJP connector, meant for a front-end web server to talk to Tomcat, was reachable and abusable before authentication where it was left exposed. The defensive move is the same in both cases: treat every listening port as attack surface, not only the ones that speak HTTP on the usual web ports, and reduce the set of callers that can reach them. See [the Ghostcat study](/case-studies/GHOSTCAT_CVE_2020_1938.md) for the Tomcat case and [the Database Security Reference](/DATABASE_SECURITY_REFERENCE.md) for listener and network controls on Oracle and other database engines.

Because the listener is reachable on internal networks as well as from the internet, Tenable warns that a review limited to public web servers could miss affected databases, and that affected databases reachable through the Oracle Net listener should be prioritized wherever they sit (**Reported**: Tenable). An internal-only database is not out of scope: it is in scope for any attacker who has already reached the internal network.

## Part 3: who found it, and how it was disclosed

The flaw was discovered by Taisic Yun (@taisic_) and reported to Oracle through the Trend Micro Zero Day Initiative. Oracle's advisory credits "Taisic Yun of Xint working with Trend Micro Zero Day Initiative" (jointly for CVE-2026-127505 and CVE-2026-127507), and the ZDI advisory ZDI-26-1268 credits "Taisic Yun (@taisic_) of Theori, with Xint" (**Confirmed**: Oracle's advisory, ZDI). The ZDI disclosure timeline records the report to Oracle on 28 October 2026 and the coordinated public release on 15 December 2026, 48 days later (**Confirmed**: ZDI).

Oracle published the CVE record as the assigning authority, with the score, vector, description and affected-version list quoted above, and its December 2026 CSPU advisory carries both the credit statement and the risk matrix (**Confirmed**: Oracle). The coordinating body was the Zero Day Initiative: the report reached Oracle through ZDI, which published ZDI-26-1268 on the coordinated release date. Xint, whose write-up carries the detailed analysis, is credited by ZDI as the researcher's affiliation alongside Theori; Xint's own site footer reads "© 2026 Theori" (**Reported**: Xint; ZDI).

On the name: Xint says it named the flaw Oracle24Shell, in its own words "hidden for 24 years, exploitable 24 hours a day" (**Reported**: Xint).

## Part 4: the defender view

### Patch, and where you cannot patch, reduce the surface

Patching is the full remediation. Oracle publishes the fix in its December 2026 Critical Security Patch Update advisory of 15 December; Xint lists the fixed releases as 19.33 or later and 23.26.4 or later, with 21.x fixed through the December update (**Reported**: Xint). Apply the full December update, not only those releases: the companion CVE-2026-127506 (CVSS 9.9) affects through 19.33 and 23.26.4 (**Confirmed**: Oracle's matrix), so stopping at the releases that fix this one CVE leaves it exposed (**Reported**: Tenable for applying the full update). Verify the applied patch id in each Oracle home, not only the base version (**Reported**: Tenable); because a home can carry out-of-cycle patches, the base version alone can mislead (this study's reasoning). For software and appliances that embed Oracle Database, the fix has to come from the supplier's updated image, so raise it with them rather than waiting for a local patch window (**Reported**: Tenable).

Where an emergency patch is not yet possible, the surface can be narrowed. Xint's guidance, in this study's words, is to allow the Oracle Net listener only from trusted clients and to disable or block the unused XDB HTTP presentation path (**Reported**: Xint). Tenable adds that you should check which applications use XDB before blocking it, so the change does not break them (**Reported**: Tenable). These are stop-gaps that shrink who can reach the vulnerable parser; they are not a substitute for the patch.

### Detection

One day after disclosure there is little published detection content specific to this flaw, and this study does not invent signatures it has not seen. Two general lines of monitoring follow from the mechanism and are offered as this study's own reasoning (**Inferred**), to be validated in each environment. First, a database server that suddenly spawns an operating-system shell or other child processes under the `oracle` account is anomalous: a database rarely needs to run shell commands, so process-creation telemetry on database hosts is worth watching. Second, unexpected HTTP-presentation connections to XDB service names arriving at the listener from untrusted sources are worth logging where the listener and any fronting proxy can record them. Neither is a vendor-published rule, and both should be tuned against a known-good baseline before being trusted.

### MITRE mappings

The techniques below describe the flaw as Xint demonstrated it, not observed in-the-wild activity, because none has been reported. Each identifier was checked against the MITRE ATT&CK v20.0 data the library ships.

| Technique | ID | Why |
|---|---|---|
| Exploit Public-Facing Application | T1190 | The unauthenticated request to XDB's HTTP path through the Oracle Net listener is the initial access (**Demonstrated**: Xint) |
| Command and Scripting Interpreter: Unix Shell | T1059.004 | The demonstrated chain opens a reverse shell as the `oracle` account on Linux x86-64 via `system()`; on other platforms the sub-technique is not established (**Demonstrated**: Xint) |

Because no post-exploitation activity has been observed in the wild, this study maps no further techniques. Mapping techniques that no source has reported would overstate what is known.

### The vulnerability-management lens

CVE-2026-127507 is not in CISA's Known Exploited Vulnerabilities catalog (version 2026.12.15, read 16 December 2026), and the CVE record's CISA SSVC assessment records Exploitation "none" (**Confirmed**: CISA). That absence is not permission to wait. For US federal civilian agencies, **BOD 26-04, "Prioritizing Security Updates Based on Risk,"** sets a remediation deadline from four inputs, not from KEV status alone: asset exposure, KEV status, exploit automation and technical impact. The CVE record marks this flaw Automatable "yes" with Technical Impact "total" (**Confirmed**: CISA), and on those values the directive's Table 1 requires remediation within 3 calendar days on a publicly exposed asset (which Appendix A defines as one "accessible to unauthenticated or untrusted entities via public networks, such as the internet, regardless of its physical or logical location") and within 60 days on one that is not, the clock starting at whichever comes first: CISA adding the CVE to KEV, or the agency identifying it on an asset. A later KEV listing shortens the 60-day case to 3 days and adds a forensic triage (**Confirmed**: CISA's directive, with Table 1 as published by CERT/CC). The directive's Phase III obligations, these timelines included, took effect 180 days after its 10 June 2026 issuance, so they bind now (**Confirmed**: CISA). The practical reading is the opposite of waiting: for a federal agency the deadline runs from the day the database is found, KEV listing or not, and the severity and reachability make an emergency patch the right call for everyone else. See [the Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md).

Two program points follow. First, measure exposure by network reachability rather than internet exposure alone: the affected surface is the Oracle Net listener, which is routinely reachable inside the perimeter, so an external-only scan understates the risk. Second, track remediation by applied patch id per Oracle home, not by the base release, since a home can be patched out of cycle. See [the Vulnerability Prioritization Reference](/VULNERABILITY_PRIORITIZATION_REFERENCE.md) and [the Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md).

## What is not yet established

- Whether the flaw is being exploited in the wild. As of 16 December no source reports in-the-wild use, it is not in KEV, and Xint's demonstration used a test server; the absence of exploitation is **Inferred** one day in.
- Whether the unverified third-party exploit code that had appeared by 16 December actually works.
- The exact release dates of the fixed 19.33 and 23.26.4 Release Updates, and whether they predate the 15 December advisory. The sources read give the fix through the December update but not those release dates, and Oracle's advisory lists 19.33 and 23.26.4 as themselves affected by the companion CVE-2026-127506.
- The full set of affected legacy releases. Xint's code analysis traces the bug to 9.2.0.1 (2002); Oracle's matrix lists only supported releases (19.x, 21.x, 23.x).
- The command-execution sub-technique on platforms other than the demonstrated Linux x86-64 build.

## Cross-cutting themes

- **Default-on components are attack surface.** XDB's HTTP handler was present and reachable without anyone choosing to deploy a web service. Inventory what each listener actually exposes, not only the services you meant to run.
- **Latent bugs outlive their authors.** A one-byte write introduced in 2002 survived 24 years of releases. Old code paths in widely deployed software repay systematic re-analysis; Xint says it "works systematically, analyzing a wide range of code paths", which is how it describes finding this one.
- **Patch cadence meets disclosure timing.** Oracle now ships a security update every month on the third Tuesday, a Critical Security Patch Update in the months between its quarterly Critical Patch Updates; the fix, the CVE record and the ZDI advisory were public on 15 December and the finders' write-up the next day, before any exploit had been proven to work. The window to patch ahead of a working public exploit is real but short.
- **Read each record's words and keep them apart.** Oracle records "takeover of XML Database"; ZDI records code execution "in the context of the service account"; the finders demonstrate a reverse shell as the `oracle` account. All three belong in the record, each with its grade.

## Sources

Each source is cited at the page read, with the title as the page shows it. The finders' page is linked because, although it prints the malformed header and annotated decompiled excerpts, it withholds the full request sequence, the heap layout and the callback data, stopping short of a working exploit; if the CVE is later listed in KEV or exploitation is reported, this citation should drop its link, as in the NemesIIS study. Third-party code claiming to exploit the flaw is deliberately not linked, and was not verified.

- Oracle, CVE record for CVE-2026-127507 (Oracle Corporation as the assigning authority; CVSS 3.1 base 9.8, vector `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`; component "XML Database component of Oracle Database Server"; affected 19.3-19.32, 21.3-21.24 and 23.4.0-23.26.3; record published 15 December 2026 20:25:27Z). The record's CISA ADP container adds CWE-284 and an SSVC assessment (Exploitation "none", Automatable "yes", Technical Impact "total", 15 December 2026). https://www.cve.org/CVERecord?id=CVE-2026-127507; read 16 December 2026.
- Oracle, "Oracle Critical Security Patch Update Advisory - December 2026" (the advisory that ships the fix), for the Database Server risk matrix (CVE-2026-127507: XML Database, privilege required None, protocol HTTPS, remotely exploitable without authentication, 9.8, affected 19.3-19.32 / 21.3-21.24 / 23.4.0-23.26.3), the credit statement ("Taisic Yun of Xint working with Trend Micro Zero Day Initiative: CVE-2026-127505, CVE-2026-127507"), the companion CVE-2026-127506 (Oracle Text, CVSS 9.9, affected through 19.33 and 23.26.4) and CVE-2026-127508, the monthly third-Tuesday patch schedule, and "Modification History ... 2026-December-15 Rev 1. Initial Release", https://www.oracle.com/security-alerts/cspudec2026.html; read 16 December 2026.
- Xint, "Oracle24Shell: A 24-Year-Old Pre-Authentication RCE in Oracle Database's Default Configuration" (dated 16 December 2026; the site footer reads "© 2026 Theori"), for the mechanism, reachability, the 2002 origin, the name, the Linux x86-64 reverse-shell demonstration and its build-specific limits, https://xint.io/blog/oracle24shell-remote-code-execution; read 16 December 2026.
- Trend Micro Zero Day Initiative, advisory ZDI-26-1268 (ZDI-CAN-36322), "Oracle Database XML DB Authorization Parsing Integer Underflow Remote Code Execution Vulnerability" (15 December 2026; CVSS 9.8; "execute code in the context of the service account"; disclosure timeline 2026-10-28 reported to vendor, 2026-12-15 coordinated public release; credit "Taisic Yun (@taisic_) of Theori, with Xint"), https://www.zerodayinitiative.com/advisories/ZDI-26-1268/; read 16 December 2026.
- Tenable, "Oracle24Shell (CVE-2026-127507): Frequently asked questions about remote code execution vulnerability in Oracle Database" (by Satnam Narang and Alexis Clark, 16 December 2026), for the exploitation status (quoting Xint), the "apply the full December update" guidance and the companion CVE-2026-127506 range, the check-which-apps-use-XDB step, the Linux x86-64 demonstration platform, and the unverified third-party exploit claim, https://www.tenable.com/blog/oracle24shell-cve-2026-127507-frequently-asked-questions-about-remote-code-execution; read 16 December 2026.
- CISA, Known Exploited Vulnerabilities catalog, checked for CVE-2026-127507 and not found, https://www.cisa.gov/known-exploited-vulnerabilities-catalog (feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json); read 16 December 2026.
- CISA, Binding Operational Directive BOD 26-04, "Prioritizing Security Updates Based on Risk," for the four Table 1 inputs (asset exposure, KEV status, exploit automation, technical impact), the clock that starts at whichever comes first of a KEV listing or the agency identifying the vulnerability on an asset, the "& forensic triage" meaning, and the Phase III start 180 days after the 10 June 2026 issuance, https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk; read 16 December 2026.
- CERT Coordination Center (CERT/CC), SSVC project, `data/csv/cisa/cisa_bod_26_04_1_0_0.csv` at commit 396ade55, for BOD 26-04 Table 1 as data (with Automatable "yes" and Technical Impact "total": 3 days if publicly exposed and 60 days if not when the CVE is not in KEV, and 3 days with forensic triage once it is in KEV), https://github.com/CERTCC/SSVC/blob/396ade559cb90a52b4af5b4887a1db06b81dd5e4/data/csv/cisa/cisa_bod_26_04_1_0_0.csv; read 16 December 2026.
- MITRE ATT&CK v20.0, as shipped in the library, for the technique identifiers.

## Related references

- [Ghostcat (CVE-2020-1938)](/case-studies/GHOSTCAT_CVE_2020_1938.md), the Apache Tomcat AJP connector flaw: another default listener reachable before authentication
- [NemesIIS and IIS2Bleed (CVE-2026-142748 and CVE-2026-145705)](/case-studies/NEMESIIS_IIS2BLEED_2026.md), the same-month pre-authentication flaws in Microsoft's web stack
- [Log4Shell (CVE-2021-44228)](/case-studies/LOG4SHELL.md), a latent flaw in a ubiquitous component that became universal exposure overnight
- [Database Security Reference](/DATABASE_SECURITY_REFERENCE.md), [Vulnerability Prioritization Reference](/VULNERABILITY_PRIORITIZATION_REFERENCE.md), [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md), [CVE Reference](/CVE_REFERENCE.md)
