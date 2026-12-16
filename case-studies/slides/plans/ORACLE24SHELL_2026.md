# Slide plan: Oracle24Shell: A Pre-Authentication RCE in Oracle Database XML DB (CVE-2026-127507)

- Study: case-studies/ORACLE24SHELL_2026.md
- Cover title: Oracle24Shell, CVE-2026-127507 / A Pre-Authentication RCE / in Oracle Database XML DB
- Subtitle: A default-on component, reachable before login through the database's own listener
- Published: 16 December 2026
- Notes: Slide plan for the deck of the study case-studies/ORACLE24SHELL_2026.md. Sources are named in the notes; grades follow the study.

## EXECUTIVE SUMMARY | A default-on database component is taken over before any login

- Oracle published the fix for CVE-2026-127507 on 15 December, with the CVE record and the ZDI advisory ZDI-26-1268; Xint's write-up and the Oracle24Shell name followed the next day.
- The flaw is in the XML Database (XDB) component of Oracle Database Server; Oracle scores it CVSS 9.8 and calls it an unauthenticated, network-reachable takeover of XDB.
- ZDI, the coordinating body, calls it code execution in the context of the service account; Xint demonstrates a reverse shell as the oracle account on Linux x86-64.
- Its origin is code from Oracle 9.2.0.1 in 2002, so the bug is about 24 years old (Xint, from code analysis; Tenable repeats this origin).
- No in-the-wild use is confirmed; the CVE is not in CISA's KEV catalog (2026.12.15) and its SSVC assessment records Exploitation none.
Caption: Grades: Confirmed for Oracle, ZDI and the KEV absence; Reported for the mechanism; Demonstrated for the lab reverse shell.
Notes: Fix, records and dates (Oracle CVE record and advisory; ZDI; Xint for the write-up). Component and score (Oracle). Service-account code execution (ZDI); reverse shell on Linux x86-64, demonstrated (Xint). 2002 origin (Xint). KEV absence and SSVC (CISA, read 16 December).

## KEY FACTS | One critical pre-auth flaw, patched and not yet seen in the wild

Stat: 9.8 | CVSS 3.1 base score in Oracle's record
Stat: 24 | Years old, since Oracle 9.2.0.1 in 2002
Stat: 1521 | Default Oracle Net listener port that reaches XDB
Stat: 0 | Confirmed in-the-wild cases; not in CISA KEV
- Affected: Oracle Database Server 19.3 to 19.32, 21.3 to 21.24, and 23.4.0 to 23.26.3.
- Fixed: 19.33+, 23.26.4+, 21.x via the December patch (Xint); apply the full December update, as CVE-2026-127506 reaches 19.33 and 23.26.4 (Tenable).
- Discovered by Taisic Yun (@taisic_), reported to Oracle through the Trend Micro Zero Day Initiative (ZDI-26-1268) on 28 October 2026.
- Oracle assigns no CWE; CISA's ADP entry adds CWE-284; the finders describe an integer underflow leading to a one-byte out-of-bounds write.
Notes: CVSS and affected versions (Oracle CVE record). 2002 origin and fixed versions (Xint); full-update note (Tenable). Listener port (Xint). Discovery and channel (Oracle advisory; ZDI). KEV absence (CISA). CWE note (Oracle; CISA ADP; Xint for the mechanism).

## PART 1 | The bug is in the parser that reads credentials before any login

- XDB's HTTP Authorization parser runs before the server checks any credentials.
- A malformed Authorization header makes the parser compute the user name length as minus one.
- Stored in a 16-bit field that becomes 65,535, and the code writes one NUL byte about 64 KiB past the buffer, with no bounds check.
- After ordinary setup requests, that one-byte write redirects a pointer into code that passes a string to the C library's system().
Caption: No injected shellcode is needed; existing code in the Oracle binary runs the command as the oracle account.
Notes: Mechanism reported by Xint in prose; this deck does not reproduce the header or any code. Integer underflow to a one-byte out-of-bounds write (Xint).

## PART 1 | Oracle, ZDI and the finders bound the impact differently

Left: What the records state
- Oracle: component XML Database, CVSS 9.8, confidentiality, integrity and availability all High.
- Oracle: an unauthenticated attacker with network access via HTTPS can take over XML Database.
- ZDI: the attacker can execute code in the context of the service account.
Right: What Xint demonstrates
- A reverse shell as the oracle OS account on Oracle Database Free 23.26.3 for Linux x86-64.
- Reached through the Oracle Net listener, not a separate web server.
- Consistent with the records; it simply shows the deeper, concrete impact.
Caption: All three belong in the record: Oracle and ZDI Confirmed, the finders' reverse shell Demonstrated in a lab.
Notes: Oracle record wording and score (Oracle). Service-account code execution (ZDI). Reverse shell on 23.26.3 for Linux x86-64 (Xint).

## PART 1 | The report, the 15 December records, and the next-day write-up

| Date | Event |
|---|---|
| 2002 | Oracle 9.2.0.1 introduces the underflow; it persists through 23.26.3 (Xint) |
| 28 Oct 2026 | Taisic Yun reports the flaw to Oracle through the ZDI (ZDI-26-1268) |
| 15 Dec 2026 | Oracle publishes the fix and the CVE record (20:25Z); ZDI publishes ZDI-26-1268 |
| 15 Dec 2026 | CISA KEV 2026.12.15 (17:48Z) is released and does not list the CVE |
| 16 Dec 2026 | Xint publishes its write-up and the name; Tenable its FAQ; unverified exploit code has appeared |
Caption: 48 days from the 28 October report to the 15 December coordinated release (ZDI).
Notes: Origin (Xint). Report and channel (ZDI). Fix and record publication (Oracle); ZDI release (ZDI). KEV version and time (CISA). Disclosure and the unverified repo (Xint; Tenable).

## PART 2 | The Oracle Net listener, not a web port, is the attack surface

- XDB is installed with the database, and its HTTP handler is present by default.
- On current releases it is reached through the Oracle Net listener on TCP/1521, the same port ordinary clients use.
- On the 9.2 and 10.2 releases the XDB HTTP service listened on TCP/8080 by default.
- The listener is reachable on internal networks too, so an external web scan could miss an affected database.
Caption: Treat every listening port as attack surface, not only the web ports; Ghostcat taught the same lesson on Tomcat's AJP.
Notes: Default XDB handler and listener reach (Xint). Legacy 8080 (Xint). Internal reachability and the scan caution (Tenable).

## PART 3 | A named researcher, reported through the Zero Day Initiative

- Discovered by Taisic Yun (@taisic_), reported to Oracle through the Trend Micro Zero Day Initiative.
- Oracle credits "Taisic Yun of Xint working with Trend Micro Zero Day Initiative"; ZDI credits "Taisic Yun (@taisic_) of Theori, with Xint".
- Reported 28 October 2026; coordinated public release 15 December, 48 days later (ZDI-26-1268).
- Xint named it, in its own words, "hidden for 24 years, exploitable 24 hours a day".
Caption: The coordinating body was the Zero Day Initiative; Xint's site footer reads "© 2026 Theori".
Notes: Credit statements (Oracle advisory; ZDI). Report and release dates (ZDI). Name, in Xint's own words (Xint).

## DEFENDER VIEW | Patch now; where you cannot, shrink what can reach the listener

Left: Apply the fix
- Apply the full December update, not only 19.33+/23.26.4+/21.x: CVE-2026-127506 reaches 19.33 and 23.26.4.
- Verify the applied patch id in each Oracle home, not just the base version.
- For products that embed Oracle Database, get an updated image from the supplier.
Right: If you cannot patch yet
- Limit the Oracle Net listener to trusted clients (Xint).
- Disable or block the unused XDB HTTP presentation path (Xint).
- Check which applications use XDB first (Tenable), so the change does not break them.
Caption: These are stop-gaps that shrink who can reach the parser; they are not a substitute for the patch.
Notes: Full-update guidance and the patch-id check (Tenable). Fixed versions (Xint). Embedded products (Tenable). Listener and XDB mitigations, paraphrased (Xint); check-first step (Tenable).

## DEFENDER VIEW | Detection is thin; watch the listener and the oracle account

- Little flaw-specific detection content exists one day after disclosure; this deck invents no signatures.
- A database host spawning an operating-system shell under the oracle account is anomalous and worth alerting on.
- Unexpected HTTP-presentation connections to XDB service names from untrusted sources are worth logging at the listener.
- Not in KEV, but BOD 26-04 already binds federal agencies on these values (automatable, total impact): 3 days if the asset is publicly exposed, 60 if not, from when it is found; a KEV listing cuts 60 to 3 and adds forensic triage.
Caption: Measure exposure by network reachability, not internet exposure alone, and track remediation by patch id.
Notes: Detection lines are this deck's own reasoning (Inferred), to be baselined per environment. KEV absence and SSVC (CISA). BOD 26-04 Table 1 timelines (CISA's directive; CERT/CC's published Table 1); Phase III in effect since 180 days after the 10 June 2026 issuance. Reachability and patch-id tracking (Tenable).

## MITRE MAPPINGS | Two techniques shown in the lab, and nothing observed beyond them

| Id | Technique | Tie to CVE-2026-127507 |
|---|---|---|
| T1190 | Exploit Public-Facing Application | The unauthenticated request to XDB through the listener; Demonstrated |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | A reverse shell as the oracle account on Linux x86-64 via system(); Demonstrated |
Caption: The study's own mappings to ATT&CK v20.0; no in-the-wild activity is reported, so no further techniques are mapped. MITRE notice in the notes.
Notes: Mappings checked against ATT&CK v20.0 as shipped (Xint for the demonstrated chain). The reverse shell establishes Unix Shell on Linux x86-64; other platforms are not established. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. License: ATT&CK Terms of Use, https://attack.mitre.org/resources/legal-and-branding/terms-of-use/. ATT&CK® and MITRE ATT&CK® are registered trademarks of The MITRE Corporation. This project is not affiliated with or endorsed by MITRE.

## WHAT IS NOT ESTABLISHED | Four open questions a day after disclosure

- Whether the flaw is being exploited at all: none reported, not in KEV, the demo used a test server.
- The exact release dates of the fixed 19.33 and 23.26.4 Release Updates, and whether they predate the 15 December advisory.
- The full legacy-version range: Xint traces the bug to 9.2.0.1 (2002); Oracle lists only supported releases.
- Whether the unverified third-party exploit code works; this deck does not link it.
Caption: The command-execution sub-technique on platforms other than Linux x86-64 is also left open.
Notes: Exploitation status (CISA; Tenable; Xint). Fixed-release dates and legacy range (study's open items; Oracle advisory for the 127506 overlap). Unverified repo (Tenable).

## CROSS-CUTTING THEMES | Default-on surface, a long-lived bug, and a short patch window

- **Default-on components are attack surface.** XDB's HTTP handler was reachable without anyone choosing to deploy a web service.
- **Latent bugs outlive their authors.** A one-byte write from 2002 survived 24 years of releases.
- **Patch cadence meets disclosure timing.** Oracle ships a security update every third Tuesday (a CSPU between the quarterly CPUs); the records were public 15 December, the write-up the next day, before any exploit was proven.
- **Keep each record's words apart.** Oracle records XDB takeover; ZDI records service-account code execution; the finders demonstrate a reverse shell.
Notes: Default surface and reach (Xint). Origin (Xint). Monthly CSPU cadence and records-before-write-up (Oracle advisory; ZDI; Xint). The three records (Oracle; ZDI; Xint).
