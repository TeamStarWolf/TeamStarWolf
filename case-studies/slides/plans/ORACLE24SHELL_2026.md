# Slide plan: Oracle24Shell: A Pre-Authentication RCE in Oracle Database XML DB (CVE-2026-127507)

- Study: case-studies/ORACLE24SHELL_2026.md
- Cover title: Oracle24Shell, CVE-2026-127507 / A Pre-Authentication RCE / in Oracle Database XML DB
- Subtitle: A default-on component, reachable before login through the database's own listener
- Published: 16 December 2026
- Notes: Slide plan for the deck of the study case-studies/ORACLE24SHELL_2026.md. Sources are named in the notes; grades follow the study.

## EXECUTIVE SUMMARY | A default-on database component is taken over before any login

- Oracle fixed CVE-2026-127507 in its December 2026 Critical Security Patch Update on 15 December; Xint disclosed it as Oracle24Shell the next day.
- The flaw is in the XML Database (XDB) component of Oracle Database Server; Oracle scores it CVSS 9.8 and calls it an unauthenticated, network-reachable takeover of XDB.
- Xint demonstrates more: operating-system command execution as the oracle account on a default install.
- Its origin is code from Oracle 9.2.0.1 in 2002, so the bug is about 24 years old (Xint, from code analysis).
- No in-the-wild use is confirmed as of 16 December, and the CVE is not in CISA's KEV catalog.
Caption: Grades: Confirmed for Oracle's record and the KEV absence; Reported for the mechanism; Demonstrated for the lab RCE.
Notes: Fix and disclosure dates (Oracle CVE record; Xint). Component and score (Oracle). OS command execution, demonstrated (Xint). 2002 origin (Xint). KEV absence (CISA, read 16 December).

## KEY FACTS | One critical pre-auth flaw, patched and not yet seen in the wild

Stat: 9.8 | CVSS 3.1 base score in Oracle's record
Stat: 24 | Years old, since Oracle 9.2.0.1 in 2002
Stat: 1521 | Default Oracle Net listener port that reaches XDB
Stat: 0 | Confirmed in-the-wild cases; not in CISA KEV
- Affected: Oracle Database Server 19.3 to 19.32, 21.3 to 21.24, and 23.4.0 to 23.26.3.
- Fixed: 19.33 and later, 23.26.4 and later, and 21.x through the December 2026 patch (Xint).
- Oracle assigns no CWE; the finders describe an integer underflow leading to a one-byte out-of-bounds write.
Notes: CVSS and affected versions (Oracle CVE record). 2002 origin and fixed versions (Xint). Listener port (Xint). KEV absence (CISA). CWE note (Oracle; Xint for the mechanism).

## PART 1 | The bug is in the parser that reads credentials before any login

- XDB's HTTP Authorization parser runs before the server checks any credentials.
- A malformed Authorization header with an empty quoted user name makes the parser compute the length as minus one.
- Stored in a 16-bit field that becomes 65,535, and the code writes one NUL byte about 64 KiB past the buffer, with no bounds check.
- That one-byte write corrupts a stream pointer; XDB's error handler then calls through it into code that passes a string to the C library's system().
Caption: No injected shellcode is needed; existing code in the Oracle binary runs the command as the oracle account.
Notes: Mechanism reported by Xint in prose; this deck does not reproduce the request or any code. Integer underflow to a one-byte out-of-bounds write (Xint).

## PART 1 | Oracle records XDB takeover; the finders show OS RCE

Left: What Oracle records
- Component: XML Database. CVSS 9.8, confidentiality, integrity and availability all High.
- An unauthenticated attacker with network access via HTTPS can achieve takeover of XML Database.
- Oracle's wording does not spell out operating-system command execution.
Right: What Xint demonstrates
- Remote command execution as the oracle OS account on a default Oracle Database Free 23.26.3.
- Reached through the Oracle Net listener, not a separate web server.
- Consistent with Oracle's rating; it simply shows the deeper impact.
Caption: Both framings belong in the record: Oracle's Confirmed, the finders' OS RCE Demonstrated in a lab.
Notes: Oracle record wording and score (Oracle CVE record). Demonstrated OS command execution on 23.26.3 (Xint).

## PART 1 | The fix shipped on 15 December; disclosure came a day later

| Date | Event |
|---|---|
| 2002 | Oracle 9.2.0.1 introduces the underflow; it persists through 23.26.3 (Xint) |
| before 15 Dec 2026 | Xint reports the flaw to Oracle; the report date is not on the record |
| 15 December 2026 | Oracle releases the December 2026 patch; the CVE record is published |
| 16 December 2026 | Xint publishes its write-up; vendors publish analyses; unverified exploit code appears |
| 16 December 2026 | The CVE is not in CISA's KEV catalog |
Caption: The report-to-fix interval cannot be stated, because no source gives the report date.
Notes: Origin (Xint). Fix and record publication (Oracle). Disclosure and the unverified repo (Xint; Tenable). KEV absence (CISA, read 16 December).

## PART 2 | The Oracle Net listener, not a web port, is the attack surface

- XDB is installed with the database, and its HTTP handler is present by default.
- On current releases it is reached through the Oracle Net listener on TCP/1521, the same port ordinary clients use.
- On the 9.2 and 10.2 releases the XDB HTTP service listened on TCP/8080 by default.
- The listener is reachable on internal networks too, so an external web scan can miss an exposed database.
Caption: Treat every listening port as attack surface, not only the web ports; GhostCat taught the same lesson on Tomcat's AJP.
Notes: Default XDB handler and listener reach (Xint). Legacy 8080 (Xint). Internal reachability and the scan caution (Tenable).

## PART 3 | Xint found it and named it; the report date is not on the record

- Xint credits its own team with the discovery and names no individual researcher.
- Tenable corroborates that Xint discovered, demonstrated and named the flaw.
- The name plays on the bug being 24 years old and the service being exposed around the clock.
- Oracle's acknowledgment page was not read here, so Oracle's own credit is left unestablished.
Caption: No source read here shows a coordinating body or bug-bounty channel, so this deck claims none.
Notes: Discovery, name and the team credit (Xint). Corroboration (Tenable). Oracle acknowledgment page not retrieved on 16 December.

## DEFENDER VIEW | Patch now; where you cannot, shrink what can reach the listener

Left: Apply the fix
- Move to 19.33 or later, 23.26.4 or later, or the December 2026 patch for 21.x.
- Verify the applied patch id in each Oracle home, not just the base version.
- For products that embed Oracle Database, get an updated image from the supplier.
Right: If you cannot patch yet
- Limit the Oracle Net listener to trusted clients.
- Disable or block the XDB HTTP presentation path where no application needs it.
- Check which applications use XDB first, so the change does not break them.
Caption: These are stop-gaps that shrink who can reach the parser; they are not a substitute for the patch.
Notes: Fixed versions and the patch-id check (Oracle; Tenable). Embedded products (Tenable). Listener and XDB mitigations, paraphrased (Xint).

## DEFENDER VIEW | Detection is thin; watch the listener and the oracle account

- Little flaw-specific detection content exists one day after disclosure; this deck invents no signatures.
- A database host spawning an operating-system shell under the oracle account is anomalous and worth alerting on.
- Unexpected HTTP-presentation connections to XDB service names from untrusted sources are worth logging at the listener.
- Not in KEV, so no BOD 26-04 clock yet, but a 9.8 pre-auth RCE in a default component warrants emergency patching regardless.
Caption: Measure exposure by network reachability, not internet exposure alone, and track remediation by patch id.
Notes: Detection lines are this deck's own reasoning (Inferred), to be baselined per environment. KEV absence and BOD 26-04 (CISA). Reachability and patch-id tracking (Tenable).

## MITRE MAPPINGS | Two techniques shown in the lab, and nothing observed beyond them

| Id | Technique | Tie to CVE-2026-127507 |
|---|---|---|
| T1190 | Exploit Public-Facing Application | The unauthenticated request to XDB through the listener; Demonstrated |
| T1059 | Command and Scripting Interpreter | The command passed to system() as the oracle account; Demonstrated |
Caption: The study's own mappings to ATT&CK v20.0; no in-the-wild activity is reported, so no further techniques are mapped. MITRE notice in the notes.
Notes: Mappings checked against ATT&CK v20.0 as shipped (Xint for the demonstrated chain). The demo build does not establish the operating-system sub-technique. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. License: ATT&CK Terms of Use, https://attack.mitre.org/resources/legal-and-branding/terms-of-use/. ATT&CK® and MITRE ATT&CK® are registered trademarks of The MITRE Corporation. This project is not affiliated with or endorsed by MITRE.

## WHAT IS NOT ESTABLISHED | Four open questions a day after disclosure

- Whether the flaw is being exploited at all: none reported, not in KEV, the demo used a test server.
- The date Xint reported the flaw to Oracle, and so the time the fix took.
- Oracle's own acknowledgment, because its security-alert pages refused automated retrieval here.
- Whether the unverified third-party exploit code works; this deck does not link it.
Caption: The study also leaves the full legacy-version range and the operating-system sub-technique open.
Notes: Exploitation status (CISA; Tenable; Xint). Report date and acknowledgment (study's open items). Unverified repo (Tenable).

## CROSS-CUTTING THEMES | Default-on surface, a long-lived bug, and a short patch window

- **Default-on components are attack surface.** XDB's HTTP handler was reachable without anyone choosing to deploy a web service.
- **Latent bugs outlive their authors.** A one-byte write from 2002 survived 24 years of releases.
- **Patch cadence meets disclosure timing.** The fix shipped a day before the public write-up, before any exploit was proven.
- **Keep the vendor's words and the finders' words apart.** Oracle records XDB takeover; the finders demonstrate OS command execution.
Notes: Default surface and reach (Xint). Origin (Xint). Fix-before-disclosure (Oracle; Xint). The two framings (Oracle CVE record; Xint).
