# NemesIIS and IIS2Bleed: The December 2026 IIS and HTTP.sys Flaws (CVE-2026-142748 and CVE-2026-145705)

*A TeamStarWolf case study. Published 10 December 2026; this study describes the situation as of 10 December 2026 (UTC). The event is two days old and still developing, so every claim carries its source and the date it was read, and what is not yet established is said plainly.*

[All case studies](/case-studies/README.md) · Related: [Edge Device Security](/EDGE_DEVICE_SECURITY_REFERENCE.md), [Vulnerability Prioritization](/VULNERABILITY_PRIORITIZATION_REFERENCE.md), [CVE Reference](/CVE_REFERENCE.md)

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Windows and IIS administrators, ASP.NET application owners, vulnerability management leads, incident responders and threat intelligence analysts

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 18 min (4,227 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You run IIS or ASP.NET on the .NET Framework, you need the two-days-old facts of NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705), or you want to decide how to patch both, rotate machine keys, hunt and tell the sources apart while the event is still developing

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Executive summary](#executive-summary), [Part 4: the defender view](#part-4-the-defender-view), [MITRE mappings](#mitre-mappings)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Edge Device Security Reference](/EDGE_DEVICE_SECURITY_REFERENCE.md), [Vulnerability Prioritization Reference](/VULNERABILITY_PRIORITIZATION_REFERENCE.md), [CVE Reference](/CVE_REFERENCE.md), [The SharePoint ToolShell Mass Exploitation: A 2025 Case Study](/case-studies/SHAREPOINT_TOOLSHELL_2025.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## Executive summary

On 8 December 2026 Microsoft disclosed and patched two unauthenticated flaws in the Windows web stack (**Confirmed**: Microsoft's December 2026 security updates). The first, **CVE-2026-142748**, dubbed **NemesIIS**, is a code-injection flaw in ASP.NET's dynamic compilation pipeline on the .NET Framework; Microsoft rates it a critical remote code execution vulnerability, CVSS 9.8. The second, **CVE-2026-145705**, dubbed **IIS2Bleed**, is an out-of-bounds read in HTTP.sys reached by crafted multipart byte-range requests over HTTP/2 or HTTP/3; Microsoft rates it an important information-disclosure vulnerability, CVSS 7.5.

The two are separate bugs with one throughline. NemesIIS gives code execution directly. IIS2Bleed leaks memory from the web worker process, which can include the ASP.NET `machineKey`. Either path ends at the server's signing secret, and once an attacker holds that key they can forge the signed `__VIEWSTATE` that ASP.NET deserializes and runs, so a server that is merely patched can still be re-entered. This is the same lesson as the 2025 SharePoint ToolShell exploitation: for a secret-exposing flaw, remediation is patch plus key rotation, not patch alone.

NemesIIS moved fast. When Microsoft published its advisory on 8 December it assessed the flaw as not yet exploited but "Exploitation More Likely" (**Confirmed**: Microsoft). Within a day, GreyNoise, Huntress and Rapid7 each reported exploitation in the wild (**Confirmed** by multiple vendors, each for its own telemetry), and on 9 December CISA added CVE-2026-142748 to its Known Exploited Vulnerabilities catalog (**Confirmed**: CISA). IIS2Bleed, by contrast, was still not reported exploited as of this writing: Microsoft assessed it "Exploitation Less Likely," Cisco Talos said it had not seen in-the-wild use, and it was not in the KEV catalog (**Confirmed**).

Evidence grade: **Confirmed** for the vulnerabilities, scores, patch date and the KEV listing (Microsoft and CISA primary records); exploitation reports are **Confirmed** in aggregate but attributed to each firm for its own observations; the precise intra-day order of the public proof of concept and the first exploitation is graded **Inferred** and marked where it is not established.

### Key facts at a glance

| Field | NemesIIS (CVE-2026-142748) | IIS2Bleed (CVE-2026-145705) |
|---|---|---|
| Microsoft title | .NET Framework Remote Code Execution Vulnerability | HTTP.sys Information Disclosure Vulnerability |
| Class | Code injection (CWE-94) in ASP.NET dynamic compilation on .NET Framework | Out-of-bounds read (CWE-125) in HTTP.sys range handling |
| CVSS (Microsoft) | 9.8, vector `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 7.5, vector `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| Severity (Microsoft) | Critical | Important |
| Reach | Pre-auth, single HTTP request; code runs as the application pool | Pre-auth HTTP/2 or HTTP/3 request; reads worker-process memory, can also crash HTTP.sys |
| Affected | .NET Framework 3.5 and 4.6.2 to 4.8.1 on Windows 10, Windows 11 and Windows Server 2016 to 2025; .NET Core and .NET 5+ not affected | Windows 10 1809/21H2/22H2, Windows 11 24H2/25H2/26H1/26H2, Windows Server 2019/2022/2025 (incl. Server Core); not Server 2016 or Windows 11 23H2 |
| Microsoft exploitability | Exploited: No; Exploitation More Likely (rev 2.0, 9 Dec) | Exploited: No; Exploitation Less Likely (rev 1.0, 8 Dec) |
| In-the-wild (as of 10 Dec) | Reported by GreyNoise, Huntress and Rapid7 from 9 Dec | None reported (Talos); not in KEV |
| CISA KEV | Added 9 Dec 2026 (catalog 2026.12.09), due 12 Dec, ransomware use Unknown | Not listed |
| Fix | December 2026 .NET Framework security updates | December 2026 Windows updates |

### Key findings

- **Two updates, both required.** The flaws are in different components and ship in different updates: NemesIIS in the .NET Framework update, IIS2Bleed in the Windows update. Microsoft, Talos and CERT-EU all state that installing one does not fix the other (**Confirmed**).
- **Both roads lead to the machine key.** NemesIIS gives code execution, after which Rapid7 and Huntress each observed attackers collecting ASP.NET machine keys to keep access after a patch (**Confirmed**: each firm for its own telemetry). IIS2Bleed leaks worker-process memory that can contain the `machineKey`, which the discovering researchers say can then be used to forge `__VIEWSTATE` and reach code execution (**Reported**/**Demonstrated**: Equixly, in a lab). The remediation for both is patch plus key rotation.
- **NemesIIS went from patch to mass exploitation in about a day.** Microsoft's 8 December advisory said the flaw was not yet exploited. By 9 December multiple firms reported in-the-wild activity, and CISA listed it the same day with a three-day remediation due date (**Confirmed**).
- **IIS2Bleed is rated differently by Microsoft and by its finders.** Microsoft scores it 7.5, confidentiality-only (`C:H/I:N/A:N`), as information disclosure. The researchers who found it describe a system crash as well, and Equixly rates it 9.8 on IIS because the leaked key chains to code execution (**Confirmed** Microsoft score; **Reported** the researchers' crash and higher rating). The availability impact and the leak-to-RCE chain are where the sources differ, and this study keeps them attributed.
- **The naming is only partly established.** Equixly states that it named IIS2Bleed (**Confirmed**: Equixly). No source read here states who coined "NemesIIS"; Searchlight Cyber, which reported the flaw, used the name in its 8 December material, the earliest use found, but does not claim to have coined it (**Inferred**, and left open).

### Top recommendations

1. Install both December 2026 updates on an emergency schedule: the .NET Framework update for NemesIIS and the Windows update for IIS2Bleed. Installing only one leaves the other open (**Confirmed**: Microsoft, Talos, CERT-EU).
2. For any internet-facing ASP.NET (.NET Framework) server reachable before patching, assume machine-key exposure: after patching, rotate the ASP.NET machine keys and the other secrets in `web.config`, then restart. Talos cautions that key rotation alone is not enough if there are already signs of code execution (**Confirmed**: Talos, CERT-EU).
3. Hunt, do not just version-scan. Look for the request- and process-level indicators below; an already-compromised host passes a build check, and Huntress notes HTTP status codes do not reliably show whether an attempt worked.
4. Where you cannot patch IIS2Bleed at once, CERT-EU and the researchers say disabling HTTP/2 and HTTP/3 in HTTP.sys is the only measure that stops both the over-read and the crash; weigh the side effects (it forces HTTP/1.1, breaks gRPC and needs a reboot). For NemesIIS, Microsoft's Azure WAF rule is supplementary only, "not a substitute for patching" in Microsoft's own words.

## Scope and method

This study covers the two Microsoft web-stack vulnerabilities disclosed on 8 December 2026 and the exploitation of NemesIIS reported through 10 December 2026, drawn from the primary records: Microsoft's advisories, the finders' write-ups, CERT-EU, CISA, and the responding vendors. Because the event is two days old, dates and the order of events matter, and disclosure, patch release, proof-of-concept publication, first exploitation and the catalog add date are kept apart. Each claim carries one of four evidence grades.

| Grade | Meaning |
|---|---|
| Confirmed | A primary record states it: Microsoft's advisory or update, CISA's catalog, or a firm reporting its own direct observation |
| Reported | A single vendor or account states it and it is not independently corroborated here |
| Demonstrated | A research reproduction, with no in-the-wild use established at the time |
| Inferred | This study's reading where the sources are silent or do not agree; the basis is given |

## Part 1: the two vulnerabilities

### NemesIIS (CVE-2026-142748)

Microsoft titles it a ".NET Framework Remote Code Execution Vulnerability" and scores it CVSS 9.8 (vector `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`), critical, with CWE-94, code injection (**Confirmed**: Microsoft's December 2026 security update record). The flaw is in ASP.NET's dynamic (runtime) compilation pipeline on the .NET Framework. In ASP.NET's own account, relayed by Rapid7, specially crafted characters in a request path break out of the compiler directives in the source that ASP.NET generates during dynamic compilation, so attacker-controlled code is compiled and run with the permissions of the web application pool, from a single unauthenticated request (**Confirmed**: Rapid7 citing Microsoft). Searchlight Cyber, which reported the flaw, describes it as pre-authentication, single-request and logic-based rather than memory corruption, affecting the platform rather than any one application, and chaining a legacy path-handling behaviour with a cookieless-session path rewrite (**Reported**: Searchlight). This study does not reproduce the request shape or any proof-of-concept code.

Because the flaw is in the platform, Talos notes that ASP.NET-based services such as Exchange, SharePoint, RD Web Access, WSUS and Citrix portals may be exposed where they run on the affected .NET Framework (**Reported**: Talos). Microsoft's affected list covers .NET Framework 3.5 and 4.6.2 through 4.8.1 on Windows 10, Windows 11 and Windows Server 2016 to 2025; Searchlight states that IIS with ASP.NET Framework is vulnerable from Windows Server 2012 onward, and CERT-EU notes no fix is offered for the out-of-support Server 2012 and 2012 R2 (**Confirmed** Microsoft list; **Reported** the 2012 extension). Microsoft and Searchlight both state that .NET Core and .NET 5 or later are not affected (**Confirmed**).

### IIS2Bleed (CVE-2026-145705)

Microsoft titles it an "HTTP.sys Information Disclosure Vulnerability" and scores it CVSS 7.5 (vector `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`), important, CWE-125, out-of-bounds read (**Confirmed**: Microsoft). HTTP.sys is the Windows kernel driver that terminates HTTP traffic. According to Equixly, which published the technical account, a crafted multipart byte-range request over HTTP/2 or HTTP/3 causes HTTP.sys to copy a range count before an unsatisfiable range is dropped, so the loop that builds the response reads past the end of the file buffer and returns adjacent memory; HTTP/1.1 is not affected (**Reported**: Equixly). On IIS those pages belong to the worker process, and small static files are cached in its heap, so the over-read can return neighbouring cached data, which Equixly says can include a `web.config` holding the ASP.NET `machineKey`. The same path can crash the system with a `0x3B` bugcheck (**Reported**: Equixly; Talos and CERT-EU also describe a crash).

There is a scoring disagreement worth stating plainly. Microsoft's vector credits confidentiality only (`C:H/I:N/A:N`) and classes the bug as information disclosure, with no availability impact, even though the researchers and Talos describe a crash. Equixly separately rates the flaw 9.8 critical on IIS, its own score and not Microsoft's, on the grounds that a leaked `machineKey` lets an attacker forge serialized `__VIEWSTATE` and reach code execution; Equixly reports demonstrating that chain in a lab against DNN 10.4.1 (**Reported** Microsoft score; **Demonstrated** the lab chain, Equixly). Because HTTP.sys underlies more than IIS, Equixly and CERT-EU note that other Windows services serving HTTP/2 or HTTP/3 may be affected, not IIS alone (**Reported**).

### Timeline

| Date (2026, UTC where given) | Event | Grade |
|---|---|---|
| 21 November | IIS2Bleed reported to Microsoft; Microsoft later closed the report as a duplicate of an earlier one (Equixly) | Reported |
| 2 December | NemesIIS reported to Microsoft; Searchlight Cyber says it and OpenAI reported jointly, Microsoft credits "Adam Kues with AssetNote" | Confirmed (report); Reported (joint-with-OpenAI) |
| 8 December | Microsoft discloses and patches both (CVRF rev 1.0); NemesIIS "Exploited: No, More Likely", IIS2Bleed "Exploited: No, Less Likely" | Confirmed |
| 8 December | VulnCheck publishes a root-cause analysis with a proof of concept for NemesIIS (Huntress); Searchlight holds its full write-up | Reported |
| 9 December | In-the-wild exploitation of NemesIIS reported by GreyNoise, Huntress and Rapid7; Searchlight publishes its write-up | Confirmed (in aggregate) |
| 9 December, 16:00Z (08:00 Pacific) | Microsoft CVRF rev 2.0 for NemesIIS: an informational table fix only; the "More Likely" assessment is unchanged | Confirmed |
| 9 December, 20:16Z | CISA adds CVE-2026-142748 to KEV (catalog 2026.12.09), due 12 December; CVE-2026-145705 not added | Confirmed |
| 9 December, 19:22 (local) | Cisco Talos publishes its advisory | Confirmed |

The order of the proof of concept and the first exploitation is the one point the sources leave unclear. Talos writes that Microsoft "disclosed these vulnerabilities on Dec. 8th 2026, shortly after publication reports of Proof of Concept (PoC) code had emerged," a sentence whose ordering is ambiguous. The primary accounts place VulnCheck's proof of concept on 8 December, the same day as the patch (Huntress), and the first in-the-wild exploitation on 9 December (GreyNoise, Huntress, Rapid7). Searchlight's write-up notes that a research article with a VulnCheck proof of concept appeared and that "As of 23:24:59 UTC, in the wild exploitation was recorded by GreyNoise," but attaches no calendar day to that time. The study therefore treats the sequence as: patch and public proof of concept on 8 December, mass exploitation from 9 December; the exact intra-day order is **Inferred** and not fully established. This study does not link or reproduce the proof-of-concept code, because the flaw is being exploited now.

## Part 2: exploitation and the machine-key throughline

Within a day of the patch, three firms reported NemesIIS exploitation, and the activity converged on the server's signing secret.

**Huntress** reported that its SOC observed exploitation beginning 9 December, reaching, in its own telemetry, more than 1,579 servers across about 1,437 organizations as of 9 December 21:00 UTC, a figure that rose through the day from earlier counts (**Reported**: Huntress, its own telemetry). Most compromised servers had only been probed; a minority saw follow-on activity. The confirmation commands Huntress observed were ordinary reconnaissance (`whoami`, `hostname`, `ipconfig`, `tasklist`, `netstat`, `net user`, `route print`), and in some incidents the actors went further, dropping ASPX web shells, cryptominers (XMRig, MoneroOcean), a remote-access tool, a PowerShell reverse shell on a domain controller, and the GodPotato privilege-escalation tool. Huntress states, "We do not attribute the activity to a named actor."

**Rapid7** reported that at all impacted customers it observed enumeration commands confirming exploitation, and that the actors targeted ASP.NET machine keys "to establish persistence after a patch," retrieving output that held the host SID and the `AutoGenKeyV4` machine key (**Reported**: Rapid7, its own telemetry). In some environments Rapid7 observed a PowerShell download leading to a Cobalt Strike 4.4 beacon.

Both firms, independently, saw the attackers reach for the machine key. That is the throughline to IIS2Bleed, whose whole value to an attacker is leaking the same secret, and to the 2025 SharePoint ToolShell exploitation, where theft of the ASP.NET `ValidationKey` and `DecryptionKey` turned a patch into a non-fix. The mechanism is the same in all three: ASP.NET trusts a `__VIEWSTATE` blob that validates against the server's key, so an attacker who learns the key can forge blobs the server will deserialize and run. Patching closes the entry door; it does not change a key the attacker already copied. See [the SharePoint ToolShell study](/case-studies/SHAREPOINT_TOOLSHELL_2025.md) and [the 2026 SharePoint exploitation waves](/case-studies/SHAREPOINT_2026_EXPLOITATION.md) for the same pattern on a different product, and [the 2015 chronicle](/case-studies/CHRONICLE_2015.md) for MS15-034 (CVE-2015-1635), the earlier HTTP.sys range-request flaw that IIS2Bleed echoes.

## Part 3: who found them, and how they were disclosed

**NemesIIS** was reported to Microsoft on 2 December 2026. Searchlight Cyber says it and OpenAI reported jointly, naming researcher Adam Kues and crediting OpenAI's models in the research; Microsoft's advisory acknowledges "Adam Kues with AssetNote" and does not name OpenAI (**Confirmed** the report and the Microsoft acknowledgement; **Reported** the joint-with-OpenAI framing, which is Searchlight's). Searchlight published a short overview on 8 December and a fuller technical write-up on 9 December, saying it had held the detail back because of how easily the flaw could be exploited and released it once a proof of concept and in-the-wild exploitation appeared (**Reported**: Searchlight).

**IIS2Bleed** was reported to Microsoft on 21 November 2026, according to Equixly, which says Microsoft closed its report as a duplicate because someone else had reported the same bug first, and that it does not know who reported it first (**Reported**: Equixly). Microsoft's advisory acknowledges six researchers: Myeonghun Pak, Alain Rödel with Neodyme AG, Siyeong Kim, Pietro Foroni with HWG Sababa, Seongmin Kim and Bruno Eligio Pavesi (**Confirmed**: Microsoft). Equixly says the bug was discovered by Pietro Foroni of HWG Sababa, who is in Microsoft's list, and weaponized with HWG Sababa and Equixly; Microsoft does not credit Equixly, which is consistent with the duplicate-report account (**Reported**: Equixly).

On the names: Equixly states that it named IIS2Bleed (**Confirmed**: Equixly). For NemesIIS, no source read here states who coined the name. Talos, Huntress, Rapid7 and CERT-EU all write "dubbed" without an attribution. Searchlight, the reporter, used the name in its 8 December overview and in the title of its write-up, the earliest use found, but does not say it coined it, so this study leaves the origin of "NemesIIS" unestablished (**Inferred**).

## Part 4: the defender view

### Patch and, where you cannot patch, mitigate

Patch both. For NemesIIS, Microsoft's guidance says applying the .NET Framework security update is the primary and full remediation, and that its Azure WAF custom rule (`CVE2026142748`) is an interim measure: "Treat Azure WAF mitigations as supplementary protection, not as a substitute for patching" (**Confirmed**: Microsoft). CERT-EU adds that removing ASP.NET on .NET Framework where it is not needed also reduces the surface (**Reported**: CERT-EU). For IIS2Bleed, CERT-EU and Equixly say disabling HTTP/2 and HTTP/3 in HTTP.sys is the only measure that stops both the over-read and the crash, at the cost of forcing clients to HTTP/1.1, breaking gRPC and requiring a reboot; denying the `~` character or stripping 8.3 short names closes only the route to `web.config` and leaves the over-read in place (**Reported**: CERT-EU, Equixly). Isolate or retire platforms with no fix, such as Server 2012 and 2012 R2 (**Reported**: CERT-EU).

After patching an exposed server, rotate the ASP.NET machine keys and the other secrets in `web.config`; Talos notes that if there are already signs of code execution, key rotation alone is not sufficient and the host should be treated as compromised (**Confirmed**: Talos, CERT-EU).

### Hunting

For NemesIIS, Huntress gives request- and host-level indicators, each with a false-positive caution (**Reported**: Huntress):

- At the request layer, decode URLs repeatedly and look for the crafted path markers Huntress describes, for requests with no `User-Agent`, and for padding-only paths. Huntress cautions that "a request-layer alert means someone may have attempted exploitation," not that it succeeded, and that "a 404 or 400 on a crafted path does not by itself show that a server is patched."
- At the host, correlate a carrier read of the WinSxS `default.aspx` (Security event 4663 by `w3wp.exe`, matching `%%4416`) with `.vb` writes, `vbc.exe` starts and `App_Web_*.dll` creation within about ten seconds, and watch for `w3wp.exe` spawning `vbc.exe` in pairs, `cmd.exe` redirecting output to `o_*.txt`, and `whoami.exe` or `HOSTNAME.EXE` as direct children of `w3wp.exe`. Huntress cautions that "a `vbc.exe` launch or `App_Web_*.dll` write by itself is not proof of exploitation" (the legacy ASP.NET Web Administration Tool does the same), and that "absence of a child process does not rule out exploitation."

For IIS2Bleed, the researchers' detection ideas are repeated HTTP.sys `0x3B` bugchecks, 404s on 8.3 short names followed by 206 replies to the same client, and, at a TLS-terminating proxy, a multipart 206 reply whose extra part ends before it begins (**Reported**: Equixly, CERT-EU).

### Vendor detection content

Vendor rule names below are quoted from each vendor's own public page; where a page's own field looked inconsistent it is noted.

- **Cisco Talos** states that its Snort coverage for these vulnerabilities is Snort 2 SIDs 67593, 67594 and 67595 and Snort 3 SIDs 301786, 301787, 301788, 67593 and 67594 (**Reported**: Talos's statement).
- **Splunk** publishes three detections Talos references: "Windows Suspicious Child Process Spawned From WebServer" (ATT&CK T1505.003), "Web or Application Server Spawning a Shell" (T1190, with T1133; the page also lists T1190 under a Persistence tactic, which appears to be a page error), and "Linux Auditd Web or Application Server Spawning a Shell" (T1190) (**Reported**: Splunk's pages).
- **Rapid7** lists InsightIDR detection rules "Webshell - Discovery and User Enumeration," "Webshell - Commands Launched by Webserver" and "Webshell - IIS Spawns CMD For Reconnaissance" (**Reported**: Rapid7).

### MITRE mappings

The techniques below describe the observed NemesIIS activity. Each identifier was checked against the MITRE ATT&CK v20.0 data the library ships.

| Technique | ID | Why |
|---|---|---|
| Exploit Public-Facing Application | T1190 | The unauthenticated HTTP request that reaches the compilation pipeline or HTTP.sys |
| Server Software Component: Web Shell | T1505.003 | ASPX web shells dropped after execution (Huntress) |
| Command and Scripting Interpreter: Windows Command Shell | T1059.003 | `cmd.exe` reconnaissance under `w3wp.exe` (Huntress, Rapid7) |
| Command and Scripting Interpreter: PowerShell | T1059.001 | PowerShell download and reverse shell (Huntress, Rapid7) |
| Unsecured Credentials: Credentials in Files | T1552.001 | Reading the ASP.NET machine key and connection strings from `web.config`, collected for forged-ViewState persistence (Rapid7, Huntress) |
| Ingress Tool Transfer | T1105 | `certutil` fetch of GodPotato and a Cobalt Strike stage (Huntress, Rapid7) |
| Resource Hijacking | T1496 | XMRig and MoneroOcean cryptomining (Huntress) |
| Application Layer Protocol: Web Protocols | T1071.001 | Cobalt Strike 4.4 beacon command and control (Rapid7) |

### The vulnerability-management lens

CISA added CVE-2026-142748 to its Known Exploited Vulnerabilities catalog on 9 December 2026, in catalog version 2026.12.09 (released 9 December 2026 20:16Z), with a remediation due date of 12 December and known ransomware campaign use recorded as "Unknown" (**Confirmed**: CISA, read 10 December 2026). The entry's required action, and CISA's catalog page read the same day, place it under Binding Operational Directive **BOD 26-04, "Prioritizing Security Updates Based on Risk,"** and its implementation guidance: the entry's forensic-triage flag is set, and the required action cites CISA's forensic-triage requirements under the BOD 26-04 implementation guidance. BOD 26-04 is the directive that now sets the catalog's remediation timelines, having revoked the earlier BOD 22-01. CVE-2026-145705 (IIS2Bleed) was not in the catalog at that version.

Two program points follow. First, a three-day KEV due date on an actively exploited, internet-reachable pre-auth RCE is an emergency-patch clock, not a monthly one; the gap between Microsoft's 8 December patch and the 9 December exploitation shows why. Second, a scanner that keys on the build number will mark a rotated-but-not-rekeyed host as clean. For a flaw whose payoff is the machine key, "patched" and "no longer compromised" are different states, and the vulnerability-management program has to measure both. See [the Vulnerability Prioritization Reference](/VULNERABILITY_PRIORITIZATION_REFERENCE.md).

## What is not yet established

- The origin of the name "NemesIIS" (Searchlight used it first among the sources read, but claims no coinage).
- The exact intra-day order of VulnCheck's proof of concept and the first in-the-wild exploitation; Searchlight's "23:24:59 UTC" carries no date.
- Whether IIS2Bleed is being exploited in the wild; as of this writing Microsoft rates it "Less Likely," Talos has not seen it, and it is not in KEV.
- The full victim and sector breakdown of the NemesIIS exploitation; the firms report telemetry counts, not a sector census.
- The availability impact of IIS2Bleed as a scored property: Microsoft's vector records none, while the researchers describe a crash.

## Cross-cutting themes

- **Patch windows are collapsing.** A critical pre-auth RCE went from Patch Tuesday to mass exploitation in about a day. Internet-facing web servers need an edge-device patch clock and an out-of-band response path.
- **Secret exposure changes what remediation means.** Both flaws end at the ASP.NET machine key, directly or by leak. The remediation is patch plus rotate, the same lesson as [SharePoint ToolShell](/case-studies/SHAREPOINT_TOOLSHELL_2025.md).
- **One platform flaw, many exposed applications.** NemesIIS sits in the ASP.NET platform, so Exchange, SharePoint, RD Web, WSUS and other ASP.NET services inherit the exposure. A platform-level bug is a fleet-level event.
- **Read the vendor's own words, and keep them apart.** Microsoft, the finders, Talos and CERT-EU describe the same two bugs with real differences, on the availability impact, the scoring and the names. The honest record keeps each claim with its source and says where they disagree.

## Sources

- Microsoft Security Response Center, December 2026 Security Updates (CVRF), records for CVE-2026-142748 (.NET Framework RCE, CVSS 9.8, Exploitation More Likely; revisions 1.0 on 8 December and 2.0 on 9 December) and CVE-2026-145705 (HTTP.sys information disclosure, CVSS 7.5, Exploitation Less Likely), with affected products, fixing updates and acknowledgements; read 10 December 2026.
- Microsoft Azure Network Security Blog, "Addressing CVE-2026-142748: upgrade guidance and Azure WAF mitigations" (8 December 2026); read 10 December 2026.
- Searchlight Cyber, Adam Kues, "NemesIIS" overview (8 December 2026) and technical write-up (9 December 2026); read 10 December 2026.
- Equixly, Alessio Dalla Piazza, "IIS2Bleed (CVE-2026-145705): How an HTTP.sys crash became RCE on IIS" (8 December 2026); read 10 December 2026.
- Cisco Talos threat advisory, "CVE-2026-142748 (NemesIIS) and CVE-2026-145705 (IIS2Bleed)" (9 December 2026), including the Snort coverage and the Splunk references; read 10 December 2026.
- CERT-EU Security Advisory 2026-024, "Critical Vulnerabilities in Microsoft IIS, .NET Framework and HTTP.sys" (9 December 2026); read 10 December 2026.
- Huntress, "NemesIIS exploitation" (last updated 9 December 2026), for Huntress's own telemetry, indicators and hunting guidance; read 10 December 2026.
- Rapid7, "ETR: NemesIIS (CVE-2026-142748)" (9 December 2026), for Rapid7's own telemetry and detection content; read 10 December 2026.
- CISA Known Exploited Vulnerabilities catalog, version 2026.12.09 (released 9 December 2026), entry for CVE-2026-142748, and the catalog page naming BOD 26-04; read 10 December 2026.
- Splunk Research detection pages for the three detections named above; read 10 December 2026.
- MITRE ATT&CK v20.0, as shipped in the library, for the technique identifiers.

## Related references

- [The SharePoint ToolShell Mass Exploitation: A 2025 Case Study](/case-studies/SHAREPOINT_TOOLSHELL_2025.md), the clearest prior case of machine-key theft defeating patch-alone
- [The SharePoint Server Exploitation Waves of 2026](/case-studies/SHAREPOINT_2026_EXPLOITATION.md)
- [Exchange Marauder (ProxyLogon), 2021](/case-studies/EXCHANGE_MARAUDER_2021.md), the earlier pre-authentication chain on Microsoft's IIS-hosted web stack
- [The Year 2015 in Intrusions](/case-studies/CHRONICLE_2015.md), for MS15-034 (CVE-2015-1635), the earlier HTTP.sys range-request flaw
- [Edge Device Security Reference](/EDGE_DEVICE_SECURITY_REFERENCE.md), [Vulnerability Prioritization Reference](/VULNERABILITY_PRIORITIZATION_REFERENCE.md), [CVE Reference](/CVE_REFERENCE.md)
