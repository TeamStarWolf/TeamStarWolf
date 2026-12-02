# CISA KEV Additions of 27 November 2026: Two GeoServer Chain Flaws and the Second Drupal Installer Flaw

*A TeamStarWolf case study. Published 1 December 2026; every source checked as of that date.*

[All case studies](/case-studies/README.md) · Related: [CVE Reference](/CVE_REFERENCE.md), [CWE Reference](/CWE_REFERENCE.md), [Vulnerability Prioritization](/VULNERABILITY_PRIORITIZATION_REFERENCE.md), [Internet-Facing Services](/INTERNET_FACING_SERVICES_REFERENCE.md)

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Vulnerability management leads, GeoServer and Drupal administrators, incident responders, and security engineers

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 20 min (4,588 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You run GeoServer or Drupal core, or you need the facts behind CISA's 27 November 2026 KEV additions CVE-2026-120705, CVE-2026-129243 and CVE-2026-136716

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Executive summary](#executive-summary), [Part 1: GeoServer, CVE-2026-120705 and CVE-2026-129243](#part-1-geoserver-cve-2026-120705-and-cve-2026-129243), [Part 4: Find and fix it](#part-4-find-and-fix-it)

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

On 27 November 2026, CISA added three vulnerabilities to its Known Exploited Vulnerabilities (KEV) catalog: CVE-2026-120705, an XML injection in the OSGeo GeoServer WFS GetFeatureById stored query; CVE-2026-129243, an authorization bypass in GeoServer's service security rules; and CVE-2026-136716, a residual flaw in the Drupal core installer that allows site takeover. CISA's SSVC record lists exploitation as active and automatable as yes for all three, with technical impact partial for the GeoServer pair and total for Drupal (Confirmed [1][2][3][4][5]). CISA set a due date of 30 November 2026 for each (Confirmed [1]).

The three are unrelated products with a shared shape: each is reachable without authentication, and each was fixed before it was in KEV. The two GeoServer flaws are links in a five-step chain that its finder reported as unauthenticated remote command execution, and the project fixed the steps separately under five CVE numbers; only two of the five are in KEV (Confirmed for the chain and its separate fixes [7][8][9][10]; Reported for the finder's framing [11]; Inferred for the KEV status, from a search of the catalog version 2026.11.30 on 1 December 2026, [1]). The Drupal flaw is a gap left by an earlier installer fix, SA-CORE-2026-017, and Drupal says it is being exploited in the wild (Confirmed [12][13]).

The record on exploitation is thin and should be read as it stands. For GeoServer, the security firm watchTowr reported error-based probes that create and invoke stored queries, aimed at finding vulnerable servers, and no successful code execution had been reported at that time (Reported [11]). For Drupal, the vendor advisory states exploitation in the wild (Confirmed [12]) and gives no count, actor or indicator (Inferred for the absence). No source reviewed names a victim of any of the three. This study keeps the three CVEs distinct and keeps three questions apart for each: what the vulnerability is, whether a fix exists, and what is known about exploitation.

### Key facts at a glance

| Fact | Value | Grade |
|---|---|---|
| KEV date added | 27 November 2026, all three; due 30 November 2026 | Confirmed [1][2] |
| CVEs covered | CVE-2026-120705, CVE-2026-129243 (GeoServer); CVE-2026-136716 (Drupal core) | Confirmed [1][3][4][5] |
| Scores | 120705: 8.6 under CVSS 3.1 (GitHub CNA). 129243: 8.8 under CVSS 4.0 (GitHub CNA), with NVD's own 8.6 under CVSS 3.1. 136716: 9.8 under CVSS 3.1 (CISA ADP) | Confirmed [3][4][5][6] |
| Weaknesses | CWE-91 XML injection (120705); CWE-863 incorrect authorization (129243); CWE-754 improper check for unusual or exceptional conditions (136716) | Confirmed [3][4][5] |
| CISA SSVC | Exploitation active and automatable yes for all three; technical impact partial (GeoServer) and total (Drupal) | Confirmed [3][4][5] |
| Known ransomware campaign use | Unknown for all three | Confirmed [1] |
| Fixed releases | GeoServer 2.27.7, 2.28.6, 3.0.2; Drupal 10.6.23, 11.3.23, 11.4.14 | Confirmed [7][8][9][12] |
| Public account of exploitation | GeoServer: watchTowr probes, no reported code execution. Drupal: one sentence in the vendor advisory | Reported [11]; Confirmed for the Drupal statement [12] |
| Attribution and victims | None published in the sources reviewed | Inferred from [1][11][12][14] |

### Key findings

- **GeoServer's chain was split into five CVEs, and only two are in KEV.** The same fix release closes CVE-2026-129244, CVE-2026-129245 and CVE-2026-129242 as well. A tool that watches KEV alone will flag two of five, so the whole release is the thing to deploy (Confirmed [7][10]).
- **A public proof of concept and independent finders exist for the GeoServer chain.** Its finder published technical details and exploit code, and a second firm reports reaching code execution with a different combination of flaws (Reported [11]). The vendor advisories describe the weaknesses and the fixes, not exploit steps.
- **The Drupal flaw is a leftover, not a new bug class.** SA-CORE-2026-019 exists because sites in unusual or incomplete install states stayed open after SA-CORE-2026-017, and the vulnerable state is not visible in the interface (Confirmed [12]).
- **Patching Drupal does not undo a takeover.** The advisory says sites that are already compromised may no longer be in the vulnerable state, so a clean version number is not evidence of a clean site (Confirmed [12]).
- **A KEV date is a calendar fact.** Three entries on one day are not one campaign, and CISA's catalog does not state who exploited any of them (Confirmed [1][2]; Inferred).

### Top recommendations

1. Upgrade GeoServer to 3.0.2 or 2.28.6, the current stable and maintenance series; the 2.27 series is end of life, and the project labels its 2.27.7 release a mitigation measure only and asks 2.27 users to move to 2.28 or 3.0 (Confirmed [15]). Treat the upgrade as the fix for the whole five-step chain and for the other flaws in the same release.
2. After upgrading GeoServer, review the `wfs/query` and `workspaces/*/wfs/query` folders in the data directory for stored queries you did not create, and change administrator passwords if the server may have been exposed. The upgrade invalidates existing remember-me cookies.
3. Where a GeoServer upgrade must wait, restrict or disable the WFS service for anonymous users, and block requests whose `service` parameter contains a slash at a proxy in front of it. Record both as temporary controls with an owner and a removal date.
4. Upgrade Drupal core to 10.6.23, 11.3.23 or 11.4.14, run `update.php`, and secure the installer on every new and existing site, including blocking access to the installer script in the web server configuration.
5. For any Drupal site that left its installer reachable after 18 November 2026, review logs for unexpected changes to or by the user 1 account, confirm that user 1's email address is one you control, and consider resetting its password.

## Scope and evidence standard

This study uses the CISA KEV catalog entry and alert, the CVE records and CISA's Vulnrichment entries, the NVD records, the GeoServer project's security update and GitHub advisories, the Drupal security advisories, and three secondary news reports for the exploitation facts the official records omit. It covers the three 27 November 2026 additions. CISA's catalog also listed other entries in the same week (on 23, 24, 25 and 30 November 2026), which are out of scope. The GeoServer chain is described from the advisories and a news report, not from the finder's own write-up or code. No exploit was executed, and no exploit code, request payload or credential material is reproduced.

**Confirmed** means an official source (the CVE record, the vendor or project advisory, CISA, NVD) supports the claim. **Reported** means a third-party write-up stated it without an independent official record, including every account of exploitation attempts and the finders' demonstrations. **Demonstrated** marks a capability a finder says it proved under stated conditions; the only such claims here are reported secondhand and are graded Reported. **Inferred** marks the author's interpretation.

A KEV entry establishes that CISA holds evidence of exploitation. It does not establish who exploited the flaw, how many systems were affected, or whether a given organization was. A probe that checks whether a server is vulnerable is exploitation activity, and it is not a compromise.

## Part 1: GeoServer, CVE-2026-120705 and CVE-2026-129243

### What GeoServer is

GeoServer is an open source server that allows users to share and edit geospatial data, and it serves the WFS web feature service that both KEV entries concern (Confirmed [3][4]). A news report adds that government agencies and utilities use it, and cites a security firm's count of more than 3,000 internet-accessible instances (Reported [11]). The count comes from one firm's scan and says nothing about how many are vulnerable.

### CVE-2026-120705: XML injection in a stored query

GeoServer exposes the built-in WFS 2.0 stored query `GetFeatureById` through the public GetFeature operation. The stored query inserted the caller's ID value into an XML template without escaping it, then parsed the result without GeoServer's entity resolver. An unauthenticated caller could therefore inject XML, including an XInclude element, into the query (Confirmed [3][8]).

The project's advisory states the impact: a single unauthenticated request can read a local text file that the GeoServer process can read, or fetch an attacker-chosen HTTP or HTTPS URL, which is server-side request forgery, and the fetched text comes back in an error response. File contents are echoed back when a layer is published to anonymous users; otherwise the file is still read but not returned. The advisory states that no authentication, custom stored query or CreateStoredQuery access is required (Confirmed [8]). The CVE record assigns CWE-91 and a CVSS 3.1 score of 8.6, from the GitHub CNA, with scope changed and confidentiality impact high (Confirmed [3]). The KEV entry and the GitHub advisory additionally tag it CWE-611 and CWE-918, matching the XInclude entity expansion and the URL fetch (Confirmed [1][8]). NVD lists the record as analyzed and carries the CNA score as a secondary metric, assigning none of its own (Confirmed [6]).

The fix is in `gs-wfs-core` 2.27.7, 2.28.6 and 3.0.2, together with GeoTools `gt-metadata` 33.7, 34.6 and 35.2. Stored query parsing now uses the GeoServer entity resolver, and a GeoTools check guards redirects (Confirmed [8]).

### CVE-2026-129243: a prefix that skips the role check

The dispatcher resolves a `service` parameter such as `x/WFS` to the WFS service by stripping everything up to the slash. The service security check, however, matched its rules against the unresolved value `x/WFS`. No rule matched, so operations restricted only by service security rules ran without a role check (Confirmed [4][9]).

With the default configuration, CreateStoredQuery and DropStoredQuery are restricted to administrators, so this lets an anonymous user create and delete WFS stored queries. The advisory adds that any other operation restricted only by service security rules, such as WFS Transaction in an installation that configured it that way, loses that protection too, while layer and data security rules still apply (Confirmed [4][9]). The CVE record assigns CWE-863 and a CVSS 4.0 score of 8.8 from the GitHub CNA, with no privileges and no user interaction; NVD assigned its own CVSS 3.1 score of 8.6, the only one of the three KEV CVEs NVD scored itself (Confirmed [4][6]). The fix is in `gs-ows` 2.27.7, 2.28.6 and 3.0.2: the dispatcher now sets the request's service to the resolved service id, so the security check sees what actually runs (Confirmed [9]).

The two advisories describe how the flaws relate in slightly different words. The CVE-2026-120705 advisory says no custom stored query or CreateStoredQuery access is required to reach the injection through the built-in query. The CVE-2026-129243 advisory says that stored queries created through the bypass are the entry point for the injection advisory. Both statements can hold, since the bypass creates a query an attacker controls while the built-in query needs none. SecurityWeek's account of the watchTowr probes describes them creating and invoking stored queries, which points to the created-query route through the CVE-2026-129243 bypass rather than the built-in GetFeatureById query alone (Confirmed for the statements [8][9]; Reported for the observed route [11]).

### The chain, and why two of five are in KEV

GeoServer's November 2026 security update says the vulnerability was first reported as one remote code execution chain, and that at the direction of the CVE Numbering Authority each step received its own CVE number. It lists the steps in order: CVE-2026-129244, a WFS stored query exception that discloses the data directory path (Medium); CVE-2026-129243, the service security bypass; CVE-2026-120705, the XML injection; CVE-2026-129245, a predictable remember-me key that allows administrator session forgery (Critical); and CVE-2026-129242, deserialization in the JDBC user and role services that gives an administrator code execution (High) (Confirmed [7][9][10]).

The remember-me flaw shows why the middle steps matter. The advisory says the release data directory shipped a remember-me signing key of `geoserver` that most installations never changed, and that anyone who knows the key and an administrator password digest, for example from a file disclosure, can forge a cookie that GeoServer accepts as an administrator login. The file-read step in CVE-2026-120705 is a plausible way to obtain that digest, which is how the finder's chain fits together, though the advisories themselves describe each flaw separately (Confirmed [10]; Inferred for the link between the steps).

CISA's KEV entries name the chain. The KEV text for both CVEs says each can be chained with CVE-2026-129244, CVE-2026-129245 and CVE-2026-129242, and with the other of the pair, to achieve unauthenticated remote code execution (Confirmed [1]). Only CVE-2026-120705 and CVE-2026-129243 were listed on 27 November 2026; the other three were not in KEV, from a search of the catalog JSON (version 2026.11.30, checked 1 December 2026; Inferred [1]). Those three, and the separate CVE-2026-120704, were also still reserved with no published CVE record or NVD entry on that date, so a feed built on CVE or NVD misses them as the KEV catalog does (Inferred from a search of the CVE Program and NVD, checked 1 December 2026). Because every step ships in the same release, the practical consequence is the same: one upgrade closes all five.

### Exploitation status and who found it

SecurityWeek reported on 25 November 2026 that watchTowr had observed attempts to exploit CVE-2026-120705 and CVE-2026-129243, describing them as error-based probes that validate a server is vulnerable by creating and invoking stored queries. The report says watchTowr had not reported any instance of successful remote code execution, and that no other reports of exploitation attempts were apparent at the time of writing (Reported [11]). The Hacker News, reporting the same day, summarizes the exploited pair as CVE-2026-120705 and CVE-2026-129243, matching SecurityWeek and the catalog; but within the same article a watchTowr researcher is quoted naming the activity on its honeypots as CVE-2026-120705 and CVE-2026-129244, the data-directory-path disclosure step. The quoted statement and the article's own summary name different second CVEs, and this study records the discrepancy without resolving it (Reported [11][16]). CISA added its two CVEs to KEV two days later, and its SSVC entries list exploitation as active and automatable yes (Confirmed [1][2][3][4]).

The same report credits the five-step chain to Jonah Burgess, also known as CryptoCat, of Rapid7, who reported it to the project in early August 2026 and published technical details and proof-of-concept code in the week of the report. It adds that Eye Security independently found some of the flaws, reported them in late September, and demonstrated unauthenticated code execution on Linux and Windows by combining CVE-2026-120705, CVE-2026-129245 and CVE-2026-120704, a separate SQLite JDBC extension-loading flaw fixed in the same release (Reported [11]; Confirmed for the fix [7]). These are researchers' demonstrations under their own conditions, and they are not evidence that any production server was breached.

The project says it followed coordinated disclosure: the fixes shipped in October 2026 releases, and the advisories and CVE numbers followed on 23 November 2026 (Confirmed [7]). The CVE records for the two KEV entries were published on 30 November 2026, after the 27 November KEV date, so a record's publication date and its KEV date should not be assumed to run in the usual order (Confirmed [3][4]).

## Part 2: Drupal core, CVE-2026-136716

### What the vulnerability is

Drupal core ships an `install.php` file for installing the site. Drupal's advisory SA-CORE-2026-019, dated 25 November 2026, says SA-CORE-2026-017 fixed several vulnerabilities in that installer, but certain sites in unusual or incomplete install states remain vulnerable to site takeover afterward, including production sites. It adds that the state is not apparent in the user interface and that already-compromised sites may no longer be in it. It states that if you have already secured the installer, you are not vulnerable (Confirmed [12]). The advisory rates it Highly critical, 21 of 25 on Drupal's scale, and the CVE record assigns CWE-754, improper check for unusual or exceptional conditions (Confirmed [5][12]). CISA's Vulnrichment entry adds a CVSS 3.1 score of 9.8 with network access, low complexity, no privileges and no user interaction (Confirmed [5][6]).

Drupal does not describe the mechanism beyond that. What is established is the precondition: a reachable installer on a site in a particular state, with no authentication. What is not established is which states count as unusual or incomplete, because the advisory does not list them and the sources reviewed do not either (Confirmed [12]; Inferred for the gap).

### Affected and fixed versions

The advisory lists affected versions below 10.6.23, from 11.0.0 below 11.3.23, and from 11.4.0 below 11.4.14. The fixes are Drupal 11.4.14, 11.3.23 and 10.6.23, and an update hook has to run through `update.php` to repair existing production sites in this state. Drupal 11.2 and earlier and Drupal 10.5 and earlier are end of life and receive no security coverage, and Drupal 8 and 9 are also end of life, so a site on one of those has no fix to apply (Confirmed [12]). The advisory also says the issue is covered by Drupal Steward, a protection program, and that sites using its recommended mitigations are protected from known attack vectors (Confirmed [12]).

### The relation to SA-CORE-2026-017

SA-CORE-2026-017, dated 18 November 2026, covered CVE-2026-132165, a remote code execution flaw in the same installer, rated Highly critical 20 of 25 with complex attack complexity. Its advisory carries an update that the security team received a report of exploitation on live sites as early as 19:00 UTC on 19 November 2026, and says the flaw was discovered by Anthropic's OSS Scanner (Confirmed [13]). CISA added CVE-2026-132165 to KEV on 24 November 2026, which is before this study's window and not covered here (Confirmed [1]). A news report says Drupal patched that first flaw "last week" and that the second was patched one week later (Reported [14]).

The two should stay distinct. CVE-2026-132165 is a remote code execution flaw fixed in 11.4.13, 11.3.22 and 10.6.22. CVE-2026-136716 is a takeover flaw that remained for sites in particular states after those fixes and is fixed in 11.4.14, 11.3.23 and 10.6.23. A site patched for the first and not the second is still within the advisory's scope (Confirmed [12][13]).

### Exploitation status

The advisory says "This is being exploited in the wild" and that any site that left its installer remotely accessible after SA-CORE-2026-017 may have been compromised. It gives no count of sites, no actor and no indicator, and no source reviewed supplies one (Confirmed [12]; Inferred for the absence). CISA's entry lists exploitation as active, automatable yes and technical impact total (Confirmed [5]).
## Part 3: What the three share, and what they do not

| CVE | Product | Reaches | Fix status | Public exploitation account |
|---|---|---|---|---|
| CVE-2026-120705 | GeoServer WFS | Local file read and server-side request forgery, no authentication | Fixed in 2.27.7, 2.28.6, 3.0.2 | watchTowr probes, no reported code execution (Reported [11]) |
| CVE-2026-129243 | GeoServer service security | Anonymous creation and deletion of stored queries, and any operation guarded only by service rules | Fixed in 2.27.7, 2.28.6, 3.0.2 | The same probes (Reported [11]) |
| CVE-2026-136716 | Drupal core installer | Site takeover; the advisory points to the user 1 account for checks | Fixed in 10.6.23, 11.3.23, 11.4.14 | One sentence in the vendor advisory (Confirmed [12]) |

All three are reachable over the network without credentials, all three have fixes that predate their KEV listing, and all three sit in software that is commonly run on the public internet. Beyond that the situations differ. GeoServer's flaws are components of a longer chain that needs other steps for code execution. Drupal's flaw is a single step to takeover that depends on a site's install state. The GeoServer chain has a public proof of concept and a named finder, credited in the project's GitHub advisories and the news report; the Drupal record names its reporters but publishes no proof of concept (Confirmed [8][9][10][12]; Reported [11]).

One lesson is shared. Both vendors had already shipped a fix once. GeoServer split a chain across five CVE numbers, so partial tracking misses steps, and Drupal's first installer fix left a state it did not cover, so a version number alone does not settle exposure (Inferred from [7][12][13]).

## Part 4: Find and fix it

### GeoServer

Inventory every GeoServer you run, including instances bundled with other products or run in containers, and confirm the running version (the web administration interface's About GeoServer page shows it; this study's practical note). Upgrade to 3.0.2 or 2.28.6, the current stable and maintenance series. The project labels the 2.27 series end of life and its 2.27.7 release a mitigation measure only, so a 2.27 install should move to 2.28 or 3.0 rather than treat 2.27.7 as a lasting fix (Confirmed [7][15]). The CVE-2026-129243 fix states that it requires no manual steps (Confirmed [9]); the remember-me fix invalidates existing remember-me cookies on upgrade and, in a clustered deployment, needs a shared key set through the `GEOSERVER_REMEMBERME_KEY` application property, which is a manual step (Confirmed [10]).

Where an upgrade cannot happen at once, the advisories give temporary measures: restrict or disable the WFS service for anonymous users through service security, or turn WFS off if it is not needed; block requests whose `service` parameter contains a slash at a proxy in front of GeoServer, in the query string or in the service attribute of an XML request; and remove `rememberme` from the web filter chain, or else change the key in `security/config.xml` to a long random value and protect the data directory from disclosure. The remember-me advisory notes that changing the key does not help when the same file disclosure also reveals it (Confirmed [8][9][10]). None of these measures replaces the upgrade.

After upgrading, hunt for the effects of the chain, not the bug. Review the `wfs/query` and `workspaces/*/wfs/query` folders in the data directory for stored queries you did not create, as the service-bypass advisory directs, and change administrator passwords if exposure is suspected (Confirmed [9][10]). Look in web server and GeoServer logs for WFS requests with a `service` value that contains a slash and for stored query requests from addresses you do not know. These log hunts are this study's inference from the mechanism, and the advisories do not publish indicators of compromise (Inferred).

### Drupal

Upgrade core to 10.6.23, 11.3.23 or 11.4.14 and run `update.php`, because the advisory says an update hook must run to fix existing production sites in this state. A site on an end-of-life branch needs a move to a supported one (Confirmed [12]). Secure the installer on every site, new and existing. A news report describes the interim step as blocking access to the installer script under `/core/install.php` in the web server configuration or the `.htaccess` file in the web root, which is the kind of control the advisory points to through its installer-hardening guide (Reported [14]; Confirmed that the advisory recommends securing the installer [12]).

Then check for a takeover that already happened. The advisory says to check site logs for unauthorized access, especially unexpected changes to or by the user 1 account, to make sure user 1's email address is one you control, and to consider resetting its password. It points to Drupal's guide for a hacked site if the logs show signs of compromise (Confirmed [12]). The window to review begins no later than 18 November 2026, the date SA-CORE-2026-017 shipped, and for sites that exposed an installer before that fix the sources reviewed do not bound it (Inferred from [12][13]).

### The vulnerability-management view

Rank by exposure and state. A GeoServer that is reachable from the internet with WFS open to anonymous users is a different risk from one behind authentication. A Drupal site whose installer is blocked at the web server is a different risk from one where it is reachable. Record the preconditions in the ticket so a later reader does not re-escalate an instance that was never in scope or close one that still is. For GeoServer, track all five chain CVEs and the SQLite JDBC flaw under one remediation, so closing the two KEV entries does not read as finishing the work (Inferred).

## Part 5: Weakness and technique mapping

The mapping below is this study's interpretation of public definitions, checked on 1 December 2026. It is deliberately small.

| Label | Case support | Boundary |
|---|---|---|
| CWE-91 (120705) | Assigned in the CVE record for the stored query injection | The authoritative weakness label [3] |
| CWE-863 (129243) | Assigned in the CVE record for the service security bypass | The authoritative weakness label [4] |
| CWE-754 (136716) | Assigned in the CVE record for the installer flaw | The authoritative weakness label [5] |
| [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) | Unauthenticated network reach to a vulnerable GeoServer or Drupal site | High-confidence analytical mapping |
| Specific persistence, lateral-movement or exfiltration techniques | No incident sequence exists to map | Not mapped; no real-world intrusion account is in evidence |

## Cross-cutting themes

### What is overstated and what is understated

The easy overstatement is to read a KEV listing as proof of successful compromise. For GeoServer the only public account is of probes, and the same report says no code execution had been seen, so what is established is exploitation activity against the two flaws and not a breach. The easy understatement is the opposite: reading probes and a modest public exposure count as low urgency. The probes are automatable, a proof of concept is public, the fixes have been out since October, and the Drupal vendor itself says the flaw is being exploited in the wild. The honest position is set by exposure and state, which here is concrete: is the server reachable, and is it patched (Inferred from [1][8][11][12]).

### Fixes that arrive in pieces

GeoServer's chain was reported as one issue and tracked as five. Drupal's installer was fixed once and then again a week later. In both cases a defender who patched against a single identifier could believe the work was done. The more reliable habit is to follow the vendor's release, not the individual CVE, and to read the advisory's list of related fixes before closing a ticket (Inferred from [7][12][13]).

## Sources

1. CISA, Known Exploited Vulnerabilities Catalog, entries for CVE-2026-120705, CVE-2026-129243 and CVE-2026-136716 (checked 1 December 2026). https://www.cisa.gov/known-exploited-vulnerabilities-catalog
2. CISA, CISA Adds Three Known Exploited Vulnerabilities to Catalog, 27 November 2026. https://www.cisa.gov/news-events/alerts/2026/11/27/cisa-adds-three-known-exploited-vulnerabilities-catalog
3. CVE Program, CVE Record CVE-2026-120705 (GitHub CNA; CISA ADP Vulnrichment). https://www.cve.org/CVERecord?id=CVE-2026-120705
4. CVE Program, CVE Record CVE-2026-129243 (GitHub CNA; CISA ADP Vulnrichment). https://www.cve.org/CVERecord?id=CVE-2026-129243
5. CVE Program, CVE Record CVE-2026-136716 (Drupal CNA; CISA ADP Vulnrichment). https://www.cve.org/CVERecord?id=CVE-2026-136716
6. NVD, CVE-2026-120705, CVE-2026-129243 and CVE-2026-136716 (REST API, checked 1 December 2026). https://nvd.nist.gov/vuln/detail/CVE-2026-136716
7. GeoServer, Security Update, November 2026, 23 November 2026. https://geoserver.org/vulnerability/2026/11/23/cve-update.html
8. GeoServer, GitHub advisory GHSA-39mw-5chv-jh47, Unauthenticated WFS GetFeatureById XML injection. https://github.com/geoserver/geoserver/security/advisories/GHSA-39mw-5chv-jh47
9. GeoServer, GitHub advisory GHSA-rv5g-g2r9-58rj, Service security rules bypassed with a prefixed service name. https://github.com/geoserver/geoserver/security/advisories/GHSA-rv5g-g2r9-58rj
10. GeoServer, GitHub advisory GHSA-hgm3-wq4h-8vvq, Predictable remember-me key allows administrator session forgery. https://github.com/geoserver/geoserver/security/advisories/GHSA-hgm3-wq4h-8vvq
11. SecurityWeek, Two Newly Disclosed GeoServer Vulnerabilities Under Attack, 25 November 2026. https://www.securityweek.com/two-newly-disclosed-geoserver-vulnerabilities-under-attack/
12. Drupal Security Team, SA-CORE-2026-019, Drupal core, Highly critical, Access bypass, 25 November 2026. https://www.drupal.org/sa-core-2026-019
13. Drupal Security Team, SA-CORE-2026-017, Drupal core, Highly critical, Remote code execution, 18 November 2026. https://www.drupal.org/sa-core-2026-017
14. BleepingComputer, Drupal warns of new site takeover flaw exploited in attacks, 27 November 2026. https://www.bleepingcomputer.com/news/security/drupal-warns-of-new-access-bypass-flaw-exploited-in-attacks/
15. GeoServer, GeoServer 2.27.7 Release, 19 October 2026 (2.27 series end of life; apply as a mitigation measure only). https://geoserver.org/announcements/vulnerability/2026/10/19/geoserver-2-27-7-released.html
16. The Hacker News, Hackers Exploit Two GeoServer Flaws as Researchers Warn of Unauthenticated RCE Chains, 25 November 2026. https://thehackernews.com/2026/11/hackers-exploit-two-geoserver-flaws-as.html

## Related references

- [CVE Reference](/CVE_REFERENCE.md) and [CWE Reference](/CWE_REFERENCE.md) for the identifiers used here.
- [Internet-Facing Services Reference](/INTERNET_FACING_SERVICES_REFERENCE.md) for treating a public application server as a front-door attack surface.
- [Vulnerability Prioritization Reference](/VULNERABILITY_PRIORITIZATION_REFERENCE.md) for ranking exposure by precondition and context rather than base score.
