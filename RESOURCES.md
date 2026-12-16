# Resources

> In one minute: A curated catalog of the learning and reference material worth your time: books, training platforms, YouTube channels, podcasts, news and threat-intel sources, CTF platforms, lab environments, conferences, standards bodies, and communities. Instead of wading through the internet's noise, you get vetted picks with notes on cost, focus, and skill level. Useful whether you are picking your first course or filling a gap in an established practice.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Learners and practitioners choosing books, courses, and communities

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Beginner

</td></tr>
<tr><th scope="row" align="left" valign="top">Length</th><td>

Lookup page: 1,774 words, 92% in tables; look entries up from Start at or the search (about 8 min end to end at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You want a book or course for a specific skill (red team, DFIR, malware analysis), you need hands-on practice via CTFs or vulnerable labs, or you are building a daily news and podcast rotation

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Books](#books), [Online Courses & Training Platforms](#online-courses-amp-training-platforms), [CTF Platforms](#ctf-platforms)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Certifications Reference](CERTIFICATIONS.md), [Career Paths](CAREER_PATHS.md), [Hands-On Labs](LABS.md), [Cybersecurity Book List](CYBERSECURITY_BOOK_LIST.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

A curated reference of books, courses, platforms, communities, and standards for cybersecurity practitioners at every level.

---

## Books

### Offensive Security
| Title | Author(s) | Notes |
|---|---|---|
| The Hacker Playbook 3 | Peter Kim | Practical red team scenarios; covers lateral movement, evasion, and C2 |
| Penetration Testing | Georgia Weidman | Hands-on intro; covers Metasploit, wireless, and mobile testing |
| Red Team Development and Operations | Joe Vest | Operational red team program building; covers planning, execution, and reporting |
| The Web Application Hacker's Handbook | Stuttard & Pinto | Comprehensive web vuln coverage; still the canonical WAPT reference |

### Defensive / Blue Team
| Title | Author(s) | Notes |
|---|---|---|
| The Practice of Network Security Monitoring | Richard Bejtlich | NSM methodology, Zeek/Bro, and full-packet capture analysis |
| Blue Team Handbook | Don Murdoch | Quick-reference field guide for incident handling and SOC work |
| The Art of Memory Forensics | Ligh, Case, Levy, Walters | Definitive guide to volatile memory analysis on Windows, Linux, and Mac |
| Applied Network Security Monitoring | Chris Sanders & Jason Smith | Detection-focused NSM with open-source tooling and real-world examples |

### Malware Analysis & Reverse Engineering
| Title | Author(s) | Notes |
|---|---|---|
| Practical Malware Analysis | Sikorski & Honig | Gold standard intro to static and dynamic malware analysis |
| Rootkits and Bootkits | Matrosov, Rodionov, Bratus | Deep dive into low-level persistence, UEFI threats, and bootkit analysis |
| The Ghidra Book | Eagle & Nance | Official guide to the NSA's open-source reverse engineering platform |

### Cryptography
| Title | Author(s) | Notes |
|---|---|---|
| Cryptography Engineering | Ferguson, Schneier, Kohno | Practical crypto design and implementation; covers protocols and pitfalls |
| Applied Cryptography | Bruce Schneier | Foundational reference covering algorithms, protocols, and real-world crypto |

### Leadership & GRC
| Title | Author(s) | Notes |
|---|---|---|
| The CISO Handbook | Gentile, Collette, Sherwood | Strategic guidance for security executives; program building and governance |
| Cybersecurity and Cyberwar | Singer & Friedman | Accessible policy-level overview of cyber conflict, strategy, and international norms |

---

## Online Courses & Training Platforms

| Platform | URL | Cost | Focus |
|---|---|---|---|
| HTB Academy | [academy.hackthebox.com](https://academy.hackthebox.com) | Free tier / Subscription | Penetration testing, SOC analyst, DFIR, cloud security paths |
| OffSec Learn | [offsec.com/products/learn-one](https://www.offsec.com/products/learn-one/) | Subscription (Learn One / Learn Unlimited) | OSCP-prep, red team, exploit dev, web app testing |
| TCM Security Academy | [academy.tcm-sec.com](https://academy.tcm-sec.com) | Free tier / Paid courses (~$30 each) | Practical ethical hacking, Active Directory, OSINT, SOC |
| SANS OnDemand | [www.sans.org/ondemand](https://www.sans.org/ondemand) | Paid (premium, ~$5k+ per course) | Advanced technical courses across all security domains; GIAC-aligned |
| INE / eLearnSecurity | [ine.com](https://ine.com) | Free starter / Subscription | Penetration testing, network security, cloud, eJPT/eCPPT/eWPT paths |
| Cybrary | [www.cybrary.it](https://www.cybrary.it) | Free tier / Subscription | Broad catalog; cert prep, SOC, threat intel, and career development |
| Coursera: Google Cybersecurity | [coursera.org/google-certificates/cybersecurity-certificate](https://www.coursera.org/google-certificates/cybersecurity-certificate) | Paid (financial aid available) | Entry-level foundations; Linux, Python, SIEM, and IDS/IPS concepts |
| ISC2 Certified in Cybersecurity (CC) | [isc2.org/certifications/cc](https://www.isc2.org/certifications/cc) | Free exam (limited offer) | Security fundamentals; ideal first certification for career changers |

---

## YouTube Channels

| Channel | Focus |
|---|---|
| [IppSec](https://www.youtube.com/@ippsec) | HackTheBox retired machine walkthroughs; demonstrates real attack chains with full methodology |
| [John Hammond](https://www.youtube.com/@_JohnHammond) | CTF walkthroughs, malware analysis, tool reviews, and career advice |
| [LiveOverflow](https://www.youtube.com/@LiveOverflow) | Low-level binary exploitation, web security research, and CTF deep dives |
| [NetworkChuck](https://www.youtube.com/@NetworkChuck) | Networking, ethical hacking, and cloud fundamentals for beginners and intermediates |
| [STOK](https://www.youtube.com/@STOKfredrik) | Bug bounty methodology, recon automation, and web application security research |
| [The Cyber Mentor (TCM)](https://www.youtube.com/@TCMSecurityAcademy) | Practical ethical hacking, Active Directory attacks, OSCP prep, and career guidance |
| [David Bombal](https://www.youtube.com/@davidbombal) | Networking, Python automation, ethical hacking tools, and certification prep |
| [Gerald Auger: SimplyCyber](https://www.youtube.com/@SimplyCyber) | GRC, security leadership, career development, and daily cybersecurity news |
| [SANS Institute](https://www.youtube.com/@SANSInstitute) | Technical talks, course previews, Summit recordings, and practitioner interviews |
| [Seytonic](https://www.youtube.com/@Seytonic) | Hardware hacking, Flipper Zero, RF security, and DIY security projects |

---

## Podcasts

| Podcast | Host(s) | Frequency | Focus |
|---|---|---|---|
| [Darknet Diaries](https://darknetdiaries.com) | Jack Rhysider | Bi-weekly | True cybercrime stories; APTs, hacks, and the humans behind them |
| [Risky Business](https://risky.biz) | Patrick Gray | Weekly | Security news and in-depth interviews with researchers and vendors |
| [SANS Internet Stormcast](https://isc.sans.edu/podcast.html) | Various SANS instructors | Daily (~5 min) | Quick daily threat briefing; CVEs, active exploits, and anomalies |
| [Security Now](https://twit.tv/shows/security-now) | Steve Gibson & Leo Laporte | Weekly (~2 hrs) | Deep technical dives into protocols, vulnerabilities, and privacy |
| [Smashing Security](https://www.smashingsecurity.com) | Graham Cluley & Carole Theriault | Weekly | Cybercrime news with a lighter tone; scams, breaches, and social engineering |
| [CyberWire Daily](https://thecyberwire.com/podcasts/daily-podcast) | Dave Bittner | Daily (~20 min) | Concise daily news briefing covering threats, policy, and industry moves |
| [Unsupervised Learning](https://danielmiessler.com/podcast) | Daniel Miessler | Weekly | Threat intel, security strategy, AI implications, and mental models |
| [Hacking Humans](https://thecyberwire.com/podcasts/hacking-humans) | Dave Bittner & Joe Carrigan | Weekly | Social engineering tactics, phishing campaigns, and human risk research |
| [The Social-Engineer Podcast](https://www.social-engineer.org/podcast/) | Chris Hadnagy | Variable | Deep dives into SE techniques and psychology |
| [CISO Series](https://cisoseries.com) | David Spark | Weekly | Career-focused; leadership perspective for security executives |
| [Defense in Depth](https://cisoseries.com/defense-in-depth/) | David Spark, Allan Alford | Short episodes | Conceptual security strategy; 15-minute format |
| [Malicious Life](https://malicious.life) | Ran Levi | Bi-weekly | Documentary style; history of famous hacks and cybersecurity |
| Down the Security Rabbit Hole | Rafal Los, James Jardine | Variable | Deep dives; CISO perspective on strategy and risk |
| [Open Source Security Podcast](https://opensourcesecurity.io/category/podcast/) | Josh Bressers, Kurt Seifried | Weekly | SCA, supply chain, OSS vulnerability ecosystem |
---

## News & Threat Intelligence Sources

| Source | URL | Focus |
|---|---|---|
| Krebs on Security | [krebsonsecurity.com](https://krebsonsecurity.com) | Investigative cybercrime reporting; breaches, fraud, and threat actor tracking |
| The Hacker News | [thehackernews.com](https://thehackernews.com) | Daily infosec news; CVEs, campaigns, and tool releases |
| Bleeping Computer | [bleepingcomputer.com](https://www.bleepingcomputer.com) | Technical breach coverage, ransomware tracking, and Windows security news |
| Dark Reading | [darkreading.com](https://www.darkreading.com) | Enterprise-focused security news, research, and analysis |
| CISA Alerts and Advisories | [cisa.gov/news-events/cybersecurity-advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) | Official US government advisories; KEV catalog, ICS alerts, and joint advisories |
| CERT/CC | [kb.cert.org](https://kb.cert.org/vuls) | Vulnerability notes and coordination advisories from Carnegie Mellon |
| Threatpost | [threatpost.com](https://threatpost.com) | News coverage of malware, vulnerabilities, and threat actor activity |
| Schneier on Security | [schneier.com](https://www.schneier.com) | Thoughtful security analysis, policy commentary, and cryptographic research |
| VirusTotal Blog | [blog.virustotal.com](https://blog.virustotal.com) | Threat intelligence reports and malware campaign analysis from the VT team |
| Mandiant Blog | [cloud.google.com/blog/topics/threat-intelligence](https://cloud.google.com/blog/topics/threat-intelligence) | High-quality APT research, incident reports, and threat actor profiles |

---

## CTF Platforms

| Platform | URL | Notes |
|---|---|---|
| HackTheBox | [hackthebox.com](https://www.hackthebox.com) | Pro Labs, machines, challenges, and Battlegrounds for all skill levels |
| TryHackMe | [tryhackme.com](https://tryhackme.com) | Guided paths and rooms; excellent for beginners; browser-based labs |
| PicoCTF | [picoctf.org](https://picoctf.org) | Carnegie Mellon's beginner-friendly CTF with year-round practice challenges |
| CTFtime.org | [ctftime.org](https://ctftime.org) | Global CTF event calendar, team rankings, and historical challenge archives |
| pwn.college | [pwn.college](https://pwn.college) | ASU-built platform for learning binary exploitation and system security fundamentals |
| OverTheWire | [overthewire.org/wargames](https://overthewire.org/wargames) | Wargames for learning Linux, scripting, and progressive security concepts |
| CryptoHack | [cryptohack.org](https://cryptohack.org) | Interactive cryptography challenges from stream ciphers to elliptic curves |
| RingZer0 | [ringzer0ctf.com](https://ringzer0ctf.com) | Broad challenge categories including reversing, forensics, web, and crypto |

| Platform | Level | Notes | Site |
|---|---|---|---|
| [PortSwigger Web Academy](https://portswigger.net/web-security) | Beginner-Advanced | Web labs; always available | portswigger.net/web-security |
| [Hack The Box](https://hackthebox.com) | All levels | Machine-based; CTF events | hackthebox.com |
| [CyberDefenders](https://cyberdefenders.org) | Blue team | DFIR investigations | cyberdefenders.org |
| [BTLO](https://blueteamlabs.online) | Blue team | Investigation challenges | blueteamlabs.online |
| [Google CTF](https://capturetheflag.withgoogle.com) | Advanced | Annual; high-quality challenges | capturetheflag.withgoogle.com |
| [CSAW CTF](https://csaw.io/competition/capture-the-flag) | Intermediate | NYU annual competition | csaw.io |
| [National Cyber League (NCL)](https://nationalcyberleague.org) | Student | Semi-annual competition | nationalcyberleague.org |
---

## Practice & Lab Environments

| Environment | URL | Notes |
|---|---|---|
| VulnHub | [vulnhub.com](https://www.vulnhub.com) | Downloadable intentionally vulnerable VMs for offline practice |
| DVWA | [github.com/digininja/DVWA](https://github.com/digininja/DVWA) | Damn Vulnerable Web Application; covers SQLi, XSS, CSRF, file upload, and more |
| WebGoat | [owasp.org/www-project-webgoat](https://owasp.org/www-project-webgoat) | OWASP's intentionally insecure app for learning web security interactively |
| Metasploitable | [github.com/rapid7/metasploitable3](https://github.com/rapid7/metasploitable3) | Intentionally vulnerable Linux/Windows VMs for Metasploit and network testing |
| DetectionLab | [github.com/clong/DetectionLab](https://github.com/clong/DetectionLab) | Automated Vagrant/Packer environment with Splunk, Fleet, and Windows AD |
| CloudGoat | [github.com/RhinoSecurityLabs/cloudgoat](https://github.com/RhinoSecurityLabs/cloudgoat) | Rhino Security Labs' vulnerable-by-design AWS environment for cloud attack/defense |
| flaws.cloud | [flaws.cloud](http://flaws.cloud) | Scott Piper's AWS misconfiguration challenge; level-based progression |
| flaws2.cloud | [flaws2.cloud](http://flaws2.cloud) | Attacker and defender tracks for AWS security concepts |

---

## Conferences

| Conference | Location | Typical Date | Notes |
|---|---|---|---|
| DEF CON | Las Vegas, NV | August | Largest hacker conference globally; Villages, CTF, talks, and demos |
| Black Hat USA | Las Vegas, NV | August | Vendor-heavy enterprise conference; Briefings, Arsenal, and trainings |
| BSides (various) | Cities worldwide | Year-round | Volunteer-run local security conferences; excellent for community networking |
| RSA Conference | San Francisco, CA | May/June | Major enterprise security event; policy, vendor, and practitioner tracks |
| Hack In The Box (HITB) | Amsterdam / Kuala Lumpur | April / August | Deep technical research talks and two-day training tracks |
| Wild West Hackin' Fest | Deadwood, SD / Virtual | October | Community-focused conference; strong red team and blue team programming |
| GrrCon | Grand Rapids, MI | October | Midwest information security conference; practitioner talks and workshops |

---

## Standards & Regulatory Bodies

| Organization | URL | Focus |
|---|---|---|
| NIST CSRC | [csrc.nist.gov](https://csrc.nist.gov) | SP 800-53, CSF 2.0, FIPS standards, and cybersecurity guidance publications |
| CISA | [cisa.gov](https://www.cisa.gov) | US critical infrastructure protection; KEV catalog, alerts, and free tools |
| MITRE ATT&CK | [attack.mitre.org](https://attack.mitre.org) | Adversary tactics, techniques, and procedures knowledge base |
| OWASP | [owasp.org](https://owasp.org) | Web/API/mobile security standards, testing guides, and open-source tools |
| CIS Benchmarks | [cisecurity.org](https://www.cisecurity.org) | Hardening benchmarks for OS, cloud, and applications; CIS Controls framework |
| Cloud Security Alliance | [cloudsecurityalliance.org](https://cloudsecurityalliance.org) | CCSK certification, CCM framework, and cloud security research |
| ISACA | [isaca.org](https://www.isaca.org) | CISA/CISM/CRISC certifications; IT audit, risk, and governance standards |
| ISC2 | [isc2.org](https://www.isc2.org) | CISSP/CCSP/CC certifications; global cybersecurity workforce development |

---

## Communities

### Reddit
| Subreddit | Focus |
|---|---|
| [r/netsec](https://reddit.com/r/netsec) | Technical information security news, research, and writeups |
| [r/cybersecurity](https://reddit.com/r/cybersecurity) | Broad security discussion; news, career questions, and industry trends |
| [r/AskNetsec](https://reddit.com/r/AskNetsec) | Q&A for security professionals; architecture, tooling, and career guidance |
| [r/hacking](https://reddit.com/r/hacking) | General hacking discussion; ethical hacking resources and beginner guides |

### Discord Servers
| Server | Focus |
|---|---|
| HTB Official | HackTheBox community; machine discussions, challenge help, and career advice |
| TryHackMe | TryHackMe community; room support, path guidance, and networking |
| TCM Security | Practical ethical hacking community tied to TCM courses and content |
| BloodHound Gang | Active Directory security, BloodHound/SharpHound usage, and attack path analysis |

### Twitter / X Follows
| Handle | Focus |
|---|---|
| [@SwiftOnSecurity](https://x.com/SwiftOnSecurity) | Security policy, detection, and sysadmin commentary with sharp wit |
| [@GossiTheDog](https://x.com/GossiTheDog) | Ransomware tracking, vulnerability analysis, and threat landscape reporting |
| [@MalwareTechBlog](https://x.com/MalwareTechBlog) | Malware research, botnet analysis, and reverse engineering (Marcus Hutchins) |
| [@briankrebs](https://x.com/briankrebs) | Investigative cybercrime journalism; fraud, breaches, and threat actor tracking |
| [@thegrugq](https://x.com/thegrugq) | OpSec, threat intelligence, and security strategy from an operational perspective |
| [@0xdade](https://x.com/0xdade) | Offensive security research, tooling, and red team techniques |
| [@AliaseSec](https://x.com/AliaseSec) | Penetration testing insights, certification guidance, and community building |

---

## Communities and Forums

| Community | Platform | Focus | URL |
|---|---|---|---|
| Hack The Box Forums | Discourse | HTB walkthroughs and help | forum.hackthebox.com |
| Reddit /r/netsec | Reddit | News, research, technical discussion | reddit.com/r/netsec |
| Reddit /r/AskNetsec | Reddit | Questions and career advice | reddit.com/r/AskNetsec |
| Reddit /r/hacking | Reddit | Broad hacking community | reddit.com/r/hacking |
| Reddit /r/cybersecurity | Reddit | Industry news and discussion | reddit.com/r/cybersecurity |
| Security StackExchange | Q&A | Technical security questions | security.stackexchange.com |
| SANS Internet Storm Center | ISC | Daily threat updates | isc.sans.edu |
| Securelist (Kaspersky) | Blog | APT reports, malware analysis | securelist.com |
| Krebs on Security | Blog | Cybercrime, data breaches | krebsonsecurity.com |
| Troy Hunt's Blog | Blog | Data breaches, HaveIBeenPwned | troyhunt.com |
| Schneier on Security | Blog | Broad security commentary | schneier.com |
| Exploit-DB | Database | CVE and exploit database | exploit-db.com |
| Packet Storm | Database | Security news, exploits, tools | packetstormsecurity.com |
| TryHackMe Discord | Discord | Learning community | tryhackme.com community |

---

## Key External Resources

| Resource | URL |
|---|---|
| Detection Engineering Weekly | https://www.detectionengineering.net/ |
| This Week in 4n6 (DFIR) | thisweekin4n6.com |
| Return on Security | https://www.returnonsecurity.com/ |
| CloudSecList | https://cloudseclist.com/ |
| Risky Biz News | https://news.risky.biz/ |
| SANS NewsBites | https://www.sans.org/newsletters/newsbites/ |
| tl;dr sec | https://tldrsec.com/ |
| Phrack Magazine | http://phrack.org/ |
| USENIX Security Proceedings | https://www.usenix.org/conferences/byname/108 |
| vx-underground (malware papers) | vx-underground.org |
| APTnotes (threat report archive) | https://github.com/aptnotes/data |
| awesome-security | https://github.com/sbilly/awesome-security |
| awesome-threat-intelligence | https://github.com/hslatman/awesome-threat-intelligence |
| awesome-incident-response | https://github.com/meirwah/awesome-incident-response |
| awesome-pentest | https://github.com/enaqx/awesome-pentest |

<!-- related:start (written by scripts/build_crosslinks.py; do not edit) -->

## Related pages

- Domain: [GRC and security program](/hubs/grc-and-security-program.md)
- [Certifications Reference](/CERTIFICATIONS.md)
- [Career Paths](/CAREER_PATHS.md)
- [Hands-On Labs](/LABS.md)
- [Cybersecurity Book List](/CYBERSECURITY_BOOK_LIST.md)
- [Books](/BOOKS.md)

<!-- related:end -->
