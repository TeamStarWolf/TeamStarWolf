# Hands-On Labs & Practice Environments

> In one minute: This is a curated index of free (or free-tier) hands-on practice environments: lab platforms, CTF (capture-the-flag) competitions, vulnerable-by-design targets, and home lab build recipes. It is organized by security discipline (detection engineering, DFIR, offensive security, cloud, malware analysis, ICS/OT, AI/LLM security, and more) so you can jump straight to labs for the skill you are building. Every entry links directly to the platform and notes what it is best for, saving you the search for legitimate, low-cost practice.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Learners and practitioners looking for free hands-on practice

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Beginner

</td></tr>
<tr><th scope="row" align="left" valign="top">Length</th><td>

Lookup page: 1,499 words, 75% in tables; look entries up from Start at or the search (about 7 min end to end at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You want hands-on practice in a specific discipline, you are prepping for a cert or CTF and need free targets, or you are building a home lab and need a components-and-hardware starting point

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Platform Index](#platform-index), [By Discipline](#by-discipline), [Home Lab Builds](#home-lab-builds)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Career Paths & Cert Roadmap](CAREER_PATHS.md), [Enterprise Security Pipeline](SECURITY_PIPELINE.md), [Starred Repositories](STARRED_REPOS.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

A curated index of free and accessible lab environments, CTF platforms, and practice ranges mapped to each security discipline. All platforms listed here offer a free tier or are fully open source.

---

## Platform Index

### General / Multi-Discipline

| Platform | Free Tier | Best For |
|---|---|---|
| [Antisyphon Training](https://www.antisyphontraining.com/pay-forward-what-you-can/) | Pay-what-you-can live courses | SOC, pentesting, active defense |
| [Black Hills Information Security](https://www.blackhillsinfosec.com/blog/webcasts/) | Free webcasts (hundreds) | Every security discipline |
| [Hack The Box Academy](https://academy.hackthebox.com) | Student tier (free) | SOC, DFIR, pentesting, cloud security paths |
| [TryHackMe](https://tryhackme.com) | Free rooms available | Beginner-to-advanced browser-based labs |
| [Blue Team Labs Online](https://blueteamlabs.online) | Free challenges | Detection, forensics, IR investigations |
| [LetsDefend](https://letsdefend.io) | Free SOC simulator | Alert triage, threat analysis, IR playbooks |
| [PentesterLab](https://pentesterlab.com) | Free exercises | Web app security, code review, API security |
| [OverTheWire Wargames](https://overthewire.org/wargames/) | Free | Linux fundamentals, bandit, natas, web |
| [VulnHub](https://www.vulnhub.com/) | Free VMs | Offline practice VMs for penetration testing |
| [PortSwigger Web Security Academy](https://portswigger.net/web-security) | Free | Web application security, API testing |
| [CISA Training Catalog](https://niccs.cisa.gov/training/catalog) | Free (federal) | ICS/OT, cloud, IR, workforce development |

---

## By Discipline

### Threat Intelligence
| Lab / Platform | Focus | Link |
|---|---|---|
| MISP Training Environment | Threat sharing, IOC ingestion | [misp-project.org/misp-training](https://www.misp-project.org/misp-training/) |
| OpenCTI Sandbox | Threat intel platform operations | [docs.opencti.io](https://docs.opencti.io/) |
| ISAC Threat Intel Feeds (free) | Sector-specific threat data | [cisa.gov/ais](https://www.cisa.gov/topics/cyber-threats-and-advisories/information-sharing/automated-indicator-sharing-ais) |
| TraceLabs OSINT CTF | OSINT-based missing persons investigations | [tracelabs.org](https://www.tracelabs.org/) |

### Detection Engineering
| Lab / Platform | Focus | Link |
|---|---|---|
| Elastic SIEM (local) | Sigma rule testing, detection building | [elastic.co/security](https://www.elastic.co/security) |
| Splunk Attack Range | AWS/Azure attack simulation with Splunk | [GitHub: splunk/attack_range](https://github.com/splunk/attack_range) |
| DetectionLab | Windows domain lab with logging pre-configured | [GitHub: clong/DetectionLab](https://github.com/clong/DetectionLab) |
| Sigma HQ Rules | Detection rule library to study and test | [sigmahq.io](https://sigmahq.io/) |
| Atomic Red Team | ATT&CK-mapped test cases for detection validation | [GitHub: redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team) |
| HELK (Hunting ELK) | Threat hunting ELK stack with Jupyter notebooks | [GitHub: Cyb3rWard0g/HELK](https://github.com/Cyb3rWard0g/HELK) |

### Incident Response & Digital Forensics
| Lab / Platform | Focus | Link |
|---|---|---|
| Blue Team Labs Online | IR investigation challenges | [blueteamlabs.online](https://blueteamlabs.online) |
| CyberDefenders | DFIR CTF challenges with evidence files | [cyberdefenders.org](https://cyberdefenders.org) |
| DFIR.training | Curated DFIR lab index | [dfir.training](https://www.dfir.training/) |
| NIST CFReDS | Forensic reference disk images | [cfreds.nist.gov](https://cfreds.nist.gov/) |
| Volatility Foundation Samples | Memory images for volatility practice | [GitHub: volatilityfoundation](https://github.com/volatilityfoundation/volatility/wiki/Memory-Samples) |
| Autopsy Training Cases | Disk forensics guided cases | [autopsy.com/training](https://www.autopsy.com/support/training/) |

### Offensive Security & Penetration Testing
| Lab / Platform | Focus | Link |
|---|---|---|
| Hack The Box (Machines) | Black-box machine hacking | [hackthebox.com](https://www.hackthebox.com) |
| TryHackMe (Offensive Paths) | Guided offensive learning paths | [tryhackme.com](https://tryhackme.com) |
| VulnHub | Offline VMs for offline pentesting | [vulnhub.com](https://www.vulnhub.com/) |
| DVWA | Damn Vulnerable Web Application (local) | [GitHub: digininja/DVWA](https://github.com/digininja/DVWA) |
| Metasploitable | Intentionally vulnerable VM | [rapid7.com/metasploitable](https://docs.rapid7.com/metasploit/metasploitable-2/) |
| HackTheBox ProLabs | Enterprise-style network labs (paid) | [hackthebox.com/hacker/pro-labs](https://www.hackthebox.com/hacker/pro-labs) |
| OWASP WebGoat | Deliberately insecure Java web app | [GitHub: WebGoat/WebGoat](https://github.com/WebGoat/WebGoat) |

### Application Security & Bug Bounty
| Lab / Platform | Focus | Link |
|---|---|---|
| PortSwigger Web Security Academy | Web vulnerabilities, Burp Suite labs | [portswigger.net/web-security](https://portswigger.net/web-security) |
| HackTheBox Bug Bounty Path | Recon and web vuln methodology | [academy.hackthebox.com](https://academy.hackthebox.com) |
| OWASP Juice Shop | Vulnerable Node.js e-commerce app | [GitHub: juice-shop/juice-shop](https://github.com/juice-shop/juice-shop) |
| Hacker101 CTF | Bug bounty fundamentals and CTF challenges | [ctf.hacker101.com](https://ctf.hacker101.com/) |
| crAPI (Completely Ridiculous API) | Vulnerable API for API security practice | [GitHub: OWASP/crAPI](https://github.com/OWASP/crAPI) |
| VAmPI | Vulnerable REST API | [GitHub: erev0s/VAmPI](https://github.com/erev0s/VAmPI) |

### Cloud Security
| Lab / Platform | Focus | Link |
|---|---|---|
| CloudGoat (Rhino Security Labs) | Intentionally vulnerable AWS environments | [GitHub: RhinoSecurityLabs/cloudgoat](https://github.com/RhinoSecurityLabs/cloudgoat) |
| flaws.cloud | AWS security misconfiguration challenges | [flaws.cloud](http://flaws.cloud) |
| flaws2.cloud | AWS attacker/defender dual-track challenge | [flaws2.cloud](http://flaws2.cloud) |
| GCP Goat | Intentionally vulnerable GCP environment | [GitHub: JOSHUAJEBARAJ/GCP-Goat](https://github.com/JOSHUAJEBARAJ/GCP-Goat) |
| Sadcloud | Terraform-built vulnerable AWS scenarios | [GitHub: nccgroup/sadcloud](https://github.com/nccgroup/sadcloud) |
| HackTheBox Cloud Labs | AWS/Azure/GCP attack and defend | [academy.hackthebox.com](https://academy.hackthebox.com) |

### Malware Analysis
| Lab / Platform | Focus | Link |
|---|---|---|
| Any.run | Interactive malware sandbox (free tier) | [any.run](https://any.run) |
| MalwareBazaar | Malware sample repository | [bazaar.abuse.ch](https://bazaar.abuse.ch/) |
| Hatching Triage | Sandbox analysis (free tier) | [tria.ge](https://tria.ge/) |
| REMnux | Linux malware analysis distro | [remnux.org](https://remnux.org/) |
| Flare VM | Windows malware analysis environment | [GitHub: mandiant/flare-vm](https://github.com/mandiant/flare-vm) |
| VirusTotal | File/URL/domain multi-engine analysis | [virustotal.com](https://www.virustotal.com) |

### Network Security
| Lab / Platform | Focus | Link |
|---|---|---|
| GNS3 | Network lab simulation (free community edition) | [gns3.com](https://www.gns3.com/) |
| EVE-NG Community | Network emulation platform | [eve-ng.net](https://www.eve-ng.net/) |
| Malware Traffic Analysis | PCAP exercises with real malware traffic | [malware-traffic-analysis.net](https://malware-traffic-analysis.net/) |
| Wireshark Sample Captures | Official packet capture library | [wiki.wireshark.org/SampleCaptures](https://wiki.wireshark.org/SampleCaptures) |
| TryHackMe Network Rooms | Zeek, Snort, Wireshark labs | [tryhackme.com](https://tryhackme.com) |

### ICS / OT Security
| Lab / Platform | Focus | Link |
|---|---|---|
| CISA ICS-CERT Training | Free ICS security courses | [cisa.gov ICS training](https://www.cisa.gov/resources-tools/programs/ics-training-available-through-cisa) |
| iTrust SWaT Dataset | Secure Water Treatment attack dataset | [itrust.sutd.edu.sg](https://itrust.sutd.edu.sg/research/dataset/) |
| OpenPLC Runtime | Soft PLC for lab simulation | [openplcproject.com](https://www.openplcproject.com/) |
| GrassMarlin | Passive ICS network mapping tool | [GitHub: nsacyber/GRASSMARLIN](https://github.com/nsacyber/GRASSMARLIN) |

### AI & LLM Security
| Lab / Platform | Focus | Link |
|---|---|---|
| Gandalf (Lakera) | Prompt injection challenges | [gandalf.lakera.ai](https://gandalf.lakera.ai/) |
| OWASP LLM Top 10 Labs | LLM vulnerability exercises | [genai.owasp.org](https://genai.owasp.org/) |
| Anthropic Courses | Free AI and LLM security content | [github.com/anthropics/courses](https://github.com/anthropics/courses) |
| Garak | LLM vulnerability scanner (local) | [GitHub: leondz/garak](https://github.com/leondz/garak) |

### Vulnerability Management
| Lab / Platform | Focus | Link |
|---|---|---|
| Metasploitable 2/3 | Intentionally vulnerable VM with known CVEs | [rapid7.com/metasploitable](https://docs.rapid7.com/metasploit/metasploitable-2/) |
| OpenVAS / Greenbone Community | Free vulnerability scanner | [greenbone.net](https://www.greenbone.net/en/community-edition/) |
| NVD (NIST) | CVE database for research | [nvd.nist.gov](https://nvd.nist.gov/) |

---

## CTF & Competition Platforms

| Platform | Format | Level |
|---|---|---|
| [PicoCTF](https://picoctf.org/) | Jeopardy-style challenges | Beginner |
| [CTFtime.org](https://ctftime.org/) | CTF event calendar and archives | All levels |
| [Hack The Box](https://hackthebox.com) | Machine and challenge hacking | Intermediate–Advanced |
| [pwn.college](https://pwn.college/) | Binary exploitation and systems security | Intermediate |
| [pwnable.kr](https://pwnable.kr/) | Binary exploitation wargames | Intermediate |
| [Root-Me](https://www.root-me.org/) | 500+ challenges across all categories | All levels |
| [NahamCon CTF](https://www.nahamcon.com/) | Annual beginner-friendly CTF | Beginner–Intermediate |
| [RingZer0 CTF](https://ringzer0ctf.com/) | Broad category challenges | Intermediate |
| [DEF CON CTF](https://defcon.org/html/links/dc-ctf.html) | World's most prestigious hacking competition | Elite |

---

## Home Lab Builds

### Minimum Viable SOC Lab
A detection-focused lab that runs on a single host with 16 GB RAM:

| Component | Tool | Purpose |
|---|---|---|
| SIEM | Wazuh or Elastic SIEM | Log aggregation and detection |
| Endpoint | Windows VM with Sysmon | Telemetry generation |
| Threat Simulation | Atomic Red Team | ATT&CK test execution |
| SOAR | Shuffle (open source) | Alert automation |
| Threat Intel | MISP (local instance) | IOC management |

Setup guides: [DetectionLab](https://github.com/clong/DetectionLab) | [HELK](https://github.com/Cyb3rWard0g/HELK) | [Wazuh VM](https://documentation.wazuh.com/current/deployment-options/virtual-machine/virtual-machine.html)

### Offensive Lab
| Component | Tool | Purpose |
|---|---|---|
| Attacker OS | Kali Linux or Parrot OS | Full tool suite |
| Target VMs | Metasploitable 3, VulnHub VMs | Practice targets |
| C2 Framework | Metasploit Community | C2 operations |
| Traffic analysis | Wireshark | Network visibility |

### Cloud Security Lab (Free Tier)
Use AWS Free Tier + CloudGoat + Prowler:

1. Create free AWS account
2. Deploy [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat) vulnerable scenarios
3. Run [Prowler](https://github.com/prowler-cloud/prowler) to identify misconfigurations
4. Practice with [flaws.cloud](http://flaws.cloud): no AWS account needed

---

## Related Resources
- [Career Paths & Cert Roadmap](CAREER_PATHS.md): skill progression by career track
- [Enterprise Security Pipeline](SECURITY_PIPELINE.md): vendor and control mapping by stage
- [ATT&CK Navigator](navigator/): technique coverage visualization
- [Starred Repositories](STARRED_REPOS.md): curated tool and project repos

---

## Blue Team Lab Platforms

| Platform | Focus | Free? | Notes |
|---|---|---|---|
| LetsDefend | SOC analysis, alert triage, malware analysis | Free tier | Browser-based SOC simulator; paid plans for more scenarios |
| Blue Team Labs Online (BTLO) | DFIR, threat hunting, log analysis | Free tier | Investigation challenges with realistic artifacts |
| CyberDefenders | DFIR, blue team CTF | Free tier | High-quality memory/disk forensics challenges |
| Hack Blue Team (HBT) | Detection engineering, Splunk | Free | SIEM-focused labs |
| Splunk BOTS (Boss of the SOC) | Splunk investigation scenarios | Free (with Splunk account) | Annual CTF dataset; multiple seasons (v1-v4) |
| Microsoft Sentinel Training Lab | Sentinel configuration and detection | Free (Azure free tier) | Official Microsoft training environment |
| AttackIQ Academy | Security control validation | Free | Vendor training but genuinely useful purple team content |
| Elastic Training | Elasticsearch/Kibana security | Free | Official Elastic security learning paths |

---

## Red Team / Offensive Lab Platforms

| Platform | Focus | Free? | Notes |
|---|---|---|---|
| Hack The Box (HTB) | Machine-based hacking labs | Free (2 active machines) | Largest offensive platform; retiring machines unlock writeups |
| TryHackMe | Beginner-friendly guided rooms | Free tier | Best for absolute beginners; guided learning paths |
| pwn.college | Binary exploitation mastery | Free | Arizona State; dojo structure; best for exploit dev |
| PentesterLab | Web app and code review | Free tier | Excellent for AppSec; pro plan has badge certification |
| PortSwigger Web Security Academy | Web application attacks | Free | Best web security training available; 200+ labs |
| VulnHub | Downloadable vulnerable VMs | Free | Offline; great for OSCP prep |
| OWASP WebGoat / DVWA | Intentionally vulnerable web apps | Free | Self-hosted vulnerable app targets |

---

## Cloud Security Labs

| Platform | Cloud | Focus | Free? | Notes |
|---|---|---|---|---|
| flaws.cloud | AWS | Common AWS misconfigurations (IAM, S3, EC2) | Free | Created by Scott Piper of Summit Route |
| flaws2.cloud | AWS | AWS attacker + defender paths | Free | |
| CloudGoat (Rhino Security) | AWS | Vulnerable-by-design AWS environment | Free (deploy yourself) | |
| AWSGoat | AWS | Vulnerable AWS infrastructure | Free | |
| DVCA (Damn Vulnerable Cloud App) | Azure | Azure security misconfigs | Free | |
| TerraGoat | AWS/Azure/GCP | Vulnerable Terraform configurations | Free (IaC security learning) | |
| GCPGoat | GCP | GCP security misconfigurations | Free | |
| Pwned Labs | AWS/Azure/GCP | Scenario-based attack labs in live cloud environments | Named labs free, most are paid | Free account required; free labs include [Intro to AWS IAM Enumeration](https://pwnedlabs.io/explore/intro-to-aws-iam-enumeration), [Azure Blob Container to Initial Access](https://pwnedlabs.io/explore/azure-blob-container-to-initial-access), and [Reveal Hidden Files in Google Storage](https://pwnedlabs.io/explore/reveal-hidden-files-in-google-storage) |

---

## Home Lab Environments

### Defensive Stack Home Lab

- Hypervisor: VMware Workstation Pro ($200, permanent license) or Proxmox VE (free, enterprise-grade)
- Domain: Windows Server 2022 Evaluation (free 180 days); active directory with multiple OUs
- Detection stack: Security Onion (Zeek + Suricata + Elastic + Kibana): single-ISO deployment
- Endpoint telemetry: Sysmon on Windows VMs; Wazuh agents; forward to Elastic
- Attack machine: Kali Linux or Parrot OS
- Recommended exercises: Run Atomic Red Team tests; verify they appear in SIEM; tune detections

### Minimum Hardware for Lab

| Component | Minimum | Recommended | Notes |
|---|---|---|---|
| RAM | 16GB | 32-64GB | Each VM needs 2-4GB; more VMs = more RAM |
| CPU | 4 cores | 8+ cores | Virtualization support (VT-x/VT-d) required |
| Storage | 500GB SSD | 1TB+ NVMe SSD | VMs are IO-intensive; NVMe matters |
| Network | 1Gbps | 2.5Gbps | Internal lab traffic; host-only networks in hypervisor |

---

## Key External Resources

Additional training providers, free courseware, and tooling that span multiple disciplines covered above.

| Resource | URL |
|---|---|
| OffSec (OSCP/training & labs) | https://www.offsec.com/ |
| OpenSecurityTraining2 (free) | https://p.ost2.fyi/ |
| Kali Linux | https://www.kali.org/ |

<!-- related:start (written by scripts/build_crosslinks.py; do not edit) -->

## Related pages

- Domain: [GRC and security program](/hubs/grc-and-security-program.md)
- [Career Paths](/CAREER_PATHS.md)
- [Enterprise Security Pipeline](/SECURITY_PIPELINE.md)
- [Starred Repositories](/STARRED_REPOS.md)
- [Certifications Reference](/CERTIFICATIONS.md)
- [CEH Domain Crosswalk](/CEH_DOMAIN_CROSSWALK.md)

<!-- related:end -->
