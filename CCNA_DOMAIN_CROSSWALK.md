# CCNA Domain Crosswalk

> This page maps each domain of Cisco's 200-301 CCNA exam onto this library's
> reference pages, grades how far they carry you, and names the gaps to fill
> from Cisco's own material.

Related: [Certifications Reference](CERTIFICATIONS.md), [Career Paths & Cert Roadmap](CAREER_PATHS.md), [Networking Fundamentals](NETWORKING_FUNDAMENTALS.md), [Networking Architecture Reference](NETWORKING_ARCHITECTURE_REFERENCE.md), [Network Protocols Reference](NETWORK_PROTOCOLS_REFERENCE.md), [Network Security Architecture](NETWORK_SECURITY_ARCHITECTURE.md)

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Candidates preparing for the Cisco 200-301 CCNA exam

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Beginner to intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 10 min (2,382 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are studying for the CCNA, you are deciding where in this library to prepare each domain, or you are checking which exam topics this library covers versus what needs Cisco's own material

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Which version are you taking?](#which-version-are-you-taking) for the two topic lists and their dates, [At a glance](#at-a-glance) for the per-domain depth grades, [A study order](#a-study-order) to sequence the work

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

---

## Which version are you taking?

The 200-301 CCNA has two published topic lists. The v1.1 list applies to
exams taken up to its last test date of 2 February 2027; the v2.0 list
becomes testable on 3 February 2027. Study against the list that matches
your exam date. For cost, exam format, and renewal, see the
[CCNA entry in the Certifications Reference](CERTIFICATIONS.md#cisco-certified-network-associate-ccna),
which keeps those facts in one place.

---

## At a glance

Each domain below gets one of three depths, counted on the domain's numbered
topics. **Deep**: every topic has a section listed under **In this library**
and no gap is named. **Solid**: more than half of the topics have a listed
section, and the main gaps are named. **Partial**: half or fewer have a
listed section. No domain reaches Deep.

For a v1.1 topic that is also on the v2.0 list, the sections listed under
v2.0 count. A listed section explains the topic or part of it; it may not
show the Cisco configuration an exam item asks for. A link inside an
**Honest gap** paragraph does not count as a listed section.

Domain names and weights are Cisco's, read from the exam-topics pages on
2026-12-26; the main gaps behind each grade are named under each domain
below.

### v2.0 (from 3 February 2027)

| Domain | Weight | Library depth |
|---|---|---|
| 1. Network Infrastructure and Connectivity | 25% | Solid |
| 2. Switching and Network Access | 25% | Solid |
| 3. IP Routing | 20% | Solid |
| 4. Network Services and Security | 20% | Solid |
| 5. AI, and Network Operations and Management | 10% | Partial |

### v1.1 (through 2 February 2027)

| Domain | Weight | Library depth |
|---|---|---|
| 1. Network Fundamentals | 20% | Solid |
| 2. Network Access | 20% | Solid |
| 3. IP Connectivity | 25% | Solid |
| 4. IP Services | 10% | Solid |
| 5. Security Fundamentals | 15% | Solid |
| 6. Automation and Programmability | 10% | Solid |

---

## How to read this crosswalk

Each domain has three parts. **What it tests** is a short summary of the
domain's scope in this library's words. **In this library** lists the pages
and sections that cover the domain, each verified to exist. **Honest gap**
names the main things the exam lists that the library does not carry, so you
know where Cisco's own topics and documentation are required. The library's
angle differs from an exam cram: it pairs protocols and devices with how they
are attacked and
defended, which is extra context, not a substitute for hands-on configuration
practice.

---

## The v2.0 crosswalk

### Domain 1: Network Infrastructure and Connectivity (25%)

What it tests. Addressing and reachability: IPv4 and IPv6 addressing and
subnetting, DHCP, the role of virtualization (hypervisors, virtual machines,
and containers), wireless principles, and diagnosing interface, cabling, and
client-connectivity problems.

In this library.

| Topic | Page and section |
|---|---|
| IPv4 subnetting | [Networking Fundamentals: IPv4 Subnetting](NETWORKING_FUNDAMENTALS.md#ipv4-subnetting-complete-reference) |
| IPv6 design and security | [Networking Architecture: IPv6](NETWORKING_ARCHITECTURE_REFERENCE.md#_38-ipv6), [Network Protocols: IPv6 Security](NETWORK_PROTOCOLS_REFERENCE.md#_16-ipv6-security) |
| Virtualization and containers | [Container Security Reference](CONTAINER_SECURITY_REFERENCE.md), [Hypervisor Security Reference](HYPERVISOR_SECURITY_REFERENCE.md), [Networking Architecture: Overlay / underlay](NETWORKING_ARCHITECTURE_REFERENCE.md#_33-overlay-underlay-amp-network-virtualization) |
| Wireless principles | [Networking Fundamentals: Wireless Networking](NETWORKING_FUNDAMENTALS.md#wireless-networking-security-fundamentals) |
| Copper and fiber media | [Structured Cabling and Physical Layer Reference](STRUCTURED_CABLING_AND_PHYSICAL_LAYER_REFERENCE.md#copper) |
| Client connectivity checks | [Networking Fundamentals: Network Troubleshooting Commands](NETWORKING_FUNDAMENTALS.md#network-troubleshooting-commands-security-context) |
| DHCP operation | [Network Protocols Security: DHCP](NETWORK_PROTOCOLS_SECURITY.md#dhcp-6768-udp) |

Honest gap. The media types are covered, but diagnosing the live-link faults
the list names (collisions, duplex or speed mismatches, signal levels) is
not; the structured-cabling page stops at the transceiver. IPv6 address
configuration and prefix sizing are not taught, and modified EUI-64 is not
mentioned; the IPv6 sections cover design and security. DHCP is covered as a
protocol and as an attack-and-defence topic (starvation, rogue servers,
snooping), not as a service to troubleshoot on a device, and DHCP relay is
defined only in [Office Network Reference Design](OFFICE_NETWORK_REFERENCE_DESIGN.md#_3-vlan-and-addressing-plan),
not shown as device configuration.

### Domain 2: Switching and Network Access (25%)

What it tests. Building Layer 2 connectivity: VLANs and 802.1Q trunks,
EtherChannel and switch virtual interfaces, Layer 2 discovery, spanning tree,
connecting edge hosts including wireless access points and IP phones, and
troubleshooting with show commands.

In this library.

| Topic | Page and section |
|---|---|
| VLANs, trunking, inter-VLAN routing, SVIs | [Networking Fundamentals: VLANs (802.1Q)](NETWORKING_FUNDAMENTALS.md#vlans-8021q), [Inter-VLAN Routing](NETWORKING_FUNDAMENTALS.md#inter-vlan-routing) |
| EtherChannel and LACP | [Networking Fundamentals: Link Aggregation](NETWORKING_FUNDAMENTALS.md#link-aggregation-etherchannel-and-lacp) |
| Discovery protocols | [Networking Fundamentals: Discovery Protocols (CDP and LLDP)](NETWORKING_FUNDAMENTALS.md#discovery-protocols-cdp-and-lldp) |
| Spanning tree | [Networking Fundamentals: Spanning Tree Protocol](NETWORKING_FUNDAMENTALS.md#spanning-tree-protocol-stprstp), [Network Protocols: Spanning Tree Security](NETWORK_PROTOCOLS_REFERENCE.md#_73-spanning-tree-security) |
| Wireless access points and architecture | [Networking Fundamentals: Wireless LAN Architecture](NETWORKING_FUNDAMENTALS.md#wireless-lan-architecture-controllers-capwap-and-ap-modes) |
| Voice VLAN and Power over Ethernet (PoE) | [Networking Fundamentals: Voice VLAN](NETWORKING_FUNDAMENTALS.md#voice-vlan), [Structured Cabling and Physical Layer Reference: Copper](STRUCTURED_CABLING_AND_PHYSICAL_LAYER_REFERENCE.md#copper) |

Honest gap. The library covers STP and RSTP, how they are attacked, and
PortFast with the BPDU, root, and loop guards as switch commands, but it does
not name Cisco's Rapid PVST+. Troubleshooting a switch with show commands is
not taught; [Network Troubleshooting Commands](NETWORKING_FUNDAMENTALS.md#network-troubleshooting-commands-security-context) covers host tools such as ping, traceroute, and tcpdump.

### Domain 3: IP Routing (20%)

What it tests. Moving packets between subnets: reading a routing table and
its forwarding logic, IPv4 and IPv6 static routing, single-area OSPF, and
first-hop redundancy.

In this library.

| Topic | Page and section |
|---|---|
| Routing table and forwarding | [Networking Fundamentals: Static vs Dynamic Routing](NETWORKING_FUNDAMENTALS.md#static-vs-dynamic-routing) |
| Administrative distance, static and floating routes | [Networking Fundamentals: Administrative Distance and Floating Static Routes](NETWORKING_FUNDAMENTALS.md#administrative-distance-and-floating-static-routes) |
| OSPF | [Networking Fundamentals: OSPF](NETWORKING_FUNDAMENTALS.md#ospf-open-shortest-path-first), [Network Protocols: OSPF Authentication](NETWORK_PROTOCOLS_REFERENCE.md#_72-ospf-authentication) |
| First-hop redundancy (HSRP, VRRP) | [Networking Fundamentals: First-Hop Redundancy (FHRP)](NETWORKING_FUNDAMENTALS.md#first-hop-redundancy-fhrp) |

Honest gap. The OSPF sections describe the protocol and its authentication
but never name OSPFv2, and they mention OSPFv3 only in authentication notes;
the list names both. The static-route examples in Networking Fundamentals are
IPv4 only, and no section walks through a router's routing-table output.

### Domain 4: Network Services and Security (20%)

What it tests. Services and the controls that protect them: AAA and device
management access, secure file transfer, NAT, DNS records, IPsec VPNs, access
control lists, and Layer 2 protections.

In this library.

| Topic | Page and section |
|---|---|
| AAA and RADIUS | [Network Security Architecture: 802.1X Implementation](NETWORK_SECURITY_ARCHITECTURE.md#_8021x-implementation) |
| IPsec VPNs | [Network Security Architecture: VPN Architecture](NETWORK_SECURITY_ARCHITECTURE.md#vpn-architecture) |
| NAT / PAT | [Networking Fundamentals: NAT](NETWORKING_FUNDAMENTALS.md#nat-network-address-translation) |
| DNS records | [Networking Fundamentals: DNS Record Types](NETWORKING_FUNDAMENTALS.md#dns-record-types-security-reference) |
| Layer 2 protections | [Network Protocols: ARP Spoofing and Dynamic ARP Inspection](NETWORK_PROTOCOLS_REFERENCE.md#_75-arp-spoofing-and-dynamic-arp-inspection), [DHCP Attacks and Snooping](NETWORK_PROTOCOLS_REFERENCE.md#_76-dhcp-attacks-and-snooping) |

Honest gap. Cisco IOS ACLs are not taught as a topic; they appear inside
examples, such as the named standard ACL in [Out-of-Band Management Network](NETWORK_SECURITY_ARCHITECTURE.md#out-of-band-management-network).
RA guard has a configuration example in [IPv6 Security](NETWORK_PROTOCOLS_REFERENCE.md#_16-ipv6-security);
storm control appears as one or two commands in access-port examples, and is
listed in [Office Network Reference Design](OFFICE_NETWORK_REFERENCE_DESIGN.md#_4-access-layer-protections).

The [SSH command reference](commands/ssh.md) shows scp and sftp from a host,
but managing a device's files with them is not covered. TACACS+ appears only
by name, configuring a device as an AAA client for management is not covered,
and NAT is explained without Cisco configuration.

### Domain 5: AI, and Network Operations and Management (10%)

What it tests. Running and managing the network: the role of AI in network
operations, network-management approaches, SNMP, syslog, and
configuration-management tooling.

In this library.

| Topic | Page and section |
|---|---|
| SNMP | [Network Protocols: SNMP](NETWORK_PROTOCOLS_REFERENCE.md#_61-snmp), [Network Protocols Security: SNMP](NETWORK_PROTOCOLS_SECURITY.md#snmp-161162-udp) |
| Management approaches, controller-based | [Networking Architecture: Controller-based & SDN](NETWORKING_ARCHITECTURE_REFERENCE.md#_311-controller-based-amp-software-defined-networking-sdn), [Network Security Architecture: SDN Security](NETWORK_SECURITY_ARCHITECTURE.md#software-defined-networking-sdn-security) |
| Infrastructure as code | [Terraform command reference](commands/terraform.md) |

Honest gap. The library does not cover AI in network operations. It describes
agentic AI in [AI / ML System Architecture: Agentic architecture & MCP](AI_ARCHITECTURE_REFERENCE.md#_24-agentic-architecture-amp-mcp)
and prompt writing in [Prompt Engineering for Security Work](ai-tooling/PROMPT_ENGINEERING_FOR_SECURITY.md),
neither with a network-operations example. Syslog appears across the library
as a log source, but its facilities and severity levels are not explained.
Ansible is named as a network-automation tool in [Networking Architecture: Tools & further reading](NETWORKING_ARCHITECTURE_REFERENCE.md#_9-tools-amp-further-reading),
and its playbooks appear for patching and hardening hosts, as in [Ansible Multi-OS Patching](VULNERABILITY_MANAGEMENT_REFERENCE.md#ansible-multi-os-patching);
no page shows a playbook for a network device.

---

## The v1.1 crosswalk

The v1.1 list applies to exams taken up to 2 February 2027. It has six
domains; where a topic also appears on the v2.0 list, the pages named above
apply.

### Domain 1: Network Fundamentals (20%)

What it tests. Components, topologies, cabling, TCP/IP, IPv4 and IPv6
addressing, wireless principles, virtualization, and switching concepts.

In this library. The wireless, virtualization, and client-connectivity
sections listed under v2.0 Domain 1, and these:
[Networking Fundamentals: TCP/IP Deep Dive](NETWORKING_FUNDAMENTALS.md#tcpip-deep-dive)
and [IPv4 Subnetting](NETWORKING_FUNDAMENTALS.md#ipv4-subnetting-complete-reference);
topologies in [Networking Architecture: Reference architectures](NETWORKING_ARCHITECTURE_REFERENCE.md#_2-reference-architectures-amp-patterns);
cabling types in [Structured Cabling and Physical Layer Reference](STRUCTURED_CABLING_AND_PHYSICAL_LAYER_REFERENCE.md#copper);
switching concepts in [Networking Fundamentals: MAC Addresses](NETWORKING_FUNDAMENTALS.md#mac-addresses);
firewalls and IPS, two of the network components the list names, in [Switching & Network Devices](NETWORKING_FUNDAMENTALS.md#switching-amp-network-devices).

Honest gap. The live-link diagnosis and IPv6 addressing gaps described under
v2.0 Domain 1 apply here. This list also names IPv6 address types, which are
not taught, and VRFs (virtual routing and forwarding instances), which are
mentioned but not explained.

### Domain 2: Network Access (20%)

What it tests. VLANs and trunking, discovery protocols, EtherChannel,
spanning tree, wireless architectures and access-point modes, device
management access, and reading a wireless controller's GUI configuration.

In this library. The sections listed under v2.0 Domain 2; most sit under [Ethernet & Layer 2](NETWORKING_FUNDAMENTALS.md#ethernet-amp-layer-2) and [Wireless Networking](NETWORKING_FUNDAMENTALS.md#wireless-networking-security-fundamentals) in Networking Fundamentals.
Device management access is in [Network Security Architecture: Out-of-Band Management Network](NETWORK_SECURITY_ARCHITECTURE.md#out-of-band-management-network)
and [Network Protocols: SSH Security](NETWORK_PROTOCOLS_REFERENCE.md#_62-ssh-security).
How access points and a wireless controller attach to the switches is in [Networking Architecture: Small- and medium-office design](NETWORKING_ARCHITECTURE_REFERENCE.md#_26-small-and-medium-office-design).

Honest gap. Rapid PVST+ and BPDU filter are not named, and the wireless
controller's GUI configuration is not covered.

### Domain 3: IP Connectivity (25%)

What it tests. Routing-table interpretation, forwarding decisions, static
routing, single-area OSPFv2, and first-hop redundancy.

In this library. The [routing sections of Networking Fundamentals](NETWORKING_FUNDAMENTALS.md#routing) listed under v2.0 Domain 3; longest prefix match is in [Static vs Dynamic Routing](NETWORKING_FUNDAMENTALS.md#static-vs-dynamic-routing).

Honest gap. As under v2.0 Domain 3: OSPFv2 is not named, the static-route
examples are IPv4 only, and no section walks through a router's routing-table
output.

### Domain 4: IP Services (10%)

What it tests. NAT, NTP, DHCP and DNS roles, SNMP, syslog, QoS, SSH, and
TFTP/FTP.

In this library. [NAT](NETWORKING_FUNDAMENTALS.md#nat-network-address-translation),
[DNS](NETWORKING_FUNDAMENTALS.md#dns-domain-name-system),
[DHCP](NETWORK_PROTOCOLS_SECURITY.md#dhcp-6768-udp),
[SNMP](NETWORK_PROTOCOLS_REFERENCE.md#_61-snmp),
[NTP](NETWORK_PROTOCOLS_SECURITY.md#ntp-123-udp), and
[SSH Security](NETWORK_PROTOCOLS_REFERENCE.md#_62-ssh-security); QoS in
[Networking Architecture: QoS & performance](NETWORKING_ARCHITECTURE_REFERENCE.md#_39-qos-amp-performance).

Honest gap. Syslog facilities and levels, DHCP client and relay
configuration, and TFTP/FTP as a management service are not covered. NAT and
NTP are explained without Cisco configuration, and the QoS section does not
use the term per-hop behaviour.

### Domain 5: Security Fundamentals (15%)

What it tests. Security concepts and program elements, device access control,
password policy, VPNs, access control lists, Layer 2 security, AAA, and
wireless security protocols.

In this library. The VPN, AAA, and Layer 2 sections listed under v2.0
Domain 4, and these:

| Topic | Page and section |
|---|---|
| User awareness and training | [Security Awareness & Human Risk Program Reference](SECURITY_AWARENESS_REFERENCE.md) |
| Physical access control | [Physical Security Reference: Physical Security Fundamentals](PHYSICAL_SECURITY_REFERENCE.md#_1-physical-security-fundamentals) |
| Password policy and alternatives | [Password Security Reference: Enterprise Password Policies](PASSWORD_SECURITY_REFERENCE.md#enterprise-password-policies), [MFA as Password Supplement](PASSWORD_SECURITY_REFERENCE.md#mfa-as-password-supplement) |
| AAA concepts | [Identity & Access Management (IAM) Reference: The Four Pillars (IAAA)](IDENTITY_ACCESS_MANAGEMENT_REFERENCE.md#the-four-pillars-iaaa) |
| Network access control (NAC) | [Network Security Architecture: Network Access Control (NAC)](NETWORK_SECURITY_ARCHITECTURE.md#network-access-control-nac) |
| Wireless security protocols | [Wireless Security Reference: Wi-Fi Security Protocols](WIRELESS_SECURITY_REFERENCE.md#_1-wi-fi-security-protocols) |

Honest gap. Cisco IOS ACL configuration, as under v2.0 Domain 4; configuring
device access with local passwords; and configuring a wireless LAN (WLAN) in
a wireless controller's GUI. The [Security Glossary](GLOSSARY.md) does not
define threat, vulnerability, exploit, or mitigation, the four terms in this
domain's first topic.

### Domain 6: Automation and Programmability (10%)

What it tests. Automation's impact, controller-based and software-defined
architecture, AI and machine learning, REST APIs, configuration management,
and JSON.

In this library.
[Networking Architecture: Controller-based & SDN](NETWORKING_ARCHITECTURE_REFERENCE.md#_311-controller-based-amp-software-defined-networking-sdn),
[API Security Reference](API_SECURITY_REFERENCE.md) for REST concepts, the
[Terraform command reference](commands/terraform.md), and the
[JSON format page](formats/json.md).

Honest gap. AI and machine learning in network operations are not covered.
As under v2.0 Domain 5, Ansible is named as a network-automation tool, but
no page shows a playbook for a network device.

---

## What differs between the two lists

Some differences visible on the two exam-topics pages follow; they say
nothing about Cisco's reasons.

- The v1.1 list names NTP, TFTP/FTP, and the QoS per-hop-behaviour model as
  topics; the v2.0 list does not name them.
- The v2.0 list names secure file transfer with SFTP/SCP; the v1.1 list names
  TFTP/FTP and neither SFTP nor SCP.
- The v2.0 list names agentic AI and selecting a prompt for a generative AI
  system; the v1.1 list names generative and predictive AI and machine
  learning, and neither agentic AI nor prompts.
- The v1.1 list names REST API characteristics and JSON-encoded data; the
  v2.0 list does not name them.
- The v2.0 list names OSPFv3, RA guard, and storm control; the v1.1 list
  names none of them.
- The v1.1 list names longest prefix match and Terraform; the v2.0 list names
  neither.

---

## Honest gaps across domains, and where to go

The pattern is consistent: this library teaches the protocols and their
security, and shows device configuration mainly as hardening examples, not as
a taught sequence. Gaps that appear under both lists include IPv6 addressing,
live-link diagnosis, DHCP as a service, Cisco IOS ACLs as a topic, Rapid
PVST+ by name, OSPF by version, and AI in network operations. For those,
start from Cisco's own pages, not a third party:

- [CCNA v2.0 exam topics](https://learningnetwork.cisco.com/s/ccna-v2-exam-topics)
  and [CCNA v1.1 exam topics](https://learningnetwork.cisco.com/s/ccna-exam-topics)
  for the authoritative domain and sub-topic lists.
- The [CCNA certification page](https://www.cisco.com/site/us/en/learn/training-certifications/certifications/enterprise/ccna/index.html)
  for the program, and the [CCNA entry in the Certifications Reference](CERTIFICATIONS.md#cisco-certified-network-associate-ccna)
  for cost, format, and renewal.

For hands-on configuration practice, [Hands-On Labs](LABS.md) lists the GNS3
and EVE-NG network emulators.

---

## A study order

Derived from the v2.0 weights alone: spend the most time where the exam does.
On the v1.1 list, IP Connectivity carries the most weight (25%).

| Order | Domains | Weight | Library anchor to start |
|---|---|---|---|
| 1 | 1 and 2 | 25% each | [IPv4 Subnetting](NETWORKING_FUNDAMENTALS.md#ipv4-subnetting-complete-reference), [Ethernet & Layer 2](NETWORKING_FUNDAMENTALS.md#ethernet-amp-layer-2) |
| 2 | 3 and 4 | 20% each | [Routing](NETWORKING_FUNDAMENTALS.md#routing), [Network Security Architecture](NETWORK_SECURITY_ARCHITECTURE.md) |
| 3 | 5 | 10% | [Networking Architecture: Controller-based & SDN](NETWORKING_ARCHITECTURE_REFERENCE.md#_311-controller-based-amp-software-defined-networking-sdn) |

---

## Sources

- [CCNA v2.0 exam topics, Cisco Learning Network](https://learningnetwork.cisco.com/s/ccna-v2-exam-topics): the v2.0 domains, weights, topics, and first test date, read 2026-12-26
- [CCNA v1.1 exam topics, Cisco Learning Network](https://learningnetwork.cisco.com/s/ccna-exam-topics): the v1.1 domains, weights, topics, and last test date, read 2026-12-26
- [CCNA certification page, Cisco](https://www.cisco.com/site/us/en/learn/training-certifications/certifications/enterprise/ccna/index.html): the program overview, read 2026-12-26
- [Certifications Reference](CERTIFICATIONS.md): the CCNA cost, format, and renewal facts this page links to rather than repeats

---

*CCNA and Cisco are registered trademarks of Cisco. This crosswalk is an
independent study aid built from Cisco's public CCNA pages and this library's
own pages; it is not affiliated with, authorized by, or
endorsed by Cisco, and reproduces no exam content. Verify the current domains,
weights, and test dates against Cisco's exam-topics pages before relying on
them.*

<!-- related:start (written by scripts/build_crosslinks.py; do not edit) -->

## Related pages

- Domain: [GRC and security program](/hubs/grc-and-security-program.md)
- [Career Paths](/CAREER_PATHS.md)
- [Certifications Reference](/CERTIFICATIONS.md)
- [Hands-On Labs](/LABS.md)
- [Security Glossary](/GLOSSARY.md)

<!-- related:end -->
