# Office Network Reference Design

> One worked example of a single office site, from the provider circuits to
> the access ports, assembling what this library already explains and linking
> to it.

Related: [Networking Architecture Reference](NETWORKING_ARCHITECTURE_REFERENCE.md), [Network Security Architecture](NETWORK_SECURITY_ARCHITECTURE.md), [Networking Fundamentals](NETWORKING_FUNDAMENTALS.md), [Network Protocols Reference](NETWORK_PROTOCOLS_REFERENCE.md), [Structured Cabling and Physical Layer Reference](STRUCTURED_CABLING_AND_PHYSICAL_LAYER_REFERENCE.md)

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Network and security engineers designing or reviewing a single office site

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 8 min (1,877 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are designing or reviewing one office network end to end, you want a worked VLAN and addressing plan to adapt, or you need the access-layer protections for a site with the library section behind each

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Scope and assumptions](#_1-scope-and-assumptions) for the site this models, [The design on one page](#_2-the-design-on-one-page) for the topology, [Access-layer protections](#_4-access-layer-protections) for the port controls

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Networking Architecture Reference](NETWORKING_ARCHITECTURE_REFERENCE.md), [Network Security Architecture](NETWORK_SECURITY_ARCHITECTURE.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<details class="tsw-meta-which"><summary>Which page should I read? This page is one of 4 on how networks work and how to design them.</summary>

| Page | Read it for |
|---|---|
| Office Network Reference Design (this page) | A worked single-office example: collapsed-core topology, a VLAN and addressing plan, and access-layer protections, each linked to where the library explains it. |
| [Networking Fundamentals](/NETWORKING_FUNDAMENTALS.md) | How networking works, from OSI layers to routing and DNS, explained for reasoning about attacks and detections. |
| [Networking Architecture Reference](/NETWORKING_ARCHITECTURE_REFERENCE.md) | Designing networks: topologies, overlays, segmentation, SD-WAN and SASE, and core services. |
| [Network Security Architecture](/NETWORK_SECURITY_ARCHITECTURE.md) | Building a segmented enterprise network: zones, firewall and IPS placement, 802.1X, and VPNs, with configuration examples. |

</details>

<!-- meta:end -->

This page assembles pieces this library explains elsewhere and links to
them; it does not re-explain VLANs, 802.1X, or firewalls. The topology
follows
[Networking Architecture: Small- and medium-office design](NETWORKING_ARCHITECTURE_REFERENCE.md#_26-small-and-medium-office-design)
(section 2.6), which carries the sources for the firewall pair, the collapsed
core, the uplinks, the gateways, and where routing happens.

## 1. Scope and assumptions

This design models one example site: a single office of about 200 staff on
three floors, with two wiring closets and one main equipment room, occupied
by one organization. These sizes are this design's assumptions, not a
statement about offices in general. Every address, VLAN ID, and count below
is an example.

This design covers one site. It does not cover the multi-site WAN
([Networking Architecture: Hub-and-spoke WAN](NETWORKING_ARCHITECTURE_REFERENCE.md#_23-hub-and-spoke-wan-and-its-sd-wan-evolution)),
the data-center fabric
([Spine-leaf](NETWORKING_ARCHITECTURE_REFERENCE.md#_21-spine-leaf-clos-folded-clos-data-center-fabric)),
or cloud networking
([Cloud landing-zone](NETWORKING_ARCHITECTURE_REFERENCE.md#_24-cloud-landing-zone-hub-spoke-vnetvpc-topology)).

## 2. The design on one page

```
            ISP A circuit                    ISP B circuit
                  |                                |
        +---------+--------------------------------+---------+
        |        Firewall pair (HA, active / passive)        |
        +---------+--------------------------------+---------+
                  |                                |
           +------+------+                  +------+------+
           |  core sw1   |==================|  core sw2   |
           +------+------+                  +------+------+
                  |                                |
     +------------+-------+--------------------+   |
     |                    |                    |   |
     |   +----------------|---+----------------|---+
     |   |                |   |                |   |
  +--+---+---+         +--+---+---+         +--+---+---+
  | Access 1 |         | Access 2 |         | Access 3 |
  +----------+         +----------+         +----------+
```

A vertical line that crosses a horizontal one without a `+` does not connect
to it. Access 1 and Access 2 stand for the two wiring closets and Access 3
for the main equipment room. Each is an access switch or stack; this design
does not size ports. Each block serves the user, phone, printer, and
access-point ports nearest to it (the access points draw power over
Ethernet), and the equipment-room block also serves the servers.

This design uses a wireless controller, attached to the core pair with its
ports spread across both switches, so one switch failing does not isolate it
(section 2.6, Wireless).

Device management sits on its own filtered VLAN, as in section 2.6. The
Networking Architecture page's anti-patterns list says management should
always be out-of-band
([Anti-patterns](NETWORKING_ARCHITECTURE_REFERENCE.md#_7-anti-patterns-amp-pitfalls));
this small-site example does not go that far, and
[Out-of-Band Management Network](NETWORK_SECURITY_ARCHITECTURE.md#out-of-band-management-network)
describes the separate network.

Each row below is explained and sourced in section 2.6.

| Component | Role | What makes it redundant | In the library |
|---|---|---|---|
| Two provider circuits | the site's two internet links | two circuits from two providers; surviving the loss of one is configured on the firewall | [2.6, Internet edge](NETWORKING_ARCHITECTURE_REFERENCE.md#_26-small-and-medium-office-design) |
| Firewall pair | the single policy and NAT boundary to the internet | run as one high-availability group, active / passive | [2.6, Internet edge](NETWORKING_ARCHITECTURE_REFERENCE.md#_26-small-and-medium-office-design) |
| Collapsed-core pair | the Layer 3 aggregation point and the one routing point | two switches paired so that the access switches see one switch | [2.6, Collapsed core](NETWORKING_ARCHITECTURE_REFERENCE.md#_26-small-and-medium-office-design) |
| Access switches | where endpoints, phones, printers, and access points attach | each switch's two uplinks, one to each core switch, bundled as one channel | [2.6, Access and uplinks](NETWORKING_ARCHITECTURE_REFERENCE.md#_26-small-and-medium-office-design) |
| Default gateways | the first hop for every VLAN | the pair itself when it is a stack; a first-hop gateway feature when it is a multi-chassis LAG pair | [2.6, First-hop redundancy](NETWORKING_ARCHITECTURE_REFERENCE.md#_26-small-and-medium-office-design) |

## 3. VLAN and addressing plan

Each role gets its own VLAN and subnet, routed and filtered at the collapsed
core (section 2.6). The VLAN IDs follow this library's example scheme in
[Network Security Architecture: VLAN Design for Enterprise](NETWORK_SECURITY_ARCHITECTURE.md#vlan-design-for-enterprise);
the wireless-infrastructure VLAN uses an ID that scheme leaves free. All
subnets are examples from one site block, 10.10.0.0/16, in the private
address space RFC 1918 lists (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).

This design assumes two devices per staff member, a wired workstation and a
wireless device, both on the Users VLAN: 2 x 200 = 400 addresses. A /23 has
510 usable addresses, so more than 100 stay spare after the gateway's own
addresses. It assumes one desk phone per staff member on the VoIP VLAN: 200
addresses. A /24 has 254 usable addresses, so about 50 stay spare.

Wireless devices reach their VLAN through the controller. Each access point
sits on an access port in the Wireless infrastructure VLAN and tunnels client
traffic to the controller, which places staff devices on the Users VLAN and
visitors' devices on the Guest VLAN. The Guest VLAN is wireless only: no
access port is assigned to it.
[Wireless LAN Architecture](NETWORKING_FUNDAMENTALS.md#wireless-lan-architecture-controllers-capwap-and-ap-modes)
describes the tunnel protocol Cisco uses, CAPWAP.

Hosts on the Users, Printers, VoIP, and Guest VLANs get addresses by DHCP.
Each gateway sits on the core pair and the DHCP server sits on the Servers
VLAN, so a relay agent on the gateway forwards DHCP between them. RFC 2131
(section 1.5) defines a relay agent as "an Internet host or router that
passes DHCP messages between DHCP clients and DHCP servers."

| Role | VLAN | Example subnet | Default gateway | Addressing |
|---|---|---|---|---|
| Management | 10 | 10.10.10.0/24 (254 usable) | 10.10.10.1 | Static |
| Servers | 20 | 10.10.20.0/24 (254 usable) | 10.10.20.1 | Static |
| Users | 30 | 10.10.30.0/23 (510 usable) | 10.10.30.1 | DHCP |
| Printers | 40 | 10.10.40.0/24 (254 usable) | 10.10.40.1 | DHCP reservations |
| VoIP | 50 | 10.10.50.0/24 (254 usable) | 10.10.50.1 | DHCP |
| Wireless infrastructure | 55 | 10.10.55.0/24 (254 usable) | 10.10.55.1 | Static |
| Guest | 60 | 10.10.60.0/24 (254 usable) | 10.10.60.1 | DHCP |

Every gateway is an address on the core pair. The subnets do not overlap.
The plan leaves out the subnet that links the core pair to the firewall pair.

The core pair filters between the VLANs, and the firewall pair controls what
reaches the internet (section 2.6). The table below gives each role's main
rule: the starting point for a rule set, not the whole of one. One exception
applies to every row: a VLAN that uses DHCP also reaches the DHCP server.

| Role | Main rule |
|---|---|
| Management | Reached only from administration hosts with fixed addresses. The switches reach the 802.1X authentication server on the Servers VLAN. |
| Servers | Offers named services to the Users VLAN and does not start conversations with it. |
| Users | Reaches the internet, named services on the Servers VLAN, and the Printers VLAN. |
| Printers | Reached from the Users and Servers VLANs; starts no conversations of its own. |
| VoIP | Reaches only the telephony service: a call server on the Servers VLAN, or a hosted service through the firewall pair. |
| Wireless infrastructure | Holds the access points and the controller's interface to them. Reached otherwise only from the administration hosts. |
| Guest | Reaches the internet only. |

## 4. Access-layer protections

Seven of these protections are set on the access switches, on ports or on
VLANs; root guard is set on the core pair. Six of the eight rows cite Cisco
documentation and use Cisco's feature names; this page does not survey other
vendors' names for the same mechanisms. The third column states only what
the row's cited source states. "MAC flooding" and "rogue DHCP server" in the
library column are this library's terms, not the cited sources'.

These are controls on wired ports. A wireless client (every Guest device,
and the wireless half of the Users VLAN) joins the network at the
controller's ports on the core pair, so its traffic reaches an access switch
only inside the access point's tunnel or through an uplink, and none
of these checks apply to it. Protecting wireless clients, and protecting
wired hosts from them, is the job of the controller and of the core ports
that face it; this page does not cover that.

The address plan here is IPv4 only, to keep the example short; the library's
own position is that new builds plan IPv6 too
([Networking Architecture: IPv6](NETWORKING_ARCHITECTURE_REFERENCE.md#_38-ipv6)).
The RA-guard row is included because RFC 7123 (section 2) notes that most
popular operating systems ship with IPv6 enabled by default, so much of an
IPv4-only network's infrastructure is likely IPv6-enabled.

| Protection | Where this design sets it | What its source says it does | In the library | Source |
|---|---|---|---|---|
| 802.1X | on access ports whose endpoints can authenticate | limits use of a LAN port to authenticated and authorized devices communicating securely | [802.1X Implementation](NETWORK_SECURITY_ARCHITECTURE.md#_8021x-implementation), with configuration | IEEE, 802.1X-2020 |
| Port security | on access ports that do not run 802.1X, other than the server ports | a secure port does not forward frames whose source address is outside its defined set; the default is one address and a violation shuts the port down. Cisco recommends against enabling it on an 802.1X port, and says to allow two addresses where the port also has a voice VLAN | the MAC-flooding mitigation in [MAC Addresses](NETWORKING_FUNDAMENTALS.md#mac-addresses), not a standalone section | Cisco, Catalyst 9300 Port Security |
| DHCP snooping | on the VLANs with wired hosts that use DHCP (Users, Printers, VoIP), trusting only the uplink ports, where the relayed replies arrive | validates DHCP messages from untrusted sources and filters invalid ones; DHCP servers must be reached through trusted interfaces | [7.6 DHCP Attacks and Snooping](NETWORK_PROTOCOLS_REFERENCE.md#_76-dhcp-attacks-and-snooping), with configuration and the "rogue DHCP server" framing | Cisco, FHS and SISF DHCP Snooping |
| Dynamic ARP Inspection | on the same three VLANs, with the uplink ports trusted, using the DHCP-snooping bindings | checks ARP packets against known IP-to-MAC bindings, then drops and logs the ones that do not match; for hosts with static addresses it can check against ARP ACLs instead | [7.5 ARP Spoofing and Dynamic ARP Inspection](NETWORK_PROTOCOLS_REFERENCE.md#_75-arp-spoofing-and-dynamic-arp-inspection), with configuration | Cisco, FHS and SISF Dynamic ARP Inspection |
| BPDU guard | on PortFast access ports | a BPDU on a PortFast port signals an invalid configuration, such as an unauthorized device, and the port goes error-disabled | [7.3 Spanning Tree Security](NETWORK_PROTOCOLS_REFERENCE.md#_73-spanning-tree-security), with configuration | Cisco, Catalyst 9300 Optional Spanning-Tree Features |
| Root guard | on the core pair's ports facing the access switches; the core pair is configured as the spanning-tree root | blocks the port (root-inconsistent state) when the switch behind it would otherwise become the root or sit on the path to it | [7.3 Spanning Tree Security](NETWORK_PROTOCOLS_REFERENCE.md#_73-spanning-tree-security), with configuration | Cisco, Catalyst 9300 Optional Spanning-Tree Features |
| Storm control | on access ports | stops a storm of broadcast, multicast, or unicast frames on one port from disrupting the rest of the LAN | commands only, in [VLAN Design for Enterprise](NETWORK_SECURITY_ARCHITECTURE.md#vlan-design-for-enterprise) | Cisco, Catalyst 9300 Port-Based Traffic Control |
| IPv6 RA guard | on access ports | a Layer 2 device identifies invalid Router Advertisements and blocks them | [1.6 IPv6 Security](NETWORK_PROTOCOLS_REFERENCE.md#_16-ipv6-security), with configuration | IETF, RFC 6105 |

## Sources

Each source was read on 2026-12-26.

- IETF, [RFC 1918, Address Allocation for Private Internets](https://www.rfc-editor.org/rfc/rfc1918), section 3.
- IETF, [RFC 2131, Dynamic Host Configuration Protocol](https://www.rfc-editor.org/rfc/rfc2131), section 1.5.
- IETF, [RFC 6105, IPv6 Router Advertisement Guard](https://www.rfc-editor.org/rfc/rfc6105), section 1. [RFC 7113](https://www.rfc-editor.org/rfc/rfc7113) updates it; its abstract, the only part read, says some RA-Guard implementations can be evaded with IPv6 extension headers.
- IETF, [RFC 7123, Security Implications of IPv6 on IPv4 Networks](https://www.rfc-editor.org/rfc/rfc7123), section 2.
- IEEE, [802.1X-2020, Port-Based Network Access Control](https://standards.ieee.org/ieee/802.1X/7345/): the standard's listing page; the full text was not read.
- Cisco, [Port Security](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/sec/b_1712_sec_9300_cg/port_security.html), Security Configuration Guide, IOS XE 17.12.x, Catalyst 9300 (updated July 28, 2023).
- Cisco, [DHCP Snooping](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/sec-crypto/fhs-sisf/fhs-and-sisf-configuration-guide/dhcp-snooping.html), FHS and SISF Configuration Guide; its feature history lists the C9350 (from IOS XE 17.18.1), C9610 (from 17.18.2), and C9550 (from 26.2.1ea) Series Smart Switches (updated September 28, 2026).
- Cisco, [Dynamic ARP Inspection](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/sec-crypto/fhs-sisf/fhs-and-sisf-configuration-guide/dynamic-arp-inspection.html), FHS and SISF Configuration Guide; its feature history lists the C9350 (from IOS XE 17.18.1) and C9550 (from 26.2.1) Series Smart Switches (updated September 28, 2026).
- Cisco, [Configuring Optional Spanning-Tree Features](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/lyr2/b_1712_lyr2_9300_cg/configuring_optional_spanning_tree_features.html), Layer 2 Configuration Guide, IOS XE 17.12.x, Catalyst 9300 (updated July 28, 2023).
- Cisco, [Port-Based Traffic Control](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/sec/b_1712_sec_9300_cg/configuring_port_based_traffic_control.html), Security Configuration Guide, IOS XE 17.12.x, Catalyst 9300 (updated July 28, 2023).

The topology, the firewall pair, the collapsed core, the uplinks, and the
gateways are sourced in section 2.6 and are not re-cited here.

*This page is a worked example, not a real network: no real organization,
building, or address. Check any vendor behavior against the vendor's current
documentation before relying on it.*

<!-- related:start (written by scripts/build_crosslinks.py; do not edit) -->

## Related pages

- Domain: [Network security](/hubs/network-security.md)
- [Networking Architecture Reference](/NETWORKING_ARCHITECTURE_REFERENCE.md)
- [Network Security Architecture](/NETWORK_SECURITY_ARCHITECTURE.md)
- [Networking Fundamentals](/NETWORKING_FUNDAMENTALS.md)
- [Network Protocols Reference](/NETWORK_PROTOCOLS_REFERENCE.md)

<!-- related:end -->
