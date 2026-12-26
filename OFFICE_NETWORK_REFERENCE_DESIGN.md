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

About 6 min (1,445 words at 230 words a minute)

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
| Office Network Reference Design (this page) | A worked single-office example: collapsed-core topology, a VLAN and addressing plan, and access-port protections, each linked to where the library explains it. |
| [Networking Fundamentals](/NETWORKING_FUNDAMENTALS.md) | How networking works, from OSI layers to routing and DNS, explained for reasoning about attacks and detections. |
| [Networking Architecture Reference](/NETWORKING_ARCHITECTURE_REFERENCE.md) | Designing networks: topologies, overlays, segmentation, SD-WAN and SASE, and core services. |
| [Network Security Architecture](/NETWORK_SECURITY_ARCHITECTURE.md) | Building a segmented enterprise network: zones, firewall and IPS placement, 802.1X, and VPNs, with configuration examples. |

</details>

<!-- meta:end -->

This page assembles pieces this library explains elsewhere and links to
them; it does not re-explain VLANs, 802.1X, firewalls, or VPNs. The topology
follows
[Networking Architecture: Small- and medium-office design](NETWORKING_ARCHITECTURE_REFERENCE.md#_26-small-and-medium-office-design)
(section 2.6), which carries the sources for the firewall pair, the collapsed
core, the uplinks, the gateways, and where routing happens.

## 1. Scope and assumptions

This design models one example site: a single office of about 250 staff on
three floors, with two wiring closets and one main equipment room, under one
tenant. These sizes are this design's assumptions, not a statement about
offices in general. Every address, VLAN ID, and count below is an example.

It is one site. This design does not cover the multi-site WAN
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

A line that crosses a rail without a `+` does not connect to it. Each access
block is an access switch or stack; this design does not size ports. Under
Access 1 attach user, voice, and printer ports; under Access 2, wireless
access points (powered over Ethernet) and guest ports; under Access 3, the
server segment. A wireless controller, where one is used, attaches to the
core pair with its ports spread across both switches, so one switch failing
does not isolate it (section 2.6, Wireless). This design carries device
management in-band on its own VLAN, as section 2.6 does; for a separate
management network instead, see
[Out-of-Band Management Network](NETWORK_SECURITY_ARCHITECTURE.md#out-of-band-management-network).

Every row below is explained, and sourced, in section 2.6; this page links it
as the home and claims no more than it states.

| Component | Role | What makes it redundant | In the library |
|---|---|---|---|
| Two provider circuits | the site's two internet links | two circuits from two providers; surviving the loss of one is configured on the firewall | [2.6, Internet edge](NETWORKING_ARCHITECTURE_REFERENCE.md#_26-small-and-medium-office-design) |
| Firewall pair | the single policy and NAT boundary to the internet | run as one high-availability group, active / passive | [2.6, Internet edge](NETWORKING_ARCHITECTURE_REFERENCE.md#_26-small-and-medium-office-design) |
| Collapsed-core pair | the Layer 3 aggregation point and the one routing point | two switches paired to act as one logical switch | [2.6, Collapsed core](NETWORKING_ARCHITECTURE_REFERENCE.md#_26-small-and-medium-office-design) |
| Access switches | where endpoints, phones, printers, and APs attach | each dual-homes, one uplink to each core, bundled as one channel | [2.6, Access and uplinks](NETWORKING_ARCHITECTURE_REFERENCE.md#_26-small-and-medium-office-design) |
| Default gateways | the first hop for every VLAN | the gateway survives the loss of one core switch | [2.6, First-hop redundancy](NETWORKING_ARCHITECTURE_REFERENCE.md#_26-small-and-medium-office-design) |

## 3. VLAN and addressing plan

Each role gets its own VLAN and subnet, routed and filtered at the collapsed
core (section 2.6). The VLAN IDs follow this library's example scheme in
[Network Security Architecture: VLAN Design for Enterprise](NETWORK_SECURITY_ARCHITECTURE.md#vlan-design-for-enterprise);
the wireless-infrastructure VLAN uses an ID that scheme leaves free. All
subnets are examples from one site block, 10.10.0.0/16, in the private space
RFC 1918 reserves (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).

This design assumes two devices per staff member, a wired workstation and a
wireless device, both on the Users VLAN: 2 x 250 = 500 addresses, which a /23
(510 usable) holds. It assumes one desk phone per staff member on the Voice
VLAN: 250 addresses, which a /24 (254 usable) holds. Hosts on the user,
voice, printer, and guest VLANs get addresses by DHCP; because each gateway
sits on the core pair and the DHCP server sits on the Servers VLAN, a relay
agent on the gateway forwards DHCP between them. RFC 2131 defines a relay
agent as a host or router that passes DHCP messages between clients and
servers.

| Role | VLAN | Example subnet | Default gateway | How hosts get addresses | Traffic policy (direction stated) |
|---|---|---|---|---|---|
| Management | 10 | 10.10.10.0/24 (254 usable) | 10.10.10.1 on the core pair | Static | The core permits management inbound only from named admin hosts; it denies every other VLAN inbound |
| Servers | 20 | 10.10.20.0/24 (254 usable) | 10.10.20.1 | Static | The core permits the Users and Printers VLANs inbound to named server addresses; servers do not initiate to user VLANs |
| Users | 30 | 10.10.30.0/23 (510 usable) | 10.10.30.1 | DHCP, relayed to a server on the Servers VLAN | The core permits users outbound to the internet and inbound to named server addresses; staff wireless devices join this VLAN |
| Printers | 40 | 10.10.40.0/24 (254 usable) | 10.10.40.1 | DHCP reservations | The core permits the Users and Servers VLANs inbound; printers do not initiate to other VLANs |
| VoIP | 50 | 10.10.50.0/24 (254 usable) | 10.10.50.1 | DHCP | The core permits phones to reach the telephony service; it denies the User and Server VLANs |
| Wireless infrastructure | 55 | 10.10.55.0/24 (254 usable) | 10.10.55.1 | Static | The core permits the access points outbound to the controller and the Management VLAN; it denies every user VLAN |
| Guest | 60 | 10.10.60.0/24 (254 usable) | 10.10.60.1 | DHCP | The core permits guests outbound to the internet; it denies every internal VLAN |

The subnets do not overlap and their usable counts are checked in the pull
request.

## 4. Access-layer protections

Each access port carries one or more of these protections. Six of the eight
rows cite Cisco documentation and use Cisco's feature names; this page does
not survey other vendors' names for the same mechanisms. Each row states only
what its cited source states; where a cell reads "MAC flooding" or "rogue
DHCP server", that framing is this library's, carried through the library
link, not the vendor's word. The address plan here is IPv4 only, a design
choice ([Networking Architecture: IPv6](NETWORKING_ARCHITECTURE_REFERENCE.md#_38-ipv6));
the RA-guard row is kept because RFC 7123 notes that most operating systems
enable IPv6 by default, so an IPv4-only network is likely IPv6-enabled.

| Protection | Where this design sets it | What its source says it does | In the library | Source |
|---|---|---|---|---|
| 802.1X | on access ports facing endpoints | restricts a LAN port to secure communication between authenticated and authorized devices | [802.1X Implementation](NETWORK_SECURITY_ARCHITECTURE.md#_8021x-implementation), with configuration | IEEE, 802.1X-2020 |
| Port security | on access ports | a secure port does not forward frames whose source address is outside its defined set (default one address; violation shuts the port down) | the MAC-flooding mitigation in [MAC Addresses](NETWORKING_FUNDAMENTALS.md#mac-addresses), not a standalone section | Cisco, Catalyst 9300 Port Security |
| DHCP snooping | on access VLANs, trusting only uplink ports | validates DHCP messages from untrusted sources and filters invalid ones; every DHCP server must sit on a trusted interface | [7.6 DHCP Attacks and Snooping](NETWORK_PROTOCOLS_REFERENCE.md#_76-dhcp-attacks-and-snooping), with configuration and the "rogue DHCP server" framing | Cisco, FHS and SISF DHCP Snooping |
| Dynamic ARP Inspection | on access VLANs, using the DHCP-snooping bindings | intercepts, logs, and discards ARP packets with invalid IP-to-MAC bindings | [7.5 ARP Spoofing and Dynamic ARP Inspection](NETWORK_PROTOCOLS_REFERENCE.md#_75-arp-spoofing-and-dynamic-arp-inspection), with configuration | Cisco, FHS and SISF Dynamic ARP Inspection |
| BPDU guard | on PortFast access ports | a BPDU on a PortFast port signals an invalid configuration, such as an unauthorized device, and the port goes error-disabled | [7.3 Spanning Tree Security](NETWORK_PROTOCOLS_REFERENCE.md#_73-spanning-tree-security) | Cisco, Catalyst 9300 Optional Spanning-Tree Features |
| Root guard | on the core pair's ports facing the access switches | places the interface in the root-inconsistent (blocked) state so a switch cannot become the STP root | [7.3 Spanning Tree Security](NETWORK_PROTOCOLS_REFERENCE.md#_73-spanning-tree-security) | Cisco, Catalyst 9300 Optional Spanning-Tree Features |
| Storm control | on access ports | prevents a LAN from being disrupted by a broadcast, multicast, or unicast storm | commands only, in [VLAN Design for Enterprise](NETWORK_SECURITY_ARCHITECTURE.md#vlan-design-for-enterprise) | Cisco, Catalyst 9400 Port-Based Traffic Control |
| IPv6 RA guard | on access ports | an L2 device identifies invalid Router Advertisements and blocks them | [1.6 IPv6 Security](NETWORK_PROTOCOLS_REFERENCE.md#_16-ipv6-security), with configuration | IETF, RFC 6105 |

## Sources

Each source was read today, 2026-12-26, by a plain request (direct fetch).

- IANA/IETF, RFC 1918, Address Allocation for Private Internets, https://www.rfc-editor.org/rfc/rfc1918 (plain request).
- IETF, RFC 2131, Dynamic Host Configuration Protocol, https://www.rfc-editor.org/rfc/rfc2131 (plain request).
- IETF, RFC 6105, IPv6 Router Advertisement Guard, https://www.rfc-editor.org/rfc/rfc6105 (plain request).
- IETF, RFC 7123, Security Implications of IPv6 on IPv4 Networks, https://www.rfc-editor.org/rfc/rfc7123 (plain request).
- IEEE, 802.1X-2020, Port-Based Network Access Control, https://standards.ieee.org/ieee/802.1X/7345/ (plain request).
- Cisco, Catalyst 9300 Security Configuration Guide, IOS XE 17.12.x, Port Security, https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/sec/b_1712_sec_9300_cg/port_security.html (plain request).
- Cisco, FHS and SISF Configuration Guide, DHCP Snooping, https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/sec-crypto/fhs-sisf/fhs-and-sisf-configuration-guide/dhcp-snooping.html (plain request).
- Cisco, FHS and SISF Configuration Guide, Dynamic ARP Inspection, https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/sec-crypto/fhs-sisf/fhs-and-sisf-configuration-guide/dynamic-arp-inspection.html (plain request).
- Cisco, Catalyst 9300 Layer 2 Configuration Guide, IOS XE 17.12.x (July 28, 2023), Configuring Optional Spanning-Tree Features, https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/lyr2/b_1712_lyr2_9300_cg/configuring_optional_spanning_tree_features.html (plain request).
- Cisco, Catalyst 9400 Security Configuration Guide, IOS XE 17.15.x, Port-Based Traffic Control, https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9400/software/release/17-15/configuration_guide/sec/b_1715_sec_9400_cg/configuring_port_based_traffic_control.html (plain request).

The topology, the firewall pair, the collapsed core, the uplinks, and the
gateways are sourced in section 2.6 and are not re-cited here.

*This page is a worked example, not a real network: no real organisation,
building, equipment, or address. Cisco, Catalyst, Aruba, and other names are
the trademarks of their owners; naming a feature is not an endorsement.
Verify any vendor behaviour against the vendor's current documentation before
relying on it.*

<!-- related:start (written by scripts/build_crosslinks.py; do not edit) -->

## Related pages

- Domain: [Network security](/hubs/network-security.md)
- [Networking Architecture Reference](/NETWORKING_ARCHITECTURE_REFERENCE.md)
- [Network Security Architecture](/NETWORK_SECURITY_ARCHITECTURE.md)
- [Structured Cabling and Physical Layer Reference](/STRUCTURED_CABLING_AND_PHYSICAL_LAYER_REFERENCE.md)

<!-- related:end -->
