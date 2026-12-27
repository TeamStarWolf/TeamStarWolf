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

About 16 min (3,792 words at 230 words a minute)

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
the wireless-infrastructure and Wireless staff VLANs (55 and 35) use IDs that
scheme leaves free; the Wireless staff VLAN is a role beyond the seven section
2.6 lists, for the reason section 5 gives. All
subnets are examples from one site block, 10.10.0.0/16, in the private
address space RFC 1918 lists (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).

This design assumes two devices per staff member, a wired workstation on the
Users VLAN and a wireless device on the Wireless staff VLAN: 200 addresses on
each. It assumes one desk phone per staff member on the VoIP VLAN: 200
addresses. Each of these VLANs is a /24 with 254 usable addresses, so about 50
stay spare after the gateway's own address.

Wireless devices reach their VLAN through the controller. Each access point
sits on an access port in the Wireless infrastructure VLAN and tunnels client
traffic to the controller, which places staff devices on the Wireless staff
VLAN and visitors' devices on the Guest VLAN. The Guest and Wireless staff
VLANs are wireless only: no access port is assigned to either.
[Wireless LAN Architecture](NETWORKING_FUNDAMENTALS.md#wireless-lan-architecture-controllers-capwap-and-ap-modes)
describes the tunnel protocol Cisco uses, CAPWAP.

Hosts on the Users, Wireless staff, Printers, VoIP, and Guest VLANs get
addresses by DHCP.
Each gateway sits on the core pair and the DHCP server sits on the Servers
VLAN, so a relay agent on the gateway forwards DHCP between them. RFC 2131
(section 1.5) defines a relay agent as "an Internet host or router that
passes DHCP messages between DHCP clients and DHCP servers."

| Role | VLAN | Example subnet | Default gateway | Addressing |
|---|---|---|---|---|
| Management | 10 | 10.10.10.0/24 (254 usable) | 10.10.10.1 | Static |
| Servers | 20 | 10.10.20.0/24 (254 usable) | 10.10.20.1 | Static |
| Users | 30 | 10.10.30.0/24 (254 usable) | 10.10.30.1 | DHCP |
| Wireless staff | 35 | 10.10.31.0/24 (254 usable) | 10.10.31.1 | DHCP |
| Printers | 40 | 10.10.40.0/24 (254 usable) | 10.10.40.1 | DHCP reservations |
| VoIP | 50 | 10.10.50.0/24 (254 usable) | 10.10.50.1 | DHCP |
| Wireless infrastructure | 55 | 10.10.55.0/24 (254 usable) | 10.10.55.1 | Static |
| Guest | 60 | 10.10.60.0/24 (254 usable) | 10.10.60.1 | DHCP |

Every gateway is an address on the core pair. A transit subnet, 10.10.0.0/29,
links the core pair to the firewall pair: the core pair's default route points
at the firewall pair's address on it, and the firewall pair routes the
10.10.0.0/16 site block back to the core pair. The /29 size is this example's
choice. These subnets, the transit subnet, and the remote-access pool in
section 7 do not overlap.

The core pair filters between the VLANs, and the firewall pair controls what
reaches the internet (section 2.6). The table below gives each role's main
rule: the starting point for a rule set, not the whole of one. Section 7 says
where each rule is enforced, and how far a filter that keeps no connection
state can enforce a rule about who may start a conversation. Two exceptions
apply to every row: a VLAN that uses DHCP also reaches the DHCP server on the
Servers VLAN, and a VLAN whose hosts look up names reaches a DNS resolver
(section 7 says which resolver each VLAN uses).

| Role | Main rule |
|---|---|
| Management | Reached only from administration hosts with fixed addresses. From their management addresses on this VLAN, the access switches, the wireless controller, and the firewall pair reach the authentication server on the Servers VLAN (for 802.1X, device logins, and remote-user checks), and every managed device reaches the time source and the log collector there. |
| Servers | Offers named services to the staff VLANs (Users and Wireless staff) and does not start conversations with them. |
| Users | Reaches the internet, named services on the Servers VLAN, and the Printers VLAN; does not reach the Wireless staff VLAN. |
| Wireless staff | The same reach as the Users VLAN; the two VLANs do not reach each other. |
| Printers | Reached from the staff VLANs and the Servers VLAN; starts no conversations of its own. |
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

These are controls on wired ports. A wireless client (every Guest and
Wireless staff device) joins the network at the
controller's ports on the core pair, so its traffic reaches an access switch
only inside the access point's tunnel or through an uplink, and none
of these checks apply to it. Protecting wireless clients, and protecting
wired hosts from them, is the job of the controller and of the core ports
that face it; section 5 covers that.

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

## 5. Wireless and guest access

Sections 2 to 4 place the wireless parts. Access points sit on access ports in
the Wireless infrastructure VLAN and tunnel client traffic to a controller on
the core pair. The controller puts staff devices on the Wireless staff VLAN and
visitors on a wireless-only Guest VLAN. This section says how those clients
authenticate, how guests are kept apart, which controls stand in for section
4's wired checks, and how the access points and the controller find each other.
It leaves out radio design, SSID and band planning, and wireless intrusion
detection.

Wireless staff get their own VLAN, apart from the wired workstations on the
Users VLAN. Section 4's checks sit on access-switch ports and never see a
controller-tunnelled wireless client, so wireless staff stay out of the wired
hosts' broadcast domain, and anything between the two crosses the core's filter.
The split was chosen over one shared VLAN because sharing would lean on checks
at the controller-facing core ports, which part 1 did not source and which
differ by product. It is a second departure from the roles in section 2.6, as
the out-of-band management note in section 2 is the first.

Staff devices authenticate before they reach the network. The access point
carries each device's 802.1X exchange to the controller:
[RFC 5416](https://www.rfc-editor.org/rfc/rfc5416) (figures 1 and 4) places the
IEEE 802.1X and EAP function on the controller in both of its CAPWAP modes. The
controller passes the exchange to the authentication server on the Servers VLAN,
which decides; the controller does not decide itself. The staff WLAN runs the
enterprise mode that uses 802.1X with per-user credentials, which the library's
[WPA2-Enterprise](NETWORKING_FUNDAMENTALS.md#wpa2-enterprise-8021x-radius)
section and
[802.1X Implementation](NETWORK_SECURITY_ARCHITECTURE.md#_8021x-implementation)
describe. This design uses certificate-based mutual authentication, EAP-TLS
([RFC 5216](https://www.rfc-editor.org/rfc/rfc5216), updated by
[RFC 9190](https://www.rfc-editor.org/rfc/rfc9190)), so each side proves its
identity with a certificate.

Guests are kept apart two ways. From the internal VLANs: the core's filter on
the Guest gateway refuses the 10.10.0.0/16 site block, apart from section 3's
exceptions, and passes the rest toward the firewall pair; that is a rule by
destination address, which a filter without connection state enforces in full.
From each other: the design drops traffic between guest devices on the guest
WLAN. On a Cisco controller this is peer-to-peer blocking, set to drop; it is
off by default, and it does not apply to multicast traffic.

For a wireless client, the controls that take the place of section 4's wired
checks are the WLAN's own, not the access switch's. After the staff split,
traffic from a wireless client to a wired host is the core's filter, not a
wireless control, so the table below is about one wireless client reaching
another and a client reaching the controller.

| Control | Where this design sets it | What its source says it does | Source |
|---|---|---|---|
| Staff authentication | the staff WLAN on the controller | the IEEE 802.1X and EAP function resides on the access controller | IETF, RFC 5416 |
| Peer-to-peer blocking | the guest WLAN on the controller | traffic between clients can be dropped; it is off by default and does not apply to multicast | Cisco, Catalyst 9800 Peer-to-Peer Client Support |

Of section 4's eight protections, only 802.1X has a wireless counterpart here;
the other seven are wired controls for which this page gives no wireless
equivalent.

The controller reaches the authentication server from its management address on
the Management VLAN, as section 3's Management row records. The access points
carry static addresses on the Wireless infrastructure VLAN, where the
controller's interface to them also sits.
[RFC 5415](https://www.rfc-editor.org/rfc/rfc5415) (section 3.3) says a wireless
termination point need not run controller discovery when it is configured with
its controller, and otherwise sends its request to a broadcast address, a CAPWAP
multicast address, or the controller's address. Because the access points and
that interface share one VLAN, neither route needs DNS, and none is added. How a
new access point is first given its controller is left out.

## 6. The management plane

Section 3's administration hosts with fixed addresses are a few wired
workstations kept for administration and one jump host, all with static
addresses on the Management VLAN. An administrator works at one of those
workstations and signs in to the jump host; the devices accept a management
session only from the jump host. The library's
[Out-of-Band Management Network](NETWORK_SECURITY_ARCHITECTURE.md#out-of-band-management-network)
section describes a jump (bastion) host and a management ACL that admits only
the management subnet. Requiring a second factor at the jump host is this
design's choice.

Nothing outside the Management VLAN starts a session into it, so section 3's
Management row and Wireless infrastructure row hold as written, and
remote-access users (section 7) do not reach it. Administering the site from
outside, and how software images reach this VLAN, are left out.

Section 4's DHCP snooping and Dynamic ARP Inspection do not run on the
Management VLAN, so ARP there is not checked. What limits that is who can obtain
a port in the VLAN: section 4's 802.1X authenticates a device on a port that
can, and its port security binds a port that cannot to a set number of
addresses.

Administrators reach the devices by SSH and over HTTPS; Telnet and plain HTTP
are turned off. The library's
[SSH Security](NETWORK_PROTOCOLS_REFERENCE.md#_62-ssh-security) section covers
SSH, and its [SNMP](NETWORK_PROTOCOLS_REFERENCE.md#_61-snmp) section covers the
monitoring protocol, of which this design keeps only the authenticated version
3.

Device logins are authenticated centrally.
[RFC 2865](https://www.rfc-editor.org/rfc/rfc2865) defines RADIUS as a protocol
that carries authentication and authorization between a network access server
and an authentication server; the library's
[Network Access Control](NETWORK_SECURITY_ARCHITECTURE.md#network-access-control-nac)
section uses the same kind of server. A local account stays as a fallback. The
devices take their time over NTP, which
[RFC 5905](https://www.rfc-editor.org/rfc/rfc5905) describes as synchronizing
computer clocks, and send their logs over syslog, which
[RFC 5424](https://www.rfc-editor.org/rfc/rfc5424) describes as conveying
event-notification messages. Where the time source and the log collector sit is
this design's choice; both are services on the Servers VLAN.

| Function | This design uses | Turned off |
|---|---|---|
| Device command line | SSH | Telnet |
| Device web access | HTTPS | plain HTTP |
| Monitoring | SNMP version 3 | SNMP versions 1 and 2c |
| Login | central RADIUS, with a local fallback | shared or unauthenticated local login |

This section leaves out configuration-as-code and change control.

## 7. Internet edge and remote access

The firewall pair is the one policy and NAT boundary between the site and the
internet (section 2.6). The table below is the part of the rule set the firewall
pair enforces: what each VLAN may send to the internet and what may come in.
Traffic between VLANs does not cross it; the core pair filters that, and section
3's rule table governs it.

Routing and filtering between the VLANs stay on the core pair (sections 2 and
3). Its filters are packet filters that keep no connection state: this design's
choice. A packet filter can name which subnets and ports may exchange packets in
each direction, but cannot tell which side opened a conversation, so the Servers
and Printers rows' rule about not starting conversations holds only that far
between VLANs. The firewall pair does track state:
[NIST](https://csrc.nist.gov/glossary/term/stateful_inspection) defines stateful
inspection as "packet filtering that also tracks the state of connections and
blocks packets that deviate from the expected state" (NIST SP 800-41 Rev. 1). It
enforces direction for what crosses it: the internet and the remote-access pool.

Each internal VLAN resolves names through an internal resolver on the Servers
VLAN, which forwards queries upstream; this design places that resolver there. A
port rule on the firewall lets only that resolver send DNS out, on port 53 and
over DNS over TLS, which [RFC 7858](https://www.rfc-editor.org/rfc/rfc7858)
(section 3.1) assigns to port 853. DNS over HTTPS
([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484)) travels inside HTTPS, so a
port rule does not stop it; the library's
[ADR-6](NETWORKING_ARCHITECTURE_REFERENCE.md#adr-6-dns-resolution-centralized-protective-dns-vs-permissivesplit)
treats blocking or redirecting it as a separate control. Guests do not use the
internal resolver: a guest device uses a resolver outside the site, handed out
by DHCP and reached through the firewall pair like other internet traffic.

Remote users reach the site over a VPN that ends on the firewall pair. The
tunnel uses IKEv2 ([RFC 7296](https://www.rfc-editor.org/rfc/rfc7296)); a second
factor for the user is this design's choice. The example pool 10.10.90.0/24 is
an address range for remote users; it lives on the firewall pair, and the core
pair routes it back over the transit link. The firewall gives a remote user
named services on the Servers VLAN and the internet, and not the Printers or
Management VLANs. To check a remote user, the firewall pair reaches the
authentication server, as section 3's Management row records. Whether the whole
of a user's traffic or only the site block enters the tunnel is a design choice,
which the library's
[VPN Architecture](NETWORK_SECURITY_ARCHITECTURE.md#vpn-architecture) section and
[ADR-5](NETWORKING_ARCHITECTURE_REFERENCE.md#adr-5-remotebranch-access-vpn-vs-ztnasase)
describe.

Inbound, the design publishes no service to the internet; the only sessions that
start from outside are the remote-access tunnels, which end on the firewall pair
itself. Published services and a demilitarized zone for them are left out.

| VLAN | May send to the internet | May receive from the internet |
|---|---|---|
| Management | nothing | nothing |
| Servers | the internal resolver's upstream DNS, on port 53 and 853 | nothing |
| Users | internet access the policy allows | nothing |
| Wireless staff | the same as the Users VLAN | nothing |
| Printers | nothing | nothing |
| VoIP | a hosted telephony service, if one is used | nothing |
| Wireless infrastructure | nothing | nothing |
| Guest | general internet traffic | nothing |
| Remote-access pool | the internet, if the tunnel carries it | the inbound VPN tunnel, which ends on the firewall pair |

An implicit rule denies and logs everything not listed, as the library's
[Perimeter Firewall Rules](NETWORK_SECURITY_ARCHITECTURE.md#perimeter-firewall-rules-example-policy)
example ends (see also
[Firewall Architecture and Policy](NETWORK_SECURITY_ARCHITECTURE.md#firewall-architecture-and-policy)).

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
- Cisco, [Peer-to-Peer Client Support](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/17-12/config-guide/b_wl_17_12_cg/peer-to-peer-client-support.html), Catalyst 9800 Series Wireless Controller Software Configuration Guide, IOS XE Dublin 17.12.x (updated September 30, 2026).
- IETF, [RFC 5415, CAPWAP Protocol Specification](https://www.rfc-editor.org/rfc/rfc5415), section 3.3.
- IETF, [RFC 5416, CAPWAP Protocol Binding for IEEE 802.11](https://www.rfc-editor.org/rfc/rfc5416), figures 1 and 4.
- IETF, [RFC 5216, The EAP-TLS Authentication Protocol](https://www.rfc-editor.org/rfc/rfc5216), updated by [RFC 9190, EAP-TLS 1.3](https://www.rfc-editor.org/rfc/rfc9190).
- IETF, [RFC 2865, Remote Authentication Dial In User Service (RADIUS)](https://www.rfc-editor.org/rfc/rfc2865), abstract.
- IETF, [RFC 5905, Network Time Protocol Version 4](https://www.rfc-editor.org/rfc/rfc5905), abstract.
- IETF, [RFC 5424, The Syslog Protocol](https://www.rfc-editor.org/rfc/rfc5424), abstract.
- IETF, [RFC 7858, Specification for DNS over Transport Layer Security (TLS)](https://www.rfc-editor.org/rfc/rfc7858), section 3.1.
- IETF, [RFC 8484, DNS Queries over HTTPS (DoH)](https://www.rfc-editor.org/rfc/rfc8484), abstract.
- IETF, [RFC 7296, Internet Key Exchange Protocol Version 2 (IKEv2)](https://www.rfc-editor.org/rfc/rfc7296), title.
- NIST, [Stateful Inspection](https://csrc.nist.gov/glossary/term/stateful_inspection), Computer Security Resource Center glossary; the definition cites NIST SP 800-41 Rev. 1.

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
