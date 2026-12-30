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

About 27 min (6,244 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are designing or reviewing one office network end to end, you want a worked VLAN and addressing plan to adapt, or you need a site's access-layer protections, wireless and guest access, management plane, or internet edge, with the library section behind each, or you want its monitoring points, a failure walk, and a build and review checklist

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[The design on one page](#_2-the-design-on-one-page) for the topology, [Access-layer protections](#_4-access-layer-protections) for the port controls, [Build and review checklist](#_10-build-and-review-checklist) for the build order and the checks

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
| Office Network Reference Design (this page) | A worked single-office example: collapsed-core topology, a VLAN and addressing plan, access-layer protections, wireless and guest access, the management plane, and the internet edge, each linked to where the library explains it; then monitoring points, a failure walk, and a build and review checklist. |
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
[Network Security Architecture: VLAN Design for Enterprise](NETWORK_SECURITY_ARCHITECTURE.md#vlan-design-for-enterprise).
The Wireless infrastructure and Wireless staff VLANs (55 and 35) use IDs the
scheme leaves free. The Wireless staff VLAN is an eighth role, beyond the seven
that section 2.6 lists; section 5 gives the reason. All subnets are examples
from one site block, 10.10.0.0/16, in the private address space
[RFC 1918](https://www.rfc-editor.org/rfc/rfc1918) lists (10.0.0.0/8,
172.16.0.0/12, 192.168.0.0/16).

This design assumes two devices per staff member, a wired workstation on the
Users VLAN and a wireless device on the Wireless staff VLAN: 200 addresses on
each. It assumes one desk phone per staff member on the VoIP VLAN: 200
addresses. Each of these VLANs is a /24 with 254 usable addresses, so about 50
stay spare after the gateway's own address.

Wireless devices reach their VLAN through the controller. Each access point
sits on an access port in the Wireless infrastructure VLAN and tunnels client
traffic to the controller, which places staff devices on the Wireless staff
VLAN and guest devices on the Guest VLAN. The Guest and Wireless staff VLANs
are wireless only: no access port is assigned to either.
[Wireless LAN Architecture](NETWORKING_FUNDAMENTALS.md#wireless-lan-architecture-controllers-capwap-and-ap-modes)
describes CAPWAP, the tunnel protocol Cisco uses and this design adopts
(section 5).

Hosts on the Users, Wireless staff, Printers, VoIP, and Guest VLANs get
addresses by DHCP.
Each gateway sits on the core pair and the DHCP server sits on the Servers
VLAN, so a relay agent on the gateway forwards DHCP between them.
[RFC 2131](https://www.rfc-editor.org/rfc/rfc2131) (section 1.5) defines a relay
agent as "an Internet host or router that
passes DHCP messages between DHCP clients and DHCP servers."

| Role | VLAN | Example subnet | Default gateway | Addressing |
|---|---|---|---|---|
| Management | 10 | 10.10.10.0/24 (254 usable) | 10.10.10.1 | Static |
| Servers | 20 | 10.10.20.0/24 (254 usable) | 10.10.20.1 | Static |
| Users | 30 | 10.10.30.0/24 (254 usable) | 10.10.30.1 | DHCP |
| Wireless staff | 35 | 10.10.35.0/24 (254 usable) | 10.10.35.1 | DHCP |
| Printers | 40 | 10.10.40.0/24 (254 usable) | 10.10.40.1 | DHCP reservations |
| VoIP | 50 | 10.10.50.0/24 (254 usable) | 10.10.50.1 | DHCP |
| Wireless infrastructure | 55 | 10.10.55.0/24 (254 usable) | 10.10.55.1 | Static |
| Guest | 60 | 10.10.60.0/24 (254 usable) | 10.10.60.1 | DHCP |

Every gateway is an address on the core pair. A transit subnet, 10.10.0.0/29,
links the core pair to the firewall pair; the /29 size is this example's
choice. The core pair's default route points at the firewall pair's address on
that subnet, and the firewall pair routes the eight VLAN subnets back to the
core pair. It routes those subnets, not the whole site block, so a packet for
an address that no subnet uses is not handed back and forth between the two
pairs.

The firewall pair's own management address, on the Management VLAN, belongs to a
management port that forwards no traffic: this design's choice. Its forwarding
interfaces reach the Management subnet through the core pair, like the other
seven.

The VLAN subnets, the transit subnet, and the remote-access pool in section 7
do not overlap.

The core pair filters between the VLANs, and the firewall pair controls what
reaches the internet (section 2.6). The table below gives each role's main
rule: the starting point for a rule set, not the whole of one. Section 7 says
where each rule is enforced, and how far a filter that keeps no connection
state can enforce a rule about who may start a conversation.

Two exceptions apply to every row. A VLAN that uses DHCP also reaches the DHCP
server on the Servers VLAN, and a VLAN whose hosts look up names also reaches a
DNS resolver (section 7 says which one).

| Role | Main rule |
|---|---|
| Management | No other VLAN starts a conversation with it; the administration hosts and the monitoring station (section 6) sit on this VLAN. The managed devices (the access switches, the core pair, the wireless controller, and the firewall pair) have their management addresses here. From those addresses they reach three services on the Servers VLAN: the authentication server, the time source, and the log collector. The authentication server checks 802.1X on wired ports, wireless staff, device logins, and remote users. |
| Servers | Offers named services to the staff VLANs (Users and Wireless staff) and to remote users (section 7), and does not start conversations with them. |
| Users | Reaches the internet, named services on the Servers VLAN, and the Printers VLAN; does not reach the Wireless staff VLAN. |
| Wireless staff | The same reach as the Users VLAN; the two VLANs do not reach each other. |
| Printers | Reached from the staff VLANs and the Servers VLAN; starts no conversations of its own. |
| VoIP | Reaches only the telephony service: a call server on the Servers VLAN, or a hosted service through the firewall pair. |
| Wireless infrastructure | Holds the access points and the controller's interface to them. No other VLAN starts a conversation with it. |
| Guest | Reaches the internet only. |

## 4. Access-layer protections

Seven of these protections are set on the access switches, on ports or on
VLANs; root guard is set on the core pair. Six of the eight rows cite Cisco
documentation and use Cisco's feature names; this page does not survey other
vendors' names for the same mechanisms. The third column states only what
the row's cited source states. "MAC flooding" and "rogue DHCP server" in the
library column are this library's terms, not the cited sources'.

These are controls on wired ports. A wireless client (every Guest and Wireless
staff device) joins the network at the controller's ports on the core pair. Its
traffic reaches an access switch only inside the access point's tunnel or
through an uplink, so none of these checks apply to it. Protecting wired hosts
from wireless clients is the job of the core pair's filter between the VLANs,
and protecting wireless clients from each other is the controller's. Section 5
says what this design does for each, and what it leaves without a control.

The address plan here is IPv4 only, to keep the example short; the library's
own position is that new builds plan IPv6 too
([Networking Architecture: IPv6](NETWORKING_ARCHITECTURE_REFERENCE.md#_38-ipv6)).
The RA-guard row is included because
[RFC 7123](https://www.rfc-editor.org/rfc/rfc7123) (section 2) notes that most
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

Sections 2 to 4 place the wireless pieces. Access points sit on access ports in
the Wireless infrastructure VLAN and tunnel client traffic to a controller on
the core pair. The controller puts staff devices on the Wireless staff VLAN and
guest devices on a wireless-only Guest VLAN. Between the access points and the
controller runs CAPWAP ([RFC 5415](https://www.rfc-editor.org/rfc/rfc5415)),
with its binding for 802.11
([RFC 5416](https://www.rfc-editor.org/rfc/rfc5416)): this design's choice.

This section says how staff devices authenticate, how guests are kept apart,
which controls stand in for section 4's wired checks, and how an access point
reaches the controller. It leaves out how a guest signs in to the guest
wireless LAN (WLAN), how staff devices get their certificates, radio design,
network names (SSIDs) and band planning, and wireless intrusion detection.

Wireless staff devices get their own VLAN, apart from the wired workstations on
the Users VLAN: this design's choice. Section 4's checks sit on wired ports and
never see a wireless client as the host on a port. A wireless client's traffic
reaches an access switch only inside the access point's tunnel or, once the
core pair has routed it, through an uplink.

With its own VLAN, a wireless staff device is never in a wired host's broadcast
domain, and anything between the two crosses the core pair's filter. One shared
VLAN would instead depend on checks at the core ports that face the controller,
which differ by product and which this page does not cover.

Staff devices authenticate before they reach the network. The access point
carries each device's 802.1X exchange to the controller. RFC 5416 places the
IEEE 802.1X and EAP (Extensible Authentication Protocol) function on the
controller in both CAPWAP modes, Split MAC and Local MAC (figures 1 and 4). The
controller passes the exchange to the authentication server on the Servers
VLAN, and that server decides; the controller does not.

The staff WLAN uses 802.1X with individual credentials, the arrangement the
library's
[WPA2-Enterprise](NETWORKING_FUNDAMENTALS.md#wpa2-enterprise-8021x-radius)
section and
[802.1X Implementation](NETWORK_SECURITY_ARCHITECTURE.md#_8021x-implementation)
describe. For the method, this design chooses EAP-TLS, which
[RFC 5216](https://www.rfc-editor.org/rfc/rfc5216) defines with support for
certificate-based mutual authentication
([RFC 9190](https://www.rfc-editor.org/rfc/rfc9190) updates it for TLS 1.3).
Here each staff device holds a certificate: the device and the authentication
server each prove their identity with a certificate.

Guests are kept apart in two ways. From the rest of the site: the core pair's
filter on the Guest gateway refuses traffic to the 10.10.0.0/16 site block,
apart from DHCP to the server on the Servers VLAN, and passes the rest toward
the firewall pair. That is a rule by destination address, which a filter
without connection state enforces in full.

From each other: the controller drops traffic between guest devices on the
guest WLAN. On a Cisco Catalyst 9800 controller the feature is peer-to-peer
blocking, with the drop action; Cisco's guide for IOS XE 17.12 says it is not
enabled by default and does not apply to multicast traffic.

For a wireless client, the controls that take the place of section 4's wired
checks belong to the WLAN, not to an access switch. Because guest devices and
wireless staff devices have their own VLANs, traffic from a wireless client to
a wired host crosses the core pair's filter (section 3). The table below
therefore covers only a client joining a WLAN and one wireless client reaching
another.

| Control | Where this design sets it | What its source says it does | Source |
|---|---|---|---|
| Staff authentication | the staff WLAN on the controller | the IEEE 802.1X and EAP function resides on the access controller, the RFC's name for the controller | IETF, RFC 5416 |
| Peer-to-peer blocking | the guest WLAN on the controller | traffic between clients can be dropped; it is off by default and does not apply to multicast | Cisco, Catalyst 9800 Peer-to-Peer Client Support |

Of section 4's eight protections, only 802.1X has a wireless counterpart here.
Peer-to-peer blocking is not a counterpart of any one wired check; it is an
extra control on the guest WLAN. For the other seven protections this page
gives no wireless equivalent: nothing here, for example, checks DHCP or ARP
traffic between two wireless staff devices.

The controller reaches the authentication server from its management address on
the Management VLAN, as section 3's Management row records.

The access points carry static addresses on the Wireless infrastructure VLAN,
where the controller's interface to them also sits. Each access point is
configured with the controller's address: this design's choice. RFC 5415
(section 3.3) says a wireless termination point (WTP), its term for an access
point, "does not need to complete the AC Discovery phase if it uses a
pre-configured AC" (AC: access controller). The access points therefore need no DNS, and this design gives them
no DNS flow. How that setting is loaded onto a new access point is left out.

The access points are not among section 3's managed devices. They are managed
through the controller: RFC 5415 (section 1) describes CAPWAP as a protocol
that lets a controller manage a collection of access points. This design gives
them no flows of their own to the Servers VLAN.

## 6. The management plane

The administration hosts are a few wired workstations kept for administration
and one jump host, all with static addresses on the Management VLAN. An
administrator works at one of those workstations and signs in to the jump host;
the devices accept a management session only from the jump host. The library's
[Out-of-Band Management Network](NETWORK_SECURITY_ARCHITECTURE.md#out-of-band-management-network)
section describes a jump (bastion) host, and a management access control list
(ACL) that admits the whole management subnet; this design's rule is narrower. Like that section,
this design requires a second factor at the jump host.

No rule lets a host outside the Management VLAN start a conversation with a
host on it. Between VLANs, the core pair's filter enforces that within the
limit section 7 describes: it has to admit the replies to what hosts on this
VLAN send out, and it judges each packet on its own. Remote users (section 7)
get no path to this VLAN from the firewall pair. Administering the site from
outside, and how software images reach this VLAN, are left out.

Section 4's DHCP snooping and Dynamic ARP Inspection run only on VLANs whose
wired hosts use DHCP, so ARP on the Management VLAN is not checked. Neither is
it on the other VLANs with static addresses (Servers and Wireless
infrastructure). This design does not use the ARP ACLs that section 4's table
mentions for such hosts. What limits the exposure is who can get a port in the
Management VLAN: section 4 puts 802.1X on access ports whose endpoints can
authenticate, and port security on the other access ports, apart from server
ports.

Administrators reach the devices by SSH and over HTTPS; Telnet and plain HTTP
are turned off. The library's
[SSH Security](NETWORK_PROTOCOLS_REFERENCE.md#_62-ssh-security) section covers
SSH. For monitoring, the devices answer only SNMP version 3 with authentication
and encryption, the authPriv level that the library's
[SNMP](NETWORK_PROTOCOLS_REFERENCE.md#_61-snmp) section asks for. A monitoring
station with a static address on the Management VLAN polls them, and the
devices answer SNMP from that station only: this design's choice.

Device logins are checked by the authentication server, over RADIUS.
[RFC 2865](https://www.rfc-editor.org/rfc/rfc2865) describes RADIUS as "a
protocol for carrying authentication, authorization, and configuration
information"; here it runs between the device being logged in to and one server
that all the devices share. The library's
[Network Access Control](NETWORK_SECURITY_ARCHITECTURE.md#network-access-control-nac)
section uses the same kind of server. One local account stays on each device,
for use only when the authentication server cannot be reached.

The devices take their time over NTP, which
[RFC 5905](https://www.rfc-editor.org/rfc/rfc5905) describes as synchronizing
computer clocks, and send their logs over syslog, which
[RFC 5424](https://www.rfc-editor.org/rfc/rfc5424) describes as conveying
event-notification messages. Where the time source and the log collector sit is
this design's choice: both are services on the Servers VLAN, and the time
source follows time servers on the internet through the firewall pair (section
7).

This design does not add encrypted transport for RADIUS or syslog, or
authentication for NTP. The RADIUS and syslog flows stay inside the site,
between the Management and Servers VLANs.

| Function | This design uses | Turned off |
|---|---|---|
| Device command line | SSH | Telnet |
| Device web access | HTTPS | plain HTTP |
| Monitoring | SNMP version 3 with authentication and encryption | SNMP versions 1 and 2c |
| Login | central RADIUS; one local account for when the server cannot be reached | login without authentication |

This section leaves out configuration-as-code and change control.

## 7. Internet edge and remote access

The firewall pair is the one policy and network address translation (NAT)
boundary between the site and the internet (section 2.6). This section covers what it enforces: what each VLAN,
and the remote-access pool, may send to the internet and what may come in. The
table near the end of the section sums that up. Traffic between VLANs does not
cross the firewall pair; the core pair filters that, by section 3's rule table.

Routing and filtering between the VLANs happen on the core pair. Its filters
keep no connection state: this design's choice. The library's
[Stateless Packet Filtering](NETWORKING_FUNDAMENTALS.md#stateless-packet-filtering)
section describes such a filter as matching header fields only, with no
connection state tracking.

Such a filter judges each packet on its own, so it cannot tell a reply from a
packet sent unasked unless the packet's own header shows the difference. Between VLANs, the rules about who may start a
conversation (in the Management, Servers, Printers, and Wireless infrastructure
rows) are therefore enforced only as far as a single packet's header allows.

The firewall pair does track state, also by this design's choice.
[NIST](https://csrc.nist.gov/glossary/term/stateful_inspection) defines
stateful inspection as "packet filtering that also tracks the state of
connections and blocks packets that deviate from the expected state" (NIST SP
800-41 Rev. 1); the library's
[Stateful Inspection](NETWORKING_FUNDAMENTALS.md#stateful-inspection) section
describes it. The firewall pair can therefore enforce who may start a
conversation, for the traffic that crosses it: traffic to and from the internet
and the remote-access pool.

Hosts that look up names, on every VLAN except Guest, use an internal resolver
on the Servers VLAN, which forwards queries upstream; placing it there is this
design's choice. A port rule on the firewall pair keeps those hosts from
sending DNS out themselves. It passes the resolver's queries on port 53 and on
port 853, which DNS over TLS uses by default
([RFC 7858](https://www.rfc-editor.org/rfc/rfc7858), section 3.1), and refuses
those two ports from every other address on those VLANs.

DNS over HTTPS ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484)) travels
inside HTTPS, so a port rule does not stop it; the library's
[DNS over HTTPS (DoH) and DNS over TLS (DoT)](NETWORKING_FUNDAMENTALS.md#dns-over-https-doh-and-dns-over-tls-dot)
section covers both protocols. The library's
[ADR-6](NETWORKING_ARCHITECTURE_REFERENCE.md#adr-6-dns-resolution-centralized-protective-dns-vs-permissivesplit)
prefers controlled resolvers and blocking or redirecting unauthorized DNS over
HTTPS; this design does not add that control.

Guests are the exception. A guest device does not use the internal resolver:
DHCP hands it a resolver outside the site, and its queries go out through the
firewall pair with its other internet traffic.

Remote users reach the site over a virtual private network (VPN) that ends on
the firewall pair. The tunnel is IPsec; [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296) describes
IKEv2 as the part of IPsec that performs mutual authentication and sets up and
maintains the security associations. Asking each user for a second factor is
this design's choice. To check a user, the firewall pair reaches the
authentication server, as section 3's Management row records.

Remote users get addresses from an example pool, 10.10.90.0/24, which lives on
the firewall pair and not on a core VLAN; the core pair's default route already
sends traffic for it to the firewall pair. The firewall pair gives a remote
user named services on the Servers VLAN, the internal resolver among them, and
the internet, and nothing else on the site. In this design all of a remote
user's traffic enters the tunnel, so that user's internet traffic passes the
same firewall policy as the Users VLAN's.

The library's
[VPN Architecture](NETWORK_SECURITY_ARCHITECTURE.md#vpn-architecture) section
compares this arrangement, a full tunnel, with a split tunnel, which carries
only the site's traffic. The Networking Architecture page's
[ADR-5](NETWORKING_ARCHITECTURE_REFERENCE.md#adr-5-remotebranch-access-vpn-vs-ztnasase)
prefers application-level access (ZTNA) to a VPN, and its
[anti-patterns list](NETWORKING_ARCHITECTURE_REFERENCE.md#_7-anti-patterns-amp-pitfalls)
includes relying on a VPN as the only remote access. This single-site example
keeps the VPN and does not go that far.

Inbound, the design publishes no service to the internet; the only
conversations started from outside are the remote-access tunnels, which end on
the firewall pair itself. Published services and a demilitarized zone for them
are left out. The last column of the table below counts only what starts from
outside; replies to what a row sends come back in, because the firewall pair
tracks state.

| Source | May send to the internet | May receive from the internet |
|---|---|---|
| Management | nothing | nothing |
| Servers | the internal resolver's upstream DNS, on ports 53 and 853, and the time source's upstream NTP | nothing |
| Users | internet access the policy allows, except DNS on ports 53 and 853 | nothing |
| Wireless staff | the same as the Users VLAN | nothing |
| Printers | nothing | nothing |
| VoIP | a hosted telephony service, if one is used | nothing |
| Wireless infrastructure | nothing | nothing |
| Guest | general internet traffic, including DNS to its outside resolver | nothing |
| Remote-access pool | the same as the Users VLAN | nothing; the tunnels themselves end on the firewall pair |

A final rule denies and logs everything not listed, as the last rule of the
library's
[Perimeter Firewall Rules](NETWORK_SECURITY_ARCHITECTURE.md#perimeter-firewall-rules-example-policy)
example does (see also
[Firewall Architecture and Policy](NETWORK_SECURITY_ARCHITECTURE.md#firewall-architecture-and-policy)).
This section also leaves out address translation detail, intrusion prevention,
how servers and devices get software updates, and how an on-site call server
reaches the telephone network.

## 8. Monitoring points

The collectors are the ones sections 6 and 7 already place: the monitoring
station polling by SNMP version 3, the log collector receiving syslog, the
authentication server, the internal resolver, the DHCP server, and the firewall
pair's final deny-and-log rule. This section says what each one shows in this
design and adds no new collector.

| Signal | Where it is collected | What it shows in this design | In the library |
|---|---|---|---|
| Link and channel-member state on the access uplinks, the core pair, and the firewall pair's links | the monitoring station, by SNMP version 3 | whether each bundled uplink still has both members; a lost member is lost redundancy that no user-facing symptom shows (section 9) | [6.1 SNMP](NETWORK_PROTOCOLS_REFERENCE.md#_61-snmp) |
| Firewall failover state and the state of each provider circuit | the monitoring station; the firewall pair | which firewall is active, and whether both circuits are up | [6.1 SNMP](NETWORK_PROTOCOLS_REFERENCE.md#_61-snmp) |
| Section 4's protections acting | the log collector, by syslog; port state at the monitoring station | Dynamic ARP Inspection logs the ARP it drops; a port-security or BPDU-guard violation error-disables the port; the DHCP snooping statistics count dropped messages | [7.5 Dynamic ARP Inspection](NETWORK_PROTOCOLS_REFERENCE.md#_75-arp-spoofing-and-dynamic-arp-inspection) |
| Authentication outcomes: wired 802.1X, wireless staff, device logins, remote users | the authentication server | which attempts pass and which fail | [Network Access Control](NETWORK_SECURITY_ARCHITECTURE.md#network-access-control-nac) |
| Traffic denied at the internet edge | the firewall pair's final deny-and-log rule; the log collector | what the policy did not allow, outbound or inbound | [Perimeter Firewall Rules](NETWORK_SECURITY_ARCHITECTURE.md#perimeter-firewall-rules-example-policy) |
| Name lookups at the internal resolver | the internal resolver | the names hosts look up, except the two the design cannot see: a guest's outside resolver and DNS over HTTPS (section 7) | [DoH and DoT](NETWORKING_FUNDAMENTALS.md#dns-over-https-doh-and-dns-over-tls-dot) |
| Address use on the DHCP VLANs | the DHCP server | how much of each /24 is in use against the roughly 50 spare per VLAN (section 3) | - |
| Clock state on the devices | the monitoring station, by SNMP version 3 | whether the clocks are disciplined, since every log line's timestamp depends on it (section 6) | [6.1 SNMP](NETWORK_PROTOCOLS_REFERENCE.md#_61-snmp) |

What this design does not collect: it sets no packet-capture or flow-export
point. The library's
[Network Monitoring and Visibility](NETWORK_SECURITY_ARCHITECTURE.md#network-monitoring-and-visibility)
section and the
[Packet Analysis Reference](PACKET_ANALYSIS_REFERENCE.md) describe those; this
example adds neither, as sections 5 to 7 leave out their own extras. Section 6's
limit holds here too: syslog crosses the site with no encrypted transport, so
its contents are not protected on the path between the Management and Servers
VLANs.

## 9. A failure walk

This walk takes one failure at a time and says what carries on, what stops, and
where the page already says so. The redundant parts are the two provider
circuits, the firewall pair, the core pair, and each access switch's bundled
uplink (section 2). Behind them are single units this example accepts, named at
the end. Where an outcome turns on a setting this page has not made, the row
says so rather than guess a default.

| What fails | What carries on | What stops | Where the page says so |
|---|---|---|---|
| One provider circuit | the internet over the other circuit; all site traffic | nothing inside the site | section 2: surviving the loss of one "is configured on the firewall" |
| One firewall of the pair | the standby takes over, active / passive | whether established sessions survive the failover depends on state synchronization between the firewalls, which this page does not set | section 2 |
| One core switch | the surviving switch keeps the uplinks and the gateways, by the first-hop redundancy section 2 lists | nothing more than that switch's own share, by section 2's redundancy | section 2 |
| One access uplink (one channel member) | the bundled channel over its other member | nothing; the redundancy is reduced until the member is restored (section 8) | section 2 |
| One access switch, or one member of an access stack | the rest of the site; a stack over its other members | the endpoints on that switch or on that member's ports; no endpoint is dual-homed to a second access switch | section 2; a limit this example accepts |
| The wireless controller | every wired VLAN | all wireless: the access points cannot tunnel to it and the 802.1X function it holds is gone; there is one controller | sections 3 and 5 |
| The authentication server | existing sessions, subject to a reauthentication timer this page does not set; device logins over the one local account | new wired 802.1X, wireless-staff, and remote-user authentications | sections 5, 6, 7; the timer is not set here |
| The DHCP server | a host keeps its address until the lease expires, then must stop using it (RFC 2131, section 4.4.5) | a host with no current lease gets none; how long the first group lasts depends on the lease length, which this page does not set | section 3; RFC 2131, section 4.4.5 |
| The internal resolver | guest name lookups, through the outside resolver | name lookups for every other VLAN; there is one resolver | section 7 |
| The time source, the log collector, or the monitoring station | all forwarding and user traffic | that one function alone: clock discipline, log collection, or SNMP polling; each is a single unit | sections 6 and 8 |
| Power to one wiring closet | the rest of the site, including the servers in the equipment room | the access switch in that closet, its endpoints, and the access points it powers | sections 1 and 2; no second power feed is stated |

The single points of failure this example accepts are the one wireless
controller, the one authentication server, the one DHCP server, the one internal
resolver, the one time source, the one log collector, and the one monitoring
station, with endpoints that reach only one access switch and a wiring closet on
a single power feed. Each is a single unit by this design's choice; making any
of them redundant is left out.

## 10. Build and review checklist

This section gives the order to build the design in and the checks to confirm
it. Each step names the section it implements and adds nothing the earlier
sections do not already set.

**Build order.**

1. Set the core pair as the spanning-tree root (section 4) before the access
   switches are connected, so the root is fixed first; the core's access-facing
   ports run root guard, which blocks a port where the switch behind would
   become the root.
2. Bring up the VLANs and gateways on the core pair and the transit link to the
   firewall pair (section 3); the firewall pair routes the eight VLAN subnets
   back to the core pair, not the whole site block.
3. Enable DHCP snooping on the Users, Printers, and VoIP VLANs (section 4),
   trusting the uplink ports where the relayed replies arrive. The switch
   inserts option 82 by default; because the relay agent is the gateway on the
   core pair, the DHCP Snooping chapter notes the server is reached by Layer 3
   unicast, so the server-facing port need not be trusted.
4. The Servers VLAN is not a snooping VLAN, so snooping does not act on the DHCP
   server's port (section 3); the chapter requires that a DHCP server's port be
   trusted only if a snooping VLAN ever includes it.
5. Configure the DHCP snooping binding database agent with a stored destination
   (section 4): the chapter retains the bindings across a reload only this way,
   reading the binding file to rebuild the database when the switch reloads.
   Without it the bindings are lost on reload.
6. Turn on Dynamic ARP Inspection on the same three VLANs after the bindings
   exist (section 4), trusting the uplink ports, because it checks ARP against
   those bindings. Its default rate limit on an untrusted port is 15 packets a
   second; above that the port goes error-disabled.
7. Set port security on the other access ports, apart from the server ports, and
   802.1X on the ports whose endpoints can authenticate (section 4).
8. Enable BPDU guard on the PortFast access ports, where a BPDU error-disables
   the port, and storm control on the access ports (section 4).
9. Enable IPv6 RA guard on the access ports (section 4).
10. Turn on peer-to-peer blocking for the guest WLAN on the controller (section
    5); its source says the feature is off by default.
11. On every managed device, turn off Telnet, plain HTTP, and SNMP versions 1
    and 2c, and keep SSH, HTTPS, and SNMP version 3 (section 6).
12. On the firewall pair, put the per-VLAN internet policy in place and end it
    with the rule that denies and logs everything not listed (section 7).

**Review checks.** Each check expects what an earlier section states; the last
column names it.

| Check | Expected result | Section |
|---|---|---|
| A Users host opens a session to a Management address | refused; no other VLAN starts a conversation with Management | 3, 6 |
| A guest device sends to an address in 10.10.0.0/16, other than the DHCP server | refused at the Guest gateway | 5 |
| Two guest devices try to reach each other | dropped by peer-to-peer blocking on the controller | 5 |
| A Users host sends DNS to an outside resolver on port 53 | refused by the firewall port rule | 7 |
| The same lookup over DNS over HTTPS | not stopped; the stated limit | 7 |
| Telnet to a managed device | refused; only SSH is on | 6 |
| A second MAC address appears on a port-security port | the port shuts down, one address being the default | 4 |
| One access uplink is pulled | the channel carries on over its other member, and monitoring shows the lost member | 2, 8, 9 |
| A wireless staff device and a wired Users host exchange traffic | it crosses the core pair's filter, not an access switch | 4, 5 |
| A test log line is sent and the device clocks are read | the line reaches the log collector, and the clocks agree, so timestamps line up | 6, 8 |

## Sources

The sources below were read on 2026-12-26, except RFC 2131 and RFC 5415, and the
DHCP Snooping, Dynamic ARP Inspection, and Configuring Optional Spanning-Tree
Features chapters, re-read on 2026-12-29.

- IETF, [RFC 1918, Address Allocation for Private Internets](https://www.rfc-editor.org/rfc/rfc1918), section 3.
- IETF, [RFC 2131, Dynamic Host Configuration Protocol](https://www.rfc-editor.org/rfc/rfc2131), sections 1.5 and 4.4.5.
- IETF, [RFC 6105, IPv6 Router Advertisement Guard](https://www.rfc-editor.org/rfc/rfc6105), section 1. [RFC 7113](https://www.rfc-editor.org/rfc/rfc7113) updates it; its abstract, the only part read, says some RA-Guard implementations can be evaded with IPv6 extension headers.
- IETF, [RFC 7123, Security Implications of IPv6 on IPv4 Networks](https://www.rfc-editor.org/rfc/rfc7123), section 2.
- IEEE, [802.1X-2020, Port-Based Network Access Control](https://standards.ieee.org/ieee/802.1X/7345/): the standard's listing page; the full text was not read.
- Cisco, [Port Security](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/sec/b_1712_sec_9300_cg/port_security.html), Security Configuration Guide, IOS XE 17.12.x, Catalyst 9300 (updated July 28, 2023).
- Cisco, [DHCP Snooping](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/sec-crypto/fhs-sisf/fhs-and-sisf-configuration-guide/dhcp-snooping.html), FHS and SISF Configuration Guide; its feature history lists the C9350 (from IOS XE 17.18.1), C9610 (from 17.18.2), and C9550 (from 26.2.1ea) Series Smart Switches (updated September 28, 2026).
- Cisco, [Dynamic ARP Inspection](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/sec-crypto/fhs-sisf/fhs-and-sisf-configuration-guide/dynamic-arp-inspection.html), FHS and SISF Configuration Guide; its feature history lists the C9350 (from IOS XE 17.18.1) and C9550 (from 26.2.1) Series Smart Switches (updated September 28, 2026).
- Cisco, [Configuring Optional Spanning-Tree Features](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/lyr2/b_1712_lyr2_9300_cg/configuring_optional_spanning_tree_features.html), Layer 2 Configuration Guide, IOS XE 17.12.x, Catalyst 9300 (updated July 28, 2023).
- Cisco, [Port-Based Traffic Control](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/sec/b_1712_sec_9300_cg/configuring_port_based_traffic_control.html), Security Configuration Guide, IOS XE 17.12.x, Catalyst 9300 (updated July 28, 2023).
- Cisco, [Peer-to-Peer Client Support](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/17-12/config-guide/b_wl_17_12_cg/peer-to-peer-client-support.html), Catalyst 9800 Series Wireless Controller Software Configuration Guide, IOS XE Dublin 17.12.x (updated September 30, 2026).
- IETF, [RFC 5415, Control And Provisioning of Wireless Access Points (CAPWAP) Protocol Specification](https://www.rfc-editor.org/rfc/rfc5415), sections 1 and 3.3.
- IETF, [RFC 5416, Control and Provisioning of Wireless Access Points (CAPWAP) Protocol Binding for IEEE 802.11](https://www.rfc-editor.org/rfc/rfc5416), figures 1 and 4.
- IETF, [RFC 5216, The EAP-TLS Authentication Protocol](https://www.rfc-editor.org/rfc/rfc5216), abstract; [RFC 9190, EAP-TLS 1.3: Using the Extensible Authentication Protocol with TLS 1.3](https://www.rfc-editor.org/rfc/rfc9190) updates it (header).
- IETF, [RFC 2865, Remote Authentication Dial In User Service (RADIUS)](https://www.rfc-editor.org/rfc/rfc2865), abstract.
- IETF, [RFC 5905, Network Time Protocol Version 4: Protocol and Algorithms Specification](https://www.rfc-editor.org/rfc/rfc5905), abstract.
- IETF, [RFC 5424, The Syslog Protocol](https://www.rfc-editor.org/rfc/rfc5424), abstract.
- IETF, [RFC 7858, Specification for DNS over Transport Layer Security (TLS)](https://www.rfc-editor.org/rfc/rfc7858), section 3.1.
- IETF, [RFC 8484, DNS Queries over HTTPS (DoH)](https://www.rfc-editor.org/rfc/rfc8484), abstract.
- IETF, [RFC 7296, Internet Key Exchange Protocol Version 2 (IKEv2)](https://www.rfc-editor.org/rfc/rfc7296), abstract.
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
- [Packet Analysis Reference](/PACKET_ANALYSIS_REFERENCE.md)

<!-- related:end -->
