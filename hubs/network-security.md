<!-- hub:start (written by scripts/build_site_nav.py from docs/site_nav.json; do not edit) -->

# Network security

> Network fundamentals, protocols, architecture, edge devices, packet analysis, and wireless, RF, and telecom security.

Part of the [domain hubs](/hubs/README.md). 15 reference documents in this domain; reading time is the page's words at 230 words a minute.

## References

| Reference | What it covers | Reading time |
|---|---|---|
| [Networking Fundamentals](/NETWORKING_FUNDAMENTALS.md) | OSI model, TCP/IP deep dive, subnetting, ARP/VLANs/STP, routing protocols (OSPF/BGP), DNS, and essential troubleshooting commands for security practitioners | 44 min |
| [Network Protocols Reference](/NETWORK_PROTOCOLS_REFERENCE.md) | TCP/IP, DNS, TLS, HTTP, Kerberos/NTLM, BGP/OSPF, email security protocols, ICS/OT, Wireshark/Zeek analysis | 25 min |
| [Network Protocols Security](/NETWORK_PROTOCOLS_SECURITY.md) | How attackers exploit the major network protocols: mechanics, TTPs, detection, and defenses, with ATT&CK technique IDs | 22 min |
| [Network Security Architecture](/NETWORK_SECURITY_ARCHITECTURE.md) | DMZ design, VLAN segmentation, firewall policy, IDS/IPS placement, NAC/802.1X, DDoS protection, and network monitoring | 16 min |
| [Networking Architecture Reference](/NETWORKING_ARCHITECTURE_REFERENCE.md) | Designing enterprise networks across campus, branch, data center and cloud: addressing plans, fabrics, segmentation, and trust boundaries | 25 min |
| [Office Network Reference Design](/OFFICE_NETWORK_REFERENCE_DESIGN.md) | A worked single-office example: collapsed-core topology, a VLAN and addressing plan, access-layer protections, wireless and guest access, the management plane, and the internet edge, each linked to where the library explains it; then monitoring points, a failure walk, and a build and review checklist | 33 min |
| [Edge & Network Device Security Reference](/EDGE_DEVICE_SECURITY_REFERENCE.md) | BOD 23-02 management-interface isolation, BOD 26-04 KEV patch tiers, 2023-2026 edge exploitation record, Feb 2025 joint edge-device guidance, appliance integrity checking and forensic readiness, egress monitoring | 25 min |
| [Internet-Facing Services and External Exposure](/INTERNET_FACING_SERVICES_REFERENCE.md) | The services enterprises expose externally (SMB, RDP, databases, HTTP/S, SMTP, DNS, SSH, FTP, web servers, load balancers, edge appliances): why each is risky when reachable, how to discover external exposure, and how to harden and reduce the attack surface | 5 min |
| [Packet Analysis Reference](/PACKET_ANALYSIS_REFERENCE.md) | Wireshark display filters, tcpdump BPF syntax, Zeek logs and scripting, JA3 fingerprinting, and attack pattern detection in pcaps | 9 min |
| [Wireless Security Reference](/WIRELESS_SECURITY_REFERENCE.md) | WiFi attacks (WPA2/WPA3, evil twin, PMKID), Bluetooth, SDR, RFID/NFC, and enterprise wireless hardening | 30 min |
| [Authorized Wireless Assessment Guide](/WIRELESS_ASSESSMENT_GUIDE.md) | Authorized wireless testing: the technique classes, what a defender sees and what stops each, the setup commands, and the tools, each cited to its own documentation | 9 min |
| [SDR & RF Security Reference](/SDR_RF_SECURITY_REFERENCE.md) | Software-Defined Radio and RF security: HackRF/RTL-SDR, GNU Radio, GSM/LTE/Bluetooth/Zigbee/P25 analysis, TEMPEST | 19 min |
| [Telecom & 5G Security Reference](/TELECOM_5G_SECURITY_REFERENCE.md) | MITRE FiGHT framework, SS7/Diameter signaling defense, GSMA FS.11/FS.19, 5G SBA/SUCI/SEPP, network slicing, O-RAN WG11, Salt Typhoon advisories and CISA hardening guidance | 20 min |

## Physical and data-center infrastructure

| Reference | What it covers | Reading time |
|---|---|---|
| [Data Center Infrastructure Reference](/DATA_CENTER_INFRASTRUCTURE_REFERENCE.md) | The physical layer under every server: the racks, power, cooling, and facility systems of an enterprise data center, and the security that layer needs | 12 min |
| [Structured Cabling and Physical Layer Reference](/STRUCTURED_CABLING_AND_PHYSICAL_LAYER_REFERENCE.md) | OSI Layer 1 in the data center and the building: the copper and fiber that carry every link, the plant that organizes it, and the physical-layer attack surface it creates | 10 min |

## Learning paths

- [Network Security](/disciplines/network-security.md)
- [Radio Frequency (RF) Security](/disciplines/radio-frequency-security.md)
- [Zero Trust Architecture](/disciplines/zero-trust-architecture.md)

## Platforms and developer reference

| Page | What it covers |
|---|---|
| [Networking Command Reference](/commands/networking-commands.md) | ip, ss, dig, ping, traceroute, nc, and DNS and connectivity checks |
| [Nmap Command Reference](/commands/nmap.md) | Host discovery, port and service scanning, and the scripting engine |
| [tshark Command Reference](/commands/tshark.md) | Command-line packet capture and analysis for authorized network work |
| [SSH Command Reference](/commands/ssh.md) | Secure shell, key management, config, tunneling, and host verification |
| [Fortinet](/platforms/fortinet.md) | The Security Fabric: FortiGate firewall, FortiNDR, and analytics |
| [Palo Alto Networks](/platforms/palo-alto-networks.md) | Next-generation firewalls on PAN-OS, Prisma Access SASE, and the Cortex operations family |
| [Check Point](/platforms/check-point.md) | Quantum gateways with IPS virtual patching and threat prevention |
| [Cisco ISE](/platforms/cisco-ise.md) | Network access control with 802.1X, posture, and Change of Authorization |
| [Zscaler](/platforms/zscaler.md) | The Zero Trust Exchange: secure web gateway and zero-trust network access |
| [Cloudflare](/platforms/cloudflare.md) | Edge platform with a WAF, DDoS protection, and the Cloudflare One zero-trust services |

## See also

- [Network defense](/NETWORK_DEFENSE_REFERENCE.md)
- [Network forensics](/NETWORK_FORENSICS_REFERENCE.md)
- [CCNA Domain Crosswalk](/CCNA_DOMAIN_CROSSWALK.md)
- [ProFTPD mod_copy (CVE-2015-3306): a lab case study](/case-studies/PROFTPD_MOD_COPY_CVE_2015_3306.md)
- [The Ivanti Connect Secure zero-day chain (October 2026): a case study](/case-studies/IVANTI_CONNECT_SECURE_2026.md)
- [The Cisco Catalyst SD-WAN authentication bypass (CVE-2026-20127): a case study](/case-studies/CISCO_SDWAN_CVE_2026_20127.md)
- [The Citrix NetScaler zero-days (September and October 2026): a case study](/case-studies/CITRIX_NETSCALER_SEPTEMBER_2026.md)
- [The Citrix NetScaler SAML IdP memory overread (CVE-2026-3055): a case study](/case-studies/CITRIX_NETSCALER_CVE_2026_3055.md)
- [The PAN-OS GlobalProtect authentication bypass (CVE-2026-0257): a case study](/case-studies/PALO_ALTO_PAN_OS_CVE_2026_0257.md)
- [The BeyondTrust Remote Support and PRA command injection (CVE-2026-1731): a case study](/case-studies/BEYONDTRUST_REMOTE_SUPPORT_CVE_2026_1731.md)
- [The FortiCloud SSO authentication bypass (CVE-2026-24858): a case study](/case-studies/FORTINET_FORTICLOUD_SSO_CVE_2026_24858.md)
- [The Check Point Remote Access VPN IKEv1 authentication bypass (CVE-2026-50751): a case study](/case-studies/CHECK_POINT_VPN_CVE_2026_50751.md)
- [The Dell RecoverPoint for Virtual Machines hard-coded credential zero-day (CVE-2026-22769): a case study](/case-studies/DELL_RECOVERPOINT_CVE_2026_22769.md)
- [The Check Point Gaia DynamicCLI root flaw, the PHP2Shell chain and the ESXi wiper (CVE-2026-123039): a case study](/case-studies/CHECK_POINT_GAIA_CVE_2026_123039.md)

<!-- hub:end -->
