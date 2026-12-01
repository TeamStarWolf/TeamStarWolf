# Authorized Wireless Assessment Guide

> How to assess the security of wireless networks you are authorized to test: the technique classes, what a defender sees and what stops each, and the setup commands, with the attack detail left to the tools' own documentation.

Related: [Wireless Security Reference](WIRELESS_SECURITY_REFERENCE.md), [SDR & RF Security Reference Library](SDR_RF_SECURITY_REFERENCE.md), [Security Gadgets Reference](SECURITY_GADGETS_REFERENCE.md)

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Practitioners running authorized wireless penetration tests, and the defenders who harden Wi-Fi

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 5 min (1,255 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are planning or running an authorized wireless assessment, you want the detection and defence for each wireless attack class, or you are setting up a wireless test interface

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Authorization and the law](#authorization-and-the-law), [Setting up a test interface](#setting-up-a-test-interface), [Technique classes](#technique-classes)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Wireless Security Reference](WIRELESS_SECURITY_REFERENCE.md), [SDR & RF Security Reference Library](SDR_RF_SECURITY_REFERENCE.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## Authorization and the law

This guide is for authorized testing only. Before any wireless assessment:

- **Get written permission that names the scope:** which networks (SSIDs and BSSIDs), which bands, which buildings or addresses, and the dates. Keep it where you can produce it on site.
- **Test only what the authorization covers.** Wireless signals cross walls and property lines, so a survey can pick up networks outside the scope; acting against a network you were not authorized to test is unlawful in most places.
- **Transmitting has hard limits.** Operating a radio jammer is a violation of United States federal law with no exceptions for personal, commercial, educational, or vehicular use (FCC). Forging deauthentication or disassociation frames against a network you do not control, and jamming, are outside the scope of anything this guide teaches: it covers how to recognize and defend against them, not how to run them.

For each technique class below the guide gives what it is in outline, what a defender sees, and what stops it. The runnable detail is left to each tool's own documentation, linked in [Tools](#tools) and [Sources](#sources); the only commands shown here set up a test interface on hardware you control.

## Setting up a test interface

On an adapter in a lab you control, the documented first steps are to list the wireless interfaces and enable monitor mode. These enumerate and configure your own hardware and transmit nothing:

```
airmon-ng                 # list wireless interfaces and their status
airmon-ng start wlan0     # enable monitor mode on your own adapter
iw list                   # show a device's bands and capabilities
```

The `airmon-ng` commands are the aircrack-ng documentation's own examples; `iw list` is from the Linux Wireless `iw` documentation.

## Technique classes

Each class is described in outline, with equal attention to detection (what a defender sees) and defence (what stops it). The attack steps themselves are in the linked tool documentation, not here.

### Discovery and passive survey

**What it is.** Listening for beacons and probe requests to map the access points and clients in range. Kismet, for example, is "a sniffer, WIDS, and wardriving tool for Wi-Fi, Bluetooth, Zigbee, RF, and more."

**What a defender sees.** A wireless intrusion detection and prevention system (WIDPS) places sensors across a site that "monitor WLAN bands and channels to sample traffic, allowing them to identify WLAN attacks and some WLAN vulnerabilities" (NIST SP 800-153).

**What stops it.** Passive listening on open airwaves cannot be prevented, so the control is the monitoring above plus limiting what the network advertises and segmenting it; the [Wireless Security Reference](WIRELESS_SECURITY_REFERENCE.md) covers the network-side hardening.

### Rogue access points and evil twins

**What it is.** Standing up an access point that impersonates a legitimate SSID so clients associate to it. `hostapd` is the standard access-point daemon ("a user space daemon for access point and authentication servers"); the [WiFi Pineapple](SECURITY_GADGETS_REFERENCE.md?id=_1-hak5-ecosystem) is a purpose-built platform covered in the gadgets reference.

**What a defender sees.** A WIDPS detects rogue and unexpected access points on the monitored bands (NIST SP 800-153).

**What stops it.** On enterprise networks, WPA3-Enterprise "requires the client device to validate the AAA server certificate before accessing a network," which "can help prevent man-in-the-middle attacks" (Wi-Fi Alliance). Protected Management Frames, mandatory in WPA3, further harden the association.

### Deauthentication and jamming (out of scope)

**What it is.** Forged deauthentication or disassociation frames that knock clients off a network, or radio jamming that denies a band. This guide does not teach either: jamming is illegal (FCC), and deauthentication against a network you do not control is out of scope.

**What a defender sees.** A WIDPS flags deauthentication and disassociation floods as WLAN attacks (NIST SP 800-153).

**What stops it.** Protected Management Frames (IEEE 802.11w), which WPA3 "mandates ... in all WPA3 modes," protect "robust management frames to include Action, Disassociate, and Deauthenticate frames" (Wi-Fi Alliance), so a forged deauthentication is rejected.

### WPA2 handshake capture and offline cracking

**What it is.** Capturing a WPA2 four-way handshake and then recovering the passphrase offline. `hcxdumptool` is a "small tool to capture packets from wlan devices"; `hashcat` is an "advanced password recovery" tool. The capture and recovery steps are in those tools' own documentation and are not reproduced here.

**What a defender sees.** The offline recovery happens away from the network and is not visible to it, so the defence is cryptographic rather than detective.

**What stops it.** WPA3-Personal replaces the pre-shared key with Simultaneous Authentication of Equals (SAE), under which "it is not possible for an adversary to passively observe a WPA3-Personal exchange ... and then try all possible passwords without further interaction with the network" (Wi-Fi Alliance). Until WPA3 is in use, a long, random passphrase is the mitigation.

### WPS

**What it is.** Brute-forcing the WPS PIN; a design flaw "significantly reduces the time required to brute force the entire PIN" (CERT/CC, VU#723755).

**What a defender sees.** Repeated WPS registrar attempts against the access point, which a WIDPS can flag.

**What stops it.** Disable WPS: "within the wireless router's configuration menu, disable the external registrar feature of WiFi Protected Setup (WPS)" (CERT/CC).

### Enterprise (802.1X and EAP)

**What it is.** An evil-twin access point with a RADIUS back end that captures or relays enterprise credentials when client devices do not validate the authentication server.

**What a defender sees.** Client-side logs of server-certificate mismatches, and RADIUS and WIDPS logs.

**What stops it.** Require the client to validate the AAA server certificate (WPA3-Enterprise), and use a certificate-based method such as EAP-TLS; "validating the correct AAA server in a WPA3-Enterprise network can help prevent man-in-the-middle attacks" (Wi-Fi Alliance).

### Bluetooth, BLE, and other radio

Short-range and sub-GHz radio are their own fields, and this guide does not repeat them. For Wi-Fi beyond the classes above and for Bluetooth and BLE, see the [Wireless Security Reference](WIRELESS_SECURITY_REFERENCE.md); for software-defined radio and the wider spectrum, see the [SDR & RF Security Reference Library](SDR_RF_SECURITY_REFERENCE.md); for the hardware (adapters, the WiFi Pineapple, Ubertooth), see the first section of the [Security Gadgets Reference](SECURITY_GADGETS_REFERENCE.md?id=_1-hak5-ecosystem).

## Tools

Each tool is described in its own documentation's words; the links are the authority for how to use it. Read 2026-11-30.

| Tool | What its documentation calls it |
|---|---|
| [aircrack-ng (airmon-ng)](https://www.aircrack-ng.org/doku.php?id=airmon-ng) | A script to "enable monitor mode on wireless interfaces" and show interface status |
| [iw](https://wireless.wiki.kernel.org/en/users/documentation/iw) | The Linux tool that shows a device's bands and capabilities (`iw list`) |
| [Kismet](https://www.kismetwireless.net/) | "A sniffer, WIDS, and wardriving tool for Wi-Fi, Bluetooth, Zigbee, RF, and more" |
| [hcxdumptool](https://github.com/ZerBea/hcxdumptool) | "Small tool to capture packets from wlan devices" |
| [hashcat](https://hashcat.net/hashcat/) | "Advanced password recovery" (offline) |
| [hostapd](https://w1.fi/hostapd/) | "A user space daemon for access point and authentication servers" |

## Sources

Each tool, standard, and rule is cited to its own page, read 2026-11-30.

- aircrack-ng, airmon-ng (listing interfaces, enabling monitor mode): <https://www.aircrack-ng.org/doku.php?id=airmon-ng>
- iw, Linux Wireless documentation: <https://wireless.wiki.kernel.org/en/users/documentation/iw>
- Kismet: <https://www.kismetwireless.net/>
- hcxdumptool: <https://github.com/ZerBea/hcxdumptool>
- hashcat: <https://hashcat.net/hashcat/>
- hostapd: <https://w1.fi/hostapd/>
- NIST SP 800-153, Guidelines for Securing Wireless Local Area Networks (WIDPS monitoring): <https://csrc.nist.gov/pubs/sp/800/153/final>
- Wi-Fi Alliance, Wi-Fi CERTIFIED WPA3 Technology Overview (Protected Management Frames mandatory; SAE offline-dictionary resistance; WPA3-Enterprise server-certificate validation): <https://www.wi-fi.org/>
- CERT/CC, VU#723755, WiFi Protected Setup PIN brute force (disable WPS): <https://www.kb.cert.org/vuls/id/723755>
- FCC, jammer enforcement (operating a jammer is illegal in the United States): <https://www.fcc.gov/general/jammer-enforcement>

<!-- related:start (written by scripts/build_crosslinks.py; do not edit) -->

## Related pages

- Domain: [Network security](/hubs/network-security.md)
- [Wireless Security Reference](/WIRELESS_SECURITY_REFERENCE.md)
- [SDR & RF Security Reference](/SDR_RF_SECURITY_REFERENCE.md)

<!-- related:end -->

---

*This guide summarizes publicly documented tools, standards, and rules from third parties (the aircrack-ng project, the Linux Wireless project, Kismet, the hcxdumptool and hashcat projects, hostapd, NIST, the Wi-Fi Alliance, CERT/CC, and the FCC) as an independent practitioner summary; it is not affiliated with or endorsed by them. It is for authorized testing only. Consult the linked originals for authoritative and current content.*
