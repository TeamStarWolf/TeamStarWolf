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

About 9 min (2,043 words at 230 words a minute)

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
- **Test only what the authorization covers.** Wireless signals cross walls and property lines, so a survey can pick up networks outside the scope; acting against a network you were not authorized to test can be unlawful.
- **Transmitting has hard limits.** Operating a radio jammer is generally illegal in the United States, with no exceptions for personal, commercial, educational, or vehicular use and only a few exceptions, all for government agencies acting under federal authorization (FCC). Forging deauthentication or disassociation frames against a network you do not control, and jamming, are outside the scope of anything this guide teaches: it covers how to recognize and defend against them, not how to run them.

For each technique class below the guide gives what it is in outline, what a defender sees, and what stops it. The runnable detail is left to each tool's own documentation, linked in [Tools](#tools) and [Sources](#sources); the only commands shown here set up a test interface on hardware you control.

## Setting up a test interface

On an adapter in a lab you control, the documented first steps are to list the wireless interfaces, stop the network managers that would interfere (the aircrack-ng documentation calls this very important), and enable monitor mode. These configure your own hardware and send no frames toward any target; stopping the network managers affects only the test machine's own network connections, and the documentation's reminder is to restart the network manager afterwards (service network-manager start):

```
airmon-ng                 # list wireless interfaces and their status
airmon-ng check kill      # stop interfering network managers (the docs put this first)
airmon-ng start wlan0     # enable monitor mode on your own adapter (creates wlan0mon)
iw list                   # show a device's bands and capabilities
```

The `airmon-ng` commands are the aircrack-ng documentation's own examples; `iw list` is from the Linux Wireless `iw` documentation.

## Technique classes

Each class is described in outline, with equal attention to detection (what a defender sees) and defence (what stops it). The attack steps themselves are in the linked tool documentation, not here.

### Discovery and passive survey

**What it is.** Listening for beacons and probe requests to map the access points and clients in range. Kismet, for example, is "a sniffer, WIDS, and wardriving tool for Wi-Fi, Bluetooth, Zigbee, RF, and more."

**What a defender sees.** A purely passive survey is invisible. NIST SP 800-153 states that because passive attacks "do not generate their own transmissions, there is nothing for an organization to monitor electronically," and that "the use of passive sensors cannot be detected through monitoring controls." What a WIDPS does catch is active scanning: "the use of active WLAN scanners (e.g., war driving tools) that generate WLAN traffic." The probe requests above are the clients' own transmissions, which the survey only listens to.

**What stops it.** Passive listening on open airwaves cannot be prevented, so the protection is cryptographic rather than detective: a WPA2- or WPA3-protected network encrypts its data traffic, though a listener still receives the unencrypted management frames and any handshake that occurs, which the [WPA2 handshake capture and offline cracking](#wpa2-handshake-capture-and-offline-cracking) section below shows can be attacked offline (the page's reasoning). The network-side hardening is in the [Wireless Security Reference](WIRELESS_SECURITY_REFERENCE.md).

### Rogue access points and evil twins

**What it is.** Standing up an access point that impersonates a legitimate SSID so clients associate to it. `hostapd` is a widely used access-point daemon ("a user space daemon for access point and authentication servers"); the [WiFi Pineapple](SECURITY_GADGETS_REFERENCE.md?id=_1-hak5-ecosystem) is a purpose-built platform covered in the gadgets reference.

**What a defender sees.** NIST SP 800-153 lists, among the detection capabilities organizations should implement, "unauthorized WLAN devices, including rogue APs," and notes that "some WIDPS sensors can detect when a device is attempting to spoof the identity of another device," which is the evil-twin case.

**What stops it.** On enterprise networks, WPA3-Enterprise "requires the client device to validate the AAA server certificate before accessing a network," which "can help prevent man-in-the-middle attacks" (Wi-Fi Alliance). On small public networks where the password is displayed or easily obtained, the Wi-Fi Alliance says "conventional symmetric password authentication methods (including WPA2-Personal and WPA3-Personal) are insufficient to protect against active impersonation attacks," the evil-twin case; its optional SAE-PK extension "uses public key cryptography to protect against impersonation attacks in these use cases." The same gap applies wherever an attacker already knows the shared password (the page's reasoning). In the field, the WIDPS rogue and spoof detection above is what flags an evil twin.

### Deauthentication and jamming (out of scope)

**What it is.** Forged deauthentication or disassociation frames that knock clients off a network, or radio jamming that denies a band. This guide does not teach either: operating a jammer is generally illegal in the United States, with few exceptions, chiefly certain federal users (FCC), and deauthentication against a network you do not control is out of scope.

**What a defender sees.** For frame-based floods, NIST SP 800-153 notes that "a large number of events involving the termination of WLAN sessions can indicate a DoS attack"; it does not name deauthentication frames. For jamming, NIST lists detecting "DoS attacks and conditions (e.g., network interference)," and the FCC describes signs of possible RF jamming.

**What stops it.** For forged frames, Protected Management Frames help: WPA3 "mandates ... in all WPA3 modes" protection for "robust management frames to include Action, Disassociate, and Deauthenticate frames" (Wi-Fi Alliance), so a forged deauthentication is rejected on any connection that negotiated PMF. The protection is conditional: WPA3-Personal transition mode is only "PMF capable ... rather than PMF required," so clients that do not negotiate protected management frames stay exposed until the network requires PMF (WPA3-only mode). Protected Management Frames do nothing against jamming; there the response is the regulator's, which is to rule out ordinary causes and then file a complaint with the FCC.

### WPA2 handshake capture and offline cracking

**What it is.** Capturing the material for a WPA2 key and then recovering the passphrase offline. `hcxdumptool` is "a tool to capture packets from WLAN devices and to discover potential weak points within own WiFi networks by running layer 2 attacks against the WPA protocol"; its documented inputs include a PMKID taken from the access point with no client present and a partial handshake from a client, as well as a full four-way handshake. Run with its defaults it is active, not passive: its documentation describes three default attack vectors, one of which disconnects clients (the deauthentication this guide puts out of scope), so it must be explicitly within the written scope and used only on a network you control. `hashcat` is the "advanced password recovery" tool for the offline step. The capture and recovery commands are in those tools' own documentation and are not reproduced here.

**What a defender sees.** The offline recovery happens away from the network and is invisible to it. The capture is not: run actively, as the tool does by default, it transmits, and NIST SP 800-153 treats such active attacks as detectable through monitoring (session-termination counts, spoofing detection, and "many failed attempts to join the WLAN"); the forced disconnection it uses is itself blocked by Protected Management Frames on a PMF-required network (Wi-Fi Alliance). Only a purely passive capture of a handshake that happens to occur is invisible.

**What stops it.** WPA3-Personal replaces the pre-shared key with Simultaneous Authentication of Equals (SAE), under which "it is not possible for an adversary to passively observe a WPA3-Personal exchange ... and then try all possible passwords without further interaction with the network" (Wi-Fi Alliance). The same document notes that a transition-mode network supports WPA2- and WPA3-Personal clients "with the same password," and that "the full benefits of WPA3-Personal are only available when operating in WPA3-Personal only mode." A WPA2-Personal handshake stays open to offline guessing, so cracking one older client's handshake also yields the shared password the WPA3 clients use (the page's reasoning); a long, random passphrase is the practical mitigation until the network is WPA3-Personal only (general practice, not from the cited sources).

### WPS

**What it is.** Brute-forcing the WPS PIN; a design flaw "significantly reduces the time required to brute force the entire PIN" (CERT/CC, VU#723755).

**What a defender sees.** CERT/CC reports that "many wireless routers do not implement any kind of lock out policy for brute force attempts," and that on some the attempt caused "a denial-of-service condition ... and required a reboot." In general monitoring terms, NIST SP 800-153 counts "many failed attempts to join the WLAN" in a short period as a signal.

**What stops it.** Disable WPS: "within the wireless router's configuration menu, disable the external registrar feature of WiFi Protected Setup (WPS)" (CERT/CC, which calls this a workaround; its note dates from 2011 to 2012).

### Enterprise (802.1X and EAP)

**What it is.** An evil-twin access point with a RADIUS back end that captures or relays enterprise credentials when client devices do not validate the authentication server; an adversary in a man-in-the-middle position can, "in some cases ... observe the 'inner' client authentication exchange and crack the username or password" (Wi-Fi Alliance).

**What a defender sees.** A WIDPS can catch the impersonation: "some WIDPS sensors can detect when a device is attempting to spoof the identity of another device" (NIST SP 800-153). An evil twin that only captures credentials, with its own RADIUS back end, leaves no record on the legitimate authentication server; one that relays them to the real server does (the page's own reasoning).

**What stops it.** Require the client to validate the AAA server certificate: "validating the correct AAA server in a WPA3-Enterprise network can help prevent man-in-the-middle attacks" (Wi-Fi Alliance). Server-certificate validation is enforced by the client's configuration, trusting only your certificate authority and the expected server name, and applies to the tunnelled methods (PEAP, EAP-TTLS) as much as to EAP-TLS, which adds client certificates (general practice).

### Bluetooth, BLE, and other radio

Short-range and sub-GHz radio are their own fields, and this guide does not repeat them. For Wi-Fi beyond the classes above and for Bluetooth and BLE, see the [Wireless Security Reference](WIRELESS_SECURITY_REFERENCE.md); for software-defined radio and the wider spectrum, see the [SDR & RF Security Reference Library](SDR_RF_SECURITY_REFERENCE.md); for the hardware, see the [Security Gadgets Reference](SECURITY_GADGETS_REFERENCE.md): the [WiFi Pineapple](SECURITY_GADGETS_REFERENCE.md?id=_1-hak5-ecosystem) in its Hak5 section, and, in their own sections there, Ubertooth (under Great Scott Gadgets) for Bluetooth and the USB Wi-Fi adapters.

## Tools

Each tool is described in its own documentation's words; the links are the authority for how to use it. Read 2026-11-30.

| Tool | What its documentation calls it |
|---|---|
| [aircrack-ng (airmon-ng)](https://www.aircrack-ng.org/doku.php?id=airmon-ng) | A script to "enable monitor mode on wireless interfaces," show interface status, and kill interfering network managers |
| [iw](https://wireless.docs.kernel.org/en/latest/en/users/documentation/iw.html) | "A new nl80211 based CLI configuration utility for wireless devices" |
| [Kismet](https://www.kismetwireless.net/) | "A sniffer, WIDS, and wardriving tool for Wi-Fi, Bluetooth, Zigbee, RF, and more" |
| [hcxdumptool](https://github.com/ZerBea/hcxdumptool) | "A tool to capture packets from WLAN devices and to discover potential weak points within own WiFi networks by running layer 2 attacks against the WPA protocol" |
| [hashcat](https://hashcat.net/hashcat/) | "Advanced password recovery" (offline) |
| [hostapd](https://w1.fi/hostapd/) | "A user space daemon for access point and authentication servers" |

## Sources

Each tool, standard, and rule is cited to its own page, read 2026-11-30.

- aircrack-ng, airmon-ng (listing interfaces, enabling monitor mode): <https://www.aircrack-ng.org/doku.php?id=airmon-ng>
- iw, Linux Wireless documentation: <https://wireless.docs.kernel.org/en/latest/en/users/documentation/iw.html>
- Kismet: <https://www.kismetwireless.net/>
- hcxdumptool: <https://github.com/ZerBea/hcxdumptool>
- hashcat: <https://hashcat.net/hashcat/>
- hostapd: <https://w1.fi/hostapd/>
- NIST SP 800-153, Guidelines for Securing Wireless Local Area Networks (February 2012; WIDPS monitoring, passive vs active attacks, DoS detection): <https://csrc.nist.gov/pubs/sp/800/153/final>
- Wi-Fi Alliance, Wi-Fi CERTIFIED WPA3 Technology Overview (January 2021; Protected Management Frames mandatory; SAE offline-dictionary resistance; transition-mode caveat; SAE-PK; WPA3-Enterprise server-certificate validation): <https://www.wi-fi.org/system/files/Wi-Fi_CERTIFIED_WPA3_Technology_Overview_202101.pdf>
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
