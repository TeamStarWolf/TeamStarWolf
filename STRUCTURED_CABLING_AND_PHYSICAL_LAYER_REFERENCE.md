# Structured Cabling and Physical Layer Reference

> OSI Layer 1 in the data center and the building: the copper and fiber that carry every link, the plant that organizes it, and the physical-layer attack surface it creates.

The logical network has no meaning until something carries the bits. This page covers the physical medium and the plant around it: the copper and fiber cable types, the connectors and transceivers that terminate them, the patch panels and pathways that route them, the standards that govern them, and the security exposure of a layer an attacker can reach with their hands. It is the companion to the [Data Center Infrastructure Reference](DATA_CENTER_INFRASTRUCTURE_REFERENCE.md), which covers the facility, racks, power, and cooling. Where a standard has a current numbered edition, it is named at that edition and linked in [Sources](#sources), and engineering conventions that no single standard mandates are marked as common practice.

Related: [Data Center Infrastructure Reference](DATA_CENTER_INFRASTRUCTURE_REFERENCE.md), [Networking Fundamentals](NETWORKING_FUNDAMENTALS.md), [Network Security Architecture](NETWORK_SECURITY_ARCHITECTURE.md), [Physical Security Reference](PHYSICAL_SECURITY_REFERENCE.md), [Network Protocols Reference](NETWORK_PROTOCOLS_REFERENCE.md)

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Network, cabling, and data-center engineers, and the physical-security readers who assess Layer 1

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 10 min (2,285 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are specifying or terminating copper and fiber in a data center or building, you are choosing a cable category, fiber class, or connector for a link, or you are assessing the physical-layer attack surface and how to detect a tap

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Copper](#copper), [Fiber](#fiber), [The security view](#the-security-view)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, added, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Data Center Infrastructure Reference](DATA_CENTER_INFRASTRUCTURE_REFERENCE.md), [Networking Fundamentals](NETWORKING_FUNDAMENTALS.md), [Network Security Architecture](NETWORK_SECURITY_ARCHITECTURE.md), [Physical Security Reference](PHYSICAL_SECURITY_REFERENCE.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Added</th><td>

2026-12-26, added a Power over Ethernet amendment table (802.3af/at/bt power at the PSE and PD and the pairs used), cited to the Ethernet Alliance overview and the IEEE listings ([#580](https://github.com/TeamStarWolf/TeamStarWolf/pull/580))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What this covers

Structured cabling is a planned, standardized cabling system rather than point-to-point runs: a hierarchy of backbone and horizontal cabling, terminated on patch panels and cross-connects, documented and labeled so any link can be traced and changed. This page walks the copper and fiber media, the components that terminate and extend them, the plant that administers them, and the security view of the physical layer. The active electronics that light the cable (switches, routers, NICs) belong to the logical-network references; this page stops at the transceiver.

## Standards and who publishes them

Three bodies set most of what follows, and their documents are the authority for any specific figure a reader needs:

- The **Telecommunications Industry Association (TIA)** publishes the **ANSI/TIA-568** set, described by TIA as covering cabling and components for "balanced twisted-pair, optical fiber, and coaxial cabling." Within the set, the balanced twisted-pair standard is now **ANSI/TIA-568.2-E** (announced 5 November 2024, revising 568.2-D), and the optical fiber cabling standard is **ANSI/TIA-568.3-E** (2022, revising 568.3-D). TIA also publishes **ANSI/TIA-569-E** for "telecommunications pathways and spaces, including equipment rooms" and **ANSI/TIA-606-D** for "administration of telecommunications infrastructure, including labeling."
- The international generic-cabling series is **ISO/IEC 11801** (Generic cabling for customer premises); Part 1, ISO/IEC 11801-1:2017 (with Corrigendum 1:2018 and Amendment 1:2025), sets the general requirements, and the series defines the cabling classes and component categories it uses.
- The **IEEE** defines Ethernet over these media in the **IEEE 802.3** family, including Power over Ethernet; the amendment **IEEE 802.3bt-2018** added, in IEEE's words, "Power over Ethernet over 4 pairs," and is now consolidated into the active base standard **IEEE Std 802.3-2022**.

The cable categories, fiber classes, connector interfaces, and distance limits below are specified in these documents.

## Copper

Balanced twisted-pair copper remains the common medium for horizontal runs to a workstation, access point, or server management port. The balanced twisted-pair standards specify performance **categories** (in common TIA usage Category 5e, 6, 6A, and 8, with matching ISO/IEC cabling classes) that differ in the bandwidth and data rate they support. ANSI/TIA-568.0-E engineers a horizontal copper channel to about 100 metres end to end (90 m of permanent-link cable plus 10 m of cordage); the higher categories trade distance for bandwidth at the top data rates (IEEE 802.3bq, for example, specifies 25GBASE-T and 40GBASE-T over up to 30 m of balanced twisted-pair), which is why a category is chosen against the rate and reach a link needs rather than taken as the newest. Shielding (unshielded versus foil- or braid-shielded constructions) is, as a matter of installation practice, selected for the electromagnetic environment.

**Power over Ethernet (PoE)** carries power to a device over the same twisted pairs that carry its data, which in common use is how IP phones, cameras, access points, and sensors are powered from the switch. It is standardized in IEEE 802.3, where successive amendments (802.3af, 802.3at, and 802.3bt, now all in IEEE Std 802.3-2022) raised the power available; 802.3bt-2018 delivers power using all four pairs. PoE's power budget and heat are a design input for high-density cabling bundles as a matter of common practice, and ANSI/TIA-569-E includes considerations for supporting remote powering over twisted-pair cabling.

The amendments and their power levels are below, stated at the standard class levels by the Ethernet Alliance's overview of 802.3bt. Each amendment sets how much power the switch (the power-sourcing equipment, or PSE) supplies and the lower figure guaranteed at the powered device (the PD) after cable loss.

| Amendment (type) | Year | Power at the switch (PSE) | Power at the device (PD) | Pairs |
| --- | --- | --- | --- | --- |
| 802.3af (Type 1) | 2003 | 15.4 W | 13 W | 2 |
| 802.3at (Type 2) | 2009 | 30 W | 25.5 W | 2 |
| 802.3bt (Type 3) | 2018 | 60 W | 51 W | 2 or 4 |
| 802.3bt (Type 4) | 2018 | 90 W | 71.3 W | 4 |

Type 3 reaches the 60 W and 51 W figures only over four pairs; over two pairs a Type 3 link is limited to Class 4 (30 W at the PSE, 25.5 W at the PD). The Type 1 device figure is 13 W in the Ethernet Alliance overview and Perle and 12.95 W in Phihong; the table uses 13 W.

## Fiber

Optical fiber carries the backbone, the high-rate links, and any run that is too long or too electrically hostile for copper. The two families are **single-mode** and **multimode**, and ISO/IEC 11801 and ANSI/TIA-568.3-E define the classes:

- **Multimode** fiber (the ISO/IEC OM classes, commonly OM3, OM4, and OM5) carries shorter, lower-cost links inside and between buildings; in common usage the higher OM grades support higher rates over a given distance.
- **Single-mode** fiber (the OS classes; ANSI/TIA-568.3-E lists OS1a and OS2 and moves the older OS1 to a grandfathered annex) carries the longest links and the highest rates, and is the default for anything beyond the multimode reach.

Fiber is terminated with connectors whose interfaces are standardized in the IEC 61754 series (for example the LC family in IEC 61754-20 and the MPO family in IEC 61754-7-1); the common types in a modern data center are, as a matter of practice, the small LC duplex connector for individual links and the multi-fiber MPO connector (also sold under the MTP vendor trade name) for high-density and parallel-optics trunks, with the end-face polish matched across any mated pair: an angled (APC) face and an unangled (UPC) face must not be connected to each other, and APC is chosen where a link needs the lower back-reflection it gives. In common practice, loss budgets (how much optical loss a link may have and still work) are the governing design number for a fiber run.

## Transceivers and the active link

A transceiver converts between the switch or NIC's electrical signals and the light or line signal on the medium. The common pluggable form factors (SFP and SFP+, commonly for 1 and 10 Gigabit, and SFP28, QSFP+, QSFP28, and QSFP-DD for the higher and parallel rates) are defined by multi-source agreements rather than by a single ISO or IEEE standard: most are coordinated through the SFF (Small Form Factor) specifications, while QSFP-DD is specified by the QSFP-DD MSA. This page treats them as common industry form factors. Direct-attach copper (DAC) and active optical cables (AOC) are fixed transceiver-plus-cable assemblies for short rack-to-rack links. The transceiver is where this physical-layer page meets the active electronics covered elsewhere.

## The cabling plant

Beyond the cable itself, structured cabling is a managed system:

- **Termination and cross-connects**: horizontal and backbone cables land on **patch panels**; a **cross-connect** (an interconnect or a true cross-connect field) is where one cabling subsystem is patched to another, and in a carrier-neutral facility the **meet-me room** is the cross-connect point between tenants and providers. Keeping the permanent cabling terminated on panels and doing all change with patch cords is what makes the plant maintainable.
- **Pathways and spaces**: cable runs in the overhead or under-floor pathways and the rooms that ANSI/TIA-569-E specifies, which also includes separation and isolation considerations for operating-environment compatibility; keeping cabling clear of power pathways to limit interference is a matter of installation practice.
- **Administration**: ANSI/TIA-606-D sets the labeling and records scheme so every cable, panel port, and outlet has an identifier and a record tying one end to the other. Good administration is what lets an operator trace a link, and it also aids spotting an unrecorded change (see below).
- **Testing and certification**: a new link is tested against the standard it is built to, which in common practice means wire-map and transmission tests for copper and insertion-loss and, for longer or suspect fiber, optical time-domain reflectometer (OTDR) traces. The acceptance results are the baseline a later anomaly is measured against.

## The security view

Layer 1 is the one layer an attacker reaches physically rather than over the network, and it carries exposures the upper layers cannot see:

- **Cable tapping.** In general practice a copper link can be tapped by contact or, in principle, by induction from its electromagnetic field. A fiber link can be tapped without cutting it by bending it so a small amount of light escapes the core for a receiver to capture; in general terms this is a macrobend made with a clip-on coupler. A published review of optical-fiber tapping surveys this covert class of tap (its keywords include a bending coupler) and discusses detection approaches for it, including optical time-domain reflectometry (OTDR) and received-power monitoring, along with the optical loss such taps introduce and the limits on detecting them. The countermeasures are physical: controlled pathways and spaces, conduit or armored cable on exposed runs, and, for the highest-sensitivity links, encryption so a captured copy is useless. Separately, TIA publishes ANSI/TIA-5017, which provides cabling guidance for electronic safety and security systems such as access control, video surveillance, and intrusion detection. For broader physical-penetration context, see the [Physical Security Reference](PHYSICAL_SECURITY_REFERENCE.md).
- **Rogue patching and unauthorized cross-connects.** Because the plant is built to be re-patched, an attacker with floor access can move a patch cord to bridge segments, mirror a port, or insert an inline device. An accurate administration record (ANSI/TIA-606-D) is an aid here rather than a security control in itself: a labeled, documented plant where every cross-connect is recorded makes an unrecorded one easier to spot, while physical access control to the room is the control that keeps an attacker off the plant.
- **Detection and integrity.** The acceptance tests above are a baseline: an unexplained change in a fiber's insertion loss or OTDR trace, or a copper link that no longer matches its wire-map record, is a physical-integrity signal. Periodic re-verification against the as-built records turns the cabling plant from an assumed-good substrate into one that can be checked.

The physical layer is often left out of a security program because it is treated as nothing more than cable. Treating pathways, the cross-connect fields, and the administration record as part of the attack surface, and keeping the as-built test baseline to measure against, is what brings it in.

## Sources

Standards and publisher pages, read 2026-11-30. The full texts of the TIA, ISO/IEC, IEEE, and IEC standards are paid and were not read; they are named for where a requirement is defined, not quoted.

- Telecommunications Industry Association, ANSI/TIA-568 set (balanced twisted-pair, optical fiber, and coaxial cabling): <https://tiaonline.org/standard/tia-568/>; ANSI/TIA-568.2-E (balanced twisted-pair) announcement, dated 5 November 2024: <https://tiaonline.org/standardannouncement/tia-publishes-new-standards-ansi-tia-568-2-e-and-ansi-tia-568-5-1/>; ANSI/TIA-568.3-E (optical fiber cabling, 2022) announcement: <https://tiaonline.org/standardannouncement/tia-issues-updated-optical-fiber-cabling-component-standard-ansi-tia-568-3-e/>. The 568.0-E channel figure (90 m permanent link plus 10 m cordage) and 568.3-E fiber-class changes (OS1a added, OS1 grandfathered) are summarized by the TIA Fiber Optics Technology Consortium (ANSI/TIA-568.0-E: <https://www.tiafotc.org/tia-standards-update/tia-568-0-e/>; ANSI/TIA-568.3-E: <https://www.tiafotc.org/tia-standards-update/tia-568-3-e/>)
- ANSI/TIA-569-E (telecommunications pathways and spaces): <https://tiaonline.org/standard/tia-569/>, with the remote-powering and separation considerations summarized by the FOTC: <https://www.tiafotc.org/tia-standards-update/tia-569-e/>; ANSI/TIA-606-D (administration of telecommunications infrastructure): <https://tiaonline.org/standard/tia-606/>; ANSI/TIA-5017 (cabling guidance for electronic safety and security systems such as access control and video surveillance): <https://tiaonline.org/standard/tia-5017/>
- ISO/IEC 11801-1:2017 (with Corrigendum 1:2018 and Amendment 1:2025), Information technology - Generic cabling for customer premises - Part 1: General requirements: <https://www.iso.org/standard/66182.html>
- IEEE 802.3, Ethernet, including Power over Ethernet (base standard IEEE Std 802.3-2022): <https://standards.ieee.org/ieee/802.3/10422/>; the PoE amendments IEEE 802.3af (<https://standards.ieee.org/ieee/802.3af/1090/>) and 802.3at (<https://standards.ieee.org/ieee/802.3at/4553/>), and 802.3bt-2018, "Power over Ethernet over 4 pairs" (<https://standards.ieee.org/ieee/802.3bt/6749/>), now superseded into the base standard. The 30 m reach cited for 25GBASE-T and 40GBASE-T is from IEEE 802.3bq (<https://standards.ieee.org/ieee/802.3bq/6227/>). The per-amendment power levels in the table above are the standard class levels (Class 3, 4, 6, and 8): the power the PSE sources, the lower figure guaranteed at the PD, and the pairs used. These class figures are from the Ethernet Alliance overview "Overview of 802.3bt" (version 2.1, December 2019, <https://ethernetalliance.org/wp-content/uploads/2019/12/WP_EA_Overview8023bt_V2p1_FINAL.pdf>, read 2026-12-26). The per-type PSE figures (15.4, 30, 60, and 90 W) are also printed by Phihong's PoE standards overview (<https://www.phihong.com/802-3af-at-and-bt-exploring-active-power-over-ethernet-ieee-standards/>, read 2026-12-26). Perle's PoE technical note (<https://www.perle.com/supportfiles/poe_background_technical_note.shtml>, read 2026-12-26) prints the device-power column (13, 25.5, 51, and 71.3 W) and the two-pair-or-four-pair option for Type 3. The 2003, 2009, and 2018 dates are the edition years in the IEEE designations on the IEEE SA listings for IEEE 802.3af-2003, IEEE 802.3at-2009, and IEEE 802.3bt-2018 above, read 2026-12-26
- Fiber connector interfaces are standardized in the IEC 61754 series, for example LC in IEC 61754-20 (<https://webstore.iec.ch/en/publication/5827>) and MPO in IEC 61754-7-1 (<https://webstore.iec.ch/en/publication/5847>). The SFP and QSFP transceiver form factors are defined by the SFF (Small Form Factor) multi-source specifications (<https://www.snia.org/technology-communities/sff/specifications>); QSFP-DD is specified by the QSFP-DD MSA (<http://www.qsfp-dd.com/>).
- Optical-fiber tapping and its detection: Borzycki and Klinkowski, a review of optical-fiber tapping, Photonics, 2026, 13(10), 964; only the abstract was readable (the live site blocks automated access), via the Internet Archive copy read 2026-11-30: <https://web.archive.org/web/20261118100913/https://www.mdpi.com/2304-6732/13/10/964>

<!-- related:start (written by scripts/build_crosslinks.py; do not edit) -->

## Related pages

- Domain: [Network security](/hubs/network-security.md)
- [Data Center Infrastructure Reference](/DATA_CENTER_INFRASTRUCTURE_REFERENCE.md)
- [Networking Fundamentals](/NETWORKING_FUNDAMENTALS.md)
- [Network Security Architecture](/NETWORK_SECURITY_ARCHITECTURE.md)
- [Physical Security Reference](/PHYSICAL_SECURITY_REFERENCE.md)
- [Office Network Reference Design](/OFFICE_NETWORK_REFERENCE_DESIGN.md)

<!-- related:end -->

---

*This reference summarizes publicly documented standards and industry practice from third parties (the Telecommunications Industry Association, ISO/IEC, IEEE, and IEC) as an independent practitioner summary; it is not affiliated with or endorsed by those organizations. Standards are revised; consult the linked originals for authoritative and current content.*
