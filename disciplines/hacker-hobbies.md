# Hacker Culture Hobbies

Hacker culture extends far beyond professional security work. At its core, hacking is a mindset: curiosity, creativity, and a drive to understand how things work at a fundamental level. DEF CON, the world's largest hacker conference, organizes this curiosity into villages: dedicated spaces where practitioners teach hands-on skills in everything from lockpicking to car hacking to radio communications. These hobbies are not just fun; they build the foundational intuition that separates a skilled security practitioner from someone who only knows tool syntax. Understanding *why* a lock pin sets, *why* a radio signal leaks information, or *why* a CAN bus has no authentication directly informs how you think about attack surfaces and defenses.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Curious people exploring hacker culture: lock picking, radio, hardware, and conference villages

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Beginner to advanced

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 18 min (4,074 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are looking for hobbies that build security skills (locksport, SDR, ham radio, badges, car hacking), or you are getting into hacker conferences and CTF culture

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Locksport & Physical Bypass](#locksport-amp-physical-bypass), [Software Defined Radio (SDR)](#software-defined-radio-sdr), [DEF CON Villages Reference](#def-con-villages-reference)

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

## Locksport & Physical Bypass

Locksport is the sport of picking locks as a hobby. It teaches physical security concepts that directly translate to red team assessments, social engineering engagements, and physical penetration testing.

### Why It Matters for Security

Most buildings rely on pin tumbler locks that were designed in the 1800s. Understanding the mechanical tolerances that make picking possible (manufacturing variance creating a "binding order" of pins) teaches you to look for similar exploitable tolerances in digital systems. A lock that looks secure on paper (5 pins, hardened shackle) can be defeated in seconds if its manufacturing quality is poor.

### Core Techniques

| Technique | Description | Skill Level |
|-----------|-------------|-------------|
| Single Pin Picking (SPP) | Setting each pin individually using tension and a pick | Beginner -> Advanced |
| Raking | Rapid back-and-forth movement to randomly set pins | Beginner |
| Bump Key | Percussive attack that momentarily floats all pins | Beginner (requires bump key) |
| Bypass Attacks | Exploiting design flaws (shimming, loiding, impressioning) | Intermediate |
| RFID/NFC Cloning | Duplicating proximity card credentials | Intermediate |

### Tools & Manufacturers

- [Southord](https://www.southord.com/): affordable beginner sets, good for learning
- [Peterson](https://www.thinkpeterson.com/): high-quality steel picks preferred by serious practitioners
- [Sparrows](https://www.sparrowslockpicks.com/): excellent value, wide variety including specialty tools
- [Proxmark3](https://proxmark.com/): the gold standard for RFID/NFC research and credential cloning (also used professionally for access control assessments)
- [Flipper Zero](https://flipperzero.one/): portable multi-tool with RFID/NFC reader/writer, Sub-GHz radio, and more

### Community & Learning

- [TOOOL](https://toool.us/) (The Open Organisation Of Lockpickers): organizes Locksport International and runs villages at DEF CON and other conferences
- [LockPickingLawyer](https://www.youtube.com/@LockPickingLawyer) (YouTube): ~5 million subscribers; concise, educational teardowns of virtually every consumer lock
- [BosnianBill](https://www.youtube.com/@BosnianBill) (YouTube): deeper dives, often with LPL; explains *why* locks fail
- Belt Ranking System: Locksport International uses a colored belt system (white through black) to rank picking skill, gamifying progression

### Legal Note

Laws on carrying lockpicks vary by jurisdiction. In most US states, picks are legal to own but may require "intent to commit burglary" for criminal liability. Always verify local laws and only pick locks you own or have explicit permission to pick.

---

## Electronics & Maker Culture

Electronics skills are the foundation of hardware security work. A security practitioner who can read a schematic, probe a circuit, and modify firmware has capabilities that purely software-focused practitioners lack.

### Why It Matters for Security

Modern attacks increasingly target the boundary between hardware and software: bootloaders, firmware, embedded controllers, and physical interfaces. The maker movement has democratized electronics education to the point where a $4 Arduino can demonstrate buffer overflows in embedded C, and a $10 ESP32 can perform WiFi deauthentication attacks.

### Essential Skills & Tools

Soldering is the gateway skill. Being able to solder gives you access to:
- Attaching UART/JTAG headers to devices for firmware extraction
- Modifying hardware (glitching attacks, hardware implants)
- Building custom tools and adapters

Test Equipment
- Multimeter: voltage, continuity, resistance; essential for tracing circuits and identifying power rails
- Logic Analyzer: captures digital signals (UART, SPI, I2C, JTAG); [Saleae Logic](https://www.saleae.com/) is the professional standard; [cheap clones](https://sigrok.org/wiki/Supported_hardware) work with sigrok/PulseView
- Oscilloscope: visualizes analog signals; critical for side-channel attacks (power analysis); entry-level: Rigol DS1054Z

Development Platforms

| Platform | Use Cases |
|----------|-----------|
| Arduino Uno/Nano | Learning embedded C, basic attack prototypes |
| ESP32 | WiFi/BT research, cheap wireless attack tools, [ESP32 Marauder](https://github.com/justcallmekoko/ESP32Marauder) |
| Raspberry Pi 4/5 | Full Linux: Pi-hole (DNS sinkhole), Kali Linux builds, network monitoring |
| Pi Zero W | Ultra-small form factor: BadUSB attacks, drop implants, covert monitoring |
| Raspberry Pi Pico | Microcontroller-class, cheap, RP2040 chip |

Notable Security Projects
- [Pi-hole](https://pi-hole.net/): network-level ad/tracker blocking via DNS; teaches DNS architecture
- Kali on Raspberry Pi: portable pentesting platform
- BadUSB with Pi Zero: emulates HID devices (keyboard/mouse) to deliver payloads; teaches USB attack surfaces
- Wireless monitoring: capture 802.11 probe requests, passive WiFi reconnaissance

[Flipper Zero](https://flipperzero.one/)
The Flipper Zero deserves special mention as a purpose-built hacker multi-tool. It combines: Sub-GHz radio (315/433/868/915 MHz), RFID/NFC reader/writer, infrared transceiver, iButton reader, GPIO pins, and a Bad USB mode. It is educational precisely because it makes previously complex attacks tangible and observable.

### Learning Resources
- [Hackaday](https://hackaday.com/): daily hardware/electronics news and project writeups
- [MAKE Magazine](https://makezine.com/): maker culture, project ideas
- [Adafruit Learning System](https://learn.adafruit.com/): high quality beginner tutorials

---

## Software Defined Radio (SDR)

Software Defined Radio (SDR) replaces traditional radio hardware circuits with software running on a general-purpose computer. Where a traditional radio has fixed analog circuits for filtering and demodulation, an SDR uses a wideband analog-to-digital converter to capture raw radio frequency data, which software then processes. This means a single piece of hardware can receive (and in some cases transmit) virtually any signal in its frequency range: AM/FM broadcast, aircraft transponders, weather satellites, pager systems, garage door openers, and much more.

### Why It Matters for Security

Modern infrastructure communicates wirelessly. RFID access cards, garage doors, car key fobs, building sensors, utility meters (AMR/AMI), and industrial SCADA systems all transmit RF signals. Many of these protocols were designed with the assumption that receivers were expensive specialty hardware. SDR demolishes that assumption: a $25 USB dongle can now receive what previously required thousands of dollars of equipment. Security practitioners use SDR to:
- Understand wireless attack surfaces
- Capture and analyze unknown protocols
- Replay captured signals (replay attacks)
- Assess RF security of physical security systems

### Getting Started: The RTL-SDR

The [RTL-SDR Blog V4 dongle](https://www.rtl-sdr.com/buy-rtl-sdr-dvb-t-dongles/) (~$30) is the entry point. Originally designed as a cheap DVB-T TV tuner, a researcher discovered the chip could be put into a raw data streaming mode, birthing the RTL-SDR ecosystem. It covers approximately 500 kHz to 1.75 GHz.

Software

| Tool | Platform | Use Case |
|------|----------|----------|
| [GQRX](https://gqrx.dk/) | Linux/macOS | General-purpose SDR receiver, spectrum analyzer |
| [SDR#](https://airspy.com/download/) (SDRSharp) | Windows | Popular Windows SDR receiver |
| [CubicSDR](https://cubicsdr.com/) | Cross-platform | Open source, clean interface |
| [Universal Radio Hacker (URH)](https://github.com/jopohl/urh) | Cross-platform | Protocol analysis and reverse engineering |
| [GNU Radio](https://www.gnuradio.org/) | Cross-platform | Powerful signal processing framework; build flowgraphs |
| [Inspectrum](https://github.com/miek/inspectrum) | Linux/macOS | Offline signal analysis from recorded IQ files |

### Beginner Projects

ADS-B Aircraft Tracking: Commercial aircraft broadcast their position, altitude, speed, and callsign on 1090 MHz using ADS-B (Automatic Dependent Surveillance-Broadcast). With an RTL-SDR and [dump1090](https://github.com/flightaware/dump1090) or [ADS-B Exchange](https://www.adsbexchange.com/), you can build your own radar display. This project teaches signal reception, decoding, and data visualization, and illustrates that aircraft broadcast identifying information to anyone who listens.

NOAA Weather Satellites: NOAA 15/18/19 broadcast APT (Automatic Picture Transmission) weather images at 137 MHz. A V-dipole antenna and [WXtoImg](https://wxtoimgrestored.xyz/) lets you receive real-time satellite images. Teaches orbital mechanics, antenna theory, and FM demodulation.

Pager Decoding: POCSAG and FLEX pager protocols transmit on VHF/UHF. Many hospital, emergency service, and commercial pager systems still broadcast plaintext messages. Tools: [PDW](http://www.discriminator.nl/pdw/index-en.html) (Windows), [multimon-ng](https://github.com/EliasOenal/multimon-ng). Teaches that legacy protocols often have zero security.

433 MHz IoT Sensor Capture: Cheap weather stations, door/window sensors, temperature sensors, and tire pressure monitors transmit on 433 MHz or 315 MHz with no authentication. URH can decode these signals and identify the protocol. Replay attacks against garage doors, gate openers, and remote controls often work because manufacturers use simple fixed codes.

### Going Further: HackRF One

The [HackRF One](https://greatscottgadgets.com/hackrf/) (~$340) by Great Scott Gadgets adds *transmit* capability: 1 MHz to 6 GHz, half-duplex. This enables:
- Replay attacks: capture a key fob signal, replay it to unlock the target
- GPS spoofing (research, controlled environments only)
- Jamming research (subject to strict legal restrictions)
- Cellular protocol research

### Legal Warning

Transmitting on licensed frequencies without authorization is illegal in most jurisdictions (FCC Part 97 in the US). Use HackRF-class transmitters only in controlled environments, Faraday cages, or with appropriate licenses. Receiving is generally legal everywhere.

---

## Amateur Radio (Ham Radio)

Amateur radio (ham radio) is a licensed radio communications service that allows individuals to experiment with radio technology. Unlike other radio hobbies, ham radio operators can legally transmit across a huge range of frequencies, build their own equipment, and communicate globally.

### Why It Matters for Security

Ham radio is the original hacker radio culture. The FCC Technician license exam covers antenna theory, propagation, RF safety, and basic electronics, all directly relevant to understanding wireless attack surfaces. Many professional RF security researchers hold ham licenses not just for the legal transmit privileges, but because the licensing process forces you to learn the *physics* of radio in a structured way.

### Getting Licensed

- FCC Technician License: entry level; covers VHF/UHF; costs $15 exam fee (2023+); no Morse code required
- Study resources: [hamstudy.org](https://hamstudy.org/) (free, adaptive flashcards), [ARRL Ham Radio License Manual](http://www.arrl.org/ham-radio-license-manual)
- [ARRL](https://www.arrl.org/) (American Radio Relay League): the US amateur radio organization; publishes the Handbook, organizes exams

### What You Learn

- Antenna theory: gain, directivity, impedance matching; directly applies to understanding WiFi/cellular signal propagation
- Propagation: how signals travel; relevant to understanding attack range and geographic targeting
- Modulation: AM, FM, SSB, digital modes; foundation for understanding all wireless protocols
- RF safety: power limits, exposure calculations; relevant to SAR and legal compliance

---

## Badge Hacking

DEF CON has issued custom electronic badges since 1998, with badges growing progressively more complex over the years. Each badge contains a puzzle (sometimes spanning multiple layers of cryptography, steganography, hardware debugging, and reverse engineering) that the hacker community works collectively to solve.

### Why It Matters for Security

Badge hacking is a microcosm of real hardware security research. Solving a DEF CON badge typically involves:
- PCB analysis: identifying components, tracing circuits
- JTAG/SWD debugging: attaching a debugger to read firmware
- Firmware reverse engineering: disassembling extracted binaries
- Protocol reverse engineering: badges often communicate with each other
- Cryptographic challenges: ciphers embedded in artwork, audio, or RF signals

### Resources

- [Hackaday DEF CON Badge coverage](https://hackaday.com/tag/defcon-badge/): detailed annual teardowns
- [Joe Grand](https://www.youtube.com/@JoeGrand) (YouTube / Grand Idea Studio): hardware hacker who designed several DEF CON badges; excellent hardware RE content
- [DEF CON Badge Forums](https://forum.defcon.org/): community solving efforts

---

## Car Hacking

Modern vehicles are rolling networks. A typical car contains 50-150 Electronic Control Units (ECUs) communicating over multiple networks, most notably the Controller Area Network (CAN bus). CAN was designed in the 1980s for reliability, not security: there is no authentication, no encryption, and any node on the bus can send messages to any other node.

### Why It Matters for Security

Car hacking illustrates a broader truth: safety-critical systems were often designed before security was a concern. The same issues appear in medical devices, industrial control systems, and aviation. Understanding CAN bus attacks builds intuition for assessing any legacy embedded network.

### Core Concepts

CAN Bus: A two-wire differential bus where every node receives every message. Messages have an 11-bit or 29-bit arbitration ID but no source address or authentication. An attacker with physical access to the OBD-II port (or wireless access via a compromised head unit/TCU) can inject arbitrary CAN frames.

OBD-II: Standardized diagnostic port present in all US vehicles since 1996. Located under the dashboard. Provides direct access to the CAN bus.

Attacks
- Spoofing: inject CAN frames with forged arbitration IDs to control ECUs (lock/unlock doors, disable brakes in research settings)
- Fuzzing: send random CAN frames to discover undocumented behavior
- Replay: capture and replay legitimate CAN sequences
- Remote attack surface: infotainment systems, Bluetooth, cellular TCUs can provide remote entry to the CAN bus

### Learning Tools

| Tool | Description |
|------|-------------|
| [ICSim](https://github.com/zombieCraig/ICSim) | Instrument Cluster Simulator; safe CAN bus learning environment |
| [can-utils](https://github.com/linux-can/can-utils) | Linux CAN bus tools (candump, cansend, cangen) |
| [CANalyzer](https://www.vector.com/int/en/products/products-a-z/software/canalyzer/) | Professional CAN analysis (expensive; Vector) |
| [USB2CAN / CANable](https://web.archive.org/web/20260114111927/https://canable.io/) | Cheap USB-to-CAN adapter for Linux |
| [Caring Caribou](https://github.com/CaringCaribou/caringcaribou) | CAN security tool |

### Resources

- [The Car Hacker's Handbook](https://nostarch.com/carhacking): Craig Smith; [free PDF available](http://opengarages.org/handbook/)
- [Car Hacking Village](https://www.carhackingvillage.com/): DEF CON village with hands-on car hacking labs
- [Open Garages](http://opengarages.org/): open community for vehicle security research

---

## Drone Security

Unmanned Aerial Vehicles (UAVs) introduce unique security considerations: they communicate wirelessly, often use consumer-grade protocols with weak or no authentication, and can carry payloads (cameras, network attack tools, etc.).

### Why It Matters for Security

Drone threats range from corporate espionage (optical surveillance, WiFi/cellular sniffing at altitude) to physical security bypass (dropping payloads over perimeters). Understanding drone RF protocols helps defenders build detection and response capabilities.

### Protocol Analysis

Most consumer drones use proprietary protocols in the 2.4 GHz and 5.8 GHz ISM bands. Some use standard RC protocols (SBUS, CRSF, ExpressLRS). DJI drones use OcuSync and O3, partially reverse engineered by the community.

Tools & Techniques
- HackRF One / USRP: wideband capture of drone control and video link signals
- [DroneID](https://github.com/proto17/dji_droneid): decoding DJI's DroneID broadcast (Remote ID)
- [OpenDroneID](https://github.com/opendroneid/opendroneid-core-c): FAA Remote ID implementation
- Wireshark + 802.11: many drones use WiFi-based control links that can be analyzed with standard tools
- Deauth attacks: WiFi-controlled drones are vulnerable to 802.11 deauthentication (note: illegal against drones you don't own)
- GPS spoofing: consumer GPS receivers can be tricked; demonstrated to redirect drones

### Resources

- [Drone Hacking Village](https://villagefoundation.com/): DEF CON village (check current year's villages)
- [Samy Kamkar's SkyJack](https://samy.pl/skyjack/): classic 2013 drone hijacking proof-of-concept

---

## DEF CON Villages Reference

DEF CON villages are semi-independent spaces within the conference where specific communities run hands-on activities, talks, and competitions. The village model emerged because DEF CON grew too large for a single track to cover all hacker interests.

| Village | Focus Area |
|---------|------------|
| [Aerospace Village](https://aerospacevillage.org/) | Aviation/space cybersecurity, ADS-B, ACARS |
| [AI Village](https://aivillage.org/) | AI/ML security, adversarial ML, LLM attacks |
| [AppSec Village](https://www.appsecvillage.com/) | Web application security |
| [Biohacking Village](https://www.villageb.io/) | Medical device security, health tech |
| [Blockchain Village](https://blockchainvillage.net/) | Crypto/DeFi security, smart contract auditing |
| [Car Hacking Village](https://www.carhackingvillage.com/) | CAN bus, ECU, automotive security |
| [Cloud Village](https://cloud-village.org/) | Cloud infrastructure security |
| [Crypto & Privacy Village](https://web.archive.org/web/20260108010914/https://cryptovillage.org/) | Cryptography, privacy tech |
| [DC Demo Labs](https://www.defcon.org/) | Live tool demos |
| [Ham Radio Village](https://hamvillage.org/) | Amateur radio, license exams on-site |
| Hardware Hacking Village | PCB analysis, JTAG, soldering, RE |
| [ICS Village](https://www.icsvillage.com/) | Industrial control systems, SCADA, OT |
| [IoT Village](https://www.iotvillage.org/) | Consumer IoT security, embedded devices |
| [Lock Bypass Village](https://toool.us/) | Physical security, lockpicking (TOOOL) |
| [Misinfo Village](https://web.archive.org/web/20250116174053/https://www.misinfovillage.org/) | Misinformation, OSINT |
| [Mobile Hacking Village](https://mobilehackingvillage.com/) | iOS/Android security |
| [Password Village](https://passwordvillage.org/) | Password cracking, hash analysis |
| [Packet Hacking Village](https://www.wallofsheep.com/) | Network analysis, "Wall of Sheep" |
| [Red Team Village](https://redteamvillage.io/) | Offensive security techniques |
| RF Village | Radio frequency security, SDR |
| [Recon Village](https://reconvillage.org/) | OSINT, reconnaissance |
| Social Engineering Village | Social engineering, vishing, pretexting |
| [Skytalks](https://skytalks.info/) | Off-record, sensitive talks |
| [Voting Village](https://votingvillage.org/) | Election security, voting machine research |
| [Wireless Village](https://web.archive.org/web/20220127021117/https://www.wirelessvillage.ninja/) | WiFi, Bluetooth, ZigBee, wireless protocols |

---

## Hacker Conferences

| Conference | Location | Focus |
|------------|----------|-------|
| [DEF CON](https://defcon.org/) | Las Vegas, NV (August) | The largest hacker conference; villages, talks, CTF |
| [Black Hat USA](https://www.blackhat.com/) | Las Vegas, NV (August) | Professional security briefings and trainings; vendor-heavy |
| [BSides](http://www.securitybsides.com/) | Worldwide (various dates) | Community-organized local conferences; free/cheap; great for networking |
| [ShmooCon](https://www.shmoocon.org/) | Washington, D.C. (January) | East Coast hacker culture; notoriously hard-to-get tickets |
| [THOTCON](https://www.thotcon.org/) | Chicago, IL (spring) | Midwest hacker con; strong CTF culture |
| [ToorCon](https://toorcon.net/) | San Diego, CA | West Coast; tech-focused |
| [GrrCON](https://grrcon.com/) | Grand Rapids, MI | Midwest; corporate/enterprise security |
| [DerbyCon](https://twitter.com/derbycon) | Louisville, KY (retired 2019) | Well-loved community con; legacy content on YouTube |

Tip: Start with your local BSides. Tickets are free or very cheap, talks are community-submitted, and the hallway track (conversations outside scheduled talks) is often more valuable than the sessions.

---

## Learning Resources

| Resource | Type | Topic |
|----------|------|-------|
| [RTL-SDR Blog](https://www.rtl-sdr.com/) | Website/Tutorials | SDR, RTL-SDR projects |
| [HackRF Wiki](https://hackrf.readthedocs.io/) | Documentation | HackRF One usage |
| [GNU Radio Tutorials](https://wiki.gnuradio.org/index.php/Tutorials) | Tutorials | Signal processing |
| [The Car Hacker's Handbook](http://opengarages.org/handbook/) | Free PDF Book | Automotive security |
| [LockPickingLawyer](https://www.youtube.com/@LockPickingLawyer) | YouTube | Lockpicking, lock reviews |
| [Hak5](https://hak5.org/) | YouTube/Products | Hardware attack tools, tutorials |
| [Hackaday](https://hackaday.com/) | Blog | Hardware, electronics, security |
| [Joe Grand (Grand Idea Studio)](https://www.youtube.com/@JoeGrand) | YouTube | Hardware RE, badge hacking |
| [hamstudy.org](https://hamstudy.org/) | Study Tool | Ham radio license exam prep |
| [ARRL Handbook](https://www.arrl.org/arrl-handbook-2024) | Book | Comprehensive amateur radio reference |
| Proxmark Forums | Forum | RFID/NFC research community |
| [/r/lockpicking](https://www.reddit.com/r/lockpicking/) | Community | Belt ranking, advice, picks |
| [/r/RTLSDR](https://www.reddit.com/r/RTLSDR/) | Community | SDR projects, help |

---

## Hacker Culture and History

The Hacker Ethic (Steven Levy, 1984)
Core tenets from Hackers: Heroes of the Computer Revolution:
- Sharing: Information should be free; share knowledge openly
- Decentralization: Bureaucratic structures impede the flow of information
- Hands-on access: Always prefer direct engagement with a system over theoretical study
- Trust through meritocracy: Hackers are judged by their hacks, not degrees, titles, or seniority
- Beauty: Elegant code is inherently beautiful; an appreciation for craftsmanship
- Computers change the world: The potential for computers to improve life is vast and mostly untapped

The Hacker Manifesto (The Mentor, 1986)
Written by Loyd Blankenship after his arrest. Published in Phrack Issue 7. One of the defining texts of hacker identity: "This is our world now, the world of the electron and the switch..." Articulates the alienation of intellectually curious youth within rigid educational systems, and the joy of finding community and freedom in networks. Essential cultural reading.

Phone Phreaking Era (1960s-1990s)
- 2600 Hz tone: Discovered that AT&T's long-distance signaling used a 2600 Hz tone; could be replicated with a toy whistle (Cap'n Crunch whistle; John Draper "Captain Crunch" discovered this)
- Blue boxes: Electronic devices generating the exact signaling tones to seize long-distance phone circuits, enabling free calls anywhere in the world
- Key figures: Captain Crunch (John Draper), Joybubbles (Joe Engressia: blind phone phreak), Mark Bernay
- Steve Wozniak and Steve Jobs built and sold blue boxes in college: formative experience in their partnership
- 2600: The Hacker Quarterly: still published, named after the 2600 Hz phreaking tone
- Underground BBS culture: Bulletin Board Systems in the 1980s as the internet before the internet, where hackers shared knowledge, tools, and culture

Phrack Magazine
- Published since 1985; the oldest and most respected underground technical journal
- Notable issues: #49 (Smashing the Stack for Fun and Profit by Aleph One; defined a generation of security research), #7 (Hacker Manifesto), #57 (The Art of Exploitation)
- Still published at phrack.org; a rite of passage to be published in Phrack
- Shaped offensive security research more than any other publication

2600 Magazine
- Founded 1984 by Emmanuel Goldstein (Eric Corley)
- Quarterly print magazine covering hacker culture, phone phreaking, civil liberties, and technology
- Famous cover stories: Operation Sundevil aftermath, free speech/DMCA battles, hacking culture anthropology
- 2600 meetings: First Friday of every month at shopping malls in cities worldwide, a community institution

Famous Hackers and Their Stories

| Hacker | Era | Claim to Fame | Outcome |
|--------|-----|---------------|---------|
| Kevin Mitnick | 1980s-90s | Most wanted hacker; social engineering master; hacked Motorola, Nokia, Pacific Bell; featured in "Takedown" | Arrested 1995, served 5 years; became legendary security consultant |
| Kevin Poulsen (Dark Dante) | 1980s-90s | Took over Los Angeles radio station phone lines to guarantee winning caller spot; hacked FBI databases | Arrested 1991; became senior editor at WIRED |
| Robert Tappan Morris | 1988 | Created the Morris Worm: first major internet worm; first person convicted under CFAA | Community service; became MIT professor |
| Adrian Lamo | 2000s | Hacked NYT, Microsoft, MCI; used corporate network access; reported Chelsea Manning to authorities | Controversial figure; died 2018 |
| Gary McKinnon | 2001-02 | Hacked 97 US military and NASA systems looking for UFO evidence; solo UK hacker | Long extradition battle; UK blocked US extradition due to mental health (Asperger's) |
| LulzSec | 2011 | 50-day rampage: Sony, PBS, CIA website, US Senate, News International | Core members arrested; FBI informant (Sabu) turned; most served prison time |
| Aaron Swartz | 2000s-2013 | Co-created RSS and Reddit; JSTOR data liberation; internet freedom activist | Prosecuted aggressively by DOJ (13 felony counts); died 2013; deeply mourned by hacker community |

---

## DEF CON Culture

Conference Overview
- Founded 1993 by Jeff Moss (Dark Tangent) in Las Vegas; world's largest hacker conference (~30,000 attendees)
- Unofficial rule: No suits (they're probably feds): or wear them ironically
- Goon: Volunteer staff (recognizable by staff badge); respected community role
- Badge: Custom cryptographic/hardware challenge badge; solving it is a community event

DEF CON Villages
The village system lets specialized communities run their own mini-conferences within DEF CON:
- Car Hacking Village: CAN bus exploitation, OBD-II hacking, autonomous vehicle security
- ICS Village: SCADA/PLC/OT live equipment: hands-on industrial control system hacking
- Aerospace Village: Aviation security, ADS-B spoofing, drone hacking
- BioHacking Village: Medical device security, wearable hacking, synthetic biology
- Packet Hacking Village: Forensics challenges, wireless attacks, network analysis
- Social Engineering Village: Live SE competitions, vishing, pretexting techniques
- Red Team Village: Red team competitions, adversary simulation content
- AI Village: Adversarial ML, prompt injection competitions, LLM security
- Crypto & Privacy Village: Applied cryptography, surveillance resistance, Tor/privacy tools

Hacker Jargon and Culture
- 31337 (elite/leet): Origin of "leet speak": 3->E, 1->L, 3->E, 7->T
- 0-day: Unknown/unpatched vulnerability
- Script kiddie: Someone who uses others' tools without understanding them (pejorative)
- pwned: From gaming (owned -> typo -> pwned); to completely compromise a system
- /b/: Anonymous imageboard culture; origin of many hacktivist operations
- The dark arts: Social engineering; considered by many to be the most powerful offensive capability
- War dialing: Systematically calling phone numbers looking for modem answer (War Games reference)
- War driving: Driving around logging WiFi networks (802.11 era)
- Rubber duck debugging: Explaining code to an inanimate object to find bugs

---

## Hacking in Media and Literature

Essential Books

| Book | Author | Type | Why Essential |
|------|--------|------|---------------|
| The Hacker Crackdown | Bruce Sterling | Non-fiction | 1990 crackdown aftermath; civil liberties; Operation Sundevil |
| Hackers: Heroes of the Computer Revolution | Steven Levy | Non-fiction | Origin of hacker culture; the hacker ethic; early computer culture |
| Ghost in the Wires | Kevin Mitnick | Autobiography | Best social engineering case studies; Mitnick's methods in detail |
| The Art of Intrusion | Kevin Mitnick | Case studies | Real hack stories from the trenches |
| The Cuckoo's Egg | Clifford Stoll | Non-fiction | First cyber espionage case (KGB); riveting detective story |
| Countdown to Zero Day | Kim Zetter | Non-fiction | Definitive Stuxnet book; ICS cyberweapons |
| Sandworm | Andy Greenberg | Non-fiction | Russia's Sandworm team; NotPetya; Ukraine cyber war |
| This Is How They Tell Me the World Ends | Nicole Perlroth | Non-fiction | Global zero-day market; cyberweapon brokers |
| The Tangled Web | Michal Zalewski | Technical | Web browser security deep dive |
| Hacking: The Art of Exploitation | Jon Erickson | Technical | Buffer overflows, shellcoding, network hacking |

Essential Films and Shows

| Title | Year | Why Notable |
|-------|------|-------------|
| WarGames | 1983 | Sparked public debate about computer security; coined "war dialing" |
| Hackers | 1995 | Culturally iconic; not technically accurate but defining of the era |
| The Matrix | 1999 | Shaped hacker aesthetic; "There is no spoon" as philosophical frame |
| Mr. Robot | 2015-2019 | Most technically accurate hacking show ever; real tools, real TTPs; Elliott Alderson |
| Halt and Catch Fire | 2014-2017 | Early PC era, building the internet; not hacking-focused but essential tech culture |
| Zero Days (Gibney) | 2016 | Documentary on Stuxnet; unprecedented reporting on Equation Group |
| We Are Legion | 2012 | Documentary on Anonymous; hactivism and online collective action |
| The Internet's Own Boy | 2014 | Aaron Swartz documentary; internet freedom and prosecutorial overreach |

---

## Hardware Hacking and Maker Culture

Hacker Hardware

| Device | Use Case | Skill Level |
|--------|----------|-------------|
| Raspberry Pi | DIY projects, network implants, security tools | Beginner |
| Arduino | Hardware prototyping, embedded systems, sensors | Beginner |
| HackRF One | SDR transmit/receive (1MHz-6GHz) | Intermediate |
| RTL-SDR | Receive-only SDR ($25) | Beginner |
| Flipper Zero | RFID/NFC/IR/Sub-GHz/BadUSB; Swiss army knife for hardware hacking | Beginner-Intermediate |
| GreatFET One | USB toolkit for hardware hacking and glitching | Advanced |
| ChipWhisperer | Power analysis side-channel attacks | Advanced |
| Proxmark3 | RFID/NFC research and cloning | Intermediate |
| USB Rubber Ducky | HID keystroke injection device | Beginner |
| WiFi Pineapple | WiFi MitM and pentesting | Intermediate |

Locksport
- The art and sport of picking locks non-destructively
- TOOOL (The Open Organisation Of Lockpickers): Global community, chapters worldwide
- LockPickingLawyer: Most popular locksport YouTube channel (18M+ subscribers)
- ALOA (Associated Locksmiths of America): Professional organization
- Locksport International (LSI): Competitive picking community
- Security pin sets, spool pins, serrated pins: progressive difficulty
- Resources: Deviant Ollam (physical security), r/lockpicking (subreddit with belt ranking system)

Ham Radio (Amateur Radio)
- Security relevance: Signal analysis, SDR, protocol reverse engineering background
- License path (US): Technician -> General -> Amateur Extra (FCC exams)
- Community: ARRL (American Radio Relay League), Hamvention (world's largest ham convention)
- Security-relevant activities: Packet radio, APRS tracking, satellite communications, emergency comms
- Callsign lookup: QRZ.com

---

## CTF Culture and Competitions

CTF Types
- Jeopardy style: Individual challenge categories (web, pwn, crypto, forensics, RE, misc): most common format
- Attack/Defense: Each team has a server to defend and attack others': dynamic, stressful, exciting
- King of the Hill: Own a server and maintain control while others try to take it
- Mixed: Some competitions combine elements

Top CTF Competitions

| Competition | Format | Difficulty | Why Notable |
|-------------|--------|------------|-------------|
| DEF CON CTF | Attack/Defense | Elite | World championship; most prestigious; teams qualify via other CTFs |
| PlaidCTF | Jeopardy | Elite | Plaid Parliament of Pwning; legendary challenges |
| Google CTF | Jeopardy | Hard | High-quality challenges; attracts global talent |
| picoCTF | Jeopardy | Beginner-Medium | Carnegie Mellon; best learning CTF; permanent challenge archive |
| pwn.college | Training | Progressive | ASU; best binary exploitation training with dojo structure |
| CyberDefenders | DFIR/Blue | Beginner-Hard | Blue team CTF; memory forensics, log analysis |
| Hack The Box | CTF-like labs | All levels | Continuous challenge platform; community write-ups after retire |

---

## Related Disciplines

- [physical-security.md](/disciplines/physical-security.md): Physical penetration testing, social engineering, access control assessments
- [hardware-security.md](/disciplines/hardware-security.md): PCB analysis, firmware extraction, JTAG/UART, embedded RE
- [iot-security.md](/disciplines/iot-security.md): IoT device security, embedded Linux, consumer device research
- [radio-frequency-security.md](/disciplines/radio-frequency-security.md): Professional RF security work, wireless protocol analysis
- [social-engineering.md](/disciplines/social-engineering.md): Human-layer attacks, pretexting, physical social engineering
