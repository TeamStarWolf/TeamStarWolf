# The Post-Quantum Migration in Practice: Finding Deprecated Cryptography and Deploying What Replaces It, 2023 to 2026

*A TeamStarWolf case study. Published 2 January 2027.*

[All case studies](/case-studies/README.md) · Related: [Post-Quantum Migration Reference](/POST_QUANTUM_MIGRATION_REFERENCE.md), [Cryptography Reference](/CRYPTOGRAPHY_REFERENCE.md), [Network Protocols Reference](/NETWORK_PROTOCOLS_REFERENCE.md), [Certificate Trust Incident Response Reference](/CERTIFICATE_TRUST_INCIDENT_RESPONSE_REFERENCE.md), [Cryptographic Discovery and PQC Readiness Assessment](/CRYPTOGRAPHIC_DISCOVERY_REFERENCE.md)

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Security architects, platform and PKI engineers, and risk and compliance owners planning a cryptographic migration

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 19 min (4,289 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You want an evidence-bounded account of what discovering deprecated cryptography and migrating to post-quantum actually takes, you need to separate key agreement from signatures, or you are scoping a cryptographic inventory and a migration plan

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Executive assessment](#executive-assessment), [3. Discovery is the gating problem, and harder than it sounds](#_3-discovery-is-the-gating-problem-and-harder-than-it-sounds), [7. What already works in the field: hybrid key agreement](#_7-what-already-works-in-the-field-hybrid-key-agreement)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Post-Quantum Migration Reference](/POST_QUANTUM_MIGRATION_REFERENCE.md), [Cryptography Reference](/CRYPTOGRAPHY_REFERENCE.md), [Network Protocols Reference](/NETWORK_PROTOCOLS_REFERENCE.md), [Certificate Trust Incident Response Reference](/CERTIFICATE_TRUST_INCIDENT_RESPONSE_REFERENCE.md), [Cryptographic Discovery and PQC Readiness Assessment](/CRYPTOGRAPHIC_DISCOVERY_REFERENCE.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

Key takeaways (reviewed 2027-01-02):

- Discovery, not algorithm choice, is the gating problem: the agencies say organizations are often unaware of how much cryptography they use. ([Executive assessment](#executive-assessment))
- Automated discovery tools may not find cryptography embedded inside products, so a complete inventory needs vendor answers too. ([3. Discovery is the gating problem, and harder than it sounds](#_3-discovery-is-the-gating-problem-and-harder-than-it-sounds))
- Hybrid post-quantum key agreement is already deployed at scale; one network reported it protecting over half of its human-initiated traffic by late 2025. ([7. What already works in the field: hybrid key agreement](#_7-what-already-works-in-the-field-hybrid-key-agreement))
- Signatures and certificates are the slower, costlier half; the federal plan schedules them a year after key establishment. ([8. What does not work yet: signatures, certificates and long-lived data](#_8-what-does-not-work-yet-signatures-certificates-and-long-lived-data))

<!-- meta:end -->

## Executive assessment
This study takes up a practical question: what would it take for an organization to discover all of its deprecated cryptography, and what will work once a quantum computer can break today's public-key cryptography? By the end of 2026 the public record gives a partial, evidence-based answer, and the two halves of the question have very different shapes.

The first half, discovery, is the harder one in this study's reading. The agencies that wrote the migration guidance say organizations are often unaware of the breadth of their dependence on public-key cryptography, and that automated discovery tools may not be able to find all of it. Both United States planning documents read here put discovery, not algorithm choice, in their first step. [1][2]

The second half has a concrete answer that keeps changing. The replacement algorithms exist as finished standards: ML-KEM, ML-DSA and SLH-DSA were published as federal standards in August 2024. [5] One layer of the migration, key agreement, is already deployed at scale: a large content-delivery network reported in October 2025 that post-quantum key agreement protected over half of its human-initiated traffic and called it "the new security baseline for the Internet." [8] The other layer, digital signatures and the certificate system that carries them, is slower, more costly in bytes, and scheduled later by design. [8][2]

The sources do not establish that any migration is finished, and the official timelines do not pretend otherwise. United States guidance of June 2026 requires federal agencies to move high-value assets and high-impact systems to post-quantum key establishment by the end of 2030 and to post-quantum signatures by the end of 2031, and M-26-15 places systems with highly sensitive data in the same phases. [2][3] The target for completing the federal migration as a whole is 2035, which IR 8547 traces to a 2022 national security memorandum and the June 2026 guidance carries forward. [2][4] NIST's own algorithm-retirement dates, meanwhile, changed inside this study's period: a late-December 2026 update moved several classical algorithms to earlier deadlines (section 6). [12]

This is a historical study built from primary sources. It does not inspect any named organization's inventory, scan a live environment, or certify that any system is compliant. It describes what the published record shows through December 2026.

## 1. Evidence and scope
The central sources are the government documents that define the migration and the vendor disclosures that show it happening. For the discovery and inventory playbook: the August 2023 CISA, NSA and NIST joint fact sheet. [1] For the United States deadlines and required actions: Office of Management and Budget Memorandum M-26-15 of June 2026 and the Executive Order it implements. [2][3] For the standards and the deprecation schedule: NIST's finalized standards of August 2024, NIST Internal Report 8547, finalized in October 2026, and NIST's revised Cryptographic Algorithm Transitions of December 2026 with a same-day US government joint statement. [4][5][12][13] For crypto-agility practice: NIST CSWP 39. [7] For a laboratory discovery and interoperability demonstration: the NIST National Cybersecurity Center of Excellence project. [6] For what is deployed in the field: the published rollouts by Cloudflare, Apple and Signal. [8][9][10]

The study read these documents and the stated figures in them. It did not read every volume of every practice guide in full, replay any measurement, scan a live environment, or test an implementation. Where a figure is a point-in-time measurement by one organization, the study keeps the date and the denominator rather than presenting a current worldwide total. The live adoption dashboards are not reproduced here; the percentages below are the dated snapshots the cited posts state.

In sections 2 to 10, each factual claim and each of the study's own readings carries an evidence grade; the executive assessment and the conclusion summarize them.

| Grade | Meaning in this study |
|---|---|
| Confirmed | Stated in a primary source named in the Sources list (a standards body, agency, or the vendor that shipped the change) |
| Reported | Stated by a secondary source, or a detail asserted by one party and not independently checked here |
| Inferred | A reading this study draws from the sources, labelled as analysis, not as a quotation |
| Demonstrated | Shown in a hands-on run; this study contains none and uses the label only to keep the vocabulary closed |

## 2. The threat that sets the clock: harvest now, decrypt later
The migration is not driven by an attack that has happened. It is driven by one that could, against data captured today. A sufficiently capable quantum computer, which M-26-15 calls a cryptographically relevant quantum computer (CRQC), would break the public-key algorithms that protect key exchange and digital signatures across the Internet. M-26-15 states that such a machine "is not yet known to exist" but that advances "may yield a CRQC in the coming decade." (Confirmed [2])

The consequence for planning is the pattern the fact sheet names "catch now, break later or harvest now, decrypt later": an adversary records encrypted traffic now and decrypts it once a capable machine exists. (Confirmed [1]) The deadline for any given dataset is therefore set by how long that data must stay secret, not by a known arrival date for the machine. Data that must remain confidential into the 2030s is already exposed if it crosses the network under classical key exchange today. This is why the guidance tells organizations to begin before the threat is concrete, and why key agreement, which protects confidentiality, moved first. (Inferred, from [1][2])

## 3. Discovery is the gating problem, and harder than it sounds
Both United States planning documents read here put the same task in their first step: find out where cryptography is used. The agencies are blunt about why this is difficult. Organizations, the fact sheet says, "are often unaware of the breadth of application and functional dependencies on public-key cryptography" within the products and services they run, "leading to a lack of visibility." (Confirmed [1])

The fact sheet says discovery tools should be used against three places where quantum-vulnerable algorithms hide: network protocols, assets on end-user systems and servers including applications and their libraries, and cryptographic code or dependencies in the software build pipeline. (Confirmed [1]) It then states the limit that makes a complete inventory so hard: discovery tools "may not be able to identify embedded cryptography used internally within products," so organizations should ask vendors for lists of the cryptography inside what they sell. (Confirmed [1]) A scanner can read a TLS handshake on the wire; it cannot see the algorithm a closed appliance uses to verify its own firmware. (Inferred, from [1])

By 2026 the government's own guidance had found that manual approaches were often insufficient. M-26-15 states that "manual approaches to discovery and management of cryptography are often insufficient" and tells agencies to automate discovery and feed the results into a central Cryptographic Bill of Materials, built with software composition analysis over software bills of materials, static and dynamic code analysis, and network scanners. (Confirmed [2]) Discovery, in other words, is not one scan. It is network inspection, endpoint and code analysis, a bill of materials, and vendor questionnaires for the parts the tools may not reach, maintained as a standing inventory rather than a one-time audit. (Inferred, from [1][2])

## 4. What a cryptographic inventory is for
An inventory is not a goal in itself; it is the input to prioritization. The fact sheet ties the inventory to risk assessment and says prioritization "should be given to high impact systems, industrial control systems (ICSs), and systems with long-term confidentiality/secrecy needs." (Confirmed [1]) For one of those three categories, long-term confidentiality, the ordering follows from the harvest-now threat in section 2: data that must stay secret longest is the most exposed to capture now and decryption later. (Inferred, from [1])

The United States put this into a phased schedule. M-26-15 requires each agency to submit a migration plan within 120 days and says the plan should treat migration as a multi-year effort in phases; the memorandum names five phases: strategy, planning and discovery in 2026 and 2027; pilots and early migration in 2027 and 2028; prioritized migration of high-value and high-impact systems to post-quantum key establishment through 2030; signature migration in 2031; and full migration by 2035. (Confirmed [2]) Discovery belongs to that first phase, alongside strategy and planning. The memorandum also tells agencies that systems "incapable of supporting PQC or hybrid cryptography must be identified and given priority for replacement or decommissioning", which makes the inventory the thing that surfaces the legacy that cannot be upgraded at all. (Confirmed [2])

## 5. The standards that define what works
"What works post-quantum" has, since August 2024, a precise meaning for approved cryptography. NIST published three standards that month: FIPS 203 for ML-KEM, a key-encapsulation mechanism for establishing shared keys; FIPS 204 for ML-DSA, a lattice-based digital signature scheme; and FIPS 205 for SLH-DSA, a hash-based signature scheme that rests on a different mathematical approach from ML-DSA and is meant as a backup. (Confirmed [5]) This study uses key agreement, key establishment and key exchange interchangeably for arriving at a shared secret; ML-KEM is the key-encapsulation mechanism that does it. A third signature standard, FN-DSA, is derived from the FALCON scheme NIST also selected and will be published as FIPS 206, still in development through 2026; separately, NIST selected HQC in March 2025 as a backup key-establishment mechanism, built on different mathematics from ML-KEM. (Confirmed [5])

The cost profile of these algorithms shapes the whole migration and is worth stating plainly, because it explains why the two halves of the migration move at different speeds. Key encapsulation with ML-KEM is close enough to classical key exchange in size to deploy widely, as the field deployments in section 7 bear out. (Inferred, from [8]) Signatures are heavier: M-26-15's own notes put ML-DSA signatures at roughly one to two kilobytes and SLH-DSA signatures at tens of kilobytes. (Confirmed [2]) A single kilobyte added to every signature is a small matter in one message and a large one in a protocol that sends several certificates and signatures in every connection setup. (Inferred, from [2])

## 6. The deadlines: NIST IR 8547 and the federal timeline
NIST set the retirement schedule for the old algorithms in Internal Report 8547, finalized on 27 October 2026. Its rule was short: NIST would "deprecate quantum-vulnerable public-key cryptography after 2030 and disallow its use under NIST standards and guidelines" after 2035, across RSA, finite-field and elliptic-curve Diffie-Hellman, ECDSA and EdDSA, at every key size. (Confirmed [4]) Deprecated means the algorithm may still be used while the data owner accepts the risk; disallowed means it is no longer permitted for the stated purpose. (Confirmed [4]) Elsewhere, including in this study's title, "deprecated cryptography" is used in the looser sense of the quantum-vulnerable algorithms being retired, not in this precise NIST status sense; under the current schedule RSA of 2048 bits or more and the larger curves remain acceptable through 2028. (Confirmed [12]) The final report contrasts its rule with NIST's earlier key-management guidance: SP 800-57 Part 1 had projected disallowing the 112-bit-strength public-key schemes on 1 January 2031, whereas IR 8547 deprecates all quantum-vulnerable key-establishment and signature algorithms after 2030 and disallows them after 2035, at every key size. (Confirmed [4])

Two months later, inside this study's period, NIST replaced these dates. Its Cryptographic Algorithm Transitions pages, updated 30 December 2026, state that their statuses and dates supersede the transition guidelines in SP 800-131A and IR 8547. (Confirmed [12]) Under the revised schedule, elliptic curves under 384 bits, P-256 and Ed25519 among them, are deprecated now and disallowed after 2027, with verifying signatures and recomputing keys for already-protected data kept as legacy use. RSA of 2048 bits or more, safe-prime finite-field Diffie-Hellman, P-384 and P-521 are deprecated after 2028. Quantum-vulnerable public-key algorithms are planned to be disallowed after 2032. (Confirmed [12]) A joint statement the same day from five US government bodies, itself a follow-up to a joint statement of 2 December 2026, lists the algorithms to prioritize for accelerated migration, P-256 and Ed25519 among them, citing recent mathematical findings. (Confirmed [13])

The federal deadlines are policy, not standards, and they are no longer uniformly tighter than NIST's schedule: NIST's 2027 date for P-256 and Ed25519 now falls before the Executive Order's 2030 key-establishment deadline. (Inferred, from [3][12]) Executive Order 14412 of 22 June 2026 directed an accelerated federal migration (Confirmed [3]), and M-26-15 of 24 June 2026 implemented it with the phases in section 4 and the goal of mitigating as much quantum risk as feasible by the end of 2030. Separately, and consistent with the earlier Executive Order 14306, M-26-15 requires agencies to support TLS 1.3 by 2 January 2030, on the reasoning that TLS 1.3 is foundational for deploying post-quantum cryptography at the network level and its handshake is well suited to a hybrid key exchange. (Confirmed [2]) These bind federal systems other than national security systems (Confirmed [2][3]); they are United States guidance, and this study did not compare other national schemes. An organization reads them as the most detailed public migration plan available, not as the only one.

## 7. What already works in the field: hybrid key agreement
The deployed reality of the migration is narrower and more advanced than the standards list suggests: one layer is largely done, and it is key agreement. The common pattern is hybrid, a classical algorithm and a post-quantum one combined so that, as M-26-15 puts it, breaking the result requires an attacker to break both. (Confirmed [2]) The post-quantum half varies by deployment and has changed over time: Cloudflare used CRYSTALS-Kyber from 2022 and moved to ML-KEM in 2024 (Confirmed [8]); OpenSSH's first default, in version 9.0, was the hybrid of Streamlined NTRU Prime and x25519, sntrup761x25519-sha512, with an ML-KEM hybrid becoming the default in 10.0 (Confirmed [11]); Signal and Apple both deployed Kyber, CRYSTALS-Kyber in Signal's post (Confirmed [9][10]). ML-KEM is the standard NIST derived from CRYSTALS-Kyber. (Confirmed [5])

The scale is real. Cloudflare reported in March 2024 that "nearly two percent" of its TLS 1.3 connections used post-quantum key agreement; by its October 2025 account, over half of its human-initiated traffic was post-quantum protected (a different denominator: the 2024 figure counted TLS 1.3 connections, the 2025 figure human-initiated traffic), and Cloudflare called post-quantum key agreement at that point "the new security baseline for the Internet." (Confirmed [8]) The rollout spanned servers and clients over several years: by Cloudflare's own account it enabled post-quantum key agreement server-side by default in October 2022, Chrome reached 10 percent of desktop users in November 2023, and Chrome turned it on by default on desktop in March 2024. (Reported [8])

Apple announced a protocol it calls PQ3 for iMessage on 21 February 2024, "a hybrid design that combines Elliptic Curve cryptography with post-quantum encryption" for key establishment and rekeying, using Kyber post-quantum keys, with rollout beginning in the iOS 17.4 release cycle. (Confirmed [9]) Signal deployed PQXDH, its post-quantum key-agreement handshake, in September 2023, mixing a classical exchange with the CRYSTALS-Kyber mechanism so that "an attacker must break both systems", and in October 2025 announced SPQR (Sparse Post Quantum Ratchet), extending post-quantum protection into its ongoing message ratchet with a staged rollout. (Confirmed [10]) Each of these protects confidentiality against the harvest-now threat, and each is key agreement, not authentication. (Inferred, from [8][9][10])

Two reasons this layer moved first run through the record: the point in section 2 that key agreement protects confidentiality against the harvest-now threat, and its low, mostly invisible cost. (Inferred, from [2][8]) In its October 2025 account Cloudflare relayed Chrome's measurement that deploying post-quantum key agreement had cost about a four percent increase in TLS handshake time, for an extra 1.1 kB from server to client and 1.2 kB from client to server. (Reported [8]) That is a price a network operator can pay with a software update. (Inferred, from [8])

## 8. What does not work yet: signatures, certificates and long-lived data
The authentication layer is the unfinished part, and the record is consistent about why. Cloudflare wrote in 2024 that "migration to post-quantum signatures is much more difficult, and will require more time." (Confirmed [8]) Apple's PQ3 keeps classical authentication: "iMessage continues to rely on classical cryptographic algorithms to authenticate the sender". (Confirmed [9]) The federal plan reflects the same gap by placing signature migration a full year after key establishment, in 2031. (Confirmed [2])

Three things make this half hard. First, size: section 5's kilobytes multiply across the several certificates and signatures in a connection setup, and Cloudflare's own experiments, which inflated the certificate chain to simulate post-quantum certificates, put the handshake slowdown at about 15 percent for roughly 9 kB of added data. (Confirmed [8]) The four percent Chrome reported earlier was for far less added data, about 2.3 kB; Cloudflare notes that Chrome's slowdown is in fact proportionally larger than its own 15 percent for 9 kB. (Reported [8])

Second, the certificate system: the certificates that carry public-key signatures on the web are issued by certificate authorities whose hardware, audits and the industry forum that governs them must all move together, which is why Cloudflare judged in 2024 that a post-quantum certificate from a public authority was "unlikely" before 2026, and wrote in October 2025 that it expected the first post-quantum certificates in 2026, and thought it unlikely they would be broadly available or trusted by all browsers before 2027. (Confirmed [8]) Third, the long tail that no handshake upgrade touches: data already encrypted and stored must be re-encrypted under new keys, and M-26-15 tells agencies to prioritize "re-encrypting long-lived sensitive data". (Confirmed [2]) Firmware signing, code signing, document signatures and the embedded cryptography inside appliances all live in this slower half. (Inferred, from [2])

## 9. Crypto-agility is the durable deliverable
The record treats this migration as one of several, not the last, and names the capability that outlasts it: crypto-agility, the ability to change algorithms without rebuilding systems. NIST devoted a whole publication to it, CSWP 39, finalized on 19 December 2025 and updated on 29 June 2026. (Confirmed [7]) M-26-15 lists measures that agility may require: cryptography selected in configuration rather than compiled into a binary, modern libraries such as OpenSSL 3.x into which new algorithm implementations can be plugged and selected through configuration, protocol negotiation that lets endpoints discover mutual support and refuse weak options to resist downgrade, and key-management systems and hardware security modules that can hold and generate both classical and post-quantum keys. (Confirmed [2]) The point an organization takes from this is that the deliverable is not a one-time swap to ML-KEM and ML-DSA. It is a system that can make the next swap cheaply, because hybrid deployment is explicitly a transition state. (Inferred, from [2]) M-26-15 calls the hybrid approach "an intricate and resource-intensive stopgap", not an end state. (Confirmed [2])

## 10. A case-specific reading for an organization
The documented record supports a concrete reading of what an organization's effort looks like. These are the study's inferences from the sources above, not a claim that any named organization performed these steps.

Begin with discovery and treat it as the long pole: run network, endpoint and code-level tools, build a Cryptographic Bill of Materials, and send vendor questionnaires for the embedded cryptography the tools may not see, because the inventory is only as complete as its weakest blind spot. (Inferred, from [1][2]) Prioritize by data secrecy lifetime and system criticality rather than by ease of upgrade, since the harvest-now threat rewards protecting long-lived secrets first. (Inferred, from [1]) Deploy hybrid key agreement where the software already supports it; by 2026 this is close to routine for modern TLS, SSH and messaging stacks (OpenSSH has defaulted to a post-quantum hybrid since version 9.0 and to mlkem768x25519-sha256 since 10.0), and carries a small, measured cost. (Inferred, from [8][11]) Treat signatures, the certificate chain and the re-encryption of stored data as a separate multi-year track, not a quick follow-on. (Inferred, from [2][8]) Record every temporary exception with a named owner and an end condition, so that a stopgap does not become the unrecorded permanent state. (Inferred, from [2])

What the record does not support is equally clear. It does not support a single "migration complete" date: M-26-15's last phase runs to 2035, while NIST now plans to disallow these algorithms after 2032. (Inferred, from [2][12]) It does not support a claim that any organization has discovered all of its cryptography, since the sources describe the inventory as hard and partial by nature. (Inferred, from [1]) And, as of October 2025, it does not support treating post-quantum signatures as a solved, deployed technology. (Inferred, from [8])

## 11. Conclusion and remaining research
Discovering an organization's deprecated cryptography and moving to what replaces it is, on the public record through 2026, two efforts on two clocks. Finding the cryptography is the gating problem, because so much of it may be invisible to the tools and embedded in products; the guidance answers it with automated discovery, a bill of materials and vendor engagement, maintained over years. Replacing it is largely done for one layer, hybrid key agreement. By late 2025 one major network reported post-quantum key agreement protecting over half of its human-initiated traffic, and called post-quantum key agreement at that point "the new security baseline for the Internet"; the same post put adoption across the top 100,000 domains near 39 percent and among the origins behind that network at 3.7 percent. The other layer, the signatures and certificates that carry authentication, is barely begun, and the plans themselves schedule it later.

The sources support precise statements about particular standards, deadlines and deployments. They do not establish that any organization holds a complete cryptographic inventory, that any migration is finished, or that any single worldwide adoption figure is current. This study avoids those claims. Further work could read the NCCoE interoperability and performance volume in full, compare the United States timeline with the schemes published by other national authorities, and examine a named environment's cryptographic inventory under authorization. None of those has been done here.

## Sources and reading scope

[1] CISA, NSA and NIST, "Quantum-Readiness: Migration to Post-Quantum Cryptography" (joint fact sheet), August 2023. Inventory, discovery-tool scope and limits, prioritization. https://www.cisa.gov/sites/default/files/2023-08/Quantum%20Readiness_Final_CLEAR_508c%20%283%29.pdf (PDF); resource page https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography

[2] Office of Management and Budget, Memorandum M-26-15, "Execution of the Migration to Post-Quantum Cryptography," 24 June 2026. Required actions, five-phase timeline, automation and CBOM, hybrid architecture, crypto-agility. https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf

[3] The White House, Executive Order "Securing the Nation Against Advanced Cryptographic Attacks," 22 June 2026. The order M-26-15 implements. https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/

[4] NIST Internal Report 8547, "Transition to Post-Quantum Cryptography Standards," final, 27 October 2026. Deprecation after 2030, disallowed after 2035, at every key size; its dates were superseded by [12] on 30 December 2026. https://csrc.nist.gov/pubs/ir/8547/final

[5] NIST, FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), 13 August 2024; the standardization page (FALCON, selected for the forthcoming FIPS 206 / FN-DSA, still in development) and the 11 March 2025 selection of HQC as a backup KEM. https://csrc.nist.gov/pubs/fips/203/final, https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization, NIST's news release of 13 August 2024 (the ML-DSA and SLH-DSA names, the hash-based backup role of FIPS 205, and FN-DSA as the forthcoming FIPS 206) https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards and https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption

[6] NIST National Cybersecurity Center of Excellence, "Migration to Post-Quantum Cryptography" project, NIST SP 1800-38: Volume A (April 2023) and the "Quantum Readiness: Cryptographic Discovery" and "Quantum Readiness: Testing Draft Standards for Interoperability and Performance" volumes (December 2023 preliminary drafts). Discovery functional test plan and interoperability testing. https://csrc.nist.gov/pubs/sp/1800/38/iprd-(1)

[7] NIST CSWP 39upd1, "Considerations for Achieving Crypto Agility: Strategies and Practices," 19 December 2025 (includes updates as of 29 June 2026). https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final

[8] Cloudflare, "The state of the post-quantum Internet," 5 March 2024, and "State of the post-quantum Internet in 2025," 28 October 2025. Adoption figures for key agreement, handshake cost, and the slower path for signatures and certificates. https://blog.cloudflare.com/pq-2024/ and https://blog.cloudflare.com/pq-2025/

[9] Apple Security Engineering and Architecture, "iMessage with PQ3: The new state of the art in quantum-secure messaging at scale," 21 February 2024. Hybrid key establishment; classical authentication retained. https://security.apple.com/blog/imessage-pq3/

[10] Signal, "Quantum Resistance and the Signal Protocol" (PQXDH), 19 September 2023, and "Signal Protocol and Post-Quantum Ratchets" (SPQR), 2 October 2025. Hybrid key agreement in the handshake and the ratchet. https://signal.org/blog/pqxdh/ and https://signal.org/blog/spqr/

[11] OpenSSH, "OpenSSH: Post-Quantum Cryptography" (pq.html), and the OpenSSH 9.0 release notes, which describe the default as the hybrid of Streamlined NTRU Prime and x25519. Post-quantum hybrid key agreement the default since OpenSSH 9.0 (sntrup761x25519-sha512); mlkem768x25519-sha256 the default since 10.0. https://www.openssh.org/pq.html (the .com address redirects to it) and https://www.openssh.org/txt/release-9.0

[12] NIST, "Cryptographic Algorithm Transitions," overview and per-algorithm timelines, updated 30 December 2026. Its statuses and dates supersede SP 800-131A and IR 8547. https://csrc.nist.gov/projects/crypto-transitions and https://csrc.nist.gov/projects/crypto-transitions/timelines

[13] Office of the Director of National Intelligence, Office of the National Cyber Director, NSA, CISA and NIST, "USG Follow-Up Joint Statement on Post Quantum Cryptography," 30 December 2026. Algorithms named for accelerated migration. https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography

---

*This is a historical, source-based study, not a live assessment of any organization's cryptography or a compliance certificate. Dates, figures and quotations are drawn from the primary sources above. The three United States government documents, [1], [2] and [4], are published as PDFs and were read in full during independent review on 2 January 2027; the remaining sources were read on the web. NIST's 13 August 2024 news release (added under [5]), sources [11], [12] and [13], and the late-December 2026 NIST schedule change were added and first read on 2 January 2027. Adoption figures are point-in-time measurements by the organizations that reported them.*
