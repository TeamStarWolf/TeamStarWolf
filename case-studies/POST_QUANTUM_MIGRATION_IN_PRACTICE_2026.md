# The Post-Quantum Migration in Practice: Finding Deprecated Cryptography and Deploying What Replaces It, 2023 to 2026

*A TeamStarWolf case study. Published 31 December 2026.*

[All case studies](/case-studies/README.md) · Related: [Post-Quantum Migration Reference](/POST_QUANTUM_MIGRATION_REFERENCE.md), [Cryptography Reference](/CRYPTOGRAPHY_REFERENCE.md), [Network Protocols Reference](/NETWORK_PROTOCOLS_REFERENCE.md), [Certificate Trust Incident Response Reference](/CERTIFICATE_TRUST_INCIDENT_RESPONSE_REFERENCE.md)

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Security architects, platform and PKI engineers, and risk and compliance owners planning a cryptographic migration

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 14 min (3,173 words at 230 words a minute)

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

[Post-Quantum Migration Reference](/POST_QUANTUM_MIGRATION_REFERENCE.md), [Cryptography Reference](/CRYPTOGRAPHY_REFERENCE.md), [Network Protocols Reference](/NETWORK_PROTOCOLS_REFERENCE.md), [Certificate Trust Incident Response Reference](/CERTIFICATE_TRUST_INCIDENT_RESPONSE_REFERENCE.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

Key takeaways (reviewed 2026-12-31):

- Discovery, not algorithm choice, is the gating problem: the agencies say organizations cannot see all the cryptography they use. ([Executive assessment](#executive-assessment))
- Automated discovery tools cannot find embedded cryptography inside products, so a complete inventory needs vendor answers too. ([3. Discovery is the gating problem, and harder than it sounds](#_3-discovery-is-the-gating-problem-and-harder-than-it-sounds))
- Hybrid key agreement with ML-KEM is already deployed at scale; one network reported it at roughly half of connections by late 2025. ([7. What already works in the field: hybrid key agreement](#_7-what-already-works-in-the-field-hybrid-key-agreement))
- Signatures and certificates are the slower, costlier half; the federal plan schedules them a year after key establishment. ([8. What does not work yet: signatures, certificates and long-lived data](#_8-what-does-not-work-yet-signatures-certificates-and-long-lived-data))

<!-- meta:end -->

## Executive assessment
"What would it take for an organization to discover all of its deprecated cryptography, and what will work after quantum computers?" By the end of 2026 the public record gives a partial, evidence-based answer, and the two halves of the question have very different shapes.

The first half, discovery, is the harder one. The agencies that wrote the migration guidance say plainly that organizations do not know where they use public-key cryptography, and that automated tools cannot find all of it. Discovery, not algorithm choice, is the gate every published plan puts first. [1][2]

The second half has a concrete answer that keeps changing. The replacement algorithms exist as finished standards: ML-KEM, ML-DSA and SLH-DSA were published as federal standards in August 2024. [5] One layer of the migration, key agreement, is already deployed at scale: a large content-delivery network reported in October 2025 that post-quantum key agreement had reached roughly half of its connections and called it the new security baseline for the Internet. [8] The other layer, digital signatures and the certificate system that carries them, is slower, more costly in bytes, and years behind by design. [8][2]

No organization has finished, and the official timelines do not pretend otherwise. United States guidance of June 2026 sets its most sensitive systems a goal of post-quantum key establishment by the end of 2030, post-quantum signatures by the end of 2031, and full migration by 2035. [2][4]

This is a historical study built from primary sources. It does not inspect any named organization's inventory, scan a live environment, or certify that any system is compliant. It describes what the published record shows through December 2026.

## 1. Evidence and scope
The central sources are the government documents that define the migration and the vendor disclosures that show it happening. For the discovery and inventory playbook: the August 2023 CISA, NSA and NIST joint fact sheet. [1] For the United States deadlines and required actions: Office of Management and Budget Memorandum M-26-15 of June 2026 and the Executive Order it implements. [2][3] For the standards and the deprecation schedule: NIST's finalized standards of August 2024 and NIST Internal Report 8547, finalized in October 2026. [4][5] For crypto-agility practice: NIST CSWP 39. [7] For what is deployed: the NIST National Cybersecurity Center of Excellence demonstration project [6] and the published rollouts by Cloudflare, Apple and Signal. [8][9][10]

The study read these documents and the stated figures in them. It did not read every volume of every practice guide in full, replay any measurement, scan a live environment, or test an implementation. Where a figure is a point-in-time measurement by one organization, the study keeps the date and the denominator rather than presenting a current worldwide total. The live adoption dashboards are not reproduced here; the percentages below are the dated snapshots the cited posts state.

Claims carry an evidence grade.

| Grade | Meaning in this study |
|---|---|
| Confirmed | Stated in a primary source named in the Sources list (a standards body, agency, or the vendor that shipped the change) |
| Reported | Stated by a secondary source, or a detail asserted by one party and not independently checked here |
| Inferred | A reading this study draws from the sources, labelled as analysis, not as a quotation |
| Demonstrated | Shown in a hands-on run; this study contains none and uses the label only to keep the vocabulary closed |

## 2. The threat that sets the clock: harvest now, decrypt later
The migration is not driven by an attack that has happened. It is driven by one that could, against data captured today. A sufficiently capable quantum computer, which the agencies call a cryptographically relevant quantum computer, would break the public-key algorithms that protect key exchange and digital signatures across the Internet. M-26-15 states that such a machine "is not yet known to exist" but that advances "may yield a CRQC in the coming decade." (Confirmed [2])

The consequence for planning is the pattern the fact sheet names "catch now, break later or harvest now, decrypt later": an adversary records encrypted traffic now and decrypts it once a capable machine exists. (Confirmed [1]) The deadline for any given dataset is therefore set by how long that data must stay secret, not by a known arrival date for the machine. Data that must remain confidential into the 2030s is already exposed if it crosses the network under classical key exchange today. This is why the guidance tells organizations to begin before the threat is concrete, and why key agreement, which protects confidentiality, moved first.

## 3. Discovery is the gating problem, and harder than it sounds
Every published plan starts in the same place: find out where cryptography is used. The agencies are blunt about why this is difficult. Organizations, the fact sheet says, "are often unaware of the breadth of application and functional dependencies on public-key cryptography" within the products and services they run, "leading to a lack of visibility." (Confirmed [1])

The fact sheet directs that discovery tools be used against three places where quantum-vulnerable algorithms hide: network protocols, assets on end-user systems and servers including applications and their libraries, and cryptographic code or dependencies in the software build pipeline. (Confirmed [1]) It then states the limit that makes a complete inventory so hard: discovery tools "may not be able to identify embedded cryptography used internally within products," so organizations must ask vendors for lists of the cryptography inside what they sell. (Confirmed [1]) A scanner can read a TLS handshake on the wire; it cannot see the algorithm a closed appliance uses to verify its own firmware.

By 2026 the government's own guidance had concluded that hand work would not scale. M-26-15 states that "manual approaches to discovery and management of cryptography are often insufficient" and tells agencies to automate discovery and feed the results into a central Cryptographic Bill of Materials, built with software composition analysis over software bills of materials, static and dynamic code analysis, and network scanners. (Confirmed [2]) Discovery, in other words, is not one scan. It is network inspection, endpoint and code analysis, a bill of materials, and vendor questionnaires for the parts no tool can reach, maintained as a standing inventory rather than a one-time audit.

## 4. What a cryptographic inventory is for
An inventory is not a goal in itself; it is the input to prioritization. The fact sheet ties the inventory to risk assessment and says prioritization "should be given to high impact systems, industrial control systems, and systems with long-term confidentiality/secrecy needs." (Confirmed [1]) The ordering follows from the harvest-now threat in section 2: the systems to move first are the ones whose data stays sensitive longest, not simply the ones that are easiest to upgrade.

The United States put this into a phased schedule. M-26-15 requires each agency to treat migration as a multi-year effort and names five phases: strategy, planning and discovery in 2026 and 2027; pilots and early migration in 2027 and 2028; prioritized migration of high-value and high-impact systems to post-quantum key establishment through 2030; signature migration in 2031; and full migration by 2035. (Confirmed [2]) Discovery occupies the whole first phase. The memorandum also tells agencies that systems "incapable of supporting PQC or hybrid cryptography must be identified and given priority for replacement or decommissioning," which makes the inventory the thing that surfaces the legacy that cannot be upgraded at all. (Confirmed [2])

## 5. The standards that define what works
"What works post-quantum" has, since August 2024, a precise meaning for approved cryptography. NIST published three standards that month: FIPS 203 for ML-KEM, a key-encapsulation mechanism for establishing shared keys; FIPS 204 for ML-DSA, a lattice-based digital signature scheme; and FIPS 205 for SLH-DSA, a hash-based signature scheme kept as a conservative alternative that does not rest on lattice assumptions. (Confirmed [5]) A fourth signature standard based on FN-DSA was still in development through 2026, and HQC was selected as a backup key-establishment mechanism built on different mathematics from ML-KEM. (Confirmed [5])

The cost profile of these algorithms shapes the whole migration and is worth stating plainly, because it explains why the two halves of the migration move at different speeds. Key encapsulation with ML-KEM is close enough to classical key exchange in size to deploy widely. Signatures are heavier: M-26-15's own notes put ML-DSA signatures at roughly one to two kilobytes and SLH-DSA signatures at tens of kilobytes. (Confirmed [2]) A single kilobyte added to every signature is a small matter in one message and a large one in a protocol that sends several certificates and signatures in every connection setup.

## 6. The deadlines: NIST IR 8547 and the federal timeline
NIST set the retirement schedule for the old algorithms in Internal Report 8547, finalized on 27 October 2026. Its rule is short: NIST will "deprecate quantum-vulnerable public-key cryptography after 2030 and disallow its use under NIST standards and guidelines" after 2035, across RSA, finite-field and elliptic-curve Diffie-Hellman, ECDSA and EdDSA, at every key size. (Confirmed [4]) Deprecated means the algorithm may still be used while the data owner accepts the risk; disallowed means it is no longer permitted for the stated purpose. The final report widened the 2030 deprecation from the 112-bit algorithms alone, which was the draft's scope, to every key size. (Confirmed [4])

The federal deadlines are tighter than NIST's general schedule and are policy, not standards. The Executive Order of 22 June 2026 directed an accelerated federal migration, and M-26-15 of 24 June 2026 implemented it with the phases in section 4, the goal of mitigating as much quantum risk as feasible by the end of 2030, and a requirement that agencies support TLS 1.3 by 2 January 2030 because its handshake is the vehicle for hybrid key exchange. (Confirmed [2][3]) These bind federal systems other than national security systems; they are United States guidance, and other national schemes differ in their choices and dates. An organization reads them as the most detailed public migration plan available, not as the only one.

## 7. What already works in the field: hybrid key agreement
The deployed reality of the migration is narrower and more advanced than the standards list suggests: one layer is largely done, and it is key agreement. The pattern everywhere is hybrid, a classical algorithm and a post-quantum one combined so that, as M-26-15 puts it, breaking the result requires an attacker to break both. (Confirmed [2]) The post-quantum half is ML-KEM, formerly called Kyber.

The scale is real. Cloudflare, which carries a large share of Internet traffic, reported in March 2024 that "nearly two percent" of its TLS 1.3 connections used post-quantum key agreement; by its October 2025 account that figure had grown to roughly half of connections, which it called "the new security baseline for the Internet." (Confirmed [8]) Messaging and browser vendors made the same move. Apple shipped a protocol it calls PQ3 for iMessage in February 2024, "a hybrid design that combines Elliptic Curve cryptography with post-quantum encryption" for key establishment and rekeying. (Confirmed [9]) Signal deployed PQXDH in September 2023, mixing a classical exchange with the CRYSTALS-Kyber mechanism so that "an attacker must break both systems," and in October 2025 extended post-quantum protection into its ongoing message ratchet. (Confirmed [10]) Each of these protects confidentiality against the harvest-now threat, and each is key agreement, not authentication.

The reason this layer moved first is that it is cheap and invisible to users. Cloudflare reported that enabling post-quantum key agreement cost roughly a four percent increase in handshake time for about a kilobyte of extra data in each direction. (Confirmed [8]) That is a price a network operator can pay silently with a software update.

## 8. What does not work yet: signatures, certificates and long-lived data
The authentication layer is the unfinished part, and the record is consistent about why. Cloudflare wrote in 2024 that "migration to post-quantum signatures is much more difficult, and will require more time." (Confirmed [8]) Apple's PQ3 keeps classical authentication: "iMessage continues to rely on classical cryptographic algorithms to authenticate the sender." (Confirmed [9]) The federal plan reflects the same gap by placing signature migration a full year after key establishment, in 2031. (Confirmed [2])

Three things make signatures hard. First, size: section 5's kilobytes multiply across the several certificates and signatures in a connection setup, and Cloudflare estimated that moving its signatures to ML-DSA would cost a handshake slowdown several times larger than the one it already pays for key agreement. (Confirmed [8]) Second, the certificate system: public-key signatures in the web are issued by certificate authorities whose hardware, audits and the industry forum that governs them must all move together, which is why Cloudflare judged in 2024 that a post-quantum certificate from a public authority was "unlikely" before 2026. (Confirmed [8]) Third, the long tail that no handshake upgrade touches: data already encrypted and stored must be re-encrypted under new keys, and M-26-15 tells agencies to prioritize "re-encrypting long-lived sensitive data." (Confirmed [2]) Firmware signing, code signing, document signatures and the embedded cryptography inside appliances all live in this slower half.

## 9. Crypto-agility is the durable deliverable
The record treats this migration as one of several, not the last, and names the capability that outlasts it: crypto-agility, the ability to change algorithms without rebuilding systems. NIST devoted a whole publication to it, CSWP 39, in June 2026. (Confirmed [7]) M-26-15 is specific about what agility requires in practice: cryptography selected in configuration rather than compiled into a binary, modern libraries such as OpenSSL 3.x that load algorithm providers at runtime, protocol negotiation that lets endpoints discover mutual support and refuse weak options to resist downgrade, and key-management systems and hardware security modules that can hold and generate both classical and post-quantum keys. (Confirmed [2]) The point an organization takes from this is that the deliverable is not a one-time swap to ML-KEM and ML-DSA. It is a system that can make the next swap cheaply, because hybrid deployment is explicitly a transition state. M-26-15 calls the hybrid approach "an intricate and resource-intensive stopgap," not an end state. (Confirmed [2])

## 10. A case-specific reading for an organization
The documented record supports a concrete reading of what an organization's effort looks like. These are the study's inferences from the sources above, not a claim that any named organization performed these steps.

Begin with discovery and treat it as the long pole: run network, endpoint and code-level tools, build a Cryptographic Bill of Materials, and send vendor questionnaires for the embedded cryptography the tools cannot see, because the inventory is only as complete as its weakest blind spot. (Inferred, from [1][2]) Prioritize by data secrecy lifetime and system criticality rather than by ease of upgrade, since the harvest-now threat rewards protecting long-lived secrets first. (Inferred, from [1]) Deploy hybrid key agreement where the software already supports it; by 2026 this is close to routine for modern TLS, SSH and messaging stacks and carries a small, measured cost. (Confirmed [8], applied as Inferred) Treat signatures, the certificate chain and the re-encryption of stored data as a separate multi-year track, not a quick follow-on. (Inferred, from [2][8]) Record every temporary exception with a named owner and an end condition, so that a stopgap does not become the unrecorded permanent state. (Inferred)

What the record does not support is equally clear. It does not support a single "migration complete" date; the government has given itself until 2035. (Confirmed [2]) It does not support a claim that any organization has discovered all of its cryptography, since the sources describe the inventory as hard and partial by nature. (Confirmed [1]) And it does not support treating post-quantum signatures as a solved, deployed technology in 2026. (Confirmed [8])

## 11. Conclusion and remaining research
Discovering an organization's deprecated cryptography and moving to what replaces it is, on the public record through 2026, two efforts on two clocks. Finding the cryptography is the gating problem, because so much of it is invisible to the tools and embedded in products; the guidance answers it with automated discovery, a bill of materials and vendor engagement, maintained over years. Replacing it is already done for one layer, hybrid key agreement with ML-KEM, which reached the Internet's baseline for confidentiality by 2025, and barely begun for another, the signatures and certificates that carry authentication, which the plans themselves schedule later.

The sources support precise statements about particular standards, deadlines and deployments. They do not establish that any organization holds a complete cryptographic inventory, that any migration is finished, or that any single worldwide adoption figure is current. This study avoids those claims. Further work could read the NCCoE interoperability and performance volume in full, compare the United States timeline with the schemes published by other national authorities, and examine a named environment's cryptographic inventory under authorization. None of those has been done here.

## Sources and reading scope

[1] CISA, NSA and NIST, "Quantum-Readiness: Migration to Post-Quantum Cryptography" (joint fact sheet), August 2023. Inventory, discovery-tool scope and limits, prioritization. https://www.cisa.gov/sites/default/files/2023-08/Quantum%20Readiness_Final_CLEAR_508c%20%283%29.pdf

[2] Office of Management and Budget, Memorandum M-26-15, "Execution of the Migration to Post-Quantum Cryptography," 24 June 2026. Required actions, five-phase timeline, automation and CBOM, hybrid architecture, crypto-agility. https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf

[3] The White House, Executive Order "Securing the Nation Against Advanced Cryptographic Attacks," 22 June 2026. The order M-26-15 implements. https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/

[4] NIST Internal Report 8547, "Transition to Post-Quantum Cryptography Standards," final, 27 October 2026. Deprecation after 2030, disallowed after 2035, at every key size. https://csrc.nist.gov/pubs/ir/8547/final

[5] NIST, FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), 13 August 2024; NIST post-quantum cryptography program for FN-DSA and HQC status. https://csrc.nist.gov/pubs/fips/203/final and https://www.nist.gov/pqc

[6] NIST National Cybersecurity Center of Excellence, "Migration to Post-Quantum Cryptography" project, NIST SP 1800-38: Volume A (April 2023) and the "Quantum Readiness: Cryptographic Discovery" and "Testing Draft Standards for Interoperability and Performance" volumes (December 2023 preliminary drafts), developed with industry contributors. Discovery functional test plan and interoperability testing. https://csrc.nist.gov/pubs/sp/1800/38/iprd

[7] NIST CSWP 39, "Considerations for Achieving Cryptographic Agility: Strategies and Practices," final, 29 June 2026. https://csrc.nist.gov/pubs/cswp/39/considerations-for-achieving-cryptographic-agility/final

[8] Cloudflare, "The state of the post-quantum Internet," 5 March 2024, and "State of the post-quantum Internet in 2025," 28 October 2025. Adoption figures for key agreement, handshake cost, and the slower path for signatures and certificates. https://blog.cloudflare.com/pq-2024/ and https://blog.cloudflare.com/pq-2025/

[9] Apple Security Engineering and Architecture, "iMessage with PQ3," 21 February 2024. Hybrid key establishment; classical authentication retained. https://security.apple.com/blog/imessage-pq3/

[10] Signal, "Quantum Resistance and the Signal Protocol" (PQXDH), 19 September 2023, and "Signal Protocol and Post-Quantum Ratchets" (SPQR), 2 October 2025. Hybrid key agreement in the handshake and the ratchet. https://signal.org/blog/pqxdh/ and https://signal.org/blog/spqr/

---

*This is a historical, source-based study, not a live assessment of any organization's cryptography or a compliance certificate. Dates, figures and quotations are drawn from the primary sources above and were read on 31 December 2026; adoption figures are point-in-time measurements by the organizations that reported them.*
