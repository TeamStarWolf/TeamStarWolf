# Cryptographic Discovery and PQC Readiness Assessment

> A hands-on toolkit for finding what cryptography a system actually uses and judging how far it is from post-quantum readiness, with runnable commands for the main places cryptography hides and a rule for reading each result against the NIST, federal, and CNSA 2.0 transition dates.

The post-quantum program begins with a question this page answers at the command line: what cryptography is running here, and how exposed is it? The [Post-Quantum Migration Reference](/POST_QUANTUM_MIGRATION_REFERENCE.md) covers the program itself (risk framing, the standards status board, government timelines, crypto-agility, PKI impact, and governance), and the [Cryptography Reference](/CRYPTOGRAPHY_REFERENCE.md) covers the algorithm internals and the OpenSSL key-management cookbook. This page is the assessment layer between them: the commands that turn "we should migrate" into a measured inventory, and the rule for reading each result. It does not restate the standards; it ties every finding to them.

Related: [Post-Quantum Migration Reference](/POST_QUANTUM_MIGRATION_REFERENCE.md), [Cryptography Reference](/CRYPTOGRAPHY_REFERENCE.md), [Certificate Trust Incident Response](/CERTIFICATE_TRUST_INCIDENT_RESPONSE_REFERENCE.md), [Hardware Security Reference](/HARDWARE_SECURITY_REFERENCE.md), [Secrets Management Reference](/SECRETS_MANAGEMENT_REFERENCE.md), [Network Protocols Reference](/NETWORK_PROTOCOLS_REFERENCE.md)

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Security engineers, PKI and platform owners, and assessors running a cryptographic inventory

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 14 min (3,166 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are running a cryptographic discovery or inventory, you need to know what cryptography a system actually uses and how exposed it is to a quantum computer, or you are turning a post-quantum migration charter into a measured command-line inventory

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[How to read a cryptographic finding](#how-to-read-a-cryptographic-finding), [TLS and SSL](#tls-and-ssl), [Code, dependencies, and the CBOM](#code-dependencies-and-the-cbom)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, added, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Post-Quantum Migration Reference](POST_QUANTUM_MIGRATION_REFERENCE.md), [Cryptography Reference](CRYPTOGRAPHY_REFERENCE.md), [Certificate Trust Incident Response Reference](CERTIFICATE_TRUST_INCIDENT_RESPONSE_REFERENCE.md), [Hardware Security Reference](HARDWARE_SECURITY_REFERENCE.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Added</th><td>

2026-12-31 ([#597](https://github.com/TeamStarWolf/TeamStarWolf/pull/597))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<details class="tsw-meta-which"><summary>Which page should I read? This page is one of 2 on post-quantum cryptography readiness.</summary>

| Page | Read it for |
|---|---|
| Cryptographic Discovery and PQC Readiness Assessment (this page) | The hands-on assessment: runnable commands to discover what cryptography is in use at each layer and judge how far each system is from post-quantum readiness. |
| [Post-Quantum Migration Reference](/POST_QUANTUM_MIGRATION_REFERENCE.md) | The migration program: harvest-now-decrypt-later risk, the standards status board, the government timelines, crypto-agility, PKI impact, and program governance. |

</details>

<!-- meta:end -->

---

## How to read a cryptographic finding

Every command on this page returns an algorithm, a key type, a protocol group, or a certificate. The PQC verdict for each one follows a short rule: quantum breaks the *public-key* algorithms through Shor's algorithm, while symmetric ciphers and hashes keep a usable margin under Grover's algorithm. So the first question for any finding is whether it is public-key, the second is how long the data it protects must stay secret, and the third is which deadline applies to the system it runs on.

| Finding | PQC verdict | Deadline that applies |
|---|---|---|
| RSA, DH, ECDH key establishment | Quantum-vulnerable, and breakable retroactively against recorded traffic (harvest now, decrypt later) | Migrate key establishment first. NIST's transition schedule (revised 30 December 2026; it supersedes the dates in IR 8547): elliptic curves under 384 bits, P-256 among them, are deprecated now and disallowed for new key establishment after 2027; RSA of 2048 bits or more, safe-prime finite-field DH, P-384, and P-521 are deprecated after 2028; quantum-vulnerable public-key algorithms are planned to be disallowed after 2032. A disallowed classical scheme may still be one input to an approved hybrid whose other input is an approved scheme such as ML-KEM. Executive Order 14412 sets 2030 for key establishment on federal high-value assets and high-impact systems; CNSA 2.0 sets its own dates for National Security Systems |
| ECDSA, EdDSA, RSA signatures | Quantum-vulnerable. A signature cannot be forged retroactively, so recorded traffic is not exposed, but the US government's joint statement of 30 December 2026 puts P-256 and Ed25519 on an accelerated timeline, citing recent mathematical findings that put some traditional public-key cryptography at risk | NIST's revised schedule: ECDSA on P-256 and Ed25519 are deprecated now and disallowed for signing after 2027 (verifying existing signatures stays allowed as legacy use); RSA of 2048 bits or more and ECDSA on P-384 and P-521 are deprecated after 2028 and planned to be disallowed after 2032. Executive Order 14412 sets 2031 for signatures on federal high-value assets and high-impact systems. Long-lived signing keys go earlier (below) |
| Firmware, software, or root-CA signing keys with a decade-scale life | Quantum-vulnerable, and the key must still be trusted when a quantum computer exists | Jumps the queue: migrate early, alongside key establishment |
| AES-128 | Acceptable; Grover halves the effective strength, so prefer AES-256 for long-lived data | CNSA 2.0 requires AES-256 for National Security Systems |
| AES-256, SHA-384, SHA-512 | Post-quantum-appropriate; symmetric and hash primitives keep their margin | No migration needed on cryptographic grounds |
| SHA-1, MD5, 3DES, RC4, export ciphers | Already deprecated or broken, a pre-quantum problem | Fix regardless of the PQC program |
| ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), a hybrid group such as X25519MLKEM768 | Post-quantum-ready | Record it as migrated and move on |

Two habits keep an assessment honest. Record the *negotiated* algorithm, not just the supported one: a server that offers a hybrid group still runs classical key exchange with every client that does not ask for it, and only telemetry shows which actually ran. And separate the payload cipher from the key establishment: a database encrypted with AES-256 whose key was distributed over an RSA-wrapped channel is a key-establishment exposure, not a payload one.

The parameter-set choices (ML-KEM-768 versus ML-KEM-1024, ML-DSA-65 versus ML-DSA-87) and the wider program timeline are in the [Post-Quantum Migration Reference](/POST_QUANTUM_MIGRATION_REFERENCE.md); the sources for the dates in the table above are listed under Sources below.

---

## Set up the assessment host

Run discovery only against systems you are authorized to assess. The probes below are read-only, but TLS and SSH scanners open real connections and a certificate loop can be noisy against a large estate, so scope the target list and keep it inside the engagement. Keep every report and CBOM outside the directory you scan, and strip or redact any credential a scan surfaces before the output reaches a log or a ticket.

A working toolset on Debian or Ubuntu:

```bash
# TLS and SSH probes; jq is needed later by the CBOMkit installer
sudo apt install -y openssl nmap sslscan ssh-audit jq
# testssl.sh is a self-contained script; pin to a release tag and
# run it from the clone as ./testssl.sh/testssl.sh
git clone --depth 1 --branch v3.2.5 \
  https://github.com/testssl/testssl.sh.git
# confirm OpenSSL 3.5 or newer, which ships ML-KEM and the hybrid groups
openssl version
```

On macOS, `brew install openssl@4 nmap sslscan ssh-audit testssl jq`
covers the same set and puts `testssl.sh` on the PATH. The CBOM tooling is installed in its own section below.

Check tool versions before trusting a negative result. `sslscan` added post-quantum groups in 2.2.0 and hybrid key-exchange groups in 2.2.1, fixed a broken TLS 1.3 ClientHello in 2.2.4, and from 2.2.5 detects servers that offer only pure ML-KEM or SecP-curve ML-KEM groups; the Debian 13 package is 2.1.5. `ssh-audit` recognizes `mlkem768x25519-sha256` from 3.3.0, warns on every key exchange that is not post-quantum from 3.9.0, and warns on host keys that are not post-quantum from 4.0.0; the Ubuntu 24.04 package is 3.1.0. `nmap` updated its TLS library for newer TLS 1.3 cipher suites, post-quantum ones included, in 7.98. The `-groups X25519MLKEM768` probe needs OpenSSL 3.5, and the Ubuntu 24.04 package is 3.0.13. An older tool can make a server that offers a hybrid group look classical, so where the packaged version is older, install a current release from the project.

---

## TLS and SSL

TLS carries most of an estate's key establishment and nearly all of its public-facing certificates, so it is where an assessment starts. Three things matter for PQC: the key-exchange group that was negotiated, the certificate's signature algorithm and public-key type, and whether the certificate's validity runs past the migration horizon.

Confirm whether a server negotiates a hybrid group, and read the certificate it presents:

```bash
# Does the server negotiate a post-quantum hybrid group?
# OpenSSL 3.5+ prints "Negotiated TLS1.3 group: X25519MLKEM768" when it
# does. A failed handshake prints "group: <NULL>" on 3.5 and 3.6 and
# "group NID: 0" on 4.x, so match the group name: no output means the
# group was not negotiated, or this OpenSSL is older than 3.5
openssl s_client -connect example.com:443 \
  -groups X25519MLKEM768 </dev/null 2>/dev/null \
  | grep "group: X25519MLKEM768"

# Read the leaf certificate's signature and public-key algorithms
echo | openssl s_client -connect example.com:443 2>/dev/null \
  | openssl x509 -noout -text \
  | grep -iE "issuer:|subject:|signature alg|public key alg|not after"
```

Enumerate protocols and cipher suites, and read the certificate, with a scanner:

```bash
# Protocol versions, cipher suites, and a grade per suite
nmap --script ssl-enum-ciphers -p 443 example.com

# Protocols, ciphers, key-exchange groups, and the certificate
sslscan --show-certificate example.com:443

# Server defaults and certificate details (-S), plus the curves,
# DH groups, and KEMs the server offers (-f)
./testssl.sh/testssl.sh --server-defaults --fs example.com
```

Reading the result: a leaf or chain certificate whose signature algorithm is `sha256WithRSAEncryption` or `ecdsa-with-SHA256`, or whose public key is RSA or an elliptic curve, is quantum-vulnerable and counts under the signature line of the rubric. A key-exchange group of `x25519`, `secp256r1`, or `secp384r1` alone is classical key establishment, which is the harvest-now-decrypt-later exposure; `X25519MLKEM768` or another ML-KEM hybrid group is ready. A `Not After` date on a still-classical certificate that runs past the date NIST's schedule sets for its algorithm (the end of 2027 for signing with P-256 or Ed25519 keys, the end of 2032 for RSA, P-384, and P-521) is a migration event already on the calendar.

At scale, static scanning tells you what a server *supports*; only edge telemetry tells you what clients and servers actually negotiated:

| Telemetry source | What it gives you |
|---|---|
| `nginx` access log with `$ssl_curve` | The negotiated group at your own edge, per client population; a group nginx does not know by name is logged in hexadecimal |
| Zeek `ssl.log` | Per-connection TLS version, cipher suite, and negotiated group (the `curve` field) across east-west and egress traffic |
| Windows Schannel event 36880 | The negotiated cipher suite per handshake on Windows TLS stacks, with Schannel logging enabled |

---

## SSH

OpenSSH moved its default key exchange to a post-quantum hybrid before most of the ecosystem, so an SSH assessment is mostly a version-and-config check plus a look at what key exchange actually negotiates. Host and user *key* signatures are a separate question from key exchange: OpenSSH 10.6 enabled a hybrid post-quantum signature algorithm, `ssh-mldsa44-ed25519`, and 10.7 added `ssh-mldsa87-p384` and prefers both by default, so a classical host or user key counts under the signature line of the rubric, not the key-establishment line.

```bash
# Local client version (a post-quantum hybrid kex is the default from
# OpenSSH 9.0, and mlkem768x25519-sha256 from 10.0)
ssh -V

# Which key-exchange methods does the client support?
ssh -Q kex | grep -iE "mlkem|sntrup|curve25519"

# What was actually negotiated on a connection? BatchMode stops ssh
# from prompting, and the remote exit ends the session
ssh -vv -o BatchMode=yes user@example.com exit 2>&1 \
  | grep -i "kex: algorithm"

# Audit a server and flag weak kex, host-key, cipher, and MAC algorithms
ssh-audit example.com

# The server's own configured key-exchange list
sudo sshd -T 2>/dev/null | grep -i "^kexalgorithms"
```

Reading the result: a negotiated kex of `mlkem768x25519-sha256` (or the older `sntrup761x25519-sha512`) is a post-quantum hybrid and ready; a bare `curve25519-sha256` or an `ecdh-*` or `diffie-hellman-*` method is classical key establishment and carries the harvest-now-decrypt-later exposure. From OpenSSH 10.1 the `ssh` client prints a warning when a connection negotiates a key exchange that is not post-quantum, unless `WarnWeakCrypto` in `ssh_config` turns it off; its text says the server may need to be upgraded, so treat each server that triggers it as an item on the work queue. From 10.6 `sshd` has the same option in `sshd_config`, on by default, and logs when a client uses a key agreement that is not post-quantum, so the log of a 10.6 or newer server records those connections; before 10.6 the warning exists only on the client side.

---

## IPsec and IKEv2 VPNs

Site-to-site tunnels carry some of the longest-lived secrets in an estate (replication, backups in transit, inter-site traffic), which makes their key establishment a top harvest-now-decrypt-later priority. IKEv2 gained a standardized way to add a post-quantum key exchange alongside classical (EC)DH, so the assessment is whether a tunnel's proposal uses it.

```bash
# strongSwan: established security associations and their proposals
sudo swanctl --list-sas

# Libreswan: tunnel status including the negotiated proposal
sudo ipsec status

# The kernel's view of the ESP/AH algorithms in use; nokeys leaves
# the SA key material out of the output
sudo ip xfrm state list nokeys

# Cisco IOS/IOS-XE IKEv2 (from the device CLI)
show crypto ikev2 sa detail
```

Reading the result: a proposal whose only key exchange is an (EC)DH group (a `modp` or `ecp` group, a Diffie-Hellman or elliptic-curve group number) is classical and exposed. Support for multiple key exchanges per RFC 9370, with an ML-KEM additional key exchange, is the ready state; the specification for ML-KEM in IKEv2 (`draft-ietf-ipsecme-ikev2-mlkem`) is still an Internet-Draft, not yet an RFC. Because the device software gates this, put RFC 9370 and ML-KEM support at the top of the VPN vendor questionnaire; the [Post-Quantum Migration Reference](/POST_QUANTUM_MIGRATION_REFERENCE.md) has the questionnaire wording.

---

## PKI and certificates

Certificates are where the migration's byte-size cost lands and where the longest commitments are made: a root issued today is trusted into the 2040s. The assessment reads each certificate's signature algorithm and public-key type, and sorts the estate by validity against the deadline.

```bash
# A local certificate file: signature algorithm, key, and validity
openssl x509 -in server.crt -noout -text \
  | grep -iE "subject:|signature alg|public key alg|not after"

# Windows (cmd or PowerShell): list a certificate store, then read one
certutil -store -user My
certutil -dump server.cer | findstr /i "Algorithm NotAfter"
```

Sweep a host list for signature algorithm and expiry in one pass, so the
estate sorts into "classical and expiring after the deadline" first:

```bash
while read -r host; do
  printf '%s\t' "$host"
  echo | openssl s_client -connect "$host:443" 2>/dev/null \
    | openssl x509 -noout -enddate -text 2>/dev/null \
    | grep -m2 -E "notAfter=|Signature Algorithm" \
    | tr -s ' ' | tr '\n' '\t'
  echo
done < hosts.txt
```

For the public estate, Certificate Transparency logs list the publicly trusted certificates logged for a domain without touching the servers: query `crt.sh` by domain and read each entry's signature algorithm. Reading the result follows the signature line of the rubric, with one addition: a long-lived root or intermediate, or a certificate whose `Not After` runs past the date NIST's schedule sets for its algorithm (the end of 2027 for P-256 and Ed25519, the end of 2032 for RSA, P-384, and P-521), is a planned migration event, and the dual-chain transition (classical and ML-DSA chains in parallel) that it implies is covered in the migration reference. Distrust and trust-store response, a related assessment, is the subject of the [Certificate Trust Incident Response Reference](/CERTIFICATE_TRUST_INCIDENT_RESPONSE_REFERENCE.md).

---

## Code, dependencies, and the CBOM

Cryptography is chosen in code long before it runs, and the hardest instances to find are the hardcoded algorithm names and the vendored libraries that no TLS scan ever sees. A cryptography bill of materials (CBOM) is the machine-readable inventory for this layer, the cryptographic sibling of the SBOM, standardized as CycloneDX (published as ECMA-424).

[CBOMkit](https://github.com/cbomkit/cbomkit) generates a CBOM from source, a directory, or a container image, writing CycloneDX JSON. The 3.x command-line tool installs with its own script:

```bash
# Install the CBOMkit CLI (Linux or macOS; Git Bash on Windows);
# the installer needs jq
curl -fsSL \
  https://raw.githubusercontent.com/cbomkit/cbomkit/main/install.sh \
  | bash

# Find cryptography used by application code (Java, Python, C#);
# the report is written outside the scanned checkout
cbomkit scan code ./checkout -o code.cbom.json

# Find certificates, keys, and OpenSSL settings stored in files
cbomkit scan dir ./rootfs -o directory.cbom.json

# Scan the final filesystem of a container image
cbomkit scan image docker.io/library/nginx:alpine \
  -o image.cbom.json

# Check a saved CBOM against the quantum-readiness policy from the
# CBOMkit repository's policies/ folder; exit code 3 marks a violation
cbomkit eval code.cbom.json --policy policies/quantum_safe.yaml
```

The code scan uses the Sonar Cryptography engine, so it resolves calls into libraries such as the Java Cryptography Architecture, BouncyCastle, and `pyca/cryptography` rather than grepping for strings. For a quick first pass without the engine, a pattern scan still surfaces the obvious cases:

```bash
# Hardcoded classical-algorithm names in code and config
grep -rniE "\b(RSA|ECDSA|ECDH|DH|MD5|SHA-?1|3DES|DES|RC4)\b" \
  --include=*.{java,py,go,js,ts,cs,c,cpp,conf,yaml,yml} .
```

Reading the result: a hardcoded algorithm name in business logic is both a quantum-vulnerable finding and an agility finding, because an algorithm that is named in code cannot be swapped by configuration. The absence of a provider or policy abstraction around crypto calls is the signal that the next migration (ML-KEM today, a possible lattice-break hedge later) will be as expensive as this one. The crypto-agility architecture that fixes it is in the migration reference.

---

## Binaries, containers, and firmware

The long tail of a migration lives in artifacts, not source: signed binaries, container images built from someone else's base, and firmware whose verifier is fixed at manufacture. A verifier baked into hardware cannot be changed after shipping, so a device with an RSA or ECDSA firmware-signing scheme and a fifteen-year service life is a migration that has to happen before the next release, not after a quantum computer arrives.

```bash
# Certificates, keys, and OpenSSL config in an image's filesystem
cbomkit scan image ghcr.io/example/app:1.4 -o app.cbom.json

# Scan a directory with the cbomkit-theia image; this writes a new
# CBOM, and enriching an existing one needs Theia's --bom option
docker run --rm \
  --mount "type=bind,source=$PWD/rootfs,target=/scan,readonly" \
  ghcr.io/cbomkit/cbomkit-theia:latest dir /scan > theia.cbom.json

# Read the certificates in a PKCS#7 signature file, for example one
# already extracted from a signed Windows binary
openssl pkcs7 -inform DER -in signature.p7b -print_certs -text \
  | grep -iE "signature algorithm|public key algorithm"
```

CBOMkit reads CMS and PKCS#7 signatures, Windows PE Authenticode signatures, and JAR signature blocks, and reports each signer's declared signature and digest algorithm separately from the certificate's own signature, which is exactly the distinction a firmware or code-signing assessment needs. Reading the result: a signing or verification algorithm of RSA or ECDSA in a long-lived artifact is a queue-jumping finding, migrated early with key establishment rather than on the signature schedule.

---

## Keys, HSMs, and FIPS 140-3

Key material is the ground truth of an assessment: a library that supports ML-KEM proves nothing until a key of that type is actually in use. Inventory the key stores, and record the algorithm and parameter set of each key alongside the lifetime of the data it protects.

```bash
# SSH keys on a host: bit length and type, such as (ED25519) or (RSA)
for k in /etc/ssh/ssh_host_*_key.pub ~/.ssh/*.pub; do
  [ -f "$k" ] && ssh-keygen -l -f "$k"
done

# A KMS key's algorithm (AWS KMS shown; other clouds have an analogue)
aws kms describe-key --key-id "$KEY_ID" \
  --query 'KeyMetadata.{Spec:KeySpec,Usage:KeyUsage}'
```

Hardware adds a second gate: a key that must live in a hardware security module can only move to ML-KEM or ML-DSA once the module's firmware supports it *and* that firmware is validated. Validation lags algorithm support, so check the module against the NIST Cryptographic Module Validation Program rather than a datasheet, and put the module's post-quantum validation timeline into the vendor questionnaire. The HSM and FIPS 140-3 background is in the [Hardware Security Reference](/HARDWARE_SECURITY_REFERENCE.md); key stores and secret sprawl are in the [Secrets Management Reference](/SECRETS_MANAGEMENT_REFERENCE.md).

---

## Data at rest, databases, and email

Data at rest usually has no protocol to negotiate, so the finding is the key hierarchy, not the payload cipher. A store encrypted with AES-256 is cryptographically fine; the exposure is how its key-encryption key is wrapped, distributed, and escrowed, because that is a key-establishment step that can run over a classical channel.

```sql
-- SQL Server: each database's TDE key and the kind of key protecting it
SELECT DB_NAME(database_id) AS database_name,
       encryption_state, key_algorithm, key_length,
       encryptor_type
FROM sys.dm_database_encryption_keys;
```

For email and document signing, S/MIME and signing certificates are ordinary X.509 and read with the same `openssl x509` inspection as the PKI section. Reading the result across this layer: the payload on AES-256 is ready; a key hierarchy whose key-encryption keys are wrapped under RSA or distributed over a classical exchange is the real finding, and re-wrapping those keys under a post-quantum-protected exchange is the remediation. Database hardening more broadly is in the [Database Security Reference](/DATABASE_SECURITY_REFERENCE.md), and data-tier controls in the [Data Security Reference](/DATA_SECURITY_REFERENCE.md).

---

## From findings to a wave plan

Discovery output with no prioritization step is the classic exposure-management stall ("we found forty thousand crypto instances"). The ordering falls out of the rubric at the top of this page, not from the raw counts:

1. Key establishment on links carrying long-lived secrets (VPNs, replication, backup transport) migrates first, because it is breakable retroactively.
2. Data-at-rest key hierarchies whose data outlives the horizon re-wrap next, for the same reason.
3. Firmware, software, and long-lived PKI signing keys migrate early despite being signatures, because they must still be trusted when a quantum computer exists.
4. Session authentication (TLS server certificates, SSH host keys, tokens) is not exposed retroactively, so it follows the ecosystem, but on NIST's revised dates: P-256 and Ed25519 keys are disallowed for signing after 2027, which moves them ahead of RSA, P-384, and P-521 keys (deprecated after 2028, planned to be disallowed after 2032).
5. Systems that cannot change get isolation and a registered, expiring exception.

Record for every asset the algorithm, the parameter set, the protocol context, the owner, and the lifetime of the data it protects; the last two fields drive the sequencing. Feed the CBOM into the existing exposure workflow in the [CTEM Reference](/CTEM_REFERENCE.md), and take the sequenced waves, the crypto-agility architecture, the hybrid-deployment status, and the program governance from the [Post-Quantum Migration Reference](/POST_QUANTUM_MIGRATION_REFERENCE.md).

---

## Assessment quick reference

| Layer | Command to run | What the finding means |
|---|---|---|
| TLS group | `openssl s_client -connect host:443 -groups X25519MLKEM768 </dev/null 2>/dev/null \| grep "group: X25519MLKEM768"` | Line printed = ready; no output = no hybrid negotiated (or an OpenSSL older than 3.5) |
| TLS estate | `sslscan --show-certificate host:443`, `testssl.sh --server-defaults --fs host`, `nmap --script ssl-enum-ciphers -p 443 host` | RSA/ECDSA certificate or classical group = vulnerable |
| TLS at scale | Zeek `ssl.log`, `$ssl_curve` | Measure the negotiated group, not just the supported one |
| SSH | `ssh-audit host`, `ssh -Q kex`, `sshd -T \| grep kex` | `mlkem768x25519-sha256` = ready; `ecdh`/`dh` = exposure |
| IPsec | `swanctl --list-sas`, `ipsec status` | (EC)DH-only proposal = exposure; RFC 9370 + ML-KEM = ready |
| Certificates | `openssl x509 -noout -text`, `certutil -dump`, `crt.sh` | RSA, ECDSA, or Ed25519 signature = migrate; validity past 2027 (P-256, Ed25519) or 2032 (RSA, P-384, P-521) = a dated migration event |
| Code | `cbomkit scan code ./checkout -o code.cbom.json` | Hardcoded classical algorithm = vulnerable and an agility gap |
| Images, firmware | `cbomkit scan image ...`, `cbomkit scan dir ...` | RSA/ECDSA signing in a long-lived artifact = migrate early |
| Keys, HSMs | `ssh-keygen -l -f key.pub`, KMS describe, NIST CMVP | Classical key in use; validation lags algorithm support |
| Data at rest | `sys.dm_database_encryption_keys`, `openssl x509` for S/MIME | AES-256 payload is fine; classical key wrapping is the finding |

---

## Sources

- NIST Post-Quantum Cryptography project: <https://csrc.nist.gov/projects/post-quantum-cryptography>; standardization status (FIPS 203/204/205 final, FIPS 206 in development): <https://csrc.nist.gov/Projects/post-quantum-cryptography/post-quantum-cryptography-standardization>
- FIPS 203 (ML-KEM): <https://csrc.nist.gov/pubs/fips/203/final>; FIPS 204 (ML-DSA): <https://csrc.nist.gov/pubs/fips/204/final>; FIPS 205 (SLH-DSA): <https://csrc.nist.gov/pubs/fips/205/final>
- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (final, 27 October 2026): <https://csrc.nist.gov/pubs/ir/8547/final>; NIST's announcement, with the Executive Order 14412 dates: <https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography>
- NIST Cryptographic Algorithm Transitions (schedule revised 30 December 2026; supersedes the transition dates in SP 800-131A and IR 8547): <https://csrc.nist.gov/projects/crypto-transitions>; per-algorithm timelines: <https://csrc.nist.gov/projects/crypto-transitions/timelines>; US government follow-up joint statement on post-quantum cryptography (30 December 2026): <https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography>
- NSA CNSA 2.0 FAQ: <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF>
- CISA, *Strategy for Migrating to Automated PQC Discovery and Inventory Tools*: <https://www.cisa.gov/sites/default/files/2024-09/Strategy-for-Migrating-to-Automated-PQC-Discovery-and-Inventory-Tools.pdf>
- NCCoE Migration to PQC (SP 1800-38): <https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc>
- NIST Cryptographic Module Validation Program (FIPS 140-3): <https://csrc.nist.gov/projects/cryptographic-module-validation-program>
- CycloneDX CBOM (ECMA-424): <https://cyclonedx.org/capabilities/cbom/>; CBOMkit: <https://github.com/cbomkit/cbomkit>
- Hybrid TLS 1.3 key agreement (RFC 10024): <https://datatracker.ietf.org/doc/rfc10024/>; multiple key exchanges in IKEv2 (RFC 9370): <https://datatracker.ietf.org/doc/rfc9370/>
- OpenSSH post-quantum cryptography: <https://www.openssh.org/pq.html>
- testssl.sh: <https://testssl.sh/>; sslscan: <https://github.com/rbsec/sslscan>, changelog: <https://github.com/rbsec/sslscan/blob/master/Changelog>; ssh-audit: <https://github.com/jtesta/ssh-audit>; nmap `ssl-enum-ciphers`: <https://nmap.org/nsedoc/scripts/ssl-enum-ciphers.html>, changelog: <https://nmap.org/changelog.html>; Debian package versions: <https://tracker.debian.org/pkg/sslscan>; Ubuntu packages: <https://packages.ubuntu.com/noble/ssh-audit>, <https://packages.ubuntu.com/noble/openssl>; Homebrew `openssl@4`: <https://formulae.brew.sh/formula/openssl@4>
- OpenSSL 3.5 release notes: <https://github.com/openssl/openssl/blob/openssl-3.5.0/NEWS.md>; `openssl s_client`: <https://docs.openssl.org/3.5/man1/openssl-s_client/>; `openssl pkcs7`: <https://docs.openssl.org/3.5/man1/openssl-pkcs7/>
- OpenSSH release notes: 10.0 <https://www.openssh.org/txt/release-10.0>, 10.1 <https://www.openssh.org/txt/release-10.1>, 10.6 <https://www.openssh.org/txt/release-10.6>, 10.7 <https://www.openssh.org/txt/release-10.7>; `sshd_config(5)`: <https://man.openbsd.org/sshd_config.5>
- nginx `$ssl_curve`: <https://nginx.org/en/docs/http/ngx_http_ssl_module.html>; Zeek `ssl.log` fields: <https://docs.zeek.org/en/current/scripts/base/protocols/ssl/main.zeek.html>; Schannel events: <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786445(v=ws.11)>; Schannel event logging levels: <https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings>
- strongSwan `swanctl`: <https://docs.strongswan.org/docs/latest/swanctl/swanctl.html>; Libreswan `ipsec status`: <https://libreswan.org/man/ipsec-status.8.html>; ML-KEM in IKEv2 (Internet-Draft): <https://datatracker.ietf.org/doc/draft-ietf-ipsecme-ikev2-mlkem/>; `ip xfrm`: <https://man7.org/linux/man-pages/man8/ip-xfrm.8.html>
- Microsoft `certutil`: <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil>; AWS CLI `kms describe-key`: <https://docs.aws.amazon.com/cli/latest/reference/kms/describe-key.html>; SQL Server `sys.dm_database_encryption_keys`: <https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-views/sys-dm-database-encryption-keys-transact-sql>; crt.sh: <https://crt.sh/>
- CBOMkit 3.0.0 detection reference: <https://github.com/cbomkit/cbomkit/blob/3.0.0/docs/reference/detection.md>; policies: <https://github.com/cbomkit/cbomkit/blob/3.0.0/docs/evaluation.md>; Sonar Cryptography: <https://github.com/cbomkit/sonar-cryptography>; cbomkit-theia: <https://github.com/cbomkit/cbomkit-theia>

<!-- related:start (written by scripts/build_crosslinks.py; do not edit) -->

## Related pages

- Domain: [Identity and data protection](/hubs/identity-and-data-protection.md)
- [Post-Quantum Migration Reference](/POST_QUANTUM_MIGRATION_REFERENCE.md)
- [Cryptography Reference](/CRYPTOGRAPHY_REFERENCE.md)
- [Certificate Trust Incident Response](/CERTIFICATE_TRUST_INCIDENT_RESPONSE_REFERENCE.md)
- [Hardware Security Reference](/HARDWARE_SECURITY_REFERENCE.md)
- [Data Security Reference](/DATA_SECURITY_REFERENCE.md)

<!-- related:end -->

---

*This is an independent practitioner summary. The FIPS, NIST IR/SP, CNSA, CISA, IETF, and tool documentation cited above are the authoritative sources; NIST IR 8547 is final (October 2026), but NIST's Cryptographic Algorithm Transitions pages, revised on 30 December 2026, supersede its transition dates; that schedule is NIST's, not law, and NIST says it will update it as research develops. Verify command syntax against each tool's own `--help` and the deadlines against the primary documents before relying on them for compliance decisions. Not affiliated with or endorsed by NIST, NSA, CISA, or any vendor or project named.*
