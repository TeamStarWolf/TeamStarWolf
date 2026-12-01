# The Multipath TCP Attack Surface: A 2026 Case Study

*A TeamStarWolf case study. Published 3 November 2026; every source checked as of that date.*

[All case studies](/case-studies/README.md) · Related: [Linux Hardening](/LINUX_HARDENING_REFERENCE.md), [Network Protocols Security](/NETWORK_PROTOCOLS_SECURITY.md), [Vulnerability Prioritization](/VULNERABILITY_PRIORITIZATION_REFERENCE.md), [CVE-2026-98432 and an AI-Written Exploit](/case-studies/LINUX_TCP_UAF_2026.md), [Harden a Linux Host](/guides/HARDEN_A_LINUX_HOST.md)

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Linux administrators, vulnerability management leads and security engineers

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 22 min (5,133 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You want to know why Multipath TCP is enabled but idle on most Linux hosts, you are checking whether your hosts expose it, or you are deciding whether to switch it off safely

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Executive summary](#executive-summary), [Part 3: how to check your exposure, and why](#part-3-how-to-check-your-exposure-and-why), [Part 4: reducing the surface safely](#part-4-reducing-the-surface-safely)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Linux Hardening Reference](/LINUX_HARDENING_REFERENCE.md), [Network Protocols Security](/NETWORK_PROTOCOLS_SECURITY.md), [Network Attacks Reference](/NETWORK_ATTACKS_REFERENCE.md), [Vulnerability Prioritization Reference](/VULNERABILITY_PRIORITIZATION_REFERENCE.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

Key takeaways (reviewed 2026-11-16):

- Multipath TCP has shipped in the Linux kernel since 5.6 and defaults to on, yet almost nothing uses it. ([Executive summary](#executive-summary))
- That leaves a feature switched on across much of the Linux fleet while delivering value on a tiny fraction of it. ([Executive summary](#executive-summary))
- The gap is an attack surface: new memory-unsafe networking code produces memory-safety bugs on a schedule. ([Executive summary](#executive-summary))
- MPTCP can make the worst case of a kernel bug reliably reachable, as CVE-2026-98432 showed when an MPTCP listener supplied the heap control the one demonstrated remote-root exploit needed. ([Executive summary](#executive-summary))

<!-- meta:end -->

## Executive summary

Multipath TCP (MPTCP) is a protocol extension that lets a single TCP connection run over several network paths at once, for throughput and for failover. The Linux kernel has shipped it since version 5.6 in 2020, and on most modern distributions the `net.mptcp.enabled` switch defaults to on. Almost nothing uses it. An application only gets MPTCP if it deliberately asks for it when it opens a socket, and the overwhelming majority of servers run software that asks for ordinary TCP. The result is a feature that is present and switched on across a large part of the Linux fleet while delivering value on a tiny fraction of it.

That gap between enabled and used is the subject of this study, because it is an attack surface. MPTCP is a large, relatively new body of kernel networking code, and new networking code written in a memory-unsafe language produces memory-safety bugs on a schedule. The kernel has fixed a steady run of MPTCP use-after-frees, memory leaks and resource-exhaustion flaws since the feature landed. For a host that never uses MPTCP, every one of those is pure downside: risk with no offsetting benefit. Worse, MPTCP can raise the reliability of the worst case of a bug elsewhere in the stack, because its connection-management machinery hands an attacker more control over kernel memory. That is what happened with CVE-2026-98432: Red Hat lists a crash, memory corruption or remote code execution for the plain IPv4 TCP flaw and says MPTCP is not a precondition, but an MPTCP listener supplied the precise heap control the one demonstrated remote-root exploit needed.

The management problem is that none of this shows up in an ordinary vulnerability scan. Whether MPTCP is compiled in, whether it is enabled, and whether anything is actually using it are three separate questions, and a severity score answers none of them. This study explains what MPTCP is, why its mere presence raises the stakes on kernel memory bugs, how to check your own exposure across those three questions, why you would want to, and how to reduce the surface safely on the hosts that do not need it.

Evidence grade: the protocol behaviour and default state are **Confirmed** from the kernel's own documentation; the memory-safety flaws are **Confirmed** fixed vulnerabilities from kernel and vendor advisories; Red Hat's scope for CVE-2026-98432 (a crash, memory corruption or code execution on plain IPv4 TCP, with MPTCP not a precondition) is **Confirmed**, while the one remote-root exploit demonstrated against an MPTCP host is **Reported** (single-source, unreproduced), as graded in the companion study.

### Key facts at a glance

| Field | Value |
|---|---|
| What it is | Multipath TCP, a TCP extension carrying one connection over multiple paths (subflows), standardized in [RFC 8684](https://www.rfc-editor.org/rfc/rfc8684) (v1), earlier [RFC 6824](https://www.rfc-editor.org/rfc/rfc6824) (v0) |
| In Linux since | Kernel 5.6 (2020); actively developed since |
| Default state | `net.mptcp.enabled` is a per-namespace boolean that defaults to 1 (MPTCP sockets can be created) |
| How an app uses it | The application must open the socket with `IPPROTO_MPTCP` (protocol number 262) instead of `IPPROTO_TCP`; ordinary TCP code never touches MPTCP |
| Can be forced on | Yes, without changing the application, via `mptcpize` (LD_PRELOAD), `mptcpify` (eBPF) or SystemTAP |
| Security relevance | A large, newer kernel code path; a recurring source of memory-safety CVEs; it can upgrade the impact of a reachable kernel bug |
| The amplifier case | CVE-2026-98432 (CVSS 9.8): Red Hat describes the IPv4 TCP use-after-free as a possible crash, corruption or code execution and says MPTCP is not a precondition, but an MPTCP listener supplied the heap control the one demonstrated remote-root exploit (Reported) needed |
| Safe reduction | On hosts that do not use MPTCP, set `net.mptcp.enabled=0` after confirming nothing requests it |
| What disabling does not do | It removes the MPTCP code path from reach; it does not patch an underlying plain-TCP bug, so it reduces exposure rather than replacing patching |

### Key findings

- **MPTCP is on by default and used by almost nothing.** The kernel documentation states that `net.mptcp.enabled` defaults to 1, so MPTCP sockets can be created on a stock modern kernel. But MPTCP is opt-in: an application receives it only by creating its socket with `IPPROTO_MPTCP`, and standard server software requests ordinary TCP. A host can therefore have MPTCP enabled for years without a single MPTCP connection.
- **Enabled is not the same as in use, and neither is the same as exposed.** Three questions have to be answered separately: is MPTCP compiled into this kernel, is it enabled by the sysctl, and is any process actually listening or connecting with it. A vulnerability scanner that reports a kernel version answers none of them, and the worst-case risk depends on all three.
- **MPTCP is a recurring memory-safety surface.** Since the feature matured the kernel has fixed a series of MPTCP flaws, including use-after-free, memory leak and unbounded-memory-growth classes. Several carry high base scores, and for more than one, disabling MPTCP removes the affected path entirely. For a host that never uses the feature, each is risk carried for no return.
- **MPTCP amplifies the reliability of a bug's worst case.** In CVE-2026-98432 the underlying flaw was an IPv4 TCP use-after-free. Red Hat lists its impact as a crash, memory corruption or remote code execution, and its RHSB-2026-016 bulletin says MPTCP "is not a precondition of this vulnerability," but reliable code execution needs precise heap control, which an MPTCP listener supplies: the one demonstrated unauthenticated remote-root exploit (Reported) ran against an MPTCP host. The feature did not cause the bug or gate code execution, but it changed how reliably the worst case could be reached.
- **The exposure is invisible to normal inventory and cheap to remove.** Checking the three questions takes a few standard commands, and on a host that does not use MPTCP the fix is one sysctl setting. Because the control is a standing one, it also pre-reduces the blast radius of the next MPTCP CVE, before that CVE is disclosed.

### Top recommendations

1. Inventory MPTCP across three states, not one. For every Linux host, record whether MPTCP is compiled in, whether `net.mptcp.enabled` is 1, and whether any socket is actually using it. Treat the combination, not the kernel version alone, as the exposure.
2. Disable MPTCP where nothing uses it. On hosts with no MPTCP sockets and no force-enable wrapper, set `net.mptcp.enabled=0` and persist it. This is ordinary attack-surface reduction: removing a protocol that is present but idle.
3. Confirm non-use before disabling. Disabling MPTCP makes a socket request for it fail outright, so a service that is hard-wired to MPTCP, or wrapped with `mptcpize`, will break. Check for listeners and wrappers first, and stage the change.
4. Prioritize the hosts that do use MPTCP. Where MPTCP is genuinely in use (some mobile-facing edge, multipath-aware services, specific telecom and research workloads), you cannot simply switch it off, so those hosts need the kernel patched promptly and watched more closely. They are also the hosts where an MPTCP bug reaches its worst case.
5. Treat MPTCP-disabled as a baseline control, not a one-off. Fold the setting into your hardening baseline and configuration management so new hosts inherit it, and so the next MPTCP CVE finds most of the fleet already out of reach.

## Scope and method

This study is about MPTCP as an exposure to manage, not about a single incident. It draws the protocol's behaviour and default state from the Linux kernel's own documentation, the memory-safety history from kernel and vendor advisories, and the amplification example from the companion study on CVE-2026-98432. It is deliberately vendor-neutral: the checks and the mitigation use only standard kernel interfaces and common userspace tools, so they apply on any Linux host regardless of the management tooling around it.

Every claim carries one of three grades. Where advisory details differ between the authoritative source (the kernel stable tree or a distribution vendor) and third-party aggregators, the authoritative source governs and the study says so.

| Grade | Meaning |
|---|---|
| Confirmed | The kernel project, a distribution vendor, or a government advisory confirms the behaviour, the vulnerability, or the fix |
| Reported | A single source's account, not independently corroborated or reproduced |
| Demonstrated | A research reproduction available for others to check |

## Part 1: what MPTCP is, and why it is almost always idle

### The protocol

Multipath TCP is an extension to TCP that lets one logical connection use several network paths at the same time, each path carried as a subflow (**Confirmed**: RFC 8684, the kernel documentation). The motivating cases are real but specific: a phone that holds a connection together while moving between Wi-Fi and cellular, a server that aggregates bandwidth across two links, a service that survives the loss of one path by shifting traffic to another. MPTCP negotiates these capabilities in the TCP options of the handshake, and if the far end or a middlebox on the path does not understand them, the connection quietly continues as ordinary single-path TCP.

Linux has carried a mainline MPTCP implementation since kernel 5.6 in 2020, and it has grown steadily since, with an in-kernel path manager, packet schedulers, and a set of sysctl controls. It is a substantial and still-evolving body of networking code.

### Why it is opt-in, and therefore usually unused

The decisive fact for exposure is that MPTCP is opt-in at the application level (**Confirmed**: [kernel MPTCP documentation](https://docs.kernel.org/networking/mptcp.html)). A program gets MPTCP only by creating its socket with the MPTCP protocol instead of TCP:

```c
socket(AF_INET, SOCK_STREAM, IPPROTO_MPTCP);  /* IPPROTO_MPTCP is 262 */
```

An application that creates an ordinary `IPPROTO_TCP` socket, which is almost all of them, never uses MPTCP no matter what the system setting is. The kernel documentation spells out the failure modes when a program does ask for MPTCP and cannot have it: on kernels before 5.6 the call fails with `EINVAL`; on later kernels `EPROTONOSUPPORT` means MPTCP was not compiled into this kernel, and `ENOPROTOOPT` means it was compiled but turned off with `net.mptcp.enabled`.

This opt-in design is also why enabling MPTCP by default costs almost nothing in performance, and why vendors were comfortable shipping it on. The kernel notes that an MPTCP listen socket still produces plain accepted TCP sockets when a client's connection request does not ask for MPTCP. So a default-on MPTCP stack sits dormant behind the ordinary TCP traffic of ordinary software, waiting for a request that, on a typical server, never comes.

### The default switch

The relevant control is a per-namespace sysctl (**Confirmed**: [kernel `mptcp-sysctl` documentation](https://docs.kernel.org/networking/mptcp-sysctl.html)):

| Sysctl | Type | Default | Meaning |
|---|---|---|---|
| `net.mptcp.enabled` | boolean | 1 | Controls whether MPTCP sockets can be created; sockets can be created when the value is 1 |
| `net.mptcp.add_addr_timeout` | integer (s) | 120 | Timeout before an ADD_ADDR control message is resent |
| `net.mptcp.checksum_enabled` | boolean | 0 | Enables the DSS checksum when nonzero |
| `net.mptcp.allow_join_initial_addr_port` | boolean | 1 | Allows peers to send join requests to the initial subflow's address and port |
| `net.mptcp.stale_loss_cnt` | integer | 4 | Idle retransmission intervals before a subflow is treated as stale |
| `net.mptcp.blackhole_timeout` | integer (s) | 3600 | Initial period MPTCP is disabled for after a firewall blackhole is detected |

The one that matters for exposure is the first. Because it is per-namespace, its value in the host's root namespace does not automatically govern every container or network namespace on the box, which is a point the mitigation section returns to.

### The force-enable paths

One nuance complicates the clean "apps request TCP, so MPTCP is idle" picture. The kernel documentation records that applications can be forced to use MPTCP without any code change, using `mptcpize` (which works through `LD_PRELOAD`), `mptcpify` (which uses eBPF), or SystemTAP (**Confirmed**). An operator may have wrapped a service this way on purpose, to get MPTCP's benefits under software that does not natively request it. The practical consequence is that "the application source requests TCP" is not sufficient proof that a host is idle on MPTCP: a `mptcpize`-wrapped service unit or an eBPF program can put MPTCP into use invisibly to anyone reading the application code. An exposure check has to look at the running sockets, not only at the software.

## Part 2: why a dormant feature is an attack surface

### New kernel code is a bug supply

The security argument does not depend on any single flaw. MPTCP is a large, comparatively young, and actively changing part of the kernel's network stack, written in C. Code with those properties produces memory-safety defects as a matter of course, and the kernel fixes them continuously. For a host that uses MPTCP, those fixes are the cost of a feature it relies on. For a host that does not, they are a stream of vulnerabilities in code that is switched on but doing nothing useful.

### The recurring flaws

The kernel's own advisory history bears this out. A representative set of MPTCP memory-safety and resource flaws, graded against their authoritative sources:

| Identifier | Class | Impact as stated by the authoritative source | Grade |
|---|---|---|---|
| [CVE-2026-31669](https://www.cve.org/CVERecord?id=CVE-2026-31669) | Slab use-after-free in the MPTCP IPv6 subflow path (v6 child sockets allocated without the RCU-type-safe guarantee) | The Linux kernel CNA scores it 9.8 Critical (`AV:N/AC:L`), a score NVD carries from that source; [Red Hat](https://access.redhat.com/security/cve/CVE-2026-31669) rates it 5.9 Moderate (`AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H`, an availability impact) and states a remote peer "can potentially trigger the race" by creating and closing MPTCP IPv6 subflows (read 30 November 2026) | Confirmed |
| [CVE-2026-80588](https://www.cve.org/CVERecord?id=CVE-2026-80588) | Unbounded forward-memory growth on the receive path | Kernel record: forward-allocated memory can grow without bound when the receive path drops packets before queueing them, able to exhaust memory and crash the kernel; the Linux CNA scores it 7.5 (availability); fixed in stable branches | Confirmed |
| [CVE-2025-40258](https://www.cve.org/CVERecord?id=CVE-2025-40258) | Race-condition use-after-free in `mptcp_schedule_work()` | The Linux CNA scores it 9.8; [Red Hat](https://access.redhat.com/security/cve/CVE-2025-40258) rates it 8.1 Moderate (`AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H`, read 1 December 2026), noting MPTCP is "disabled by default" and the bug "only applicable if enabled" yet "could lead to privileges escalation potentially" | Confirmed (reachability caveated) |
| [CVE-2022-50071](https://www.cve.org/CVERecord?id=CVE-2022-50071) | Subflow socket leak when a `CGROUP_INET_SOCK_CREATE` eBPF program blocks MPTCP socket creation | A resource leak that Red Hat rates Low, a minor local denial of service; disabling MPTCP removes the affected path | Confirmed |
| [CVE-2021-47152](https://www.cve.org/CVERecord?id=CVE-2021-47152) | Data-stream corruption via page-fragment allocation | Could corrupt the data stream where other protocols such as plain TCP allocate page fragments; the Linux CNA scores it 7.8 | Confirmed |

Two things stand out. First, the list is not exhaustive and the classes repeat: use-after-free, leak, exhaustion, corruption, the ordinary memory-safety failure modes of C networking code. For the MPTCP-only flaws here, disabling MPTCP removes the affected path, the standing mitigation this study sets out in Part 4, which is the clearest possible signal that the feature is treated as optional. Second, sources disagree on severity (CVE-2026-31669 alone carries a Red Hat 5.9 Moderate against the kernel CNA's 9.8 Critical, which NVD carries from that source), so the responsible reading keys on the kernel and vendor advisories and on your own reachability, not on the loudest number.

### The amplifier

The sharpest reason to care about MPTCP exposure is not an MPTCP bug at all. It is the way MPTCP changes the value of a bug elsewhere in the stack. [CVE-2026-98432](https://www.cve.org/CVERecord?id=CVE-2026-98432) (CVSS 9.8) was a use-after-free in the IPv4 TCP connection-setup path, not in MPTCP code. Yet MPTCP changed how reliably its worst case could be reached:

- [Red Hat](https://access.redhat.com/security/cve/CVE-2026-98432) lists the plain IPv4 TCP flaw's impact as a kernel crash (denial of service), memory corruption, or remote code execution, and its record states that reliable code execution "requires precise heap control." Its [RHSB-2026-016 bulletin](https://access.redhat.com/security/vulnerabilities/RHSB-2026-016) adds that "having MPTCP enabled is not a precondition of this vulnerability" and that hosts with MPTCP disabled "remain affected" (read 1 December 2026).
- An MPTCP listener supplies that heap control, because its extra connection-management machinery gives the attacker more control over kernel allocations; the one demonstrated unauthenticated remote-code-execution chain (Reported) ran against an MPTCP host. So MPTCP raised the reliability of the worst case, not its possibility.

The remote-code-execution demonstration is graded **Reported** in the companion study, resting on a single lab account that was not independently reproduced. But the structural point stands on the Confirmed record alone: Red Hat says the plain IPv4 TCP flaw can itself reach code execution and that MPTCP is not a precondition, yet the one host where a reliable root shell was demonstrated was running an MPTCP listener, because the feature supplied the heap control that reliable exploitation needs. The full account of that flaw, its two-line fix, and the AI-written exploit claim is in [the CVE-2026-98432 case study](/case-studies/LINUX_TCP_UAF_2026.md). Here it serves as the clearest evidence that MPTCP exposure is not an abstract concern: a dormant feature decided whether a kernel bug was an outage or a breach.

## Part 3: how to check your exposure, and why

The exposure question is not "is MPTCP enabled." It is three questions, and you want the answer to each because they gate different decisions: whether there is any surface at all, whether it is reachable, and whether you can safely remove it.

### Question 1: is MPTCP compiled into this kernel?

If the kernel was built without `CONFIG_MPTCP`, there is no MPTCP surface to manage and nothing to disable. Check the build config:

```bash
# Either of these, depending on where the distro keeps the config:
grep -i mptcp /boot/config-"$(uname -r)" 2>/dev/null
zcat /proc/config.gz 2>/dev/null | grep -i mptcp
```

`CONFIG_MPTCP=y` means it is built in. If the config is not exposed, the enabled check below answers the same question indirectly: the sysctl file only exists when MPTCP is compiled in.

### Question 2: is MPTCP enabled?

This is the quick, universal check, and the one most people mean when they ask about MPTCP:

```bash
cat /proc/sys/net/mptcp/enabled
```

A `1` means MPTCP sockets can be created, which is the default on modern kernels. A `0` means it is turned off. If the file does not exist, MPTCP is not compiled in and you are done. The portable form that does not error when the path is absent:

```bash
sysctl net.mptcp.enabled 2>/dev/null || echo "mptcp not present"
```

Why you want this: it tells you, across the whole fleet, how much of your estate carries the surface at all. On a typical modern Linux fleet the answer will be "most of it," which is precisely why the next question matters.

### Question 3: is anything actually using it?

This is the question that separates a real exposure from a theoretical one, and the one normal inventory never asks. Modern socket tooling can enumerate MPTCP sockets directly:

```bash
ss -M            # list MPTCP sockets
ss -M -l         # MPTCP sockets in the LISTEN state
```

Empty output means that, at this moment, nothing on the host is using MPTCP, even though it is enabled. A LISTEN row means a service is accepting MPTCP connections and the host is genuinely in use. Because sockets come and go, treat a single empty result as a snapshot, not a verdict: sample across a business cycle, or re-check on a schedule, before concluding a host is idle.

Then look for the force-enable paths from Part 1, which can put MPTCP into use without any MPTCP-aware application:

```bash
# Services wrapped to use MPTCP via LD_PRELOAD:
grep -rl mptcpize /etc/systemd/system /lib/systemd/system 2>/dev/null
# eBPF-based forcing leaves loaded programs; enumerate them where tooling allows:
bpftool prog show 2>/dev/null | grep -i mptcp
```

Why you want this: the combination of enabled and in use, on a vulnerable kernel, is the worst-case cell. Enabled but idle is removable surface. Not enabled, or not compiled, is no surface. You cannot make that call from a kernel version, and you cannot make it from the enabled flag alone.

### Putting the three together

The exposure of a host is the row it lands on:

| Compiled in | Enabled | In use | What it means |
|---|---|---|---|
| No | n/a | n/a | No MPTCP surface; nothing to do |
| Yes | No | No | Already reduced; keep it that way |
| Yes | Yes | No | Removable surface: disable after confirming non-use (the common case) |
| Yes | Yes | Yes | Genuine use: cannot disable; patch promptly and watch; worst case for any MPTCP-reachable bug |

### How to check whether a host uses Multipath TCP

Four read-only commands cover the three questions above, except for the force-enable checks in Question 3 (the `mptcpize` search and the `bpftool` listing), which still apply on top of them. The screenshot was captured on a lab host running Kali 2026.2 with kernel 7.1.5 on 3 November 2026, and is a rendering of the commands' real output with a neutral prompt, with the `nstat` listing shortened to its first six counters and a summary line for the rest.

```bash
cat /proc/sys/net/mptcp/enabled
grep MPTCP /boot/config-7.1.5+kali-amd64
ss -Mlan
nstat -az | grep -i mptcp
```

On your own host, put the name `uname -r` prints in place of `7.1.5+kali-amd64` in the second command, or write the path as `/boot/config-"$(uname -r)"`.

![Terminal output on the lab host: /proc/sys/net/mptcp/enabled prints 1, the kernel config shows CONFIG_MPTCP=y, CONFIG_INET_MPTCP_DIAG=m and CONFIG_MPTCP_IPV6=y, ss -Mlan prints only its header row, and nstat lists the first six MPTcpExt counters at 0, followed by a summary line that all 76 counters are 0, meaning no Multipath TCP traffic since boot](assets/check-2-mptcp.png)

Reading the lab output against the table above: `CONFIG_MPTCP=y` answers Question 1 (compiled in), the `1` answers Question 2 (enabled), and the empty `ss -Mlan` list (only the header row) with every MPTcpExt counter at 0 answers the socket part of Question 3 (no MPTCP sockets now, and no MPTCP traffic since boot). The force-enable checks from Question 3 were not part of the lab capture, so the host sits on the "Yes, Yes, No" row only provisionally: it becomes removable surface, to be disabled, once those checks also come back empty.

- **What in use looks like:** a LISTEN row in `ss -Mlan` puts the host on the last row of the table; nonzero MPTcpExt counters show MPTCP traffic has been seen since boot and call for a closer look (re-check across a business cycle, as Question 3 says) before switching MPTCP off.
- **What reduced looks like:** `0` from `/proc/sys/net/mptcp/enabled` after the change in Part 4, and still no MPTCP sockets.

An empty socket list is a snapshot. For CVE-2026-98432 it means the host the one demonstrated reliable remote-code-execution exploit needed is absent at that moment, while the plain IPv4 TCP flaw remains, which Red Hat describes as a possible crash, corruption or code execution; its bulletin for that CVE treats a result with no MPTCP listeners as informational, not as reassurance. The full kernel, Multipath TCP and exposure checks for that CVE, with the bridge mitigation and the post-patch check, are in [How to check your own host](/case-studies/LINUX_TCP_UAF_2026.md#how-to-check-your-own-host) in the companion study.

## Part 4: reducing the surface safely

### The change

On a host that is enabled but idle, the reduction is one setting. Runtime, applied at once but governing only sockets created afterwards (a service already listening with MPTCP keeps its sockets until it restarts), and not surviving a reboot:

```bash
sudo sysctl -w net.mptcp.enabled=0
```

Persisted across reboots:

```bash
echo 'net.mptcp.enabled = 0' | sudo tee /etc/sysctl.d/99-disable-mptcp.conf
sudo sysctl --system
```

### The gate: confirm non-use first

Disabling MPTCP is safe only on hosts that do not use it, and the failure mode if you get that wrong is not subtle. When MPTCP is disabled, a socket created with `IPPROTO_MPTCP` fails with `ENOPROTOOPT`. This is a local failure of the `socket()` call, and it is not the same as the on-the-wire fallback that downgrades an MPTCP connection to plain TCP when the peer does not support it. An application that is hard-wired to request MPTCP, or a service wrapped with `mptcpize`, does not fall back gracefully: its socket creation fails. So the order is always check first (Question 3), then disable. Where you are unsure, stage the change ring by ring and watch for service errors rather than applying it fleet-wide at once.

### The container and namespace caveat

Because `net.mptcp.enabled` is per network namespace, setting it in the host root namespace does not necessarily govern containers or other network namespaces on the same host. If your exposure model includes container workloads, apply the setting where those namespaces are created, or bake it into the base image or the orchestrator's node configuration, and verify inside a representative container rather than assuming inheritance.

### What disabling does, and does not, fix

Disabling MPTCP removes the MPTCP code path from an attacker's reach. That closes the MPTCP-native flaws (the use-after-free, leak and exhaustion class in Part 2) on that host, and it removes the heap-control amplifier, so a bug like CVE-2026-98432 loses the one demonstrated reliable remote-code-execution path and falls back to the plain IPv4 TCP flaw. What it does not do is patch that flaw where one exists: CVE-2026-98432 remained reachable on plain IPv4 TCP with MPTCP off, which Red Hat describes as a possible crash, corruption or code execution, and only the kernel patch closed it. Disabling MPTCP is therefore a reduction in reachability and severity, a standing control that shrinks the surface, not a substitute for patching the kernel.

### Build-time removal

For appliances, minimal images, or any build where MPTCP is known never to be needed, the strongest form of the control is to compile the kernel without `CONFIG_MPTCP` at all, so the surface does not exist to be re-enabled. This is a kernel-build decision rather than a runtime one and is usually reserved for images you control end to end; for general-purpose hosts the sysctl setting, carried in configuration management, achieves the operational goal with far less effort.

## Part 5: the vulnerability-management lens

MPTCP is a clean example of a kind of risk that standard vulnerability management handles poorly, because the risk is not a CVE. It is a configuration property of the asset that changes what future CVEs will be worth.

- **The signal lives in asset context, not in the score.** CVSS, EPSS and KEV describe a vulnerability. They cannot tell you that a given host has a feature enabled but idle, or that enabling it would upgrade a crash to a compromise. That fact comes from inventory (the three questions of Part 3), and it changes the real risk more than the base score does. This is the same argument the [Vulnerability Prioritization Reference](/VULNERABILITY_PRIORITIZATION_REFERENCE.md) makes about carrying exposure alongside severity.
- **Model it as a control, not a patch.** "MPTCP disabled where unused" is a standing hardening control, like disabling an unused service or removing an unneeded kernel module. In an exposure or [CTEM-style model](/VULNERABILITY_MANAGEMENT_REFERENCE.md) it belongs on the control side of the ledger: it reduces reachability for a class of findings rather than remediating any one of them.
- **It pre-empts the next CVE, not just the last one.** The distinctive value of a surface-reduction control is that it is in place before the vulnerability is disclosed. A fleet that already runs with MPTCP disabled where it is unused does not have an emergency when the next MPTCP use-after-free lands; those hosts are already out of reach, and the response narrows to the small set that genuinely use the feature. That is attack-surface reduction doing the work that reactive patching otherwise has to do under time pressure.
- **Severity numbers do not see reachability.** The MPTCP CVE history is full of this: a use-after-free the Linux CNA scores 9.8 that Red Hat rates 8.1 Moderate, conditioning it on MPTCP being "only applicable if enabled"; and another the CNA scores 9.8 Critical that Red Hat rates 5.9 Moderate on a vector scoring availability impact only. Your own exposure model, host by host, is what resolves those into a queue, not the aggregator's headline figure.

## Cross-cutting themes

- **A default-on feature is debt until it is proven useful.** MPTCP shipped enabled because the performance cost of leaving it on is near zero. The security cost is not zero, and it is paid by every host that carries the feature without using it. The discipline this argues for is general: inventory what is enabled, separate it from what is used, and remove the difference.
- **Exposure is three states, not a boolean.** Compiled, enabled, and in use are different questions with different answers and different consequences. Collapsing them into "is it on" is what lets a removable, idle surface sit unexamined across a fleet for years.
- **Attack-surface reduction compounds.** One control, applied once and carried in configuration management, defends against an open-ended series of future flaws in the same code. Patching defends against the one flaw that was disclosed. Both are necessary; the first is the cheaper of the two per unit of risk removed, and it is the one that works before disclosure.
- **A feature that gives attackers more control over memory is an amplifier.** MPTCP's relevance to CVE-2026-98432 was not a bug in MPTCP. It was that the feature's machinery made a separate bug more exploitable. When you weigh an optional subsystem, weigh not only its own defects but what it does to the severity of defects elsewhere. See [the CVE-2026-98432 case study](/case-studies/LINUX_TCP_UAF_2026.md).
- **The cheapest finding to close is the one you closed before it was filed.** The whole value of knowing your MPTCP exposure and removing it where it is idle is that the work is done on your schedule, in advance, rather than during the next critical-kernel-CVE fire drill.

## Sources

- The Linux kernel networking documentation for MPTCP (`Documentation/networking/mptcp.rst`), for the opt-in design, the `IPPROTO_MPTCP` protocol number 262, the `socket()` errno values (`EINVAL`, `EPROTONOSUPPORT`, `ENOPROTOOPT`), the fallback-to-plain-TCP behaviour, the plain accepted-socket behaviour of MPTCP listen sockets, and the force-enable techniques (`mptcpize` via LD_PRELOAD, `mptcpify` via eBPF, SystemTAP): [docs.kernel.org/networking/mptcp.html](https://docs.kernel.org/networking/mptcp.html) (read 30 November 2026).
- The Linux kernel MPTCP sysctl documentation (`Documentation/networking/mptcp-sysctl.rst`), for the `net.mptcp.enabled` boolean, its default of 1, its per-namespace scope, and the other MPTCP sysctl knobs and their defaults: [docs.kernel.org/networking/mptcp-sysctl.html](https://docs.kernel.org/networking/mptcp-sysctl.html) (read 30 November 2026).
- [RFC 8684](https://www.rfc-editor.org/rfc/rfc8684) (Multipath TCP version 1) and the earlier [RFC 6824](https://www.rfc-editor.org/rfc/rfc6824) (version 0), for the protocol's purpose and design (read 30 November 2026).
- [Red Hat's vulnerability page for CVE-2026-31669](https://access.redhat.com/security/cve/CVE-2026-31669) and the [CVE Program record](https://www.cve.org/CVERecord?id=CVE-2026-31669), read 30 November 2026, for the slab use-after-free in the MPTCP IPv6 subflow path, Red Hat's 5.9 Moderate rating (an availability impact) against the kernel CNA's 9.8 Critical, which NVD carries from that source, and Red Hat's statement that a remote peer can potentially trigger the race by creating and closing MPTCP IPv6 subflows.
- The CVE Program records for the other MPTCP flaws cited, read 30 November 2026: [CVE-2026-80588](https://www.cve.org/CVERecord?id=CVE-2026-80588) (receive-path forward-memory growth), [CVE-2025-40258](https://www.cve.org/CVERecord?id=CVE-2025-40258) (race-condition use-after-free, which [Red Hat](https://access.redhat.com/security/cve/CVE-2025-40258) rates 8.1 Moderate and says is "only applicable if enabled", read 1 December 2026), [CVE-2022-50071](https://www.cve.org/CVERecord?id=CVE-2022-50071) (subflow leak on a blocked eBPF socket creation, which Red Hat rates Low), and [CVE-2021-47152](https://www.cve.org/CVERecord?id=CVE-2021-47152) (data-stream corruption); where third-party aggregators disagree on attack vector or severity, the authoritative advisory governs.
- The companion TeamStarWolf case study on CVE-2026-98432, for the IPv4 TCP use-after-free, the MPTCP listener that supplied the heap control the one demonstrated remote-code-execution exploit needed, and the grading of that exploit claim as Reported; the flaw's own records are the [CVE Program record](https://www.cve.org/CVERecord?id=CVE-2026-98432) and [Red Hat's page](https://access.redhat.com/security/cve/CVE-2026-98432) (read 30 November 2026).
- Red Hat security bulletin [RHSB-2026-016](https://access.redhat.com/security/vulnerabilities/RHSB-2026-016) for CVE-2026-98432, opened 3 November 2026 (read 1 December 2026), for its statement that "having MPTCP enabled is not a precondition of this vulnerability," that hosts with MPTCP disabled "remain affected," and that a result with no MPTCP listeners is therefore informational rather than reassurance.
- Command output captured on a lab host running Kali 2026.2 with kernel 7.1.5 on 3 November 2026, for the screenshot and the lab readings in How to check whether a host uses Multipath TCP.

## Related references

- [Linux Hardening Reference](/LINUX_HARDENING_REFERENCE.md)
- [Network Protocols Security](/NETWORK_PROTOCOLS_SECURITY.md)
- [Network Attacks Reference](/NETWORK_ATTACKS_REFERENCE.md)
- [Vulnerability Prioritization Reference](/VULNERABILITY_PRIORITIZATION_REFERENCE.md)
- [Vulnerability Management Reference](/VULNERABILITY_MANAGEMENT_REFERENCE.md)
- [The CVE-2026-98432 Linux Kernel Flaw and an AI-Written Exploit](/case-studies/LINUX_TCP_UAF_2026.md)
- [Notable Incidents](/NOTABLE_INCIDENTS.md)
