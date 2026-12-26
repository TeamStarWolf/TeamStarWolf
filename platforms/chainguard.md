# Chainguard

Chainguard builds secure-by-default container images and a hardened Linux base that carry few or no known vulnerabilities, which cuts the container remediation load before a scanner ever runs. Instead of hardening a general-purpose base image after the fact, it ships minimal images rebuilt continuously from source, each signed and shipped with a bill of materials. It is described at a product level as generally available in 2026; the exact image catalog and tiers depend on the subscription.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Platform, DevOps and vulnerability management engineers who run, tune or assess Chainguard

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 9 min (2,096 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Chainguard for hardened container images, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Container Security Reference](/CONTAINER_SECURITY_REFERENCE.md), [Application Security Testing](/APPSEC_TESTING_REFERENCE.md), [Package Managers](/PACKAGE_MANAGERS_REFERENCE.md), [Docker Command Reference](/commands/docker.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-25, corrected the Wolfi description from build system to undistro and the skip-verification CWE-287 to CWE-494 and the pull-credential CWE-798 to CWE-522, and added the Starter, Team and Enterprise plans and prices, CVE-policy timeframes and AWS Marketplace figures ([#571](https://github.com/TeamStarWolf/TeamStarWolf/pull/571))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Most container vulnerabilities come from the base image and the packages it drags in. Chainguard's answer is to start from Wolfi, a minimal Linux undistro designed for containers, and to produce distroless images that contain only what the application needs. Fewer packages means fewer CVEs, so the finding queue from image scanning shrinks. This is a shift-left supply-chain control that sits in front of [Container Security Reference](/CONTAINER_SECURITY_REFERENCE.md) and the software-composition work in [Application Security Testing](/APPSEC_TESTING_REFERENCE.md).

Chainguard's pricing page shows three plans (read December 2026): Starter at $0 a month, Team at $500 a month paid by card, and Enterprise at custom pricing. The self-serve plans page gives the limits (Chainguard self-serve plans docs, December 22, 2026). Starter covers 5 application, base or AI images; Team covers those 5 plus every other application, base and AI image at its latest build. For those other images, Team also allows the build that `latest` replaced in the previous 14 days. Image egress is 100 GiB a month on Starter and 1 TiB on Team, where the pricing cards word the same allowances in GB and TB, and neither self-serve plan includes SSO or SCIM. Chainguard counts Starter usage against the egress limit now and starts refusing requests past the limits on January 1, 2027.

The Enterprise plan is set by contract, offers two licensing options for Chainguard Containers (Catalog and Per-Image), and adds features such as FIPS images and Custom Assembly (Chainguard Enterprise plan docs, December 11, 2026). Free images are public, need no authentication and are limited to the latest build, while Production containers add patch SLAs, FIPS readiness and unique tags and come with an Enterprise plan (Overview of Chainguard Containers docs, December 11, 2026). The Starter reference page notes that its five images are not covered by the CVE SLA (Chainguard Containers on Chainguard Starter docs, December 16, 2026).

The CVE policy commits Chainguard to commercially reasonable efforts to patch CVEs in Guarded Chainguard Assets within estimated timeframes (Chainguard CVE policy, last updated April 28, 2026). It defines a Guarded Chainguard Asset as the latest version of a supported version stream of a published Chainguard Container, excluding end-of-life streams. The timeframes are calendar days from the day a qualifying patch is publicly available: seven for critical and fourteen for high, medium and low. A CISA-listed KEV is one calendar day, counted from the day the CVE is listed and a qualifying patch is publicly available.

Chainguard also sells on AWS Marketplace; four listings were read, all sold by Chainguard and not all that exist (AWS Marketplace, read December 2026). The "Chainguard" SaaS listing has a 12-month contract of six dimensions: Starter Images at $0.00, and Application, Base, FIPS and AI Image and Standard CSM at $0.01 each. Each of those five dimensions says the listed pricing is illustrative and that actual pricing comes in a private offer. A listing for amazon-corretto-jdk gives one dimension, Premium Access, at $19,296.00 for 12 months; a GovCloud listing shows custom pricing with no table; and a container-host AMI is priced per instance-hour.

## Architecture and how it works

The foundation is Wolfi, an undistro with its own package build tooling (`melange` for packages, `apko` for assembling images) rather than a traditional distribution release cycle. Wolfi is the open source core of Chainguard OS and the distribution behind the Free container images, such as `wolfi-base` (Chainguard OS FAQs docs, November 6, 2026). Chainguard OS builds on Wolfi, adds packages and enterprise features, and is the distribution behind the Production container images, such as `chainguard-base`. The Containers overview says all images are built using Chainguard OS (Overview of Chainguard Containers docs, December 11, 2026). Images are rebuilt frequently from source as fixes land upstream, so a patched version is available quickly rather than on a distribution's schedule. The same overview lists automated nightly builds.

Each image is distributed from the Chainguard registry, signed with Sigstore, and accompanied by a software bill of materials and provenance attestations. Images are primarily available from the Chainguard registry, with a selection of developer images on Docker Hub (Overview of Chainguard Containers docs, December 11, 2026). The registry has two access tiers: public Free images and production images that require authentication (Registry overview docs, November 4, 2026). Chainguard signs all container images and their attestations (Verifying Chainguard Containers and metadata signatures with Cosign docs, December 15, 2026). A signed SBOM accompanies every image (How to retrieve SBOMs and attestations for Chainguard Containers docs, December 15, 2026). In the page's "Available attestation types" list, the SPDX SBOM is available on all images and the CycloneDX SBOM only to customers on builds or rebuilds after January 29, 2026. The list also includes a SLSA provenance attestation available on all images. FIPS and other hardened variants exist for regulated workloads. All Chainguard FIPS images include STIG hardening (Chainguard FIPS containers docs, October 9, 2026). The Enterprise plan page lists FIPS images among its features (Chainguard Enterprise plan docs, December 11, 2026).

## Key capabilities

- Minimal, distroless images with a low or zero count of known vulnerabilities.
- Continuous rebuilds from source, so fixes appear without waiting for a distribution release.
- A software bill of materials and Sigstore signatures and provenance for every image.
- VEX statements that communicate whether a listed vulnerability actually affects the image. (Marked unverified, December 2026: the Chainguard documentation read documents a VEX feed for Chainguard Libraries, not for container images.) Chainguard does publish container security advisories as a machine-readable feed in OSV format, covering the Wolfi and Chainguard package repositories (How Chainguard issues Security Advisories docs, November 4, 2026).
- A hardened Wolfi base for building your own images with the same properties.

Chainguard attributes the low or zero CVE counts to three practices: shipping less software, rebuilding nightly, and publishing security advisories (How Chainguard creates container images with low-to-no CVEs docs, November 4, 2026). The same page says scanners read these images like any other and report whatever they find.

## Deployment and operations

Adoption is mostly swapping base images: point a Dockerfile or build at a Chainguard image from the Chainguard registry instead of a general-purpose base, then rebuild. Operationally, the work shifts from triaging image CVEs to keeping images current and verifying signatures in the pipeline. Chainguard's CI/CD pipeline guide frames this as verifying before you ship, gating the deploy, and staying current (Set up Chainguard in your CI/CD pipeline docs, December 14, 2026). Because the images are minimal, builds sometimes need adjustment where a tool assumed a shell or package that distroless images omit. Chainguard provides `-dev` image variants that feature development tools like a shell or package manager, and notes that some adaptation may be needed when migrating from traditional base images (Getting started with distroless container images docs, September 28, 2026). Debugging a distroless image can need a distinctive approach because it omits a shell and package manager (Debugging distroless container images docs, September 28, 2026).

## Integrations and data flow

Chainguard images flow through the same registries, CI pipelines, and scanners already in use; the visible change is that scanners such as Trivy, [Snyk](/platforms/snyk.md), and [Wiz](/platforms/wiz.md) report far fewer findings against them. Chainguard documents scanner tutorials for Grype and Trivy (Grype and Trivy tutorials, read December 2026). It lists Snyk, Crowdstrike and Wiz among its scanner partners (PCI DSS at Chainguard docs, November 4, 2026). Its integrations page carries cards for Snyk, Wiz and Aqua Trivy, each saying the scanner scans Chainguard Containers (Chainguard integrations page, read December 2026). Signature and provenance verification fits an admission controller or a CI gate. The CI/CD guide says an admission controller enforces the same rules at the cluster boundary, and Chainguard documents policies for Kyverno and OPA Gatekeeper (Set up Chainguard in your CI/CD pipeline docs, December 14, 2026). A Sigstore policy-controller policy for verifying signed Chainguard Containers is documented separately (Verify signed Chainguard Containers docs, October 8, 2026). Repository mirroring into tools such as JFrog Artifactory is an Enterprise feature that the self-serve plans do not allow (Chainguard Enterprise plan docs, December 11, 2026).

## Adversary perspective

Because Chainguard supplies the base images that downstream builds trust, adversaries treat the image supply chain itself as the target, and a low-vulnerability image is not the same as no risk. The steps to lock usage down are in the "Hardening and secure use" section that follows.

### Evasion and bypass

- Skipping verification: if a pipeline pulls images without checking Sigstore signatures and provenance, the assurance is only as good as the check, and an attacker who can tamper with the registry or the pull path could substitute a different image ([CWE-494: Download of Code Without Integrity Check](https://cwe.mitre.org/data/definitions/494.html)).
- Mutable tags: pulling by tag rather than digest lets a rebuild or a malicious push change what runs unseen, so pinning by digest matters. Chainguard's documentation says its container image tags are highly mutable, even specific ones, and that pulling by digest keeps a deployment to a specific image (Kubernetes policy enforcement with Kyverno docs, October 8, 2026).
- Stealing registry pull credentials (ATT&CK T1078, Valid Accounts): leaked pull credentials expose the image supply and can enable registry abuse ([CWE-522: Insufficiently Protected Credentials](https://cwe.mitre.org/data/definitions/522.html)).
- Upstream and build-tooling compromise: Wolfi, melange, and apko build from source, so the integrity of that source and the build path is part of the trust, as with any software supply chain.

### Residual risk and own exposure

A minimal, continuously rebuilt image still drifts as new vulnerabilities are disclosed, and distroless reduces but does not remove application-level and dependency risk, so the control shrinks the finding queue without emptying it. The registry and the signing trust are high value, because a compromise of that path would reach every image consumed. Chainguard's shared responsibility model splits releases, patching and testing across upstream projects, Chainguard and the customer, so keeping a deployed image current falls to the customer (Chainguard shared responsibility model docs, October 8, 2026).

### Why it matters

A tester looks for unverified pulls, mutable tags, and the registry credentials rather than CVEs in the image. A defender enforces signature and provenance verification at an admission controller or continuous-integration gate and keeps images current. See [the supply chain security reference](/SUPPLY_CHAIN_SECURITY_REFERENCE.md) for the supply-chain attack surface and [the container security reference](/CONTAINER_SECURITY_REFERENCE.md) for the runtime context.

## Hardening and secure use

Verify image signatures and provenance before deployment with Sigstore tooling, and pin images by digest rather than a mutable tag so a rebuild cannot change what runs unseen. Protect the registry pull credentials in a secret store rather than hardcoding them (CWE-798), and keep the images current, because a low-CVE image still drifts as new vulnerabilities are disclosed.

Chainguard's docs describe a longer-lived pull token for environments without OIDC support (Authenticate to Chainguard's Registry docs, December 14, 2026). It expires in 30 days by default; `--ttl` raises the maximum to 365 days, but the self-serve plans cap each token at 30 days (Chainguard self-serve plans docs, December 22, 2026). Those plans allow 5 active tokens, a limit that starts on January 1, 2027, while the 30-day lifetime already applies. The Authenticate to Chainguard's Registry page also describes OIDC sign-in from CI through an assumable identity. The Cosign verification page gives different signing identities for images in the public registry and in an organization's private registry (Verifying Chainguard Containers and metadata signatures with Cosign docs, December 15, 2026). Digestabot, a GitHub Action, keeps digest-pinned references current by opening a pull request when a digest changes (Using Digestabot with Chainguard Containers docs, December 8, 2026).

## Where it fits in the program

Chainguard is a logical-plane preventive control for the software supply chain: it reduces the number of container vulnerabilities that ever enter the remediation queue, which is a different lever from scanning and patching after the fact. For a vulnerability management program it lowers the volume of container findings and raises the integrity of the image supply chain at the same time.

## Resources

- The Chainguard documentation and the Chainguard Academy.
- The Wolfi project documentation, and the `apko` and `melange` project documentation.

## Related pages

- [Security platforms](/platforms/README.md)
- [Container Security Reference](/CONTAINER_SECURITY_REFERENCE.md)
- [Application Security Testing](/APPSEC_TESTING_REFERENCE.md)
- [Package Managers](/PACKAGE_MANAGERS_REFERENCE.md)
- [Docker](/commands/docker.md), [Snyk](/platforms/snyk.md), [Wiz](/platforms/wiz.md)

<!-- hub-links:start (written by scripts/build_hub_links.py from data/hub/tag_counts.json; do not edit) -->

On the Intelligence Hub: [Chainguard entries](https://teamstarwolf.github.io/intelligence-hub/#/explore?vendor=chainguard)

<!-- hub-links:end -->
