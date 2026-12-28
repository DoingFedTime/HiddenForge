# Standards mapping

How HiddenForge 3.0 lines up with the security standards that apply to a
container image and the project that builds it. Each row names the evidence and
gives a status:

- **Met**: the control's intent is fully covered, and the evidence is a test,
  a release check, a file or a measurement you can check.
- **Partial**: some of it is covered. The row says what is missing.
- **Not met**: it is not covered. The row says why.
- **N/A**: the control is about something HiddenForge does not do.
- **Alternative**: the control's mechanism is not used, and a different one covers its intent. The row names it.

This is a mapping, not a certification. No assessor has reviewed it. Where a
standard is written for an organisation (an agency, a vendor) rather than for
one image, the row covers the part an image and its build can satisfy, and says
so.

Evidence paths are relative to the repository root. "Release checks" means the
lint, test and scan steps the maintainer runs on their own machine before each
release, and "the daily rescan" a scheduled job there that scans the published
image again every day. Neither the test suites nor that job are published, so a
row that cites them is the maintainer's report. "doctor" means `hiddenforge doctor`, which reads
the limits a running container really has.

---

## NIST SP 800-190, Application Container Security Guide

Section 4 lists the risks; section 5 the countermeasures. One row per risk.

| Risk | Status | What HiddenForge does | Evidence |
|---|---|---|---|
| 4.1.1 Image vulnerabilities | Partial | 3.0.3 had 0 findings from trivy and grype on 2026-12-28, at every severity. 3.0.1 shipped with OpenSSL 3.5.9 findings that scanners listed after its build; 3.0.2 and 3.0.3 carry OpenSSL 3.5.10. A build with any finding fails. A daily job on the maintainer's machine scans the published image again at every severity and rebuilds master from the verified inputs, so an advisory published after a release is caught. The base and both builder images are not the newest available (`docs/DEPENDENCIES.md`). | Release checks: `trivy image` (every severity, unfixed included) and `grype` (`--fail-on negligible`); the daily rescan |
| 4.1.2 Image configuration defects | Met | No shell, no package manager, no interpreter, no setuid or setgid file. Tor's relay code compiled out. Starts as root by default for two documented reasons; no-root mode removes even that. | `Dockerfile`; SECURITY.md "Accepted findings"; image file list (758 entries, none setuid/setgid, measured on 3.0.2) |
| 4.1.3 Embedded malware | Partial | Every input is checked against its publisher's signature before it enters the build, and every build step runs with `--network=none` (the base and builder images are pulled by digest). No malware scanner is run over the image; integrity of the inputs is the control relied on. | `scripts/build_inputs.py verify` |
| 4.1.4 Embedded clear-text secrets | Met | The image holds no secret. Service keys live on the operator's volume, optionally sealed. gitleaks scans every commit and the working tree. | Release checks |
| 4.1.5 Use of untrusted images | Met | Base and builder images are Docker Hardened Images pinned by digest; Docker's signed provenance was verified before adoption. The release is signed over its digest. | `Dockerfile` `ARG` digests; `signatures/` |
| 4.2.1 Insecure registry connections | Met | Both registries refuse plain HTTP and redirect to HTTPS. | `curl -sI http://sambent.dev/v2/` and `curl -sI http://registry-1.docker.io/v2/` both answer 301 to the `https://` URL (checked 2026-12-03) |
| 4.2.2 Stale images in registries | Partial | The daily scheduled scan reports a finding that appears after a release. Old releases stay pullable by design (pinned deployments depend on them); SECURITY.md says which are supported. | SECURITY.md "Supported Versions" |
| 4.2.3 Insufficient registry authentication | Met | Push needs an authenticated token on the maintainer's own registry. Pull is anonymous on purpose. | An unauthenticated `POST https://sambent.dev/v2/sam/hiddenforge/blobs/uploads/` answers 401; an anonymous token pulls the 3.0.2 manifest (checked 2026-12-03) |
| 4.3 Orchestrator risks | N/A | HiddenForge ships compose files, not an orchestrator. The compose files isolate the backend on an `internal: true` network. | `docker-compose.yml`, `podman-compose.yml` |
| 4.4.1 Runtime software vulnerabilities | Met | Two stacked seccomp filters (engine default plus Tor's `Sandbox 1`), `no-new-privileges`, all capabilities dropped and only the needed ones added. | compose files; doctor |
| 4.4.2 Unbounded network access | Met | The backend has no route out (`internal: true`). Tor's container resolves only through itself (`dns: 127.0.0.1`). Helpers run under Landlock with TCP denied where the kernel supports it (TCP needs Landlock ABI 4, Linux 6.7 or later); otherwise the capability, seccomp and Tor sandbox layers remain. | compose files; `hiddenforge-rs/src/landlock.rs` |
| 4.4.3 Insecure container runtime configuration | Met | `doctor` fails a container with `seccomp=unconfined`, missing `no-new-privileges`, extra capabilities or swap. | `scripts/hiddenforge` `cmd_doctor` |
| 4.4.4 App vulnerabilities | Met | Tor and the guard monitors run as uid 100 with no capabilities. The supervisor confines itself with Landlock where the kernel supports it, and holds no `CAP_KILL`. No process can dump core or be ptrace-attached. | measured `CapEff` (README "Security Architecture") |
| 4.4.5 Rogue containers | N/A | A host concern. |  |
| 4.5 Host OS risks | Partial | Outside the image. README recommends rootless Podman, where a container escape lands in an unprivileged user, and documents time sync and swap. Nothing enforces the host's configuration. | README "Rootless Podman" |

## NIST SP 800-218, Secure Software Development Framework (SSDF) 1.1

| Practice | Status | What HiddenForge does | Evidence |
|---|---|---|---|
| PO.1 Security requirements | Met | A written threat model states the adversary, what is defended and what is not. | `docs/THREAT-MODEL.md` |
| PO.3 Supporting toolchains | Met | Builders pinned by digest (DHI python dev, DHI rust); check tools pinned by digest. | `Dockerfile`; release checks |
| PO.5 Secure build environments | Partial | Builds are offline (every build step runs with `--network=none`; only the pinned base and builder images are pulled) and reproducible. Release builds run on the maintainer's own machine, not an isolated, ephemeral build service. | `Dockerfile`; reproducibility check |
| PS.1 Protect all forms of code from tampering | Partial | Code is on the maintainer's own Forgejo with authenticated push. Commits are not signed; the signed release digest and the reproducible build are what bind the published image to the source. | `signatures/` |
| PS.2 Provide a mechanism to verify release integrity | Met | Each release is signed over its image digest with ML-DSA (FIPS 204): ML-DSA-65 for 3.0.1 and earlier, and an ML-DSA-87 signature was added over the 3.0.1 digest. 3.0.2 is signed with both; 3.0.3 and later are signed with ML-DSA-87 only. `hiddenforge verify-image` checks them against keys pinned in the CLI; the 3.0.2 CLI requires the ML-DSA-87 one for any release after 3.0.1. The signing keys are files on one workstation. No hardware signature is published for 3.0.x; the CLI reports that. | `signatures/`; `scripts/hiddenforge` `cmd_verify_image` |
| PS.3.1 Archive each release's components | Met | The exact build inputs are locked by hash in `build-inputs.sha256` and kept as one archive per release, for each 3.x release. | `build-inputs.sha256`; `scripts/build_inputs.py pack` |
| PS.3.2 Collect and share provenance (SBOM) | Partial | An SPDX SBOM can be produced for any published digest (`hiddenforge sbom`). No signed build-provenance attestation is published: buildx's attestation embeds timestamps that would make the digest unreproducible, so reproducibility is offered instead. | `scripts/hiddenforge` `cmd_sbom` |
| PW.4 Reuse well-secured software | Met | Hardened vendor base images; Tor from its developers' signed release; one Rust crate (`libc`). | `Dockerfile`; `hiddenforge-rs/Cargo.lock` |
| PW.6 Compiler and build hardening | Met | Tor: `-D_FORTIFY_SOURCE=3` with fortify-headers, `-fstack-clash-protection`. Rust: overflow checks on in release, `panic = "abort"`, LTO. Control-flow integrity (CET) is not available on musl. | `Dockerfile`; `hiddenforge-rs/Cargo.toml` |
| PW.7 Review and analyse code | Met | `cargo clippy -D warnings`, `cargo fmt --check`, ruff and mypy; the Rust runtime was checked against the 2.x Python reference by differential tests; the tests that need no system call also run under Miri, which found no undefined behaviour. | Release checks (fmt, clippy, ruff, mypy); Miri, llvm-cov and cargo-mutants are run by hand, not at every release |
| PW.8 Test executable code | Partial | Rust unit tests, differential tests against the 2.x reference (torrc, setup, wizard, guard decisions, the CLI), live end-to-end tests on Docker and rootless Podman. The Rust runtime was mutation-tested with cargo-mutants over the whole crate on 2026-11-08: 2,748 mutants, 1,286 caught (47%), 1,246 missed, 20 timed out, 196 could not be built (165 in the first pass plus 31 found when it was re-run). The misses were sorted into 179 open items and all are closed: a test was added and the run repeated, a later code change made the item moot, or it was dismissed with a written reason. The run was not repeated after the crate changed later in 3.0.0 and in 3.0.1, 3.0.2 and 3.0.3. The Python operator CLI has only a small fixed-list mutation spot-check. Line coverage of the Rust runtime is measured with `cargo llvm-cov`; the container-only files (the supervisor loop, the Landlock set-up) are the low ones, and the live tests exercise them. Not done: fuzzing, fault injection and long-duration soak testing. | Release checks |
| PW.9 Secure defaults | Met | The shipped compose files are the hardened configuration; nothing needs turning on. | compose files |
| RV.1 Identify vulnerabilities continuously | Met | Daily scheduled rescan at every severity; SECURITY.md reporting channel. | Daily rescan; `SECURITY.md` |
| RV.2 Assess, prioritise and remediate | Met | Response timeline in SECURITY.md; a finding in the published image triggers a release. | `SECURITY.md` |
| RV.3 Analyse root causes | Partial | Root causes are recorded in the CHANGELOG (the 3.0 rebuild exists because of one). There is no formal post-incident process. | `CHANGELOG.md` |

## NIST SP 800-53 Rev. 5 (selected controls)

| Control | Status | What HiddenForge does | Evidence |
|---|---|---|---|
| AC-3 Access enforcement | Partial | Opt-in client authorization: only holders of an authorized x25519 key can fetch the service's descriptor. Off by default, and access control inside the application remains the application's job. | `hiddenforge-rs/src/clientauth.rs`; `client-auth` |
| AC-6 Least privilege | Met | Per-process capability sets measured and documented; Tor and monitors hold none. No-root mode: nothing ever runs as root. | README; `hiddenforge setup --no-root` |
| CM-2 Baseline configuration | Met | Image inputs locked by hash; base by digest; generated torrc identical for identical environment. | `build-inputs.sha256`; release checks (torrc compared with the 2.x runtime) |
| CM-7 Least functionality | Met | No shell or tools in the image. The 2.x compatibility names answer only the exact forms 2.x ran and refuse everything else. Relay code compiled out. | `hiddenforge-rs/src/compat.rs`; `tor --list-modules` in the build |
| CM-14 Signed components | Met | Package indexes verified against pinned DHI and Alpine keys; Tor against Tor's release keys; the release image is signed. | `scripts/build_inputs.py`; `signatures/` |
| RA-5 Vulnerability monitoring and scanning | Met | Two scanners on every build, and again daily on schedule. | Release checks; daily rescan |
| SA-10 Developer configuration management | Met | All changes through version control; release tags; CHANGELOG. | repository |
| SA-11 Developer testing and evaluation | Partial | See SSDF PW.7 and PW.8, including what is not done. | Release checks |
| SC-28 Protection of information at rest | Partial | Opt-in: service keys sealed with AES-256-GCM under an scrypt-derived key, decrypted only into RAM. Off by default, and it protects a stopped volume or a backup, not a running host or a passphrase kept beside the volume. | `hiddenforge-rs/src/keycrypt.rs`, `sealed.rs` |
| SC-39 Process isolation | Met | Separate users, Landlock domains per helper (where the kernel supports Landlock), seccomp, no ptrace. | `hiddenforge-rs/src/landlock.rs` |
| SI-2 Flaw remediation | Met | Tor is compiled from source, so a Tor security release ships without waiting for a distribution package. | `Dockerfile` |
| SI-7 Software, firmware and information integrity | Met | Inputs verified before every build; the image verifiable after pull. | `scripts/build_inputs.py`; `hiddenforge verify-image` |
| SR-3 Supply chain controls | Met | Offline build from a locked, verified input set; two independent scanners. | as above |
| SR-4 Provenance | Partial | Every input's origin and signature is checked and recorded. No signed provenance attestation is published for the image (see SSDF PS.3.2). | `scripts/build_inputs.py` |
| SR-11 Component authenticity | Met | DHI provenance verified at adoption; DHI and Alpine index signatures and Tor signatures checked on every build. | `signatures/` |

## NIST SP 800-57 Part 1, key management

For the onion service key (Ed25519, generated by Tor or offline by `vanity`).

| Topic | Status | What HiddenForge does |
|---|---|---|
| Generation | Met | By Tor, or offline in a container with no network (`hiddenforge vanity`). |
| Storage | Partial | Mode 0600 in a 0700 directory owned by the tor user; optionally sealed. Sealing is opt-in. |
| Backup | Met | `hiddenforge backup` produces an authenticated encrypted archive (age, or gpg with `--require-aead`). |
| Rotation | Met | `hiddenforge rotate --confirm ROTATE` archives the old identity and starts a new one. |
| Destruction | Partial | A migrated plaintext key is overwritten before removal. On copy-on-write filesystems and SSDs an overwrite cannot reach every copy; the README says so (README, key encryption at rest). |

Cryptography used:

| Use | Algorithm | Standard | Note |
|---|---|---|---|
| Release signature | ML-DSA-65 (category 3) for 3.0.1 and earlier; ML-DSA-87 (category 5) added over the 3.0.1 digest; 3.0.2 carries both; ML-DSA-87 only from 3.0.3 | FIPS 204 | Algorithm, not a FIPS 140 validated module claim. ML-DSA-87 is the parameter set CNSA 2.0 names for signatures. The signing key is a file, not held in a hardware module |
| Key sealing cipher | AES-256-GCM | SP 800-38D | 96-bit random nonce, 128-bit tag, the header authenticated as additional data |
| Key sealing KDF | scrypt (N=2^17, r=8, p=1) | RFC 7914 | **Not a NIST-approved KDF.** SP 800-132 specifies PBKDF2. scrypt was chosen for its memory hardness against offline guessing; a deployment that must use only approved algorithms should not enable sealing |
| Randomness | OpenSSL `RAND_bytes` | SP 800-90A DRBG in OpenSSL 3 | |

## SLSA v1.0, build track

| Level | Status | Why |
|---|---|---|
| Build L1 (provenance exists) | Not met | No provenance attestation is published (see SSDF PS.3.2). |
| Build L2, L3 | Not met | Follow from L1, and L3 needs an isolated build service. |

What is offered instead: anyone can rebuild the image from the tagged source and
the locked inputs and compare the digest. A reproducible build lets others confirm
that the published digest matches the tagged source and locked inputs, without
trusting the builder.

## CIS Docker Benchmark (image and runtime sections)

| Recommendation | Status | Note |
|---|---|---|
| 4.1 Create a user for the container | Partial | Starts as root by default to hand the key volume to the tor user, then drops; no-root mode starts as uid 100 |
| 4.2 Use trusted base images | Met | DHI by digest |
| 4.3 Do not install unnecessary packages | Met | Tor, its libraries, the `hiddenforge` binary and the mkp224o vanity generator |
| 4.4 Scan and rebuild images | Met | Two scanners, daily |
| 4.5 Enable content trust | Alternative | Docker Content Trust is not used; the release is signed with ML-DSA (FIPS 204) and verified by `hiddenforge verify-image` |
| 4.6 Add HEALTHCHECK | Met | In the image. The Podman compose file omits the compose-level healthcheck on purpose (README) |
| 4.8 Remove setuid and setgid permissions | Met | None in the image |
| 4.9 Use COPY instead of ADD | Met | No `ADD` |
| 4.10 Do not store secrets in Dockerfiles | Met | None |
| 5.3 Restrict Linux kernel capabilities | Met | `cap_drop: ALL` plus the minimum |
| 5.10 Limit memory | Met | `mem_limit` with swap disabled |
| 5.12 Mount the root filesystem read-only | Met | `read_only: true` |
| 5.21 Do not disable the default seccomp profile | Met | doctor fails a container that does |
| 5.25 Restrict privilege escalation | Met | `no-new-privileges` |
| 5.28 Use the PIDs cgroup limit | Met | `pids_limit: 256` |
