# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| 3.0.x | Yes |
| 2.1.x | No. Upgrade to 3.0: it is a drop-in replacement (same compose files, keys, address and commands). 2.1.x images cannot be rebuilt from source any more, because their pinned Alpine packages have been pruned |
| 2.0.x | No. 2.0.4's image carries known CVEs that 2.1.0 fixed; see the [CHANGELOG](CHANGELOG.md) |
| 1.x | No |

## Reporting a Vulnerability

**Do not open a public issue for security vulnerabilities.**

Report privately by email to the maintainer; contact details are on the
[maintainer's profile](https://sambent.dev/sam). Encrypt sensitive reports with
the maintainer's published key where possible.

Please include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Any suggested fix (optional)

**Response timeline:**
- Acknowledgement on a best-effort basis
- Assessment and severity rating within 7 days
- Patch and coordinated disclosure within 30 days for confirmed issues

## Scope

In scope:
- The Dockerfile, the build inputs and their verification (`scripts/build_inputs.py`)
- The runtime binary (`hiddenforge-rs/`): torrc generation, the supervisor,
  the guard monitors, key sealing, the 2.x compatibility names
- The operator CLI (`scripts/hiddenforge`): `setup`'s generated files, key
  handling in `backup`/`restore`/`encrypt-key`/`decrypt-key`/`unseal-keys`/`vanity`/`client-auth`,
  and `verify-image`'s signature checking
- The offline setup wizard (`wizard/`)
- Tor configuration hardening gaps
- Container escape via misconfiguration

Out of scope:
- Vulnerabilities in Tor itself (report to the [Tor Project](https://gitlab.torproject.org/tpo/core/tor/-/issues))
- Vulnerabilities in Docker Hardened Images packages (report to Docker)
- Social engineering
- Physical attacks on the host

## Accepted findings (and why)

Static scanners flag a few things here that are deliberate. They are recorded so
a future reader does not "fix" them into a regression.

**The image starts as root by default.** `hadolint`/Trivy DS-0002 want a non-root
`USER`. At start-up the supervisor needs root for one job: handing the
operator's key bind mount to the `tor` user (uid 100) and dropping to it before
Tor and the guard monitors run. After that it keeps only what republishing the
address needs. Measured: `CapEff 0xc2` (`DAC_OVERRIDE`, `SETUID`, `SETGID`) under
the Docker compose file and `0xc0` under the Podman one; Tor and the monitors hold
no capabilities at all, and the supervisor holds no `CAP_KILL`. Where the kernel
supports Landlock it confines itself with it (the start-up log says `Landlock
enforced (ABI n)` or `Landlock not applied`), and it never touches the network. If you can hand the key
directory to uid 100 yourself, `hiddenforge setup --no-root` starts the container
as uid 100 with no capabilities, and nothing ever runs as root.

**The image has no shell, no coreutils and no Python.** Every command it runs
is `hiddenforge <command>`. One other name exists, `/sbin/su-exec`, a link to the
same binary: compose files already on operators' hosts declare the healthcheck
as `su-exec tor python3 /usr/local/bin/healthcheck.py`, and an image update
cannot change them. That exact command (with or without `--json`) runs the
native healthcheck as the tor user; anything else under that name is refused
(`hiddenforge-rs/src/compat.rs`).

**`unsafe` in the Rust binary.** Every `unsafe` block in the shipped code is a
system call through `libc` or a call into OpenSSL's libcrypto (declared in this
crate), with a `SAFETY:` comment (or, for the two `unsafe fn`s, a `# Safety`
section) saying why the arguments are valid. The test modules contain more,
including a counting allocator. The binary depends on no other crate, so apart
from libc and libcrypto there is no unsafe code it did not write itself.

## Limits of this release

What 3.0.x does not have, so that nobody assumes it does:

- **One kind of signature, one signer.** The release is signed with ML-DSA only
  (see [Release signing keys](#release-signing-keys)). The hardware-held
  (SSH-FIDO2) half of the hybrid signature is not present, so
  `hiddenforge verify-image` reports `complete: false`. The signing keys are
  files on the maintainer's workstation; anyone who copies one can sign as the
  maintainer. The reproducible build is the second check: do not rely on the
  signature alone, rebuild the tagged source from the published inputs and
  compare the digest.
- **Commits are not signed.** Only tagged, signed releases are meant to be run.
- **Not fuzzed, fault-injected or soak-tested.** The Rust runtime has unit
  tests, differential tests against the 2.x reference, one cargo-mutants run over
  the whole crate (2026-11-08: 1,286 of 2,748 mutants caught; the 1,246 misses
  were all closed by tests, later code changes or written reasons), Miri over the
  tests that need no system call, and live end-to-end tests. The Python operator
  CLI has only a small fixed mutation spot-check. The supervisor
  loop and the Landlock set-up are covered by the live tests only.
- **A vendor in the chain.** The base image and the Tor libraries are Docker's
  builds of Alpine packages (see [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)).
- **Tor's limits are Tor's limits.** A global passive adversary that can watch
  both ends of a connection, a compromised host, and an application that gives
  away where it lives are outside what this image can defend.

## Release signing keys

| Key | Algorithm | Signs | Public key (SHA-256 of the file) |
|---|---|---|---|
| `signatures/sambent-mldsa87.pub` | ML-DSA-87 (FIPS 204, category 5) | added over the 3.0.1 digest; 3.0.2 (unreleased) and later | `cae6ae3e2c3e760b7a1cb9ef067ddb62c52c6be80b5154dc71f5410bd4e419f0` |
| `signatures/sambent-mldsa.pub` | ML-DSA-65 (FIPS 204, category 3) | 2.0.4 to 3.0.2 | `4ae873ade7ee596c815f55f3052c0f01020b1817f86eaf15ab67c8fc77cbfd22` |
| `signatures/allowed-signers` | SSH-FIDO2 (hardware key) | 2.0.4 and earlier | see `signatures/README.md` |

The ML-DSA signature moves from ML-DSA-65 to ML-DSA-87. 3.0.2 is not released
yet; steps 2 and 3 describe how it and later releases will be signed:

1. **3.0.1** was released with ML-DSA-65. An ML-DSA-87 signature over the same
   digest was added afterwards (`hiddenforge.digest.mldsa87`); the image did not
   change.
2. **3.0.2** is signed with both, so the 3.0.1 CLI, which knows only the
   ML-DSA-65 key, can still verify it.
3. **3.0.3 and later** are signed with ML-DSA-87 only. ML-DSA-65 signatures stop
   being produced, and verifying those releases needs the 3.0.2 CLI or later.

The CLI from 3.0.2 (on the development branch until then) checks every ML-DSA signature in the set and requires the
ML-DSA-87 one. It accepts ML-DSA-65 alone only for releases made before the
cutover: their digests (2.0.4 to 3.0.1) are listed in `scripts/hiddenforge`.
For any other digest, a set without the ML-DSA-87 signature is refused, so
deleting it does not fall back to the older key.

## Repository history

The history of this repository has been rewritten three times. Commit ids quoted
in the documents of older tags may therefore no longer resolve.

| Date | What changed |
|---|---|
| 2026-09-25 | Before the 2.1.0 work was first published: commits that had never been pushed were rewritten to remove working notes. No published commit changed |
| 2026-10-30 | Published history: working notes and a compiled Python file were removed from every commit, and commit messages reworded. Trees are otherwise identical, authors and dates unchanged, and every tag re-pointed |
| 2026-11-23 | Published history rewritten again; tags re-pointed |

After each rewrite, every release tag points to a commit with the same
release-image inputs as before (the files copied into each image), and no image
digest or signature changed. The image build context holds no git history and
commit dates were kept, so `SOURCE_DATE_EPOCH` and the reproducible digests are
unaffected.
