# Post-quantum roadmap: ki-metadata-workbench

**Research date:** December 4, 2026 (America/Denver). **Execution revision:** December 5, 2026. Complete the implementation and required verification below.

**Inspected source:** `release/consolidated` at `934343977988510d5ab5b282d22f5ae0c0e22398`. Publish through the existing consolidated branch after rechecking its head; preserve concurrent work and existing branch controls.

## Execution

Implement this repository through compilation, tests and its authorized runtime workflow before advancing to unrelated work. Inspect the files needed for the current change and follow immediate dependencies as they are reached. Enter another repository only to implement a dependency this change needs, then return.

Reproduce failures, repair their cause and rerun the failing operation using existing authorized resources. Keep compiler errors, native bindings, toolchain setup and provider integration in the active task until they work. A checkpoint or dependency label never substitutes for the repair.

Use the specified cryptographic profile. Resolve implementation questions in source or a focused experiment, then continue the code. Preserve the required security, recovery and performance tests. Publish through existing branch policy and preserve custody, tenant isolation, owner Stop and spending controls. Report the changed commit, actual check result and next executable action concisely.


## Threat and selection basis

[NIST's December 3 statement](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) calls for accelerated PQ migration while retaining confidence in its standards. [CIRG's November 30 assessment](https://cirg.org/statements/1/) recommends the highest security level the application supports, mathematical diversity, and replaceable schemes. Plan for accelerated mathematical and automated cryptanalysis as a conservative threat assumption. There is no asserted break date or measured exponential attack forecast. Long-lived records and migration lead time justify starting now.

Use standardized [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final), [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final), and [SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) through maintained implementations; review current errata. Existing strong symmetric encryption remains useful. Native algorithm support is separate from a qualified protocol, protected key custody, and observed use.

## Actual product boundary

The workbench is a local Electron application with a Rust metadata engine and bundled or explicitly selected ExifTool/FFmpeg/ffprobe tools. `electron/main.cjs` blocks renderer HTTP(S)/WebSocket traffic, gates filesystem access through selected paths/tokens, validates preset imports, and requires explicit confirmation for original replacement and restoration. `docs/SECURITY.md` states that there is no account, telemetry, auto-update, upload, encryption, secure erasure, or automatic backup expiry implementation.

The immediate PQ targets are trusted installer/tool distribution, authentic policy/preset exchange, and protected custody of private backups and exported audits. The editor does not need a networked identity system. Preserve all local operation and the fact that cleaning metadata leaves originals and `.ki-backups` containing the removed material.

## Work packages

### 1. Extend the real release assembly, then verify at intake

`scripts/package-github-release.py` already binds current Windows artifact bytes to source, runtime-integrity and installed-desktop evidence. `scripts/assemble-release.py` verifies platform artifact lengths/digests and emits `BUILD_PROVENANCE.json`; `vendor/manifest.json` identifies bundled tool bytes. Extend these existing final-byte boundaries with additive SHA-512 digests and the shared signed release statement.

**Implement the artifact:** `release/publish/PQC_RELEASE.json` and detached signatures. Bind product/version/platform/architecture, source and lockfile identities, every shipped executable/package, runtime dependencies, vendor-tool hashes, provenance/evidence digests, minimum release epoch and trusted key IDs. Use ML-DSA-87 plus the established classical signature with both required. Require an offline SLH-DSA-SHA2-256s companion for high-consequence release-root checkpoints.

Verification belongs before installation, unpacking or execution. A published checksum next to a download is not an independently trusted publisher identity. Establish a protected bootstrap and rotation policy, then verify a real packaged installation. Preserve existing Windows unsigned/Authenticode status and do not introduce Azure or a paid signing service. The source currently has no auto-updater; this roadmap must not claim or silently introduce one.

### 2. Make trust decisions for imported presets and selected tools explicit

Presets are bounded data, not executable authority. A signed team-policy pack may identify an approved policy publisher, but its fields remain subject to the current complete-pack validation and user selection. **Implement the profile at:** `docs/security/PQC_ARTIFACT_PROFILE.md`, documenting release/tool/preset statements and their distinct trust roots.

For an externally selected tool, record the chosen executable identity and compare with the enrolled tool policy before execution where that policy applies. Do not accept a signature as proof a parser is safe. Retain filesystem scopes, no-clobber output, inspect-only restrictions, subprocess protocol limits and current native validation. Separate arbitrary user-owned presets from organization-authoritative policy; the existence of a signature must not mint authority to replace originals.

### 3. Protect private recovery without changing cleaned media bytes

Current `presets.json`/`tools.json`, history journals, snapshots and verified complete original backups are local data. The security document explicitly says journals are not authenticated against the same OS account and no encryption is implemented. Classify these stores and add a bounded authenticated 256-bit encryption option for protected archives/history with owner-controlled OS/key custody and tested recovery. Original backup placement and user-visible restoration semantics must remain explicit; never claim metadata was erased while a recoverable original remains.

A protected archive manifest should bind source/output digest, cleanup policy, tool identity, operation/generation and backup relationship. Keep secrets out of renderer state, logs and portable packages. If recipient sharing is required, qualify a reviewed classical/PQ hybrid envelope; do not invent a combiner or retain a separately decryptable classical escape. Preserve existing raw-media payloads and SHA-256/BLAKE3 identities, adding stronger digests instead of changing historical IDs.

### 4. Qualify the packaged application and restoration

Use the existing native/media/privacy/enterprise/desktop/package verification paths. On real supported Windows and Linux installations, verify a legitimate signed package, inspect media, save a cleaned copy, explicitly replace an original, reopen history, and restore it. Corrupt the executable/tool, change a path or artifact length, substitute policy/family/version, remove either mandatory signature, replay a retired root, swap backups between source files, and inject an interrupted write. Rejection must preserve the last good original and the current write lock.

Measure complete local workflows and peak memory with real files; use LAT-D for release/archive operations and the applicable native/browser class for any protected interactive session. Benchmark ML-DSA-87 for artifact/policy verification, retaining 65 only as a measured hot-path floor if an actual high-volume authority workflow requires it. Signing every media frame provides no benefit here.

## Delivery and acceptance

The Windows release workflow publishes only from its guarded main path; retain the existing workflow, source-to-artifact checks, and no-preview policy. This public roadmap names only this repository's public implementation and standard interfaces. No private counterpart topology, new hosted backend, paid capacity or Windows signing change is required.

KQRS 0.4.1-draft in `docs/kqrs/` applies to G-01, Q-02–Q-07/Q-10, P-07/P-08/P-10, A-05, I-03/I-04/I-06/I-08 and V-01/V-02/V-07. Completion is trusted final binaries plus preserved useful save/restore behavior and tested private custody. Signatures authenticate artifact origin; they do not certify image anonymity, C2PA provenance, safety, or successful metadata erasure.

## Required security and implementation limits

Implement the specified cryptographic profile through the existing architecture and supported runtimes. Resolve a concrete implementation question in source or a focused experiment, then finish the affected code and tests. Preserve feature semantics, operational authority, owner Stop, approved costs and deployment controls. Maintain the required security floor, reviewed composition and independently provisioned trust.

Maintain a versioned security floor and monotonically advancing policy/key epochs in every applicable trust and recovery path. Required classical and PQ components use AND verification of the same context-bound statement; failure of either, unsupported suites, missing keys, parser errors and provider outages fail closed for the protected effect. Never fall back to a weaker algorithm or restore a revoked epoch to obtain availability. Rollback is allowed only to a demonstrably security-equivalent or stronger configuration that still satisfies the current floor. Preserve historical verification without reopening historical authority.

NEVER weaken cryptographic strength, proof relations, privacy, tenant isolation, current revocation, delegated authority, owner Stop, protected effect fences, test coverage or acceptance thresholds to gain speed, compatibility, a passing score or apparent completion. Protect issuer/root keys, canonical policy and the acceptance evaluator from candidate/agent self-modification; a candidate cannot choose its own trust root, rewrite its qualification evidence or promote itself. Complete every required boundary and its actual verification without introducing a weaker fallback.

## Preserved performance qualification

Offline packaging, tool validation and archival custody use LAT-D with declared turnaround, throughput and resource budgets. Any protected interactive native-app session uses LAT-N; a supported browser endpoint uses LAT-W. A required tool/preset check remains inside the operation before mutation.

For a qualifying LAT-N/LAT-W cell, preserve KQRS-LAT-001's complete-session added-overhead p95/p99 limits of 10/25 ms and 30/100 ms respectively, and cold local initialization plus first-session p95/p99 limits of 250/500 ms and 1,000/2,000 ms. Established authenticated bulk throughput must retain at least 95% of the matched baseline; each browser main-thread blocking segment attributable to the path is at most 50 ms. Measure the separately registered absolute full-path and first-use SLOs with network, queueing, proof/policy/model work and required effects enabled.

Collect at least 10,000 completed fresh/warm observations plus all failures per cell in each of three repetitions; collect at least 1,000 independent cold starts plus failed starts per cell in each of three repetitions. Use the preregistered one-sided 95% upper confidence bound for tail-overhead/cold limits and throughput loss, preserving candidate/baseline uncertainty, temporal correlation, censored observations and every error. Each repetition must pass. Candidate non-security failure rate may increase by no more than 0.1 percentage points over the matched baseline and must meet the absolute SLO; a protected-invariant failure fails regardless of speed. LAT-C/LAT-D use their registered class-specific limits and evidence plan without inheriting an interactive designation. Missing budgets or insufficient samples mean unqualified, never permission to loosen limits after seeing results.

## Source evidence inspected

- [AGENTS.md](https://github.com/seismicgear/ki-metadata-workbench/blob/934343977988510d5ab5b282d22f5ae0c0e22398/AGENTS.md)
- [README.md](https://github.com/seismicgear/ki-metadata-workbench/blob/934343977988510d5ab5b282d22f5ae0c0e22398/README.md)
- [docs/SECURITY.md](https://github.com/seismicgear/ki-metadata-workbench/blob/934343977988510d5ab5b282d22f5ae0c0e22398/docs/SECURITY.md)
- [docs/GITHUB_RELEASES.md](https://github.com/seismicgear/ki-metadata-workbench/blob/934343977988510d5ab5b282d22f5ae0c0e22398/docs/GITHUB_RELEASES.md)
- [package.json](https://github.com/seismicgear/ki-metadata-workbench/blob/934343977988510d5ab5b282d22f5ae0c0e22398/package.json)
- [package-lock.json](https://github.com/seismicgear/ki-metadata-workbench/blob/934343977988510d5ab5b282d22f5ae0c0e22398/package-lock.json)
- [native/Cargo.toml](https://github.com/seismicgear/ki-metadata-workbench/blob/934343977988510d5ab5b282d22f5ae0c0e22398/native/Cargo.toml)
- [native/Cargo.lock](https://github.com/seismicgear/ki-metadata-workbench/blob/934343977988510d5ab5b282d22f5ae0c0e22398/native/Cargo.lock)
- [electron/main.cjs](https://github.com/seismicgear/ki-metadata-workbench/blob/934343977988510d5ab5b282d22f5ae0c0e22398/electron/main.cjs)
- [electron/security.cjs](https://github.com/seismicgear/ki-metadata-workbench/blob/934343977988510d5ab5b282d22f5ae0c0e22398/electron/security.cjs)
- [scripts/assemble-release.py](https://github.com/seismicgear/ki-metadata-workbench/blob/934343977988510d5ab5b282d22f5ae0c0e22398/scripts/assemble-release.py)
- [scripts/package-github-release.py](https://github.com/seismicgear/ki-metadata-workbench/blob/934343977988510d5ab5b282d22f5ae0c0e22398/scripts/package-github-release.py)
- [vendor/manifest.json](https://github.com/seismicgear/ki-metadata-workbench/blob/934343977988510d5ab5b282d22f5ae0c0e22398/vendor/manifest.json)
- [.github/workflows/windows-release.yml](https://github.com/seismicgear/ki-metadata-workbench/blob/934343977988510d5ab5b282d22f5ae0c0e22398/.github/workflows/windows-release.yml)
- [docs/kqrs/adoption.json](https://github.com/seismicgear/ki-metadata-workbench/blob/934343977988510d5ab5b282d22f5ae0c0e22398/docs/kqrs/adoption.json)
