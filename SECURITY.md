# Security Policy — fibemate-mobile

FIBEMATE Mobile is a pre-release Expo / React Native client for FIBEMATE. It
is under active development and has **not been production-hardened**. See
`SECURITY-NOTES.md` for advisories and application-level security notes.

## Supported Versions

| Version | Supported |
|---------|-----------|
| `main` | :white_check_mark: |
| pre-release builds / older commits | :x: |

There is no supported production release yet. Security fixes land on `main`;
rebuild from `main` rather than relying on an older development build.

## Reporting a Vulnerability

Do **not** open a public issue for a security report.

Email **security@fibemate.net** (PGP key available on request) with:

- a description of the issue and the affected commit or build;
- reproduction steps or a proof of concept;
- an impact assessment.

We aim to acknowledge reports within **72 hours** and to provide an initial
assessment within three days.

## Scope

In scope:

- Hybrid PQC key exchange (ML-KEM-768 + X25519), the X3DH-style OPK pool, and
  session/key handling under `src/crypto/` and `src/services/`.
- SM2 / SM3 / SM4 identity-crypto integration (`sm-crypto` usage and the
  crypto modules under `src/crypto/`) and native entropy wiring in
  `src/polyfills/crypto.ts`.
- Client-side key publication and lookup: SM2 public-key format checks, the
  no-fallback send path, and handling of peer identity keys.
- Local key and shard storage (`src/services/`), including Expo SecureStore /
  AsyncStorage usage and native storage adapters.
- Message encryption/decryption paths and client-side data exposed to the UI.

Out of scope:

- Backend API, registration server, and web client in the main
  `Lennonhaha/fibemate` repository. Server-side validation of registration
  records is tracked upstream (for example `Lennonhaha/fibemate#263`).
- The desktop client (`fibemate-tauri`) and the React Native CLI self-test
  panel (`fibemate-react-native`).
- Third-party dependencies, the Expo SDK, and Android / iOS platform issues
  (report upstream).
- Physical device access, social engineering, or denial of service without a
  cryptographic component.

## Known Advisories and Security Notes

`SECURITY-NOTES.md` records advisories present in the lock file with no
upstream fix, together with reachability evidence and application-level notes:

- `braces` and `node-forge` in the Expo / Metro toolchain: not reachable from
  the app import graph, and no upstream fix was available at last review.
- Vendored `jsbn` random pool: unreachable and deleted on 2026-10-28; the live
  SM2 path is fail-closed and requires a real `getRandomValues`.
- SM2 private key published as the registered identity key: client-side
  interception is fixed; server-side validation remains open upstream
  (`Lennonhaha/fibemate#263`).

Review that file alongside this policy. Update it when the dependency graph or
advisory status changes.

## Code Review Status

This repository is maintained by a **single maintainer**, and **no merged
change is approved by a second person**. The OpenSSF Scorecard `Code-Review`
check therefore reports no approved changesets. That is a structural
limitation of an unsponsored project, not an absence of checks.

Changes to `main` must pass the required checks:

| Gate | What it enforces |
|------|------------------|
| `Lint + Type-check + Test (Expo)` | eslint, `tsc --noEmit`, and the `node:test` suite |
| `dco` | every commit carries a `Signed-off-by` trailer (DCO 1.1) |
| `interop` | ML-KEM-768 cross-implementation interop and vector gate |
| `Analyze (javascript-typescript)` | CodeQL code scanning |

CI also runs advisory steps (Expo SDK alignment, Expo doctor, PQC dependency
alignment). We do **not** claim independent human review of any change.

## Scorecard Governance

OpenSSF Scorecard checks that do not describe a fixable code defect are recorded in
[`.github/scorecard-governance.json`](.github/scorecard-governance.json), with the
evidence and either a clearing condition or a proposed limitation awaiting explicit
maintainer acceptance. Branch protection is not relaxed and Code Scanning alerts are
not dismissed to make those checks green.

## Disclosure Timeline

- **Day 0**: vulnerability reported
- **Day 1-3**: acknowledgment and initial assessment
- **Day 3-30**: fix development and testing
- **Day 30**: coordinated public disclosure (or earlier if a fix is released)

## Bug Bounty

This is a single-maintainer project without funding. We do **not** operate a
paid bounty program. Good-faith reports are recognized as follows:

| Severity | Recognition |
|----------|-------------|
| Critical (private key recovery, plaintext disclosure, KEM/DR break) | Public acknowledgment in release notes and the repository `Acknowledgments` |
| High (authentication bypass, key confusion, downgrade) | Public acknowledgment |
| Medium (timing leak, non-catastrophic protocol flaw) | Named in `Acknowledgments` |
| Low (documentation error, hardening suggestion) | Noted in release notes where applicable |

Eligibility: report via **security@fibemate.net** (not a public issue), provide
a reproducible proof of concept or clear impact assessment, and do not
exfiltrate data or disrupt services. The first reporter of a distinct issue
receives the acknowledgment. Third-party dependency issues are out of scope;
report them upstream.

## Security Properties and Limitations

| Property | Status |
|----------|--------|
| Status | Pre-release / work in progress; not production-hardened |
| Hybrid PQ key exchange | ML-KEM-768 (FIPS 203) + X25519 |
| Identity crypto | SM2 / SM3 / SM4 (GB/T 32918 / 32905 / 32907) via `sm-crypto` |
| One-time pre-keys | X3DH-style X25519 OPK pool (`@noble/curves`) |
| Entropy | `expo-crypto`-backed `globalThis.crypto.getRandomValues` installed before crypto modules; fails closed |
| Key material storage | Client-side key/shard storage via Expo SecureStore / AsyncStorage adapters |
| Production use | **Not production-hardened**; do not use for real-world encrypted communications |

## Dependency Vulnerabilities

Dependabot monitors the npm dependency graph and GitHub Actions weekly through
`.github/dependabot.yml` (Expo SDK-managed packages are left to
`npx expo install --check`). Triage findings before upgrading. If an advisory
has no upstream fix, record the reachability and rationale in
`SECURITY-NOTES.md` rather than silently ignoring it.
