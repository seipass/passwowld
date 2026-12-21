# Security Policy

## Audit Status

> [!IMPORTANT]
> **Passwowld has not yet undergone a formal independent third-party cryptographic or security audit.**
> Until an independent audit is completed, evaluate the threat model carefully and use Passwowld at your own risk for high-value production secrets.

While an independent audit is pending, the repository enforces automated security and correctness guardrails on every change:

- **Frozen cryptographic golden vectors** (`crates/core-crypto/src/golden_tests.rs`) verified continuously against [`SPEC/CRYPTO_SPEC.md`](SPEC/CRYPTO_SPEC.md).
- **Property-based testing** (`proptest`) in `crates/core-crypto`.
- **Supply-chain & dependency policy** via `cargo-deny` (`deny.toml`): advisory checks, permissive license allowlist, crates.io-only source restrictions, and explicit bans on `aes-gcm`, `rust-crypto`, `openssl-sys`, `rusqlite`, and `chrono`. (Two transitive advisory exceptions via `opaque-ke` 4 — `RUSTSEC-2026-0620` and `RUSTSEC-2026-0387` — are documented with rationale in `deny.toml`.)
- **Memory-safety & panic bans** enforced across the Rust workspace (`unsafe_code = "forbid"` in `Cargo.toml`, plus Clippy `deny` for `unwrap_used`, `expect_used`, `panic`, `todo`, and `unimplemented`). FFI macro generation in `bindings-wasm` / `bindings-uniffi` is the only exception for `unsafe`.
- **Zeroization**: Secret-bearing types implement `zeroize::Zeroize` / `ZeroizeOnDrop` with redacted `Debug` output.
- **Browser extension security boundary tests** (`apps/extension/tests/security-boundary.test.ts`) and **Playwright DOM fixture / E2E tests** (`apps/extension/tests/e2e/`).

## Supported Versions

Passwowld is under active pre-1.0 development. Security fixes target the latest commit on `main` and the latest tagged `0.1.x` release.

| Version | Supported |
| :--- | :--- |
| `main` / latest `0.1.x` | Yes |
| Older commits / tags | No |

## Reporting a Vulnerability

**Please do NOT open public GitHub issues, pull requests, or discussions for security vulnerabilities.**

Instead, report vulnerabilities privately via **GitHub Private Vulnerability Reporting** (under the repository's **Security → Advisories → Report a vulnerability** page).

To help us reproduce and triage quickly, please include:

1. Affected component(s), version/commit SHA, and platform/browser/server configuration.
2. Clear reproduction steps or a minimal proof of concept.
3. Expected vs. actual behavior and assessed security impact.
4. Any suggested remediation or mitigation (optional).

### What to Expect

- Passwowld is a volunteer-maintained open-source project without a formal SLA or paid bug bounty program at this time.
- We aim to acknowledge reports promptly, validate the impact, develop a fix privately, and coordinate public disclosure (including a GitHub Security Advisory) once a patched version is available.

## Security Model & Scope

Passwowld is a **self-hosted, zero-knowledge** password manager built around a single Rust core (`crates/`).

- **2-Secret Key Derivation (2SKD)**: Master Password + client-generated 128-bit Secret Key (`PW1-...`) stretched via Argon2id and combined with HKDF-SHA256 to derive the Master Key (`MK`) and a domain-separated `OPAQUE_PWD`.
- **Zero-Knowledge Authentication**: OPAQUE PAKE (Ristretto255 + TripleDH/SHA-512) — the server never receives the Master Password, Secret Key, or `MK`.
- **Authenticated Encryption**: `XChaCha20-Poly1305` (192-bit random nonce) with Canonical AAD binding (`ItemAad`, `VaultAad`, `WrapAad`, `AttachmentAad`) to prevent ciphertext substitution and rollback attacks.
- **Key Hierarchy & Sharing**: 4-tier hierarchy (`MK` → `AK` → `VK` → `IK`) plus ephemeral X25519 + Ed25519-signed Vault sharing.
- **Server Auxiliary Crypto**: Only account-level 2FA TOTP secrets are encrypted server-side using `SERVER_KMS_KEY_B64` (strictly isolated from Vault keys).

Full protocol details are documented in [`SPEC/CRYPTO_SPEC.md`](SPEC/CRYPTO_SPEC.md), [`SPEC/SYNC_PROTOCOL.md`](SPEC/SYNC_PROTOCOL.md), and [`docs/SELF_HOSTING.md`](docs/SELF_HOSTING.md).

### In Scope

- `crates/core-crypto` — 2SKD, Secret Key, AEAD, Canonical AAD, OPAQUE, identity & sharing cryptography, Emergency Kit URI
- `crates/core-vault` — Vault/Item encryption codecs, TOTP, password generator, URL matching, Passkey handling, import/export
- `crates/core-sync` — sync protocol DTOs, delta sync, conflict resolution
- `crates/server` — Axum API, SSE, authentication/session/2FA handling, rate limiting, SQLx queries & migrations
- `crates/bindings-wasm` & `crates/bindings-uniffi` — FFI boundaries and type serialization
- `apps/web` — Web Vault client, encrypted IndexedDB cache, Quick PIN wrapping, CSP expectations
- `apps/extension` — Background Worker isolation, origin-scoped credential delivery, Closed Shadow DOM autofill
- `apps/android` — Keystore / BiometricPrompt integration, `AutofillService`, encrypted offline cache

### Out of Scope

- Attacks requiring an already compromised client OS, rooted/jailbroken device, malicious browser extension with full privileges, or physical memory dumping on an unlocked device.
- Weak user Master Passwords when the 128-bit Secret Key (`PW1-...`) has also been leaked or compromised.
- Data loss from forgotten Master Passwords or lost Secret Keys / Emergency Kits (inherent to zero-knowledge design).
- Denial-of-service, TLS misconfiguration, or direct database exposure resulting from a misconfigured reverse proxy, firewall, or deployment (see the production checklist in [`docs/SELF_HOSTING.md`](docs/SELF_HOSTING.md#9-production-security-checklist)).
- Vulnerabilities in third-party services or external dependencies unless they have a concrete, exploitable impact on Passwowld.
- Theoretical attacks against standard cryptographic primitives (`Argon2id`, `HKDF-SHA256`, `XChaCha20-Poly1305`, `Ristretto255`, `X25519`, `Ed25519`) without a practical issue in Passwowld's usage.
