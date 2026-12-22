# Release Readiness R005 — Checksum-Only Production Update Authorization

Status: **closed** 2026-12-22 (maintainer decision, eggsact-aligned assurance).

## Decision

Production `wg-basic update check` and `wg-basic update run` authenticate
releases with:

1. canonical GitHub release discovery over HTTPS (bounded `eggup-curl`);
2. exact `release-manifest.json` acquisition within manifest size bounds;
3. `eggup-eggpack` projection and wg-basic product/release/target monotonicity policy;
4. manifest-bound artifact size and SHA-256 verification (integrity, not publisher identity).

Minisign verification remains implemented for fixtures and a future optional
trust root (`PRODUCTION_PUBLIC_KEY` stays `None`). No production signing key
was generated or committed.

## What changed from R004b

R004b waived signed production and kept the updater fail-closed before network.
This record **authorizes checksum-only production update** under the same
checksums-only release policy already used for publication. Operators accept
the eggsact limitation: a compromised release account or TLS path can ship
bytes that match published digests.

## Evidence

- `src/release.rs::authenticate_release_manifest_integrity`
- `src/update.rs::{check,apply}` use the integrity path by default
- Eggup train pinned to 0.2.1 / `eggpack-manifest` 0.1.2 (`Cargo.toml`)
- Operator install/update docs aligned in `docs/installation.md`

## Reversal

Reinstating Minisign-gated production update requires a new plan, trust-root
provisioning, signed draft qualification, and operator-doc review. This record
does not pre-authorize that work.