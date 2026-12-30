# Architecture overview

wg-basic is a Linux-first WireGuard management appliance: one small Rust
executable with two separated privilege domains. On Linux the kernel owns the
WireGuard dataplane; on Darwin a hash-pinned `wireguard-go` helper carries a
managed tunnel under `netd`'s supervision. This document is the bird's-eye
view and the index for the per-component deep dives in this directory. Those
files describe **current implemented behavior**; planned work belongs in
`plans/`.

## Bird's-eye view

```text
operator / browser
      │  HTTPS via reverse proxy, or loopback HTTP
      ▼
serve (unprivileged management role) ── owns ──► SQLite state store (authoritative)
  │  embedded EggServe HTTP surface          monotonic desired generation + CAS
  │  one bounded worker thread holds         installation identity, owner tags,
  │  ManagementRuntime; HTTP code never      convergence evidence, credentials,
  │  touches the store or netd directly      product metadata, audit history
  │                                              │
  │  typed request over local UDS socket         │  one aggregate intent per
  │  (SO_PEERCRED authorized, no shell,          │  generation, projected from
  │   no raw netlink/nft/sysctl/file ops)       │  the committed snapshot
  ▼                                              ▼
netd (privileged network role, CAP_NET_ADMIN) ◄── ManagementRuntime::reconcile
  │  typed WireGuard/AmneziaWG observation/patch (Generic Netlink)
  │  typed link/address/route reconcile (RTNETLINK, rtnetlink)
  │  typed dual-stack forwarding + IPv4-only NAT/firewall policy (bounded nft)
  │  ownership proven per resource (IFLA_IFALIAS tags, table markers)
  └──► kernel state (derivative — only ever observed, never authoritative)
```

Two invariants shape everything:

- **State authority.** SQLite desired state is authoritative; kernel state is
  derivative. Startup reconciles unconditionally because the kernel may have
  drifted while stopped. A late receipt can never mark a newer generation
  converged.
- **Privilege separation.** Only the unprivileged management role opens the
  database (`netd` is database-free). Only `netd` touches the kernel, and only
  through typed operations. There is no arbitrary shell, command, file-write,
  sysctl-path, nft-script, or raw-netlink execution anywhere in the protocol.

## Discrete modules and where to dive deeper

| Source subtree | Owns | Deep dive |
|---|---|---|
| `src/domain/` | typed identifiers, interface-name validation, IP prefix values, key/secret wrappers, generation, owner tags, intent/state shells | [domain-model](domain-model.md) |
| `src/state/` | hardened SQLite store, ordered migrations, installation identity, CAS generations, projection, convergence evidence, backup/restore, service/maintenance leases | [state-store](state-store.md) |
| `src/protocol/` | versioned UDS protocol: framing, peer-credential auth, capability inspection, dispatch, typed client | [privilege-boundary](privilege-boundary.md) |
| `src/wireguard/` | kernel WireGuard and AmneziaWG backends over Generic Netlink (device/peer observe/patch, profile apply, telemetry); on Darwin the userspace helper backend with its durable ownership receipt | [wireguard-control](wireguard-control.md) |
| `src/firewall/` | typed dual-stack forwarding/firewall policy with IPv4-only NAT, planner, bounded `nft` service, owned-table model; on Darwin the host-only contract plus the observed routed-LAN contract that reports its prerequisites and refuses what it cannot prove | [firewall](firewall.md) |
| `src/reconcile/` + `src/aggregate.rs` | deterministic link/address/route planner, shared portable apply/verify sequence, Linux applier, Darwin applier, aggregate coordinator, receipts | [reconciliation](reconciliation.md) |
| ownership markers | `IFLA_IFALIAS` owner tags, `inet wg_basic` table markers, aggregate generation monotonicity, fail-closed rules | [ownership](ownership.md) |
| `src/management/` | runtime lifecycle, bounded worker, reconcile coordinator, health projection, credential/session operations | [startup-recovery](startup-recovery.md), [management-http](management-http.md), [authentication](authentication.md) |
| `src/http/` | EggServe surface: routing, Host/Origin/CSRF perimeter, security headers, rate limits, readiness, embedded assets, `serve` lifecycle | [management-http](management-http.md) |
| `src/management/auth.rs` + `src/domain/auth.rs` | Argon2id credentials, opaque digest-only sessions, cookie/CSRF profile, login/logout/session routes | [authentication](authentication.md) |
| `src/product/` | server setup, client lifecycle, address allocation, config/QR export, one-time enrollment, telemetry, audit, embedded product UI | [product-management](product-management.md) |
| `src/distribution.rs` | canonical system layout, authenticated metadata identity, exact systemd/sysusers material, local install/status/uninstall transaction | [service-hardening](service-hardening.md) |
| `src/update.rs` + `src/release.rs` | checksums-only transactional self-update: release parsing, HTTPS acquisition, manifest-bound SHA-256 verification, journal, rollback, and crash recovery | [update-rollback-contract](update-rollback-contract.md) |
| `src/launchd.rs` + `src/launchd_install.rs` | Darwin launchd layout: service identity, constrained plist rendering, owner receipts, exact filesystem/IPC layout, and the one bounded `launchctl` boundary | [privilege-boundary](privilege-boundary.md) |
| `crates/darwin-sys/` | audited Darwin OS boundary: typed interface, address, route, process, and forwarding-state access; `unsafe` is isolated to its `ffi` module | [privilege-boundary](privilege-boundary.md) |
| `crates/win32-sys/` | audited Windows OS boundary: typed pipe/IPC, identity, file-lock, WireGuard adapter/config, address, route, forwarding, NAT, firewall-filter, and service access; `unsafe` is isolated to its `ffi` module | [privilege-boundary](privilege-boundary.md) |
| `src/doctor.rs` + `src/operational.rs` + maintenance | read-only doctor/preflight, structured stderr events, service/maintenance leases, disable/enable/purge, backup/restore ops | [diagnostics-maintenance](diagnostics-maintenance.md) |
| `src/main.rs` CLI roles | `serve`, `netd`, `reconcile`, `health`, `doctor`, `admin`, `state`, `network`, `system install/status/uninstall` command surface | [cli-roles](cli-roles.md) |
| `tests/` + fixtures | unprivileged suites, rootful namespace fixtures, static architecture guards, upgrade rehearsal | [testing-qualification](testing-qualification.md) |
| service contract | product-owned systemd service definitions and hardening profile | [service-hardening](service-hardening.md) |
| update contract | current M004 transaction implementation, binary+database rollback order, crash-window matrix, and qualification status | [update-rollback-contract](update-rollback-contract.md) |

## Tools and capabilities (operator view)

- **Serve the appliance:** `wg-basic serve` (unprivileged HTTP + worker),
  `wg-basic netd` (privileged UDS backend). Loopback by default; routable binds
  and HTTPS origins are explicit, acknowledged deployments. See
  [cli-roles](cli-roles.md) and [management-http](management-http.md).
- **Administer credentials:** `wg-basic admin set-password --password-stdin`
  (stdin only, never argv/env), `wg-basic admin status` (safe projection).
  See [authentication](authentication.md).
- **Inspect and recover state:** `state status|backup|restore|verify`,
  `network status|disable|enable`, `state purge` (guarded, needs
  disabled+converged+no-op plan), `health`, `doctor` (read-only,
  exit 0/1/2). See [cli-roles](cli-roles.md) and
  [diagnostics-maintenance](diagnostics-maintenance.md).
- **Run the product:** login/session/health, one-time server setup, managed
  client CRUD with `expected_generation` compare-and-swap (`200`/`201`
  enforced vs `202` pending), explicit config/QR export, one-time enrollment
  links, live telemetry, bounded audit pages, embedded UI. See
  [product-management](product-management.md).
- **Qualify a change:** ordinary `cargo test`, rootful namespace suites with
  `--features linux-integration`, static guards in
  `tests/architecture_guards.rs`. See
  [testing-qualification](testing-qualification.md) and
  [development](../docs/development.md).

## Status

Network control, durable state/restart reconciliation (Phases 6),
management/auth substrate (Phase 7), product/enrollment/UI (Phase 8), and
operational hardening (Phase 9) are closed. Phase 10 M001–M004 technical
implementation and qualification are closed, including signed-fixture
systemd update, rollback, interruption recovery, and native x86_64/aarch64
release artifacts. Phase 10 lifecycle qualification is closed, including
native systemd install/uninstall/reinstall evidence on both supported targets.
The supported self-update path is checksums-only: release artifacts are
authenticated with HTTPS plus manifest-bound SHA-256 integrity. Minisign
signing remains fixture-only and optional; a production trust root is not
provisioned, and no production-signing claim is made.
Implementation status lives in
[the planning registry](../plans/registry.md).

## Full deep-dive index

- [domain-model](domain-model.md) — value types, secrets, generations, owner tags
- [state-store](state-store.md) — durable SQLite store, migrations, leases
- [startup-recovery](startup-recovery.md) — startup sequence, coordinator, retry, drift repair
- [privilege-boundary](privilege-boundary.md) — UDS protocol, peer auth, service privilege contract
- [wireguard-control](wireguard-control.md) — backend selection, M003 contract, key/error handling
- [reconciliation](reconciliation.md) — RTNETLINK lifecycle, ordering, receipts
- [firewall](firewall.md) — dual-stack policy, IPv4-only NAT, nftables boundary, disable/preservation
- [ownership](ownership.md) — interface/firewall ownership proof, aggregate rules
- [management-http](management-http.md) — HTTP boundary, worker, pipeline, limits, lifecycle
- [authentication](authentication.md) — credentials, sessions, cookies, CSRF, limiter
- [product-management](product-management.md) — product API, enrollment, telemetry, audit, UI
- [diagnostics-maintenance](diagnostics-maintenance.md) — doctor, events, leases, maintenance ops
- [cli-roles](cli-roles.md) — every `wg-basic` subcommand and its contract
- [testing-qualification](testing-qualification.md) — suites, rootful fixtures, guards
- [service-hardening](service-hardening.md) — Phase 10 product-owned systemd service contract
- [update-rollback-contract](update-rollback-contract.md) — checksums-only update transaction, rollback order, crash windows, qualification
