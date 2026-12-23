# wg-basic Planning Registry

Status: active

Last registry cleanup: 2026-11-14. This file is the compact planning control surface; detailed requirements, decisions, and evidence remain in their canonical plans and closure records.

Windows native server implementation is in the tree at the ADR-011 baseline `554de7a3b5ae83700222a290664fbbbeb3cd521a`. M001–M007 are implemented and their closure is blocked on `windows-2025` evidence. No support sentence is published.

## 1. Canonical planning authority

| Document | Role |
|---|---|
| `plans/000-long-term-specification.md` | product scope, architecture, security and operations end state |
| `plans/001-terminology-and-domain-model.md` | canonical vocabulary and type boundaries |
| `plans/002-long-term-roadmap.md` | macro dependency and milestone order |
| `plans/003-planning-process.md` | planning, handoff, corrective, and closure rules |
| `plans/adr/001-linux-native-control-plane.md` | Linux-native, privilege-separated architecture |
| `plans/adr/002-durable-state-generations-and-ownership.md` | persistence, generations, and ownership |
| `plans/adr/003-management-http-auth-and-worker-boundary.md` | management HTTP, auth, and worker boundary |
| `plans/adr/004-product-management-enrollment-and-api-semantics.md` | product mutations, enrollment, and API semantics |
| `plans/adr/005-operational-hardening-maintenance-and-recovery.md` | diagnostics, maintenance, and recovery |
| `plans/adr/006-distribution-install-authenticity-and-update.md` | distribution, authenticity, and update policy |
| `plans/adr/007-ipv6-forwarding-ownership.md` | global IPv6 forwarding ownership |
| `plans/adr/008-macos-headless-platform-backends.md` | staged headless macOS backends and PF policy |
| `plans/adr/009-apple-silicon-only-darwin-target.md` | Apple silicon as the only Darwin target |
| `plans/adr/010-privileged-helper-supervision.md` | privileged supervision of the WireGuard helper |
| `plans/adr/011-windows-server-wireguard-nt.md` | staged Windows Server 2025 x64 direction; dataplane is pinned `wireguard-nt` 1.1; no support claim until closure evidence exists |
| `plans/adr/012-linux-dual-dataplane-wireguard-amneziawg.md` | optional Linux AmneziaWG dataplane alongside standard WireGuard; separate tunnels and exports |

Implementation handoffs resolve conflicts in this order: canonical specification and terminology; accepted ADRs; subsystem roadmap; implementation plan; current repository evidence.

## 2. Current posture

wg-basic is a Linux-first WireGuard management appliance with a privilege-separated management service and typed network service. Keep operator documentation factual: qualified Linux systemd install and checksums-only transactional self-update are implemented; release authenticity is manifest-bound integrity (HTTPS + SHA-256), not Minisign. No macOS release is authorized; the M007 must-not-release decision remains in force.

## 3. Active and recent work

| Workstream | Status | Source of truth |
|---|---|---|
| Headless macOS native server/gateway | Active. C001–C010 and C012–C014 are closed; C011 is conditionally closed; C015 is ready; C005 remains blocked on its release-qualification gates and explicit maintainer authorization. No macOS release. | `plans/subsystems/macos-native-server-roadmap.md`; `plans/subsystems/macos-native-server-corrective-roadmap.md`; §4 below |
| Operator parity (Linux and Apple silicon) | Closed 2026-11-10; M001–M004 closed. Deferred roadmap items remain deferred; C015 is unchanged. | `plans/subsystems/operator-parity-roadmap.md`; `plans/closure/operator-parity/001-status.md` through `004-status.md` |
| Release readiness | R001–R003 closed; R004a unsigned release; R004b signing waived; R005 checksum-only production update authorized. Releases stay checksums-only with no Minisign trust root planned. | `plans/subsystems/release-readiness-security-roadmap.md`; `004a-status.md`; `004b-waiver-status.md`; `005-checksum-only-update-authorization.md` |
| Headless Windows Server | Implemented 2026-11-10. M001–M007 closure is blocked on `windows-2025` handshake, route, and translated-echo evidence. No support claim. | `plans/subsystems/windows-native-server-roadmap.md`; `plans/adr/011-windows-server-wireguard-nt.md`; `plans/implementation/windows-native-server/` |
| Security-audit corrective (S001) | Closed 2026-11-16. PF token refusal, absolute `nft` pin, and separate `/healthz` admission landed. | `plans/closure/security-audit/001-status.md` |
| Linux dual dataplane (WireGuard + AmneziaWG) | Active. M001 in `plans/implementation/dual-dataplane/001-linux-wireguard-amneziawg-dual-protocol.md`. Linux server only; macOS/Windows Amnezia not in scope. | `plans/adr/012-linux-dual-dataplane-wireguard-amneziawg.md`; `plans/implementation/dual-dataplane/` |

Other closed subsystem history remains in its roadmap and closure records; it is not repeated here.

## 4. Current macOS handoffs and blockers

| Work item | Status | Handoff |
|---|---|---|
| C015 — managed-interface teardown | Ready. Darwin's observed point-to-point addresses and link-local address do not match the desired address list, so deleting the managed tunnel is refused. Correct the interface delete comparison while preserving refusals for foreign resources; do not reopen C004's firewall work. | `plans/implementation/macos-native-server/c015-macos-interface-teardown-acceptance.md`; C004 evidence in `plans/closure/macos-native-server-corrective/c004-status.md` |
| S001 — PF token, absolute `nft`, health admission | Closed 2026-11-16. Did not reopen C004's anchor contract or C015. | `plans/closure/security-audit/001-status.md` |
| C005 — native E2E, distribution, and release decision | Blocked. The implementation plan's remaining qualification and authorization gates still apply; M007's must-not-release decision stands until they are explicitly satisfied and amended by the maintainer. | `plans/implementation/macos-native-server/c005-release-qualification-and-reconciliation.md`; `plans/closure/macos-native-server/007-status.md` |
| C017 — secret-scan corrective | Conditionally closed. Its closure records one previously reported GitGuardian incident for the workspace owner to resolve; repository changes do not clear that recorded dashboard occurrence. | `plans/closure/macos-native-server-corrective/c017-status.md` |

Operator-parity closures did not authorize a Darwin release or change C015. Its deferred items and stop conditions remain in the roadmap.

## 5. Release disposition

The maintainer waived the signed-production gate on 2026-10-11. Releases are checksums-only; no production signing key or trust root is planned. Production `update check` / `update run` use manifest-bound SHA-256 integrity over HTTPS (R005, eggsact-shaped); Minisign remains fixture-only. `v0.1.0` is stable and unsigned. See R004a/R004b/R005 and `docs/release-signing.md`.

## 6. Planning hygiene

- Plans describe intended or active work; current-behavior documentation describes only implemented behavior.
- Do not create closure records before evidence exists. Historical closure records remain period-accurate when corrective work follows.
- Do not create later implementation plans merely to fill a roadmap; hand off work when its predecessor contracts are stable enough for a bounded plan.
- Detailed closed-work status belongs in its source plan or closure record, not in this registry.
