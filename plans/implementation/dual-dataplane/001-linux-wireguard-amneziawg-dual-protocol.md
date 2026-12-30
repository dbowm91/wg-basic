# M001 — Linux WireGuard + AmneziaWG dual protocol

Status: active

Source: ADR-012; Project research `docs/amneziawg-dual-protocol.md` (store).

Repository baseline: `main` at handoff.

## Scope

- Domain types: `DataplaneProtocol`, `AmneziaInterfaceProfile`, client protocol binding.
- Migration 011: interface/client protocol; Amnezia profile table; optional `network_policy_tunnel_ingress`.
- Product: second server setup (`POST /api/v1/setup/amnezia`), protocol on client create, separate Amnezia export renderer.
- Linux netd: amnezia link lifecycle, typed generic-netlink family `amneziawg` version 3 device/profile apply, generic-netlink family capability probe, multi-interface reconcile loop.
- Firewall: `tunnel_ingress` on `DesiredNetworkPolicy` when multiple tunnels share gateway policy.
- Tests: unprivileged export separation, migration, product setup; ignored rootful Amnezia fixture when module absent.

## Non-goals

- macOS/Windows Amnezia dataplane.
- AWG 3.x header protection and I1–I5 CPS chains in v1 (bounded S1–S4, H1–H4, Jc/Jmin/Jmax only).
- Subprocess `awg` / global awg-or-wg install mode.

## Acceptance

- Standard WireGuard client config/QR unchanged for `wireguard` clients.
- Amnezia clients receive only Amnezia renderer output.
- Two interfaces can coexist with distinct ports and pools when module available.
- CI gate order in `docs/development.md` passes without rootful suites.