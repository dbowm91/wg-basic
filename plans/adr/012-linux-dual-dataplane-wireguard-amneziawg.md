# ADR-012: Linux dual dataplane (WireGuard + AmneziaWG)

Status: accepted

## Context

Operators may need standard WireGuard clients and AmneziaWG clients on the same Linux host without mixing obfuscation parameters into vanilla WireGuard exports. AmneziaWG uses a separate kernel link type (`amneziawg`), extended device parameters, and Amnezia-compatible clients. wg-basic forbids subprocess control (`awg`, `awg-quick`) and requires typed netd mutations.

## Decision

1. Model `DataplaneProtocol` on each managed interface and each client (`wireguard` | `amneziawg`). Assignment is explicit at client creation; exports never cross protocols.
2. Use **separate managed interfaces**: distinct name, listen port, tunnel pool, and kernel link kind. Do not place obfuscated and vanilla peers on one interface or UDP port.
3. Linux AmneziaWG control: create `amneziawg` links via RTNETLINK (`InfoKind::Other("amneziawg")`); configure crypto peers via the existing Generic Netlink WireGuard client; apply bounded obfuscation parameters via typed kernel UAPI on `/run/amneziawg/<iface>.sock` (no subprocess).
4. Default install remains a single standard WireGuard interface. AmneziaWG is opt-in via a second setup path when the kernel module is available.
5. Installation network policy may list multiple tunnel ingress interfaces for gateway forward/NAT rules; when the list is empty, behavior is unchanged from today (single `wireguard_interface` + `source_prefixes`).
6. macOS and Windows server builds do not implement AmneziaWG in this ADR.

## Consequences

- Schema migration adds protocol columns and optional Amnezia profile storage.
- Reconciliation applies every managed interface at each generation (not only the first).
- Product HTTP gains an Amnezia setup route and protocol-aware export.
- Qualification: existing WireGuard rootful suites must stay green; Amnezia handshake evidence is optional on hosts with `amneziawg` module loaded.

## Compatibility

- Existing databases migrate with `dataplane_protocol = wireguard` everywhere; exports for existing clients remain byte-identical.
- Protocol capability snapshot gains `amneziawg_kernel` (Linux probe only).