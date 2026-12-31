# Durable state store

## Scope

The state store is the authoritative unprivileged application state for wg-basic. SQLite desired state is authoritative; kernel state is derivative and is only ever observed.

This document describes the store as it stands. It provides storage, migrations, installation identity, the monotonic desired generation, deterministic projection, durable owner tags, generation-aware protocol fields, and startup reconciliation that re-derives kernel state from the durable desired state and records convergence evidence.

## Module layout

The store is a façade over focused submodules rather than one file:

| Module | Owns |
| --- | --- |
| `src/state/store/mod.rs` | the store handle, its ownership lifecycle, and how a database is opened |
| `src/state/store/desired.rs` | reading the desired snapshot and committing a new one as one atomic generation advance |
| `src/state/store/convergence.rs` | reconciliation evidence: attempt start, attempt result, and the converged guard |
| `src/state/store/sql.rs` | row decoding shared by the two subject modules |
| `src/state/schema/mod.rs` | the one canonical connection initializer and the structural singleton invariants |
| `src/state/schema/validation.rs` | database ownership/permission checks and the hardened pragma contract |
| `src/state/schema/migrations.rs` | the ordered migration runner and the pre-migration recovery snapshot |
| `src/state/service_lease.rs` | crash-released per-database service and maintenance advisory leases |

The store layering is one-directional (`sql` → `desired`/`convergence` → `mod`), so a change to the stored representation has exactly one owner and cannot introduce a cycle. `tests/architecture_guards.rs` asserts that layering.

## Privilege boundary

Only the unprivileged management role opens the database. `netd` is database-free and revalidates projected domain state and host ownership markers independently.

The state module depends on `crate::domain` only. It does not depend on the protocol server, socket implementation, `reconcile`, `firewall`, or `wireguard`. The kernel/network modules do not depend on `rusqlite`. This is enforced by a source assertion in `tests/state_store.rs`.

## Secret-bearing files

> **The state database contains server private keys, client private keys, and preshared keys. It and any backup of it are secret-bearing.**

- The file is created with mode `0600`, owner-only, before SQLite ever writes to it.
- On reopen, a group/world-accessible mode is narrowed to `0600` only after ownership is proven. A database owned by another uid is refused outright.
- A symbolic link in place of the database, or a non-regular file, is refused.
- The parent directory must exist, be a real directory, be owned by the expected uid, and not be group/world writable.
- Secrets use the existing redacting wrappers (`PrivateKey`, `PresharedKey`). Their `Debug` and `Display` render `[REDACTED]`, including inside a derived-`Debug` aggregate.
- `rusqlite::Error` is collapsed to a stable operator-facing message so SQL text and bound values never reach a log.
- There is no environment-variable or argv key transport.

The installed layout places the store at `/var/lib/wg-basic/state.db`
(`distribution::STATE_PATH`); see [service hardening](service-hardening.md) and
[state backup, restore, and migration](../docs/state-backup-restore.md) for the
layout and ownership contract.

## Desired generations

- A new store starts at generation **1** (`INITIAL_DESIRED_GENERATION`).
- Every committed desired-state mutation advances the generation by exactly one.
- The generation is monotonic and never moves backward. A kernel-apply failure does not roll it back and does not cause it to be reused.
- A generation identifies a *committed mutation*, not a distinct payload: re-committing an unchanged snapshot still advances it.
- The generation is stored in a SQLite `INTEGER` and is range-checked on both write and read. `0` and negative values are corruption and are never accepted as authoritative; the schema `CHECK` constraint rejects them and the reader rejects them independently. There is no wraparound at `i64::MAX`.

Mutations use compare-and-swap. A writer supplies the generation it believes is current; if the store has moved on, the write is refused with `StaleGeneration` and nothing changes:

```text
mutate(expected_generation, |desired| -> Result<new_desired>)
    -> CommittedDesiredState { generation: N+1, state }
```

Validation runs inside the same `IMMEDIATE` write transaction that advances the generation, so a validation failure or a write fault performs no row changes and leaves the generation where it was.

## Installation identity

`InstallationId` is a random UUID generated once when a store is created. It is stable across reopen, backup, and restore, and is deliberately not derived from hostname, interface, path, MAC address, or public key. It is an ordinary non-secret identifier — a correctness and provenance marker, never an authorization token.

## Schema and migrations

Migration SQL lives in `src/state/migrations/` and is embedded by the runner in `src/state/schema/migrations.rs`. Migrations are applied in exact version order, and are immutable once shipped. Each step carries an integer version and a stable name. The runner:

1. reads `PRAGMA user_version`;
2. rejects a negative or newer-than-binary version;
3. begins one `IMMEDIATE` transaction;
4. applies pending migrations in order;
5. runs `PRAGMA foreign_key_check` after each step;
6. sets `user_version` and commits.

The initial schema is created entirely by migration 1. Singleton rows are enforced structurally with `CHECK (singleton = 1)`.

### Table families

| Table | Contents |
|---|---|
| `installation` | singleton: installation id, desired generation, timestamps |
| `managed_interfaces` | identity, name, ownership, lifecycle, admin-up, private key, listen port, `manage_all_peers` |
| `interface_tunnel_prefixes` | normalized tunnel prefixes |
| `interface_addresses` | exactly managed addresses and presence |
| `managed_routes` | destination, optional gateway, presence |
| `peers` | identity, public key, optional private/preshared key, keepalive, endpoint |
| `peer_allowed_ips` | server-side WireGuard AllowedIPs only |
| `clients` | identity, owning interface, peer, required IPv4 and optional IPv6 assigned tunnel addresses |
| `client_route_prefixes` | client-side route policy, deliberately separate from server AllowedIPs |
| `client_global_route_prefixes` | client routes not attached to a single client |
| `network_policy` | singleton routing mode, IPv4/optional IPv6 forwarding, NAT, and egress intent |
| `network_policy_source_prefixes` | explicit policy prefixes |
| `network_policy_destination_prefixes` | the approved downstream prefixes of a routed-LAN policy |
| `network_operational_state` | durable whole-server enabled/disabled projection, keyed by interface identity |
| `convergence_state` | reconciliation evidence: attempted generation, converged generation, attempt timestamp, and a disposition category |

Schema v5 adds `network_operational_state`, backfilled enabled for every
existing managed interface. Disabling networking advances the desired
generation and records a bounded audit event while retaining the server,
clients, keys, addresses, and endpoint. Projection asks netd to remove the
owned interface and firewall policy; enabling restores the same intent.

Schema v6 adds nullable `clients.assigned_ipv6_address` with an interface-local
unique index. The v1-v5 migration path preserves existing IPv4 assignments and
loads them with no IPv6 assignment. The server IPv6 address is stored in the
existing typed interface tunnel-prefix and managed-address collections; no
new privileged operation or state authority is introduced.

Client route policies remain in the existing typed prefix tables; M003 adds no
schema migration. Desired-state validation bounds each policy to 64 unique
unicast prefixes, allows explicit IPv4/IPv6 default routes, and rejects IPv6
routes unless the managed server has an IPv6 tunnel pool and the client has an
assigned IPv6 address. Backup restore and state reopen use the same validation.

Schema v7 adds `network_policy.ipv6_forwarding_required`, defaulting existing
rows to false. IPv6 forwarding is never inferred from an assigned tunnel
address; enabling it requires the explicit server policy and managed IPv6
prefix.

Schema v8 adds the typed routing mode: `network_policy.mode` is a non-null
`TEXT` column restricted to `host_only`, `routed_lan`, or `gateway`, and
`network_policy_destination_prefixes` holds the approved downstream prefixes
of a routed-LAN policy. The mode is persisted rather than inferred from the
forwarding flags, because a routed LAN and a gateway are different contracts
and the mode's own rules are checked together.

Existing rows keep the behaviour they already had: a policy that asks for
forwarding or masquerade becomes `gateway`, one that asks for neither becomes
`host_only`, and no existing row becomes `routed_lan`, because nothing before
this migration could express one. No existing row loses a destination
allowlist, because none had one. A binary that predates the mode refuses a
database that carries it: the runner rejects a newer-than-binary version
rather than opening a store whose shape it does not understand.

Schema v9 adds nullable `client_product_settings.expires_at`, Unix seconds on
the management worker's clock. Null means the client does not expire. Existing
rows stay null. The migration does not disable a client and does not advance
desired generation. Expiry is a later disable of that one client.

Schema v10 adds nullable `client_product_settings.mtu`, an integer that is
null or between 1280 and 9000. Null means the exported config omits the MTU
line. The column is not applied to the server link. A schema 9 deadline
survives this step, and desired generation does not move.

Session storage is bounded to 32 live sessions per principal; expired sessions
are pruned at serve startup and before successful issuance. Enrollment storage
allows eight live capabilities per client and prunes consumed, revoked, or
expired terminal rows once seven days have passed since their terminal
timestamp (consumption, revocation, or expiry, whichever applies). Product audit
history retains the newest 10,000 events, with deterministic timestamp/event-ID
pruning in the same transaction as insertion. These retention operations do not
independently advance DesiredGeneration.

`serve` holds an advisory lock at `<state>.serve.lock` for its full lifetime.
The kernel lock, not the file's PID text, proves ownership and is released on
process death. Online backup takes a shared `<state>.maintenance.lock`; restore
and purge take it exclusively, preventing backup races while backups remain
available during `serve`. Both lock files remain after purge because unlinking
a locked inode could let another process create and lock a new inode at the
same path.

DNS server storage is deferred until a consumer exists. It must never be overloaded into a route table.

### Live telemetry is not persisted

There is deliberately no column for latest handshake, observed peer endpoint, RX/TX counters, ifindex, kernel route handle, or nftables handle/counter. Those are observed from the kernel and are never authoritative configuration. `the_schema_contains_no_live_telemetry_columns` asserts this against the created schema.

## Connection contract

Every open goes through one canonical initializer:

- flags `READ_WRITE`, `CREATE` for initialization, `NO_MUTEX`, `NOFOLLOW`; the URI flag is not used;
- `foreign_keys = ON`, `trusted_schema = OFF`, `journal_mode = WAL`, `synchronous = FULL`, `mmap_size = 0`;
- a five-second busy timeout;
- each pragma is read back so a typo or unsupported setting fails loudly instead of silently leaving the database weaker than intended;
- SQLite extension loading is not enabled (the `load_extension` feature is off), so extension entry points are not linked at all.

## Projection

`state::project` converts a persisted snapshot into the existing kernel-facing intent types (`DesiredManagedInterface`, `DesiredNetworkPolicy`). It is pure: no I/O, no connection, no privileged call. Ordering follows the snapshot exactly, so projection is deterministic and stable across reopen.

Projection errors are state validation errors and must be raised before any privileged call.

## Convergence evidence

The store also records what happened when a generation was applied:

- `record_attempt_start(generation)` records that an apply began;
- `record_attempt_result(generation, disposition)` records how it ended;
- `record_converged_if_current(generation)` advances `last_converged_generation` **only if the store still holds that generation**.

The first two methods store the generation they are given without re-checking it; the single reconciliation worker calls them serially, so an attempt's start and result cannot interleave with a newer generation's convergence update. Only `record_converged_if_current` is conditioned on the current generation. An apply can still be in flight when a newer generation commits. If its receipt advanced convergence unconditionally, an older generation would claim convergence on behalf of a newer one. Instead the generation is re-checked inside the same write transaction; when the store has moved on, the receipt is kept with the outcome `superseded` and convergence is left alone.

Outcomes are stored as **categories**, never messages. A reconcile error string can carry kernel detail, so persisting it would risk accumulating sensitive text in the database. The categories are `converged`, `partial_failure`, `verification_failed`, `failed_before_mutation`, `superseded`, `state_conflict`, `backend_unavailable`, `unauthorized`, and `rejected`. A stored outcome outside that vocabulary is treated as corruption when read, inspected, or restored.

The evidence is a record of a past apply, not a claim about the present kernel: the network may have drifted while the product was stopped. Startup therefore reconciles unconditionally rather than skipping work when the evidence looks complete. See [startup reconciliation and crash/restart recovery](startup-recovery.md).

## Concurrency and the sync API

The store is synchronous by design. It owns exactly one `rusqlite::Connection` behind a single `Mutex`; `Connection` is never part of the public API and there are no async traits.

> The management worker crosses into this blocking store through a bounded
> blocking-worker adapter. The store API stays synchronous, and HTTP executor
> threads never block on rusqlite.

## Backup, restore, and migration

Backup uses SQLite's online backup API, never a file copy of a live WAL database, and holds the store's mutation lock. Promotion requires the artifact's installation identity to match the live store, and the receipt's generation and schema version are read from the verified artifact itself. Restore is offline and exclusive: it proves the candidate readable, integrity-clean, not-newer-than-this-binary, migratable, and fully loadable into typed desired, product, and convergence state — including complete per-interface and per-client product rows on current schema versions — *before* anything is replaced, and it retains the previous database.

The updater's `state identity` projection uses a separate SQLite read-only connection. It reads historical schema versions as they are stored and never runs pending migrations; while a service is live it reads committed WAL data only when both owner-private WAL sidecars are present. Recovery checks therefore cannot silently migrate a restored database before selecting the compatible binary.

A schema-changing migration first writes a deterministic `<state>.pre-migration-v<N>` snapshot beside the database, staged as `<state>.pre-migration-v<N>.partial.<uuid>` and removed on both success and failure. Retention is bounded: the name carries the version, and wg-basic never accumulates automatic backups. An existing snapshot is reused only if it is a regular, owner-only file; an unsafe path fails the migration closed. A crash-left partial is a recognized purge artifact; the updater likewise removes its staged state copies on failure and purge recognizes crash-left `.wg-basic-update-<uuid>.db` / `.wg-basic-restore-<transaction-uuid>-<uuid>.db` files.

Backups contain the VPN secrets and are created `0600`. Neither operation contacts the kernel. See [state backup, restore, and migration](../docs/state-backup-restore.md) for the operator contract.

## Deferred to later milestones

- encrypted-at-rest key management, which stays deferred until an independent key-protection domain exists.
