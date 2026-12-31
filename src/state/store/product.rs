//! Product metadata: reading it, and committing it atomically with an audit row.
//!
//! Product metadata lives in side tables keyed by the existing interface and
//! client identifiers, so the proven network schema is never rewritten. That
//! choice has one consequence this module owns: `write_desired` replaces the
//! `clients` and `peers` tables wholesale, and both product tables cascade from
//! `clients`. Every write path therefore reads the product snapshot and writes
//! it back in the same transaction, so a desired-state commit can never silently
//! delete an operator's client labels. Enrollment capabilities also cascade from
//! `clients`, so `write_desired` preserves their rows for every client retained
//! in the rewritten snapshot.
//!
//! [`StateStore::mutate_product`] is the only path that changes product state.
//! It performs the whole contract in one IMMEDIATE transaction: verify the
//! expected generation, load both snapshots, apply the typed mutation, validate,
//! write desired and product rows, append one bounded audit event, advance the
//! generation, commit. A failure at any step -- including the audit insert --
//! rolls the desired mutation back with it.

use super::{
    desired::{load_desired_for_transaction, write_desired_for_transaction},
    sql::{read_generation, stored_bool},
    StateStore,
};
use crate::{
    domain::{DesiredGeneration, DesiredState, InterfaceId, PrincipalId},
    product::model::{
        AdvertisedEndpoint, AuditAction, AuditCursor, AuditEvent, AuditEventId, AuditOutcome,
        AuditResourceKind, ClientEnabled, ClientLabel, ClientProductSettings,
        EnrollmentCapabilityId,
    },
    state::{error::StateError, schema},
};
use rusqlite::{Connection, Transaction, TransactionBehavior};
use std::{collections::BTreeMap, net::IpAddr};

/// Maximum simultaneously usable enrollment links for one client.
pub const MAX_LIVE_ENROLLMENT_CAPABILITIES_PER_CLIENT: i64 = 8;
/// Terminal link rows remain available for audit/debug correlation for seven days.
pub const ENROLLMENT_TERMINAL_RETENTION_SECONDS: i64 = 7 * 24 * 60 * 60;
/// Schema version from which every desired interface and client must have its
/// complete product rows. Migration 012 backfills interface product settings
/// for legacy interfaces, so earlier schemas may legitimately lack them.
pub(crate) const PRODUCT_COVERAGE_SINCE_SCHEMA_VERSION: i64 = 12;
/// Product audit is a bounded application history, not system-log retention.
pub const MAX_AUDIT_EVENTS: i64 = 10_000;

/// Product settings for one managed interface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterfaceProductState {
    pub interface_id: InterfaceId,
    pub advertised_endpoint: AdvertisedEndpoint,
}

/// Product settings for one managed client, plus its ordered DNS list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientProductRecord {
    pub settings: ClientProductSettings,
    pub dns_servers: Vec<IpAddr>,
    /// Unix seconds, or null when the client does not expire.
    pub expires_at: Option<i64>,
    /// Exported client MTU, or null when the config omits the line.
    pub mtu: Option<u16>,
}

impl ClientProductRecord {
    /// A new enabled record with a derived label and no DNS.
    pub fn new(label: ClientLabel, now: i64) -> Self {
        Self {
            settings: ClientProductSettings {
                label,
                enabled: ClientEnabled::Enabled,
                client_keepalive_seconds: None,
                created_at: now,
                updated_at: now,
            },
            dns_servers: Vec::new(),
            expires_at: None,
            mtu: None,
        }
    }
}

/// The whole product snapshot.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProductState {
    pub interfaces: BTreeMap<InterfaceId, InterfaceProductState>,
    pub network_operational_enabled: BTreeMap<InterfaceId, bool>,
    pub clients: BTreeMap<crate::domain::ClientId, ClientProductRecord>,
}

/// The product snapshot paired with the generation that committed it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersistedProductState {
    pub generation: DesiredGeneration,
    pub state: ProductState,
}

/// A committed product mutation together with the audit row it wrote.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommittedProductState {
    pub generation: DesiredGeneration,
    pub state: DesiredState,
    pub product: ProductState,
    pub audit: AuditEvent,
}

/// What a product mutation says to record about itself.
///
/// Bounded categories only. There is deliberately no message field: the audit
/// table has no column that could hold one, so a caller cannot smuggle a request
/// body or an internal error string into the trail even by trying.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProductAudit {
    pub action: AuditAction,
    pub resource_kind: AuditResourceKind,
    pub resource_id: Option<String>,
}

impl ProductAudit {
    pub fn client(action: AuditAction, id: impl ToString) -> Self {
        Self {
            action,
            resource_kind: AuditResourceKind::Client,
            resource_id: Some(id.to_string()),
        }
    }

    pub fn server(action: AuditAction, id: impl ToString) -> Self {
        Self {
            action,
            resource_kind: AuditResourceKind::Server,
            resource_id: Some(id.to_string()),
        }
    }
}

impl StateStore {
    /// Reads the product snapshot together with its generation.
    pub fn load_product(&self) -> Result<PersistedProductState, StateError> {
        let connection = self.lock()?;
        Ok(PersistedProductState {
            generation: read_generation(&connection)?,
            state: read_product(&connection)?,
        })
    }

    /// Commits one typed product mutation atomically with its audit row.
    ///
    /// The closure sees the current desired *and* product state and returns the
    /// next desired state plus the audit row to append. Validation of the full
    /// next state, the product writes, the audit insert, and the generation
    /// advance all happen inside one IMMEDIATE transaction, so a rejected
    /// mutation leaves neither rows nor a generation behind -- and an audit row
    /// can never exist without the mutation it describes.
    ///
    /// Post-commit kernel reconciliation is deliberately *not* part of this: the
    /// SQLite transaction cannot contain the kernel's answer, and pretending
    /// otherwise is the ambiguity [`crate::product::ProductMutationReceipt`]
    /// exists to remove.
    pub fn mutate_product(
        &self,
        expected_generation: DesiredGeneration,
        principal_id: Option<PrincipalId>,
        apply: impl FnOnce(
            &DesiredState,
            &mut ProductState,
        ) -> Result<(DesiredState, ProductAudit), StateError>,
    ) -> Result<CommittedProductState, StateError> {
        let mut connection = self.lock()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StateError::database)?;

        let current = read_generation(&transaction)?;
        if current != expected_generation {
            return Err(StateError::StaleGeneration {
                expected: expected_generation.to_storage() as u64,
                actual: current.to_storage() as u64,
            });
        }

        let desired = load_desired_for_transaction(&transaction)?;
        let mut product = read_product(&transaction)?;

        let (next_state, audit) = apply(&desired.state, &mut product)?;
        crate::domain::validate_desired_state(&next_state)?;
        validate_product(&next_state, &product)?;
        let schema_version: i64 = transaction
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(StateError::database)?;
        if schema_version >= PRODUCT_COVERAGE_SINCE_SCHEMA_VERSION {
            validate_product_coverage(&next_state, &product)?;
        }

        let next_generation = current.next().ok_or(StateError::GenerationExhausted)?;

        // Desired first: it cascades the product tables away, and the product
        // write immediately repopulates them with the validated snapshot.
        write_desired_for_transaction(&transaction, &next_state)?;
        write_product(&transaction, &product)?;

        let occurred_at = schema::now_seconds();
        let event = insert_audit_event(
            &transaction,
            principal_id,
            audit,
            Some(current),
            Some(next_generation),
            occurred_at,
        )?;

        transaction
            .execute(
                "UPDATE installation SET desired_generation = ?1, updated_at = ?2 WHERE singleton = 1",
                rusqlite::params![next_generation.to_storage(), occurred_at],
            )
            .map_err(StateError::database)?;

        transaction.commit().map_err(StateError::database)?;

        Ok(CommittedProductState {
            generation: next_generation,
            state: next_state,
            product,
            audit: event,
        })
    }

    /// Appends a bounded audit row outside a desired-state mutation.
    ///
    /// Used for outcomes that are genuinely not part of a commit -- most
    /// importantly a post-commit reconciliation failure, which the kernel
    /// decides after the transaction that wrote the mutation has closed.
    /// Carries no generation window, because it describes no generation change.
    pub fn append_audit_event(
        &self,
        principal_id: Option<PrincipalId>,
        audit: ProductAudit,
    ) -> Result<AuditEvent, StateError> {
        let mut connection = self.lock()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StateError::database)?;
        let event = insert_audit_event(
            &transaction,
            principal_id,
            audit,
            None,
            None,
            schema::now_seconds(),
        )?;
        transaction.commit().map_err(StateError::database)?;
        Ok(event)
    }

    /// Stores a digest-only enrollment capability and its audit row atomically.
    pub(crate) fn create_enrollment_capability(
        &self,
        capability_id: EnrollmentCapabilityId,
        client_id: crate::domain::ClientId,
        token_digest: &str,
        principal_id: PrincipalId,
        created_at: i64,
        expires_at: i64,
    ) -> Result<(), StateError> {
        let mut connection = self.lock()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StateError::database)?;
        prune_terminal_enrollments(&transaction, created_at)?;
        let live: i64 = transaction
            .query_row(
                "SELECT COUNT(*) FROM enrollment_capabilities
                 WHERE client_id = ?1 AND expires_at > ?2
                   AND consumed_at IS NULL AND revoked_at IS NULL",
                rusqlite::params![client_id.to_string(), created_at],
                |row| row.get(0),
            )
            .map_err(StateError::database)?;
        if live >= MAX_LIVE_ENROLLMENT_CAPABILITIES_PER_CLIENT {
            transaction.commit().map_err(StateError::database)?;
            return Err(StateError::EnrollmentCapacityReached);
        }
        transaction.execute(
            "INSERT INTO enrollment_capabilities (capability_id, client_id, token_digest, creator_principal_id, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![capability_id.to_string(), client_id.to_string(), token_digest, principal_id.to_string(), created_at, expires_at],
        ).map_err(StateError::database)?;
        insert_audit_event(
            &transaction,
            Some(principal_id),
            ProductAudit {
                action: AuditAction::EnrollmentCapabilityCreated,
                resource_kind: AuditResourceKind::EnrollmentCapability,
                resource_id: Some(capability_id.to_string()),
            },
            None,
            None,
            created_at,
        )?;
        transaction.commit().map_err(StateError::database)
    }

    /// Removes terminal enrollment rows older than the seven-day retention.
    ///
    /// Live links and recent terminal rows remain untouched. Their security
    /// history is retained separately in product audit events.
    pub fn prune_terminal_enrollment_capabilities(&self, now: i64) -> Result<usize, StateError> {
        let mut connection = self.lock()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StateError::database)?;
        let removed = prune_terminal_enrollments(&transaction, now)?;
        transaction.commit().map_err(StateError::database)?;
        Ok(removed)
    }

    /// Counts all retained capability rows for bounded-growth diagnostics.
    pub fn enrollment_capability_count(&self) -> Result<i64, StateError> {
        self.lock()?
            .query_row("SELECT COUNT(*) FROM enrollment_capabilities", [], |row| {
                row.get(0)
            })
            .map_err(StateError::database)
    }

    /// Revokes an unused capability and appends the bounded audit event in the
    /// same write transaction. Expiry and prior consumption are permanent.
    pub(crate) fn revoke_enrollment_capability(
        &self,
        capability_id: EnrollmentCapabilityId,
        principal_id: PrincipalId,
        now: i64,
    ) -> Result<bool, StateError> {
        let mut connection = self.lock()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StateError::database)?;
        let changed = transaction.execute(
            "UPDATE enrollment_capabilities SET revoked_at = ?1 WHERE capability_id = ?2 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > ?1",
            rusqlite::params![now, capability_id.to_string()],
        ).map_err(StateError::database)?;
        if changed == 0 {
            return Ok(false);
        }
        insert_audit_event(
            &transaction,
            Some(principal_id),
            ProductAudit {
                action: AuditAction::EnrollmentCapabilityRevoked,
                resource_kind: AuditResourceKind::EnrollmentCapability,
                resource_id: Some(capability_id.to_string()),
            },
            None,
            None,
            now,
        )?;
        transaction.commit().map_err(StateError::database)?;
        Ok(true)
    }

    /// Atomically validates, consumes, audits, and loads the one client
    /// artifact. A failed token or unavailable capability changes no row.
    pub(crate) fn consume_enrollment_capability(
        &self,
        capability_id: EnrollmentCapabilityId,
        token_digest: &str,
        now: i64,
    ) -> Result<Option<crate::product::SecretArtifact>, StateError> {
        let mut connection = self.lock()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StateError::database)?;
        let eligible: bool = transaction.query_row(
            "SELECT EXISTS (SELECT 1 FROM enrollment_capabilities WHERE capability_id = ?1 AND token_digest = ?2 AND expires_at > ?3 AND consumed_at IS NULL AND revoked_at IS NULL)",
            rusqlite::params![capability_id.to_string(), token_digest, now], |row| row.get(0),
        ).map_err(StateError::database)?;
        if !eligible {
            return Ok(None);
        }
        let desired = load_desired_for_transaction(&transaction)?;
        let product = read_product(&transaction)?;
        let client: String = transaction
            .query_row(
                "SELECT client_id FROM enrollment_capabilities WHERE capability_id = ?1",
                [capability_id.to_string()],
                |row| row.get(0),
            )
            .map_err(StateError::database)?;
        let client_id: crate::domain::ClientId = client
            .parse()
            .map_err(|_| StateError::Corrupt("enrollment capability has an invalid client id"))?;
        let Ok(config) =
            crate::product::service::render_client_export(&desired.state, &product, client_id)
        else {
            return Ok(None);
        };
        let changed = transaction.execute(
            "UPDATE enrollment_capabilities SET consumed_at = ?1 WHERE capability_id = ?2 AND token_digest = ?3 AND expires_at > ?1 AND consumed_at IS NULL AND revoked_at IS NULL",
            rusqlite::params![now, capability_id.to_string(), token_digest],
        ).map_err(StateError::database)?;
        if changed != 1 {
            return Ok(None);
        }
        insert_audit_event(
            &transaction,
            None,
            ProductAudit {
                action: AuditAction::EnrollmentCapabilityConsumed,
                resource_kind: AuditResourceKind::EnrollmentCapability,
                resource_id: Some(capability_id.to_string()),
            },
            None,
            None,
            now,
        )?;
        transaction.commit().map_err(StateError::database)?;
        Ok(Some(config))
    }

    /// Reads audit rows newest-first, bounded to `limit`.
    ///
    /// Rows are decoded in two steps -- SQLite text first, domain types second --
    /// so an unrecognised stored category becomes [`StateError::Corrupt`] at one
    /// boundary instead of masquerading as a column-type problem.
    ///
    /// Ordering is `occurred_at` then insertion order, not the random event id:
    /// several mutations can land inside one clock second, and a random tiebreak
    /// would make the trail's order differ between runs.
    pub fn audit_events(&self, limit: usize) -> Result<Vec<AuditEvent>, StateError> {
        let connection = self.lock()?;
        let mut statement = connection
            .prepare(
                "SELECT event_id, occurred_at, principal_id, action, resource_kind,
                        resource_id, generation_before, generation_after, outcome
                 FROM audit_events ORDER BY occurred_at DESC, rowid DESC LIMIT ?1",
            )
            .map_err(StateError::database)?;
        let raw = statement
            .query_map([limit.min(1_000) as i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, String>(8)?,
                ))
            })
            .map_err(StateError::database)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StateError::database)?;

        raw.into_iter().map(decode_audit_row).collect()
    }

    /// Reads a newest-first audit page strictly older than the supplied stable
    /// timestamp/event cursor. Audit rows are immutable, so concurrent inserts
    /// cannot reorder an already-issued cursor.
    pub fn audit_events_page(
        &self,
        limit: usize,
        before: Option<AuditCursor>,
    ) -> Result<Vec<AuditEvent>, StateError> {
        let connection = self.lock()?;
        let mut statement = connection
            .prepare(
                "SELECT event_id, occurred_at, principal_id, action, resource_kind,
                    resource_id, generation_before, generation_after, outcome
             FROM audit_events
             WHERE (?1 IS NULL OR occurred_at < ?1 OR (occurred_at = ?1 AND rowid <
                    (SELECT rowid FROM audit_events WHERE event_id = ?2 AND occurred_at = ?1)))
             ORDER BY occurred_at DESC, rowid DESC LIMIT ?3",
            )
            .map_err(StateError::database)?;
        let cursor_time = before.map(|cursor| cursor.occurred_at);
        let cursor_id = before.map(|cursor| cursor.event_id.to_string());
        let raw = statement
            .query_map(
                rusqlite::params![cursor_time, cursor_id, limit.min(1_001) as i64],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                        row.get::<_, Option<i64>>(7)?,
                        row.get::<_, String>(8)?,
                    ))
                },
            )
            .map_err(StateError::database)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StateError::database)?;
        raw.into_iter().map(decode_audit_row).collect()
    }
}

type RawAuditRow = (
    String,
    i64,
    Option<String>,
    String,
    String,
    Option<String>,
    Option<i64>,
    Option<i64>,
    String,
);

fn decode_audit_row(
    (
        event_id,
        occurred_at,
        principal_id,
        action,
        resource_kind,
        resource_id,
        generation_before,
        generation_after,
        outcome,
    ): RawAuditRow,
) -> Result<AuditEvent, StateError> {
    Ok(AuditEvent {
        event_id: event_id
            .parse()
            .map_err(|_| StateError::Corrupt("invalid stored audit event id"))?,
        occurred_at,
        principal_id: principal_id
            .map(|value| value.parse())
            .transpose()
            .map_err(|_| StateError::Corrupt("invalid stored audit principal id"))?,
        action: parse_action(&action).ok_or(StateError::Corrupt("unknown stored audit action"))?,
        resource_kind: parse_resource_kind(&resource_kind)
            .ok_or(StateError::Corrupt("unknown stored audit resource kind"))?,
        resource_id,
        // A stored generation that is absent or out of range means the row cannot
        // be interpreted; silently dropping it would hide a corrupted trail.
        generation_before: match generation_before {
            None => None,
            Some(value) => Some(
                DesiredGeneration::from_storage(value)
                    .ok_or(StateError::Corrupt("invalid stored audit generation"))?,
            ),
        },
        generation_after: match generation_after {
            None => None,
            Some(value) => Some(
                DesiredGeneration::from_storage(value)
                    .ok_or(StateError::Corrupt("invalid stored audit generation"))?,
            ),
        },
        outcome: parse_outcome(&outcome)
            .ok_or(StateError::Corrupt("unknown stored audit outcome"))?,
    })
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Checks the product snapshot against the desired state it describes.
///
/// A product row that references a client the desired state does not contain is
/// corruption, not a tolerated state: it would mean an address reservation
/// exists for a peer that does not, which is exactly the invariant address
/// allocation depends on.
pub fn validate_product(state: &DesiredState, product: &ProductState) -> Result<(), StateError> {
    let interface_ids: Vec<&InterfaceId> = state.interfaces.iter().map(|i| &i.id).collect();
    for interface_id in product.interfaces.keys() {
        if !interface_ids.contains(&interface_id) {
            return Err(StateError::Corrupt(
                "product settings reference an unknown interface",
            ));
        }
    }
    for interface_id in product.network_operational_enabled.keys() {
        if !interface_ids.contains(&interface_id) {
            return Err(StateError::Corrupt(
                "product operational state references an unknown interface",
            ));
        }
    }

    let client_ids: Vec<&crate::domain::ClientId> = state
        .interfaces
        .iter()
        .flat_map(|i| i.clients.iter())
        .map(|c| &c.id)
        .collect();
    for (client_id, record) in &product.clients {
        if !client_ids.contains(&client_id) {
            return Err(StateError::Corrupt(
                "product settings reference an unknown client",
            ));
        }
        for dns in &record.dns_servers {
            if dns.is_unspecified() || dns.is_multicast() {
                return Err(StateError::Corrupt(
                    "client DNS list contains an unusable address",
                ));
            }
        }
    }
    Ok(())
}

/// Checks that every desired interface and client has its complete product rows.
///
/// [`validate_product`] proves that rows which exist reference real entities;
/// this proves the converse, so a loaded snapshot cannot fail later on a missing
/// operational row when the network is enabled or disabled.
pub fn validate_product_coverage(
    state: &DesiredState,
    product: &ProductState,
) -> Result<(), StateError> {
    for interface in &state.interfaces {
        if !product.interfaces.contains_key(&interface.id) {
            return Err(StateError::Corrupt(
                "product settings are missing for a managed interface",
            ));
        }
        if !product
            .network_operational_enabled
            .contains_key(&interface.id)
        {
            return Err(StateError::Corrupt(
                "operational state is missing for a managed interface",
            ));
        }
        for client in &interface.clients {
            if !product.clients.contains_key(&client.id) {
                return Err(StateError::Corrupt(
                    "product settings are missing for a managed client",
                ));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

pub(crate) fn read_product(connection: &Connection) -> Result<ProductState, StateError> {
    let schema_version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(StateError::database)?;
    read_product_at_schema(connection, schema_version)
}

/// Reads product state from a known schema without migrating it. Schema v4
/// predates the durable operational switch, whose migration backfills `true`;
/// diagnostics can therefore project that same default for immutable v4 reads.
pub(crate) fn read_product_at_schema(
    connection: &Connection,
    schema_version: i64,
) -> Result<ProductState, StateError> {
    let mut interfaces = BTreeMap::new();
    let mut clients = BTreeMap::new();
    // Migration 003 introduced the product tables. A genuine v1/v2 history
    // simply has none of them, so its product view is empty rather than an
    // error.
    if schema_version >= 3 {
        let mut statement = connection
            .prepare(
                "SELECT interface_id, advertised_host, advertised_port
                 FROM interface_product_settings ORDER BY interface_id",
            )
            .map_err(StateError::database)?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(StateError::database)?;
        for value in rows {
            let (interface_id, host, port) = value.map_err(StateError::database)?;
            let id: InterfaceId = interface_id
                .parse()
                .map_err(|_| StateError::Corrupt("invalid product interface id"))?;
            let port = u16::try_from(port).map_err(|_| StateError::Corrupt("invalid port"))?;
            interfaces.insert(
                id,
                InterfaceProductState {
                    interface_id: id,
                    advertised_endpoint: AdvertisedEndpoint::new(host, port)
                        .map_err(|_| StateError::Corrupt("invalid advertised endpoint"))?,
                },
            );
        }

        let expires_column = if schema_version >= 9 {
            ", expires_at"
        } else {
            ""
        };
        let mtu_column = if schema_version >= 10 { ", mtu" } else { "" };
        let mut statement = connection
            .prepare(&format!(
                "SELECT client_id, label, enabled, client_keepalive_seconds,
                        created_at, updated_at{expires_column}{mtu_column}
                 FROM client_product_settings ORDER BY client_id"
            ))
            .map_err(StateError::database)?;
        let rows = statement
            .query_map([], |row| {
                let expires_at = if schema_version >= 9 {
                    row.get::<_, Option<i64>>(6)?
                } else {
                    None
                };
                let mtu = if schema_version >= 10 {
                    row.get::<_, Option<i64>>(7)?
                } else {
                    None
                };
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    expires_at,
                    mtu,
                ))
            })
            .map_err(StateError::database)?;
        for value in rows {
            let (client_id, label, enabled, keepalive, created_at, updated_at, expires_at, mtu) =
                value.map_err(StateError::database)?;
            let mtu = match mtu {
                None => None,
                Some(value) => Some(
                    u16::try_from(value)
                        .ok()
                        .filter(|value| (1280..=9000).contains(value))
                        .ok_or(StateError::Corrupt("invalid client mtu"))?,
                ),
            };
            let id: crate::domain::ClientId = client_id
                .parse()
                .map_err(|_| StateError::Corrupt("invalid product client id"))?;
            let keepalive = keepalive
                .map(|seconds| {
                    u16::try_from(seconds)
                        .map_err(|_| StateError::Corrupt("invalid client keepalive"))
                })
                .transpose()?;
            clients.insert(
                id,
                ClientProductRecord {
                    settings: ClientProductSettings {
                        label: ClientLabel::new(label)
                            .map_err(|_| StateError::Corrupt("invalid client label"))?,
                        enabled: if stored_bool(enabled, "invalid client enabled state")? {
                            ClientEnabled::Enabled
                        } else {
                            ClientEnabled::Disabled
                        },
                        client_keepalive_seconds: keepalive,
                        created_at,
                        updated_at,
                    },
                    dns_servers: read_dns_servers(connection, &client_id)?,
                    expires_at,
                    mtu,
                },
            );
        }
    }

    let mut network_operational_enabled = BTreeMap::new();
    if schema_version >= 5 {
        let mut statement = connection
            .prepare("SELECT interface_id, operational_enabled FROM network_operational_state")
            .map_err(StateError::database)?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(StateError::database)?;
        for value in rows {
            let (interface_id, enabled) = value.map_err(StateError::database)?;
            let id = interface_id
                .parse()
                .map_err(|_| StateError::Corrupt("invalid operational interface id"))?;
            let enabled = match enabled {
                0 => false,
                1 => true,
                _ => return Err(StateError::Corrupt("invalid operational state")),
            };
            network_operational_enabled.insert(id, enabled);
        }
    } else {
        // Migration 005 backfills operational state from `managed_interfaces`,
        // not from the optional per-interface product settings. A migrated v4
        // database can therefore have managed interfaces with no product row.
        let mut statement = connection
            .prepare("SELECT id FROM managed_interfaces")
            .map_err(StateError::database)?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(StateError::database)?;
        for value in rows {
            let interface_id = value.map_err(StateError::database)?;
            let id = interface_id
                .parse()
                .map_err(|_| StateError::Corrupt("invalid operational interface id"))?;
            network_operational_enabled.insert(id, true);
        }
    }
    Ok(ProductState {
        interfaces,
        network_operational_enabled,
        clients,
    })
}

fn read_dns_servers(connection: &Connection, client_id: &str) -> Result<Vec<IpAddr>, StateError> {
    let mut statement = connection
        .prepare(
            "SELECT address FROM client_dns_servers
             WHERE client_id = ?1 ORDER BY position",
        )
        .map_err(StateError::database)?;
    let rows = statement
        .query_map([client_id], |row| row.get::<_, String>(0))
        .map_err(StateError::database)?;
    let values = rows
        .collect::<Result<Vec<_>, _>>()
        .map_err(StateError::database)?;
    values
        .iter()
        .map(|value| {
            value
                .parse::<IpAddr>()
                .map_err(|_| StateError::Corrupt("invalid client DNS address"))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

pub(super) fn write_product(
    transaction: &Transaction<'_>,
    product: &ProductState,
) -> Result<(), StateError> {
    let schema_version: i64 = transaction
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(StateError::database)?;
    // Migration 003 introduced the product tables. A genuine v1/v2 file has
    // none of them, so there is nothing for a product write to replace.
    if schema_version < 3 {
        return Ok(());
    }
    // Rewritten wholesale for the same reason `write_desired` rewrites the
    // snapshot: the stored state must not retain a row the product state no
    // longer contains.
    for table in ["client_dns_servers", "client_product_settings"] {
        transaction
            .execute(&format!("DELETE FROM {table}"), [])
            .map_err(StateError::database)?;
    }
    if schema_version >= 5 {
        transaction
            .execute("DELETE FROM network_operational_state", [])
            .map_err(StateError::database)?;
    }
    transaction
        .execute("DELETE FROM interface_product_settings", [])
        .map_err(StateError::database)?;

    for settings in product.interfaces.values() {
        transaction
            .execute(
                "INSERT INTO interface_product_settings
                     (interface_id, advertised_host, advertised_port)
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    settings.interface_id.to_string(),
                    settings.advertised_endpoint.host(),
                    i64::from(settings.advertised_endpoint.port()),
                ],
            )
            .map_err(StateError::database)?;
    }

    if schema_version >= 5 {
        for (interface_id, enabled) in &product.network_operational_enabled {
            transaction
                .execute(
                    "INSERT INTO network_operational_state (interface_id, operational_enabled)
                     VALUES (?1, ?2)",
                    rusqlite::params![interface_id.to_string(), i64::from(*enabled)],
                )
                .map_err(StateError::database)?;
        }
    }

    for (client_id, record) in &product.clients {
        let client_id = client_id.to_string();
        if schema_version >= 10 {
            transaction
                .execute(
                    "INSERT INTO client_product_settings
                         (client_id, label, enabled, client_keepalive_seconds,
                          created_at, updated_at, expires_at, mtu)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    rusqlite::params![
                        client_id,
                        record.settings.label.as_str(),
                        i64::from(record.settings.enabled.is_enabled()),
                        record.settings.client_keepalive_seconds.map(i64::from),
                        record.settings.created_at,
                        record.settings.updated_at,
                        record.expires_at,
                        record.mtu.map(i64::from),
                    ],
                )
                .map_err(StateError::database)?;
        } else if schema_version >= 9 {
            transaction
                .execute(
                    "INSERT INTO client_product_settings
                         (client_id, label, enabled, client_keepalive_seconds,
                          created_at, updated_at, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![
                        client_id,
                        record.settings.label.as_str(),
                        i64::from(record.settings.enabled.is_enabled()),
                        record.settings.client_keepalive_seconds.map(i64::from),
                        record.settings.created_at,
                        record.settings.updated_at,
                        record.expires_at,
                    ],
                )
                .map_err(StateError::database)?;
        } else {
            transaction
                .execute(
                    "INSERT INTO client_product_settings
                         (client_id, label, enabled, client_keepalive_seconds,
                          created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![
                        client_id,
                        record.settings.label.as_str(),
                        i64::from(record.settings.enabled.is_enabled()),
                        record.settings.client_keepalive_seconds.map(i64::from),
                        record.settings.created_at,
                        record.settings.updated_at,
                    ],
                )
                .map_err(StateError::database)?;
        }
        for (position, dns) in record.dns_servers.iter().enumerate() {
            transaction
                .execute(
                    "INSERT INTO client_dns_servers (client_id, position, address)
                     VALUES (?1, ?2, ?3)",
                    rusqlite::params![client_id, position as i64, dns.to_string()],
                )
                .map_err(StateError::database)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_audit_event(
    transaction: &Transaction<'_>,
    principal_id: Option<PrincipalId>,
    audit: ProductAudit,
    generation_before: Option<DesiredGeneration>,
    generation_after: Option<DesiredGeneration>,
    occurred_at: i64,
) -> Result<AuditEvent, StateError> {
    let event_id = AuditEventId::new();
    let outcome = AuditOutcome::Committed;
    transaction
        .execute(
            "INSERT INTO audit_events
                 (event_id, occurred_at, principal_id, action, resource_kind,
                  resource_id, generation_before, generation_after, outcome)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            rusqlite::params![
                event_id.to_string(),
                occurred_at,
                principal_id.map(|id| id.to_string()),
                audit.action.as_str(),
                audit.resource_kind.as_str(),
                audit.resource_id,
                generation_before.map(DesiredGeneration::to_storage),
                generation_after.map(DesiredGeneration::to_storage),
                outcome.as_str(),
            ],
        )
        .map_err(StateError::database)?;

    let audit_count: i64 = transaction
        .query_row("SELECT COUNT(*) FROM audit_events", [], |row| row.get(0))
        .map_err(StateError::database)?;
    let excess = audit_count.saturating_sub(MAX_AUDIT_EVENTS);
    if excess > 0 {
        transaction
            .execute(
                "DELETE FROM audit_events WHERE event_id IN (
                    SELECT event_id FROM audit_events WHERE event_id != ?1
                    ORDER BY occurred_at ASC, rowid ASC LIMIT ?2
                )",
                rusqlite::params![event_id.to_string(), excess],
            )
            .map_err(StateError::database)?;
    }

    Ok(AuditEvent {
        event_id,
        occurred_at,
        principal_id,
        action: audit.action,
        resource_kind: audit.resource_kind,
        resource_id: audit.resource_id,
        generation_before,
        generation_after,
        outcome,
    })
}

fn prune_terminal_enrollments(
    transaction: &Transaction<'_>,
    now: i64,
) -> Result<usize, StateError> {
    transaction
        .execute(
            "DELETE FROM enrollment_capabilities
             WHERE (consumed_at IS NOT NULL OR revoked_at IS NOT NULL OR expires_at <= ?2)
               AND COALESCE(consumed_at, revoked_at, expires_at) < ?1",
            rusqlite::params![
                now.saturating_sub(ENROLLMENT_TERMINAL_RETENTION_SECONDS),
                now
            ],
        )
        .map_err(StateError::database)
}

fn parse_action(value: &str) -> Option<AuditAction> {
    [
        AuditAction::ServerSetup,
        AuditAction::ClientCreate,
        AuditAction::ClientUpdate,
        AuditAction::ClientEnable,
        AuditAction::ClientDisable,
        AuditAction::ClientExpire,
        AuditAction::ClientDelete,
        AuditAction::ClientPresharedKeySet,
        AuditAction::ClientPresharedKeyClear,
        AuditAction::NetworkEnable,
        AuditAction::NetworkDisable,
        AuditAction::EnforcementDegraded,
        AuditAction::EnrollmentCapabilityCreated,
        AuditAction::EnrollmentCapabilityRevoked,
        AuditAction::EnrollmentCapabilityConsumed,
    ]
    .into_iter()
    .find(|action| action.as_str() == value)
}

fn parse_resource_kind(value: &str) -> Option<AuditResourceKind> {
    [
        AuditResourceKind::Server,
        AuditResourceKind::Client,
        AuditResourceKind::EnrollmentCapability,
    ]
    .into_iter()
    .find(|kind| kind.as_str() == value)
}

fn parse_outcome(value: &str) -> Option<AuditOutcome> {
    [
        AuditOutcome::Committed,
        AuditOutcome::Rejected,
        AuditOutcome::Conflicted,
    ]
    .into_iter()
    .find(|outcome| outcome.as_str() == value)
}

#[cfg(test)]
mod retention_tests {
    use super::*;
    use std::{fs, path::PathBuf};

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "wg-basic-audit-retention-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            crate::state::privacy::restrict_directory(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn retention_never_deletes_new_event_and_pages_the_retained_boundary() {
        let scratch = Scratch::new();
        let store = StateStore::initialize(scratch.0.join("state.db")).unwrap();
        let generation = store.current_generation().unwrap();
        let mut connection = store.lock().unwrap();
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let mut newest = None;
        for timestamp in 1..=(MAX_AUDIT_EVENTS + 5) {
            newest = Some(
                insert_audit_event(
                    &transaction,
                    None,
                    ProductAudit {
                        action: AuditAction::ClientUpdate,
                        resource_kind: AuditResourceKind::Client,
                        resource_id: None,
                    },
                    None,
                    None,
                    timestamp,
                )
                .unwrap()
                .event_id,
            );
        }
        transaction.commit().unwrap();
        drop(connection);

        let count: i64 = store
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM audit_events", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, MAX_AUDIT_EVENTS);
        assert_eq!(store.audit_events(1).unwrap()[0].event_id, newest.unwrap());
        assert_eq!(store.current_generation().unwrap(), generation);

        let mut cursor = None;
        let mut ids = Vec::new();
        loop {
            let page = store.audit_events_page(1_000, cursor).unwrap();
            if page.is_empty() {
                break;
            }
            cursor = page.last().map(|event| AuditCursor {
                occurred_at: event.occurred_at,
                event_id: event.event_id,
            });
            ids.extend(page.into_iter().map(|event| event.event_id.to_string()));
        }
        let unique = ids.iter().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(ids.len(), MAX_AUDIT_EVENTS as usize);
        assert_eq!(unique.len(), ids.len(), "pages have no duplicates");
    }

    #[test]
    fn terminal_retention_runs_from_the_terminal_timestamp_not_creation() {
        let scratch = Scratch::new();
        let store = StateStore::initialize(scratch.0.join("state.db")).unwrap();
        let now = 1_000_000_i64;
        let retention = ENROLLMENT_TERMINAL_RETENTION_SECONDS;
        let created = now - 3 * retention;
        let rows = [
            (
                "keep-recent-consumed",
                created,
                now - 10,
                Some(now - 10),
                None,
            ),
            (
                "keep-recent-revoked",
                created,
                now + 100,
                None,
                Some(now - 10),
            ),
            ("keep-live", created, now + 100, None, None),
            ("delete-expired", created, now - retention - 1, None, None),
            (
                "delete-consumed",
                created,
                now + 100,
                Some(now - retention - 1),
                None,
            ),
            (
                "delete-revoked",
                created,
                now + 100,
                None,
                Some(now - retention - 1),
            ),
        ];
        {
            let connection = store.lock().unwrap();
            connection
                .execute_batch("PRAGMA foreign_keys = OFF")
                .unwrap();
            for (index, (id, created_at, expires_at, consumed_at, revoked_at)) in
                rows.iter().enumerate()
            {
                connection
                    .execute(
                        "INSERT INTO enrollment_capabilities
                             (capability_id, client_id, token_digest, creator_principal_id,
                              created_at, expires_at, consumed_at, revoked_at)
                         VALUES (?1, 'missing-client', ?2, NULL, ?3, ?4, ?5, ?6)",
                        rusqlite::params![
                            id,
                            format!("{index:064x}"),
                            created_at,
                            expires_at,
                            consumed_at,
                            revoked_at,
                        ],
                    )
                    .unwrap();
            }
            connection
                .execute_batch("PRAGMA foreign_keys = ON")
                .unwrap();
        }

        let removed = store.prune_terminal_enrollment_capabilities(now).unwrap();
        assert_eq!(
            removed, 3,
            "only rows terminal for longer than retention go"
        );

        let connection = store.lock().unwrap();
        for id in ["keep-recent-consumed", "keep-recent-revoked", "keep-live"] {
            let exists: bool = connection
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM enrollment_capabilities WHERE capability_id = ?1)",
                    [id],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(exists, "{id} must be retained");
        }
    }

    #[test]
    fn audit_pruning_ties_keep_the_same_rows_as_descending_paging_order() {
        let scratch = Scratch::new();
        let store = StateStore::initialize(scratch.0.join("state.db")).unwrap();
        let mut connection = store.lock().unwrap();
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let mut inserted = Vec::new();
        for _ in 0..(MAX_AUDIT_EVENTS as usize + 4) {
            inserted.push(
                insert_audit_event(
                    &transaction,
                    None,
                    ProductAudit {
                        action: AuditAction::ClientUpdate,
                        resource_kind: AuditResourceKind::Client,
                        resource_id: None,
                    },
                    None,
                    None,
                    5_000,
                )
                .unwrap()
                .event_id
                .to_string(),
            );
        }
        transaction.commit().unwrap();
        drop(connection);

        let mut cursor = None;
        let mut actual = Vec::new();
        loop {
            let page = store.audit_events_page(1_000, cursor).unwrap();
            if page.is_empty() {
                break;
            }
            cursor = page.last().map(|event| AuditCursor {
                occurred_at: event.occurred_at,
                event_id: event.event_id,
            });
            actual.extend(page.into_iter().map(|event| event.event_id.to_string()));
        }
        let expected: Vec<String> = inserted[inserted.len() - MAX_AUDIT_EVENTS as usize..]
            .iter()
            .rev()
            .cloned()
            .collect();
        assert_eq!(actual.len(), MAX_AUDIT_EVENTS as usize);
        assert_eq!(
            actual, expected,
            "tie pruning must retain exactly the rows newest-first paging exposes"
        );
    }
}
