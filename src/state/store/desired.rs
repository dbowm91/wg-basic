//! The desired snapshot: reading it and committing a new one.
//!
//! A commit is one atomic generation advance. `StateStore::mutate` re-reads the
//! stored snapshot inside the same write transaction that advances the
//! generation, so a stale writer, a validation failure, or any write failure
//! leaves no partial row changes and does not advance the generation.

use super::{
    sql::{
        lifecycle_label, ownership_label, parse_ipaddr, parse_ipnet, parse_lifecycle,
        parse_ownership, parse_prefix, parse_prefix_column, parse_presence, parse_socket_addr,
        prefix_strings, presence_label, read_generation, read_installation, read_interface_row,
        stored_bool, stored_u16, InterfaceRow,
    },
    StateStore,
};
use crate::{
    domain::{
        validate_desired_state, ClientRoutePolicy, DesiredAddress, DesiredClient,
        DesiredGeneration, DesiredInterface, DesiredNetworkPolicy, DesiredPeer, DesiredState,
        InterfaceId, InterfaceName, ManagedRoute, NetworkPolicyMode, NetworkPrefix, PresharedKey,
        PrivateKey, PublicKey,
    },
    state::{
        error::StateError,
        model::{CommittedDesiredState, InstallationMetadata, PersistedDesiredState},
        schema,
    },
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};

impl StateStore {
    /// Reads installation metadata, including the current desired generation.
    pub fn installation_metadata(&self) -> Result<InstallationMetadata, StateError> {
        let connection = self.lock()?;
        read_installation(&connection)
    }

    /// Reads the current desired generation.
    pub fn current_generation(&self) -> Result<DesiredGeneration, StateError> {
        Ok(self.installation_metadata()?.desired_generation)
    }

    /// Loads the full desired snapshot together with its generation.
    pub fn load(&self) -> Result<PersistedDesiredState, StateError> {
        let connection = self.lock()?;
        load_desired(&connection)
    }

    /// Commits a new desired snapshot if `expected_generation` is still current.
    ///
    /// The full snapshot is validated inside the same write transaction that
    /// advances the generation. A stale writer, a validation failure, or any
    /// write failure performs no row changes and does not advance the
    /// generation.
    pub fn mutate(
        &self,
        expected_generation: DesiredGeneration,
        update: impl FnOnce(&DesiredState) -> Result<DesiredState, StateError>,
    ) -> Result<CommittedDesiredState, StateError> {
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

        let state = load_desired_for_transaction(&transaction)?;
        let next_state = update(&state.state)?;
        validate_desired_state(&next_state)?;

        let next_generation = current.next().ok_or(StateError::GenerationExhausted)?;

        // Product rows are read before the desired rewrite and written back
        // after it, because rewriting `clients`/`peers` cascades them away. A
        // plain non-product commit must not be able to erase an operator's
        // labels, enable bits, or DNS lists -- but rows whose interface/client
        // no longer exists must be pruned or write_product would violate its
        // foreign keys.
        let mut product = super::product::read_product(&transaction)?;
        product.interfaces.retain(|interface_id, _| {
            next_state
                .interfaces
                .iter()
                .any(|interface| interface.id == *interface_id)
        });
        product
            .network_operational_enabled
            .retain(|interface_id, _| {
                next_state
                    .interfaces
                    .iter()
                    .any(|interface| interface.id == *interface_id)
            });
        product.clients.retain(|client_id, _| {
            next_state
                .interfaces
                .iter()
                .flat_map(|interface| interface.clients.iter())
                .any(|client| client.id == *client_id)
        });
        super::product::validate_product(&next_state, &product)?;

        write_desired_for_transaction(&transaction, &next_state)?;
        super::product::write_product(&transaction, &product)?;
        transaction
            .execute(
                "UPDATE installation SET desired_generation = ?1, updated_at = ?2 WHERE singleton = 1",
                rusqlite::params![next_generation.to_storage(), schema::now_seconds()],
            )
            .map_err(StateError::database)?;

        transaction.commit().map_err(StateError::database)?;

        Ok(CommittedDesiredState {
            generation: next_generation,
            state: next_state,
        })
    }
}

/// Reads the desired snapshot from inside an open write transaction.
///
/// Shared with the product writer so both read the same rows, at the same
/// generation, under the same lock.
pub(super) fn load_desired_for_transaction(
    transaction: &Transaction<'_>,
) -> Result<PersistedDesiredState, StateError> {
    let generation = read_generation(transaction)?;
    let state = read_desired(transaction)?;
    Ok(PersistedDesiredState { generation, state })
}

/// Rewrites the desired snapshot inside an open write transaction.
///
/// Note for callers: this deletes and reinserts `clients` and `peers`, which
/// cascades into `client_product_settings` and `client_dns_servers`. Every
/// write path must therefore rewrite the product rows afterwards in the same
/// transaction, or a purely non-product commit would silently erase an
/// operator's labels and DNS lists. Enrollment capabilities for retained
/// clients are read before the rewrite and restored inside it.
pub(super) fn write_desired_for_transaction(
    transaction: &Transaction<'_>,
    state: &DesiredState,
) -> Result<(), StateError> {
    write_desired(transaction, state)
}

pub(crate) fn load_desired(connection: &Connection) -> Result<PersistedDesiredState, StateError> {
    let generation = read_generation(connection)?;
    let state = read_desired(connection)?;
    Ok(PersistedDesiredState { generation, state })
}

fn read_desired(connection: &Connection) -> Result<DesiredState, StateError> {
    let schema_version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(StateError::database)?;

    let mut interfaces = Vec::new();
    let interface_rows = {
        let query = if schema_version >= 11 {
            "SELECT id, name, ownership, lifecycle, admin_up, private_key, listen_port,
                    manage_all_peers, dataplane_protocol
             FROM managed_interfaces ORDER BY position, id"
        } else {
            "SELECT id, name, ownership, lifecycle, admin_up, private_key, listen_port,
                    manage_all_peers
             FROM managed_interfaces ORDER BY position, id"
        };
        let mut statement = connection.prepare(query).map_err(StateError::database)?;
        let mut interface_rows = Vec::new();
        let rows = statement
            .query_map([], |row| {
                if schema_version >= 11 {
                    read_interface_row(row)
                } else {
                    Ok(InterfaceRow {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        ownership: row.get(2)?,
                        lifecycle: row.get(3)?,
                        admin_up: row.get(4)?,
                        private_key: row.get(5)?,
                        listen_port: row.get(6)?,
                        manage_all_peers: row.get(7)?,
                        dataplane_protocol: "wireguard".into(),
                    })
                }
            })
            .map_err(StateError::database)?;
        for row in rows {
            interface_rows.push(row.map_err(StateError::database)?);
        }
        interface_rows
    };

    for row in interface_rows {
        interfaces.push(assemble_interface(connection, row)?);
    }

    let client_routes = ClientRoutePolicy {
        prefixes: parse_prefix_column(query_prefixes(
            connection,
            "SELECT prefix FROM client_global_route_prefixes ORDER BY position",
        )?)?,
    };

    let network_policy = read_network_policy(connection, &interfaces)?;

    Ok(DesiredState {
        interfaces,
        client_routes,
        network_policy,
    })
}

fn read_amnezia_profile(
    connection: &Connection,
    interface_id: &str,
) -> Result<crate::domain::AmneziaInterfaceProfile, StateError> {
    let raw = connection
        .query_row(
            "SELECT junk_packet_count, junk_packet_min_size, junk_packet_max_size,
                    init_packet_junk_size, response_packet_junk_size, cookie_reply_packet_junk_size,
                    transport_packet_junk_size, init_header, response_header, cookie_header,
                    transport_header
             FROM interface_amnezia_profiles WHERE interface_id = ?1",
            [interface_id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, i64>(10)?,
                ))
            },
        )
        .map_err(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => {
                StateError::Corrupt("amnezia interface is missing its profile")
            }
            other => StateError::database(other),
        })?;
    let profile = crate::domain::AmneziaInterfaceProfile {
        junk_packet_count: profile_u16(raw.0, "invalid amnezia junk packet count")?,
        junk_packet_min_size: profile_u16(raw.1, "invalid amnezia junk packet minimum size")?,
        junk_packet_max_size: profile_u16(raw.2, "invalid amnezia junk packet maximum size")?,
        init_packet_junk_size: profile_u16(raw.3, "invalid amnezia init junk size")?,
        response_packet_junk_size: profile_u16(raw.4, "invalid amnezia response junk size")?,
        cookie_reply_packet_junk_size: profile_u16(
            raw.5,
            "invalid amnezia cookie reply junk size",
        )?,
        transport_packet_junk_size: profile_u16(raw.6, "invalid amnezia transport junk size")?,
        init_header: profile_u32(raw.7, "invalid amnezia init header")?,
        response_header: profile_u32(raw.8, "invalid amnezia response header")?,
        cookie_header: profile_u32(raw.9, "invalid amnezia cookie header")?,
        transport_header: profile_u32(raw.10, "invalid amnezia transport header")?,
    };
    profile
        .validate()
        .map_err(|_| StateError::Corrupt("invalid amnezia profile"))?;
    Ok(profile)
}

fn profile_u16(value: i64, message: &'static str) -> Result<u16, StateError> {
    u16::try_from(value).map_err(|_| StateError::Corrupt(message))
}

fn profile_u32(value: i64, message: &'static str) -> Result<u32, StateError> {
    u32::try_from(value).map_err(|_| StateError::Corrupt(message))
}

fn assemble_interface(
    connection: &Connection,
    row: InterfaceRow,
) -> Result<DesiredInterface, StateError> {
    let id: InterfaceId = row
        .id
        .parse()
        .map_err(|_| StateError::Corrupt("invalid interface id"))?;
    let name: InterfaceName = row
        .name
        .parse()
        .map_err(|_| StateError::Corrupt("invalid interface name"))?;
    let ownership = parse_ownership(&row.ownership)?;
    let lifecycle = parse_lifecycle(&row.lifecycle)?;

    let tunnel_prefixes = query_prefixes_for(
        connection,
        "SELECT prefix FROM interface_tunnel_prefixes WHERE interface_id = ?1 ORDER BY position",
        &row.id,
    )?;

    let mut addresses = Vec::new();
    {
        let mut statement = connection
            .prepare(
                "SELECT address, presence FROM interface_addresses
                 WHERE interface_id = ?1 ORDER BY position",
            )
            .map_err(StateError::database)?;
        let rows = statement
            .query_map([&row.id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(StateError::database)?;
        for value in rows {
            let (address, presence) = value.map_err(StateError::database)?;
            addresses.push(DesiredAddress {
                address: parse_ipnet(&address)?,
                presence: parse_presence(&presence)?,
            });
        }
    }

    let mut routes = Vec::new();
    {
        let mut statement = connection
            .prepare(
                "SELECT destination, gateway, presence FROM managed_routes
                 WHERE interface_id = ?1 ORDER BY position",
            )
            .map_err(StateError::database)?;
        let rows = statement
            .query_map([&row.id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(StateError::database)?;
        for value in rows {
            let (destination, gateway, presence) = value.map_err(StateError::database)?;
            routes.push(ManagedRoute {
                destination: parse_prefix(&destination)?,
                gateway: gateway.as_deref().map(parse_ipaddr).transpose()?,
                presence: parse_presence(&presence)?,
            });
        }
    }

    let mut peers = Vec::new();
    let peer_ids: Vec<String> = {
        let mut statement = connection
            .prepare("SELECT id FROM peers WHERE interface_id = ?1 ORDER BY position, id")
            .map_err(StateError::database)?;
        let rows = statement
            .query_map([&row.id], |r| r.get::<_, String>(0))
            .map_err(StateError::database)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StateError::database)?
    };
    for peer_id in peer_ids {
        peers.push(assemble_peer(connection, &peer_id)?);
    }

    let mut clients = Vec::new();
    {
        // Read-only compatibility paths intentionally inspect historical
        // databases before migration (for example updater restore checks).
        // Schema versions before v6 have no assigned_ipv6_address column.
        let schema_version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(StateError::database)?;
        let query = if schema_version >= 11 {
            "SELECT id, peer_id, assigned_address, assigned_ipv6_address, dataplane_protocol FROM clients
             WHERE interface_id = ?1 ORDER BY position, id"
        } else if schema_version >= 6 {
            "SELECT id, peer_id, assigned_address, assigned_ipv6_address, 'wireguard' FROM clients
             WHERE interface_id = ?1 ORDER BY position, id"
        } else {
            "SELECT id, peer_id, assigned_address, NULL, 'wireguard' FROM clients
             WHERE interface_id = ?1 ORDER BY position, id"
        };
        let mut statement = connection.prepare(query).map_err(StateError::database)?;
        let rows = statement
            .query_map([&row.id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .map_err(StateError::database)?;
        let collected: Vec<(String, String, String, Option<String>, String)> = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(StateError::database)?;
        for (id, peer_id, assigned, assigned_ipv6, dataplane_protocol) in collected {
            let dataplane_protocol = crate::domain::DataplaneProtocol::parse(&dataplane_protocol)
                .ok_or(StateError::Corrupt("invalid client dataplane"))?;
            clients.push(DesiredClient {
                id: id.parse().map_err(|_| StateError::Corrupt("invalid client id"))?,
                peer_id: peer_id
                    .parse()
                    .map_err(|_| StateError::Corrupt("invalid client peer id"))?,
                assigned_address: parse_ipnet(&assigned)?,
                assigned_ipv6_address: assigned_ipv6
                    .as_deref()
                    .map(parse_ipnet)
                    .transpose()?,
                route_policy: ClientRoutePolicy {
                    prefixes: query_prefixes_for(
                        connection,
                        "SELECT prefix FROM client_route_prefixes WHERE client_id = ?1 ORDER BY position",
                        &id,
                    )?,
                },
                dataplane_protocol,
            });
        }
    }

    let dataplane_protocol = crate::domain::DataplaneProtocol::parse(&row.dataplane_protocol)
        .ok_or(StateError::Corrupt("invalid interface dataplane"))?;
    let amnezia_profile =
        if dataplane_protocol == crate::domain::DataplaneProtocol::AmneziaWireGuard {
            Some(read_amnezia_profile(connection, &row.id)?)
        } else {
            None
        };

    Ok(DesiredInterface {
        id,
        name,
        dataplane_protocol,
        amnezia_profile,
        ownership,
        lifecycle,
        admin_up: row
            .admin_up
            .map(|value| stored_bool(value, "invalid interface admin_up"))
            .transpose()?,
        private_key: PrivateKey::new(row.private_key)
            .map_err(|_| StateError::Corrupt("invalid private key"))?,
        listen_port: row
            .listen_port
            .map(|value| stored_u16(value, "invalid interface listen port"))
            .transpose()?,
        manage_all_peers: stored_bool(row.manage_all_peers, "invalid interface manage_all_peers")?,
        tunnel_prefixes,
        addresses,
        routes,
        peers,
        clients,
    })
}

fn assemble_peer(connection: &Connection, peer_id: &str) -> Result<DesiredPeer, StateError> {
    let row = connection
        .query_row(
            "SELECT id, public_key, private_key, preshared_key,
                    persistent_keepalive_seconds, endpoint
             FROM peers WHERE id = ?1",
            [peer_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                ))
            },
        )
        .map_err(StateError::database)?;

    let allowed_ips = query_prefixes_for(
        connection,
        "SELECT prefix FROM peer_allowed_ips WHERE peer_id = ?1 ORDER BY position",
        peer_id,
    )?;

    Ok(DesiredPeer {
        id: row
            .0
            .parse()
            .map_err(|_| StateError::Corrupt("invalid peer id"))?,
        public_key: PublicKey::new(row.1)
            .map_err(|_| StateError::Corrupt("invalid peer public key"))?,
        private_key: row
            .2
            .map(PrivateKey::new)
            .transpose()
            .map_err(|_| StateError::Corrupt("invalid peer private key"))?,
        preshared_key: row
            .3
            .map(PresharedKey::new)
            .transpose()
            .map_err(|_| StateError::Corrupt("invalid peer preshared key"))?,
        allowed_ips,
        persistent_keepalive_seconds: row
            .4
            .map(|value| stored_u16(value, "invalid peer keepalive"))
            .transpose()?,
        endpoint: row.5.as_deref().map(parse_socket_addr).transpose()?,
    })
}

fn read_network_policy(
    connection: &Connection,
    interfaces: &[DesiredInterface],
) -> Result<Option<DesiredNetworkPolicy>, StateError> {
    let schema_version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(StateError::database)?;
    let ipv6_column = if schema_version >= 7 {
        "ipv6_forwarding_required"
    } else {
        "0"
    };
    // A database written before the mode existed is classified by what it
    // actually asked for, which is exactly what it did. The expression names
    // the same columns the row has, so it works on every schema version.
    let mode_column = if schema_version >= 8 {
        "mode"
    } else {
        "CASE WHEN masquerade = 1 OR ipv4_forwarding_required = 1 OR {ipv6_column} = 1 \
         THEN 'gateway' ELSE 'host_only' END"
    };
    let mode_column = mode_column.replace("{ipv6_column}", ipv6_column);
    let query = format!(
        "SELECT wireguard_interface, ipv4_forwarding_required, egress_interface, masquerade, {ipv6_column}, {mode_column}
         FROM network_policy WHERE singleton = 1"
    );
    let row = connection
        .query_row(&query, [], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
            ))
        })
        .optional()
        .map_err(StateError::database)?;

    let Some((interface, forwarding_required, egress, masquerade, ipv6_forwarding_required, mode)) =
        row
    else {
        return Ok(None);
    };
    let wireguard_interface: InterfaceName = interface
        .parse()
        .map_err(|_| StateError::Corrupt("invalid policy interface"))?;
    if !interfaces.iter().any(|i| i.name == wireguard_interface) {
        return Err(StateError::Corrupt(
            "policy references an unmanaged interface",
        ));
    }
    let destination_prefixes = if schema_version >= 8 {
        parse_prefix_column(query_prefixes(
            connection,
            "SELECT prefix FROM network_policy_destination_prefixes ORDER BY position",
        )?)?
    } else {
        Vec::new()
    };
    Ok(Some(DesiredNetworkPolicy {
        wireguard_interface,
        mode: parse_policy_mode(&mode)?,
        ipv4_forwarding_required: stored_bool(
            forwarding_required,
            "invalid network policy ipv4 forwarding",
        )?,
        ipv6_forwarding_required: stored_bool(
            ipv6_forwarding_required,
            "invalid network policy ipv6 forwarding",
        )?,
        egress_interface: egress
            .parse()
            .map_err(|_| StateError::Corrupt("invalid policy egress"))?,
        source_prefixes: parse_prefix_column(query_prefixes(
            connection,
            "SELECT prefix FROM network_policy_source_prefixes ORDER BY position",
        )?)?,
        destination_prefixes,
        masquerade: stored_bool(masquerade, "invalid network policy masquerade")?,
        tunnel_ingress: if schema_version >= 11 {
            read_tunnel_ingress(connection)?
        } else {
            Vec::new()
        },
    }))
}

fn read_tunnel_ingress(
    connection: &Connection,
) -> Result<Vec<crate::domain::TunnelIngressPolicy>, StateError> {
    let mut statement = connection
        .prepare(
            "SELECT interface_name, prefix FROM network_policy_tunnel_ingress ORDER BY position",
        )
        .map_err(StateError::database)?;
    let rows = statement
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(StateError::database)?;
    let entries: Vec<(String, String)> = rows
        .collect::<Result<Vec<_>, _>>()
        .map_err(StateError::database)?;
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let mut policies: Vec<crate::domain::TunnelIngressPolicy> = Vec::new();
    for (interface_name, prefix) in entries {
        let interface: InterfaceName = interface_name
            .parse()
            .map_err(|_| StateError::Corrupt("invalid tunnel ingress interface"))?;
        let prefix = parse_prefix(&prefix)?;
        if let Some(last) = policies.last_mut() {
            if last.interface == interface {
                last.source_prefixes.push(prefix);
                continue;
            }
        }
        policies.push(crate::domain::TunnelIngressPolicy {
            interface,
            source_prefixes: vec![prefix],
        });
    }
    Ok(policies)
}

/// Parses a persisted policy mode.
fn parse_policy_mode(value: &str) -> Result<NetworkPolicyMode, StateError> {
    match value {
        "host_only" => Ok(NetworkPolicyMode::HostOnly),
        "routed_lan" => Ok(NetworkPolicyMode::RoutedLan),
        "gateway" => Ok(NetworkPolicyMode::Gateway),
        _ => Err(StateError::Corrupt("invalid network policy mode")),
    }
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

/// One enrollment capability row carried across a desired-state rewrite.
struct PreservedEnrollment {
    capability_id: String,
    client_id: String,
    token_digest: String,
    creator_principal_id: Option<String>,
    created_at: i64,
    expires_at: i64,
    consumed_at: Option<i64>,
    revoked_at: Option<i64>,
}

fn read_enrollment_capabilities(
    connection: &Connection,
) -> Result<Vec<PreservedEnrollment>, StateError> {
    let mut statement = connection
        .prepare(
            "SELECT capability_id, client_id, token_digest, creator_principal_id,
                    created_at, expires_at, consumed_at, revoked_at
             FROM enrollment_capabilities",
        )
        .map_err(StateError::database)?;
    let rows = statement
        .query_map([], |row| {
            Ok(PreservedEnrollment {
                capability_id: row.get(0)?,
                client_id: row.get(1)?,
                token_digest: row.get(2)?,
                creator_principal_id: row.get(3)?,
                created_at: row.get(4)?,
                expires_at: row.get(5)?,
                consumed_at: row.get(6)?,
                revoked_at: row.get(7)?,
            })
        })
        .map_err(StateError::database)?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(StateError::database)
}

fn write_desired(transaction: &Transaction<'_>, state: &DesiredState) -> Result<(), StateError> {
    let schema_version: i64 = transaction
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(StateError::database)?;
    // Enrollment rows cascade from `clients`, which the wholesale rewrite
    // below deletes and reinserts. Keep the rows in memory and restore those
    // whose client remains in the next snapshot.
    let preserved_enrollments = if schema_version >= 4 {
        read_enrollment_capabilities(transaction)?
    } else {
        Vec::new()
    };
    // The snapshot is replaced wholesale: child rows are removed and rewritten so
    // the stored state cannot retain a row the desired state no longer contains.
    for table in [
        "interface_tunnel_prefixes",
        "interface_addresses",
        "managed_routes",
        "peer_allowed_ips",
        "client_route_prefixes",
        "clients",
        "peers",
        "managed_interfaces",
    ] {
        transaction
            .execute(&format!("DELETE FROM {table}"), [])
            .map_err(StateError::database)?;
    }
    transaction
        .execute("DELETE FROM network_policy_source_prefixes", [])
        .map_err(StateError::database)?;
    if schema_version >= 11 {
        transaction
            .execute("DELETE FROM network_policy_tunnel_ingress", [])
            .map_err(StateError::database)?;
        transaction
            .execute("DELETE FROM interface_amnezia_profiles", [])
            .map_err(StateError::database)?;
    }
    if schema_version >= 8 {
        transaction
            .execute("DELETE FROM network_policy_destination_prefixes", [])
            .map_err(StateError::database)?;
    }
    transaction
        .execute("DELETE FROM network_policy", [])
        .map_err(StateError::database)?;
    transaction
        .execute("DELETE FROM client_global_route_prefixes", [])
        .map_err(StateError::database)?;

    let mut retained_clients = std::collections::HashSet::new();
    for (position, interface) in state.interfaces.iter().enumerate() {
        let interface_id = interface.id.to_string();
        if schema_version >= 11 {
            transaction
                .execute(
                    "INSERT INTO managed_interfaces
                         (id, name, ownership, lifecycle, admin_up, private_key, listen_port,
                          manage_all_peers, position, dataplane_protocol)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    rusqlite::params![
                        interface_id,
                        interface.name.as_str(),
                        ownership_label(interface.ownership),
                        lifecycle_label(interface.lifecycle),
                        interface.admin_up.map(i64::from),
                        interface.private_key.expose_secret(),
                        interface.listen_port.map(i64::from),
                        i64::from(interface.manage_all_peers),
                        position as i64,
                        interface.dataplane_protocol.as_str(),
                    ],
                )
                .map_err(StateError::database)?;
        } else {
            transaction
                .execute(
                    "INSERT INTO managed_interfaces
                         (id, name, ownership, lifecycle, admin_up, private_key, listen_port,
                          manage_all_peers, position)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    rusqlite::params![
                        interface_id,
                        interface.name.as_str(),
                        ownership_label(interface.ownership),
                        lifecycle_label(interface.lifecycle),
                        interface.admin_up.map(i64::from),
                        interface.private_key.expose_secret(),
                        interface.listen_port.map(i64::from),
                        i64::from(interface.manage_all_peers),
                        position as i64,
                    ],
                )
                .map_err(StateError::database)?;
        }

        if schema_version >= 11 {
            if let Some(profile) = &interface.amnezia_profile {
                transaction
                    .execute(
                        "INSERT INTO interface_amnezia_profiles
                             (interface_id, junk_packet_count, junk_packet_min_size, junk_packet_max_size,
                              init_packet_junk_size, response_packet_junk_size, cookie_reply_packet_junk_size,
                              transport_packet_junk_size, init_header, response_header, cookie_header,
                              transport_header)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                        rusqlite::params![
                            interface_id,
                            profile.junk_packet_count,
                            profile.junk_packet_min_size,
                            profile.junk_packet_max_size,
                            profile.init_packet_junk_size,
                            profile.response_packet_junk_size,
                            profile.cookie_reply_packet_junk_size,
                            profile.transport_packet_junk_size,
                            profile.init_header,
                            profile.response_header,
                            profile.cookie_header,
                            profile.transport_header,
                        ],
                    )
                    .map_err(StateError::database)?;
            }
        }

        insert_prefixes(
            transaction,
            Some(&interface_id),
            &prefix_strings(&interface.tunnel_prefixes),
            "INSERT INTO interface_tunnel_prefixes (interface_id, prefix, position) VALUES (?1, ?2, ?3)",
            "",
        )?;

        for (index, address) in interface.addresses.iter().enumerate() {
            transaction
                .execute(
                    "INSERT INTO interface_addresses (interface_id, address, presence, position)
                     VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        interface_id,
                        address.address.to_string(),
                        presence_label(address.presence),
                        index as i64,
                    ],
                )
                .map_err(StateError::database)?;
        }

        for (index, route) in interface.routes.iter().enumerate() {
            transaction
                .execute(
                    "INSERT INTO managed_routes (interface_id, destination, gateway, presence, position)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![
                        interface_id,
                        route.destination.to_string(),
                        route.gateway.map(|gateway| gateway.to_string()),
                        presence_label(route.presence),
                        index as i64,
                    ],
                )
                .map_err(StateError::database)?;
        }

        for (index, peer) in interface.peers.iter().enumerate() {
            let peer_id = peer.id.to_string();
            transaction
                .execute(
                    "INSERT INTO peers
                         (id, interface_id, public_key, private_key, preshared_key,
                          persistent_keepalive_seconds, endpoint, position)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    rusqlite::params![
                        peer_id,
                        interface_id,
                        peer.public_key.expose(),
                        peer.private_key.as_ref().map(|key| key.expose_secret()),
                        peer.preshared_key.as_ref().map(|key| key.expose_secret()),
                        peer.persistent_keepalive_seconds.map(i64::from),
                        peer.endpoint.map(|endpoint| endpoint.to_string()),
                        index as i64,
                    ],
                )
                .map_err(StateError::database)?;

            insert_prefixes(
                transaction,
                Some(&peer_id),
                &prefix_strings(&peer.allowed_ips),
                "INSERT INTO peer_allowed_ips (peer_id, prefix, position) VALUES (?1, ?2, ?3)",
                "",
            )?;

            for (client_index, client) in interface.clients.iter().enumerate() {
                if client.peer_id != peer.id {
                    continue;
                }
                let client_id = client.id.to_string();
                if schema_version >= 11 {
                    transaction
                        .execute(
                            "INSERT INTO clients (id, interface_id, peer_id, assigned_address, position, assigned_ipv6_address, dataplane_protocol)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                            rusqlite::params![
                                client_id,
                                interface_id,
                                peer_id,
                                client.assigned_address.to_string(),
                                client_index as i64,
                                client.assigned_ipv6_address.map(|address| address.to_string()),
                                client.dataplane_protocol.as_str(),
                            ],
                        )
                        .map_err(StateError::database)?;
                } else if schema_version >= 6 {
                    transaction
                        .execute(
                            "INSERT INTO clients (id, interface_id, peer_id, assigned_address, position, assigned_ipv6_address)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                            rusqlite::params![
                                client_id,
                                interface_id,
                                peer_id,
                                client.assigned_address.to_string(),
                                client_index as i64,
                                client.assigned_ipv6_address.map(|address| address.to_string()),
                            ],
                        )
                        .map_err(StateError::database)?;
                } else {
                    transaction
                        .execute(
                            "INSERT INTO clients (id, interface_id, peer_id, assigned_address, position)
                             VALUES (?1, ?2, ?3, ?4, ?5)",
                            rusqlite::params![
                                client_id,
                                interface_id,
                                peer_id,
                                client.assigned_address.to_string(),
                                client_index as i64,
                            ],
                        )
                        .map_err(StateError::database)?;
                }
                retained_clients.insert(client_id.clone());
                insert_prefixes(
                    transaction,
                    Some(&client_id),
                    &prefix_strings(&client.route_policy.prefixes),
                    "INSERT INTO client_route_prefixes (client_id, prefix, position) VALUES (?1, ?2, ?3)",
                    "",
                )?;
            }
        }
    }

    insert_prefixes(
        transaction,
        None,
        &prefix_strings(&state.client_routes.prefixes),
        "",
        "INSERT INTO client_global_route_prefixes (position, prefix) VALUES (?1, ?2)",
    )?;

    if let Some(policy) = &state.network_policy {
        if schema_version >= 8 {
            transaction
                .execute(
                    "INSERT INTO network_policy
                         (singleton, wireguard_interface, mode, ipv4_forwarding_required, egress_interface, masquerade,
                          ipv6_forwarding_required)
                     VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![
                        policy.wireguard_interface.as_str(),
                        policy_mode_label(policy.mode),
                        i64::from(policy.ipv4_forwarding_required),
                        policy.egress_interface.as_str(),
                        i64::from(policy.masquerade),
                        i64::from(policy.ipv6_forwarding_required),
                    ],
                )
                .map_err(StateError::database)?;
            insert_prefixes(
                transaction,
                None,
                &prefix_strings(&policy.destination_prefixes),
                "",
                "INSERT INTO network_policy_destination_prefixes (position, prefix) VALUES (?1, ?2)",
            )?;
        } else if schema_version >= 7 {
            transaction
                .execute(
                    "INSERT INTO network_policy
                         (singleton, wireguard_interface, ipv4_forwarding_required, egress_interface, masquerade,
                          ipv6_forwarding_required)
                     VALUES (1, ?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![
                        policy.wireguard_interface.as_str(),
                        i64::from(policy.ipv4_forwarding_required),
                        policy.egress_interface.as_str(),
                        i64::from(policy.masquerade),
                        i64::from(policy.ipv6_forwarding_required),
                    ],
                )
                .map_err(StateError::database)?;
        } else {
            transaction
                .execute(
                    "INSERT INTO network_policy
                         (singleton, wireguard_interface, ipv4_forwarding_required, egress_interface, masquerade)
                     VALUES (1, ?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        policy.wireguard_interface.as_str(),
                        i64::from(policy.ipv4_forwarding_required),
                        policy.egress_interface.as_str(),
                        i64::from(policy.masquerade),
                    ],
                )
                .map_err(StateError::database)?;
        }
        insert_prefixes(
            transaction,
            None,
            &prefix_strings(&policy.source_prefixes),
            "",
            "INSERT INTO network_policy_source_prefixes (position, prefix) VALUES (?1, ?2)",
        )?;
        if schema_version >= 11 {
            let mut position = 0i64;
            for ingress in &policy.tunnel_ingress {
                for prefix in &ingress.source_prefixes {
                    transaction
                        .execute(
                            "INSERT INTO network_policy_tunnel_ingress (position, interface_name, prefix)
                             VALUES (?1, ?2, ?3)",
                            rusqlite::params![
                                position,
                                ingress.interface.as_str(),
                                prefix.to_string(),
                            ],
                        )
                        .map_err(StateError::database)?;
                    position += 1;
                }
            }
        }
    }

    if !preserved_enrollments.is_empty() {
        let mut restore_enrollment = transaction
            .prepare(
                "INSERT INTO enrollment_capabilities
                     (capability_id, client_id, token_digest, creator_principal_id, created_at,
                      expires_at, consumed_at, revoked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .map_err(StateError::database)?;
        for enrollment in preserved_enrollments {
            if !retained_clients.contains(&enrollment.client_id) {
                continue;
            }
            restore_enrollment
                .execute(rusqlite::params![
                    enrollment.capability_id,
                    enrollment.client_id,
                    enrollment.token_digest,
                    enrollment.creator_principal_id,
                    enrollment.created_at,
                    enrollment.expires_at,
                    enrollment.consumed_at,
                    enrollment.revoked_at,
                ])
                .map_err(StateError::database)?;
        }
    }

    Ok(())
}

/// The persisted label for one policy mode.
fn policy_mode_label(mode: NetworkPolicyMode) -> &'static str {
    match mode {
        NetworkPolicyMode::HostOnly => "host_only",
        NetworkPolicyMode::RoutedLan => "routed_lan",
        NetworkPolicyMode::Gateway => "gateway",
    }
}

/// Inserts an ordered, optionally foreign-key-scoped prefix list.
fn insert_prefixes(
    transaction: &Transaction<'_>,
    key: Option<&str>,
    prefixes: &[String],
    keyed_statement: &str,
    unkeyed_statement: &str,
) -> Result<(), StateError> {
    for (index, prefix) in prefixes.iter().enumerate() {
        let position = index as i64;
        match key {
            Some(key) => transaction
                .execute(keyed_statement, rusqlite::params![key, prefix, position])
                .map_err(StateError::database)?,
            None => transaction
                .execute(unkeyed_statement, rusqlite::params![position, prefix])
                .map_err(StateError::database)?,
        };
    }
    Ok(())
}

/// Reads one ordered prefix column.
fn query_prefixes(connection: &Connection, sql: &str) -> Result<Vec<String>, StateError> {
    let mut statement = connection.prepare(sql).map_err(StateError::database)?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(StateError::database)?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(StateError::database)
}

/// Reads an ordered, foreign-key-scoped prefix column.
fn query_prefixes_for(
    connection: &Connection,
    sql: &str,
    key: &str,
) -> Result<Vec<NetworkPrefix>, StateError> {
    let mut statement = connection.prepare(sql).map_err(StateError::database)?;
    let rows = statement
        .query_map([key], |row| row.get::<_, String>(0))
        .map_err(StateError::database)?;
    let values = rows
        .collect::<Result<Vec<_>, _>>()
        .map_err(StateError::database)?;
    values.iter().map(|value| parse_prefix(value)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{
            ClientId, DataplaneProtocol, DesiredClient, DesiredInterface, DesiredNetworkPolicy,
            DesiredPeer, InterfaceId, LinkLifecycle, NetworkPolicyMode, NetworkPrefix,
            OwnershipDeclaration, PeerId, PrivateKey, PublicKey, INITIAL_DESIRED_GENERATION,
        },
        product::{AdvertisedEndpoint, AuditAction, ClientLabel},
        state::{ClientProductRecord, InterfaceProductState, ProductAudit},
    };

    fn populated_state() -> DesiredState {
        let peer_id = PeerId::new();
        let address: ipnet::IpNet = "10.8.0.2/32".parse().unwrap();
        DesiredState {
            interfaces: vec![DesiredInterface {
                id: InterfaceId::new(),
                name: "wg0".parse().unwrap(),
                dataplane_protocol: DataplaneProtocol::WireGuard,
                amnezia_profile: None,
                ownership: OwnershipDeclaration::Managed,
                lifecycle: LinkLifecycle::Present,
                admin_up: Some(true),
                private_key: PrivateKey::new("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=".into())
                    .unwrap(),
                listen_port: Some(51820),
                manage_all_peers: true,
                tunnel_prefixes: vec![NetworkPrefix::new("10.8.0.0/24".parse().unwrap())],
                addresses: Vec::new(),
                routes: Vec::new(),
                peers: vec![DesiredPeer {
                    id: peer_id,
                    public_key: PublicKey::new(
                        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                    )
                    .unwrap(),
                    private_key: None,
                    preshared_key: None,
                    allowed_ips: vec![NetworkPrefix::new(address)],
                    persistent_keepalive_seconds: None,
                    endpoint: None,
                }],
                clients: vec![DesiredClient {
                    id: ClientId::new(),
                    peer_id,
                    assigned_address: address,
                    assigned_ipv6_address: None,
                    route_policy: Default::default(),
                    dataplane_protocol: DataplaneProtocol::WireGuard,
                }],
            }],
            client_routes: Default::default(),
            network_policy: None,
        }
    }

    #[test]
    fn mutations_on_a_v4_schema_gate_newer_columns_and_tables() {
        let root =
            std::env::temp_dir().join(format!("wg-basic-v4-mutation-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let path = root.join("state.db");
        crate::state::schema::initialize_at_version_for_test(&path, 4).unwrap();
        let store = StateStore::open_without_migrating(&path).unwrap();

        let mut state = populated_state();
        let interface_name = state.interfaces[0].name.clone();
        let source_prefix = state.interfaces[0].tunnel_prefixes[0].clone();
        state.network_policy = Some(DesiredNetworkPolicy {
            wireguard_interface: interface_name,
            mode: NetworkPolicyMode::HostOnly,
            ipv4_forwarding_required: false,
            ipv6_forwarding_required: false,
            egress_interface: "eth0".parse().unwrap(),
            source_prefixes: vec![source_prefix],
            destination_prefixes: Vec::new(),
            masquerade: false,
            tunnel_ingress: Vec::new(),
        });
        let initial = store
            .mutate(INITIAL_DESIRED_GENERATION, |_| Ok(state))
            .unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.generation, initial.generation);
        assert_eq!(
            loaded
                .state
                .network_policy
                .as_ref()
                .map(|policy| policy.mode),
            Some(NetworkPolicyMode::HostOnly)
        );

        let interface_id = initial.state.interfaces[0].id;
        let client_id = initial.state.interfaces[0].clients[0].id;
        let with_product = store
            .mutate_product(initial.generation, None, |state, product| {
                product.interfaces.insert(
                    interface_id,
                    InterfaceProductState {
                        interface_id,
                        advertised_endpoint: AdvertisedEndpoint::new("vpn.example.com", 51820)
                            .unwrap(),
                    },
                );
                product
                    .network_operational_enabled
                    .insert(interface_id, false);
                let mut record = ClientProductRecord::new(ClientLabel::new("laptop").unwrap(), 1);
                record.dns_servers.push("192.0.2.53".parse().unwrap());
                record.expires_at = Some(1_900_000_000);
                record.mtu = Some(1400);
                product.clients.insert(client_id, record);
                Ok((
                    state.clone(),
                    ProductAudit::client(AuditAction::ClientUpdate, client_id),
                ))
            })
            .unwrap();
        assert_eq!(with_product.generation, initial.generation.next().unwrap());
        let product = store.load_product().unwrap().state;
        assert!(product.interfaces.contains_key(&interface_id));
        assert_eq!(
            product.network_operational_enabled.get(&interface_id),
            Some(&true),
            "a v4 database predates operational state, so its read side defaults to enabled"
        );
        let stored = product.clients.get(&client_id).unwrap();
        assert_eq!(stored.settings.label.as_str(), "laptop");
        assert_eq!(
            stored.dns_servers,
            vec!["192.0.2.53".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(stored.expires_at, None);
        assert_eq!(stored.mtu, None);
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_plain_mutate_prunes_product_rows_for_removed_entities() {
        let root =
            std::env::temp_dir().join(format!("wg-basic-mutate-prune-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let store = StateStore::initialize(root.join("state.db")).unwrap();

        let initial = store
            .mutate(INITIAL_DESIRED_GENERATION, |_| Ok(populated_state()))
            .unwrap();
        let interface_id = initial.state.interfaces[0].id;
        let client_id = initial.state.interfaces[0].clients[0].id;

        let with_product = store
            .mutate_product(initial.generation, None, |state, product| {
                product.interfaces.insert(
                    interface_id,
                    InterfaceProductState {
                        interface_id,
                        advertised_endpoint: AdvertisedEndpoint::new("vpn.example.com", 51820)
                            .unwrap(),
                    },
                );
                product
                    .network_operational_enabled
                    .insert(interface_id, true);
                product.clients.insert(
                    client_id,
                    ClientProductRecord::new(ClientLabel::new("laptop").unwrap(), 1),
                );
                Ok((
                    state.clone(),
                    ProductAudit::client(AuditAction::ClientUpdate, client_id),
                ))
            })
            .unwrap();

        let without_client = store
            .mutate(with_product.generation, |state| {
                let mut next = state.clone();
                next.interfaces[0].clients.clear();
                Ok(next)
            })
            .unwrap();
        let product = store.load_product().unwrap().state;
        assert!(product.clients.is_empty());
        assert!(product.interfaces.contains_key(&interface_id));
        assert_eq!(
            product.network_operational_enabled.get(&interface_id),
            Some(&true)
        );

        store
            .mutate(without_client.generation, |state| {
                let mut next = state.clone();
                next.interfaces.clear();
                Ok(next)
            })
            .unwrap();
        let product = store.load_product().unwrap().state;
        assert!(product.interfaces.is_empty());
        assert!(product.network_operational_enabled.is_empty());
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn writing_desired_preserves_enrollment_capabilities_for_retained_clients() {
        let root = std::env::temp_dir().join(format!(
            "wg-basic-enrollment-preserve-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir(&root).unwrap();
        crate::state::privacy::restrict_directory(&root).unwrap();
        let store = StateStore::initialize(root.join("state.db")).unwrap();

        let initial = store
            .mutate(INITIAL_DESIRED_GENERATION, |_| Ok(populated_state()))
            .unwrap();
        let client_id = initial.state.interfaces[0].clients[0].id;
        let token_digest = "a".repeat(64);
        {
            let connection = store.lock().unwrap();
            connection
                .execute(
                    "INSERT INTO enrollment_capabilities
                         (capability_id, client_id, token_digest, creator_principal_id,
                          created_at, expires_at, consumed_at, revoked_at)
                     VALUES ('capability-1', ?1, ?2, NULL, 10, 100, 20, NULL)",
                    rusqlite::params![client_id.to_string(), token_digest],
                )
                .unwrap();
        }

        let unchanged = store
            .mutate(initial.generation, |state| Ok(state.clone()))
            .unwrap();
        {
            type CapabilityRow = (
                String,
                String,
                String,
                Option<String>,
                i64,
                i64,
                Option<i64>,
                Option<i64>,
            );
            let connection = store.lock().unwrap();
            let row: CapabilityRow = connection
                .query_row(
                    "SELECT capability_id, client_id, token_digest, creator_principal_id,
                            created_at, expires_at, consumed_at, revoked_at
                     FROM enrollment_capabilities",
                    [],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                            row.get(7)?,
                        ))
                    },
                )
                .unwrap();
            assert_eq!(row.0, "capability-1");
            assert_eq!(row.1, client_id.to_string());
            assert_eq!(row.2, token_digest);
            assert_eq!(row.3, None);
            assert_eq!(row.4, 10);
            assert_eq!(row.5, 100);
            assert_eq!(row.6, Some(20));
            assert_eq!(row.7, None);
        }

        store
            .mutate(unchanged.generation, |state| {
                let mut next = state.clone();
                next.interfaces[0].clients.clear();
                Ok(next)
            })
            .unwrap();
        let connection = store.lock().unwrap();
        let remaining: i64 = connection
            .query_row("SELECT COUNT(*) FROM enrollment_capabilities", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(remaining, 0);
        drop(connection);
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }
}
