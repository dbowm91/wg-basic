-- Migration 011: Linux dual dataplane (WireGuard + AmneziaWG).
--
-- Additive only. Existing rows default to standard WireGuard semantics.

ALTER TABLE managed_interfaces
    ADD COLUMN dataplane_protocol TEXT NOT NULL DEFAULT 'wireguard'
        CHECK (dataplane_protocol IN ('wireguard', 'amneziawg'));

ALTER TABLE clients
    ADD COLUMN dataplane_protocol TEXT NOT NULL DEFAULT 'wireguard'
        CHECK (dataplane_protocol IN ('wireguard', 'amneziawg'));

CREATE TABLE interface_amnezia_profiles (
    interface_id TEXT NOT NULL PRIMARY KEY
        REFERENCES managed_interfaces (id) ON DELETE CASCADE,
    junk_packet_count INTEGER NOT NULL,
    junk_packet_min_size INTEGER NOT NULL,
    junk_packet_max_size INTEGER NOT NULL,
    init_packet_junk_size INTEGER NOT NULL,
    response_packet_junk_size INTEGER NOT NULL,
    cookie_reply_packet_junk_size INTEGER NOT NULL,
    transport_packet_junk_size INTEGER NOT NULL,
    init_header INTEGER NOT NULL,
    response_header INTEGER NOT NULL,
    cookie_header INTEGER NOT NULL,
    transport_header INTEGER NOT NULL
) STRICT;

CREATE TABLE network_policy_tunnel_ingress (
    position INTEGER NOT NULL PRIMARY KEY,
    interface_name TEXT NOT NULL,
    prefix TEXT NOT NULL
) STRICT;