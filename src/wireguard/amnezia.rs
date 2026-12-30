//! Typed Linux AmneziaWG generic-netlink client.
//!
//! The kernel `amneziawg` module registers generic-netlink family
//! `amneziawg` version 3. Its device attributes extend the stock WireGuard
//! family with the bounded obfuscation profile fields JC/JMIN/JMAX, S1-S4,
//! and H1-H4. The stock `nl-wireguard` crate only speaks family `wireguard`
//! version 1, so this module wraps the same WireGuard message payload in an
//! AmneziaWG family header and adds/reads the profile extensions without
//! invoking a subprocess.

use crate::domain::AmneziaInterfaceProfile;
use crate::wireguard::WireGuardValidationError;
use futures_util::StreamExt;
use genetlink::{GenetlinkError, GenetlinkHandle};
use netlink_packet_core::{
    emit_u16, emit_u32, emit_u64, parse_u16, parse_u32, DecodeError, DefaultNla, Emitable,
    NetlinkMessage, NetlinkPayload, Nla, NlaBuffer, NlasIterator, Parseable, ParseableParametrized,
    NLA_F_NESTED, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST,
};
use netlink_packet_generic::{GenlFamily, GenlHeader, GenlMessage};
use netlink_packet_wireguard::{
    WireguardAttribute, WireguardCmd, WireguardMessage, WireguardPeer, WireguardPeerAttribute,
};
use std::io;
use tokio::task::JoinHandle;

/// AmneziaWG generic-netlink family name registered by the kernel module.
pub(crate) const FAMILY_NAME: &str = "amneziawg";
/// AmneziaWG generic-netlink family version.
pub(crate) const FAMILY_VERSION: u8 = 3;

/// Device attributes added by the AmneziaWG kernel module. Values mirror
/// upstream `uapi/wireguard.h`; the original WireGuard attributes keep their
/// existing numbers.
const WGDEVICE_A_PEERS: u16 = 8;
const WGDEVICE_A_JC: u16 = 9;
const WGDEVICE_A_JMIN: u16 = 10;
const WGDEVICE_A_JMAX: u16 = 11;
const WGDEVICE_A_S1: u16 = 12;
const WGDEVICE_A_S2: u16 = 13;
const WGDEVICE_A_H1: u16 = 14;
const WGDEVICE_A_H2: u16 = 15;
const WGDEVICE_A_H3: u16 = 16;
const WGDEVICE_A_H4: u16 = 17;
const WGDEVICE_A_S3: u16 = 19;
const WGDEVICE_A_S4: u16 = 20;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;

/// A stock `WireguardMessage` carried under the AmneziaWG family header.
///
/// Device attributes use the stock WireGuard encoding except that H1-H4 are
/// packed `u32_range_t` singletons and the peer persistent-keepalive interval
/// is a native-endian 4-byte packed `u16_range_t` singleton.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AmneziaWireguardMessage(pub(crate) WireguardMessage);

/// The kernel expects the AWG3 peer keepalive as an `NLA_U32` carrying a
/// packed `u16_range_t` singleton: upper bound in the high 16 bits and lower
/// bound in the low 16 bits, both equal to the configured seconds.
#[derive(Clone, Copy)]
struct AmneziaKeepalive(u32);

impl AmneziaKeepalive {
    fn from_seconds(seconds: u16) -> Self {
        let seconds = u32::from(seconds);
        Self((seconds << 16) | seconds)
    }
}

impl Nla for AmneziaKeepalive {
    fn value_len(&self) -> usize {
        4
    }

    fn kind(&self) -> u16 {
        WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        emit_u32(buffer, self.0).expect("u32 keepalive attribute buffer has the exact size");
    }
}

/// One peer rendered with the AWG3 keepalive encoding.
struct AmneziaPeer<'a>(&'a WireguardPeer);

fn amnezia_peer_attribute_len(attribute: &WireguardPeerAttribute) -> usize {
    match attribute {
        WireguardPeerAttribute::PersistentKeepalive(seconds) => {
            AmneziaKeepalive::from_seconds(*seconds).buffer_len()
        }
        other => other.buffer_len(),
    }
}

fn emit_amnezia_peer_attribute(attribute: &WireguardPeerAttribute, buffer: &mut [u8]) {
    match attribute {
        WireguardPeerAttribute::PersistentKeepalive(seconds) => {
            AmneziaKeepalive::from_seconds(*seconds).emit(buffer);
        }
        other => other.emit(buffer),
    }
}

impl Nla for AmneziaPeer<'_> {
    fn value_len(&self) -> usize {
        self.0 .0.iter().map(amnezia_peer_attribute_len).sum()
    }

    fn kind(&self) -> u16 {
        NLA_F_NESTED
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        let mut offset = 0;
        for attribute in &self.0 .0 {
            let len = amnezia_peer_attribute_len(attribute);
            emit_amnezia_peer_attribute(attribute, &mut buffer[offset..offset + len]);
            offset += len;
        }
    }
}

/// The nested `WGDEVICE_A_PEERS` attribute rendered with AWG3 peer attributes.
struct AmneziaPeers<'a>(&'a [WireguardPeer]);

impl Nla for AmneziaPeers<'_> {
    fn value_len(&self) -> usize {
        self.0
            .iter()
            .map(|peer| AmneziaPeer(peer).buffer_len())
            .sum()
    }

    fn kind(&self) -> u16 {
        WGDEVICE_A_PEERS | NLA_F_NESTED
    }

    fn emit_value(&self, buffer: &mut [u8]) {
        let mut offset = 0;
        for peer in self.0 {
            let encoded = AmneziaPeer(peer);
            let len = encoded.buffer_len();
            encoded.emit(&mut buffer[offset..offset + len]);
            offset += len;
        }
    }
}

impl GenlFamily for AmneziaWireguardMessage {
    fn family_name() -> &'static str {
        FAMILY_NAME
    }

    fn version(&self) -> u8 {
        FAMILY_VERSION
    }

    fn command(&self) -> u8 {
        self.0.cmd.into()
    }
}

impl Emitable for AmneziaWireguardMessage {
    fn emit(&self, buffer: &mut [u8]) {
        let mut offset = 0;
        for attribute in &self.0.attributes {
            let len = match attribute {
                WireguardAttribute::Peers(peers) => {
                    let encoded = AmneziaPeers(peers.as_slice());
                    let len = encoded.buffer_len();
                    encoded.emit(&mut buffer[offset..offset + len]);
                    len
                }
                other => {
                    let len = other.buffer_len();
                    other.emit(&mut buffer[offset..offset + len]);
                    len
                }
            };
            offset += len;
        }
    }

    fn buffer_len(&self) -> usize {
        self.0
            .attributes
            .iter()
            .map(|attribute| match attribute {
                WireguardAttribute::Peers(peers) => AmneziaPeers(peers.as_slice()).buffer_len(),
                other => other.buffer_len(),
            })
            .sum()
    }
}

fn parse_amnezia_peer(peer: &NlaBuffer<&[u8]>) -> Result<WireguardPeer, DecodeError> {
    let mut attributes = Vec::new();
    for attribute in NlasIterator::new(peer.value()) {
        let attribute = attribute?;
        if attribute.kind() == WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL {
            let payload = attribute.value();
            let packed = match payload.len() {
                4 => parse_u32(payload)?,
                2 => u32::from(parse_u16(payload)?),
                _ => {
                    return Err(DecodeError::from(
                        "invalid WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL value".to_owned(),
                    ))
                }
            };
            let seconds = u16::try_from(packed & u32::from(u16::MAX))
                .expect("the low 16 bits of a range always fit in u16");
            attributes.push(WireguardPeerAttribute::PersistentKeepalive(seconds));
        } else {
            attributes.push(WireguardPeerAttribute::parse(&attribute)?);
        }
    }
    Ok(WireguardPeer(attributes))
}

impl ParseableParametrized<[u8], GenlHeader> for AmneziaWireguardMessage {
    fn parse_with_param(buf: &[u8], header: GenlHeader) -> Result<Self, DecodeError> {
        let mut attributes = Vec::new();
        for attribute in NlasIterator::new(buf) {
            let attribute = attribute?;
            if attribute.kind() == WGDEVICE_A_PEERS {
                let mut peers = Vec::new();
                for peer in NlasIterator::new(attribute.value()) {
                    let peer = peer?;
                    peers.push(parse_amnezia_peer(&peer)?);
                }
                attributes.push(WireguardAttribute::Peers(peers));
            } else {
                attributes.push(WireguardAttribute::parse(&attribute)?);
            }
        }
        Ok(Self(WireguardMessage {
            cmd: header.cmd.into(),
            attributes,
        }))
    }
}

/// One connection to the kernel AmneziaWG generic-netlink family.
pub(crate) struct AmneziaWireguardHandle {
    handle: GenetlinkHandle,
}

impl AmneziaWireguardHandle {
    pub(crate) async fn connect() -> Result<(JoinHandle<()>, Self), WireGuardValidationError> {
        let (mut connection, handle, _) =
            genetlink::new_connection().map_err(classify_connection_io)?;
        // Keep NLMSG_DONE on the request stream so a dump that ends in an
        // error is reported instead of silently looking like an empty reply.
        connection.set_forward_done(true);
        let join = tokio::spawn(connection);
        Ok((join, Self { handle }))
    }

    pub(crate) async fn get_by_name(
        &mut self,
        interface: &str,
    ) -> Result<nl_wireguard::WireguardParsed, WireGuardValidationError> {
        let message = WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes: vec![WireguardAttribute::IfName(interface.to_owned())],
        };
        let replies = self
            .exchange(vec![message], NLM_F_REQUEST | NLM_F_ACK | NLM_F_DUMP, true)
            .await?;
        Ok(nl_wireguard::WireguardParsed::from(replies))
    }

    pub(crate) async fn set(
        &mut self,
        parsed: nl_wireguard::WireguardParsed,
    ) -> Result<(), WireGuardValidationError> {
        let messages = parsed
            .build_messages(WireguardCmd::SetDevice)
            .map_err(classify_build_error)?;
        self.exchange(messages, NLM_F_REQUEST | NLM_F_ACK, false)
            .await
            .map(|_| ())
    }

    pub(crate) async fn set_profile(
        &mut self,
        interface: &str,
        profile: &AmneziaInterfaceProfile,
    ) -> Result<(), WireGuardValidationError> {
        profile
            .validate()
            .map_err(|_| WireGuardValidationError::InvalidBackendInput)?;
        let mut parsed = nl_wireguard::WireguardParsed::default();
        parsed.iface_name = Some(interface.to_owned());
        let mut messages = parsed
            .build_messages(WireguardCmd::SetDevice)
            .map_err(classify_build_error)?;
        if let Some(first) = messages.first_mut() {
            first.attributes.extend(profile_attributes(profile));
        }
        self.exchange(messages, NLM_F_REQUEST | NLM_F_ACK, false)
            .await
            .map(|_| ())
    }

    async fn ensure_family(&mut self) -> Result<(), WireGuardValidationError> {
        self.handle
            .resolve_family::<AmneziaWireguardMessage>()
            .await
            .map(|_| ())
            .map_err(classify_family_error)
    }

    async fn exchange(
        &mut self,
        messages: Vec<WireguardMessage>,
        flags: u16,
        expect_reply: bool,
    ) -> Result<Vec<WireguardMessage>, WireGuardValidationError> {
        self.ensure_family().await?;
        let mut replies = Vec::new();
        for message in messages {
            let mut genl = GenlMessage::from_payload(AmneziaWireguardMessage(message));
            genl.finalize();
            let mut nl_msg = NetlinkMessage::from(genl);
            nl_msg.header.flags = flags;
            let stream = self
                .handle
                .request(nl_msg)
                .await
                .map_err(classify_request_error)?;
            tokio::pin!(stream);
            while let Some(reply) = stream.next().await {
                let reply = reply.map_err(|_| WireGuardValidationError::BackendFailure)?;
                let (_header, payload) = reply.into_parts();
                match payload {
                    NetlinkPayload::InnerMessage(genl_msg) => {
                        replies.push(genl_msg.payload.0);
                    }
                    NetlinkPayload::Error(error) if error.code.is_none() => {}
                    NetlinkPayload::Error(error) => {
                        let errno = error.code.map(|code| -code.get()).unwrap_or(0);
                        return Err(classify_netlink_io(io::Error::from_raw_os_error(errno)));
                    }
                    NetlinkPayload::Done(done) if done.code == 0 => {}
                    NetlinkPayload::Done(done) => {
                        return Err(classify_netlink_io(io::Error::from_raw_os_error(
                            -done.code,
                        )));
                    }
                    NetlinkPayload::Noop => {}
                    NetlinkPayload::Overrun(_) => {
                        return Err(WireGuardValidationError::BackendFailure);
                    }
                    _ => return Err(WireGuardValidationError::BackendFailure),
                }
            }
        }
        if expect_reply && replies.is_empty() {
            return Err(WireGuardValidationError::BackendFailure);
        }
        Ok(replies)
    }
}

/// Whether the kernel currently registers the `amneziawg` generic-netlink
/// family. Family resolution is the authoritative availability check; the
/// module directory alone does not prove a usable control family.
pub(crate) async fn family_available() -> Result<bool, WireGuardValidationError> {
    let (connection, handle, _) = genetlink::new_connection().map_err(classify_connection_io)?;
    let _connection = tokio::spawn(connection);
    match handle.resolve_family::<AmneziaWireguardMessage>().await {
        Ok(_) => Ok(true),
        Err(GenetlinkError::NetlinkError(error)) if error.kind() == io::ErrorKind::NotFound => {
            Ok(false)
        }
        Err(error) => Err(classify_family_error(error)),
    }
}

/// Encodes the bounded obfuscation profile as AmneziaWG device attributes.
///
/// JC/JMIN/JMAX and S1-S4 are native-endian `u16` attributes; H1-H4 are
/// native-endian `u64` packed `u32_range_t` singletons
/// `(value << 32) | value`. The persisted profile stores one fixed header seed
/// per field as `u32`, so the lower and upper bounds are both that seed.
pub(crate) fn profile_attributes(profile: &AmneziaInterfaceProfile) -> Vec<WireguardAttribute> {
    fn u16_attribute(kind: u16, value: u16) -> WireguardAttribute {
        let mut bytes = [0u8; 2];
        emit_u16(&mut bytes, value).expect("u16 attribute buffer has the exact size");
        WireguardAttribute::Other(DefaultNla::new(kind, bytes.to_vec()))
    }
    fn u64_attribute(kind: u16, value: u64) -> WireguardAttribute {
        let mut bytes = [0u8; 8];
        emit_u64(&mut bytes, value).expect("u64 attribute buffer has the exact size");
        WireguardAttribute::Other(DefaultNla::new(kind, bytes.to_vec()))
    }
    fn u32_range_singleton(value: u32) -> u64 {
        (u64::from(value) << 32) | u64::from(value)
    }
    vec![
        u16_attribute(WGDEVICE_A_JC, profile.junk_packet_count),
        u16_attribute(WGDEVICE_A_JMIN, profile.junk_packet_min_size),
        u16_attribute(WGDEVICE_A_JMAX, profile.junk_packet_max_size),
        u16_attribute(WGDEVICE_A_S1, profile.init_packet_junk_size),
        u16_attribute(WGDEVICE_A_S2, profile.response_packet_junk_size),
        u64_attribute(WGDEVICE_A_H1, u32_range_singleton(profile.init_header)),
        u64_attribute(WGDEVICE_A_H2, u32_range_singleton(profile.response_header)),
        u64_attribute(WGDEVICE_A_H3, u32_range_singleton(profile.cookie_header)),
        u64_attribute(WGDEVICE_A_H4, u32_range_singleton(profile.transport_header)),
        u16_attribute(WGDEVICE_A_S3, profile.cookie_reply_packet_junk_size),
        u16_attribute(WGDEVICE_A_S4, profile.transport_packet_junk_size),
    ]
}

fn classify_connection_io(error: io::Error) -> WireGuardValidationError {
    match error.kind() {
        io::ErrorKind::PermissionDenied => WireGuardValidationError::PermissionDenied,
        io::ErrorKind::Unsupported => WireGuardValidationError::UnsupportedBackend,
        _ => WireGuardValidationError::BackendFailure,
    }
}

fn classify_family_error(error: GenetlinkError) -> WireGuardValidationError {
    match error {
        GenetlinkError::NetlinkError(error) => match error.kind() {
            io::ErrorKind::NotFound => WireGuardValidationError::UnsupportedBackend,
            io::ErrorKind::PermissionDenied => WireGuardValidationError::PermissionDenied,
            io::ErrorKind::Unsupported => WireGuardValidationError::UnsupportedBackend,
            _ => WireGuardValidationError::BackendFailure,
        },
        GenetlinkError::ProtocolError(_) | GenetlinkError::DecodeError(_) => {
            WireGuardValidationError::BackendFailure
        }
        _ => WireGuardValidationError::BackendFailure,
    }
}

fn classify_request_error(error: GenetlinkError) -> WireGuardValidationError {
    match error {
        GenetlinkError::NetlinkError(error) => match error.kind() {
            io::ErrorKind::NotFound => WireGuardValidationError::UnsupportedBackend,
            io::ErrorKind::PermissionDenied => WireGuardValidationError::PermissionDenied,
            io::ErrorKind::Unsupported => WireGuardValidationError::UnsupportedBackend,
            _ => WireGuardValidationError::BackendFailure,
        },
        GenetlinkError::ProtocolError(_) | GenetlinkError::DecodeError(_) => {
            WireGuardValidationError::BackendFailure
        }
        _ => WireGuardValidationError::BackendFailure,
    }
}

fn classify_netlink_io(error: io::Error) -> WireGuardValidationError {
    if let Some(errno) = error.raw_os_error() {
        if errno == nix::errno::Errno::ENODEV as i32 || errno == nix::errno::Errno::ENOENT as i32 {
            return WireGuardValidationError::InterfaceUnavailable;
        }
        if errno == nix::errno::Errno::EPERM as i32 || errno == nix::errno::Errno::EACCES as i32 {
            return WireGuardValidationError::PermissionDenied;
        }
        if errno == nix::errno::Errno::EOPNOTSUPP as i32 {
            return WireGuardValidationError::UnsupportedBackend;
        }
        return WireGuardValidationError::KernelRejected;
    }
    match error.kind() {
        io::ErrorKind::NotFound => WireGuardValidationError::InterfaceUnavailable,
        io::ErrorKind::PermissionDenied => WireGuardValidationError::PermissionDenied,
        io::ErrorKind::Unsupported => WireGuardValidationError::UnsupportedBackend,
        _ => WireGuardValidationError::KernelRejected,
    }
}

fn classify_build_error(error: nl_wireguard::WireguardError) -> WireGuardValidationError {
    match error.kind {
        nl_wireguard::ErrorKind::InvalidKey => WireGuardValidationError::InvalidKey,
        nl_wireguard::ErrorKind::InvalidInput => WireGuardValidationError::InvalidBackendInput,
        _ => WireGuardValidationError::BackendFailure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_core::{parse_u16, parse_u32, parse_u64, DefaultNla, Nla, NlasIterator};
    use netlink_packet_wireguard::{WireguardPeer, WireguardPeerAttribute};

    fn raw_attribute(attribute: &WireguardAttribute) -> (u16, Vec<u8>) {
        let mut value = vec![0u8; attribute.value_len()];
        attribute.emit_value(&mut value);
        (attribute.kind(), value)
    }

    #[test]
    fn family_header_matches_the_amneziawg_kernel_abi() {
        let message = AmneziaWireguardMessage(WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes: Vec::new(),
        });
        assert_eq!(AmneziaWireguardMessage::family_name(), "amneziawg");
        assert_eq!(message.version(), 3);
        assert_eq!(message.command(), 0);
    }

    #[test]
    fn profile_attributes_use_kernel_kinds_and_integer_widths() {
        let profile = AmneziaInterfaceProfile::recommended();
        let attributes = profile_attributes(&profile);
        assert_eq!(attributes.len(), 11);
        let mut by_kind = std::collections::HashMap::new();
        for attribute in &attributes {
            let (kind, value) = raw_attribute(attribute);
            assert!(by_kind.insert(kind, value).is_none());
        }
        for (kind, expected) in [
            (9u16, profile.junk_packet_count),
            (10, profile.junk_packet_min_size),
            (11, profile.junk_packet_max_size),
            (12, profile.init_packet_junk_size),
            (13, profile.response_packet_junk_size),
            (19, profile.cookie_reply_packet_junk_size),
            (20, profile.transport_packet_junk_size),
        ] {
            let value = by_kind.get(&kind).expect("missing u16 profile attribute");
            assert_eq!(value.len(), 2);
            assert_eq!(parse_u16(value).unwrap(), expected);
        }
        for (kind, expected) in [
            (14u16, profile.init_header),
            (15, profile.response_header),
            (16, profile.cookie_header),
            (17, profile.transport_header),
        ] {
            let value = by_kind.get(&kind).expect("missing u64 profile attribute");
            assert_eq!(value.len(), 8);
            let parsed = parse_u64(value).unwrap();
            let expected_range = (u64::from(expected) << 32) | u64::from(expected);
            assert_eq!(parsed, expected_range);
            assert_eq!(parsed >> 32, u64::from(expected));
            assert_eq!(parsed & u64::from(u32::MAX), u64::from(expected));
        }
    }

    #[test]
    fn amnezia_message_round_trips_profile_attributes_under_the_family_header() {
        let message = AmneziaWireguardMessage(WireguardMessage {
            cmd: WireguardCmd::SetDevice,
            attributes: profile_attributes(&AmneziaInterfaceProfile::recommended()),
        });
        let mut bytes = vec![0u8; message.buffer_len()];
        message.emit(&mut bytes);
        let header = GenlHeader { cmd: 1, version: 3 };
        let parsed = AmneziaWireguardMessage::parse_with_param(&bytes, header).unwrap();
        assert_eq!(parsed.0.cmd, WireguardCmd::SetDevice);
        assert_eq!(parsed.0.attributes, message.0.attributes);
    }

    fn sample_peer(keepalive: u16) -> WireguardPeer {
        WireguardPeer(vec![
            WireguardPeerAttribute::PublicKey([7u8; 32]),
            WireguardPeerAttribute::PersistentKeepalive(keepalive),
        ])
    }

    fn emit_bytes(message: &AmneziaWireguardMessage) -> Vec<u8> {
        let mut bytes = vec![0u8; message.buffer_len()];
        message.emit(&mut bytes);
        bytes
    }

    #[test]
    fn peer_keepalive_is_emitted_as_a_4_byte_packed_u16_range() {
        let message = AmneziaWireguardMessage(WireguardMessage {
            cmd: WireguardCmd::SetDevice,
            attributes: vec![WireguardAttribute::Peers(vec![sample_peer(25)])],
        });
        let bytes = emit_bytes(&message);
        let top = NlasIterator::new(bytes.as_slice())
            .next()
            .expect("top-level peers attribute")
            .unwrap();
        assert_eq!(top.kind(), WGDEVICE_A_PEERS);
        let peer = NlasIterator::new(top.value())
            .next()
            .expect("nested peer attribute")
            .unwrap();
        assert_eq!(peer.kind(), 0);
        let mut keepalive = None;
        for attribute in NlasIterator::new(peer.value()) {
            let attribute = attribute.unwrap();
            if attribute.kind() == WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL {
                keepalive = Some(attribute);
            }
        }
        let keepalive = keepalive.expect("peer keepalive attribute");
        assert_eq!(keepalive.length(), 8);
        assert_eq!(keepalive.value().len(), 4);
        let packed = parse_u32(keepalive.value()).unwrap();
        assert_eq!(packed, (25u32 << 16) | 25);
    }

    #[test]
    fn keepalive_round_trips_and_reports_the_range_lower_bound() {
        let message = AmneziaWireguardMessage(WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes: vec![WireguardAttribute::Peers(vec![sample_peer(60)])],
        });
        let bytes = emit_bytes(&message);
        let header = GenlHeader { cmd: 0, version: 3 };
        let parsed = AmneziaWireguardMessage::parse_with_param(&bytes, header).unwrap();
        assert_eq!(parsed, message);

        // A kernel range with distinct bounds must still report a single
        // bounded keepalive value: the low 16 bits are the lower bound.
        let range = ((120u32 << 16) | 60).to_ne_bytes();
        let ranged = WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes: vec![WireguardAttribute::Peers(vec![WireguardPeer(vec![
                WireguardPeerAttribute::PublicKey([9u8; 32]),
                WireguardPeerAttribute::Other(DefaultNla::new(5, range.to_vec())),
            ])])],
        };
        let mut ranged_bytes = vec![0u8; ranged.buffer_len()];
        ranged.emit(&mut ranged_bytes);
        let parsed = AmneziaWireguardMessage::parse_with_param(&ranged_bytes, header).unwrap();
        match &parsed.0.attributes[0] {
            WireguardAttribute::Peers(peers) => {
                assert!(peers[0]
                    .0
                    .contains(&WireguardPeerAttribute::PersistentKeepalive(60)));
            }
            other => panic!("unexpected attribute: {other:?}"),
        }
    }

    #[test]
    fn legacy_two_byte_keepalive_is_still_accepted() {
        let legacy = WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes: vec![WireguardAttribute::Peers(vec![sample_peer(42)])],
        };
        let mut bytes = vec![0u8; legacy.buffer_len()];
        legacy.emit(&mut bytes);
        let header = GenlHeader { cmd: 0, version: 3 };
        let parsed = AmneziaWireguardMessage::parse_with_param(&bytes, header).unwrap();
        match &parsed.0.attributes[0] {
            WireguardAttribute::Peers(peers) => {
                assert!(peers[0]
                    .0
                    .contains(&WireguardPeerAttribute::PersistentKeepalive(42)));
            }
            other => panic!("unexpected attribute: {other:?}"),
        }
    }

    #[test]
    fn netlink_errno_classification_preserves_semantics() {
        let classify = |errno: nix::errno::Errno| {
            classify_netlink_io(io::Error::from_raw_os_error(errno as i32))
        };
        assert_eq!(
            classify(nix::errno::Errno::ENODEV),
            WireGuardValidationError::InterfaceUnavailable
        );
        assert_eq!(
            classify(nix::errno::Errno::ENOENT),
            WireGuardValidationError::InterfaceUnavailable
        );
        assert_eq!(
            classify(nix::errno::Errno::EPERM),
            WireGuardValidationError::PermissionDenied
        );
        assert_eq!(
            classify(nix::errno::Errno::EACCES),
            WireGuardValidationError::PermissionDenied
        );
        assert_eq!(
            classify(nix::errno::Errno::EOPNOTSUPP),
            WireGuardValidationError::UnsupportedBackend
        );
        assert_eq!(
            classify(nix::errno::Errno::EINVAL),
            WireGuardValidationError::KernelRejected
        );
        assert_eq!(
            classify_netlink_io(io::Error::from_raw_os_error(9999)),
            WireGuardValidationError::KernelRejected
        );
        assert_eq!(
            classify_netlink_io(io::Error::new(io::ErrorKind::PermissionDenied, "synthetic")),
            WireGuardValidationError::PermissionDenied
        );
    }
}
