//! Tunnel dataplane protocol vocabulary (Linux dual-protocol support).

use serde::{Deserialize, Serialize};

/// Which kernel/userspace dataplane owns a managed interface and its clients.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum DataplaneProtocol {
    #[default]
    #[serde(rename = "wireguard")]
    WireGuard,
    #[serde(rename = "amneziawg")]
    AmneziaWireGuard,
}

impl DataplaneProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WireGuard => "wireguard",
            Self::AmneziaWireGuard => "amneziawg",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "wireguard" => Some(Self::WireGuard),
            "amneziawg" => Some(Self::AmneziaWireGuard),
            _ => None,
        }
    }
}

/// Bounded obfuscation parameters for one AmneziaWG server interface (AWG 1.x / 2.x core).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmneziaInterfaceProfile {
    pub junk_packet_count: u16,
    pub junk_packet_min_size: u16,
    pub junk_packet_max_size: u16,
    pub init_packet_junk_size: u16,
    pub response_packet_junk_size: u16,
    pub cookie_reply_packet_junk_size: u16,
    pub transport_packet_junk_size: u16,
    pub init_header: u32,
    pub response_header: u32,
    pub cookie_header: u32,
    pub transport_header: u32,
}

impl AmneziaInterfaceProfile {
    /// Recommended defaults from the AmneziaWG kernel module documentation.
    pub fn recommended() -> Self {
        Self {
            junk_packet_count: 4,
            junk_packet_min_size: 8,
            junk_packet_max_size: 80,
            init_packet_junk_size: 15,
            response_packet_junk_size: 15,
            cookie_reply_packet_junk_size: 15,
            transport_packet_junk_size: 15,
            init_header: 100,
            response_header: 200,
            cookie_header: 300,
            transport_header: 400,
        }
    }

    pub fn validate(&self) -> Result<(), AmneziaProfileError> {
        if !(1..=128).contains(&self.junk_packet_count) {
            return Err(AmneziaProfileError::OutOfRange);
        }
        if self.junk_packet_max_size <= self.junk_packet_min_size
            || self.junk_packet_max_size > 1280
        {
            return Err(AmneziaProfileError::OutOfRange);
        }
        let headers = [
            self.init_header,
            self.response_header,
            self.cookie_header,
            self.transport_header,
        ];
        if headers.iter().any(|value| *value < 5) {
            return Err(AmneziaProfileError::OutOfRange);
        }
        if headers
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != 4
        {
            return Err(AmneziaProfileError::DuplicateHeaders);
        }
        for size in [
            self.init_packet_junk_size,
            self.response_packet_junk_size,
            self.cookie_reply_packet_junk_size,
            self.transport_packet_junk_size,
        ] {
            if size > 1132 {
                return Err(AmneziaProfileError::OutOfRange);
            }
        }
        if self.init_packet_junk_size.saturating_add(56) == self.response_packet_junk_size {
            return Err(AmneziaProfileError::OutOfRange);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AmneziaProfileError {
    #[error("amnezia profile value is out of allowed range")]
    OutOfRange,
    #[error("amnezia H1–H4 headers must be unique")]
    DuplicateHeaders,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recommended_profile_validates() {
        AmneziaInterfaceProfile::recommended().validate().unwrap();
    }
}
