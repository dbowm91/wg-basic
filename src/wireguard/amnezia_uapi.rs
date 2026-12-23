//! Typed Linux AmneziaWG kernel UAPI client (`/run/amneziawg/<iface>.sock`).
//!
//! Obfuscation parameters are not carried by the stock Generic Netlink WireGuard
//! API; the amneziawg kernel module exposes them through the same UAPI text
//! protocol as amneziawg-tools, without invoking `awg`.

use crate::domain::AmneziaInterfaceProfile;
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    time::Duration,
};

pub const UAPI_DIR: &str = "/run/amneziawg";
const MAX_REQUEST_BYTES: usize = 4096;
const MAX_RESPONSE_BYTES: usize = 8192;
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AmneziaUapiError {
    #[error("amnezia UAPI socket is unavailable")]
    Unavailable,
    #[error("amnezia UAPI request was rejected")]
    Rejected,
    #[error("amnezia UAPI response was invalid")]
    InvalidResponse,
}

pub fn uapi_socket_path(interface: &str) -> PathBuf {
    PathBuf::from(UAPI_DIR).join(format!("{interface}.sock"))
}

/// Applies one bounded interface profile through the kernel UAPI.
pub fn apply_interface_profile(
    interface: &str,
    profile: &AmneziaInterfaceProfile,
) -> Result<(), AmneziaUapiError> {
    profile.validate().map_err(|_| AmneziaUapiError::Rejected)?;
    let mut body = String::from("set=1\n");
    body.push_str(&format!("jc={}\n", profile.junk_packet_count));
    body.push_str(&format!("jmin={}\n", profile.junk_packet_min_size));
    body.push_str(&format!("jmax={}\n", profile.junk_packet_max_size));
    body.push_str(&format!("s1={}\n", profile.init_packet_junk_size));
    body.push_str(&format!("s2={}\n", profile.response_packet_junk_size));
    body.push_str(&format!("s3={}\n", profile.cookie_reply_packet_junk_size));
    body.push_str(&format!("s4={}\n", profile.transport_packet_junk_size));
    body.push_str(&format!("h1={}\n", profile.init_header));
    body.push_str(&format!("h2={}\n", profile.response_header));
    body.push_str(&format!("h3={}\n", profile.cookie_header));
    body.push_str(&format!("h4={}\n", profile.transport_header));
    body.push('\n');
    if body.len() > MAX_REQUEST_BYTES {
        return Err(AmneziaUapiError::Rejected);
    }
    let response = exchange(interface, &body)?;
    if response.lines().any(|line| line.trim() == "errno=0") {
        Ok(())
    } else {
        Err(AmneziaUapiError::Rejected)
    }
}

fn exchange(interface: &str, request: &str) -> Result<String, AmneziaUapiError> {
    if interface.contains('/') {
        return Err(AmneziaUapiError::Rejected);
    }
    let path = uapi_socket_path(interface);
    let mut stream = UnixStream::connect(&path).map_err(|_| AmneziaUapiError::Unavailable)?;
    stream
        .set_read_timeout(Some(TIMEOUT))
        .and_then(|_| stream.set_write_timeout(Some(TIMEOUT)))
        .map_err(|_| AmneziaUapiError::Unavailable)?;
    stream
        .write_all(request.as_bytes())
        .map_err(|_| AmneziaUapiError::Unavailable)?;
    let mut response = String::new();
    let mut buffer = [0u8; 512];
    loop {
        let read = stream
            .read(&mut buffer)
            .map_err(|_| AmneziaUapiError::Unavailable)?;
        if read == 0 {
            break;
        }
        if response.len() + read > MAX_RESPONSE_BYTES {
            return Err(AmneziaUapiError::InvalidResponse);
        }
        response.push_str(
            std::str::from_utf8(&buffer[..read]).map_err(|_| AmneziaUapiError::InvalidResponse)?,
        );
    }
    Ok(response)
}
