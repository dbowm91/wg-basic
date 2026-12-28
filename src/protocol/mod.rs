//! The bounded, versioned local privileged protocol.
//!
//! Ownership is split across units plus the wire vocabulary:
//!
//! - [`auth`] holds the peer-credential authorization policy;
//! - [`socket`] owns bind, stale-path handling, and shutdown lifecycle;
//! - [`dispatch`] owns operation routing and domain-error projection;
//! - [`client`] is the one-shot request helper.
//!
//! [`framing`] owns the four-byte big-endian length frame and [`wire`] owns the
//! JSON envelope. [`capability`] owns the read-only capability snapshot;
//! Darwin's observation does not report Linux `/proc` values.
//!
//! There is no generic exec, file-write, raw-netlink, or raw-nft operation.
//! Requests are handled one at a time and every connection carries one request.

#[cfg(unix)]
mod auth;
#[cfg(windows)]
mod auth_windows;
mod capability;
#[cfg(unix)]
mod client;
#[cfg(windows)]
mod client_windows;
mod dispatch;
mod framing;
#[cfg(unix)]
mod socket;
#[cfg(windows)]
mod socket_windows;
mod wire;

#[cfg(unix)]
pub use auth::AuthorizationPolicy;
#[cfg(windows)]
pub use auth_windows::AuthorizationPolicy;
pub use capability::{CapabilityState, NetworkCapabilitySnapshot};
#[cfg(unix)]
pub use client::{request, request_within};
#[cfg(windows)]
pub use client_windows::{request, request_within};
pub use framing::{read_frame, write_frame, MAX_FRAME_SIZE};
#[cfg(unix)]
pub use socket::SocketServer;
#[cfg(windows)]
pub use socket_windows::SocketServer;
pub use wire::{
    InstallationNetworkApplyBody, InstallationNetworkPlanBody, ProtocolError, RequestEnvelope,
    RequestOperation, ResponseBody, ResponseEnvelope, PROTOCOL_VERSION,
};
