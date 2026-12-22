//! Typed desired/observed reconciliation for one explicitly managed interface.
//!
//! Ownership is split into units:
//!
//! - [`model`] holds the serialized desired/observed vocabulary (portable; the
//!   Linux-only `ifindex`/`interface_alias` observation metadata is separate
//!   from the portable [`OwnerTag`] ownership proof);
//! - [`planner`] turns desired versus observed into a deterministic mutation plan
//!   (portable, pure);
//! - [`apply`] serializes and applies that plan, then re-observes and verifies
//!   (portable; both platforms execute the same sequence);
//! - [`service`] owns the Linux backend that observes and mutates the host;
//! - [`linux`] is the isolated RTNETLINK backend (Linux only).
//!
//! The OS-assigned locator (`ifindex`, kernel device name, and on Darwin the
//! ephemeral `utunN` name) is observation metadata only. Ownership is proven by
//! the [`OwnerTag`] derived from the logical [`InterfaceId`], never by a name
//! or index alone.

mod apply;
#[cfg(target_os = "macos")]
mod backend_darwin;
#[cfg(target_os = "windows")]
mod backend_windows;
/// Darwin address/route observation and pure planning.
#[cfg(target_os = "macos")]
pub mod darwin;
#[cfg(target_os = "linux")]
mod linux;
mod model;
mod planner;
mod psk_cache;

/// Typical WireGuard tunnel MTU used when product projection does not specify one.
pub const DEFAULT_WIREGUARD_LINK_MTU: u16 = 1420;
#[cfg(target_os = "linux")]
mod service;
#[cfg(target_os = "macos")]
mod service_darwin;
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod service_other;
#[cfg(target_os = "windows")]
mod service_windows;

#[cfg(target_os = "linux")]
pub use linux::LinuxNetworkBackend;
pub use model::{
    ApplyReceipt, ApplyStatus, DesiredAddress, DesiredManagedInterface, DesiredManagedPeer,
    DesiredWireGuardConfiguration, LinkLifecycle, ManagedRoute, MutationKind, ObservedLinkKind,
    ObservedManagedInterface, ObservedRoute, OwnershipDeclaration, PlannedAction, ReconcileError,
    ReconcilePlanSummary, ResourcePresence, SafeFailureCategory,
};
pub use planner::plan_managed_interface;
#[cfg(target_os = "linux")]
pub use service::ReconciliationService;
#[cfg(target_os = "macos")]
pub use service_darwin::ReconciliationService;
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub use service_other::ReconciliationService;
#[cfg(target_os = "windows")]
pub use service_windows::ReconciliationService;

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) use apply::ReconcileBackend;
pub(crate) use planner::Mutation;
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) use service_other::ReconcileBackend;
