#![forbid(unsafe_code)]
// The portable planning and observation types compile on every target, but
// the non-Linux backends do not consume all of them. Dead code and unused
// imports are allowed on non-Linux targets only, so `clippy -D warnings`
// stays green while Linux keeps strict liveness.
#![cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, unused_imports, clippy::default_constructed_unit_structs)
)]

// The control-plane, product, authentication, state, release-parsing, and
// HTTP layers are portable and compile on every target. Linux-only kernel
// backends (netlink, nft process, UDS peer credentials, procfs capability
// probes) live behind `#[cfg(target_os = "linux")]` inside their owning
// modules; Darwin and Windows have their own backends, and a target with no
// backend compiles typed stubs that fail closed as unsupported rather than
// pretending convergence.
pub mod aggregate;
#[cfg(unix)]
pub mod distribution;
pub mod doctor;
pub mod domain;
pub mod error;
pub mod firewall;
pub mod http;
/// Darwin launchd installation, artifact provenance, and recovery (pure
/// layout/receipt logic, no live system mutation).
#[cfg(unix)]
pub mod launchd;
/// Darwin launchd control and the privileged installer.
///
/// This module executes `launchctl` at an absolute path with a closed verb and
/// target set. Darwin's other bounded subprocesses are the hash-pinned
/// `wireguard-go` helper and the fixed `/sbin/pfctl` firewall boundary.
#[cfg(target_os = "macos")]
pub mod launchd_install;
pub mod management;
pub mod operational;
pub mod platform;
pub mod product;
pub mod protocol;
pub mod reconcile;
pub mod release;
pub mod state;
#[cfg(unix)]
pub mod update;
#[cfg(windows)]
pub mod windows_install;
pub mod wireguard;
