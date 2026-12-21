//! Darwin (macOS) platform facts for the headless server target.
//!
//! Owner: headless Darwin WireGuard *server*, not a macOS client app.
//! Linux remains the canonical qualified deployment.
//!
//! Support floor: macOS 13.0 (Ventura) or newer, on `aarch64-apple-darwin`
//! (Apple Silicon). The floor is chosen because `utun`/`wireguard-go`, launchd
//! system daemons, and the PF anchor model are all available and supportable
//! there; older releases are not qualified and must fail closed rather than
//! degrade silently.
//!
//! Apple silicon is the only Darwin target for this line (ADR-009). An Intel
//! Mac is not a supported target: the product refuses it at install time
//! rather than running a build that was never qualified there. Rosetta
//! translation never counts as native support.

/// Minimum supported macOS release for the headless server target.
pub const MIN_MACOS_VERSION: &str = "13.0";
/// Minimum supported Darwin major version number.
pub const MIN_MACOS_MAJOR: u32 = 13;
/// The native server target triple. Apple silicon is the only Darwin target
/// (ADR-009): the managed server's supported target set is closed, and an
/// Intel Mac is refused at install time instead of running an unqualified
/// build.
pub const SUPPORTED_TARGETS: &[&str] = &["aarch64-apple-darwin"];
/// SDK used to establish the support floor (macOS 26 SDK, native arm64 host).
pub const QUALIFICATION_SDK_VERSION: &str = "26.5";
/// Host that produced the native qualification evidence.
pub const QUALIFICATION_HOST: &str = "macos-26.6.2-arm64";

/// True on a macOS build.
pub fn is_darwin() -> bool {
    cfg!(target_os = "macos")
}
