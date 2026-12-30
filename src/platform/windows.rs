//! Windows Server platform facts for the headless server (ADR-011).
//!
//! The qualified target is Windows Server, amd64, build family 10.0.26100.
//! These types are pure: they decide ownership and refusal. They do not call
//! Win32. The privileged crate applies a decision only after this module has
//! already refused an uncertain one.

use crate::domain::{InstallationId, InterfaceId};
use sha2::{Digest, Sha256};

/// Pipe the privileged service listens on.
///
/// Win32 pipe names cannot contain a backslash (`CreateNamedPipe`). The
/// hierarchical name is therefore this single pipe, still under the `wg-basic`
/// prefix and not WireGuard's own pipe.
pub const DEFAULT_PIPE: &str = r"\\.\pipe\wg-basic-netd";

pub const PIPE_PREFIX: &str = r"\\.\pipe\wg-basic-";

/// Installation root owned by this product.
pub const INSTALL_ROOT: &str = r"C:\ProgramData\wg-basic";

/// Installation receipt recording the product-owned layout.
pub const RECEIPT_PATH: &str = r"C:\ProgramData\wg-basic\install.json";

/// Durable ownership marker written before the installer creates the serve
/// account and removed only after the receipt records that ownership. It lets
/// a rerun after an interrupted install recognize the account it created.
pub const ACCOUNT_OWNERSHIP_MARKER_PATH: &str = r"C:\ProgramData\wg-basic\serve-account-owned";

/// Schema version of the installation receipt.
pub const INSTALL_RECEIPT_SCHEMA: u32 = 1;

/// Maximum accepted size of an installation receipt.
pub const MAX_INSTALL_RECEIPT_BYTES: usize = 16 * 1024;

/// State directory created by the installer. Tests pass an explicit path.
pub const STATE_DIR: &str = r"C:\ProgramData\wg-basic\state";

/// Default state database. Linux keeps its own constant.
pub const DEFAULT_STATE_PATH: &str = r"C:\ProgramData\wg-basic\state\state.db";

/// Binaries, `wireguard.dll`, and the prebuilt-binary license.
pub const BIN_DIR: &str = r"C:\ProgramData\wg-basic\bin";

/// Runtime receipts. Desired state does not live here.
pub const RUNTIME_DIR: &str = r"C:\ProgramData\wg-basic\netd";

pub const BINARY_NAME: &str = "wg-basic.exe";
pub const DLL_NAME: &str = "wireguard.dll";
pub const LICENSE_NAME: &str = "LICENSE.txt";

pub const SERVE_SERVICE: &str = "wg-basic";

pub const NETD_SERVICE: &str = "wg-basic-netd";

/// Local account `serve` runs as. It is not a member of Administrators.
pub const SERVE_ACCOUNT: &str = "wg-basic";

/// Pinned `wireguard-nt` archive. A mismatch is a stop.
pub const WIREGUARD_NT_URL: &str =
    "https://download.wireguard.com/wireguard-nt/wireguard-nt-1.1.zip";

/// SHA-256 of the pinned zip, the same digest WireGuard for Windows pins.
pub const WIREGUARD_NT_ARCHIVE_SHA256: &str =
    "dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace";

/// SHA-256 of `wireguard-nt/bin/amd64/wireguard.dll` inside that zip.
pub const WIREGUARD_NT_DLL_SHA256: &str =
    "b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3";

/// Build family of Windows Server 2025. Windows 11 shares it and is refused
/// by installation type, not by this number alone.
pub const SERVER_2025_BUILD: u32 = 26100;

/// The only support sentence this line is allowed to make, and only after the
/// `windows-2025` job has shown translated traffic.
pub const SUPPORT_SENTENCE: &str = "\
wg-basic runs as a headless WireGuard server with an IPv4 NAT gateway on \
Windows Server 2025 x64. That behavior is qualified on the GitHub-hosted \
windows-2025 runner. Reboot survival, inbound reachability from the public \
internet, IPv6 egress, and every other Windows edition are not part of this claim.";

/// Why a Windows SKU is not this product's target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SkuRefusal {
    /// Installation type was Client, or anything other than Server.
    NotServer,
    /// Not amd64.
    Architecture,
    /// Build family was not 10.0.26100.
    BuildFamily,
}

impl SkuRefusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotServer => "installation type is not Server",
            Self::Architecture => "architecture is not amd64",
            Self::BuildFamily => "build family is not 10.0.26100",
        }
    }
}

/// Accepts only Windows Server, amd64, build 26100.
pub fn sku_allowed(installation_type: &str, arch: &str, build: u32) -> Result<(), SkuRefusal> {
    if !arch.eq_ignore_ascii_case("amd64") && arch != "x86_64" {
        return Err(SkuRefusal::Architecture);
    }
    if !installation_type.eq_ignore_ascii_case("Server") {
        return Err(SkuRefusal::NotServer);
    }
    if build != SERVER_2025_BUILD {
        return Err(SkuRefusal::BuildFamily);
    }
    Ok(())
}

/// A pipe path this product is willing to bind.
///
/// The value must be `\\.\pipe\wg-basic-` plus one segment of letters, digits,
/// and hyphens. Anything else, including a foreign pipe prefix, is refused.
pub fn pipe_name_allowed(name: &str) -> bool {
    let Some(segment) = name.strip_prefix(PIPE_PREFIX) else {
        return false;
    };
    !segment.is_empty()
        && !segment.contains('\\')
        && !segment.contains('/')
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Whether the peer SID is the serve account. Administrators are not a bypass.
pub fn peer_is_serve(serve_sid: &str, peer_sid: &str) -> bool {
    !serve_sid.is_empty() && serve_sid == peer_sid
}

/// True when `path` is the pinned amd64 DLL and the sidecar digest matches.
pub fn dll_matches_pin(path: &std::path::Path) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    if sha256_hex(&bytes) != WIREGUARD_NT_DLL_SHA256 {
        return false;
    }
    let Ok(sidecar) = std::fs::read_to_string(path.with_extension("dll.sha256")) else {
        return false;
    };
    sidecar.trim().eq_ignore_ascii_case(WIREGUARD_NT_DLL_SHA256)
}

/// Adapter GUID requested from `wireguard-nt`.
///
/// Derived from the installation and the interface id so a recreate keeps the
/// same NLA profile. It is not written to SQLite.
pub fn adapter_guid(installation: InstallationId, interface: InterfaceId) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"wg-basic wireguard-nt adapter guid v1\0");
    hasher.update(installation.to_string().as_bytes());
    hasher.update(b"\0");
    hasher.update(interface.to_string().as_bytes());
    let digest = hasher.finalize();
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&digest[..16]);
    guid[6] = (guid[6] & 0x0f) | 0x50;
    guid[8] = (guid[8] & 0x3f) | 0x80;
    guid
}

/// Name of the one NetNAT this installation owns. The caller does not choose it.
///
/// WinNAT stores that name in an 80-byte key. `wg-basic-` plus 30 hex digits
/// of the installation id fits, including the terminating NUL.
pub fn owned_nat_name(installation: InstallationId) -> String {
    let compact = installation.to_string().replace('-', "");
    format!("wg-basic-{}", &compact[..30])
}

/// One NetNAT row observed on the host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedNat {
    pub name: String,
    pub internal_prefix: String,
}

/// What gateway apply is allowed to do to WinNAT.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NatDecision {
    /// No NAT exists. Create the owned one.
    Create { name: String, prefix: String },
    /// The only NAT is the one this installation recorded, with the same prefix.
    Adopt { name: String },
    /// The only NAT is the one this installation owns, with a stale prefix.
    /// Replacing it is a delete followed by a create of the same name.
    Replace {
        name: String,
        previous_prefix: String,
        prefix: String,
    },
    /// A NAT this installation does not own is present. Create nothing.
    Refuse { reason: &'static str },
}

/// Decides the single-NetNAT rule. Never deletes a foreign object.
pub fn decide_nat(existing: &[ObservedNat], owned_name: &str, tunnel_prefix: &str) -> NatDecision {
    match existing {
        [] => NatDecision::Create {
            name: owned_name.to_owned(),
            prefix: tunnel_prefix.to_owned(),
        },
        [only] if only.name != owned_name => NatDecision::Refuse {
            reason: "a NetNAT this installation does not own is already present",
        },
        [only] if only.internal_prefix == tunnel_prefix => NatDecision::Adopt {
            name: owned_name.to_owned(),
        },
        [only] => NatDecision::Replace {
            name: owned_name.to_owned(),
            previous_prefix: only.internal_prefix.clone(),
            prefix: tunnel_prefix.to_owned(),
        },
        _ => NatDecision::Refuse {
            reason: "a NetNAT this installation does not own is already present",
        },
    }
}

/// Recorded IPv4 forwarding ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForwardingRecord {
    /// Value observed before this installation changed anything.
    pub previous_enabled: bool,
    /// This installation is what turned the toggle on.
    pub changed_by_us: bool,
}

/// Gateway apply enables forwarding and records whether it had to.
pub fn forwarding_on_apply(previous_enabled: bool) -> ForwardingRecord {
    ForwardingRecord {
        previous_enabled,
        changed_by_us: !previous_enabled,
    }
}

/// Teardown restores the previous value only when this installation changed it
/// and the live value is still the one it set.
pub fn forwarding_restore(record: ForwardingRecord, live_enabled: bool) -> Option<bool> {
    if record.changed_by_us && live_enabled {
        Some(record.previous_enabled)
    } else {
        None
    }
}

/// One apply's forwarding decision: what to record and what to write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForwardingPlan {
    pub record: ForwardingRecord,
    pub set_to: Option<bool>,
}

/// Decides whether gateway apply writes the IPv4 forwarding toggle.
///
/// A required toggle that is already on is left alone and never claimed. A
/// toggle that is no longer required is restored only when this installation
/// turned it on and the live value is still the one it set; otherwise the live
/// value becomes the new baseline.
pub fn plan_forwarding(
    record: Option<ForwardingRecord>,
    live_enabled: bool,
    required: bool,
) -> ForwardingPlan {
    if required {
        let record = match record {
            Some(record) => ForwardingRecord {
                previous_enabled: record.previous_enabled,
                changed_by_us: record.changed_by_us || !live_enabled,
            },
            None => forwarding_on_apply(live_enabled),
        };
        ForwardingPlan {
            record,
            set_to: (!live_enabled).then_some(true),
        }
    } else {
        let owned = record.filter(|record| record.changed_by_us);
        let restore = owned
            .and_then(|record| forwarding_restore(record, live_enabled))
            .filter(|value| *value != live_enabled);
        let previous_enabled = if live_enabled {
            owned
                .map(|record| record.previous_enabled)
                .unwrap_or(live_enabled)
        } else {
            live_enabled
        };
        ForwardingPlan {
            record: ForwardingRecord {
                previous_enabled,
                changed_by_us: false,
            },
            set_to: restore,
        }
    }
}

/// What gateway apply does to the IPv4 forwarding toggle.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ForwardingAction {
    #[default]
    None,
    Enable,
    Restore,
}

/// Classifies a forwarding write from the live value and the planned value.
pub fn forwarding_action(live_enabled: bool, set_to: Option<bool>) -> ForwardingAction {
    match set_to {
        Some(true) if !live_enabled => ForwardingAction::Enable,
        Some(value) if value != live_enabled => ForwardingAction::Restore,
        _ => ForwardingAction::None,
    }
}

/// Whether a NetNAT with this name is present on the host.
pub fn nat_present(existing: &[ObservedNat], name: &str) -> bool {
    existing.iter().any(|nat| nat.name == name)
}

/// The observed facts gateway planning decides from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayChangeInput {
    pub masquerade: bool,
    pub prefix: Option<String>,
    pub owned_nat: String,
    pub recorded_nat: Option<String>,
    pub existing_nats: Vec<ObservedNat>,
    pub desired_filter: Option<String>,
    pub desired_port: Option<u16>,
    pub desired_filter_installed: bool,
    pub recorded_filter: Option<String>,
    pub recorded_filter_port: Option<u16>,
    /// Any rule with the recorded name exists, even if disabled or drifted.
    /// Removal is by name, so presence rather than exact convergence decides it.
    pub recorded_filter_present: bool,
    pub forwarding: ForwardingAction,
    pub receipt_matches: bool,
}

/// The host changes a gateway apply still has to make.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GatewayChangeSet {
    pub forwarding: ForwardingAction,
    pub replace_nat: bool,
    pub remove_nat: Vec<String>,
    pub install_filter: bool,
    pub remove_filters: Vec<String>,
    pub write_receipt: bool,
}

impl GatewayChangeSet {
    /// Whether the gateway is already converged.
    pub fn is_empty(&self) -> bool {
        self.forwarding == ForwardingAction::None
            && !self.replace_nat
            && self.remove_nat.is_empty()
            && !self.install_filter
            && self.remove_filters.is_empty()
            && !self.write_receipt
    }
}

/// Plans the host changes a gateway apply still has to make.
///
/// A foreign NetNAT is a refusal, never a deletion. A missing listen filter
/// observation conservatively requires installing the filter and rewriting the
/// receipt, because convergence cannot be proven without the desired port.
pub fn plan_gateway_changes(input: &GatewayChangeInput) -> Result<GatewayChangeSet, &'static str> {
    let mut changes = GatewayChangeSet {
        forwarding: input.forwarding,
        ..GatewayChangeSet::default()
    };
    if input.masquerade {
        let prefix = input.prefix.as_deref().unwrap_or("");
        match decide_nat(&input.existing_nats, &input.owned_nat, prefix) {
            NatDecision::Create { .. } | NatDecision::Replace { .. } => {
                changes.replace_nat = true;
            }
            NatDecision::Adopt { .. } => {}
            NatDecision::Refuse { reason } => return Err(reason),
        }
    } else {
        let mut candidates = vec![input.owned_nat.clone()];
        if let Some(recorded) = &input.recorded_nat {
            if !candidates.contains(recorded) {
                candidates.push(recorded.clone());
            }
        }
        for candidate in candidates {
            if nat_present(&input.existing_nats, &candidate) {
                changes.remove_nat.push(candidate);
            }
        }
    }
    match (&input.desired_filter, input.desired_port) {
        (Some(desired), Some(_port)) => {
            match (&input.recorded_filter, input.recorded_filter_present) {
                (Some(recorded), present) if recorded != desired => {
                    changes.install_filter = !input.desired_filter_installed;
                    if present {
                        changes.remove_filters.push(recorded.clone());
                    }
                }
                _ => {
                    changes.install_filter = !input.desired_filter_installed;
                }
            }
        }
        _ => {
            changes.install_filter = true;
            changes.write_receipt = true;
        }
    }
    if !input.receipt_matches {
        changes.write_receipt = true;
    }
    Ok(changes)
}

/// The observed facts gateway teardown decides from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayTeardownInput {
    pub has_receipt: bool,
    pub recorded_filter: Option<String>,
    pub recorded_filter_present: bool,
    pub recorded_nat: Option<String>,
    pub recorded_nat_present: bool,
    pub restore_forwarding: Option<bool>,
}

/// The host changes gateway teardown still has to make.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GatewayTeardownPlan {
    pub remove_filter: bool,
    pub remove_nat: bool,
    pub restore_forwarding: Option<bool>,
    pub remove_receipt: bool,
}

impl GatewayTeardownPlan {
    /// Whether teardown has nothing to change.
    pub fn is_empty(&self) -> bool {
        !self.remove_filter
            && !self.remove_nat
            && self.restore_forwarding.is_none()
            && !self.remove_receipt
    }
}

/// Plans teardown from the durable receipt and what is actually present.
///
/// Only observed objects are removed. The receipt itself is still removed when
/// it is the only thing left, so teardown is not a permanent no-op after the
/// host objects disappeared. Without a receipt there is nothing to undo.
pub fn plan_gateway_teardown(input: &GatewayTeardownInput) -> GatewayTeardownPlan {
    if !input.has_receipt {
        return GatewayTeardownPlan::default();
    }
    GatewayTeardownPlan {
        remove_filter: input.recorded_filter.is_some() && input.recorded_filter_present,
        remove_nat: input.recorded_nat.is_some() && input.recorded_nat_present,
        restore_forwarding: input.restore_forwarding,
        remove_receipt: true,
    }
}

/// Default route selection for the NAT egress. The tunnel adapter is never egress.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DefaultRoute {
    pub interface_luid: u64,
    pub is_tunnel: bool,
}

pub fn select_egress(routes: &[DefaultRoute]) -> Result<u64, &'static str> {
    let candidates: Vec<u64> = routes
        .iter()
        .filter(|route| !route.is_tunnel)
        .map(|route| route.interface_luid)
        .collect();
    match candidates.as_slice() {
        [only] => Ok(*only),
        [] => Err("no IPv4 default route"),
        _ => Err("more than one IPv4 default route"),
    }
}

/// The product-owned installation receipt.
///
/// Only files named here are removed by uninstall; a path that exists without
/// this record is foreign and preserved.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallReceipt {
    pub schema: u32,
    pub product: String,
    pub version: String,
    pub binary_sha256: String,
    pub dll_sha256: String,
    pub license_sha256: Option<String>,
    /// Whether the installer created the local serve account.
    ///
    /// Receipts written before account ownership was recorded lack this
    /// field; such an installation does not claim to own the account and
    /// uninstall leaves it in place.
    #[serde(default)]
    pub serve_account_created: bool,
}

impl InstallReceipt {
    /// Checks the fixed schema, product, stable version, and lowercase digests.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema != INSTALL_RECEIPT_SCHEMA {
            return Err("install receipt schema is not supported");
        }
        if self.product != crate::release::PRODUCT_ID {
            return Err("install receipt product is not wg-basic");
        }
        crate::release::parse_stable_version(&self.version)?;
        if !valid_sha256(&self.binary_sha256) {
            return Err("install receipt binary digest is malformed");
        }
        if !valid_sha256(&self.dll_sha256) {
            return Err("install receipt dll digest is malformed");
        }
        if self
            .license_sha256
            .as_deref()
            .is_some_and(|digest| !valid_sha256(digest))
        {
            return Err("install receipt license digest is malformed");
        }
        Ok(())
    }

    /// The recorded digest for one owned layout file name.
    pub fn file_sha256(&self, name: &str) -> Option<&str> {
        match name {
            BINARY_NAME => Some(&self.binary_sha256),
            DLL_NAME => Some(&self.dll_sha256),
            LICENSE_NAME => self.license_sha256.as_deref(),
            _ => None,
        }
    }
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Lowercase hexadecimal SHA-256 digest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Parses and validates a bounded installation receipt.
pub fn parse_install_receipt(bytes: &[u8]) -> Result<InstallReceipt, &'static str> {
    if bytes.len() > MAX_INSTALL_RECEIPT_BYTES {
        return Err("install receipt is too large");
    }
    let receipt: InstallReceipt =
        serde_json::from_slice(bytes).map_err(|_| "install receipt is malformed")?;
    receipt.validate()?;
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> (InstallationId, InterfaceId) {
        (
            "00000000-0000-4000-8000-0000000000a1".parse().unwrap(),
            "00000000-0000-4000-8000-0000000000b2".parse().unwrap(),
        )
    }

    #[test]
    fn only_server_2025_amd64_is_accepted() {
        assert_eq!(sku_allowed("Server", "amd64", 26100), Ok(()));
        assert_eq!(sku_allowed("Server", "x86_64", 26100), Ok(()));
        assert_eq!(
            sku_allowed("Client", "amd64", 26100),
            Err(SkuRefusal::NotServer)
        );
        assert_eq!(
            sku_allowed("Server", "arm64", 26100),
            Err(SkuRefusal::Architecture)
        );
        assert_eq!(
            sku_allowed("Server", "amd64", 20348),
            Err(SkuRefusal::BuildFamily)
        );
    }

    #[test]
    fn pipe_names_stay_inside_the_product_prefix() {
        assert!(pipe_name_allowed(DEFAULT_PIPE));
        assert!(pipe_name_allowed(r"\\.\pipe\wg-basic-test"));
        assert!(!pipe_name_allowed(r"\\.\pipe\wg-basic\netd"));
        assert!(!pipe_name_allowed(r"\\.\pipe\Other\netd"));
        assert!(!pipe_name_allowed(r"\\.\pipe\wg-basic-a\b"));
        assert!(!pipe_name_allowed(r"C:\pipe\wg-basic-netd"));
    }

    #[test]
    fn administrators_are_not_an_implicit_allow() {
        let serve = "S-1-5-21-1-2-3-1000";
        let other_admin = "S-1-5-21-1-2-3-500";
        assert!(peer_is_serve(serve, serve));
        assert!(!peer_is_serve(serve, other_admin));
        assert!(!peer_is_serve(serve, "S-1-5-32-544"));
        assert!(!peer_is_serve("", serve));
    }

    #[test]
    fn adapter_guid_is_stable_and_rfc_shaped() {
        let (installation, interface) = ids();
        let first = adapter_guid(installation, interface);
        let second = adapter_guid(installation, interface);
        assert_eq!(first, second);
        assert_eq!(first[6] >> 4, 5);
        assert_eq!(first[8] & 0xc0, 0x80);
        let other = adapter_guid(InstallationId::new(), interface);
        assert_ne!(first, other);
    }

    #[test]
    fn owned_nat_name_fits_the_winnat_key() {
        let id: InstallationId = "00000000-0000-4000-8000-0000000000c4".parse().unwrap();
        let name = owned_nat_name(id);
        assert_eq!(name, "wg-basic-000000000000400080000000000000");
        assert!(name.len() <= 39, "{}", name.len());
        let other: InstallationId = "ffffffff-ffff-4fff-bfff-ffffffffffff".parse().unwrap();
        assert_ne!(name, owned_nat_name(other));
    }

    #[test]
    fn foreign_nat_is_a_refusal_and_never_a_second_create() {
        let owned = "wg-basic-1";
        assert!(matches!(
            decide_nat(&[], owned, "10.8.0.0/24"),
            NatDecision::Create { .. }
        ));
        assert!(matches!(
            decide_nat(
                &[ObservedNat {
                    name: owned.into(),
                    internal_prefix: "10.8.0.0/24".into(),
                }],
                owned,
                "10.8.0.0/24"
            ),
            NatDecision::Adopt { .. }
        ));
        let foreign = decide_nat(
            &[ObservedNat {
                name: "Wsl".into(),
                internal_prefix: "172.20.0.0/20".into(),
            }],
            owned,
            "10.8.0.0/24",
        );
        assert!(matches!(foreign, NatDecision::Refuse { .. }));
        let both = decide_nat(
            &[
                ObservedNat {
                    name: owned.into(),
                    internal_prefix: "10.8.0.0/24".into(),
                },
                ObservedNat {
                    name: "Other".into(),
                    internal_prefix: "172.20.0.0/20".into(),
                },
            ],
            owned,
            "10.8.0.0/24",
        );
        assert!(matches!(both, NatDecision::Refuse { .. }));
    }

    #[test]
    fn forwarding_restore_only_undoes_our_own_change() {
        let already = forwarding_on_apply(true);
        assert!(!already.changed_by_us);
        assert_eq!(forwarding_restore(already, true), None);
        let turned_on = forwarding_on_apply(false);
        assert!(turned_on.changed_by_us);
        assert_eq!(forwarding_restore(turned_on, true), Some(false));
        assert_eq!(forwarding_restore(turned_on, false), None);
    }

    #[test]
    fn a_stale_owned_nat_is_replaced_rather_than_refused() {
        let owned = "wg-basic-1";
        assert_eq!(
            decide_nat(
                &[ObservedNat {
                    name: owned.into(),
                    internal_prefix: "10.9.0.0/24".into(),
                }],
                owned,
                "10.8.0.0/24",
            ),
            NatDecision::Replace {
                name: owned.into(),
                previous_prefix: "10.9.0.0/24".into(),
                prefix: "10.8.0.0/24".into(),
            }
        );
    }

    #[test]
    fn forwarding_plan_keeps_ownership_and_never_writes_a_no_op() {
        let turned_on = plan_forwarding(None, false, true);
        assert_eq!(
            turned_on.record,
            ForwardingRecord {
                previous_enabled: false,
                changed_by_us: true,
            }
        );
        assert_eq!(turned_on.set_to, Some(true));

        let already_on = plan_forwarding(None, true, true);
        assert_eq!(
            already_on.record,
            ForwardingRecord {
                previous_enabled: true,
                changed_by_us: false,
            }
        );
        assert_eq!(already_on.set_to, None);

        let owned = ForwardingRecord {
            previous_enabled: false,
            changed_by_us: true,
        };
        let repeated = plan_forwarding(Some(owned), true, true);
        assert_eq!(repeated.record, owned);
        assert_eq!(repeated.set_to, None);
        let retoggled = plan_forwarding(Some(owned), false, true);
        assert_eq!(retoggled.record, owned);
        assert_eq!(retoggled.set_to, Some(true));

        let restored = plan_forwarding(Some(owned), true, false);
        assert_eq!(
            restored.record,
            ForwardingRecord {
                previous_enabled: false,
                changed_by_us: false,
            }
        );
        assert_eq!(restored.set_to, Some(false));
        let drifted = plan_forwarding(Some(owned), false, false);
        assert_eq!(
            drifted.record,
            ForwardingRecord {
                previous_enabled: false,
                changed_by_us: false,
            }
        );
        assert_eq!(drifted.set_to, None);

        let fresh = plan_forwarding(None, true, false);
        assert_eq!(
            fresh.record,
            ForwardingRecord {
                previous_enabled: true,
                changed_by_us: false,
            }
        );
        assert_eq!(fresh.set_to, None);
        let unowned = ForwardingRecord {
            previous_enabled: false,
            changed_by_us: false,
        };
        let kept = plan_forwarding(Some(unowned), true, false);
        assert_eq!(
            kept.record,
            ForwardingRecord {
                previous_enabled: true,
                changed_by_us: false,
            }
        );
        assert_eq!(kept.set_to, None);
    }

    #[test]
    fn egress_refuses_zero_or_several_default_routes_and_skips_the_tunnel() {
        assert!(select_egress(&[]).is_err());
        assert_eq!(
            select_egress(&[
                DefaultRoute {
                    interface_luid: 1,
                    is_tunnel: true,
                },
                DefaultRoute {
                    interface_luid: 2,
                    is_tunnel: false,
                },
            ]),
            Ok(2)
        );
        assert!(select_egress(&[
            DefaultRoute {
                interface_luid: 2,
                is_tunnel: false,
            },
            DefaultRoute {
                interface_luid: 3,
                is_tunnel: false,
            },
        ])
        .is_err());
    }

    #[test]
    fn support_sentence_names_the_sku_and_does_not_generalize() {
        assert!(SUPPORT_SENTENCE.contains("Windows Server 2025 x64"));
        assert!(SUPPORT_SENTENCE.contains("windows-2025"));
        assert!(!SUPPORT_SENTENCE.contains("Windows support"));
        assert!(SUPPORT_SENTENCE.contains("not part of this claim"));
    }

    fn receipt() -> InstallReceipt {
        let digest = sha256_hex(b"wg-basic test");
        InstallReceipt {
            schema: INSTALL_RECEIPT_SCHEMA,
            product: crate::release::PRODUCT_ID.to_owned(),
            version: "0.1.0".to_owned(),
            binary_sha256: digest.clone(),
            dll_sha256: digest.clone(),
            license_sha256: Some(digest),
            serve_account_created: false,
        }
    }

    #[test]
    fn legacy_receipt_without_account_ownership_parses_as_unowned() {
        let digest = sha256_hex(b"wg-basic test");
        let legacy = format!(
            r#"{{"schema":{},"product":"wg-basic","version":"0.1.0","binary_sha256":"{digest}","dll_sha256":"{digest}","license_sha256":null}}"#,
            INSTALL_RECEIPT_SCHEMA
        );
        let parsed = parse_install_receipt(legacy.as_bytes()).expect("legacy receipt");
        assert!(!parsed.serve_account_created);
        let mut owned = parsed;
        owned.serve_account_created = true;
        let encoded = serde_json::to_vec(&owned).unwrap();
        assert!(
            parse_install_receipt(&encoded)
                .unwrap()
                .serve_account_created
        );
    }

    #[test]
    fn sha256_hex_matches_the_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn install_receipt_roundtrips_with_and_without_a_license() {
        let receipt = receipt();
        let encoded = serde_json::to_vec(&receipt).unwrap();
        assert_eq!(parse_install_receipt(&encoded).unwrap(), receipt);
        assert_eq!(
            receipt.file_sha256(BINARY_NAME),
            Some(receipt.binary_sha256.as_str())
        );
        assert_eq!(
            receipt.file_sha256(LICENSE_NAME),
            Some(receipt.license_sha256.as_deref().unwrap())
        );
        let mut without_license = receipt;
        without_license.license_sha256 = None;
        let encoded = serde_json::to_vec(&without_license).unwrap();
        let parsed = parse_install_receipt(&encoded).unwrap();
        assert_eq!(parsed, without_license);
        assert_eq!(parsed.file_sha256(LICENSE_NAME), None);
    }

    #[test]
    fn install_receipt_rejects_wrong_schema_product_version_and_digests() {
        let mut wrong_schema = receipt();
        wrong_schema.schema = INSTALL_RECEIPT_SCHEMA + 1;
        assert!(wrong_schema.validate().is_err());

        let mut wrong_product = receipt();
        wrong_product.product = "other".into();
        assert!(wrong_product.validate().is_err());

        let mut wrong_version = receipt();
        wrong_version.version = "0.1".into();
        assert!(wrong_version.validate().is_err());

        for digest in [
            "abc".to_owned(),
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD".to_owned(),
        ] {
            let mut wrong_binary = receipt();
            wrong_binary.binary_sha256 = digest.clone();
            assert!(wrong_binary.validate().is_err());
            let mut wrong_dll = receipt();
            wrong_dll.dll_sha256 = digest.clone();
            assert!(wrong_dll.validate().is_err());
            let mut wrong_license = receipt();
            wrong_license.license_sha256 = Some(digest);
            assert!(wrong_license.validate().is_err());
        }
    }

    #[test]
    fn install_receipt_rejects_unknown_fields_and_oversized_bytes() {
        let mut value = serde_json::to_value(receipt()).unwrap();
        value["extra"] = serde_json::Value::Bool(true);
        let encoded = serde_json::to_vec(&value).unwrap();
        assert!(parse_install_receipt(&encoded).is_err());
        assert!(parse_install_receipt(&vec![b' '; MAX_INSTALL_RECEIPT_BYTES + 1]).is_err());
    }

    fn owned_nat() -> ObservedNat {
        ObservedNat {
            name: "wg-basic-1".into(),
            internal_prefix: "10.8.0.0/24".into(),
        }
    }

    fn converged_gateway_input() -> GatewayChangeInput {
        GatewayChangeInput {
            masquerade: true,
            prefix: Some("10.8.0.0/24".into()),
            owned_nat: "wg-basic-1".into(),
            recorded_nat: Some("wg-basic-1".into()),
            existing_nats: vec![owned_nat()],
            desired_filter: Some("wg-basic-1-udp-51820".into()),
            desired_port: Some(51820),
            desired_filter_installed: true,
            recorded_filter: Some("wg-basic-1-udp-51820".into()),
            recorded_filter_port: Some(51820),
            recorded_filter_present: true,
            forwarding: ForwardingAction::None,
            receipt_matches: true,
        }
    }

    #[test]
    fn a_converged_gateway_has_no_change_set() {
        let changes = plan_gateway_changes(&converged_gateway_input()).unwrap();
        assert!(changes.is_empty(), "{changes:?}");
        assert_eq!(changes, GatewayChangeSet::default());
    }

    #[test]
    fn a_gateway_plan_reports_missing_nat_filter_receipt_and_forwarding() {
        let input = GatewayChangeInput {
            existing_nats: Vec::new(),
            desired_filter_installed: false,
            recorded_filter: None,
            recorded_filter_port: None,
            recorded_filter_present: false,
            forwarding: ForwardingAction::Enable,
            receipt_matches: false,
            ..converged_gateway_input()
        };
        let changes = plan_gateway_changes(&input).unwrap();
        assert!(changes.replace_nat);
        assert!(changes.remove_nat.is_empty());
        assert!(changes.install_filter);
        assert!(changes.remove_filters.is_empty());
        assert!(changes.write_receipt);
        assert_eq!(changes.forwarding, ForwardingAction::Enable);
        assert!(!changes.is_empty());
    }

    #[test]
    fn a_foreign_nat_is_still_a_refusal_in_the_change_plan() {
        let input = GatewayChangeInput {
            existing_nats: vec![ObservedNat {
                name: "Wsl".into(),
                internal_prefix: "172.20.0.0/20".into(),
            }],
            ..converged_gateway_input()
        };
        assert!(plan_gateway_changes(&input).is_err());
    }

    #[test]
    fn a_forward_only_gateway_removes_its_owned_nat() {
        let input = GatewayChangeInput {
            masquerade: false,
            prefix: None,
            recorded_nat: None,
            ..converged_gateway_input()
        };
        let changes = plan_gateway_changes(&input).unwrap();
        assert!(!changes.replace_nat);
        assert_eq!(changes.remove_nat, vec!["wg-basic-1".to_owned()]);
        assert!(!changes.install_filter);
        assert!(!changes.write_receipt);
    }

    #[test]
    fn a_changed_filter_port_installs_and_removes_the_old_filter() {
        let input = GatewayChangeInput {
            desired_filter: Some("wg-basic-1-udp-51821".into()),
            desired_port: Some(51821),
            desired_filter_installed: false,
            recorded_filter: Some("wg-basic-1-udp-51820".into()),
            recorded_filter_port: Some(51820),
            recorded_filter_present: true,
            receipt_matches: false,
            ..converged_gateway_input()
        };
        let changes = plan_gateway_changes(&input).unwrap();
        assert!(changes.install_filter);
        assert_eq!(
            changes.remove_filters,
            vec!["wg-basic-1-udp-51820".to_owned()]
        );
        assert!(changes.write_receipt);

        let already_installed = GatewayChangeInput {
            desired_filter_installed: true,
            receipt_matches: false,
            ..input
        };
        let changes = plan_gateway_changes(&already_installed).unwrap();
        assert!(!changes.install_filter);
        assert_eq!(
            changes.remove_filters,
            vec!["wg-basic-1-udp-51820".to_owned()]
        );
        assert!(changes.write_receipt);
    }

    #[test]
    fn a_present_drifted_recorded_filter_is_removed_by_name() {
        let drifted = GatewayChangeInput {
            desired_filter: Some("wg-basic-1-udp-51821".into()),
            desired_port: Some(51821),
            desired_filter_installed: true,
            recorded_filter: Some("wg-basic-1-udp-51820".into()),
            recorded_filter_port: Some(51820),
            recorded_filter_present: true,
            receipt_matches: false,
            ..converged_gateway_input()
        };
        let changes = plan_gateway_changes(&drifted).unwrap();
        assert!(!changes.install_filter);
        assert_eq!(
            changes.remove_filters,
            vec!["wg-basic-1-udp-51820".to_owned()],
            "a disabled or drifted rule is still present and must be removed by name"
        );

        let absent = GatewayChangeInput {
            recorded_filter_present: false,
            ..drifted
        };
        let changes = plan_gateway_changes(&absent).unwrap();
        assert!(
            changes.remove_filters.is_empty(),
            "an absent recorded filter must not be deleted by name"
        );
    }

    #[test]
    fn an_unavailable_listen_filter_conservatively_requires_filter_and_receipt() {
        let input = GatewayChangeInput {
            desired_filter: None,
            desired_port: None,
            desired_filter_installed: false,
            ..converged_gateway_input()
        };
        let changes = plan_gateway_changes(&input).unwrap();
        assert!(changes.install_filter);
        assert!(changes.write_receipt);
    }

    #[test]
    fn forwarding_action_distinguishes_enable_restore_and_none() {
        assert_eq!(
            forwarding_action(false, Some(true)),
            ForwardingAction::Enable
        );
        assert_eq!(
            forwarding_action(true, Some(false)),
            ForwardingAction::Restore
        );
        assert_eq!(forwarding_action(true, Some(true)), ForwardingAction::None);
        assert_eq!(forwarding_action(false, None), ForwardingAction::None);
    }

    #[test]
    fn teardown_with_only_a_receipt_still_removes_it() {
        let input = GatewayTeardownInput {
            has_receipt: true,
            recorded_filter: None,
            recorded_filter_present: false,
            recorded_nat: None,
            recorded_nat_present: false,
            restore_forwarding: None,
        };
        let plan = plan_gateway_teardown(&input);
        assert!(plan.remove_receipt);
        assert!(!plan.remove_filter);
        assert!(!plan.remove_nat);
        assert_eq!(plan.restore_forwarding, None);
        assert!(!plan.is_empty());
    }

    #[test]
    fn absent_receipt_yields_no_teardown_changes() {
        let input = GatewayTeardownInput {
            has_receipt: false,
            recorded_filter: Some("wg-basic-1-udp-51820".into()),
            recorded_filter_present: true,
            recorded_nat: Some("wg-basic-1".into()),
            recorded_nat_present: true,
            restore_forwarding: Some(false),
        };
        assert_eq!(
            plan_gateway_teardown(&input),
            GatewayTeardownPlan::default()
        );
        assert!(plan_gateway_teardown(&input).is_empty());
    }

    #[test]
    fn teardown_removes_observed_filter_nat_and_restores_forwarding() {
        let input = GatewayTeardownInput {
            has_receipt: true,
            recorded_filter: Some("wg-basic-1-udp-51820".into()),
            recorded_filter_present: true,
            recorded_nat: Some("wg-basic-1".into()),
            recorded_nat_present: true,
            restore_forwarding: Some(false),
        };
        let plan = plan_gateway_teardown(&input);
        assert!(plan.remove_filter);
        assert!(plan.remove_nat);
        assert_eq!(plan.restore_forwarding, Some(false));
        assert!(plan.remove_receipt);
    }
}
