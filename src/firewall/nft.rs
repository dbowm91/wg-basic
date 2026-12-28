//! The only process, filesystem, and rendering boundary in this subsystem.
//!
//! `nft` is executed directly with internally rendered batch input, bounded by a
//! version floor, input/output caps, and a timeout. No shell is involved and no
//! caller-authored nft source is accepted.

use super::planner::{FirewallObservation, TableObservation};
use super::policy::{
    DesiredNetworkPolicy, FirewallError, FirewallOwner, NatMode, LEGACY_TABLE_OWNER, TABLE_NAME,
};
use crate::domain::InterfaceName;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::OnceLock,
    thread,
    time::{Duration, Instant},
};

static NFT_VERSION_ACCEPTED: OnceLock<()> = OnceLock::new();

/// Maximum bytes of internally rendered nft batch input.
pub(crate) const MAX_NFT_INPUT: usize = 32 * 1024;
/// Maximum bytes read from each nft output stream.
pub(crate) const MAX_NFT_OUTPUT: usize = 256 * 1024;
/// Wall-clock bound for a single nft invocation.
pub(crate) const NFT_TIMEOUT: Duration = Duration::from_secs(5);
/// Minimum supported nft userspace version.
pub(crate) const MIN_NFT_VERSION: (u32, u32, u32) = (0, 9, 0);
/// Absolute paths tried, in order, for the `nft` executable.
///
/// `PATH` is never consulted. Each candidate must be a regular file, executable,
/// and not a symlink; the first that qualifies is used.
pub(crate) const NFT_CANDIDATES: &[&str] = &["/usr/sbin/nft", "/sbin/nft"];

pub(crate) fn observe_firewall(
    owner: &FirewallOwner,
    observe_ipv6_forwarding: bool,
) -> Result<FirewallObservation, FirewallError> {
    let forwarding = fs::read_to_string("/proc/sys/net/ipv4/ip_forward").map_err(map_io_error)?;
    let forwarding_enabled = parse_forwarding(&forwarding)?;
    // IPv6 is read whenever the file can be read. A policy that requires it
    // still fails closed when the read fails. A policy that does not require
    // it keeps the previous "not observed" answer instead of failing the plan.
    let ipv6_forwarding_enabled = match fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding")
    {
        Ok(forwarding) => match parse_forwarding(&forwarding) {
            Ok(enabled) => Some(enabled),
            Err(error) if observe_ipv6_forwarding => return Err(error),
            Err(_) => None,
        },
        Err(error) if observe_ipv6_forwarding => return Err(map_io_error(error)),
        Err(_) => None,
    };
    let absent_table = TableObservation {
        present: false,
        owned: false,
        legacy_marker: false,
        rule_markers: BTreeSet::new(),
        chain_count: 0,
        rule_count: 0,
        chain_names: BTreeSet::new(),
        chains: BTreeMap::new(),
        rules: BTreeMap::new(),
    };
    ensure_nft_version()?;
    let output = run_nft_raw(&["-j", "list", "table", "inet", TABLE_NAME], None)?;
    if !output.success {
        if table_absent_from_stderr(&output.stderr) {
            return Ok(FirewallObservation {
                forwarding_enabled,
                ipv6_forwarding_enabled,
                table: absent_table,
            });
        }
        return Err(FirewallError::BackendFailure);
    }
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(|_| FirewallError::BackendFailure)?;
    let objects = json
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .ok_or(FirewallError::BackendFailure)?;
    let table = objects.iter().find_map(|object| object.get("table"));
    let Some(table) = table else {
        return Ok(FirewallObservation {
            forwarding_enabled,
            ipv6_forwarding_enabled,
            table: absent_table,
        });
    };
    let comment = table.get("comment").and_then(serde_json::Value::as_str);
    let owned = owner.owns_table(comment);
    if !owned {
        return Ok(FirewallObservation {
            forwarding_enabled,
            ipv6_forwarding_enabled,
            table: TableObservation {
                present: true,
                owned: false,
                // Recognized so the planner can explain the refusal precisely.
                // The legacy marker is never adopted.
                legacy_marker: comment == Some(LEGACY_TABLE_OWNER),
                rule_markers: BTreeSet::new(),
                chain_count: 0,
                rule_count: 0,
                chain_names: BTreeSet::new(),
                chains: BTreeMap::new(),
                rules: BTreeMap::new(),
            },
        });
    }
    let mut markers = BTreeSet::new();
    let mut chain_count = 0;
    let mut rule_count = 0;
    let mut chain_names = BTreeSet::new();
    let mut chains = BTreeMap::new();
    let mut rules: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    if let Some(objects) = json.get("nftables").and_then(serde_json::Value::as_array) {
        for object in objects {
            if let Some(chain) = object.get("chain") {
                chain_count += 1;
                let mut observed = chain.clone();
                if let Some(observed) = observed.as_object_mut() {
                    observed.remove("handle");
                }
                let name = chain
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("__unmarked_chain_{chain_count}"));
                if !name.starts_with("__unmarked_chain_") {
                    chain_names.insert(name.clone());
                }
                if let Some(comment) = chain.get("comment").and_then(serde_json::Value::as_str) {
                    markers.insert(comment.to_owned());
                }
                chains.insert(name, observed);
            }
            if let Some(rule) = object.get("rule") {
                rule_count += 1;
                let mut observed = rule.clone();
                if let Some(observed) = observed.as_object_mut() {
                    observed.remove("handle");
                }
                if let Some(comment) = rule.get("comment").and_then(serde_json::Value::as_str) {
                    markers.insert(comment.to_owned());
                }
                // Grouping by chain preserves each chain's kernel listing order,
                // so a reordered rule list is still observed as drift.
                let chain_name = rule
                    .get("chain")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("__unmarked_chain");
                rules
                    .entry(chain_name.to_owned())
                    .or_default()
                    .push(observed);
            }
        }
    }
    Ok(FirewallObservation {
        forwarding_enabled,
        ipv6_forwarding_enabled,
        table: TableObservation {
            present: true,
            owned: true,
            legacy_marker: false,
            rule_markers: markers,
            chain_count,
            rule_count,
            chain_names,
            chains,
            rules,
        },
    })
}

fn parse_forwarding(value: &str) -> Result<bool, FirewallError> {
    match value.trim() {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(FirewallError::BackendFailure),
    }
}

pub(crate) fn set_ipv4_forwarding(enabled: bool) -> Result<(), FirewallError> {
    fs::write(
        "/proc/sys/net/ipv4/ip_forward",
        if enabled { "1" } else { "0" },
    )
    .map_err(map_io_error)
}

pub(crate) fn set_ipv6_forwarding() -> Result<(), FirewallError> {
    fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1").map_err(map_io_error)
}

pub(crate) fn replace_table(
    owner: &FirewallOwner,
    wireguard_interface: &InterfaceName,
    policy: &DesiredNetworkPolicy,
    hash: &str,
    table_present: bool,
    existing_chains: &BTreeSet<String>,
) -> Result<(), FirewallError> {
    let anchor_interface = wireguard_interface;
    let egress_interface = nft_quoted(policy.egress_interface.as_str());
    let mut script = String::new();
    if table_present {
        script.push_str(&format!("flush table inet {TABLE_NAME}\n"));
        if existing_chains.contains("forward") {
            script.push_str(&format!("delete chain inet {TABLE_NAME} forward\n"));
        }
        if existing_chains.contains("postrouting") {
            script.push_str(&format!("delete chain inet {TABLE_NAME} postrouting\n"));
        }
    } else {
        script.push_str(&format!(
            r#"add table inet {TABLE_NAME} {{ comment "{owner}"; }}"#
        ));
        script.push('\n');
    }
    script.push_str(&format!(r#"add chain inet {TABLE_NAME} forward {{ type filter hook forward priority filter; policy accept; comment "{owner}:chain:forward:{hash}"; }}"#));
    script.push('\n');
    for (index, tunnel) in policy
        .tunnel_interface_names(anchor_interface)
        .into_iter()
        .enumerate()
    {
        let tunnel = nft_quoted(tunnel.as_str());
        script.push_str(&format!(
            r#"add rule inet {TABLE_NAME} forward oifname "{tunnel}" ct state established,related accept comment "{owner}:rule:return:{index}:{hash}""#
        ));
        script.push('\n');
    }
    for (index, (ingress, prefix)) in policy
        .sorted_forward_ingress(anchor_interface)
        .into_iter()
        .enumerate()
    {
        let ingress = nft_quoted(ingress.as_str());
        let family = if prefix.network().addr().is_ipv4() {
            "ip"
        } else {
            "ip6"
        };
        script.push_str(&format!(
            r#"add rule inet {TABLE_NAME} forward iifname "{ingress}" oifname "{egress_interface}" {family} saddr {} accept comment "{owner}:rule:allow:{index}:{hash}""#,
            prefix
        ));
        script.push('\n');
    }
    for (index, tunnel) in policy
        .tunnel_interface_names(anchor_interface)
        .into_iter()
        .enumerate()
    {
        let tunnel = nft_quoted(tunnel.as_str());
        script.push_str(&format!(
            r#"add rule inet {TABLE_NAME} forward iifname "{tunnel}" drop comment "{owner}:rule:drop:{index}:{hash}""#
        ));
        script.push('\n');
    }
    if policy.nat == NatMode::Masquerade {
        script.push_str(&format!(r#"add chain inet {TABLE_NAME} postrouting {{ type nat hook postrouting priority srcnat; comment "{owner}:chain:postrouting:{hash}"; }}"#));
        script.push('\n');
        for (index, prefix) in policy.sorted_ipv4_prefixes().iter().enumerate() {
            script.push_str(&format!(r#"add rule inet {TABLE_NAME} postrouting oifname "{egress_interface}" ip saddr {} masquerade comment "{owner}:rule:nat:{index}:{hash}""#, prefix));
            script.push('\n');
        }
    }
    if script.len() > MAX_NFT_INPUT {
        return Err(FirewallError::ResourceLimitExceeded);
    }
    run_nft(&["-f", "-"], Some(script.as_bytes())).map(|_| ())
}

fn nft_quoted(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

pub(crate) fn remove_table() -> Result<(), FirewallError> {
    run_nft(&["delete", "table", "inet", TABLE_NAME], None).map(|_| ())
}

struct NftCommandOutput {
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn ensure_nft_version() -> Result<(), FirewallError> {
    if NFT_VERSION_ACCEPTED.get().is_none() {
        let version = run_nft_raw(&["--version"], None)?;
        if !version.success {
            return Err(FirewallError::BackendFailure);
        }
        if !nft_version_supported(&version.stdout) {
            return Err(FirewallError::Unsupported);
        }
        let _ = NFT_VERSION_ACCEPTED.set(());
    }
    Ok(())
}

fn run_nft(args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>, FirewallError> {
    ensure_nft_version()?;
    let output = run_nft_raw(args, input)?;
    if !output.success {
        return Err(FirewallError::BackendFailure);
    }
    Ok(output.stdout)
}

/// Whether an nft listing failure means the owned table is simply absent.
///
/// `nft list table` reports a missing table as "No such file or directory".
/// Every other failure, including permission errors and timeouts, stays a
/// backend error: treating them as absence would make a silently unreadable
/// firewall look like a clean empty one.
fn table_absent_from_stderr(stderr: &[u8]) -> bool {
    String::from_utf8_lossy(stderr).contains("No such file or directory")
}

fn nft_version_supported(output: &[u8]) -> bool {
    let Ok(output) = std::str::from_utf8(output) else {
        return false;
    };
    let Some(version) = output.split('v').nth(1) else {
        return false;
    };
    let mut parts = version
        .split(|character: char| !character.is_ascii_digit() && character != '.')
        .next()
        .unwrap_or_default()
        .split('.');
    let parsed = (
        parts.next().and_then(|part| part.parse::<u32>().ok()),
        parts.next().and_then(|part| part.parse::<u32>().ok()),
        parts.next().and_then(|part| part.parse::<u32>().ok()),
    );
    let (Some(major), Some(minor), Some(patch)) = parsed else {
        return false;
    };
    (major, minor, patch) >= MIN_NFT_VERSION
}

/// Selects the pinned `nft` executable.
///
/// Walks [`NFT_CANDIDATES`] in order. A candidate qualifies only when it is an
/// absolute path to a regular, executable file that is not a symlink. Relative
/// names and `PATH` lookups are never considered.
pub(crate) fn resolve_nft_path() -> Result<PathBuf, FirewallError> {
    resolve_nft_path_from(NFT_CANDIDATES)
}

fn resolve_nft_path_from(candidates: &[&str]) -> Result<PathBuf, FirewallError> {
    for candidate in candidates {
        let path = Path::new(candidate);
        if !path.is_absolute() {
            continue;
        }
        let Ok(metadata) = fs::symlink_metadata(path) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            continue;
        }
        if metadata.permissions().mode() & 0o111 == 0 {
            continue;
        }
        return Ok(path.to_path_buf());
    }
    Err(FirewallError::Unsupported)
}

fn run_nft_raw(args: &[&str], input: Option<&[u8]>) -> Result<NftCommandOutput, FirewallError> {
    if input.is_some_and(|input| input.len() > MAX_NFT_INPUT) {
        return Err(FirewallError::ResourceLimitExceeded);
    }
    let nft = resolve_nft_path()?;
    let mut child = Command::new(&nft)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(map_io_error)?;
    if let Some(input) = input {
        if let Err(error) = child
            .stdin
            .take()
            .ok_or(FirewallError::BackendFailure)?
            .write_all(input)
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(map_io_error(error));
        }
    }
    let mut stdout = child.stdout.take().ok_or(FirewallError::BackendFailure)?;
    let mut stderr = child.stderr.take().ok_or(FirewallError::BackendFailure)?;
    let stdout_reader = thread::spawn(move || read_limited(&mut stdout, MAX_NFT_OUTPUT));
    let stderr_reader = thread::spawn(move || read_limited(&mut stderr, MAX_NFT_OUTPUT));
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(map_io_error)? {
            break status;
        }
        if started.elapsed() >= NFT_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Err(FirewallError::BackendFailure);
        }
        thread::sleep(Duration::from_millis(10));
    };
    let stdout = stdout_reader
        .join()
        .map_err(|_| FirewallError::BackendFailure)??;
    let stderr = stderr_reader
        .join()
        .map_err(|_| FirewallError::BackendFailure)??;
    Ok(NftCommandOutput {
        success: status.success(),
        stdout,
        stderr,
    })
}

fn read_limited(reader: &mut impl Read, limit: usize) -> Result<Vec<u8>, FirewallError> {
    let mut output = Vec::new();
    reader
        .take((limit + 1) as u64)
        .read_to_end(&mut output)
        .map_err(|_| FirewallError::BackendFailure)?;
    if output.len() > limit {
        return Err(FirewallError::ResourceLimitExceeded);
    }
    Ok(output)
}

fn map_io_error(error: std::io::Error) -> FirewallError {
    match error.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::Unsupported => {
            FirewallError::Unsupported
        }
        std::io::ErrorKind::PermissionDenied => FirewallError::PermissionDenied,
        _ => FirewallError::BackendFailure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn nft_quoted_values_escape_string_delimiters() {
        assert_eq!(
            nft_quoted(r#"wan\"; flush ruleset"#),
            r#"wan\\\"; flush ruleset"#
        );
    }

    #[test]
    fn nft_version_gate_accepts_the_minimum_and_newer_versions() {
        assert!(!nft_version_supported(b"nftables v0.8.9 (Old Dog)"));
        assert!(nft_version_supported(b"nftables v0.9.0 (Old Dog)"));
        assert!(nft_version_supported(b"nftables v1.0.9 (Old Dog)"));
        assert!(!nft_version_supported(b"not an nft version"));
    }

    #[test]
    fn backend_output_and_error_details_are_bounded_and_redacted() {
        assert_eq!(
            read_limited(&mut std::io::Cursor::new(b"oversized"), 4),
            Err(FirewallError::ResourceLimitExceeded)
        );
        assert_eq!(
            map_io_error(std::io::Error::from(std::io::ErrorKind::NotFound)),
            FirewallError::Unsupported
        );
        assert_eq!(
            FirewallError::BackendFailure.to_string(),
            "nftables or forwarding backend failed"
        );
    }

    #[test]
    fn forwarding_observation_accepts_only_a_single_boolean_value() {
        assert_eq!(parse_forwarding("0\n"), Ok(false));
        assert_eq!(parse_forwarding("1\n"), Ok(true));
        assert_eq!(
            parse_forwarding("enabled"),
            Err(FirewallError::BackendFailure)
        );
        assert_eq!(parse_forwarding("0\n1"), Err(FirewallError::BackendFailure));
    }

    #[test]
    fn nft_path_selection_accepts_only_pinned_absolute_regular_executables() {
        let root = std::env::temp_dir().join(format!(
            "wg-basic-nft-pin-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        assert_eq!(
            resolve_nft_path_from(&["nft", "./nft"]),
            Err(FirewallError::Unsupported),
            "a relative candidate must never win"
        );

        let missing = root.join("missing-nft");
        assert_eq!(
            resolve_nft_path_from(&[missing.to_str().unwrap()]),
            Err(FirewallError::Unsupported)
        );

        let target = root.join("nft-target");
        fs::write(&target, b"#!/bin/true\n").unwrap();
        let mut mode = fs::metadata(&target).unwrap().permissions();
        mode.set_mode(0o755);
        fs::set_permissions(&target, mode).unwrap();
        let linked = root.join("nft-link");
        std::os::unix::fs::symlink(&target, &linked).unwrap();
        assert_eq!(
            resolve_nft_path_from(&[linked.to_str().unwrap()]),
            Err(FirewallError::Unsupported),
            "a symlink must be skipped"
        );

        let pinned = root.join("pinned-nft");
        fs::write(&pinned, b"#!/bin/true\n").unwrap();
        let mut mode = fs::metadata(&pinned).unwrap().permissions();
        mode.set_mode(0o755);
        fs::set_permissions(&pinned, mode).unwrap();
        let chosen = resolve_nft_path_from(&[
            linked.to_str().unwrap(),
            missing.to_str().unwrap(),
            pinned.to_str().unwrap(),
        ])
        .expect("the first qualifying absolute regular file wins");
        assert_eq!(chosen, pinned);

        for candidate in NFT_CANDIDATES {
            assert!(
                Path::new(candidate).is_absolute(),
                "{candidate} must stay absolute"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn only_missing_table_stderr_is_classified_as_absent() {
        assert!(table_absent_from_stderr(
            b"Error: Could not process rule: No such file or directory\n"
        ));
        assert!(!table_absent_from_stderr(b"Error: Permission denied\n"));
        assert!(!table_absent_from_stderr(b""));
    }
}
