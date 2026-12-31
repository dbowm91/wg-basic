//! Service Control Manager installation for Windows Server 2025 x64.
//!
//! The SKU check runs before any account, file, or service is created. A
//! failed attempt removes only the objects that attempt created and restores
//! the files it replaced. Uninstall removes only the files named in the
//! installation receipt; foreign files and a foreign NetNAT are preserved.

use crate::platform::windows::{self, BIN_DIR, INSTALL_ROOT, RUNTIME_DIR, STATE_DIR};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Exact content of the durable serve-account ownership marker.
const ACCOUNT_OWNERSHIP_MARKER: &[u8] = b"wg-basic serve account owned v1\n";

#[derive(Clone, Debug)]
pub struct InstallStatus {
    pub sku_ok: bool,
    pub serve_registered: bool,
    pub netd_registered: bool,
    pub serve_is_administrator: bool,
    pub receipt_valid: bool,
    pub receipt_version: Option<String>,
    pub pipe_present: bool,
}

#[derive(Clone, Debug)]
enum FileAction {
    Write {
        path: PathBuf,
        contents: Vec<u8>,
        previous: Option<Vec<u8>>,
    },
    Remove {
        path: PathBuf,
        previous: Vec<u8>,
    },
}

/// Command line this installer registers for the management service.
fn serve_command() -> String {
    let exe = Path::new(BIN_DIR).join(windows::BINARY_NAME);
    format!(
        "\"{}\" serve --state {} --socket {}",
        exe.display(),
        windows::DEFAULT_STATE_PATH,
        windows::DEFAULT_PIPE
    )
}

/// Command line this installer registers for the privileged daemon.
fn netd_command() -> String {
    let exe = Path::new(BIN_DIR).join(windows::BINARY_NAME);
    format!(
        "\"{}\" netd --socket {} --allow-user {}",
        exe.display(),
        windows::DEFAULT_PIPE,
        windows::SERVE_ACCOUNT
    )
}

/// Refuses to adopt, stop, or delete a same-named service registered for
/// another program. A matching command line is the identity contract for both
/// crash recovery and uninstall.
fn verify_service_owned(name: &str, expected: &str) -> Result<(), String> {
    let observed = wg_basic_win32_sys::service_command(name)
        .map_err(|error| format!("querying {name} service command: {error}"))?;
    if observed != expected {
        return Err(format!(
            "service {name} is registered for another program; refusing to adopt or remove it"
        ));
    }
    Ok(())
}

pub fn install(candidate: &Path, dll: &Path) -> Result<InstallStatus, String> {
    refuse_wrong_sku()?;
    if !windows::dll_matches_pin(dll) {
        return Err("wireguard.dll does not match the pinned digest".into());
    }
    let candidate_bytes = verify_candidate(candidate)?;
    let dll_bytes = read_regular_file(dll, "wireguard.dll")?;
    let dll_sha256 = windows::sha256_hex(&dll_bytes);
    if dll_sha256 != windows::WIREGUARD_NT_DLL_SHA256 {
        return Err("wireguard.dll does not match the pinned digest".into());
    }
    let license_path = dll.with_file_name(windows::LICENSE_NAME);
    let license_bytes = read_optional_regular_file(&license_path, "LICENSE.txt")?;
    let mut receipt = windows::InstallReceipt {
        schema: windows::INSTALL_RECEIPT_SCHEMA,
        product: crate::release::PRODUCT_ID.to_owned(),
        version: crate::release::PACKAGE_VERSION.to_owned(),
        binary_sha256: windows::sha256_hex(&candidate_bytes),
        dll_sha256,
        license_sha256: license_bytes
            .as_ref()
            .map(|bytes| windows::sha256_hex(bytes)),
        serve_account_created: false,
    };
    receipt.validate().map_err(|reason| reason.to_owned())?;
    let previous_receipt = read_receipt_file()?;
    let prior_marker = read_account_ownership_marker()?;
    let prior_account_owned = previous_receipt
        .as_ref()
        .is_some_and(|receipt| receipt.serve_account_created)
        || prior_marker;
    let mut account_owned = prior_account_owned;
    let mut marker_written = false;
    let actions = plan_layout(
        &receipt,
        previous_receipt.as_ref(),
        &candidate_bytes,
        &dll_bytes,
        license_bytes.as_deref(),
    )?;

    let mut created_user = false;
    let mut created_serve = false;
    let mut created_netd = false;
    let mut restart_serve = false;
    let mut restart_netd = false;
    let mut started_serve = false;
    let mut started_netd = false;
    let mut created_dirs: Vec<PathBuf> = Vec::new();
    let mut applied: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    let password = random_password();
    let result: Result<(), String> = (|| {
        // A running service holds its executable open, so replacing files
        // underneath it fails or leaves a mismatched binary and DLL. Stop what
        // is about to be replaced first; remember it so a failed attempt can
        // put the host back the way it found it.
        let serve_registered = wg_basic_win32_sys::service_exists(windows::SERVE_SERVICE)
            .map_err(|error| format!("querying serve service: {error}"))?;
        let netd_registered = wg_basic_win32_sys::service_exists(windows::NETD_SERVICE)
            .map_err(|error| format!("querying netd service: {error}"))?;
        // A same-named service registered for another program is foreign: it
        // must not be adopted, stopped, or rolled back as this installation's
        // own.
        if serve_registered {
            verify_service_owned(windows::SERVE_SERVICE, &serve_command())?;
        }
        if netd_registered {
            verify_service_owned(windows::NETD_SERVICE, &netd_command())?;
        }
        // A fresh install must not silently adopt and reset an unrelated
        // pre-existing local account with the serve account's name. A durable
        // marker left by an interrupted install proves ownership across a
        // crash before the receipt is written.
        let mut account_exists = false;
        if !serve_registered {
            account_exists = wg_basic_win32_sys::local_user_exists(windows::SERVE_ACCOUNT)
                .map_err(|error| format!("querying serve account: {error}"))?;
            if account_exists && !prior_account_owned {
                return Err(
                    "local account wg-basic already exists and is not owned by this installation"
                        .into(),
                );
            }
        }
        if serve_registered
            && wg_basic_win32_sys::service_running(windows::SERVE_SERVICE)
                .map_err(|error| format!("querying serve service state: {error}"))?
        {
            restart_serve = true;
            wg_basic_win32_sys::stop_service(windows::SERVE_SERVICE)
                .map_err(|error| format!("stopping serve service: {error}"))?;
        }
        if netd_registered
            && wg_basic_win32_sys::service_running(windows::NETD_SERVICE)
                .map_err(|error| format!("querying netd service state: {error}"))?
        {
            restart_netd = true;
            wg_basic_win32_sys::stop_service(windows::NETD_SERVICE)
                .map_err(|error| format!("stopping netd service: {error}"))?;
        }
        ensure_directory(Path::new(INSTALL_ROOT), &mut created_dirs)?;
        ensure_directory(Path::new(BIN_DIR), &mut created_dirs)?;
        ensure_directory(Path::new(STATE_DIR), &mut created_dirs)?;
        ensure_directory(Path::new(RUNTIME_DIR), &mut created_dirs)?;
        if !serve_registered {
            if !account_exists && !prior_account_owned {
                write_file_atomic(
                    Path::new(windows::ACCOUNT_OWNERSHIP_MARKER_PATH),
                    ACCOUNT_OWNERSHIP_MARKER,
                )?;
                marker_written = true;
            }
            let created = wg_basic_win32_sys::create_local_user(windows::SERVE_ACCOUNT, &password)
                .map_err(|error| error.to_string())?;
            if created {
                created_user = true;
                account_owned = true;
            }
        }
        // The management account must remain a standard user on upgrades too;
        // an account added to Administrators after installation would otherwise
        // keep the serving role privileged.
        match wg_basic_win32_sys::account_in_administrators(windows::SERVE_ACCOUNT) {
            Ok(true) => return Err("the serve account is in Administrators".into()),
            Ok(false) => {}
            // Fail closed on a lookup failure, but do not misreport it as
            // proven membership: the operator needs the real fault.
            Err(error) => {
                return Err(format!("querying serve account membership: {error}"));
            }
        }
        for action in &actions {
            match action {
                FileAction::Write {
                    path,
                    contents,
                    previous,
                } => {
                    write_file_atomic(path, contents)?;
                    applied.push((path.clone(), previous.clone()));
                }
                FileAction::Remove { path, previous } => {
                    match std::fs::remove_file(path) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => {
                            return Err(format!("removing {}: {error}", path.display()));
                        }
                    }
                    applied.push((path.clone(), Some(previous.clone())));
                }
            }
        }
        let serve_sid = wg_basic_win32_sys::lookup_account_sid(windows::SERVE_ACCOUNT)
            .map_err(|error| error.to_string())?;
        wg_basic_win32_sys::restrict_to_sid(Path::new(STATE_DIR), &serve_sid)
            .map_err(|error| error.to_string())?;
        if !netd_registered {
            wg_basic_win32_sys::install_service(&wg_basic_win32_sys::ServiceSpec {
                name: windows::NETD_SERVICE,
                display: "wg-basic netd",
                command: netd_command(),
                account: None,
            })
            .map_err(|error| error.to_string())?;
            created_netd = true;
        }
        if !serve_registered {
            wg_basic_win32_sys::install_service(&wg_basic_win32_sys::ServiceSpec {
                name: windows::SERVE_SERVICE,
                display: "wg-basic",
                command: serve_command(),
                account: Some((windows::SERVE_ACCOUNT.to_owned(), password.clone())),
            })
            .map_err(|error| error.to_string())?;
            created_serve = true;
        }
        // The privileged daemon must be listening before serve starts, or the
        // management role reports the backend unavailable on its first
        // startup reconcile.
        started_netd = true;
        wg_basic_win32_sys::start_service(windows::NETD_SERVICE)
            .map_err(|error| format!("starting netd service: {error}"))?;
        started_serve = true;
        wg_basic_win32_sys::start_service(windows::SERVE_SERVICE)
            .map_err(|error| format!("starting serve service: {error}"))?;
        receipt.serve_account_created = account_owned;
        let receipt_bytes = serde_json::to_vec(&receipt)
            .map_err(|error| format!("encoding installation receipt: {error}"))?;
        write_receipt_atomic(&receipt_bytes)?;
        // The receipt is now the durable ownership record. A marker cleanup
        // failure is harmless: uninstall still recognizes and removes it.
        let _ = remove_account_ownership_marker();
        Ok(())
    })();
    if let Err(error) = result {
        if started_serve {
            let _ = wg_basic_win32_sys::stop_service(windows::SERVE_SERVICE);
        }
        if started_netd {
            let _ = wg_basic_win32_sys::stop_service(windows::NETD_SERVICE);
        }
        if created_serve {
            let _ = wg_basic_win32_sys::delete_service(windows::SERVE_SERVICE);
        }
        if created_netd {
            let _ = wg_basic_win32_sys::delete_service(windows::NETD_SERVICE);
        }
        if created_user {
            // Keep the marker until deletion is confirmed: the next retry
            // needs it to know this installer created the account.
            if wg_basic_win32_sys::delete_local_user(windows::SERVE_ACCOUNT).is_ok()
                && wg_basic_win32_sys::local_user_exists(windows::SERVE_ACCOUNT) == Ok(false)
            {
                let _ = remove_account_ownership_marker();
            }
        } else if marker_written {
            let _ = remove_account_ownership_marker();
        }
        for (path, previous) in applied.into_iter().rev() {
            match previous {
                Some(bytes) => {
                    let _ = write_file_atomic(&path, &bytes);
                }
                None => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        for directory in created_dirs.into_iter().rev() {
            let _ = std::fs::remove_dir(&directory);
        }
        // Best effort: a failed attempt must not silently leave a service it
        // stopped stopped. netd starts first for the same ordering reason as
        // a successful install.
        if restart_netd {
            let _ = wg_basic_win32_sys::start_service(windows::NETD_SERVICE);
        }
        if restart_serve {
            let _ = wg_basic_win32_sys::start_service(windows::SERVE_SERVICE);
        }
        return Err(error);
    }
    match status() {
        Ok(status) => Ok(status),
        // The installation is already committed: the receipt is written and
        // both services are registered and started. A read-only status probe
        // failing afterwards must not turn a completed install into a
        // reported failure, which would invite a retry or rollback against a
        // live deployment. Report the facts the install itself proved.
        Err(_) => Ok(install_status_fallback(&receipt)),
    }
}

/// Builds the post-install status from facts the committed install proved.
fn install_status_fallback(receipt: &windows::InstallReceipt) -> InstallStatus {
    InstallStatus {
        sku_ok: true,
        serve_registered: true,
        netd_registered: true,
        serve_is_administrator: false,
        receipt_valid: true,
        receipt_version: Some(receipt.version.clone()),
        pipe_present: wg_basic_win32_sys::pipe_exists(windows::DEFAULT_PIPE).unwrap_or(false),
    }
}

pub fn status() -> Result<InstallStatus, String> {
    let facts = wg_basic_win32_sys::os_facts()
        .map_err(|error| format!("reading Windows facts: {error}"))?;
    let sku_ok =
        windows::sku_allowed(&facts.installation_type, &facts.architecture, facts.build).is_ok();
    let (receipt_valid, receipt_version) = match read_receipt_file()? {
        Some(receipt) => (true, Some(receipt.version)),
        None => (false, None),
    };
    Ok(InstallStatus {
        sku_ok,
        serve_registered: wg_basic_win32_sys::service_exists(windows::SERVE_SERVICE)
            .map_err(|error| format!("querying serve service: {error}"))?,
        netd_registered: wg_basic_win32_sys::service_exists(windows::NETD_SERVICE)
            .map_err(|error| format!("querying netd service: {error}"))?,
        serve_is_administrator: wg_basic_win32_sys::account_in_administrators(
            windows::SERVE_ACCOUNT,
        )
        .map_err(|error| format!("querying serve account membership: {error}"))?,
        receipt_valid,
        receipt_version,
        pipe_present: wg_basic_win32_sys::pipe_exists(windows::DEFAULT_PIPE)
            .map_err(|error| format!("querying netd pipe: {error}"))?,
    })
}

pub fn uninstall() -> Result<(), String> {
    let marker_present = read_account_ownership_marker()?;
    let receipt = match read_receipt_file()? {
        Some(receipt) => receipt,
        None => {
            let serve = wg_basic_win32_sys::service_exists(windows::SERVE_SERVICE)
                .map_err(|error| format!("querying serve service: {error}"))?;
            let netd = wg_basic_win32_sys::service_exists(windows::NETD_SERVICE)
                .map_err(|error| format!("querying netd service: {error}"))?;
            let bin_dir = Path::new(BIN_DIR);
            // A foreign LICENSE.txt beside the binaries is plausible and is
            // preserved by uninstall, so only the two core binaries prove a
            // surviving installation when the receipt is missing.
            let mut owned_present = false;
            for name in [windows::BINARY_NAME, windows::DLL_NAME] {
                match std::fs::symlink_metadata(bin_dir.join(name)) {
                    Ok(_) => owned_present = true,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(format!(
                            "inspecting {}: {error}",
                            bin_dir.join(name).display()
                        ));
                    }
                }
            }
            if serve || netd || owned_present || marker_present {
                return Err(
                    "installation receipt is missing but installation objects exist; refusing"
                        .into(),
                );
            }
            return Ok(());
        }
    };
    ensure_existing_directory(Path::new(INSTALL_ROOT))?;
    ensure_existing_directory(Path::new(BIN_DIR))?;
    ensure_existing_directory(Path::new(RUNTIME_DIR))?;
    let bin_dir = Path::new(BIN_DIR);
    let owned = [
        (windows::BINARY_NAME, Some(receipt.binary_sha256.as_str())),
        (windows::DLL_NAME, Some(receipt.dll_sha256.as_str())),
        (windows::LICENSE_NAME, receipt.license_sha256.as_deref()),
    ];
    // Verify every removable product file before stopping services or
    // changing the system. A modified or foreign file leaves the whole
    // installation running and untouched. Missing files are allowed so a
    // retry can finish after a crash.
    for (name, expected) in owned {
        let Some(expected) = expected else {
            continue;
        };
        let path = bin_dir.join(name);
        if let Some(bytes) = existing_file_bytes(&path)? {
            if windows::sha256_hex(&bytes) != expected {
                return Err(format!(
                    "{} is modified or unsafe; no file removed",
                    path.display()
                ));
            }
        }
    }
    // Only services this installation registered may be stopped and deleted;
    // a same-named foreign service is left untouched and stops the uninstall.
    for (name, expected) in [
        (windows::SERVE_SERVICE, serve_command()),
        (windows::NETD_SERVICE, netd_command()),
    ] {
        if wg_basic_win32_sys::service_exists(name)
            .map_err(|error| format!("querying {name} service: {error}"))?
        {
            verify_service_owned(name, &expected)?;
        }
    }
    wg_basic_win32_sys::stop_service(windows::SERVE_SERVICE)
        .map_err(|error| format!("stopping serve service: {error}"))?;
    wg_basic_win32_sys::stop_service(windows::NETD_SERVICE)
        .map_err(|error| format!("stopping netd service: {error}"))?;
    // Owned firewall and NAT objects are recorded in netd's receipt, not in
    // the state database. Tear them down while the receipt and runtime
    // directory still exist, before registrations are deleted; a failure here
    // keeps the registrations so a retry can finish the cleanup.
    crate::firewall::FirewallService::new()
        .teardown_recorded()
        .map_err(|error| format!("tearing down gateway objects: {error}"))?;
    wg_basic_win32_sys::delete_service(windows::SERVE_SERVICE)
        .map_err(|error| format!("deleting serve service: {error}"))?;
    wg_basic_win32_sys::delete_service(windows::NETD_SERVICE)
        .map_err(|error| format!("deleting netd service: {error}"))?;
    // Only an account this installation created is removed; a pre-existing
    // account adopted by an older installation is preserved. A surviving
    // ownership marker covers an install interrupted before its receipt was
    // written. Deletion is idempotent: absent is success.
    if receipt.serve_account_created || marker_present {
        wg_basic_win32_sys::delete_local_user(windows::SERVE_ACCOUNT)
            .map_err(|error| format!("deleting serve account: {error}"))?;
    }
    remove_account_ownership_marker()?;
    for (name, expected) in owned {
        if expected.is_none() {
            continue;
        }
        let path = bin_dir.join(name);
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("removing {}: {error}", path.display())),
        }
    }
    remove_dir_if_empty(Path::new(BIN_DIR))?;
    remove_dir_if_empty(Path::new(RUNTIME_DIR))?;
    match std::fs::remove_file(Path::new(windows::RECEIPT_PATH)) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("removing installation receipt: {error}")),
    }
    remove_dir_if_empty(Path::new(INSTALL_ROOT))?;
    Ok(())
}

fn verify_candidate(candidate: &Path) -> Result<Vec<u8>, String> {
    let metadata = std::fs::symlink_metadata(candidate)
        .map_err(|error| format!("candidate cannot be inspected: {error}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("candidate is not a regular non-symlink file".into());
    }
    let canonical = candidate
        .canonicalize()
        .map_err(|error| format!("candidate cannot be resolved: {error}"))?;
    let bytes = read_regular_file(&canonical, "candidate")?;
    let version = crate::release::PACKAGE_VERSION;
    crate::release::parse_stable_version(version)
        .map_err(|reason| format!("package version is not stable: {reason}"))?;
    let output = eggup_core::run_bounded(
        &eggup_core::CommandSpec::new(&canonical)
            .arg("--version")
            .timeout(Duration::from_secs(3))
            .max_output_bytes(1024),
    )
    .map_err(|_| "candidate version check could not run".to_owned())?;
    let expected = format!("wg-basic {version}\n");
    if !output.success() || !output.stderr().is_empty() || output.stdout() != expected.as_bytes() {
        return Err("candidate --version does not match this release".into());
    }
    Ok(bytes)
}

fn read_regular_file(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| format!("{label} cannot be inspected: {error}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!("{label} is not a regular non-symlink file"));
    }
    std::fs::read(path).map_err(|error| format!("{label} cannot be read: {error}"))
}

fn read_optional_regular_file(path: &Path, label: &str) -> Result<Option<Vec<u8>>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(format!("{label} is not a regular non-symlink file"));
            }
            std::fs::read(path)
                .map(Some)
                .map_err(|error| format!("{label} cannot be read: {error}"))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{label} cannot be inspected: {error}")),
    }
}

fn existing_file_bytes(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(format!(
                    "{} is not a regular non-symlink file",
                    path.display()
                ));
            }
            std::fs::read(path)
                .map(Some)
                .map_err(|error| format!("{} cannot be read: {error}", path.display()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{} cannot be inspected: {error}", path.display())),
    }
}

fn read_account_ownership_marker() -> Result<bool, String> {
    let path = Path::new(windows::ACCOUNT_OWNERSHIP_MARKER_PATH);
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(format!(
                "account ownership marker cannot be inspected: {error}"
            ))
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("account ownership marker is not a regular non-symlink file".into());
    }
    if metadata.len() > ACCOUNT_OWNERSHIP_MARKER.len() as u64 {
        return Err("account ownership marker is invalid".into());
    }
    let bytes = std::fs::read(path)
        .map_err(|error| format!("account ownership marker cannot be read: {error}"))?;
    if bytes != ACCOUNT_OWNERSHIP_MARKER {
        return Err("account ownership marker is invalid".into());
    }
    Ok(true)
}

fn remove_account_ownership_marker() -> Result<(), String> {
    let path = Path::new(windows::ACCOUNT_OWNERSHIP_MARKER_PATH);
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("removing account ownership marker: {error}")),
    }
}

fn read_receipt_file() -> Result<Option<windows::InstallReceipt>, String> {
    let path = Path::new(windows::RECEIPT_PATH);
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("installation receipt cannot be inspected: {error}")),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("installation receipt is not a regular non-symlink file".into());
    }
    if metadata.len() > windows::MAX_INSTALL_RECEIPT_BYTES as u64 {
        return Err("installation receipt is too large".into());
    }
    let bytes = std::fs::read(path)
        .map_err(|error| format!("installation receipt cannot be read: {error}"))?;
    if bytes.len() > windows::MAX_INSTALL_RECEIPT_BYTES {
        return Err("installation receipt is too large".into());
    }
    windows::parse_install_receipt(&bytes)
        .map(Some)
        .map_err(|reason| reason.to_owned())
}

fn plan_layout(
    receipt: &windows::InstallReceipt,
    previous: Option<&windows::InstallReceipt>,
    candidate_bytes: &[u8],
    dll_bytes: &[u8],
    license_bytes: Option<&[u8]>,
) -> Result<Vec<FileAction>, String> {
    if let Some(previous) = previous {
        if previous.version == receipt.version {
            if previous.binary_sha256 != receipt.binary_sha256
                || previous.dll_sha256 != receipt.dll_sha256
                || previous.license_sha256 != receipt.license_sha256
            {
                return Err("same version candidate has different installation digests".into());
            }
        } else {
            crate::release::require_newer(&previous.version, &receipt.version).map_err(|_| {
                "installed version is newer than the candidate; downgrade is not supported"
                    .to_owned()
            })?;
        }
    }
    let bin_dir = Path::new(BIN_DIR);
    let mut actions = Vec::new();
    actions.push(plan_write(
        bin_dir.join(windows::BINARY_NAME),
        candidate_bytes,
        windows::BINARY_NAME,
        previous,
    )?);
    actions.push(plan_write(
        bin_dir.join(windows::DLL_NAME),
        dll_bytes,
        windows::DLL_NAME,
        previous,
    )?);
    if let Some(license_bytes) = license_bytes {
        actions.push(plan_write(
            bin_dir.join(windows::LICENSE_NAME),
            license_bytes,
            windows::LICENSE_NAME,
            previous,
        )?);
    } else if let Some(previous) = previous {
        if previous.license_sha256.is_some() {
            let path = bin_dir.join(windows::LICENSE_NAME);
            if let Some(previous_bytes) = existing_file_bytes(&path)? {
                let digest = windows::sha256_hex(&previous_bytes);
                if previous.license_sha256.as_deref() != Some(digest.as_str()) {
                    return Err(format!("{} is modified or unowned", path.display()));
                }
                actions.push(FileAction::Remove {
                    path,
                    previous: previous_bytes,
                });
            }
        }
    }
    Ok(actions)
}

fn plan_write(
    path: PathBuf,
    contents: &[u8],
    name: &str,
    previous_receipt: Option<&windows::InstallReceipt>,
) -> Result<FileAction, String> {
    let new_digest = windows::sha256_hex(contents);
    let previous = existing_file_bytes(&path)?;
    if let Some(bytes) = &previous {
        let digest = windows::sha256_hex(bytes);
        let previous_digest = previous_receipt.and_then(|receipt| receipt.file_sha256(name));
        if digest != new_digest && previous_digest != Some(digest.as_str()) {
            return Err(format!("{} is modified or unowned", path.display()));
        }
    }
    Ok(FileAction::Write {
        path,
        contents: contents.to_vec(),
        previous,
    })
}

fn ensure_directory(path: &Path, created: &mut Vec<PathBuf>) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(format!("{} is not a real directory", path.display()));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::create_dir(path) {
                Ok(()) => created.push(path.to_path_buf()),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let metadata = std::fs::symlink_metadata(path)
                        .map_err(|error| format!("inspecting {}: {error}", path.display()))?;
                    if metadata.file_type().is_symlink() || !metadata.is_dir() {
                        return Err(format!("{} is not a real directory", path.display()));
                    }
                }
                Err(error) => return Err(format!("creating {}: {error}", path.display())),
            }
            Ok(())
        }
        Err(error) => Err(format!("inspecting {}: {error}", path.display())),
    }
}

fn ensure_existing_directory(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(format!("{} is not a real directory", path.display()));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("inspecting {}: {error}", path.display())),
    }
}

fn temporary_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    path.with_file_name(format!("{name}.tmp"))
}

fn remove_stale_temp(temp: &Path) -> Result<(), String> {
    match std::fs::remove_file(temp) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("removing {}: {error}", temp.display())),
    }
}

fn write_file_atomic(path: &Path, contents: &[u8]) -> Result<(), String> {
    let temp = temporary_path(path);
    remove_stale_temp(&temp)?;
    let written = (|| -> Result<(), String> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|error| format!("creating {}: {error}", temp.display()))?;
        use std::io::Write as _;
        file.write_all(contents)
            .map_err(|error| format!("writing {}: {error}", temp.display()))?;
        file.sync_all()
            .map_err(|error| format!("syncing {}: {error}", temp.display()))?;
        Ok(())
    })();
    if let Err(error) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = wg_basic_win32_sys::replace_file(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(format!("replacing {}: {error}", path.display()));
    }
    Ok(())
}

fn write_receipt_atomic(bytes: &[u8]) -> Result<(), String> {
    let path = Path::new(windows::RECEIPT_PATH);
    let temp = temporary_path(path);
    remove_stale_temp(&temp)?;
    let written = (|| -> Result<(), String> {
        let mut file = wg_basic_win32_sys::create_private_file(&temp)
            .map_err(|error| format!("creating {}: {error}", temp.display()))?;
        use std::io::Write as _;
        file.write_all(bytes)
            .map_err(|error| format!("writing {}: {error}", temp.display()))?;
        file.sync_all()
            .map_err(|error| format!("syncing {}: {error}", temp.display()))?;
        Ok(())
    })();
    if let Err(error) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = wg_basic_win32_sys::replace_file(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(format!("replacing installation receipt: {error}"));
    }
    Ok(())
}

fn remove_dir_if_empty(path: &Path) -> Result<(), String> {
    match std::fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => Ok(()),
        Err(error) => Err(format!("removing {}: {error}", path.display())),
    }
}

fn refuse_wrong_sku() -> Result<(), String> {
    let facts = wg_basic_win32_sys::os_facts().map_err(|error| error.to_string())?;
    windows::sku_allowed(&facts.installation_type, &facts.architecture, facts.build)
        .map_err(|reason| reason.as_str().to_owned())
}

fn random_password() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("password entropy");
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    bytes
        .iter()
        .map(|byte| ALPHABET[(*byte as usize) % ALPHABET.len()] as char)
        .collect()
}
