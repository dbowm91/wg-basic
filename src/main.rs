use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[cfg(all(unix, not(target_os = "macos")))]
const DEFAULT_SOCKET: &str = "/run/wg-basic/netd.sock";
#[cfg(target_os = "macos")]
const DEFAULT_SOCKET: &str = wg_basic::launchd::SOCKET_PATH;
#[cfg(windows)]
const DEFAULT_SOCKET: &str = wg_basic::platform::windows::DEFAULT_PIPE;

#[cfg(all(unix, not(target_os = "macos")))]
const DEFAULT_STATE: &str = wg_basic::state::DEFAULT_STATE_PATH;
#[cfg(target_os = "macos")]
const DEFAULT_STATE: &str = wg_basic::launchd::STATE_PATH;
#[cfg(windows)]
const DEFAULT_STATE: &str = wg_basic::platform::windows::DEFAULT_STATE_PATH;

/// The local administrator's login name.
const DEFAULT_ADMIN_USERNAME: &str = "admin";

#[derive(Parser)]
#[command(
    name = "wg-basic",
    version = wg_basic::release::PACKAGE_VERSION,
    about = "Linux-native WireGuard appliance"
)]
struct Cli {
    /// Format for long-running operational events written to stderr.
    #[arg(long, global = true, value_enum, default_value_t = CliLogFormat::Human)]
    log_format: CliLogFormat,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliLogFormat {
    Human,
    Json,
}

#[derive(Subcommand)]
enum Command {
    /// Unprivileged management role: serves the loopback management HTTP surface
    /// and owns the bounded worker that holds the durable state.
    ///
    /// This role never escalates privileges and never spawns or elevates netd.
    /// It reaches the network only through the authorized socket, from the
    /// worker thread, on behalf of a request.
    Serve {
        #[arg(long, default_value = DEFAULT_STATE)]
        state: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
        /// Management listener address. Loopback only by default.
        #[arg(long, default_value = wg_basic::http::config::DEFAULT_BIND)]
        http_bind: String,
        /// The canonical external origin, as `scheme://host[:port]`.
        ///
        /// Required whenever the listener is not loopback, and optional otherwise.
        /// An `https` origin means a TLS-terminating reverse proxy sits in front
        /// of this listener: this service terminates no TLS of its own. The value
        /// decides the allowed `Host` set, the exact `Origin` an unsafe request
        /// must carry, and whether the session cookie is `Secure`.
        #[arg(long)]
        canonical_origin: Option<String>,
        /// Acknowledge that `--http-bind` is a routable address.
        ///
        /// Binding off-host serves the management surface to the network. The service
        /// serves no TLS, so this is only acceptable behind a proxy the operator
        /// has configured — which is why it takes an explicit acknowledgement
        /// rather than being merely permitted.
        #[arg(long)]
        allow_non_loopback: bool,
        /// Expose aggregate JSON and Prometheus metrics (`/metrics/json`, `/metrics/prometheus`).
        #[arg(long)]
        metrics: bool,
    },
    /// Privileged local network service; exposes typed WireGuard, network, and firewall operations.
    Netd {
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
        /// Additional management-service UID permitted by SO_PEERCRED.
        #[arg(long = "allow-uid")]
        allowed_uids: Vec<u32>,
        /// Additional local account permitted by SO_PEERCRED.
        #[arg(long = "allow-user")]
        allowed_users: Vec<String>,
    },
    /// Read-only service capability check.
    Doctor {
        #[arg(long, default_value = DEFAULT_STATE)]
        state: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
        #[arg(long)]
        json: bool,
        /// Allow advisory diagnostics while still rejecting required failures.
        #[arg(long)]
        allow_warnings: bool,
        #[arg(long)]
        http_bind: Option<String>,
        #[arg(long)]
        canonical_origin: Option<String>,
        #[arg(long)]
        allow_non_loopback: bool,
    },
    /// Unprivileged management runtime: opens the durable store and reconciles
    /// the current desired generation against the local network service.
    ///
    /// This role never escalates privileges and never mutates the kernel
    /// directly; it reaches the network only through the authorized socket.
    Reconcile {
        #[arg(long, default_value = DEFAULT_STATE)]
        state: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Local administrator credentials.
    ///
    /// Neither action accepts a password as an argument or from the
    /// environment. A credential in `argv` is visible to every process on the
    /// host through `/proc`, and one in the environment is inherited by every
    /// child; the only acceptable input is this process's own standard input.
    Admin {
        #[command(subcommand)]
        action: AdminAction,
    },
    /// Prints the durable management health projection and exits.
    Health {
        #[arg(long, default_value = DEFAULT_STATE)]
        state: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Durable state inspection, backup, and restore.
    ///
    /// Every one of these operates on the secret-bearing database directly. None
    /// of them contacts the kernel: after a restore, ordinary `reconcile` does
    /// that, under the ordinary owner-tag rules.
    State {
        #[command(subcommand)]
        action: StateCommand,
    },
    /// Inspect or change the whole server's network availability.
    Network {
        #[command(subcommand)]
        action: NetworkCommand,
    },
    /// Install the current local executable or inspect its system registration.
    System {
        #[command(subcommand)]
        action: SystemCommand,
    },
    /// Fail-closed authenticated update commands; mutation requires effective root.
    Update {
        #[command(subcommand)]
        action: UpdateCommand,
    },
}

#[derive(Subcommand)]
enum UpdateCommand {
    /// Read-only check for a newer authenticated stable release.
    Check,
    /// Install the selected newer authenticated stable release.
    Run,
    /// Recover an interrupted update transaction.
    Recover,
}

#[derive(Subcommand)]
enum SystemCommand {
    /// Install this local executable into the canonical system layout.
    Install {
        /// Optional staging executable; defaults to this running executable.
        #[arg(long)]
        candidate: Option<PathBuf>,
        /// Optional pinned WireGuard helper executable (macOS only).
        ///
        /// The Darwin deployment installs a hash-pinned helper alongside the
        /// product binary; Linux has no helper and ignores this argument.
        #[arg(long)]
        helper: Option<PathBuf>,
    },
    /// Read-only installation ownership and service status.
    Status,
    /// Remove owned system files and units while preserving VPN state.
    Uninstall,
}

#[derive(Subcommand)]
enum AdminAction {
    /// Creates the local administrator, or resets an existing password.
    ///
    /// A reset revokes every existing session in the same transaction: a
    /// password changed in order to lock someone out must not leave their cookie
    /// working.
    SetPassword {
        /// The administrator's login name.
        #[arg(long, default_value = DEFAULT_ADMIN_USERNAME)]
        username: String,
        /// Read the password from standard input.
        ///
        /// Required, and explicit. Without the flag this command does nothing,
        /// so a password can never arrive by accident through a pipe that some
        /// other tool happened to provide.
        #[arg(long)]
        password_stdin: bool,
        #[arg(long, default_value = DEFAULT_STATE)]
        state: PathBuf,
    },
    /// Prints the safe administrator projection: identity, enabled state, and
    /// live session count. Never a verifier, token, or password.
    Status {
        #[arg(long, default_value = DEFAULT_STATE)]
        state: PathBuf,
    },
}

#[derive(Subcommand)]
enum StateCommand {
    /// Create an empty schema or validate and migrate an existing owned state database.
    Init {
        #[arg(long, default_value = DEFAULT_STATE)]
        state: PathBuf,
    },
    /// Prints a safe status projection: identifiers, generations, and integrity.
    ///
    /// Never prints private keys, preshared keys, or any row contents.
    Status {
        #[arg(long, default_value = DEFAULT_STATE)]
        state: PathBuf,
    },
    /// Emit the updater's secret-free typed compatibility identity as JSON.
    Identity {
        #[arg(long, default_value = DEFAULT_STATE)]
        state: PathBuf,
    },
    /// Writes a consistent snapshot of the database to <destination>.
    ///
    /// The destination must not already exist. The snapshot contains VPN
    /// credentials and is created owner-only.
    Backup {
        destination: PathBuf,
        #[arg(long, default_value = DEFAULT_STATE)]
        state: PathBuf,
    },
    /// Validates <candidate> and installs it as the live database.
    ///
    /// The candidate is fully checked before anything is replaced, and the
    /// previous database is retained as `<state>.pre-restore`. Stop the
    /// management service first: a cross-process lease refuses an active serve
    /// and this process's open-handle check remains as defense in depth.
    Restore {
        candidate: PathBuf,
        #[arg(long, default_value = DEFAULT_STATE)]
        state: PathBuf,
    },
    /// Verify a candidate without migrating or modifying it.
    Verify { candidate: PathBuf },
    /// Purge only verified wg-basic state after proving owned networking is gone.
    Purge {
        #[arg(long)]
        confirm_installation_id: wg_basic::domain::InstallationId,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, default_value = DEFAULT_STATE)]
        state: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

#[derive(Subcommand)]
enum NetworkCommand {
    Status {
        #[arg(long, default_value = DEFAULT_STATE)]
        state: PathBuf,
    },
    Disable {
        #[arg(long, default_value = DEFAULT_STATE)]
        state: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    Enable {
        #[arg(long, default_value = DEFAULT_STATE)]
        state: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

fn main() {
    let cli = Cli::parse();
    wg_basic::operational::set_format(match cli.log_format {
        CliLogFormat::Human => wg_basic::operational::LogFormat::Human,
        CliLogFormat::Json => wg_basic::operational::LogFormat::Json,
    });
    #[cfg(target_os = "linux")]
    let result = run_linux(cli.command);
    #[cfg(target_os = "macos")]
    let result = run_darwin(cli.command);
    #[cfg(target_os = "windows")]
    let result = run_windows(cli.command);
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let result: Result<(), String> = {
        let _ = cli.command;
        Err("network service roles require Linux, macOS, or Windows Server".into())
    };
    if let Err(message) = result {
        wg_basic::operational::command_failure(&message);
        std::process::exit(2);
    }
}

/// The Darwin entry point.
///
/// The portable roles dispatch to the same implementation as Linux, against
/// the Darwin backends; `netd`, `system`, and `doctor` have their own.
/// `update` is the exception: there is no Darwin release target and no trust
/// root, so it refuses with an actionable error rather than pretending to
/// check for an update.
///
/// With the privileged daemon absent, no role reports a false success:
///
/// - `serve` starts the loopback HTTP surface and records
///   `BackendUnavailable` when netd is absent;
/// - `reconcile`/`doctor` report unavailable instead of converging;
/// - `state purge` refuses without a successful plan-only probe.
#[cfg(target_os = "macos")]
fn run_darwin(command: Option<Command>) -> Result<(), String> {
    match command {
        None => {
            println!(
                "wg-basic {}: use --help for runtime roles",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
        Some(Command::Serve {
            state,
            socket,
            http_bind,
            canonical_origin,
            allow_non_loopback,
            metrics,
        }) => serve(
            state,
            socket,
            http_bind,
            canonical_origin,
            allow_non_loopback,
            metrics,
            ServeShutdown::Signals,
        ),
        Some(Command::Reconcile { state, socket }) => {
            let runtime = wg_basic::management::ManagementRuntime::open(&state, &socket)
                .map_err(|error| error.to_string())?;
            match runtime
                .reconcile_current()
                .map_err(|error| error.to_string())?
            {
                None => println!("no managed interface; nothing to reconcile"),
                Some(outcome) => println!(
                    "generation {} -> {} ({:?})",
                    outcome.applied_generation,
                    if outcome.converged {
                        "converged"
                    } else {
                        "not converged"
                    },
                    outcome.disposition
                ),
            }
            Ok(())
        }
        Some(Command::System { action }) => match action {
            SystemCommand::Install { candidate, helper } => {
                let candidate = match candidate {
                    Some(path) => path,
                    None => wg_basic::distribution::current_executable()
                        .map_err(|_| "could not identify the running executable".to_owned())?,
                };
                darwin_system_install(&candidate, helper.as_deref())
            }
            SystemCommand::Status => darwin_system_status(),
            SystemCommand::Uninstall => darwin_system_uninstall(),
        },
        Some(Command::Update { action }) => {
            let _ = action;
            Err("update check/run/recover is not supported on macOS: no Darwin release target or trust root".into())
        }
        Some(Command::Health { state, socket }) => {
            let runtime = wg_basic::management::ManagementRuntime::open(&state, &socket)
                .map_err(|error| error.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&runtime.health())
                    .map_err(|_| "could not format management health".to_owned())?
            );
            Ok(())
        }
        Some(Command::Doctor {
            state,
            socket,
            json,
            allow_warnings,
            http_bind,
            canonical_origin,
            allow_non_loopback,
        }) => run_darwin_doctor(
            state,
            socket,
            json,
            allow_warnings,
            http_bind,
            canonical_origin,
            allow_non_loopback,
        ),
        Some(Command::Netd {
            socket,
            allowed_uids,
            allowed_users,
        }) => run_darwin_netd(socket, allowed_uids, allowed_users),
        Some(Command::Admin { action }) => run_admin_action(action),
        Some(Command::State { action }) => run_state_action(action),
        Some(Command::Network { action }) => run_network_action(action),
    }
}

/// Installs the stop handler and binds the privileged socket.
///
/// The stop handler is installed **before** the socket is bound. A daemon that
/// is asked to stop while it is still starting up must still release the
/// socket it just created: with the handler installed after the bind, the
/// default signal action would kill the process and leave the socket file
/// behind for the next start to trip over.
///
/// `None` means a stop request arrived while the socket was being bound, so
/// the caller releases it and exits without claiming to have started.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn bind_privileged_socket(
    socket: &std::path::Path,
    policy: wg_basic::protocol::AuthorizationPolicy,
    shutdown: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<Option<wg_basic::protocol::SocketServer>, String> {
    use std::sync::atomic::Ordering;
    let signal_shutdown = shutdown.clone();
    ctrlc::set_handler(move || signal_shutdown.store(true, Ordering::Release))
        .map_err(|_| "could not install graceful shutdown handler".to_owned())?;
    let server = wg_basic::protocol::SocketServer::bind(socket, policy)
        .map_err(|_| "could not safely bind the configured netd socket path".to_owned())?;
    if shutdown.load(Ordering::Acquire) {
        // The stop request arrived while the socket was being bound. Releasing
        // the socket is the whole point of returning here.
        drop(server);
        return Ok(None);
    }
    Ok(Some(server))
}

/// Darwin privileged network service.
///
/// Binds the same narrow, authorized Unix-domain request/response service as
/// Linux, with the Apple-documented `getpeereid(3)` credential source, the
/// same bounded framing, and the same socket ownership/stale-inode lifecycle.
/// Default policy is the current user only with no root bypass; `--allow-uid`
/// and `--allow-user` add explicit management-service identities.
#[cfg(target_os = "macos")]
fn run_darwin_netd(
    socket: std::path::PathBuf,
    allowed_uids: Vec<u32>,
    allowed_users: Vec<String>,
) -> Result<(), String> {
    use std::sync::{atomic::AtomicBool, Arc};
    use wg_basic::protocol::AuthorizationPolicy;

    let mut policy = AuthorizationPolicy::current_user();
    policy.extend(allowed_uids);
    let resolved = wg_basic::distribution::resolve_allowed_user_uids(&allowed_users)
        .map_err(|_| "could not resolve a configured local netd user".to_owned())?;
    policy.extend(resolved);
    let shutdown = Arc::new(AtomicBool::new(false));
    // The socket's runtime directory lives under `/var/run`, which macOS
    // recreates at every boot: the copy the installer writes does not survive
    // a reboot. The daemon launchd starts at boot has to create it itself, or
    // it can never bind its socket and the deployment does not come back.
    // It must exist before the install receipt is verified, because the
    // receipt's verified layout includes this directory at its exact mode.
    let runtime_directory = socket
        .parent()
        .map(std::path::Path::to_path_buf)
        .ok_or_else(|| "the netd socket path must have a parent directory".to_owned())?;
    wg_basic::launchd::ensure_runtime_directory(&runtime_directory)
        .map_err(|_| "could not create the netd runtime directory".to_owned())?;
    // The management identity is taken from the verified install receipt, so
    // the account the privileged daemon admits is the account the installer
    // bound and nobody else. It is resolved once and reused for the socket
    // group below.
    let management_identity =
        wg_basic::launchd::recorded_management_identity(std::path::Path::new("/"));
    if let Some(identity) = management_identity.as_ref() {
        policy.extend(vec![identity.uid]);
    }
    let Some(server) = bind_privileged_socket(socket.as_path(), policy, &shutdown)? else {
        // The daemon was asked to stop while it was still starting up. The
        // socket it had just created is released; nothing is claimed to have
        // started.
        return Ok(());
    };
    // The socket is the whole path from the unprivileged management daemon to
    // the privileged one, so it is bound to the management identity: root and
    // that group only. When no management identity is recorded the socket
    // stays root-only, because a socket left with the creating process's group
    // would be reachable by every process in a group this product never chose.
    match management_identity.as_ref() {
        Some(identity) => {
            wg_basic::launchd::authorize_socket_group(&socket, identity).map_err(|_| {
                "could not bind the netd socket to the management identity".to_owned()
            })?;
        }
        None => {
            wg_basic::launchd::restrict_socket_to_owner(&socket)
                .map_err(|_| "could not restrict the netd socket to its owner".to_owned())?;
        }
    }
    wg_basic::operational::emit(
        "netd.started",
        wg_basic::operational::Severity::Info,
        "netd",
        "startup",
        "ready",
        None,
        None,
        Some("uds_listener"),
    );
    let result = server
        .run_until_shutdown(&shutdown)
        .map_err(|_| "netd listener stopped after a runtime error".to_owned());
    wg_basic::operational::emit(
        "netd.stopping",
        wg_basic::operational::Severity::Info,
        "netd",
        "shutdown",
        if result.is_ok() {
            "graceful"
        } else {
            "runtime_error"
        },
        None,
        None,
        Some("uds_listener"),
    );
    result
}

/// Darwin `system install`: the launchd deployment.
///
/// The installer writes the owned layout, resolves and binds the management
/// service identity, registers the privileged daemon first and the management
/// daemon second, and refuses to finish with a half-registered deployment.
#[cfg(target_os = "macos")]
fn darwin_system_install(
    candidate: &std::path::Path,
    helper: Option<&std::path::Path>,
) -> Result<(), String> {
    let helper = helper.ok_or(
        "macOS installation requires the pinned WireGuard helper; pass --helper PATH".to_owned(),
    )?;
    let status = wg_basic::launchd_install::install(std::path::Path::new("/"), candidate, helper)
        .map_err(|error| error.to_string())?;
    println!(
        "installed {} {} ({}) for management identity {}",
        status.product,
        status.version,
        status.target,
        status
            .management_identity
            .as_ref()
            .map(|identity| format!("{}:{}", identity.user, identity.uid))
            .unwrap_or_else(|| "unbound".to_owned())
    );
    Ok(())
}

/// Darwin `system status`: the owned layout and the launchd registration.
#[cfg(target_os = "macos")]
fn darwin_system_status() -> Result<(), String> {
    if !nix::unistd::Uid::effective().is_root() {
        return Err(
            "system status requires effective root because the installation receipt is management-only; no automatic sudo is performed".into(),
        );
    }
    let status = wg_basic::launchd_install::status(std::path::Path::new("/"))
        .map_err(|error| error.to_string())?;
    println!(
        "layout_verified={} netd_registered={} serve_registered={} version={} target={}",
        status.layout.layout_verified,
        status.netd_registered,
        status.serve_registered,
        status.layout.version,
        status.layout.target
    );
    if let Some(identity) = &status.layout.management_identity {
        println!(
            "management_identity={} uid={} gid={}",
            identity.user, identity.uid, identity.gid
        );
    }
    Ok(())
}

/// Darwin `system uninstall`: stops both services and removes the owned
/// program files while preserving the secret-bearing state.
#[cfg(target_os = "macos")]
fn darwin_system_uninstall() -> Result<(), String> {
    wg_basic::launchd_install::uninstall(std::path::Path::new("/"))
        .map_err(|error| error.to_string())?;
    println!("uninstalled; state and receipt preserved for reinstall");
    Ok(())
}

/// Darwin doctor: the same read-only state checks as Linux, a real
/// `getpeereid`-authenticated netd probe, and Darwin forwarding checks that
/// never read `/proc`. With netd running, `InspectCapabilities` reports the
/// honest Darwin snapshot (no Linux `CapEff`, `network_namespaces` and the
/// Linux backends unavailable).
#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
fn run_darwin_doctor(
    state: std::path::PathBuf,
    socket: std::path::PathBuf,
    json: bool,
    allow_warnings: bool,
    http_bind: Option<String>,
    canonical_origin: Option<String>,
    allow_non_loopback: bool,
) -> Result<(), String> {
    use wg_basic::protocol::{RequestOperation, ResponseBody};

    let (mut checks, state_snapshot) = doctor_state_checks(&state);
    match wg_basic::protocol::request(&socket, RequestOperation::InspectCapabilities, 2) {
        Ok(ResponseBody::Capabilities(snapshot)) => {
            let ipc_ok = snapshot.runtime_directory_safe && snapshot.os == std::env::consts::OS;
            checks.push(wg_basic::doctor::DoctorCheck::new(
                wg_basic::doctor::DoctorCheckId::Netd,
                if ipc_ok {
                    wg_basic::doctor::DoctorDisposition::Pass
                } else {
                    wg_basic::doctor::DoctorDisposition::Fail
                },
                if ipc_ok {
                    "netd answered over getpeereid-authorized IPC and reported its Darwin capabilities"
                } else {
                    "netd answered but its runtime-directory check failed"
                },
                format!(
                    "uid {}; gid {}; CAP_NET_ADMIN {}; runtime directory {}; kernel {} ({})",
                    snapshot.effective_uid,
                    snapshot.effective_gid,
                    snapshot
                        .cap_net_admin
                        .map_or("none (Darwin has no capabilities)", |value| if value {
                            "present"
                        } else {
                            "absent"
                        }),
                    if snapshot.runtime_directory_safe {
                        "safe"
                    } else {
                        "unsafe"
                    },
                    snapshot.kernel_release.as_deref().unwrap_or("unknown"),
                    snapshot.architecture,
                ),
                if ipc_ok {
                    "none; this check does not exercise the WireGuard helper, route convergence, or PF/NAT"
                } else {
                    "review netd runtime-directory ownership/mode"
                },
            ));
        }
        _ => checks.push(wg_basic::doctor::DoctorCheck::new(
            wg_basic::doctor::DoctorCheckId::Netd,
            wg_basic::doctor::DoctorDisposition::Unknown,
            "netd capability state is unavailable",
            "no safe capability response was received",
            "start netd and verify its socket path and peer permissions",
        )),
    }
    if let Some(snapshot) = state_snapshot.as_ref() {
        append_network_plan_checks(&mut checks, &socket, snapshot);
        append_forwarding_check(&mut checks, snapshot);
        append_ipv6_forwarding_check(&mut checks, snapshot);
    } else {
        checks.push(wg_basic::doctor::DoctorCheck::new(
            wg_basic::doctor::DoctorCheckId::NetworkOwnership,
            wg_basic::doctor::DoctorDisposition::Unknown,
            "managed network ownership has not been inspected",
            "a validated state snapshot is unavailable",
            "resolve the state diagnostic first, then rerun doctor",
        ));
        checks.push(wg_basic::doctor::DoctorCheck::new(
            wg_basic::doctor::DoctorCheckId::Forwarding,
            wg_basic::doctor::DoctorDisposition::Unknown,
            "forwarding requirement is unknown",
            "the state snapshot is unavailable",
            "resolve the state diagnostic first, then rerun doctor",
        ));
        checks.push(wg_basic::doctor::DoctorCheck::new(
            wg_basic::doctor::DoctorCheckId::Ipv6Forwarding,
            wg_basic::doctor::DoctorDisposition::Unknown,
            "IPv6 forwarding requirement is unknown",
            "the state snapshot is unavailable",
            "resolve the state diagnostic first, then rerun doctor",
        ));
    }
    let lease = wg_basic::state::ServiceLease::is_held(&state);
    checks.push(wg_basic::doctor::DoctorCheck::new(
        wg_basic::doctor::DoctorCheckId::ServiceLease,
        match lease {
            Ok(true) => wg_basic::doctor::DoctorDisposition::Warn,
            Ok(false) => wg_basic::doctor::DoctorDisposition::Pass,
            Err(_) => wg_basic::doctor::DoctorDisposition::Unknown,
        },
        match lease {
            Ok(true) => "a serve process currently holds the state lease",
            Ok(false) => "the state service lease is free",
            Err(_) => "the state service lease could not be inspected safely",
        },
        "advisory lock state was checked without trusting PID metadata",
        "stop the active serve process before offline maintenance",
    ));
    if let Some(bind) = http_bind {
        use wg_basic::http::ServeConfig;
        let valid = match (canonical_origin.as_deref(), allow_non_loopback) {
            (Some(origin), false) => {
                ServeConfig::behind_https_proxy(state.clone(), socket.clone(), &bind, origin)
                    .is_ok()
            }
            (Some(origin), true) => {
                ServeConfig::acknowledged_off_host(state.clone(), socket.clone(), &bind, origin)
                    .is_ok()
            }
            (None, false) => ServeConfig::new(state.clone(), socket.clone(), &bind).is_ok(),
            _ => false,
        };
        checks.push(match valid {
            true => wg_basic::doctor::DoctorCheck::new(
                wg_basic::doctor::DoctorCheckId::HttpPolicy,
                wg_basic::doctor::DoctorDisposition::Pass,
                "HTTP bind and origin policy are valid",
                "same ServeConfig policy as serve",
                "none",
            ),
            false => wg_basic::doctor::DoctorCheck::new(
                wg_basic::doctor::DoctorCheckId::HttpPolicy,
                wg_basic::doctor::DoctorDisposition::Fail,
                "HTTP bind and origin policy are invalid",
                "ServeConfig rejected the supplied policy",
                "correct the bind/origin and exposure acknowledgement",
            ),
        });
    }
    let report = wg_basic::doctor::DoctorReport::new(checks);
    wg_basic::operational::emit(
        "doctor.completed",
        wg_basic::operational::Severity::Info,
        "doctor",
        "diagnose",
        "report_ready",
        None,
        state_snapshot
            .as_ref()
            .map(|s| s.metadata.desired_generation.to_storage() as u64),
        Some("checks"),
    );
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|_| "could not format diagnostic report")?
        );
    } else {
        print!("{}", report.render_human());
    }
    let exit_code = report.exit_code_allowing_warnings(allow_warnings);
    std::process::exit(exit_code);
}

#[cfg(target_os = "linux")]
fn run_linux(command: Option<Command>) -> Result<(), String> {
    use std::sync::{atomic::AtomicBool, Arc};
    use wg_basic::protocol::{request, AuthorizationPolicy, RequestOperation, ResponseBody};

    match command {
        None => {
            println!(
                "wg-basic {}: use --help for runtime roles",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
        Some(Command::Serve {
            state,
            socket,
            http_bind,
            canonical_origin,
            allow_non_loopback,
            metrics,
        }) => serve(
            state,
            socket,
            http_bind,
            canonical_origin,
            allow_non_loopback,
            metrics,
            ServeShutdown::Signals,
        ),
        Some(Command::Reconcile { state, socket }) => {
            let runtime = wg_basic::management::ManagementRuntime::open(&state, &socket)
                .map_err(|error| error.to_string())?;
            match runtime
                .reconcile_current()
                .map_err(|error| error.to_string())?
            {
                // An installation with no managed interface is a normal empty
                // state, not a failure.
                None => println!("no managed interface; nothing to reconcile"),
                Some(outcome) => println!(
                    "generation {} -> {} ({:?})",
                    outcome.applied_generation,
                    if outcome.converged {
                        "converged"
                    } else {
                        "not converged"
                    },
                    outcome.disposition
                ),
            }
            Ok(())
        }
        Some(Command::System { action }) => match action {
            SystemCommand::Install { candidate, helper } => {
                let candidate = match candidate {
                    Some(path) => path,
                    None => wg_basic::distribution::current_executable()
                        .map_err(|_| "could not identify the running executable".to_owned())?,
                };
                // The pinned helper is a macOS deployment artifact; the Linux
                // systemd layout has no helper.
                let _ = helper;
                wg_basic::distribution::install_local(&candidate)
            }
            SystemCommand::Status => {
                if nix::unistd::Uid::effective().is_root() {
                    wg_basic::distribution::install_status()
                } else {
                    Err("system status requires effective root because the installation receipt is root-only; no automatic sudo is performed".into())
                }
            }
            SystemCommand::Uninstall => wg_basic::distribution::uninstall_local(),
        },
        Some(Command::Update { action }) => {
            match action {
                UpdateCommand::Check => {
                    if nix::unistd::Uid::effective().is_root() {
                        wg_basic::update::check()
                    } else {
                        Err("update check requires effective root because it validates the root-only installation receipt; no automatic sudo is performed".into())
                    }
                }
                UpdateCommand::Run => {
                    if nix::unistd::Uid::effective().is_root() {
                        wg_basic::update::apply()
                    } else {
                        Err(
                            "system update requires effective root; no automatic sudo is performed"
                                .into(),
                        )
                    }
                }
                UpdateCommand::Recover => {
                    if nix::unistd::Uid::effective().is_root() {
                        wg_basic::update::recover()
                    } else {
                        Err("update recovery requires effective root; no automatic sudo is performed".into())
                    }
                }
            }
        }
        Some(Command::Health { state, socket }) => {
            let runtime = wg_basic::management::ManagementRuntime::open(&state, &socket)
                .map_err(|error| error.to_string())?;
            // The health projection carries categories only, never receipts.
            println!(
                "{}",
                serde_json::to_string_pretty(&runtime.health())
                    .map_err(|_| "could not format management health".to_owned())?
            );
            Ok(())
        }
        Some(Command::Doctor {
            state,
            socket,
            json,
            allow_warnings,
            http_bind,
            canonical_origin,
            allow_non_loopback,
        }) => {
            #[cfg(all(target_os = "linux", feature = "update-test-fixtures"))]
            delay_fixture_candidate_doctor_start(&state)?;
            let (mut checks, state_snapshot) = doctor_state_checks(&state);
            match request(&socket, RequestOperation::InspectCapabilities, 2) {
                Ok(ResponseBody::Capabilities(snapshot)) => {
                    let netd_ready =
                        snapshot.runtime_directory_safe && snapshot.cap_net_admin == Some(true);
                    checks.push(wg_basic::doctor::DoctorCheck::new(
                        wg_basic::doctor::DoctorCheckId::Netd,
                        if netd_ready {
                            wg_basic::doctor::DoctorDisposition::Pass
                        } else {
                            wg_basic::doctor::DoctorDisposition::Fail
                        },
                        if netd_ready {
                            "netd answered and its runtime/capability checks passed"
                        } else {
                            "netd runtime directory or CAP_NET_ADMIN check failed"
                        },
                        format!(
                            "uid {}; gid {}; CAP_NET_ADMIN {}; runtime directory {}; kernel {} ({})",
                            snapshot.effective_uid,
                            snapshot.effective_gid,
                            snapshot.cap_net_admin.map_or("unknown", |value| if value { "present" } else { "absent" }),
                            if snapshot.runtime_directory_safe { "safe" } else { "unsafe" },
                            snapshot.kernel_release.as_deref().unwrap_or("unknown"),
                            snapshot.architecture,
                        ),
                        if netd_ready { "none" } else { "review netd privilege and runtime-directory ownership/mode" },
                    ));
                }
                _ => checks.push(wg_basic::doctor::DoctorCheck::new(
                    wg_basic::doctor::DoctorCheckId::Netd,
                    wg_basic::doctor::DoctorDisposition::Unknown,
                    "netd capability state is unavailable",
                    "no safe capability response was received",
                    "start netd and verify its socket path and peer permissions",
                )),
            }
            if let Some(snapshot) = state_snapshot.as_ref() {
                append_network_plan_checks(&mut checks, &socket, snapshot);
                append_forwarding_check(&mut checks, snapshot);
                append_ipv6_forwarding_check(&mut checks, snapshot);
            } else {
                checks.push(wg_basic::doctor::DoctorCheck::new(
                    wg_basic::doctor::DoctorCheckId::NetworkOwnership,
                    wg_basic::doctor::DoctorDisposition::Unknown,
                    "managed network ownership has not been inspected",
                    "a validated state snapshot is unavailable",
                    "resolve the state diagnostic first, then rerun doctor",
                ));
                checks.push(wg_basic::doctor::DoctorCheck::new(
                    wg_basic::doctor::DoctorCheckId::Forwarding,
                    wg_basic::doctor::DoctorDisposition::Unknown,
                    "forwarding requirement is unknown",
                    "the state snapshot is unavailable",
                    "resolve the state diagnostic first, then rerun doctor",
                ));
                checks.push(wg_basic::doctor::DoctorCheck::new(
                    wg_basic::doctor::DoctorCheckId::Ipv6Forwarding,
                    wg_basic::doctor::DoctorDisposition::Unknown,
                    "IPv6 forwarding requirement is unknown",
                    "the state snapshot is unavailable",
                    "resolve the state diagnostic first, then rerun doctor",
                ));
            }
            let lease = wg_basic::state::ServiceLease::is_held(&state);
            checks.push(wg_basic::doctor::DoctorCheck::new(
                wg_basic::doctor::DoctorCheckId::ServiceLease,
                match lease {
                    Ok(true) => wg_basic::doctor::DoctorDisposition::Warn,
                    Ok(false) => wg_basic::doctor::DoctorDisposition::Pass,
                    Err(_) => wg_basic::doctor::DoctorDisposition::Unknown,
                },
                match lease {
                    Ok(true) => "a serve process currently holds the state lease",
                    Ok(false) => "the state service lease is free",
                    Err(_) => "the state service lease could not be inspected safely",
                },
                "advisory lock state was checked without trusting PID metadata",
                "stop the active serve process before offline maintenance",
            ));
            if let Some(bind) = http_bind {
                use wg_basic::http::ServeConfig;
                let valid = match (canonical_origin.as_deref(), allow_non_loopback) {
                    (Some(origin), false) => ServeConfig::behind_https_proxy(
                        state.clone(),
                        socket.clone(),
                        &bind,
                        origin,
                    )
                    .is_ok(),
                    (Some(origin), true) => ServeConfig::acknowledged_off_host(
                        state.clone(),
                        socket.clone(),
                        &bind,
                        origin,
                    )
                    .is_ok(),
                    (None, false) => ServeConfig::new(state.clone(), socket.clone(), &bind).is_ok(),
                    _ => false,
                };
                checks.push(match valid {
                    true => wg_basic::doctor::DoctorCheck::new(
                        wg_basic::doctor::DoctorCheckId::HttpPolicy,
                        wg_basic::doctor::DoctorDisposition::Pass,
                        "HTTP bind and origin policy are valid",
                        "same ServeConfig policy as serve",
                        "none",
                    ),
                    false => wg_basic::doctor::DoctorCheck::new(
                        wg_basic::doctor::DoctorCheckId::HttpPolicy,
                        wg_basic::doctor::DoctorDisposition::Fail,
                        "HTTP bind and origin policy are invalid",
                        "ServeConfig rejected the supplied policy",
                        "correct the bind/origin and exposure acknowledgement",
                    ),
                });
            }
            let report = wg_basic::doctor::DoctorReport::new(checks);
            wg_basic::operational::emit(
                "doctor.completed",
                wg_basic::operational::Severity::Info,
                "doctor",
                "diagnose",
                "report_ready",
                None,
                state_snapshot
                    .as_ref()
                    .map(|s| s.metadata.desired_generation.to_storage() as u64),
                Some("checks"),
            );
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|_| "could not format diagnostic report")?
                );
            } else {
                print!("{}", report.render_human());
            }
            let exit_code = report.exit_code_allowing_warnings(allow_warnings);
            std::process::exit(exit_code);
        }
        Some(Command::Netd {
            socket,
            allowed_uids,
            allowed_users,
        }) => {
            #[cfg(all(target_os = "linux", feature = "update-test-fixtures"))]
            fail_fixture_netd_start()?;
            let mut policy = AuthorizationPolicy::current_user_and_root();
            policy.extend(allowed_uids);
            let resolved = wg_basic::distribution::resolve_allowed_user_uids(&allowed_users)
                .map_err(|_| "could not resolve a configured local netd user".to_owned())?;
            policy.extend(resolved);
            let shutdown = Arc::new(AtomicBool::new(false));
            let Some(server) = bind_privileged_socket(socket.as_path(), policy, &shutdown)? else {
                // The daemon was asked to stop while it was still starting up.
                // The socket it had just created is released; nothing is
                // claimed to have started.
                return Ok(());
            };
            wg_basic::operational::emit(
                "netd.started",
                wg_basic::operational::Severity::Info,
                "netd",
                "startup",
                "ready",
                None,
                None,
                Some("uds_listener"),
            );
            let result = server
                .run_until_shutdown(&shutdown)
                .map_err(|_| "netd listener stopped after a runtime error".to_owned());
            wg_basic::operational::emit(
                "netd.stopping",
                wg_basic::operational::Severity::Info,
                "netd",
                "shutdown",
                if result.is_ok() {
                    "graceful"
                } else {
                    "runtime_error"
                },
                None,
                None,
                Some("uds_listener"),
            );
            result
        }
        Some(Command::Admin { action }) => run_admin_action(action),
        Some(Command::State { action }) => run_state_action(action),
        Some(Command::Network { action }) => run_network_action(action),
    }
}

/// Runs the local administrator credential surface.
///
/// This path does not go through the worker: it is a one-shot operator command
/// that opens the store directly, before any service is running. It still obeys
/// the two rules that matter -- the password arrives only on stdin, and nothing
/// here ever prints a verifier or a token.
///
/// Portable: the same credential surface runs on Darwin; it never
/// touches the kernel.
fn run_admin_action(action: AdminAction) -> Result<(), String> {
    use wg_basic::management;

    match action {
        AdminAction::SetPassword {
            username,
            password_stdin,
            state,
        } => {
            if !password_stdin {
                return Err(
                    "--password-stdin is required: a password is never read from an argument \
                     or from the environment"
                        .to_owned(),
                );
            }
            let password = read_password_from_stdin()?;
            let status = management::set_password_at(&state, &username, &password)
                .map_err(|error| error.to_string())?;
            println!(
                "administrator `{}` enabled; {} live session(s) remain",
                status.username, status.live_sessions
            );
            Ok(())
        }
        AdminAction::Status { state } => {
            match management::status_at(&state).map_err(|error| error.to_string())? {
                Some(status) => println!(
                    "administrator `{}` ({}) {}; {} live session(s)",
                    status.username,
                    status.principal_id,
                    if status.enabled {
                        "enabled"
                    } else {
                        "disabled"
                    },
                    status.live_sessions
                ),
                None => println!("no local administrator has been provisioned"),
            }
            Ok(())
        }
    }
}

/// Performs only read-only checks. In particular this deliberately avoids
/// `StateStore::open`, whose normal contract is to apply pending migrations.
///
/// Portable: immutable SQLite inspection runs on Darwin unchanged.
fn doctor_state_checks(
    path: &std::path::Path,
) -> (
    Vec<wg_basic::doctor::DoctorCheck>,
    Option<wg_basic::state::StateDiagnostic>,
) {
    use wg_basic::doctor::{DoctorCheck, DoctorCheckId as Id, DoctorDisposition as D};

    let mut checks = Vec::new();
    let version = rusqlite::Connection::open_in_memory().and_then(|connection| {
        connection.query_row("SELECT sqlite_version(), sqlite_source_id()", [], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
    });
    let (version_text, source_id) =
        version.unwrap_or_else(|_| ("unknown".into(), "unavailable".into()));
    let sqlite_ok = wg_basic::doctor::sqlite_version_at_least(&version_text, (3, 51, 3));
    checks.push(DoctorCheck::new(
        Id::Sqlite,
        if sqlite_ok { D::Pass } else { D::Fail },
        if sqlite_ok {
            "bundled SQLite runtime meets the WAL safety floor"
        } else {
            "SQLite runtime is below the supported WAL safety floor"
        },
        format!("SQLite {version_text}; source {source_id}"),
        if sqlite_ok {
            "none"
        } else {
            "use the bundled SQLite runtime at version 3.51.3 or newer"
        },
    ));

    let inspection = wg_basic::state::inspect_readonly(path);
    let snapshot = inspection.as_ref().ok();
    let missing = std::fs::symlink_metadata(path)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
    let busy = matches!(&inspection, Err(wg_basic::state::StateError::Busy));
    checks.push(match snapshot {
        Some(_) => DoctorCheck::new(
            Id::State,
            D::Pass,
            "state file passed immutable ownership, integrity, and schema checks",
            "quick_check, foreign-key check, and typed snapshot validation passed",
            "none",
        ),
        None if missing => DoctorCheck::new(
            Id::State,
            D::Warn,
            "state database is not initialized",
            "configured path does not exist",
            "initialize the state database with the documented setup flow",
        ),
        None if busy => DoctorCheck::new(
            Id::State,
            D::Unknown,
            "state has live WAL sidecars and cannot be inspected immutably",
            "immutable inspection refuses to ignore WAL contents",
            "stop the management service and rerun doctor",
        ),
        None => DoctorCheck::new(
            Id::State,
            D::Fail,
            "state database failed a read-only safety or validation check",
            "path ownership, schema, integrity, or typed state validation failed",
            "correct state ownership or restore a verified backup",
        ),
    });
    if let Some(snapshot) = snapshot.as_ref() {
        checks.push(DoctorCheck::new(
            Id::State,
            D::Pass,
            "authoritative state decoded and validated read-only",
            format!(
                "schema {}; installation {}; desired generation {}",
                snapshot.schema_version,
                snapshot.metadata.installation_id,
                snapshot.metadata.desired_generation
            ),
            "none",
        ));
        checks.push(DoctorCheck::new(
            Id::Product,
            D::Pass,
            "desired and product snapshots decoded and validated",
            format!(
                "{} managed interface(s); {} client(s)",
                snapshot.desired.state.interfaces.len(),
                snapshot.product.clients.len()
            ),
            "none",
        ));
        let no_managed_interfaces = snapshot.desired.state.interfaces.is_empty();
        let converged = no_managed_interfaces
            || snapshot.convergence.last_converged_generation
                == Some(snapshot.metadata.desired_generation);
        checks.push(DoctorCheck::new(
            Id::Convergence,
            if converged { D::Pass } else { D::Warn },
            if no_managed_interfaces {
                "no managed interface is configured; network convergence is not required"
            } else if converged {
                "current desired generation has convergence evidence"
            } else {
                "current desired generation lacks convergence evidence"
            },
            format!(
                "desired {}; attempted {:?}; converged {:?}; outcome {}",
                snapshot.metadata.desired_generation,
                snapshot.convergence.last_attempted_generation,
                snapshot.convergence.last_converged_generation,
                snapshot
                    .convergence
                    .last_outcome
                    .as_deref()
                    .unwrap_or("none")
            ),
            if converged {
                "none"
            } else {
                "start netd and management service, then inspect the reconcile result"
            },
        ));
        let unsafe_artifact = snapshot
            .recovery_artifacts
            .iter()
            .any(|artifact| artifact.present && !artifact.safe);
        let artifacts = snapshot
            .recovery_artifacts
            .iter()
            .filter(|artifact| artifact.present)
            .map(|artifact| format!("v{}", artifact.source_schema))
            .collect::<Vec<_>>()
            .join(", ");
        checks.push(DoctorCheck::new(
            Id::RecoveryArtifacts,
            if unsafe_artifact { D::Fail } else { D::Pass },
            if unsafe_artifact { "a recovery artifact has unsafe path, owner, or mode" } else { "automatic recovery artifacts are safe" },
            if artifacts.is_empty() { "no pre-migration snapshots found".to_owned() } else { format!("pre-migration snapshots: {artifacts}") },
            if unsafe_artifact { "inspect the specific pre-migration snapshot and restore safe ownership/mode without deleting it" } else { "none" },
        ));
    }
    (checks, inspection.ok())
}

/// Records both backend observations as unknown when netd returned no
/// successful aggregate plan. Both rows are always emitted so doctor never
/// silently omits a backend check.
fn append_unknown_backend_checks(checks: &mut Vec<wg_basic::doctor::DoctorCheck>) {
    use wg_basic::doctor::{DoctorCheck, DoctorCheckId as Id, DoctorDisposition as D};
    for id in [Id::Rtnetlink, Id::Nftables] {
        checks.push(DoctorCheck::new(
            id,
            D::Unknown,
            "read-only backend probe did not complete",
            "aggregate plan request returned no successful plan",
            "resolve the network plan issue and rerun doctor",
        ));
    }
}

/// Portable: the same plan-only request runs on Darwin; without netd
/// it reports Unknown rather than converging.
fn append_network_plan_checks(
    checks: &mut Vec<wg_basic::doctor::DoctorCheck>,
    socket: &std::path::Path,
    snapshot: &wg_basic::state::StateDiagnostic,
) {
    use wg_basic::doctor::{DoctorCheck, DoctorCheckId as Id, DoctorDisposition as D};
    use wg_basic::protocol::{RequestOperation, ResponseBody};

    let intents = match wg_basic::management::project_diagnostic_intents(
        snapshot.metadata.installation_id,
        snapshot.desired.generation,
        &snapshot.desired.state,
        &snapshot.product,
    ) {
        Ok(intents) => intents,
        Err(_) => {
            checks.push(DoctorCheck::new(
                Id::NetworkOwnership,
                D::Fail,
                "desired network intent could not be projected",
                "typed desired/product state failed projection validation",
                "correct the desired network configuration before applying it",
            ));
            return;
        }
    };
    if intents.is_empty() {
        for (id, name) in [
            (Id::NetworkOwnership, "network ownership"),
            (Id::Rtnetlink, "RTNETLINK"),
            (Id::WireGuard, "WireGuard"),
            (Id::Nftables, "nftables"),
        ] {
            checks.push(DoctorCheck::new(
                id,
                D::Pass,
                format!("{name} probe is not required for an empty installation"),
                "no managed network interface is configured",
                "none",
            ));
        }
        return;
    };

    for (index, intent) in intents.into_iter().enumerate() {
        let request_base = 3 + (index as u64) * 2;
        let interface = intent.desired_interface.interface.clone();
        let dataplane_protocol = intent.desired_interface.dataplane_protocol;
        let protocol_label = dataplane_label(dataplane_protocol);
        let intended_port = intent
            .desired_interface
            .wireguard
            .as_ref()
            .map(|wireguard| wireguard.listen_port);
        match wg_basic::protocol::request(
            socket,
            RequestOperation::PlanInstallationNetworkIntent { intent },
            request_base,
        ) {
            Ok(ResponseBody::InstallationNetworkPlanned(plan)) => {
                append_plan_outcome(checks, &plan);
                #[cfg(target_os = "macos")]
                append_routed_lan_check(checks, &plan);
                #[cfg(target_os = "macos")]
                append_gateway_check(checks, &plan);
                checks.push(DoctorCheck::new(
                    Id::Rtnetlink,
                    D::Pass,
                    "bounded RTNETLINK observation completed through the aggregate plan",
                    "plan-only request observed managed link/address/route state",
                    "none",
                ));
                checks.push(DoctorCheck::new(
                    Id::Nftables,
                    D::Pass,
                    "read-only nftables plan completed",
                    "the aggregate planner completed its table observation without applying",
                    "none",
                ));
            }
            Err(error) => {
                let protocol_error = error
                    .get_ref()
                    .and_then(|source| source.downcast_ref::<wg_basic::protocol::ProtocolError>())
                    .copied();
                let conflict = protocol_error == Some(wg_basic::protocol::ProtocolError::Conflict);
                let invalid =
                    protocol_error == Some(wg_basic::protocol::ProtocolError::InvalidInput);
                checks.push(DoctorCheck::new(
                Id::NetworkOwnership,
                if conflict || invalid { D::Fail } else { D::Unknown },
                if conflict {
                    "network plan found an ownership conflict"
                } else if invalid {
                    "network plan rejected the desired state"
                } else {
                    "network plan could not complete"
                },
                match protocol_error {
                    Some(wg_basic::protocol::ProtocolError::Conflict) => "netd returned a typed ownership conflict",
                    Some(wg_basic::protocol::ProtocolError::InvalidInput) => "netd refused the typed desired intent",
                    Some(wg_basic::protocol::ProtocolError::UnsupportedBackend) => "a required backend is unsupported",
                    Some(wg_basic::protocol::ProtocolError::PermissionDenied | wg_basic::protocol::ProtocolError::Unauthorized) => "netd denied the diagnostic peer",
                    _ => "no classified plan result was received",
                },
                if conflict {
                    "inspect and resolve the foreign network resource manually; doctor did not mutate it"
                } else if invalid {
                    "correct the desired network state and rerun doctor"
                } else {
                    "check netd availability and permissions, then rerun doctor"
                },
            ));
                append_unknown_backend_checks(checks);
            }
            _ => {
                checks.push(DoctorCheck::new(
                    Id::NetworkOwnership,
                    D::Unknown,
                    "netd returned an unexpected plan response",
                    "response did not match the requested aggregate plan operation",
                    "check protocol compatibility and rerun doctor",
                ));
                append_unknown_backend_checks(checks);
            }
        }
        match wg_basic::protocol::request(
            socket,
            RequestOperation::ObserveWireGuardDevice {
                interface,
                dataplane_protocol,
            },
            request_base + 1,
        ) {
            Ok(ResponseBody::WireGuardDevice(device)) => {
                checks.push(DoctorCheck::new(
                    Id::WireGuard,
                    D::Pass,
                    format!("{protocol_label} Generic Netlink observation succeeded"),
                    format!(
                        "managed interface observed; listen port {:?}",
                        device.listen_port
                    ),
                    "none",
                ));
                append_listen_port_check(checks, intended_port, device.listen_port, protocol_label);
            }
            _ => {
                checks.push(DoctorCheck::new(
                    Id::WireGuard,
                    D::Unknown,
                    format!("{protocol_label} device observation is unavailable"),
                    format!(
                        "the interface is absent or the {protocol_label} Generic Netlink probe did not complete"
                    ),
                    format!(
                        "check netd and kernel {protocol_label} support; ownership planning remains read-only"
                    ),
                ));
                append_listen_port_check(checks, intended_port, None, protocol_label);
            }
        }
    }
}

/// Portable: plan-outcome rendering is backend-agnostic.
fn append_plan_outcome(
    checks: &mut Vec<wg_basic::doctor::DoctorCheck>,
    plan: &wg_basic::protocol::InstallationNetworkPlanBody,
) {
    use wg_basic::doctor::{DoctorCheck, DoctorCheckId as Id, DoctorDisposition as D};
    let interface_actions = plan.interface_plan.actions.len();
    let firewall_actions = plan.firewall_plan.actions.len();
    let changed = interface_actions + firewall_actions > 0;
    checks.push(DoctorCheck::new(
        Id::NetworkOwnership,
        if changed { D::Warn } else { D::Pass },
        if changed {
            "owned network drift is repairable by normal reconciliation"
        } else {
            "managed network state is converged"
        },
        format!(
            "{} interface action(s); {} firewall action(s); no apply was requested",
            interface_actions, firewall_actions
        ),
        if changed {
            "run the normal management reconciliation after reviewing the planned changes"
        } else {
            "none"
        },
    ));
}

/// Renders the routed-LAN prerequisite verdict.
///
/// The verdict is the whole point of the routed-LAN contract: each reason
/// names a different missing prerequisite, so the operator is told what to
/// fix rather than that "routed LAN" is unavailable.
#[cfg(target_os = "macos")]
fn append_routed_lan_check(
    checks: &mut Vec<wg_basic::doctor::DoctorCheck>,
    plan: &wg_basic::protocol::InstallationNetworkPlanBody,
) {
    use wg_basic::doctor::{DoctorCheck, DoctorCheckId as Id, DoctorDisposition as D};
    use wg_basic::firewall::RoutedLanVerdict;

    let Some(verdict) = plan.firewall_plan.routed_lan else {
        return;
    };
    // The rules travel as structured data on the check, not inside the
    // bounded evidence string: a routed LAN's rule set outgrows the bound,
    // and a truncated rule is not a rule an operator can install.
    let rules = plan.firewall_plan.required_filter_rules.clone();
    let rule_count = rules.len();
    let (disposition, summary, evidence, remediation) = match verdict {
        RoutedLanVerdict::Ready => (
            D::Pass,
            "the routed-LAN prerequisites are in place".to_owned(),
            "host forwarding is enabled, the operator filter is attached and matches, and the routes are proven"
                .to_owned(),
            "none".to_owned(),
        ),
        RoutedLanVerdict::ForwardingDisabled => (
            D::Fail,
            "host forwarding is not enabled for a family this policy requires".to_owned(),
            "read-only host forwarding observation did not show the required family as enabled"
                .to_owned(),
            "enable the host's global IPv4 or IPv6 forwarding through host configuration; wg-basic never writes it"
                .to_owned(),
        ),
        RoutedLanVerdict::FilterMissing => (
            D::Fail,
            "the operator-managed filter is absent or is not attached".to_owned(),
            format!(
                "the installation anchor was not observed as attached to the main filter ruleset; {rule_count} rules must be installed"
            ),
            "install the rules shown above in the installation anchor and attach that anchor from your own pf configuration"
                .to_owned(),
        ),
        RoutedLanVerdict::FilterDrift => (
            D::Fail,
            "the operator-managed filter does not match the rendered policy".to_owned(),
            format!("the filter does not match the {rule_count} rules that must be installed"),
            "reinstall the rules shown above in the installation anchor; wg-basic never repairs a drifted filter"
                .to_owned(),
        ),
        RoutedLanVerdict::MissingReturnRoute => (
            D::Fail,
            "no observed route carries traffic back to the tunnel pool".to_owned(),
            "the managed tunnel's pool has no route scoped to the managed device".to_owned(),
            "restore the managed pool route, and make sure the upstream router routes the pool back to this host"
                .to_owned(),
        ),
        RoutedLanVerdict::RouteConflict => (
            D::Fail,
            "a foreign or ambiguous route covers an approved destination".to_owned(),
            "more than one route claims an approved destination prefix".to_owned(),
            "remove the competing route, or narrow the approved destinations to the prefix this host routes"
                .to_owned(),
        ),
        RoutedLanVerdict::UnsupportedTopology => (
            D::Fail,
            "the approved destinations are not reachable through the declared egress interface"
                .to_owned(),
            "no specific route reaches an approved destination, or only the default route does"
                .to_owned(),
            "install a specific route for each approved destination through the declared egress interface; wg-basic never takes over the default route"
                .to_owned(),
        ),
        RoutedLanVerdict::TunnelUnavailable => (
            D::Warn,
            "the managed tunnel is not up, so its filter cannot be proven".to_owned(),
            "no managed tunnel device is registered for this installation".to_owned(),
            "start the managed network, then rerun doctor".to_owned(),
        ),
    };
    checks.push(
        DoctorCheck::new(Id::RoutedLan, disposition, summary, evidence, remediation)
            .with_required_filter_rules(rules),
    );
}

/// Renders the gateway prerequisite verdict.
///
/// The gateway is the one mode the product writes for, so its check names the
/// administrator's PF attachment exactly: the three lines, and the fact that
/// the anchor file has to exist before the parent is loaded, because a
/// `load anchor` line naming a missing file makes the host's whole
/// packet-filter configuration fail to load.
#[cfg(target_os = "macos")]
fn append_gateway_check(
    checks: &mut Vec<wg_basic::doctor::DoctorCheck>,
    plan: &wg_basic::protocol::InstallationNetworkPlanBody,
) {
    use wg_basic::doctor::{DoctorCheck, DoctorCheckId as Id, DoctorDisposition as D};
    use wg_basic::firewall::{
        anchor_file_path, anchor_name, operator_attachment, FirewallActionKind, GatewayVerdict,
    };

    let Some(verdict) = plan.firewall_plan.gateway else {
        return;
    };
    let anchor = anchor_name(plan.installation_id);
    let path = anchor_file_path(&anchor);
    let attachment = operator_attachment(&anchor, &path.to_string_lossy());
    let requires_nat = plan.firewall_plan.gateway_requires_nat;
    let lines = if requires_nat {
        attachment.lines().join("; ")
    } else {
        [
            attachment.filter_anchor.as_str(),
            attachment.load_anchor.as_str(),
        ]
        .join("; ")
    };
    let rule_classes = if requires_nat {
        "both rule classes"
    } else {
        "the filter rule class"
    };
    let attachment_evidence = if requires_nat {
        "both the filter table's parent and the NAT table's parent"
    } else {
        "the filter table's parent"
    };
    let remediation_instruction = if requires_nat {
        "add the nat-anchor line in the translation section of /etc/pf.conf and the anchor and load anchor lines at the end"
    } else {
        "add the anchor and load anchor lines at the end of /etc/pf.conf"
    };
    let pending_install = plan
        .firewall_plan
        .actions
        .contains(&FirewallActionKind::InstallManagedPfAnchor);
    let (disposition, summary, evidence, remediation) = match verdict {
        GatewayVerdict::Ready if pending_install => (
            D::Pass,
            "the gateway prerequisites are in place and the managed anchor is ready to install"
                .to_owned(),
            format!(
                "host forwarding is enabled, the administrator's parent invokes the installation anchor in {rule_classes}, and the anchor is absent or product-owned"
            ),
            "none".to_owned(),
        ),
        GatewayVerdict::Ready => (
            D::Pass,
            "the gateway prerequisites are in place".to_owned(),
            format!(
                "host forwarding is enabled, the administrator's parent invokes the installation anchor in {rule_classes}, and the anchor's rules match the rendered policy"
            ),
            "none".to_owned(),
        ),
        GatewayVerdict::ForwardingDisabled => (
            D::Fail,
            "host forwarding is not enabled for a family this policy requires".to_owned(),
            "read-only host forwarding observation did not show the required family as enabled"
                .to_owned(),
            "enable the host's global IPv4 or IPv6 forwarding through host configuration; wg-basic never writes it"
                .to_owned(),
        ),
        GatewayVerdict::AttachmentMissing => (
            D::Fail,
            format!(
                "the administrator's PF configuration does not invoke the installation anchor in {rule_classes}"
            ),
            format!(
                "the installation anchor was not observed as invoked by {attachment_evidence}; the lines are: {lines}"
            ),
            format!(
                "create {} first, then {remediation_instruction}, then run pfctl -f /etc/pf.conf",
                path.display()
            ),
        ),
        GatewayVerdict::FilterDrift => (
            D::Fail,
            "the managed anchor's filter rules do not match the rendered policy".to_owned(),
            "the installation anchor holds filter rules the product did not render".to_owned(),
            "remove the foreign rules from the installation anchor; wg-basic never repairs a drifted anchor by guessing"
                .to_owned(),
        ),
        GatewayVerdict::NatDrift => (
            D::Fail,
            "the managed anchor's NAT rules do not match the rendered policy".to_owned(),
            "the installation anchor holds translation rules the product did not render".to_owned(),
            "remove the foreign translation rules from the installation anchor; an anchor that translates traffic the policy never approved is drift"
                .to_owned(),
        ),
        GatewayVerdict::AnchorConflict => (
            D::Fail,
            "the installation anchor file or loaded rules belong to somebody else".to_owned(),
            "the anchor file exists without the product's ownership marker, or the anchor holds rules without a product-owned marker file"
                .to_owned(),
            format!(
                "inspect {} and the loaded anchor {}; move or clear the foreign file and unload foreign rules, then rerun doctor",
                path.display(),
                anchor
            ),
        ),
        GatewayVerdict::TunnelUnavailable => (
            D::Warn,
            "the managed tunnel is not up, so its anchor cannot be proven".to_owned(),
            "no managed tunnel device is registered for this installation".to_owned(),
            "start the managed network, then rerun doctor".to_owned(),
        ),
        GatewayVerdict::ApplyRefused => (
            D::Fail,
            "the host's packet filter could not be read".to_owned(),
            "the packet filter's state could not be observed, so the gateway's convergence cannot be claimed"
                .to_owned(),
            "run doctor with the privileges required to read the host's packet filter"
                .to_owned(),
        ),
    };
    checks.push(DoctorCheck::new(
        Id::Gateway,
        disposition,
        summary,
        evidence,
        remediation,
    ));
}

/// The operator-facing name for a dataplane protocol.
fn dataplane_label(protocol: wg_basic::domain::DataplaneProtocol) -> &'static str {
    match protocol {
        wg_basic::domain::DataplaneProtocol::WireGuard => "WireGuard",
        wg_basic::domain::DataplaneProtocol::AmneziaWireGuard => "AmneziaWG",
    }
}

/// Portable: listen-port comparison is backend-agnostic.
fn append_listen_port_check(
    checks: &mut Vec<wg_basic::doctor::DoctorCheck>,
    intended: Option<u16>,
    observed: Option<u16>,
    protocol_label: &str,
) {
    use wg_basic::doctor::{DoctorCheck, DoctorCheckId as Id, DoctorDisposition as D};
    let (disposition, summary, evidence, remediation): (D, String, String, String) =
        match (intended, observed) {
            (Some(wanted), Some(actual)) if wanted == actual => (
                D::Pass,
                format!("owned {protocol_label} interface uses the configured listen port"),
                format!("configured and observed UDP port {wanted}"),
                "none".to_owned(),
            ),
            (Some(wanted), Some(actual)) => (
                D::Warn,
                "managed listen port differs from desired state".to_owned(),
                format!("configured UDP port {wanted}; observed {actual}"),
                "review the desired configuration and reconcile through wg-basic".to_owned(),
            ),
            (Some(wanted), None) => (
                D::Unknown,
                "listen-port availability is ambiguous".to_owned(),
                format!("configured UDP port {wanted}; no active managed interface was observed"),
                format!(
                    "check other host UDP/{protocol_label} users manually; doctor did not bind or mutate the port"
                ),
            ),
            _ => (
                D::Unknown,
                "no configured listen port was available to check".to_owned(),
                format!("desired state has no active {protocol_label} listen-port value"),
                format!(
                    "review server configuration if this installation should expose {protocol_label}"
                ),
            ),
        };
    checks.push(DoctorCheck::new(
        Id::ListenPort,
        disposition,
        summary,
        evidence,
        remediation,
    ));
}

#[cfg(target_os = "linux")]
fn classify_ipv4_forwarding(
    required: bool,
    value: Result<String, std::io::Error>,
) -> (
    wg_basic::doctor::DoctorDisposition,
    &'static str,
    String,
    &'static str,
) {
    use wg_basic::doctor::DoctorDisposition as D;
    match (required, value) {
        (false, Ok(setting)) => (
            D::Pass,
            "IPv4 forwarding is not required by desired state",
            format!("read-only procfs value {}", setting.trim()),
            "none",
        ),
        (true, Ok(setting)) => match setting.trim() {
            "1" => (
                D::Pass,
                "required IPv4 forwarding is enabled",
                "read-only procfs value 1".to_owned(),
                "none",
            ),
            "0" => (
                D::Fail,
                "desired network policy requires IPv4 forwarding, but it is disabled",
                "read-only procfs value 0".to_owned(),
                "enable IPv4 forwarding through host configuration; doctor did not write the setting",
            ),
            other => (
                D::Unknown,
                "IPv4 forwarding state could not be determined",
                format!("read-only procfs value {other:?} is not 0 or 1"),
                "inspect the host IPv4 forwarding setting and correct it if needed",
            ),
        },
        (_, Err(_)) => (
            D::Unknown,
            "IPv4 forwarding state could not be read",
            "the expected procfs setting is unavailable".to_owned(),
            "run doctor on the Linux host that owns the WireGuard network",
        ),
    }
}

#[cfg(target_os = "linux")]
fn append_forwarding_check(
    checks: &mut Vec<wg_basic::doctor::DoctorCheck>,
    snapshot: &wg_basic::state::StateDiagnostic,
) {
    use wg_basic::doctor::{DoctorCheck, DoctorCheckId as Id};
    let required = snapshot
        .desired
        .state
        .network_policy
        .as_ref()
        .is_some_and(|policy| policy.ipv4_forwarding_required);
    let value = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward");
    let (disposition, summary, evidence, remediation) = classify_ipv4_forwarding(required, value);
    checks.push(DoctorCheck::new(
        Id::Forwarding,
        disposition,
        summary,
        evidence,
        remediation,
    ));
}

/// Darwin IPv4 forwarding check: no `/proc` read, no sysctl mutation.
/// Reports Unknown when forwarding is required and Pass only when nothing is
/// required.
#[cfg(target_os = "macos")]
fn append_forwarding_check(
    checks: &mut Vec<wg_basic::doctor::DoctorCheck>,
    snapshot: &wg_basic::state::StateDiagnostic,
) {
    use wg_basic::doctor::{DoctorCheck, DoctorCheckId as Id, DoctorDisposition as D};
    let required = snapshot
        .desired
        .state
        .network_policy
        .as_ref()
        .is_some_and(|policy| policy.ipv4_forwarding_required);
    let (disposition, summary, evidence, remediation) = match required {
        false => (
            D::Pass,
            "IPv4 forwarding is not required by desired state",
            "no forwarding observation required".to_owned(),
            "none",
        ),
        true => (
            D::Unknown,
            "IPv4 forwarding requirement cannot be verified on Darwin",
            "this doctor check does not observe Darwin forwarding".to_owned(),
            "no Darwin gateway support is claimed; Linux remains canonical",
        ),
    };
    checks.push(DoctorCheck::new(
        Id::Forwarding,
        disposition,
        summary,
        evidence,
        remediation,
    ));
}

#[cfg(target_os = "linux")]
fn append_ipv6_forwarding_check(
    checks: &mut Vec<wg_basic::doctor::DoctorCheck>,
    snapshot: &wg_basic::state::StateDiagnostic,
) {
    use wg_basic::doctor::{DoctorCheck, DoctorCheckId as Id, DoctorDisposition as D};
    let required = snapshot
        .desired
        .state
        .network_policy
        .as_ref()
        .is_some_and(|policy| policy.ipv6_forwarding_required);
    let value = required.then(|| std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding"));
    let (disposition, summary, evidence, remediation) = match (required, value) {
        (false, _) => (
            D::Pass,
            "IPv6 forwarding is not required by desired state",
            "no forwarding observation required".to_owned(),
            "none",
        ),
        (true, Some(Ok(setting))) if setting.trim() == "1" => (
            D::Pass,
            "required global IPv6 forwarding is enabled",
            "read-only procfs value 1".to_owned(),
            "none",
        ),
        (true, Some(Ok(setting))) if setting.trim() == "0" => (
            D::Fail,
            "desired network policy requires IPv6 forwarding, but it is disabled",
            "read-only global procfs value 0".to_owned(),
            "enable IPv6 forwarding through wg-basic policy or host configuration; the global setting remains enabled after network disable",
        ),
        (true, Some(Ok(_))) | (true, Some(Err(_))) | (true, None) => (
            D::Unknown,
            "IPv6 forwarding state could not be read",
            "the expected global procfs setting is unavailable".to_owned(),
            "run doctor on the Linux host that owns the WireGuard network",
        ),
    };
    checks.push(DoctorCheck::new(
        Id::Ipv6Forwarding,
        disposition,
        summary,
        evidence,
        remediation,
    ));
}

/// Darwin IPv6 forwarding check: same fail-closed posture as IPv4.
/// No `/proc` read; required forwarding reports Unknown.
#[cfg(target_os = "macos")]
fn append_ipv6_forwarding_check(
    checks: &mut Vec<wg_basic::doctor::DoctorCheck>,
    snapshot: &wg_basic::state::StateDiagnostic,
) {
    use wg_basic::doctor::{DoctorCheck, DoctorCheckId as Id, DoctorDisposition as D};
    let required = snapshot
        .desired
        .state
        .network_policy
        .as_ref()
        .is_some_and(|policy| policy.ipv6_forwarding_required);
    let (disposition, summary, evidence, remediation) = match required {
        false => (
            D::Pass,
            "IPv6 forwarding is not required by desired state",
            "no forwarding observation required".to_owned(),
            "none",
        ),
        true => (
            D::Unknown,
            "IPv6 forwarding requirement cannot be verified on Darwin",
            "this doctor check does not observe Darwin forwarding".to_owned(),
            "no Darwin gateway support is claimed; Linux remains canonical",
        ),
    };
    checks.push(DoctorCheck::new(
        Id::Ipv6Forwarding,
        disposition,
        summary,
        evidence,
        remediation,
    ));
}

#[cfg(target_os = "windows")]
fn append_forwarding_check(
    checks: &mut Vec<wg_basic::doctor::DoctorCheck>,
    snapshot: &wg_basic::state::StateDiagnostic,
) {
    use wg_basic::doctor::{DoctorCheck, DoctorCheckId as Id, DoctorDisposition as D};
    let required = snapshot
        .desired
        .state
        .network_policy
        .as_ref()
        .is_some_and(|policy| policy.ipv4_forwarding_required);
    let value = wg_basic_win32_sys::ipv4_forwarding_enabled().ok();
    let (disposition, summary, evidence, remediation) = match (required, value) {
        (false, _) => (
            D::Pass,
            "IPv4 forwarding is not required by desired state",
            "no forwarding change required".to_owned(),
            "none",
        ),
        (true, Some(true)) => (
            D::Pass,
            "required IPv4 forwarding is enabled",
            "IPEnableRouter is 1".to_owned(),
            "none",
        ),
        (true, Some(false)) => (
            D::Fail,
            "desired network policy requires IPv4 forwarding, but it is disabled",
            "IPEnableRouter is 0".to_owned(),
            "apply the gateway policy; doctor did not write the setting",
        ),
        (true, None) => (
            D::Unknown,
            "IPv4 forwarding state could not be read",
            "IPEnableRouter was not readable".to_owned(),
            "run doctor on the Windows Server host that owns the tunnel",
        ),
    };
    checks.push(DoctorCheck::new(
        Id::Forwarding,
        disposition,
        summary,
        evidence,
        remediation,
    ));
}

#[cfg(target_os = "windows")]
fn append_ipv6_forwarding_check(
    checks: &mut Vec<wg_basic::doctor::DoctorCheck>,
    snapshot: &wg_basic::state::StateDiagnostic,
) {
    use wg_basic::doctor::{DoctorCheck, DoctorCheckId as Id, DoctorDisposition as D};
    let required = snapshot
        .desired
        .state
        .network_policy
        .as_ref()
        .is_some_and(|policy| policy.ipv6_forwarding_required);
    let (disposition, summary, evidence) = if required {
        (
            D::Unknown,
            "IPv6 forwarding is not observed on this Windows target",
            "IPv6 forwarding is left unchanged",
        )
    } else {
        (
            D::Pass,
            "IPv6 forwarding is not required by desired state",
            "no IPv6 forwarding observation required",
        )
    };
    checks.push(DoctorCheck::new(
        Id::Ipv6Forwarding,
        disposition,
        summary,
        evidence,
        "none",
    ));
}

#[cfg(target_os = "windows")]
fn run_windows(command: Option<Command>) -> Result<(), String> {
    match command {
        None => {
            println!(
                "wg-basic {}: use --help for runtime roles",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
        Some(Command::Serve {
            state,
            socket,
            http_bind,
            canonical_origin,
            allow_non_loopback,
            metrics,
        }) => wg_basic_win32_sys::run_service_or_interactive(
            wg_basic::platform::windows::SERVE_SERVICE,
            move |control| {
                serve(
                    state,
                    socket,
                    http_bind,
                    canonical_origin,
                    allow_non_loopback,
                    metrics,
                    ServeShutdown::Service(control),
                )
            },
        ),
        Some(Command::Reconcile { state, socket }) => {
            let runtime = wg_basic::management::ManagementRuntime::open(&state, &socket)
                .map_err(|error| error.to_string())?;
            match runtime
                .reconcile_current()
                .map_err(|error| error.to_string())?
            {
                None => println!("no managed interface; nothing to reconcile"),
                Some(outcome) => println!(
                    "generation {} -> {} ({:?})",
                    outcome.applied_generation,
                    if outcome.converged {
                        "converged"
                    } else {
                        "not converged"
                    },
                    outcome.disposition
                ),
            }
            Ok(())
        }
        Some(Command::System { action }) => match action {
            SystemCommand::Install { candidate, helper } => {
                let candidate = match candidate {
                    Some(path) => path,
                    None => std::env::current_exe()
                        .map_err(|_| "could not identify the running executable".to_owned())?,
                };
                let dll = helper.ok_or_else(|| {
                    "Windows installation requires the pinned wireguard.dll; pass --helper PATH"
                        .to_owned()
                })?;
                let status = wg_basic::windows_install::install(&candidate, &dll)?;
                println!(
                    "sku_ok={} serve_registered={} netd_registered={} serve_is_administrator={} receipt_valid={} receipt_version={} pipe_present={}",
                    status.sku_ok,
                    status.serve_registered,
                    status.netd_registered,
                    status.serve_is_administrator,
                    status.receipt_valid,
                    status.receipt_version.as_deref().unwrap_or("none"),
                    status.pipe_present
                );
                Ok(())
            }
            SystemCommand::Status => {
                let status = wg_basic::windows_install::status()?;
                println!(
                    "sku_ok={} serve_registered={} netd_registered={} serve_is_administrator={} receipt_valid={} receipt_version={} pipe_present={}",
                    status.sku_ok,
                    status.serve_registered,
                    status.netd_registered,
                    status.serve_is_administrator,
                    status.receipt_valid,
                    status.receipt_version.as_deref().unwrap_or("none"),
                    status.pipe_present
                );
                Ok(())
            }
            SystemCommand::Uninstall => wg_basic::windows_install::uninstall(),
        },
        Some(Command::Update { .. }) => Err(
            "self-update is not part of the Windows Server installation; the Linux updater is unchanged"
                .into(),
        ),
        Some(Command::Health { state, socket }) => {
            let runtime = wg_basic::management::ManagementRuntime::open(&state, &socket)
                .map_err(|error| error.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&runtime.health())
                    .map_err(|_| "could not format management health".to_owned())?
            );
            Ok(())
        }
        Some(Command::Doctor {
            state,
            socket,
            json,
            allow_warnings,
            http_bind,
            canonical_origin,
            allow_non_loopback,
        }) => {
            use wg_basic::protocol::{request, RequestOperation, ResponseBody};
            let (mut checks, state_snapshot) = doctor_state_checks(&state);
            match request(&socket, RequestOperation::InspectCapabilities, 2) {
                Ok(ResponseBody::Capabilities(snapshot)) => {
                    let netd_ready = snapshot.runtime_directory_safe;
                    checks.push(wg_basic::doctor::DoctorCheck::new(
                        wg_basic::doctor::DoctorCheckId::Netd,
                        if netd_ready {
                            wg_basic::doctor::DoctorDisposition::Pass
                        } else {
                            wg_basic::doctor::DoctorDisposition::Fail
                        },
                        if netd_ready {
                            "netd answered and its runtime-directory check passed"
                        } else {
                            "netd answered but its runtime-directory check failed"
                        },
                        format!(
                            "runtime directory {}; wireguard {:?}; kernel {}",
                            if snapshot.runtime_directory_safe {
                                "safe"
                            } else {
                                "unsafe"
                            },
                            snapshot.wireguard_control,
                            snapshot.kernel_release.as_deref().unwrap_or("unknown"),
                        ),
                        if netd_ready {
                            "none"
                        } else {
                            "review netd runtime-directory ownership and ACL"
                        },
                    ));
                }
                _ => checks.push(wg_basic::doctor::DoctorCheck::new(
                    wg_basic::doctor::DoctorCheckId::Netd,
                    wg_basic::doctor::DoctorDisposition::Unknown,
                    "netd capability state is unavailable",
                    "no safe capability response was received",
                    "start wg-basic-netd and verify the pipe and the serve account",
                )),
            }
            if let Some(snapshot) = state_snapshot.as_ref() {
                append_network_plan_checks(&mut checks, &socket, snapshot);
                append_forwarding_check(&mut checks, snapshot);
                append_ipv6_forwarding_check(&mut checks, snapshot);
            } else {
                checks.push(wg_basic::doctor::DoctorCheck::new(
                    wg_basic::doctor::DoctorCheckId::NetworkOwnership,
                    wg_basic::doctor::DoctorDisposition::Unknown,
                    "managed network ownership has not been inspected",
                    "a validated state snapshot is unavailable",
                    "resolve the state diagnostic first, then rerun doctor",
                ));
                checks.push(wg_basic::doctor::DoctorCheck::new(
                    wg_basic::doctor::DoctorCheckId::Forwarding,
                    wg_basic::doctor::DoctorDisposition::Unknown,
                    "forwarding requirement is unknown",
                    "the state snapshot is unavailable",
                    "resolve the state diagnostic first, then rerun doctor",
                ));
                checks.push(wg_basic::doctor::DoctorCheck::new(
                    wg_basic::doctor::DoctorCheckId::Ipv6Forwarding,
                    wg_basic::doctor::DoctorDisposition::Unknown,
                    "IPv6 forwarding requirement is unknown",
                    "the state snapshot is unavailable",
                    "resolve the state diagnostic first, then rerun doctor",
                ));
            }
            let lease = wg_basic::state::ServiceLease::is_held(&state);
            checks.push(wg_basic::doctor::DoctorCheck::new(
                wg_basic::doctor::DoctorCheckId::ServiceLease,
                match lease {
                    Ok(true) => wg_basic::doctor::DoctorDisposition::Warn,
                    Ok(false) => wg_basic::doctor::DoctorDisposition::Pass,
                    Err(_) => wg_basic::doctor::DoctorDisposition::Unknown,
                },
                match lease {
                    Ok(true) => "a serve process currently holds the state lease",
                    Ok(false) => "the state service lease is free",
                    Err(_) => "the state service lease could not be inspected safely",
                },
                "advisory lock state was checked without trusting PID metadata",
                "stop the active serve process before offline maintenance",
            ));
            if let Some(bind) = http_bind {
                use wg_basic::http::ServeConfig;
                let valid = match (canonical_origin.as_deref(), allow_non_loopback) {
                    (Some(origin), false) => {
                        ServeConfig::behind_https_proxy(state.clone(), socket.clone(), &bind, origin)
                            .is_ok()
                    }
                    (Some(origin), true) => {
                        ServeConfig::acknowledged_off_host(state.clone(), socket.clone(), &bind, origin)
                            .is_ok()
                    }
                    (None, false) => ServeConfig::new(state.clone(), socket.clone(), &bind).is_ok(),
                    _ => false,
                };
                checks.push(match valid {
                    true => wg_basic::doctor::DoctorCheck::new(
                        wg_basic::doctor::DoctorCheckId::HttpPolicy,
                        wg_basic::doctor::DoctorDisposition::Pass,
                        "HTTP bind and origin policy are valid",
                        "same ServeConfig policy as serve",
                        "none",
                    ),
                    false => wg_basic::doctor::DoctorCheck::new(
                        wg_basic::doctor::DoctorCheckId::HttpPolicy,
                        wg_basic::doctor::DoctorDisposition::Fail,
                        "HTTP bind and origin policy are invalid",
                        "ServeConfig rejected the supplied policy",
                        "correct the bind/origin and exposure acknowledgement",
                    ),
                });
            }
            let report = wg_basic::doctor::DoctorReport::new(checks);
            wg_basic::operational::emit(
                "doctor.completed",
                wg_basic::operational::Severity::Info,
                "doctor",
                "diagnose",
                "report_ready",
                None,
                state_snapshot
                    .as_ref()
                    .map(|s| s.metadata.desired_generation.to_storage() as u64),
                Some("checks"),
            );
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|_| "could not format diagnostic report")?
                );
            } else {
                print!("{}", report.render_human());
            }
            let exit_code = report.exit_code_allowing_warnings(allow_warnings);
            std::process::exit(exit_code);
        }
        Some(Command::Netd {
            socket,
            allowed_uids,
            allowed_users,
        }) => run_windows_netd(socket, allowed_uids, allowed_users),
        Some(Command::Admin { action }) => run_admin_action(action),
        Some(Command::State { action }) => run_state_action(action),
        Some(Command::Network { action }) => run_network_action(action),
    }
}

#[cfg(target_os = "windows")]
fn run_windows_netd(
    socket: std::path::PathBuf,
    allowed_uids: Vec<u32>,
    allowed_users: Vec<String>,
) -> Result<(), String> {
    wg_basic_win32_sys::run_service_or_interactive(
        wg_basic::platform::windows::NETD_SERVICE,
        move |control| {
            use std::sync::atomic::Ordering;
            use std::sync::Arc;
            if !allowed_uids.is_empty() {
                return Err("--allow-uid is rejected on Windows; pass --allow-user".into());
            }
            let account = match allowed_users.as_slice() {
                [only] => only.as_str(),
                _ => {
                    return Err("netd requires exactly one --allow-user, the serve account".into());
                }
            };
            let policy = wg_basic::protocol::AuthorizationPolicy::for_account(account)
                .map_err(|error| error.to_string())?;
            let shutdown = control.stop_flag();
            if !control.is_service() {
                let signal_shutdown = Arc::clone(&shutdown);
                ctrlc::set_handler(move || {
                    signal_shutdown.store(true, Ordering::Release);
                })
                .map_err(|_| "could not install graceful shutdown handler".to_owned())?;
            }
            let server = wg_basic::protocol::SocketServer::bind(&socket, policy)
                .map_err(|error| error.to_string())?;
            // A service reports ready only after the pipe is bound, so an SCM
            // start that returns has a listener behind it.
            control.mark_running();
            wg_basic::operational::emit(
                "netd.started",
                wg_basic::operational::Severity::Info,
                "netd",
                "startup",
                "ready",
                None,
                None,
                Some("pipe_listener"),
            );
            let result = server
                .run_until_shutdown(&shutdown)
                .map_err(|_| "netd listener stopped after a runtime error".to_owned());
            wg_basic::operational::emit(
                "netd.stopping",
                wg_basic::operational::Severity::Info,
                "netd",
                "shutdown",
                if result.is_ok() {
                    "graceful"
                } else {
                    "runtime_error"
                },
                None,
                None,
                Some("pipe_listener"),
            );
            result
        },
    )
}

/// Reads a password from standard input, trimming one trailing newline
/// (`\n`, plus an optional preceding `\r`).
///
/// Only the trailing newline a terminal or `echo` adds is removed; every other
/// byte is preserved, because a silently altered password is a credential the
/// operator did not choose and would have to debug by guessing. A password that
/// genuinely ends in a newline can still be supplied through a pipe that does not
/// append one.
///
/// Portable: stdin-only secrets hold on every OS; never argv/env.
fn read_password_from_stdin() -> Result<String, String> {
    use std::io::Read as _;

    let mut bytes = Vec::new();
    std::io::stdin()
        .read_to_end(&mut bytes)
        .map_err(|_| "could not read the password from standard input".to_owned())?;
    trim_stdin_password(bytes)
}

/// Trims at most one trailing newline (`\n`, plus an optional preceding `\r`).
///
/// Every other byte is preserved: a CR without an LF is part of the password.
fn trim_stdin_password(mut bytes: Vec<u8>) -> Result<String, String> {
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    String::from_utf8(bytes)
        .map_err(|_| "the password on standard input is not valid UTF-8".to_owned())
}

/// How `serve` learns that it should stop.
///
/// Unix roles install the console signal handler. A Windows role runs under
/// the Service Control Manager (or its interactive fallback), whose stop flag
/// the SCM control handler sets.
#[cfg(not(target_os = "windows"))]
enum ServeShutdown {
    Signals,
}

#[cfg(target_os = "windows")]
enum ServeShutdown {
    Service(wg_basic_win32_sys::ServiceControl),
}

/// Installs the process's console-signal shutdown handler.
///
/// The architecture guard counts handler installations in this file: the
/// portable serve role and the two privileged netd roles. A Windows service is
/// stopped by the SCM instead, so only its interactive fallback and the Unix
/// roles install this handler.
fn install_shutdown_handler(on_signal: impl Fn() + Send + 'static) -> Result<(), String> {
    ctrlc::set_handler(on_signal)
        .map_err(|_| "could not install graceful shutdown handler".to_owned())
}

/// Runs the unprivileged management service role.
///
/// The Unix signal is delivered by a one-shot rather than an `AtomicBool` so
/// the ordering — stop accepting, drain, stop the worker, release the store —
/// lives in one place instead of being re-implemented here. A Windows service
/// polls the SCM stop flag instead; the lifecycle ordering is the same.
///
/// Portable: the same loopback management surface runs on Darwin;
/// startup reconciliation reports backend-unavailable degradation instead of
/// claiming convergence.
fn serve(
    state: PathBuf,
    socket: PathBuf,
    http_bind: String,
    canonical_origin: Option<String>,
    allow_non_loopback: bool,
    metrics: bool,
    shutdown: ServeShutdown,
) -> Result<(), String> {
    use wg_basic::http::ServeConfig;

    #[cfg(all(target_os = "linux", feature = "update-test-fixtures"))]
    fail_fixture_candidate_start()?;

    // Three shapes, and only three. Each is chosen by what the operator stated,
    // never inferred:
    //
    //   * a canonical HTTPS origin → a loopback listener behind a TLS proxy;
    //   * an acknowledged routable bind → the operator has said the exposure;
    //   * neither → the default loopback deployment, which is the only shape
    //     that is correct without anyone having to decide anything.
    let config = match (canonical_origin.as_deref(), allow_non_loopback) {
        (Some(origin), false) => {
            let parsed = wg_basic::http::CanonicalOrigin::parse(origin)
                .map_err(|error| error.to_string())?;
            if !parsed.scheme.is_secure() {
                return Err(format!(
                    "`{origin}` is not an https origin, and the listener is loopback. Either drop \
                     --canonical-origin to use the loopback origin, or pass \
                     --allow-non-loopback to say the bind is routable."
                ));
            }
            ServeConfig::behind_https_proxy(state, socket, &http_bind, origin)
                .map_err(|error| error.to_string())?
        }
        (Some(origin), true) => {
            ServeConfig::acknowledged_off_host(state, socket, &http_bind, origin)
                .map_err(|error| error.to_string())?
        }
        (None, true) => {
            return Err(
                "--allow-non-loopback also needs --canonical-origin, so there is something to \
                 check Host and Origin against."
                    .to_owned(),
            );
        }
        (None, false) => {
            ServeConfig::new(state, socket, &http_bind).map_err(|error| error.to_string())?
        }
    }
    .with_metrics_enabled(metrics);
    let _lease = wg_basic::state::ServiceLease::acquire(&config.state_path)
        .map_err(|error| error.to_string())?;
    #[cfg(not(target_os = "windows"))]
    {
        let _ = shutdown;
        let (signal, wait) = tokio::sync::oneshot::channel::<()>();
        // The handler may fire more than once, so the sender lives behind a
        // mutex: the first Ctrl-C consumes it, and later ones find nothing to
        // do.
        let signal = std::sync::Mutex::new(Some(signal));
        install_shutdown_handler(move || {
            if let Ok(mut slot) = signal.lock() {
                if let Some(sender) = slot.take() {
                    let _ = sender.send(());
                }
            }
        })?;
        wg_basic::http::run_blocking_publishing(
            config,
            async move {
                wait.await.ok();
            },
            |_| {},
        )
        .map_err(|error| error.to_string())?;
    }
    #[cfg(target_os = "windows")]
    {
        let ServeShutdown::Service(control) = shutdown;
        if !control.is_service() {
            // A console Ctrl-C is not an SCM stop request, so the interactive
            // fallback still hears it through the signal handler.
            let stop = control.stop_flag();
            install_shutdown_handler(move || {
                stop.store(true, std::sync::atomic::Ordering::Release);
            })?;
        }
        let stop = control.stop_flag();
        let ready = control.clone();
        wg_basic::http::run_blocking_publishing(
            config,
            async move {
                while !stop.load(std::sync::atomic::Ordering::Acquire) {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            },
            move |_report| ready.mark_running(),
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "update-test-fixtures"))]
fn fail_fixture_candidate_start() -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    let marker =
        std::path::Path::new(wg_basic::distribution::STATE_DIR).join(".update-fixture-fail-start");
    let metadata = match std::fs::symlink_metadata(&marker) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("fixture startup marker is unsafe".into()),
    };
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.mode() & 0o777 != 0o600
    {
        return Err("fixture startup marker is unsafe".into());
    }
    let version =
        std::fs::read_to_string(&marker).map_err(|_| "fixture startup marker cannot be read")?;
    if version.trim() == wg_basic::release::PACKAGE_VERSION {
        return Err("test fixture requested candidate startup failure".into());
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "update-test-fixtures"))]
fn delay_fixture_candidate_doctor_start(state: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    let marker = state
        .parent()
        .ok_or("fixture state path has no parent")?
        .join(".update-fixture-start-timeout");
    let metadata = match std::fs::symlink_metadata(&marker) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("fixture startup timeout marker is unsafe".into()),
    };
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() > 128
    {
        return Err("fixture startup timeout marker is unsafe".into());
    }
    let version = std::fs::read_to_string(marker)
        .map_err(|_| "fixture startup timeout marker cannot be read")?;
    if version.trim() == wg_basic::release::PACKAGE_VERSION {
        std::thread::sleep(std::time::Duration::from_secs(32));
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "update-test-fixtures"))]
fn fail_fixture_netd_start() -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    // `/run/wg-basic` is a systemd RuntimeDirectory and is removed when netd
    // stops during update. Keep this fixture-only switch outside that tree so
    // it persists across the candidate stop/start boundary.
    let marker = std::path::Path::new("/run/.wg-basic-update-fixture-fail-netd");
    let metadata = match std::fs::symlink_metadata(marker) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("fixture network startup marker is unsafe".into()),
    };
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o777 != 0o644
    {
        return Err("fixture network startup marker is unsafe".into());
    }
    let version = std::fs::read_to_string(marker)
        .map_err(|_| "fixture network startup marker cannot be read")?;
    if version.trim() == wg_basic::release::PACKAGE_VERSION {
        return Err("test fixture requested network service startup failure".into());
    }
    Ok(())
}

/// Runs the state-focused operator surface.
///
/// None of these paths ever contacts the kernel, and none of them prints row
/// contents. A backup is a second copy of the VPN secrets, and the output says
/// so rather than leaving the operator to guess.
fn run_state_action(action: StateCommand) -> Result<(), String> {
    use wg_basic::state::{restore, validate_candidate, verify_candidate_readonly, StateStore};

    match action {
        StateCommand::Init { state } => {
            if state.exists() {
                let store = StateStore::open(&state).map_err(|error| error.to_string())?;
                println!(
                    "state ready: {} (schema {})",
                    store.path().display(),
                    store.schema_version().map_err(|error| error.to_string())?
                );
            } else {
                let store = StateStore::initialize(&state).map_err(|error| error.to_string())?;
                println!("state initialized: {}", store.path().display());
            }
            Ok(())
        }
        StateCommand::Status { state } => {
            let store = StateStore::open(&state).map_err(|error| error.to_string())?;
            let metadata = store
                .installation_metadata()
                .map_err(|error| error.to_string())?;
            let convergence = store.convergence().map_err(|error| error.to_string())?;
            let schema_version = store.schema_version().map_err(|error| error.to_string())?;
            let integrity = store
                .integrity_verdict()
                .map_err(|error| error.to_string())?;
            println!("database:           {}", store.path().display());
            println!("schema version:     {schema_version}");
            println!("installation id:    {}", metadata.installation_id);
            println!("desired generation: {}", metadata.desired_generation);
            println!(
                "last attempted:     {}",
                convergence
                    .last_attempted_generation
                    .map_or_else(|| "none".to_owned(), |g| g.to_string())
            );
            println!(
                "last converged:     {}",
                convergence
                    .last_converged_generation
                    .map_or_else(|| "none".to_owned(), |g| g.to_string())
            );
            println!(
                "last outcome:       {}",
                convergence.last_outcome.as_deref().unwrap_or("none")
            );
            println!(
                "integrity:          {}",
                if integrity.quick_check_ok {
                    "ok"
                } else {
                    "failed"
                }
            );
            println!(
                "foreign keys:       {}",
                if integrity.foreign_keys_ok {
                    "ok"
                } else {
                    "failed"
                }
            );
            println!("\nThis projection never includes private or preshared keys.");
            Ok(())
        }
        StateCommand::Identity { state } => {
            let identity = wg_basic::state::inspect_identity_readonly(&state)
                .map_err(|error| format!("state identity could not be read: {error}"))?;
            println!(
                "{}",
                serde_json::to_string(&identity)
                    .map_err(|_| "could not format state identity".to_owned())?
            );
            Ok(())
        }
        StateCommand::Backup { destination, state } => {
            let _maintenance = wg_basic::state::MaintenanceLease::shared(&state)
                .map_err(|error| error.to_string())?;
            let store = StateStore::open(&state).map_err(|error| error.to_string())?;
            let receipt = store
                .backup(&destination)
                .map_err(|error| error.to_string())?;
            wg_basic::operational::emit(
                "state.backup_completed",
                wg_basic::operational::Severity::Info,
                "operator",
                "backup",
                "verified",
                None,
                Some(receipt.generation.to_storage() as u64),
                Some("promotion"),
            );
            println!(
                "backup complete: {} (generation {}, schema version {})",
                receipt.destination.display(),
                receipt.generation,
                receipt.schema_version
            );
            println!("installation id:    {}", receipt.installation_id);
            println!("\nThis file contains VPN private and preshared keys.");
            println!("Store it as securely as the live state database and never commit it.");
            Ok(())
        }
        StateCommand::Restore { candidate, state } => {
            // Validate first and report clearly, then install. The library
            // repeats the validation internally before replacing anything, so
            // this early check is a better error message, not the safety net.
            validate_candidate(&candidate).map_err(|error| error.to_string())?;
            let receipt = restore(&candidate, &state).map_err(|error| error.to_string())?;
            wg_basic::operational::emit(
                "state.restore_completed",
                wg_basic::operational::Severity::Info,
                "operator",
                "restore",
                "installed",
                None,
                Some(receipt.generation.to_storage() as u64),
                Some("replacement"),
            );
            println!(
                "restored: {} (generation {}, schema version {})",
                receipt.target.display(),
                receipt.generation,
                receipt.schema_version
            );
            println!("installation id:    {}", receipt.installation_id);
            if let Some(previous) = &receipt.previous_retained_at {
                println!("previous database retained at: {}", previous.display());
            }
            println!("\nRestore did not touch the kernel. Start the management service to");
            println!("reconcile the restored desired state.");
            println!("A restored database is not authority over unrelated host state:");
            println!("startup still fails closed on foreign or untagged resources.");
            Ok(())
        }
        StateCommand::Verify { candidate } => {
            let result =
                verify_candidate_readonly(&candidate).map_err(|error| error.to_string())?;
            println!("candidate:          {}", result.path.display());
            println!("installation id:    {}", result.installation_id);
            println!("desired generation: {}", result.generation);
            println!("schema version:     {}", result.schema_version);
            println!(
                "integrity:          {}",
                if result.integrity_ok { "ok" } else { "failed" }
            );
            println!(
                "foreign keys:       {}",
                if result.foreign_keys_ok {
                    "ok"
                } else {
                    "failed"
                }
            );
            println!("would migrate:      {}", result.would_migrate);
            println!("too new:            {}", result.too_new);
            println!("warning: this candidate contains VPN private and preshared keys");
            Ok(())
        }
        StateCommand::Purge {
            confirm_installation_id,
            dry_run,
            state,
            socket,
        } => purge_state(state, socket, confirm_installation_id, dry_run),
    }
}

/// Portable: purge preconditions run on Darwin; without netd the
/// plan-only probe fails closed and purge is refused rather than converging.
fn purge_state(
    state: PathBuf,
    socket: PathBuf,
    confirmation: wg_basic::domain::InstallationId,
    dry_run: bool,
) -> Result<(), String> {
    use wg_basic::{
        management::project_diagnostic_intents,
        protocol::{request, RequestOperation, ResponseBody},
        state::{inspect_readonly, MaintenanceLease, ServiceLease},
    };
    let lease = ServiceLease::acquire(&state).map_err(|error| error.to_string())?;
    let _maintenance = MaintenanceLease::exclusive(&state).map_err(|error| error.to_string())?;
    let snapshot = inspect_readonly(&state).map_err(|error| error.to_string())?;
    if snapshot.metadata.installation_id != confirmation {
        return Err("installation ID confirmation does not match this state".to_owned());
    }
    let mut unmet = Vec::new();
    if snapshot.desired.state.interfaces.is_empty() {
        unmet.push("a configured server is required");
    } else if snapshot.desired.state.interfaces.iter().any(|interface| {
        snapshot
            .product
            .network_operational_enabled
            .get(&interface.id)
            .copied()
            .unwrap_or(true)
    }) {
        unmet.push("network must be disabled");
    }
    if snapshot.convergence.last_converged_generation != Some(snapshot.desired.generation) {
        unmet.push("the current desired generation must be recorded as converged");
    }
    if !unmet.is_empty() {
        if dry_run {
            let paths = purge_paths(&state, snapshot.schema_version)?;
            print_purge_report(&state, snapshot.metadata.installation_id, &paths, &unmet);
        }
        return Err(unmet.join("; "));
    }
    let intents = project_diagnostic_intents(
        snapshot.metadata.installation_id,
        snapshot.desired.generation,
        &snapshot.desired.state,
        &snapshot.product,
    )
    .map_err(|_| "disabled desired state could not be projected".to_owned())?;
    if intents.is_empty() {
        return Err("disabled network intent is unavailable".to_owned());
    }
    for (index, intent) in intents.into_iter().enumerate() {
        let planned = request(
            &socket,
            RequestOperation::PlanInstallationNetworkIntent { intent },
            19 + index as u64,
        );
        let plan = match planned {
            Ok(ResponseBody::InstallationNetworkPlanned(plan)) => plan,
            Ok(_) | Err(_) => {
                let unmet = ["netd did not prove owned network resources are absent"];
                if dry_run {
                    let paths = purge_paths(&state, snapshot.schema_version)?;
                    print_purge_report(&state, snapshot.metadata.installation_id, &paths, &unmet);
                }
                return Err(unmet[0].to_owned());
            }
        };
        if !plan.interface_plan.actions.is_empty() || !plan.firewall_plan.actions.is_empty() {
            let unmet = ["the fresh netd plan still contains owned network changes"];
            if dry_run {
                let paths = purge_paths(&state, snapshot.schema_version)?;
                print_purge_report(&state, snapshot.metadata.installation_id, &paths, &unmet);
            }
            return Err(
                "netd plan still contains owned network changes; reconcile and retry".to_owned(),
            );
        }
    }
    let paths = purge_paths(&state, snapshot.schema_version)?;
    print_purge_report(&state, snapshot.metadata.installation_id, &paths, &[]);
    if dry_run {
        println!("dry run: no paths removed");
        return Ok(());
    }
    for path in paths {
        match std::fs::symlink_metadata(&path) {
            Ok(_) if wg_basic::state::secret_file_owned_here(&path) => {
                std::fs::remove_file(&path)
                    .map_err(|_| format!("could not safely remove {}", path.display()))?;
            }
            Ok(_) => return Err(format!("unsafe purge artifact: {}", path.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(format!(
                    "could not inspect purge artifact: {}",
                    path.display()
                ))
            }
        }
    }
    drop(lease);
    println!("purge complete; the advisory lease file was preserved to prevent lock-inode races");
    Ok(())
}

/// Portable: purge reporting is backend-agnostic.
fn print_purge_report(
    state: &std::path::Path,
    installation_id: wg_basic::domain::InstallationId,
    paths: &[PathBuf],
    unmet: &[&str],
) {
    println!("installation id: {installation_id}");
    println!("network state:   operational flag inspected; see preconditions");
    println!("preconditions:");
    if unmet.is_empty() {
        println!("  all passed");
    } else {
        for requirement in unmet {
            println!("  unmet: {requirement}");
        }
    }
    println!("removal paths:");
    for path in paths {
        println!("  {}", path.display());
    }
    let lease = wg_basic::state::ServiceLease::path_for_state(state)
        .map(|path| path.display().to_string())
        .unwrap_or_else(|_| "state service lease path unavailable".to_owned());
    println!("preserved paths:");
    println!("  {lease} (kept to prevent lock-inode races)");
    let maintenance = wg_basic::state::MaintenanceLease::path_for_state(state)
        .map(|path| path.display().to_string())
        .unwrap_or_else(|_| "state maintenance lease path unavailable".to_owned());
    println!("  {maintenance} (kept to coordinate online backups)");
    println!("  other files in the state directory, including operator backups/configuration");
}

/// Portable: purge path enumeration uses Unix metadata on both OSes.
fn push_sidecar_paths(paths: &mut Vec<PathBuf>, base: &std::path::Path) {
    for suffix in ["-wal", "-shm"] {
        let mut name = base.as_os_str().to_os_string();
        name.push(suffix);
        paths.push(PathBuf::from(name));
    }
}

fn purge_paths(state: &std::path::Path, schema_version: i64) -> Result<Vec<PathBuf>, String> {
    let mut paths = vec![state.to_path_buf()];
    push_sidecar_paths(&mut paths, state);
    let retained = wg_basic::state::retained_previous_path(state);
    paths.push(retained.clone());
    // The retained previous database may carry SQLite sidecars of its own;
    // they hold committed transactions and secrets just like the main file.
    push_sidecar_paths(&mut paths, &retained);
    for source_schema in 1..schema_version {
        paths.push(wg_basic::state::recovery_snapshot_path(
            state,
            source_schema,
        ));
    }
    let parent = match state.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        Some(_) => std::path::Path::new("."),
        None => return Err("state path has no parent".to_owned()),
    };
    let file_name = state
        .file_name()
        .ok_or_else(|| "state path has no file name".to_owned())?
        .to_string_lossy();
    for entry in std::fs::read_dir(parent).map_err(|_| "state directory could not be inspected")? {
        let entry = entry.map_err(|_| "state directory entry could not be inspected")?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_staging_artifact_name(&file_name, &name) {
            paths.push(entry.path());
        }
    }
    paths.sort();
    paths.dedup();
    for path in &paths {
        if std::fs::symlink_metadata(path).is_ok() && !wg_basic::state::secret_file_owned_here(path)
        {
            return Err(format!("unsafe purge artifact: {}", path.display()));
        }
    }
    Ok(paths)
}

/// Whether a directory entry is a crash-left state staging artifact.
///
/// Recognized structured forms: the legacy PID/UUID backup and restore names,
/// the pre-migration snapshot partial (`state.db.pre-migration-v<N>.partial.<uuid>`),
/// the preserved recovery copy (`.state.db.pre-restore.prior.<uuid>`), the
/// updater's staged state copies (`.wg-basic-update-<uuid>.db` and
/// `.wg-basic-restore-<uuid>-<uuid>.db`), and each of those bases with one
/// trailing SQLite `-wal`, `-shm`, or `-journal` sidecar suffix. The directory
/// scan passes the full entry path, so sidecars are removed as well.
/// Unstructured lookalikes (including a double sidecar suffix) stay
/// unrecognized so purge refuses them rather than deleting an operator file.
fn is_staging_artifact_name(state_file_name: &str, entry_name: &str) -> bool {
    let base = ["-wal", "-shm", "-journal"]
        .iter()
        .find_map(|suffix| entry_name.strip_suffix(suffix))
        .unwrap_or(entry_name);
    let legacy = [
        format!(".{state_file_name}.backup."),
        format!(".{state_file_name}.restore."),
    ]
    .iter()
    .any(|prefix| {
        base.strip_prefix(prefix).is_some_and(|suffix| {
            (!suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit()))
                || uuid::Uuid::parse_str(suffix).is_ok()
        })
    });
    legacy
        || is_pre_migration_partial_name(state_file_name, base)
        || is_preserved_prior_name(state_file_name, base)
        || is_update_staging_name(base)
        || is_restore_staging_name(base)
}

/// Whether a directory entry is a crash-left preserved recovery copy.
///
/// `preserve_retained_previous` moves `<state>.pre-restore` and its sidecars
/// aside as `.state.db.pre-restore.prior.<uuid>` (plus `-wal`/`-shm`)
/// before replacing it. A crash between those renames can leave any subset of
/// those names behind.
fn is_preserved_prior_name(state_file_name: &str, entry_name: &str) -> bool {
    let prefix = format!(".{state_file_name}.pre-restore.prior.");
    entry_name
        .strip_prefix(&prefix)
        .is_some_and(|uuid| uuid::Uuid::parse_str(uuid).is_ok())
}

fn is_pre_migration_partial_name(state_file_name: &str, entry_name: &str) -> bool {
    let Some(rest) = entry_name.strip_prefix(&format!("{state_file_name}.pre-migration-v")) else {
        return false;
    };
    let Some((version, uuid)) = rest.split_once(".partial.") else {
        return false;
    };
    !version.is_empty()
        && version.bytes().all(|byte| byte.is_ascii_digit())
        && uuid::Uuid::parse_str(uuid).is_ok()
}

fn is_update_staging_name(entry_name: &str) -> bool {
    let Some(rest) = entry_name.strip_prefix(".wg-basic-update-") else {
        return false;
    };
    rest.strip_suffix(".db")
        .is_some_and(|transaction_id| uuid::Uuid::parse_str(transaction_id).is_ok())
}

fn is_restore_staging_name(entry_name: &str) -> bool {
    let Some(rest) = entry_name.strip_prefix(".wg-basic-restore-") else {
        return false;
    };
    let Some(rest) = rest.strip_suffix(".db") else {
        return false;
    };
    rest.len() == 73
        && rest.as_bytes()[36] == b'-'
        && rest
            .get(..36)
            .is_some_and(|transaction_id| uuid::Uuid::parse_str(transaction_id).is_ok())
        && rest
            .get(37..)
            .is_some_and(|suffix| uuid::Uuid::parse_str(suffix).is_ok())
}

/// Portable: `network status` is read-only SQLite on both OSes;
/// disable/enable commit product state and report backend-unavailable
/// degradation on Darwin instead of claiming convergence.
fn run_network_action(action: NetworkCommand) -> Result<(), String> {
    use wg_basic::state::ServiceLease;
    match action {
        NetworkCommand::Status { state } => {
            let snapshot =
                wg_basic::state::inspect_readonly(&state).map_err(|error| error.to_string())?;
            if snapshot.desired.state.interfaces.is_empty() {
                println!("no managed server is configured");
                return Ok(());
            }
            let enabled_states: Vec<bool> = snapshot
                .desired
                .state
                .interfaces
                .iter()
                .map(|interface| {
                    snapshot
                        .product
                        .network_operational_enabled
                        .get(&interface.id)
                        .copied()
                        .unwrap_or(true)
                })
                .collect();
            let network = if enabled_states.iter().all(|enabled| *enabled) {
                "enabled"
            } else if enabled_states.iter().all(|enabled| !*enabled) {
                "disabled"
            } else {
                "mixed"
            };
            let lease = match ServiceLease::is_held(&state) {
                Ok(true) => "active",
                Ok(false) => "free",
                Err(_) => "unknown",
            };
            let names = snapshot
                .desired
                .state
                .interfaces
                .iter()
                .map(|interface| interface.name.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            println!("installation id:    {}", snapshot.metadata.installation_id);
            println!("desired generation: {}", snapshot.desired.generation);
            println!("network:            {network}");
            println!(
                "last converged:     {}",
                snapshot
                    .convergence
                    .last_converged_generation
                    .map_or_else(|| "none".to_owned(), |value| value.to_string())
            );
            println!("serve lease:        {lease}");
            println!("server interface:   {names}");
            println!("configured clients: {}", snapshot.product.clients.len());
            Ok(())
        }
        NetworkCommand::Disable { state, socket } => set_network_enabled(state, socket, false),
        NetworkCommand::Enable { state, socket } => set_network_enabled(state, socket, true),
    }
}

/// Portable: product commit runs on Darwin; enforcement degrades
/// honestly without netd.
fn set_network_enabled(state: PathBuf, socket: PathBuf, enabled: bool) -> Result<(), String> {
    use wg_basic::{
        management::ManagementRuntime,
        product::ProductService,
        state::{ServiceLease, StateStore},
    };
    let _lease = ServiceLease::acquire(&state).map_err(|error| error.to_string())?;
    let store = StateStore::open(&state).map_err(|error| error.to_string())?;
    let metadata = store
        .installation_metadata()
        .map_err(|error| error.to_string())?;
    let desired = store.load().map_err(|error| error.to_string())?;
    let product = store.load_product().map_err(|error| error.to_string())?;
    if desired.state.interfaces.is_empty() {
        return Err("no managed server is configured".to_owned());
    }
    let primary_interface_id = desired.state.interfaces[0].id;
    let was_enabled = desired.state.interfaces.iter().all(|interface| {
        product
            .state
            .network_operational_enabled
            .get(&interface.id)
            .copied()
            .unwrap_or(true)
            == enabled
    });
    if was_enabled {
        println!(
            "network is already {}; no mutation was committed",
            if enabled { "enabled" } else { "disabled" }
        );
        return Ok(());
    }
    let generation = ProductService::new(&store)
        .set_network_enabled(metadata.desired_generation, enabled)
        .map_err(|error| error.to_string())?;
    drop(store);

    let outcome = match ManagementRuntime::open(&state, &socket)
        .and_then(|runtime| runtime.reconcile_after_commit(generation))
    {
        Ok(receipt) if receipt.is_enforced() => {
            println!(
                "network {} committed at generation {} and enforced",
                if enabled { "enable" } else { "disable" },
                generation
            );
            "enforced"
        }
        Ok(receipt) => {
            println!("network {} committed at generation {} but not yet enforced ({:?}); check netd and rerun `wg-basic reconcile`", if enabled { "enable" } else { "disable" }, generation, receipt.enforcement);
            "degraded"
        }
        Err(_) => {
            println!("network {} committed at generation {} but reconciliation could not be confirmed; check netd and rerun `wg-basic reconcile`", if enabled { "enable" } else { "disable" }, generation);
            "unknown"
        }
    };
    if outcome != "enforced" {
        // Committed but not confirmed enforced: record the same durable
        // degraded-enforcement evidence the worker writes for HTTP mutations.
        // The mutation is already durable, so an audit failure is not fatal.
        if let Ok(store) = StateStore::open(&state) {
            let _ = ProductService::new(&store).record_degraded_enforcement(
                None,
                primary_interface_id,
                wg_basic::product::AuditResourceKind::Server,
            );
        }
    }
    wg_basic::operational::emit(
        if enabled {
            "network.enabled"
        } else {
            "network.disabled"
        },
        if outcome == "enforced" {
            wg_basic::operational::Severity::Info
        } else {
            wg_basic::operational::Severity::Warn
        },
        "operator",
        if enabled { "enable" } else { "disable" },
        outcome,
        None,
        Some(generation.to_storage() as u64),
        Some("reconcile"),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn stdin_password_trimming_keeps_a_lone_trailing_carriage_return() {
        assert_eq!(
            trim_stdin_password(b"secret\r".to_vec()).unwrap(),
            "secret\r"
        );
        assert_eq!(
            trim_stdin_password(b"secret\r\n".to_vec()).unwrap(),
            "secret"
        );
        assert_eq!(trim_stdin_password(b"secret\n".to_vec()).unwrap(), "secret");
        assert_eq!(trim_stdin_password(b"secret".to_vec()).unwrap(), "secret");
        assert_eq!(
            trim_stdin_password(b"secret\n\n".to_vec()).unwrap(),
            "secret\n"
        );
    }

    #[test]
    fn cli_defaults_match_the_platform_bindings() {
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            assert_eq!(DEFAULT_SOCKET, "/run/wg-basic/netd.sock");
            assert_eq!(DEFAULT_STATE, wg_basic::state::DEFAULT_STATE_PATH);
        }
        #[cfg(target_os = "macos")]
        {
            assert_eq!(DEFAULT_SOCKET, wg_basic::launchd::SOCKET_PATH);
            assert_eq!(DEFAULT_STATE, wg_basic::launchd::STATE_PATH);
        }
        #[cfg(windows)]
        {
            assert_eq!(DEFAULT_SOCKET, wg_basic::platform::windows::DEFAULT_PIPE);
            assert_eq!(
                DEFAULT_STATE,
                wg_basic::platform::windows::DEFAULT_STATE_PATH
            );
        }
    }

    #[test]
    fn unexpected_plan_results_still_report_both_backend_checks() {
        let mut checks = Vec::new();
        append_unknown_backend_checks(&mut checks);
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0].id, wg_basic::doctor::DoctorCheckId::Rtnetlink);
        assert_eq!(checks[1].id, wg_basic::doctor::DoctorCheckId::Nftables);
        assert!(checks
            .iter()
            .all(|check| check.disposition == wg_basic::doctor::DoctorDisposition::Unknown));
    }

    #[test]
    fn cli_roles_parse_without_starting_services() {
        Cli::command().debug_assert();
        assert!(Cli::try_parse_from(["wg-basic", "serve"]).is_ok());
        assert!(Cli::try_parse_from(["wg-basic", "netd"]).is_ok());
        assert!(Cli::try_parse_from(["wg-basic", "doctor"]).is_ok());
        assert!(Cli::try_parse_from(["wg-basic", "reconcile"]).is_ok());
        assert!(Cli::try_parse_from(["wg-basic", "health"]).is_ok());
    }

    #[test]
    fn the_state_roles_require_their_paths() {
        Cli::command().debug_assert();
        assert!(Cli::try_parse_from(["wg-basic", "state", "status"]).is_ok());
        assert!(Cli::try_parse_from(["wg-basic", "state", "backup", "/tmp/x.db"]).is_ok());
        assert!(Cli::try_parse_from(["wg-basic", "state", "restore", "/tmp/x.db"]).is_ok());
        // Backup and restore name a file; there is no implicit destination.
        assert!(Cli::try_parse_from(["wg-basic", "state", "backup"]).is_err());
        assert!(Cli::try_parse_from(["wg-basic", "state", "restore"]).is_err());
        assert!(Cli::try_parse_from(["wg-basic", "state"]).is_err());
    }

    /// The state surface must never be a general SQL or shell escape hatch.
    #[test]
    fn the_state_cli_offers_no_sql_or_shell_access() {
        let help = Cli::command().render_long_help().to_string();
        let state_help = help
            .split("state")
            .nth(1)
            .expect("the state command group is documented");
        for forbidden in ["sql", "sqlite", "query", "exec", "shell"] {
            assert!(
                !state_help.to_lowercase().contains(forbidden),
                "state CLI must not advertise {forbidden}"
            );
        }
    }

    #[test]
    fn purge_recognizes_pid_and_uuid_staging_artifacts() {
        let uuid = uuid::Uuid::new_v4().to_string();
        let second_uuid = uuid::Uuid::new_v4().to_string();
        for suffix in ["1234", uuid.as_str()] {
            assert!(is_staging_artifact_name(
                "state.db",
                &format!(".state.db.backup.{suffix}")
            ));
            assert!(is_staging_artifact_name(
                "state.db",
                &format!(".state.db.restore.{suffix}")
            ));
        }
        for base in [
            format!("state.db.pre-migration-v1.partial.{uuid}"),
            format!(".state.db.pre-restore.prior.{uuid}"),
            format!(".wg-basic-update-{uuid}.db"),
            format!(".wg-basic-restore-{uuid}-{second_uuid}.db"),
            format!(".state.db.backup.{uuid}"),
            format!(".state.db.restore.{uuid}"),
            ".state.db.backup.1234".to_owned(),
            ".state.db.restore.1234".to_owned(),
        ] {
            for sidecar in ["", "-wal", "-shm", "-journal"] {
                let accepted = format!("{base}{sidecar}");
                assert!(
                    is_staging_artifact_name("state.db", &accepted),
                    "{accepted}"
                );
            }
            for double in ["-wal-wal", "-shm-shm", "-journal-journal"] {
                let rejected = format!("{base}{double}");
                assert!(
                    !is_staging_artifact_name("state.db", &rejected),
                    "{rejected} must not accept a double sidecar suffix"
                );
            }
        }
        for rejected in [
            ".state.db.backup.".to_owned(),
            ".state.db.backup.not-a-pid".to_owned(),
            ".state.db.backup.12x4".to_owned(),
            ".other.db.backup.1234".to_owned(),
            "state.db.restore.1234".to_owned(),
            ".state.db.pre-migration-v1".to_owned(),
            "state.db.pre-migration-v.partial.uuid".to_owned(),
            "state.db.pre-migration-v1.partial.not-a-uuid".to_owned(),
            format!("state.db.pre-migration-vx.partial.{uuid}"),
            ".state.db.pre-restore.prior.".to_owned(),
            format!(".state.db.pre-restore.prior.{uuid}-extra"),
            ".state.db.pre-restore.prior.not-a-uuid".to_owned(),
            ".wg-basic-update-not-a-uuid.db".to_owned(),
            format!(".wg-basic-update-{uuid}"),
            format!(".wg-basic-restore-{uuid}.db"),
            format!(".wg-basic-restore-{uuid}-not-a-uuid.db"),
        ] {
            assert!(
                !is_staging_artifact_name("state.db", &rejected),
                "{rejected}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn purge_paths_include_retained_sidecars_and_preserved_prior_artifacts() {
        use std::os::unix::fs::PermissionsExt;
        let root =
            std::env::temp_dir().join(format!("wg-basic-purge-paths-{}", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = root.join("state.db");
        let retained = wg_basic::state::retained_previous_path(&state);
        let prior = root.join(format!(
            ".state.db.pre-restore.prior.{}",
            uuid::Uuid::new_v4()
        ));
        let mut expected = Vec::new();
        for base in [&state, &retained, &prior] {
            for suffix in ["", "-wal", "-shm"] {
                let mut name = base.as_os_str().to_os_string();
                name.push(suffix);
                let path = PathBuf::from(name);
                std::fs::write(&path, b"secret state").unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                expected.push(path);
            }
        }

        let restore_stage = root.join(format!(".state.db.restore.{}", uuid::Uuid::new_v4()));
        let backup_stage = root.join(format!(".state.db.backup.{}", uuid::Uuid::new_v4()));
        let pre_migration = root.join(format!(
            "state.db.pre-migration-v1.partial.{}",
            uuid::Uuid::new_v4()
        ));
        let updater = root.join(format!(".wg-basic-update-{}.db", uuid::Uuid::new_v4()));
        for base in [&restore_stage, &backup_stage, &pre_migration, &updater] {
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let mut name = base.as_os_str().to_os_string();
                name.push(suffix);
                let path = PathBuf::from(name);
                std::fs::write(&path, b"secret state").unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                expected.push(path);
            }
        }

        let paths = purge_paths(&state, 1).unwrap();
        for path in &expected {
            assert!(
                paths.contains(path),
                "purge must include {}: {paths:?}",
                path.display()
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn purge_paths_accepts_a_bare_relative_state_path() {
        let paths = purge_paths(std::path::Path::new("state.db"), 1)
            .expect("a bare relative state path resolves against the current directory");
        assert!(paths.contains(&PathBuf::from("state.db")));
        assert!(paths.contains(&PathBuf::from("state.db-wal")));
        assert!(paths.contains(&PathBuf::from("state.db-shm")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ipv4_forwarding_observation_distinguishes_disabled_from_unreadable_and_malformed() {
        use wg_basic::doctor::DoctorDisposition as D;

        let unreadable = classify_ipv4_forwarding(
            true,
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "missing")),
        );
        assert_eq!(unreadable.0, D::Unknown);

        let enabled = classify_ipv4_forwarding(true, Ok("1\n".to_owned()));
        assert_eq!(enabled.0, D::Pass);

        let disabled = classify_ipv4_forwarding(true, Ok("0\n".to_owned()));
        assert_eq!(disabled.0, D::Fail);
        assert_eq!(disabled.2, "read-only procfs value 0");

        let malformed = classify_ipv4_forwarding(true, Ok("2\n".to_owned()));
        assert_eq!(malformed.0, D::Unknown);
        assert!(malformed.2.contains("\"2\""), "{:?}", malformed.2);

        let not_required = classify_ipv4_forwarding(false, Ok("0\n".to_owned()));
        assert_eq!(not_required.0, D::Pass);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn doctor_state_check_does_not_change_the_database_or_create_sidecars() {
        use std::os::unix::fs::PermissionsExt;
        // The wall clock is too coarse to tell two concurrent tests apart, so
        // the scratch path is suffixed with a per-process counter instead of
        // a timestamp.
        static SCRATCH_SEQUENCE: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let root = std::path::Path::new("/tmp").join(format!(
            "wg-basic-doctor-{}-{}",
            std::process::id(),
            SCRATCH_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("state.db");
        drop(wg_basic::state::StateStore::initialize(&path).unwrap());
        let before = std::fs::read(&path).unwrap();
        let entries_before = std::fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();

        let (checks, _snapshot) = doctor_state_checks(&path);
        let state = checks
            .iter()
            .find(|check| check.id == wg_basic::doctor::DoctorCheckId::State)
            .unwrap();
        let sqlite = checks
            .iter()
            .find(|check| check.id == wg_basic::doctor::DoctorCheckId::Sqlite)
            .unwrap();
        assert_eq!(state.disposition, wg_basic::doctor::DoctorDisposition::Pass);
        assert_eq!(
            sqlite.disposition,
            wg_basic::doctor::DoctorDisposition::Pass
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let entries_after = std::fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(entries_after, entries_before);
        std::fs::remove_dir_all(root).unwrap();
    }
}
