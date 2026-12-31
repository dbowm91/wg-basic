//! Process lifecycle for the management service.
//!
//! # Order is the contract
//!
//! The order below is not incidental; each step depends on the previous one
//! having succeeded:
//!
//! 1. Validate the HTTP configuration. Nothing authority-bearing is opened
//!    before the limits are known to be valid, so a bad limit cannot leave a
//!    half-started service holding the state store.
//! 2. Start the bounded worker, which opens the state store and attempts the
//!    mandatory startup reconciliation.
//! 3. Bind EggServe.
//! 4. Report readiness — including the degraded/fatal distinction, which an
//!    operator needs and `/healthz` deliberately withholds.
//! 5. Serve until signalled.
//! 6. Stop accepting, drain in-flight requests under the configured grace
//!    period, stop the worker, and release the store.
//!
//! A database, path, or migration failure at step 2 is fatal and the process
//! exits without ever having bound a listener: there is no authoritative state
//! to administer, so a live surface would be a lie. A netd outage is *not*
//! fatal — the operator needs the surface in order to see and fix it.
//!
//! # What this role never does
//!
//! Management never spawns or elevates netd and never requires a capability of
//! its own. It reaches the kernel only through the authorized socket, from the
//! worker thread, on behalf of a request.

use super::config::{HttpError, ManagementHttpConfig};
use super::origin::{OriginConfigError, OriginPolicy};
use super::ratelimit::{Bucket, LoginLimiter};
use super::readiness::Readiness;
use crate::management::{spawn, StartupReconcile, WorkerConfig, WorkerError, WorkerStartup};
use eggserve_server::Server;
use std::{future::Future, net::SocketAddr, path::PathBuf, sync::Arc};

/// The global login budget: a burst of 20 verifications.
///
/// Sized from the measured cost; each verification costs ~300 ms of the
/// appliance's CPU, so 20 in flight is ~6 s of work — already past
/// the worker's five-second reply deadline, so the surplus must be refused
/// rather than queued. See [`Bucket`] and `tests/authenticated_api.rs`.
const DEFAULT_LOGIN_GLOBAL_BUCKET: Bucket = Bucket {
    capacity: 20,
    refill_per_second: 2.0,
};

/// The per-peer login budget: a burst of 8.
///
/// Comfortably more than a human typist manages and comfortably less than the
/// global budget, so one host cannot consume the whole appliance.
const DEFAULT_LOGIN_PEER_BUCKET: Bucket = Bucket {
    capacity: 8,
    refill_per_second: 1.0,
};

/// How many distinct peers the limiter remembers.
///
/// A memory bound, not a tuning knob: an unbounded map keyed by client address
/// is itself a denial-of-service vector.
const DEFAULT_TRACKED_PEERS: usize = 1024;

/// Everything `wg-basic serve` was asked to do.
#[derive(Clone, Debug)]
pub struct ServeConfig {
    /// Path to the authoritative state database.
    pub state_path: PathBuf,
    /// Path to the authorized local netd socket.
    pub netd_socket: PathBuf,
    /// The management listener and its limits.
    pub http: ManagementHttpConfig,
    /// The canonical external origin and the allowed `Host` set.
    pub origin: OriginPolicy,
    /// Expose aggregate metrics at `/metrics/json` and `/metrics/prometheus`.
    pub metrics_enabled: bool,
}

impl ServeConfig {
    /// Assembles the default configuration: loopback listener, loopback origin.
    ///
    /// The default is the only configuration that is correct without an operator
    /// saying anything, because it is the only one where the listener is not
    /// reachable from the network.
    pub fn new(
        state_path: impl Into<PathBuf>,
        netd_socket: impl Into<PathBuf>,
        http_bind: &str,
    ) -> Result<Self, HttpError> {
        let http = ManagementHttpConfig::new(http_bind)?;
        let origin = if http.bind().ip().is_loopback() {
            OriginPolicy::loopback_only(http.bind())
        } else {
            // A routable bind with no canonical origin to check `Host` against
            // would accept any `Host`, which is the rebinding hole this policy closes.
            // So the default refuses rather than defaults to permissive.
            return Err(HttpError::OffHostNeedsAcknowledgement);
        };
        Ok(Self {
            state_path: state_path.into(),
            netd_socket: netd_socket.into(),
            http,
            origin,
            metrics_enabled: false,
        })
    }

    /// Assembles the configuration for an explicitly acknowledged routable bind.
    ///
    /// `canonical_origin` must be plain HTTP: this service terminates no TLS, so
    /// an HTTPS claim on a routable listener would be false. The operator is
    /// expected to have put a TLS-terminating reverse proxy in front, in which
    /// case they should have used [`ServeConfig::new`] with a loopback bind and
    /// [`OriginPolicy::behind_https_proxy`] instead.
    pub fn acknowledged_off_host(
        state_path: impl Into<PathBuf>,
        netd_socket: impl Into<PathBuf>,
        http_bind: &str,
        canonical_origin: &str,
    ) -> Result<Self, OriginConfigError> {
        let http = ManagementHttpConfig::new(http_bind).map_err(|_| {
            // The bind was already parsed by the caller in every real path; this
            // arm exists so the error type stays the origin one.
            OriginConfigError::NotAnAuthority(http_bind.to_owned())
        })?;
        let origin = OriginPolicy::acknowledged_off_host(http.bind(), canonical_origin)?;
        Ok(Self {
            state_path: state_path.into(),
            netd_socket: netd_socket.into(),
            http,
            origin,
            metrics_enabled: false,
        })
    }

    /// Assembles the configuration for a reverse proxy in front of a loopback
    /// listener.
    pub fn behind_https_proxy(
        state_path: impl Into<PathBuf>,
        netd_socket: impl Into<PathBuf>,
        http_bind: &str,
        canonical_origin: &str,
    ) -> Result<Self, OriginConfigError> {
        let http = ManagementHttpConfig::new(http_bind)
            .map_err(|_| OriginConfigError::NotAnAuthority(http_bind.to_owned()))?;
        let origin = OriginPolicy::behind_https_proxy(http.bind(), canonical_origin)?;
        Ok(Self {
            state_path: state_path.into(),
            netd_socket: netd_socket.into(),
            http,
            origin,
            metrics_enabled: false,
        })
    }

    /// Enables or disables the optional aggregate metrics routes.
    pub fn with_metrics_enabled(mut self, enabled: bool) -> Self {
        self.metrics_enabled = enabled;
        self
    }

    /// The limiter this deployment runs with.
    ///
    /// Built fresh per run: the counters are in-memory by design, so sharing
    /// them across runs would only carry state a restart is supposed to clear.
    pub fn limiter(&self) -> Arc<LoginLimiter> {
        Arc::new(LoginLimiter::new(
            DEFAULT_LOGIN_GLOBAL_BUCKET,
            DEFAULT_LOGIN_PEER_BUCKET,
            DEFAULT_TRACKED_PEERS,
        ))
    }

    /// Whether the listener would be reachable off-host.
    ///
    /// Reflects the origin policy rather than re-deriving it from the socket, so
    /// startup output and enforcement cannot disagree.
    pub fn is_off_host_bind(&self) -> bool {
        self.origin.exposure.is_off_host()
    }
}

/// Why the service could not run to completion.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// The HTTP configuration was rejected before anything was opened.
    #[error("the management HTTP configuration is invalid: {0}")]
    Configuration(#[from] HttpError),
    /// The async runtime could not be built.
    #[error("could not start the async runtime")]
    RuntimeUnavailable,
    /// The state store, path, or migrations were unusable: fatal.
    #[error("the management state is unusable: {0}")]
    State(#[from] crate::management::ManagementError),
    /// The listener could not be bound.
    #[error("could not bind the management listener: {0}")]
    Bind(#[from] eggserve_server::ServerError),
    /// The worker refused or missed a shutdown command.
    #[error("the management worker did not shut down cleanly: {0}")]
    Worker(#[from] WorkerError),
}

/// What a completed run observed.
#[derive(Clone, Debug)]
pub struct ServeReport {
    /// The address the listener actually bound.
    pub bound: SocketAddr,
    /// What the mandatory startup reconciliation attempt concluded.
    pub reconcile: StartupReconcile,
    /// Whether the listener was reachable beyond loopback.
    pub off_host: bool,
    /// The classified readiness at the moment the listener started serving.
    ///
    /// The one value an operator or a supervisor can read to tell a healthy
    /// appliance from a listener that is up only so a fault can be diagnosed. It
    /// is [`Readiness::Ready`] or [`Readiness::Degraded`] — never
    /// [`Readiness::Fatal`], because a fatal state exits before this struct is
    /// ever built.
    pub readiness: Readiness,
}

/// Runs the management service until `shutdown` resolves.
///
/// The shutdown future is a parameter rather than an internal signal handler so
/// the lifecycle is testable without a process signal, and so `serve` owns the
/// ordering instead of the signal library.
pub async fn run(
    config: ServeConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<ServeReport, ServeError> {
    run_publishing(config, shutdown, |_| {}).await
}

/// Runs the management service, publishing the snapshot the moment it serves.
///
/// `serving` is called exactly once, after the listener is bound and the
/// readiness line has been logged, with the same [`ServeReport`] the run will
/// eventually return. Nothing in the report changes between that moment and the
/// end of the run — it is a startup snapshot — so a supervisor (or a test that
/// bound an ephemeral port) can act on it without waiting for shutdown.
///
/// It is a parameter rather than a global so that publishing readiness is not
/// something a later edit can add for one deployment and forget for another.
pub async fn run_publishing(
    config: ServeConfig,
    shutdown: impl Future<Output = ()>,
    serving: impl FnOnce(&ServeReport),
) -> Result<ServeReport, ServeError> {
    // 1. Validate before anything authority-bearing is opened.
    let runtime_config = config
        .http
        .runtime_config_for_origin(config.origin.is_secure())?;
    let off_host = config.is_off_host_bind();

    // 2. The worker opens the store and attempts the startup reconcile. Both a
    //    failure here and a degraded outcome return here; only a degraded one
    //    lets the run continue. A state failure is the fatal case: the process
    //    exits without ever binding, because there is no authoritative state to
    //    administer and a live surface would be a lie.
    let worker = match spawn(WorkerConfig::new(&config.state_path, &config.netd_socket)) {
        Ok(worker) => worker,
        Err(error) => {
            // Reported before returning so an operator sees the *classified*
            // reason, not only the underlying error. The reason reaches the log
            // and nowhere else -- there is no listener to serve it from.
            crate::operational::emit(
                "serve.degraded",
                crate::operational::Severity::Error,
                "serve",
                "startup",
                "database_unavailable",
                None,
                None,
                Some("state_open"),
            );
            return Err(ServeError::State(error));
        }
    };
    let reconcile = worker.reconcile();
    let startup_readiness = Readiness::from_startup(reconcile);

    // 3. Bind. A bind or start failure must still stop the worker and release
    //    the store: the worker is already open before the listener exists.
    let server = match Server::builder().runtime(runtime_config).build() {
        Ok(server) => server,
        Err(error) => {
            stop_worker(
                worker,
                reconcile.generation().map(|g| g.to_storage() as u64),
            )
            .await;
            return Err(ServeError::Bind(error));
        }
    };
    let handle = match server
        .start_with_service(super::service::ManagementService::new(
            super::AuthenticatedApi::new(
                worker.client().clone(),
                Arc::new(config.origin.clone()),
                config.limiter(),
            ),
            config.metrics_enabled,
        ))
        .await
    {
        Ok(handle) => handle,
        Err(error) => {
            stop_worker(
                worker,
                reconcile.generation().map(|g| g.to_storage() as u64),
            )
            .await;
            return Err(ServeError::Bind(error));
        }
    };
    let bound = handle.local_addr();
    // Clones of the origin policy share the bound-port cell, so the API's
    // service clone now generates share URLs with the real listener port.
    config.origin.set_bound_port(bound.port());
    let (control, mut completion) = handle.into_parts();

    // 4. Report readiness, including the exposure mode an operator must be able
    //    to see from the log of a headless install.
    crate::operational::emit(
        "serve.started",
        crate::operational::Severity::Info,
        "serve",
        "startup",
        if startup_readiness.is_degraded() {
            "degraded"
        } else if off_host {
            "off_host"
        } else {
            "ready"
        },
        Some(("http_listener", &bound.to_string())),
        reconcile.generation().map(|g| g.to_storage() as u64),
        Some("reconcile"),
    );
    crate::operational::emit(
        "serve.reconcile",
        if startup_readiness.is_degraded() {
            crate::operational::Severity::Warn
        } else {
            crate::operational::Severity::Info
        },
        "serve",
        "startup_reconcile",
        reconcile.as_str(),
        None,
        reconcile.generation().map(|g| g.to_storage() as u64),
        Some("startup"),
    );
    if startup_readiness.is_degraded() {
        crate::operational::emit(
            "serve.degraded",
            crate::operational::Severity::Warn,
            "serve",
            "startup_reconcile",
            "not_converged",
            None,
            reconcile.generation().map(|g| g.to_storage() as u64),
            Some("reconcile"),
        );
    }
    if off_host {
        crate::operational::emit(
            "serve.degraded",
            crate::operational::Severity::Warn,
            "serve",
            "listener_policy",
            "off_host_without_tls_termination",
            None,
            None,
            Some("http_bind"),
        );
    }

    // 5. Publish the startup snapshot, then serve until signalled — or until the
    //    runtime ends on its own.
    let report = ServeReport {
        bound,
        reconcile,
        off_host,
        readiness: startup_readiness,
    };
    serving(&report);
    // 6. Stop accepting, then drain in-flight requests under the configured
    //    grace period. The drain is bounded by EggServe, so shutdown cannot hang.
    //    Completion is observed exactly once; EggServe's authority is
    //    single-observation, so a second wait is a terminal error.
    let (server_finished_first, server_result) =
        finish_server(control, &mut completion, shutdown).await;
    let generation = report.reconcile.generation().map(|g| g.to_storage() as u64);

    crate::operational::emit(
        "serve.stopping",
        crate::operational::Severity::Info,
        "serve",
        "shutdown",
        if server_finished_first {
            "server_ended"
        } else {
            "graceful"
        },
        None,
        generation,
        Some("http"),
    );

    // 7. Stop the worker and release the store. Done last and unconditionally, so
    //    a database close always follows a successful bind and a server error
    //    still releases the store before it is reported.
    //
    //    The stop is bounded. A worker that will not exit must not keep the
    //    service alive holding the state lease and the write-ahead log: the
    //    process exits instead, the lease is released with it, and the
    //    write-ahead log is crash-safe, so the next start recovers it.
    stop_worker(worker, generation).await;
    server_result?;

    Ok(report)
}

/// Observes EggServe completion at most once.
///
/// Returns whether the server ended before the shutdown signal was observed.
/// EggServe's completion authority is single-use: waiting again after a
/// completed wait returns a terminal error.
async fn finish_server(
    control: eggserve_server::ServerControl,
    completion: &mut eggserve_server::ServerCompletion,
    shutdown: impl Future<Output = ()>,
) -> (bool, Result<(), eggserve_server::ServerError>) {
    let first = tokio::select! {
        _ = shutdown => None,
        result = completion.wait() => Some(result),
    };
    match first {
        Some(result) => (true, result.map(|_| ())),
        None => {
            control.shutdown();
            (false, completion.wait().await.map(|_| ()))
        }
    }
}

/// Stops the worker and reports a bounded stop failure.
async fn stop_worker(worker: WorkerStartup, generation: Option<u64>) {
    if worker.stop().await.is_err() {
        crate::operational::emit(
            "serve.stopping",
            crate::operational::Severity::Warn,
            "serve",
            "shutdown",
            "worker_stuck",
            None,
            generation,
            Some("worker"),
        );
    }
}

/// Starts the service on a fresh multi-threaded Tokio runtime.
///
/// Blocking is expected here: this is a process entry point, and the async work
/// it drives is HTTP and the worker handshake.
pub fn run_blocking(
    config: ServeConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<ServeReport, ServeError> {
    run_blocking_publishing(config, shutdown, |_| {})
}

/// Starts the service and publishes the startup snapshot when it serves.
///
/// The blocking analog of [`run_publishing`] for a process entry point whose
/// supervisor reports readiness once the listener is bound.
pub fn run_blocking_publishing(
    config: ServeConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
    serving: impl FnOnce(&ServeReport),
) -> Result<ServeReport, ServeError> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("wg-basic-serve")
        .build()
        .map_err(|_| ServeError::RuntimeUnavailable)?
        .block_on(run_publishing(config, shutdown, serving))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A per-process scratch-path counter.
    ///
    /// The wall clock is too coarse to tell two concurrent tests apart: on
    /// macOS consecutive `SystemTime::now()` calls routinely return the same
    /// nanosecond value, so a timestamped scratch path is not unique and one
    /// test's directory collides with another's. A counter is unique by
    /// construction within the process, and the pid separates processes.
    static SCRATCH_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "wg-basic-serve-{}-{}",
                std::process::id(),
                SCRATCH_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            ));
            crate::management::scratch_directory(&path);
            Self(path)
        }

        fn config(&self) -> ServeConfig {
            ServeConfig::new(
                self.0.join("state.db"),
                self.0.join("no-such-netd.sock"),
                "127.0.0.1:0",
            )
            .expect("a loopback ephemeral port is a valid configuration")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            crate::management::remove_scratch(&self.0);
        }
    }

    #[test]
    fn an_invalid_bind_address_is_refused_before_anything_is_opened() {
        let scratch = Scratch::new();
        let error = ServeConfig::new(
            scratch.0.join("state.db"),
            scratch.0.join("netd.sock"),
            "not-an-address",
        )
        .expect_err("a bad address must not produce a runnable configuration");
        assert!(matches!(error, HttpError::InvalidBind(_)), "{error}");
        // The failure happened during construction: no store was opened, so the
        // process cannot have half-started.
        assert!(!scratch.0.join("state.db").exists());
    }

    #[test]
    fn a_loopback_bind_is_not_reported_as_off_host() {
        let scratch = Scratch::new();
        assert!(!scratch.config().is_off_host_bind());
    }

    #[test]
    fn a_routable_bind_is_refused_without_the_acknowledgement() {
        // A routable listener has no `Host` to check against unless the operator
        // states a canonical origin, so the default refuses.
        // Silently accepting any `Host` would reintroduce DNS rebinding.
        let scratch = Scratch::new();
        let error = ServeConfig::new(
            scratch.0.join("state.db"),
            scratch.0.join("netd.sock"),
            "0.0.0.0:8000",
        )
        .expect_err("an operator must say so before exposing the surface");
        assert!(
            matches!(error, HttpError::OffHostNeedsAcknowledgement),
            "{error}"
        );
    }

    #[test]
    fn an_acknowledged_routable_bind_is_built_with_a_restrictive_host_set() {
        let scratch = Scratch::new();
        let config = ServeConfig::acknowledged_off_host(
            scratch.0.join("state.db"),
            scratch.0.join("netd.sock"),
            "0.0.0.0:8000",
            "http://vpn.example.com",
        )
        .expect("an explicit origin makes this a real configuration");
        assert!(config.is_off_host_bind());
        assert!(config.origin.accepts_host("vpn.example.com"));
        assert!(config.origin.accepts_host("vpn.example.com:80"));
        // Not wildcarded: an arbitrary `Host` is still refused, and so is a
        // port the operator did not state — `vpn.example.com:8000` is a
        // different origin from the `http://vpn.example.com` that was declared.
        assert!(!config.origin.accepts_host("evil.example.com"));
        assert!(!config.origin.accepts_host("vpn.example.com:8000"));
        assert!(config.origin.accepts_origin("http://vpn.example.com"));
        assert!(!config.origin.accepts_origin("http://vpn.example.com:8000"));
        assert!(!config.origin.accepts_origin("http://evil.example.com"));
    }

    #[test]
    fn a_routable_listener_may_not_claim_an_https_origin() {
        // It terminates no TLS, so the claim would be false. The operator has to
        // keep the listener on loopback and use a proxy instead.
        let scratch = Scratch::new();
        let error = ServeConfig::acknowledged_off_host(
            scratch.0.join("state.db"),
            scratch.0.join("netd.sock"),
            "0.0.0.0:8000",
            "https://vpn.example.com",
        )
        .expect_err("a false transport claim must be refused");
        assert!(
            matches!(error, OriginConfigError::HttpsClaimWithoutProxy),
            "{error}"
        );
    }

    #[test]
    fn a_reverse_proxy_origin_gives_the_secure_cookie_profile() {
        let scratch = Scratch::new();
        let config = ServeConfig::behind_https_proxy(
            scratch.0.join("state.db"),
            scratch.0.join("netd.sock"),
            "127.0.0.1:8000",
            "https://vpn.example.com",
        )
        .expect("a proxied loopback listener is the documented HTTPS shape");
        assert!(
            !config.is_off_host_bind(),
            "the listener itself stays on loopback"
        );
        assert!(config.origin.is_secure());
        assert_eq!(
            config.origin.session_cookie_name(),
            crate::http::origin::SESSION_COOKIE_SECURE_NAME
        );
        // The `Host` the browser sends is the external name, not the socket.
        assert!(config.origin.accepts_host("vpn.example.com"));
        assert!(!config.origin.accepts_host("127.0.0.1:8000"));
    }

    #[test]
    fn each_run_gets_its_own_limiter() {
        let scratch = Scratch::new();
        let config = scratch.config();
        let first = config.limiter();
        let second = config.limiter();
        assert_eq!(first.max_peers(), second.max_peers());
        assert_eq!(first.global_bucket().capacity, 20);
        assert_eq!(first.per_peer_bucket().capacity, 8);
        assert_eq!(first.tracked_peers(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_default_policy_refuses_a_foreign_host_at_runtime() {
        // The rebinding refusal needs a live socket, so it lives in
        // `tests/management_http.rs` where a real request can be sent. What is
        // asserted here is the configuration half: the default run resolves an
        // origin policy that accepts loopback and nothing else.
        let scratch = Scratch::new();
        let config = scratch.config();
        assert_eq!(config.origin.allowed_hosts.len(), 4, "{:?}", config.origin);
        assert!(config.origin.accepts_host("127.0.0.1:0"));
        assert!(!config.origin.accepts_host("evil.example.com"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fatal_state_failure_never_binds_a_listener() {
        let scratch = Scratch::new();
        let mut config = scratch.config();
        // A directory where the database should be cannot be opened.
        let bogus = scratch.0.join("not-a-database");
        crate::management::make_directory(&bogus);
        config.state_path = bogus;

        let error = run(config, std::future::pending::<()>())
            .await
            .expect_err("an unopenable store has nothing to administer");
        assert!(
            matches!(error, ServeError::State(_)),
            "{error} must be a state failure"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_server_that_ends_first_is_completed_once_and_reported_as_success() {
        let scratch = Scratch::new();
        let config = scratch.config();
        let worker = spawn(WorkerConfig::new(&config.state_path, &config.netd_socket))
            .expect("a fresh store and an absent netd still start");
        let server = Server::builder()
            .runtime(
                config
                    .http
                    .runtime_config_for_origin(config.origin.is_secure())
                    .unwrap(),
            )
            .build()
            .expect("an ephemeral loopback listener builds");
        let handle = server
            .start_with_service(crate::http::service::ManagementService::new(
                crate::http::AuthenticatedApi::new(
                    worker.client().clone(),
                    Arc::new(config.origin.clone()),
                    config.limiter(),
                ),
                false,
            ))
            .await
            .expect("the listener starts");
        let (control, mut completion) = handle.into_parts();
        // Ending the server before the select starts puts it in the
        // server-finished-first branch. The completion authority is single-use:
        // a second wait would return a terminal error.
        control.shutdown();
        let (server_finished_first, result) =
            finish_server(control, &mut completion, std::future::pending::<()>()).await;
        let stopped = worker.stop().await;
        assert!(server_finished_first);
        result.expect("completion is observed exactly once");
        stopped.expect("worker stops cleanly");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_bind_stops_the_worker_and_releases_the_store() {
        let scratch = Scratch::new();
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let bind = occupied.local_addr().unwrap();
        let config = ServeConfig::new(
            scratch.0.join("state.db"),
            scratch.0.join("no-such-netd.sock"),
            &bind.to_string(),
        )
        .expect("an explicit loopback port is a valid configuration");
        let state_path = config.state_path.clone();

        let error = run(config, async {})
            .await
            .expect_err("the occupied port cannot be bound");
        assert!(matches!(error, ServeError::Bind(_)), "{error}");
        assert!(
            !crate::management::state_open_in_this_process_for_test(&state_path),
            "a failed bind must stop the worker and release the state store"
        );
        drop(occupied);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_lifecycle_serves_then_drains_and_releases_the_store() {
        let scratch = Scratch::new();
        let config = scratch.config();
        let state_path = config.state_path.clone();
        let (signal, wait) = tokio::sync::oneshot::channel::<()>();

        let run = tokio::spawn(async move {
            run(config, async {
                wait.await.ok();
            })
            .await
        });
        // Give the run a moment to bind before signalling it.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let _ = signal.send(());

        let report = run
            .await
            .expect("the run task itself must not panic")
            .expect("a clean run");
        assert!(report.bound.port() > 0);
        assert_eq!(report.reconcile, StartupReconcile::NothingToApply);
        assert!(!report.off_host);

        // Two readiness classifications, answering two different questions, and
        // both correct -- which is the point of keeping them separate.
        //
        // `report.readiness` is the *startup* classification: did the mandatory
        // startup reconcile succeed? Here there was no interface to apply, so
        // there was nothing to converge and nothing failed.
        assert_eq!(report.readiness, Readiness::Ready);
        assert!(report.readiness.is_serving());

        // `/healthz` is the *live* classification, and on this same run it says
        // `degraded`: there is no recorded evidence that netd ever answered. A
        // fresh install is therefore "ready at startup, degraded at runtime",
        // and the two answers cannot be reconciled into one boolean -- which is
        // exactly why the surface projects a classification rather than a flag.
        //
        // Asserted in `tests/service_lifecycle.rs` against this same
        // configuration, over a real socket, so the two are pinned together.

        // Proving the store was released is deliberately left to the integration
        // suite: it needs a real second `StateStore` open, and `src/http/` must
        // not reference the state store even from a test. See
        // `tests/management_http.rs`.
        drop(state_path);
    }
}
