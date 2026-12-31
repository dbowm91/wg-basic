//! The single bounded blocking worker that owns [`ManagementRuntime`].
//!
//! # Why one thread
//!
//! [`StateStore`] is synchronous on purpose and `netd` requests block. Letting
//! an async HTTP task call either would block a Tokio worker thread on disk I/O
//! or on a Unix socket round trip. The worker makes that cost explicit and
//! serial: exactly one OS thread owns the runtime, and the only way to reach it
//! is a **bounded** [`tokio::sync::mpsc`] queue of typed commands with one-shot
//! replies.
//!
//! Bounded is the load-bearing word. There is deliberately no unbounded channel
//! and no `spawn_blocking` escape hatch, so a flood of requests cannot turn into
//! an unbounded queue of pending commands: admission is refused instead.
//!
//! # Startup semantics
//!
//! Opening the runtime validates the path, ownership, and migrations. A failure
//! there is **fatal** — the service has no authoritative application state, so
//! there is nothing to administer and [`spawn`] returns the error.
//!
//! Attempting the mandatory ADR-002 startup reconciliation is different. A netd
//! outage, refusal, or ownership conflict is recorded as a category and reported
//! as *degraded*, because the operator needs the HTTP surface up in order to see
//! and fix it. Only a state or projection failure during that attempt is fatal.
//!
//! # Command vocabulary
//!
//! # Why authentication belongs behind this queue
//!
//! Argon2id at the management policy costs tens of milliseconds and 19 MiB per
//! verification. That is the work factor that makes an offline attack on a
//! stolen verifier expensive, and it is far too expensive to run on a Tokio
//! worker thread. Worse, unbounded concurrent verification is exactly the CPU
//! denial of service. Routing authentication through the same bounded queue as
//! everything else is what makes both properties true rather than aspirational.
//!
//! # Closed vocabulary
//!
//! The command set and every reply type are closed enums, so adding an
//! operation is a visible, deliberate change rather than a new stringly-typed
//! channel message. Credentials cross the queue as owned `String`s, never as
//! references into a caller's frame.

use super::{
    auth::{AdminStatus, AuthError, AuthService, IssuedSession},
    error::ManagementError,
    health::{BackendProbe, ManagementHealth},
    runtime::{
        degraded_receipt, disposition_is_retryable, error_is_retryable, ManagementRuntime,
        NetworkPrerequisites,
    },
};
use crate::{
    domain::{DesiredGeneration, PrincipalId},
    product::{
        AmneziaServerSetupCommand, AuditCursor, AuditPage, AuditResourceKind, ClientCreateCommand,
        ClientDeleteCommand, ClientObservationStatus, ClientTelemetry, ClientTelemetrySnapshot,
        ClientUpdateCommand, CreatedEnrollmentLink, EnrollmentCapabilityId, EnrollmentToken,
        ProductClient, ProductMutationReceipt, ProductServer, ProductService, SecretArtifact,
        ServerSetupCommand, SetClientEnabledCommand,
    },
    state::{AttemptDisposition, StoredSession},
};
use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    sync::mpsc as std_mpsc,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};

/// Default number of commands that may wait for the worker.
///
/// Small on purpose: this is an appliance administration surface, not a queue.
pub const DEFAULT_QUEUE_CAPACITY: usize = 32;

/// Default deadline for one command/reply round trip.
pub const DEFAULT_REPLY_DEADLINE: Duration = Duration::from_secs(5);

/// How long the service waits for the worker thread to exit.
///
/// The worker closes the state store when it leaves its loop, so the join is
/// what releases the lease and the write-ahead log. The budget keeps a worker
/// that will not exit from holding them indefinitely: the caller's own exit
/// releases them, and the write-ahead log is crash-safe.
pub const WORKER_STOP_DEADLINE: Duration = Duration::from_secs(10);

/// How often the stop polls the worker thread for completion.
const WORKER_STOP_POLL: Duration = Duration::from_millis(50);

/// Headroom left under the reply deadline for commit, serialization, and the
/// oneshot reply itself after a bounded post-commit reconciliation.
const MUTATION_REPLY_MARGIN: Duration = Duration::from_secs(1);

/// How long one background reconcile attempt may run.
///
/// The budget is capped below the default five-second command reply deadline
/// (leaving the same one-second margin as an inline mutation reconcile) and
/// the ten-second worker stop deadline. A stalled backend therefore cannot
/// hold the single worker thread past either bound while a committed mutation
/// has already been acknowledged.
const BACKGROUND_RECONCILE_BUDGET: Duration = Duration::from_secs(4);

/// Delay between background attempts to converge a committed generation whose
/// inline reconciliation exhausted its reply budget.
const RECONCILE_RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// How long the management daemon waits for the privileged daemon to answer
/// before its startup reconciliation.
///
/// The privileged daemon is a separate job that starts concurrently with the
/// management daemon. Linux orders the two units with `After=` and gates the
/// management daemon on a `doctor` pre-flight; launchd has no such dependency,
/// so the management daemon waits for the backend itself. Without that wait
/// the startup reconciliation races the backend's socket, exhausts its short
/// retry budget, and the deployment comes back **degraded** after a cold
/// reboot with nothing to retry it.
///
/// The wait is **Darwin's need**. On Linux the units already order the two
/// services, and the wait would only delay the listener in the harnesses
/// that start the management daemon without a privileged daemon beside it —
/// so the bound is zero there and the Linux startup path is what it was
/// before the Darwin fix.
#[cfg(target_os = "macos")]
pub const BACKEND_STARTUP_WAIT: Duration = Duration::from_secs(10);
#[cfg(not(target_os = "macos"))]
pub const BACKEND_STARTUP_WAIT: Duration = Duration::ZERO;

/// The interval between two backend readiness probes.
const BACKEND_PROBE_INTERVAL: Duration = Duration::from_millis(250);

/// The typed commands the worker accepts.
#[derive(Debug)]
pub enum WorkerCommand {
    /// Project the safe management health snapshot.
    Health {
        reply: oneshot::Sender<Result<ManagementHealth, ManagementError>>,
    },
    /// Ask the authorized backend whether it is answering right now.
    ///
    /// A read-only `Ping`. Separate from `Health` because `Health` must stay
    /// cheap and socket-free for the unauthenticated liveness route, while this
    /// one costs a round trip and is therefore only for an authenticated caller.
    ProbeBackend {
        reply: oneshot::Sender<BackendProbe>,
    },
    /// Provision or reset the local administrator, revoking every session.
    SetAdminPassword {
        username: String,
        password: String,
        reply: oneshot::Sender<Result<AdminStatus, AuthFailure>>,
    },
    /// Verify credentials and issue a session.
    ///
    /// The only command whose reply ever carries a raw session token, and it
    /// carries it exactly once.
    Authenticate {
        username: String,
        password: String,
        reply: oneshot::Sender<Result<IssuedSession, AuthFailure>>,
    },
    /// Resolve a presented bearer token to a live session.
    ResolveSession {
        presented: String,
        reply: oneshot::Sender<Result<StoredSession, AuthFailure>>,
    },
    /// Revoke one session (logout).
    RevokeSession {
        presented: String,
        reply: oneshot::Sender<Result<(), AuthFailure>>,
    },
    /// Revoke every session belonging to one principal.
    RevokeAllSessions {
        principal_id: PrincipalId,
        reply: oneshot::Sender<Result<usize, AuthFailure>>,
    },
    /// Delete expired sessions, reporting how many went.
    PurgeExpiredSessions {
        reply: oneshot::Sender<Result<usize, AuthFailure>>,
    },
    /// The safe operator-facing projection of the local administrator.
    AdminStatus {
        reply: oneshot::Sender<Result<Option<AdminStatus>, AuthFailure>>,
    },
    /// The safe product snapshot: the managed server and its clients.
    ///
    /// Read-only, and secret-free by construction: the reply type has no field
    /// that could hold a private or preshared key.
    ProductSnapshot {
        reply: oneshot::Sender<Result<ProductSnapshotReply, ProductFailure>>,
    },
    /// Fresh live observation mapped to stable product client IDs.
    ClientTelemetry {
        reply: oneshot::Sender<Result<ClientTelemetrySnapshot, ProductFailure>>,
    },
    /// The current forwarding, attachment, and policy prerequisites.
    ///
    /// Read-only. A missing network service is a snapshot, not an error.
    NetworkPrerequisites {
        reply: oneshot::Sender<Result<NetworkPrerequisites, ProductFailure>>,
    },
    /// One bounded secret-safe audit page.
    AuditPage {
        before: Option<AuditCursor>,
        reply: oneshot::Sender<Result<AuditPage, ProductFailure>>,
    },
    /// Configure the one managed server.
    SetupServer {
        command: ServerSetupCommand,
        reply: oneshot::Sender<Result<SetupReply, ProductFailure>>,
    },
    /// Add the optional AmneziaWG managed tunnel.
    SetupAmneziaServer {
        command: AmneziaServerSetupCommand,
        reply: oneshot::Sender<Result<SetupReply, ProductFailure>>,
    },
    /// Create one managed client.
    CreateClient {
        command: ClientCreateCommand,
        reply: oneshot::Sender<Result<ClientMutationReply, ProductFailure>>,
    },
    /// Apply the present fields of an update to one managed client.
    UpdateClient {
        command: ClientUpdateCommand,
        reply: oneshot::Sender<Result<ClientMutationReply, ProductFailure>>,
    },
    /// Enable or disable one managed client.
    SetClientEnabled {
        command: SetClientEnabledCommand,
        reply: oneshot::Sender<Result<ClientMutationReply, ProductFailure>>,
    },
    /// Delete one managed client.
    DeleteClient {
        command: ClientDeleteCommand,
        reply: oneshot::Sender<Result<ProductMutationReceipt, ProductFailure>>,
    },
    /// Return one explicit secret-bearing client export artifact.
    ClientConfig {
        client_id: crate::domain::ClientId,
        reply: oneshot::Sender<Result<SecretArtifact, ProductFailure>>,
    },
    /// Create one digest-only, expiring share capability.
    CreateEnrollmentLink {
        principal_id: PrincipalId,
        client_id: crate::domain::ClientId,
        ttl_seconds: u64,
        reply: oneshot::Sender<Result<CreatedEnrollmentLink, ProductFailure>>,
    },
    /// Revoke an unused capability.
    RevokeEnrollmentLink {
        principal_id: PrincipalId,
        capability_id: EnrollmentCapabilityId,
        reply: oneshot::Sender<Result<bool, ProductFailure>>,
    },
    /// Consume a one-time capability, if it remains available.
    ConsumeEnrollment {
        capability_id: EnrollmentCapabilityId,
        token: EnrollmentToken,
        reply: oneshot::Sender<Result<Option<SecretArtifact>, ProductFailure>>,
    },
}

/// The safe product snapshot returned by [`WorkerCommand::ProductSnapshot`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProductSnapshotReply {
    pub generation: DesiredGeneration,
    pub server: Option<ProductServer>,
    pub interfaces: Vec<ProductServer>,
    pub clients: Vec<ProductClient>,
}

/// Maximum number of per-client observations returned in one response.
pub const CLIENT_TELEMETRY_LIMIT: usize = 1_024;
/// Maximum number of audit events in one page.
pub const AUDIT_PAGE_LIMIT: usize = 100;

/// The result of configuring the managed server.
///
/// A safe summary and a receipt. No private key: the server's identity is
/// generated internally and is reachable only through explicit export.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetupReply {
    pub server: ProductServer,
    pub receipt: ProductMutationReceipt,
}

/// A client mutation's safe summary together with its receipt.
///
/// The receipt is the *reconciled* one, produced by the worker after the commit
/// rather than by the product service before it. That split is the whole point:
/// the worker is the only place that can talk to the kernel, and only it can
/// answer whether a committed change was enforced.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientMutationReply {
    pub client: ProductClient,
    pub receipt: ProductMutationReceipt,
}

/// Why a product command was refused.
///
/// Deliberately a closed set of categories rather than an error string: these
/// replies cross the same boundary an HTTP body would, and a formatted internal
/// error is exactly the kind of thing that should not become operator-facing
/// text.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ProductFailure {
    #[error("no managed server is configured yet")]
    ServerNotConfigured,
    #[error("a managed server is already configured")]
    ServerAlreadyConfigured,
    #[error("the named interface or client does not exist")]
    NotFound,
    #[error("the requested address cannot be allocated")]
    AddressUnavailable,
    #[error("the mutation conflicts with a newer desired generation")]
    StaleGeneration,
    #[error("the requested change is not valid")]
    Invalid,
    #[error("durable state rejected the mutation")]
    StateUnavailable,
    #[error("client export material is unavailable")]
    SecretUnavailable,
    #[error("enrollment capability is not available")]
    EnrollmentUnavailable,
}

impl ProductFailure {
    /// Maps a product-layer error onto a bounded category.
    ///
    /// Every other cause collapses into one of these rather than carrying its
    /// text outward.
    pub(crate) fn classify(error: &crate::product::ProductError) -> Self {
        use crate::product::ProductError;
        match error {
            ProductError::ServerAlreadyConfigured => Self::ServerAlreadyConfigured,
            ProductError::ServerNotConfigured => Self::ServerNotConfigured,
            ProductError::UnknownInterface(_)
            | ProductError::UnknownClient(_)
            | ProductError::ClientMissingAfterMutation(_)
            | ProductError::ServerMissingAfterSetup => Self::NotFound,
            ProductError::ClientPrivateKeyUnavailable => Self::SecretUnavailable,
            ProductError::EnrollmentCapacityReached => Self::EnrollmentUnavailable,
            ProductError::Artifact(_) => Self::Invalid,
            ProductError::InvalidEnrollmentLifetime | ProductError::EnrollmentToken(_) => {
                Self::Invalid
            }
            ProductError::Key(_) => Self::Invalid,
            ProductError::Allocation(_) => Self::AddressUnavailable,
            ProductError::InvalidNetworkPolicyMode(_)
            | ProductError::InvalidServerSetup(_)
            | ProductError::InvalidClientDnsServers
            | ProductError::InvalidClientExpiry
            | ProductError::InvalidClientMtu
            | ProductError::InvalidPresharedKey
            | ProductError::AmneziaAlreadyConfigured
            | ProductError::InvalidAmneziaProfile
            | ProductError::InvalidAmneziaSetup(_)
            | ProductError::AmneziaProfileMissing => Self::Invalid,
            ProductError::State(crate::state::StateError::StaleGeneration { .. }) => {
                Self::StaleGeneration
            }
            ProductError::State(crate::state::StateError::Validation(_)) => Self::Invalid,
            ProductError::State(crate::state::StateError::AddressPoolUnavailable) => {
                Self::AddressUnavailable
            }
            ProductError::State(_) => Self::StateUnavailable,
        }
    }
}

/// Why a command was refused.
///
/// A separate type from [`ManagementError`] on purpose: an authentication
/// failure is an answer about a credential, and a management failure is an
/// answer about the appliance. Collapsing them would make every route handler
/// decide which of the two it is looking at before it can pick a status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AuthFailure {
    /// The credentials were not accepted, or the session was not valid.
    #[error("the credentials were not accepted")]
    Rejected,
    /// The credentials were accepted but the session could not be issued.
    #[error("a session could not be issued")]
    Unavailable,
    /// An administrative credential operation failed.
    #[error("the credential store is unavailable")]
    Storage,
}

impl From<AuthError> for AuthFailure {
    fn from(error: AuthError) -> Self {
        use AuthError as Error;
        match error {
            Error::CredentialsRejected | Error::SessionInvalid | Error::UsernameInvalid => {
                Self::Rejected
            }
            Error::SessionUnavailable | Error::RandomUnavailable | Error::MalformedVerifier => {
                Self::Unavailable
            }
            Error::PrincipalExists | Error::NoPrincipal | Error::StorageUnavailable => {
                Self::Storage
            }
        }
    }
}

/// Why a command did not produce its reply.
///
/// Every variant is an admission or lifetime decision made by the caller; none
/// carries state content, so an HTTP surface can render them as a single bounded
/// status without leaking diagnostics.
#[derive(Debug, thiserror::Error)]
pub enum WorkerError {
    /// The bounded queue was full. Backpressure, not a server fault.
    #[error("the management worker is saturated")]
    Saturated,
    /// The worker did not answer within the configured deadline.
    #[error("the management worker did not answer in time")]
    TimedOut,
    /// The worker is gone: it stopped, or never started successfully.
    #[error("the management worker is not running")]
    Stopped,
    /// The worker did not exit within its stop budget.
    ///
    /// The service is stopping anyway, so the state store is released by the
    /// process exiting rather than by a clean close.
    #[error("the management worker did not exit in time")]
    StopTimeout,
    /// The worker answered, and the operation itself failed.
    #[error(transparent)]
    Failed(#[from] ManagementError),
    /// The credentials were not accepted, or the session was not valid.
    ///
    /// A refusal, not a fault. It arrives as an error only because the caller has
    /// to do something with it; a retry will not help.
    #[error("the credentials were not accepted")]
    Rejected,
    /// The credentials were accepted but the session could not be issued.
    #[error("a session could not be issued")]
    Unavailable,
    /// A product command was refused.
    ///
    /// Kept distinct from [`Self::Rejected`]: that variant means credentials
    /// were not accepted, and answering a product refusal with it would tell an
    /// operator their client was refused for an authentication reason.
    #[error("product command refused: {0}")]
    Product(#[from] ProductFailure),
    /// An administrative credential operation failed.
    #[error("the credential store is unavailable")]
    Storage,
}

impl WorkerError {
    /// Whether the failure is transient from the caller's point of view.
    ///
    /// Saturation and a missed deadline are both overload answers rather than
    /// product failures, so an HTTP surface maps them to 503.
    pub fn is_overload(&self) -> bool {
        matches!(self, Self::Saturated | Self::TimedOut | Self::Stopped)
    }

    /// Whether this failure is a refusal rather than a fault.
    ///
    /// A caller must not retry a refusal, and must not present it as an outage.
    pub fn is_refusal(&self) -> bool {
        matches!(self, Self::Rejected)
    }
}

/// What the mandatory startup reconciliation attempt concluded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupReconcile {
    /// The installation manages no interface; there was nothing to apply.
    NothingToApply,
    /// The current desired generation was applied and converged.
    Converged { generation: DesiredGeneration },
    /// The attempt did not converge. The listener still starts.
    Degraded { category: AttemptDisposition },
}

impl StartupReconcile {
    /// The generation observed during startup, if an interface was configured.
    pub fn generation(&self) -> Option<DesiredGeneration> {
        match self {
            Self::NothingToApply | Self::Degraded { .. } => None,
            Self::Converged { generation } => Some(*generation),
        }
    }

    /// Whether the service is serving while the network is not converged.
    pub fn is_degraded(&self) -> bool {
        matches!(self, Self::Degraded { .. })
    }

    /// A single operator-readable word for startup logging.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NothingToApply => "nothing to apply",
            Self::Converged { .. } => "converged",
            Self::Degraded { .. } => "degraded",
        }
    }
}

/// Everything the worker needs to start.
#[derive(Clone, Debug)]
pub struct WorkerConfig {
    /// Path to the authoritative state database.
    pub state_path: PathBuf,
    /// Path to the authorized local netd socket.
    pub socket: PathBuf,
    /// Maximum commands that may wait for the worker.
    pub queue_capacity: usize,
    /// Deadline applied to one command/reply round trip.
    pub reply_deadline: Duration,
    /// How long the startup waits for the privileged daemon to answer.
    ///
    /// Zero means "do not wait": the startup attempt runs immediately and a
    /// backend that is not there yet is reported as degraded.
    pub backend_startup_wait: Duration,
}

impl WorkerConfig {
    /// Builds a configuration from the operator-visible paths, using the
    /// documented default bound and deadline.
    pub fn new(state_path: impl AsRef<Path>, socket: impl AsRef<Path>) -> Self {
        Self {
            state_path: state_path.as_ref().to_path_buf(),
            socket: socket.as_ref().to_path_buf(),
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            reply_deadline: DEFAULT_REPLY_DEADLINE,
            backend_startup_wait: BACKEND_STARTUP_WAIT,
        }
    }
}

/// The last read-only snapshot the worker published for queue-free readers.
///
/// `/healthz` and the metrics route must not consume a bounded worker-queue
/// slot, so the worker publishes this snapshot whenever health or client
/// counts can have changed. A reader observes the most recent published
/// answer; it never submits a command and never dials netd.
#[derive(Clone, Debug)]
struct ReadSnapshot {
    health: ManagementHealth,
    clients_total: usize,
    clients_enabled: usize,
}

impl ReadSnapshot {
    fn capture(runtime: &ManagementRuntime) -> Self {
        let health = runtime.health();
        let (clients_total, clients_enabled) =
            match ProductService::new(runtime.store()).list_clients() {
                Ok(clients) => {
                    let enabled = clients
                        .iter()
                        .filter(|client| client.settings.enabled.is_enabled())
                        .count();
                    (clients.len(), enabled)
                }
                Err(_) => (0, 0),
            };
        Self {
            health,
            clients_total,
            clients_enabled,
        }
    }
}

fn publish_read_snapshot(runtime: &ManagementRuntime, target: &Mutex<Option<ReadSnapshot>>) {
    let snapshot = ReadSnapshot::capture(runtime);
    if let Ok(mut slot) = target.lock() {
        *slot = Some(snapshot);
    }
}

fn clear_read_snapshot(target: &Mutex<Option<ReadSnapshot>>) {
    if let Ok(mut slot) = target.lock() {
        *slot = None;
    }
}

/// The async-side handle to the worker.
///
/// Cheap to clone and safe to share: every clone submits through the same
/// bounded queue, so cloning cannot widen the bound.
#[derive(Clone, Debug)]
pub struct WorkerClient {
    /// The command queue.
    ///
    /// The sender sits in a shared slot so a stop request can close the queue.
    /// Dropping the last sender is what wakes the worker out of its blocking
    /// wait, and it cannot be refused the way an admission can: a stop
    /// request that rode the bounded queue would be refused exactly when the
    /// service is busiest.
    sender: Arc<Mutex<Option<mpsc::Sender<WorkerCommand>>>>,
    deadline: Duration,
    /// The flag that tells the worker thread to leave its loop.
    stopping: Arc<AtomicBool>,
    /// The worker-published snapshot read by queue-free health and metrics
    /// callers.
    read_snapshot: Arc<Mutex<Option<ReadSnapshot>>>,
}

impl WorkerClient {
    /// Asks the authorized backend whether it is answering right now.
    ///
    /// Never reports an error: "the backend did not answer" *is* the answer, and
    /// turning it into a failure would make an outage indistinguishable from a
    /// caller mistake.
    pub async fn probe_backend(&self) -> Result<BackendProbe, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::ProbeBackend { reply }).await?;
        // A dropped reply means the worker exited mid-probe, which `await_reply`
        // already reports as `WorkerError::Stopped`; the caller's problem, not an
        // outage, so it propagates rather than being flattened into "not
        // answering".
        self.await_reply(answer).await
    }

    /// Projects the last management health snapshot published by the worker.
    ///
    /// This is the only way a request handler can observe management state, and
    /// it returns a projection that carries no receipt, error string, or key
    /// material. Reading it submits no command, so an unauthenticated liveness
    /// burst cannot occupy a bounded management-worker slot.
    pub async fn health(&self) -> Result<ManagementHealth, WorkerError> {
        self.read_snapshot().map(|snapshot| snapshot.health)
    }

    /// Returns the worker-published health and client counts for metrics.
    ///
    /// Like [`Self::health`], this is a queue-free read of the most recent
    /// published snapshot; it never submits a worker command or dials netd.
    pub(crate) async fn metrics_snapshot(
        &self,
    ) -> Result<(ManagementHealth, usize, usize), WorkerError> {
        let snapshot = self.read_snapshot()?;
        Ok((
            snapshot.health,
            snapshot.clients_total,
            snapshot.clients_enabled,
        ))
    }

    fn read_snapshot(&self) -> Result<ReadSnapshot, WorkerError> {
        if self.stopping.load(Ordering::Acquire) {
            return Err(WorkerError::Stopped);
        }
        let snapshot = self
            .read_snapshot
            .lock()
            .map_err(|_| WorkerError::Stopped)?;
        snapshot.clone().ok_or(WorkerError::Stopped)
    }

    /// Provisions or resets the local administrator, revoking every session.
    ///
    /// Takes owned `String`s so no borrow of a request frame outlives the await.
    pub async fn set_admin_password(
        &self,
        username: String,
        password: String,
    ) -> Result<AdminStatus, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::SetAdminPassword {
            username,
            password,
            reply,
        })
        .await?;
        self.auth_reply(answer).await
    }

    /// Verifies credentials and issues a session.
    ///
    /// This is the only call that ever returns a raw session token, and it
    /// returns it exactly once. A caller that drops the reply without reading it
    /// has minted a session nobody can use, which is the correct failure mode:
    /// the alternative -- handing back the token on a retry -- would make a lost
    /// reply into a credential leak.
    pub async fn authenticate(
        &self,
        username: String,
        password: String,
    ) -> Result<IssuedSession, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::Authenticate {
            username,
            password,
            reply,
        })
        .await?;
        self.auth_reply(answer).await
    }

    /// Resolves a presented bearer token to a live session.
    pub async fn resolve_session(&self, presented: String) -> Result<StoredSession, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::ResolveSession { presented, reply })
            .await?;
        self.auth_reply(answer).await
    }

    /// Revokes one session (logout).
    pub async fn revoke_session(&self, presented: String) -> Result<(), WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::RevokeSession { presented, reply })
            .await?;
        self.auth_reply(answer).await
    }

    /// Revokes every session belonging to one principal.
    pub async fn revoke_all_sessions(
        &self,
        principal_id: PrincipalId,
    ) -> Result<usize, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::RevokeAllSessions {
            principal_id,
            reply,
        })
        .await?;
        self.auth_reply(answer).await
    }

    /// Deletes expired sessions, reporting how many went.
    pub async fn purge_expired_sessions(&self) -> Result<usize, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::PurgeExpiredSessions { reply })
            .await?;
        self.auth_reply(answer).await
    }

    /// The safe operator-facing projection of the local administrator.
    pub async fn admin_status(&self) -> Result<Option<AdminStatus>, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::AdminStatus { reply }).await?;
        self.auth_reply(answer).await
    }

    /// The safe product snapshot: the managed server and its clients.
    pub async fn product_snapshot(&self) -> Result<ProductSnapshotReply, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::ProductSnapshot { reply }).await?;
        self.product_reply(answer).await
    }

    pub async fn network_prerequisites(&self) -> Result<NetworkPrerequisites, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::NetworkPrerequisites { reply })
            .await?;
        self.product_reply(answer).await
    }

    pub async fn client_telemetry(&self) -> Result<ClientTelemetrySnapshot, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::ClientTelemetry { reply }).await?;
        self.product_reply(answer).await
    }

    pub async fn audit_page(&self, before: Option<AuditCursor>) -> Result<AuditPage, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::AuditPage { before, reply })
            .await?;
        self.product_reply(answer).await
    }

    /// Renders one client configuration through the state-owning worker.
    pub async fn client_config(
        &self,
        client_id: crate::domain::ClientId,
    ) -> Result<SecretArtifact, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::ClientConfig { client_id, reply })
            .await?;
        self.product_reply(answer).await
    }

    pub async fn create_enrollment_link(
        &self,
        principal_id: PrincipalId,
        client_id: crate::domain::ClientId,
        ttl_seconds: u64,
    ) -> Result<CreatedEnrollmentLink, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::CreateEnrollmentLink {
            principal_id,
            client_id,
            ttl_seconds,
            reply,
        })
        .await?;
        self.product_reply(answer).await
    }
    pub async fn revoke_enrollment_link(
        &self,
        principal_id: PrincipalId,
        capability_id: EnrollmentCapabilityId,
    ) -> Result<bool, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::RevokeEnrollmentLink {
            principal_id,
            capability_id,
            reply,
        })
        .await?;
        self.product_reply(answer).await
    }
    pub async fn consume_enrollment(
        &self,
        capability_id: EnrollmentCapabilityId,
        token: EnrollmentToken,
    ) -> Result<Option<SecretArtifact>, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::ConsumeEnrollment {
            capability_id,
            token,
            reply,
        })
        .await?;
        self.product_reply(answer).await
    }

    /// Configures the managed server exactly once.
    pub async fn setup_server(
        &self,
        command: ServerSetupCommand,
    ) -> Result<SetupReply, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::SetupServer { command, reply })
            .await?;
        self.product_reply(answer).await
    }

    pub async fn setup_amnezia_server(
        &self,
        command: AmneziaServerSetupCommand,
    ) -> Result<SetupReply, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::SetupAmneziaServer { command, reply })
            .await?;
        self.product_reply(answer).await
    }

    /// Creates one managed client.
    pub async fn create_client(
        &self,
        command: ClientCreateCommand,
    ) -> Result<ClientMutationReply, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::CreateClient { command, reply })
            .await?;
        self.product_reply(answer).await
    }

    /// Applies an update to one managed client.
    pub async fn update_client(
        &self,
        command: ClientUpdateCommand,
    ) -> Result<ClientMutationReply, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::UpdateClient { command, reply })
            .await?;
        self.product_reply(answer).await
    }

    /// Enables or disables one managed client.
    pub async fn set_client_enabled(
        &self,
        command: SetClientEnabledCommand,
    ) -> Result<ClientMutationReply, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::SetClientEnabled { command, reply })
            .await?;
        self.product_reply(answer).await
    }

    /// Deletes one managed client.
    pub async fn delete_client(
        &self,
        command: ClientDeleteCommand,
    ) -> Result<ProductMutationReceipt, WorkerError> {
        let (reply, answer) = oneshot::channel();
        self.admit(WorkerCommand::DeleteClient { command, reply })
            .await?;
        self.product_reply(answer).await
    }

    /// Awaits a product reply under the configured deadline.
    ///
    /// Mirrors [`Self::auth_reply`]: a refusal is a completed round trip
    /// carrying a refusal, so it is surfaced as `Ok(Err(..))` rather than being
    /// flattened into a transport failure.
    async fn product_reply<T>(
        &self,
        answer: oneshot::Receiver<Result<T, ProductFailure>>,
    ) -> Result<T, WorkerError> {
        match self.await_reply(answer).await? {
            Ok(value) => Ok(value),
            Err(failure) => Err(WorkerError::Product(failure)),
        }
    }

    /// Awaits an authentication reply under the configured deadline.
    ///
    /// `WorkerError::Failed` is deliberately never produced here: an
    /// authentication refusal is a successful round trip carrying a refusal, not
    /// a transport failure. Collapsing the two would make a caller retry a
    /// rejected password.
    async fn auth_reply<T>(
        &self,
        answer: oneshot::Receiver<Result<T, AuthFailure>>,
    ) -> Result<T, WorkerError> {
        match self.await_reply(answer).await? {
            Ok(value) => Ok(value),
            Err(AuthFailure::Rejected) => Err(WorkerError::Rejected),
            Err(AuthFailure::Unavailable) => Err(WorkerError::Unavailable),
            Err(AuthFailure::Storage) => Err(WorkerError::Storage),
        }
    }

    /// Asks the worker to stop.
    ///
    /// The request cannot be refused. A stop request that rides the bounded
    /// queue is refused exactly when the service is busiest, and a refused
    /// stop request leaves the worker running with the state store open, so
    /// this one closes the queue instead: the worker wakes, discards the
    /// backlog, and exits.
    pub fn request_stop(&self) {
        self.stopping.store(true, Ordering::Release);
        // Closing the queue wakes the worker out of its blocking wait. The
        // backlog is discarded rather than worked through.
        if let Ok(mut slot) = self.sender.lock() {
            slot.take();
        }
    }

    /// Admits one command against the bounded queue.
    ///
    /// Admission never blocks: a full queue is reported as
    /// [`WorkerError::Saturated`] rather than awaited, so overload cannot
    /// accumulate as pending requests waiting for the worker to catch up.
    async fn admit(&self, command: WorkerCommand) -> Result<(), WorkerError> {
        let sender = self.sender.lock().map_err(|_| WorkerError::Stopped)?;
        let Some(sender) = sender.as_ref() else {
            return Err(WorkerError::Stopped);
        };
        sender.try_send(command).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => WorkerError::Saturated,
            mpsc::error::TrySendError::Closed(_) => WorkerError::Stopped,
        })
    }

    /// Awaits one reply under the configured deadline.
    ///
    /// A dropped reply means the worker exited without answering, which is a
    /// lifetime failure rather than a silent success.
    async fn await_reply<T>(&self, answer: oneshot::Receiver<T>) -> Result<T, WorkerError> {
        match tokio::time::timeout(self.deadline, answer).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(_)) => Err(WorkerError::Stopped),
            Err(_) => Err(WorkerError::TimedOut),
        }
    }
}

/// The synchronous owner of the worker thread.
#[derive(Debug)]
pub struct WorkerHandle {
    join: Option<thread::JoinHandle<()>>,
}

impl WorkerHandle {
    /// Whether the worker thread has finished.
    ///
    /// This is a non-blocking check, so a caller can bound how long it waits
    /// for the thread without moving the wait onto the blocking pool.
    pub fn is_finished(&self) -> bool {
        self.join.as_ref().is_some_and(|join| join.is_finished())
    }

    /// Waits for the worker thread to finish, which is what actually releases
    /// the state store.
    pub fn join(mut self) -> thread::Result<()> {
        match self.join.take() {
            Some(join) => join.join(),
            None => Ok(()),
        }
    }
}

/// A started worker: its client, its thread, and what startup concluded.
#[derive(Debug)]
pub struct WorkerStartup {
    client: WorkerClient,
    handle: Option<WorkerHandle>,
    reconcile: StartupReconcile,
}

impl WorkerStartup {
    /// The async handle used by request handlers.
    pub fn client(&self) -> &WorkerClient {
        &self.client
    }

    /// What the mandatory startup reconciliation attempt concluded.
    pub fn reconcile(&self) -> StartupReconcile {
        self.reconcile
    }

    /// Stops the worker and joins its thread, releasing the state store.
    ///
    /// The stop request cannot be refused, and the join is bounded: a worker
    /// that will not exit must not hold the state lease and the write-ahead
    /// log indefinitely. A worker that outlives its budget is reported as
    /// [`WorkerError::StopTimeout`], and the caller's own exit releases the
    /// lease — the write-ahead log is crash-safe, so the next start recovers
    /// it.
    pub async fn stop(mut self) -> Result<(), WorkerError> {
        self.client.request_stop();
        let Some(handle) = self.handle.take() else {
            return Ok(());
        };
        // The wait is bounded without moving it onto the blocking pool: the
        // thread's completion is polled, and a thread that outlives its budget
        // is left to the process exit rather than holding the lease open.
        let deadline = tokio::time::Instant::now() + WORKER_STOP_DEADLINE;
        while !handle.is_finished() {
            if tokio::time::Instant::now() >= deadline {
                return Err(WorkerError::StopTimeout);
            }
            tokio::time::sleep(WORKER_STOP_POLL).await;
        }
        match handle.join() {
            Ok(()) => Ok(()),
            Err(_) => Err(WorkerError::Stopped),
        }
    }
}

/// What the worker thread reports back through the startup handshake.
enum StartupOutcome {
    Ready { reconcile: StartupReconcile },
    Fatal(ManagementError),
}

/// Starts the dedicated worker thread and waits for its startup result.
///
/// Returns only once the runtime is open and the startup reconciliation attempt
/// has been made, so a caller can never publish a listener whose backing
/// authority failed to load.
pub fn spawn(config: WorkerConfig) -> Result<WorkerStartup, ManagementError> {
    let capacity = config.queue_capacity.max(1);
    let deadline = config.reply_deadline;
    let (sender, receiver) = mpsc::channel(capacity);
    let (startup_tx, startup_rx) = std_mpsc::sync_channel(1);
    let stopping = Arc::new(AtomicBool::new(false));
    let read_snapshot = Arc::new(Mutex::new(None));

    let join = thread::Builder::new()
        .name("wg-basic-management-worker".to_owned())
        .spawn({
            let stopping = Arc::clone(&stopping);
            let read_snapshot = Arc::clone(&read_snapshot);
            move || run(config, receiver, startup_tx, stopping, read_snapshot)
        })
        .map_err(|_| ManagementError::WorkerStartFailed)?;

    let client = WorkerClient {
        sender: Arc::new(Mutex::new(Some(sender))),
        deadline,
        stopping,
        read_snapshot,
    };

    match startup_rx.recv() {
        Ok(StartupOutcome::Ready { reconcile }) => Ok(WorkerStartup {
            client,
            handle: Some(WorkerHandle { join: Some(join) }),
            reconcile,
        }),
        Ok(StartupOutcome::Fatal(error)) => {
            // The thread has already returned; joining here releases the join
            // handle instead of leaving it to the destructor.
            let _ = join.join();
            Err(error)
        }
        // A handshake that never arrives means the thread died before it could
        // report. That is a fatal authority failure by construction.
        Err(_) => {
            let _ = join.join();
            Err(ManagementError::WorkerStartFailed)
        }
    }
}

/// Waits, bounded, for the privileged daemon to answer a capability request.
///
/// The probe is read-only and is the same capability request the doctor
/// makes, so "ready" means the backend is serving **and** admits this peer,
/// not merely that a socket file exists. A missing socket, a refused
/// connection, an unanswered request, or a refusal all mean "not yet".
///
/// Returns whether the backend answered within the budget. The caller does
/// not treat a timeout as fatal: the listener must come up either way, and a
/// backend that never answers is reported as degraded.
///
/// A budget of zero means **no wait at all**: the loop reports "not ready"
/// before it sends a request, so a platform that does not need the wait
/// neither probes nor sleeps.
fn wait_for_backend(socket: &Path, budget: Duration) -> bool {
    use crate::protocol::{request_within, RequestOperation, ResponseBody};
    let deadline = std::time::Instant::now() + budget;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return false;
        }
        if request_within(
            socket,
            RequestOperation::InspectCapabilities,
            u64::MAX,
            remaining,
        )
        .is_ok_and(|response| matches!(response, ResponseBody::Capabilities(_)))
        {
            return true;
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return false;
        }
        thread::sleep(BACKEND_PROBE_INTERVAL.min(remaining));
    }
}

/// The worker body: open the runtime, attempt reconciliation, then serve.
fn run(
    config: WorkerConfig,
    mut receiver: mpsc::Receiver<WorkerCommand>,
    startup: std_mpsc::SyncSender<StartupOutcome>,
    stopping: Arc<AtomicBool>,
    read_snapshot: Arc<Mutex<Option<ReadSnapshot>>>,
) {
    let runtime = match ManagementRuntime::open(&config.state_path, &config.socket) {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = startup.send(StartupOutcome::Fatal(error));
            return;
        }
    };

    // Run bounded operational-row housekeeping on the worker-owned store,
    // before reconciliation and before the HTTP listener can serve requests.
    // These rows are not desired network state and do not advance generation.
    let now = crate::state::now_seconds();
    if let Err(error) = runtime
        .store()
        .purge_expired_sessions(now)
        .and_then(|_| runtime.store().prune_terminal_enrollment_capabilities(now))
    {
        let _ = startup.send(StartupOutcome::Fatal(error.into()));
        return;
    }

    // The privileged daemon is a separate job that starts concurrently with
    // this one, so the startup reconciliation can reach it before it has bound
    // its socket. The wait below is bounded: the listener still comes up
    // either way, and a backend that never appears leaves the startup
    // attempt degraded, which is what the operator has to see.
    wait_for_backend(&config.socket, config.backend_startup_wait);

    // Due clients are disabled before the startup reconcile, so the first
    // apply already omits their peers. A state failure here is fatal for the
    // same reason a session purge failure is: the store cannot be trusted.
    // A reconcile that does not converge is not fatal.
    let expired = match expire_due_commits(&runtime) {
        Ok(expired) => expired,
        Err(error) => {
            let _ = startup.send(StartupOutcome::Fatal(error));
            return;
        }
    };

    // ADR-002 requires an unconditional startup attempt. It is deliberately not
    // conditional on stored convergence evidence, and a degraded result is
    // reported rather than raised: the listener must come up either way.
    let reconcile = match runtime.reconcile_current() {
        Ok(None) => StartupReconcile::NothingToApply,
        Ok(Some(outcome)) if outcome.converged => StartupReconcile::Converged {
            generation: outcome.applied_generation,
        },
        Ok(Some(outcome)) => StartupReconcile::Degraded {
            category: outcome.disposition,
        },
        Err(error) if error.is_fatal_without_authority() => {
            record_expired_degraded_enforcement(&runtime, &expired);
            let _ = startup.send(StartupOutcome::Fatal(error));
            return;
        }
        Err(error) => StartupReconcile::Degraded {
            category: error
                .evidence_category()
                .unwrap_or(AttemptDisposition::BackendUnavailable),
        },
    };
    if matches!(&reconcile, StartupReconcile::Degraded { .. }) {
        record_expired_degraded_enforcement(&runtime, &expired);
    }

    // Publish the startup read snapshot before reporting readiness, so the
    // first `/healthz` or metrics scrape never races an empty cache.
    publish_read_snapshot(&runtime, &read_snapshot);
    if startup.send(StartupOutcome::Ready { reconcile }).is_err() {
        // The caller gave up on the handshake. Nothing is waiting for this
        // worker, so drop the runtime instead of serving nobody.
        return;
    }

    serve(
        runtime,
        &mut receiver,
        &stopping,
        &read_snapshot,
        config.reply_deadline.saturating_sub(MUTATION_REPLY_MARGIN),
    );
    clear_read_snapshot(&read_snapshot);
}

/// Builds the safe product snapshot from durable state.
///
/// A store failure becomes a `StateUnavailable` category rather than an error
/// string, because this reply is what an operator-facing surface would render.
fn product_snapshot(runtime: &ManagementRuntime) -> Result<ProductSnapshotReply, ProductFailure> {
    let store = runtime.store();
    let service = ProductService::new(store);
    let generation = store
        .current_generation()
        .map_err(|_| ProductFailure::StateUnavailable)?;
    let server = service
        .server()
        .map_err(|_| ProductFailure::StateUnavailable)?;
    let interfaces = service
        .managed_interfaces()
        .map_err(|_| ProductFailure::StateUnavailable)?;
    let clients = service
        .list_clients()
        .map_err(|_| ProductFailure::StateUnavailable)?;
    Ok(ProductSnapshotReply {
        generation,
        server,
        interfaces,
        clients,
    })
}

/// Observes every operationally enabled managed interface and maps kernel
/// public keys onto durable product IDs.
///
/// An interface belongs to the managed set independently of its dataplane
/// protocol, so the optional AmneziaWG interface is observed alongside the
/// primary WireGuard one. An operationally disabled network projects no
/// managed interface, so its clients are reported missing without asking netd
/// for an absent device. An unobservable enabled interface fails the whole
/// snapshot rather than reporting its clients as absent.
fn client_telemetry(
    runtime: &ManagementRuntime,
    budget: Duration,
) -> Result<ClientTelemetrySnapshot, ProductFailure> {
    // One overall deadline across every interface so a multi-interface
    // observation cannot multiply the worker's reply budget.
    let deadline = std::time::Instant::now() + budget;
    let service = ProductService::new(runtime.store());
    let clients = service
        .list_clients()
        .map_err(|_| ProductFailure::StateUnavailable)?;
    let product = runtime
        .store()
        .load_product()
        .map_err(|_| ProductFailure::StateUnavailable)?;
    let interfaces = service
        .managed_interfaces()
        .map_err(|_| ProductFailure::StateUnavailable)?;
    let observed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if interfaces.is_empty() {
        return Ok(ClientTelemetrySnapshot {
            observed_at_unix_seconds: observed_at,
            clients: Vec::new(),
            unassociated_peer_count: 0,
            truncated: false,
        });
    }
    let mut devices = Vec::with_capacity(interfaces.len());
    for interface in interfaces {
        if product
            .state
            .network_operational_enabled
            .get(&interface.interface_id)
            .is_some_and(|enabled| !enabled)
        {
            continue;
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(ProductFailure::StateUnavailable);
        }
        devices.push(
            runtime
                .observe_wireguard_device_within(
                    interface.name,
                    interface.dataplane_protocol,
                    remaining,
                )
                .map_err(|_| ProductFailure::StateUnavailable)?,
        );
    }
    let peers = merge_observed_peers(&devices);
    let (clients, unassociated_peer_count, truncated) =
        project_client_telemetry(clients, &peers, observed_at);
    Ok(ClientTelemetrySnapshot {
        observed_at_unix_seconds: observed_at,
        clients,
        unassociated_peer_count,
        truncated,
    })
}

/// Merges observed peers from every managed interface.
///
/// A public key appears at most once: the first observation wins and later
/// duplicates are ignored. Iteration follows the managed-interface order and
/// each device's peer order, so the projection is deterministic.
fn merge_observed_peers(
    devices: &[crate::wireguard::ObservedWireGuardDevice],
) -> Vec<crate::wireguard::ObservedWireGuardPeer> {
    let mut seen = std::collections::HashSet::new();
    let mut peers = Vec::new();
    for device in devices {
        for peer in &device.peers {
            if seen.insert(peer.public_key.clone()) {
                peers.push(peer.clone());
            }
        }
    }
    peers
}

fn project_client_telemetry(
    clients: Vec<ProductClient>,
    peers: &[crate::wireguard::ObservedWireGuardPeer],
    observed_at: u64,
) -> (Vec<ClientTelemetry>, usize, bool) {
    let by_key = peers
        .iter()
        .map(|peer| (peer.public_key.clone(), peer))
        .collect::<std::collections::HashMap<_, _>>();
    let known_keys = clients
        .iter()
        .map(|client| client.public_key.clone())
        .collect::<std::collections::HashSet<_>>();
    let unassociated_peer_count = peers
        .iter()
        .filter(|peer| !known_keys.contains(&peer.public_key))
        .count();
    let truncated = clients.len() > CLIENT_TELEMETRY_LIMIT;
    let clients = clients
        .into_iter()
        .take(CLIENT_TELEMETRY_LIMIT)
        .map(|client| {
            let peer = by_key.get(&client.public_key).copied();
            let enabled = client.settings.enabled.is_enabled();
            let present = peer.is_some();
            let latest = peer.and_then(|peer| peer.latest_handshake.map(|value| value.as_secs()));
            ClientTelemetry {
                client_id: client.client_id,
                peer_id: client.peer_id,
                enabled,
                observation: if present {
                    ClientObservationStatus::Present
                } else {
                    ClientObservationStatus::Missing
                },
                drift: enabled != present,
                endpoint: peer.and_then(|peer| peer.endpoint),
                latest_handshake_unix_seconds: latest,
                latest_handshake_age_seconds: latest.map(|time| observed_at.saturating_sub(time)),
                rx_bytes: peer.and_then(|peer| peer.rx_bytes),
                tx_bytes: peer.and_then(|peer| peer.tx_bytes),
            }
        })
        .collect();
    (clients, unassociated_peer_count, truncated)
}

/// Reads one secret-safe bounded audit page from durable history.
fn audit_page(
    runtime: &ManagementRuntime,
    before: Option<AuditCursor>,
) -> Result<AuditPage, ProductFailure> {
    let mut events = runtime
        .store()
        .audit_events_page(AUDIT_PAGE_LIMIT + 1, before)
        .map_err(|_| ProductFailure::StateUnavailable)?;
    let next_cursor = if events.len() > AUDIT_PAGE_LIMIT {
        events.truncate(AUDIT_PAGE_LIMIT);
        events.last().map(|event| AuditCursor {
            occurred_at: event.occurred_at,
            event_id: event.event_id,
        })
    } else {
        None
    };
    Ok(AuditPage {
        events,
        next_cursor,
    })
}

/// A product command can fail before its commit or after it.
///
/// The two are different facts and are kept apart: a pre-commit failure means
/// nothing changed, while a post-commit failure means the mutation *did* land
/// and only its enforcement is unconfirmed. Collapsing them would turn a
/// degraded receipt back into a failed request.
#[derive(Debug)]
enum ProductCommandError {
    Product(crate::product::ProductError),
}

impl From<crate::product::ProductError> for ProductCommandError {
    fn from(error: crate::product::ProductError) -> Self {
        Self::Product(error)
    }
}

fn run_product_mutation<T>(
    runtime: &ManagementRuntime,
    reconcile_budget: Duration,
    commit: impl FnOnce() -> Result<(T, ProductMutationReceipt), crate::product::ProductError>,
) -> Result<(T, ProductMutationReceipt), ProductCommandError> {
    let (value, pending) = commit()?;
    let receipt = reconcile_receipt(runtime, pending, reconcile_budget);
    Ok((value, receipt))
}

/// Reports a committed mutation as degraded when reconciliation cannot be
/// confirmed: the commit is durable truth, so a later reconcile failure must
/// not turn the response into a failure.
fn reconcile_receipt(
    runtime: &ManagementRuntime,
    pending: ProductMutationReceipt,
    reconcile_budget: Duration,
) -> ProductMutationReceipt {
    match runtime.reconcile_after_commit_within(pending.generation, reconcile_budget) {
        Ok(receipt) => receipt,
        Err(error) => degraded_receipt(pending.generation, &error),
    }
}

/// Schedules the worker loop's next background convergence attempt when a
/// committed mutation has a retryable enforcement outcome.
///
/// A converged receipt and a fail-fast refusal both clear any pending retry:
/// the latest attempt already decided that another apply cannot help.
fn note_mutation_retry(
    reconcile_retry_at: &mut Option<std::time::Instant>,
    receipt: &ProductMutationReceipt,
) {
    *reconcile_retry_at = if receipt.is_retryable() {
        Some(std::time::Instant::now() + RECONCILE_RETRY_INTERVAL)
    } else {
        None
    };
}

/// Records a committed mutation whose enforcement is not confirmed.
///
/// The mutation is already durable, so an audit-write failure must not turn
/// the response into an error. The resource id is a stable identifier and the
/// audit row carries no key material.
fn record_degraded_enforcement_audit(
    runtime: &ManagementRuntime,
    principal_id: Option<PrincipalId>,
    resource_id: impl ToString,
    resource_kind: AuditResourceKind,
    receipt: &ProductMutationReceipt,
) {
    if receipt.is_enforced() {
        return;
    }
    let _ = ProductService::new(runtime.store()).record_degraded_enforcement(
        principal_id,
        resource_id,
        resource_kind,
    );
}

/// Records degraded enforcement for every client the expiry pass disabled.
///
/// Best effort for the same reason as the mutation handlers: the disables are
/// already durable.
fn record_expired_degraded_enforcement(
    runtime: &ManagementRuntime,
    expired: &[(crate::domain::ClientId, DesiredGeneration)],
) {
    for (client_id, generation) in expired {
        let pending = ProductMutationReceipt::pending(*generation);
        record_degraded_enforcement_audit(
            runtime,
            None,
            *client_id,
            AuditResourceKind::Client,
            &pending,
        );
    }
}

fn product_failure(error: ProductCommandError) -> ProductFailure {
    match error {
        ProductCommandError::Product(error) => ProductFailure::classify(&error),
    }
}

/// The command loop. The runtime is the only thing this thread owns.
///
/// The loop is exhaustive over [`WorkerCommand`] on purpose: adding a command
/// without deciding how it is served is a compile error, so the bounded queue
/// can never grow a path that quietly does something else.
/// Disables every due client and returns each expired client with its
/// committed generation.
///
/// Each expired client is its own generation commit; the caller reconciles
/// only the latest one, because applying it includes every earlier due client.
/// The clock is the worker's wall clock. A step that happens while this thread
/// is asleep is noticed when that sleep ends, because the sleep is a monotonic
/// wait for a duration computed up front. There is no poll.
fn expire_due_commits(
    runtime: &ManagementRuntime,
) -> Result<Vec<(crate::domain::ClientId, DesiredGeneration)>, ManagementError> {
    let service = ProductService::new(runtime.store());
    let expired = service
        .expire_due_clients(crate::state::now_seconds())
        .map_err(|error| match error {
            crate::product::ProductError::State(state) => ManagementError::from(state),
            _ => ManagementError::State(crate::state::StateError::Corrupt(
                "client expiry could not be committed",
            )),
        })?;
    Ok(expired
        .into_iter()
        .map(|(client, receipt)| (client.client_id, receipt.generation))
        .collect())
}

/// How long to sleep until the next expiry check.
///
/// An enabled client that is already due keeps a bounded retry wake scheduled,
/// so a failed expiry commit or enforcement is retried instead of waiting for
/// an unrelated command. Any upcoming stored deadline — enabled or disabled —
/// waits until that second; a disabled client whose deadline already passed
/// needs no wake at all, which keeps the timer from polling forever.
const EXPIRY_RETRY_INTERVAL: Duration = Duration::from_secs(1);

fn expiry_wait(runtime: &ManagementRuntime) -> Option<Duration> {
    let product = runtime.store().load_product().ok()?;
    let now = crate::state::now_seconds();
    let soonest = product
        .state
        .clients
        .values()
        .filter_map(|record| {
            let deadline = record.expires_at?;
            if deadline <= now && !record.settings.enabled.is_enabled() {
                None
            } else {
                Some(deadline)
            }
        })
        .min()?;
    if soonest <= now {
        Some(EXPIRY_RETRY_INTERVAL)
    } else {
        Some(Duration::from_secs((soonest - now) as u64))
    }
}

fn serve(
    runtime: ManagementRuntime,
    receiver: &mut mpsc::Receiver<WorkerCommand>,
    stopping: &AtomicBool,
    read_snapshot: &Mutex<Option<ReadSnapshot>>,
    mutation_reconcile_budget: Duration,
) {
    // A configured reply deadline shorter than the default also bounds
    // background work so the worker cannot block past it.
    let background_reconcile_budget = BACKGROUND_RECONCILE_BUDGET.min(mutation_reconcile_budget);
    let mut reconcile_retry_at: Option<std::time::Instant> = None;
    // One current-thread timer. It exists so a stored deadline can wake this
    // thread. It does not accept commands and it does not run a fixed loop.
    let timer = match tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
    {
        Ok(timer) => timer,
        Err(_) => return,
    };
    timer.block_on(async {
        loop {
            // A stop request discards the backlog rather than working through it:
            // the worker is leaving, and every queued command would otherwise hold
            // the state store open for as long as it took to answer them.
            if stopping.load(Ordering::Acquire) {
                break;
            }
            // Due clients are disabled first so the reconcile below also covers
            // expiry. After startup an expiry failure must not take the
            // listener down: the next wake tries the same clients again.
            let expired = expire_due_commits(&runtime).unwrap_or_default();
            if let Some((_, generation)) = expired.last() {
                let pending = ProductMutationReceipt::pending(*generation);
                let receipt = reconcile_receipt(&runtime, pending, background_reconcile_budget);
                publish_read_snapshot(&runtime, read_snapshot);
                note_mutation_retry(&mut reconcile_retry_at, &receipt);
                if !receipt.is_enforced() {
                    record_expired_degraded_enforcement(&runtime, &expired);
                }
            } else if reconcile_retry_at.is_some_and(|at| std::time::Instant::now() >= at) {
                // A committed mutation whose inline reconcile exhausted its
                // reply budget is retried here, never by delaying the reply
                // that already told the caller the commit was durable. Applies
                // run on this one worker loop, so background retries never
                // overlap each other or an expiry reconcile.
                let retryable = match runtime.reconcile_current_within(background_reconcile_budget)
                {
                    Ok(None) => false,
                    Ok(Some(outcome)) if outcome.converged => false,
                    Ok(Some(outcome)) => disposition_is_retryable(outcome.disposition),
                    Err(error) => error_is_retryable(&error),
                };
                publish_read_snapshot(&runtime, read_snapshot);
                reconcile_retry_at = if retryable {
                    Some(std::time::Instant::now() + RECONCILE_RETRY_INTERVAL)
                } else {
                    None
                };
            }
            let retry_wait = reconcile_retry_at
                .map(|at| at.saturating_duration_since(std::time::Instant::now()));
            let wait = match (expiry_wait(&runtime), retry_wait) {
                (Some(expiry), Some(retry)) => Some(expiry.min(retry)),
                (expiry, retry) => expiry.or(retry),
            };
            let command = if let Some(wait) = wait {
                tokio::select! {
                    biased;
                    command = receiver.recv() => command,
                    _ = tokio::time::sleep(wait) => continue,
                }
            } else {
                receiver.recv().await
            };
            let Some(command) = command else {
                break;
            };
            if stopping.load(Ordering::Acquire) {
                break;
            }
            match command {
                WorkerCommand::Health { reply } => {
                    // The projection cannot fail: it is derived from stored
                    // evidence, and an unreadable store degrades the projection
                    // rather than raising.
                    let _ = reply.send(Ok(runtime.health()));
                }
                WorkerCommand::ProbeBackend { reply } => {
                    // Cannot fail by construction: the probe reports non-answer as a
                    // value, so a backend outage is not a worker fault. The
                    // backend call shares the command reply budget so a stalled
                    // listener cannot hold every queued command past its reply
                    // deadline.
                    let _ = reply.send(runtime.probe_backend_within(mutation_reconcile_budget));
                }
                WorkerCommand::SetAdminPassword {
                    username,
                    password,
                    reply,
                } => {
                    let auth = AuthService::new(runtime.store());
                    let _ = reply.send(
                        auth.set_password(&username, &password)
                            .map(|principal| {
                                auth.status()
                                    .ok()
                                    .flatten()
                                    .unwrap_or_else(|| status_from(&principal))
                            })
                            .map_err(AuthFailure::from),
                    );
                }
                WorkerCommand::Authenticate {
                    username,
                    password,
                    reply,
                } => {
                    let auth = AuthService::new(runtime.store());
                    let _ = reply.send(
                        auth.authenticate(&username, &password)
                            .map_err(AuthFailure::from),
                    );
                }
                WorkerCommand::ResolveSession { presented, reply } => {
                    let auth = AuthService::new(runtime.store());
                    let _ = reply.send(auth.resolve_session(&presented).map_err(AuthFailure::from));
                }
                WorkerCommand::RevokeSession { presented, reply } => {
                    let auth = AuthService::new(runtime.store());
                    let _ = reply.send(auth.revoke_session(&presented).map_err(AuthFailure::from));
                }
                WorkerCommand::RevokeAllSessions {
                    principal_id,
                    reply,
                } => {
                    let auth = AuthService::new(runtime.store());
                    let _ = reply.send(
                        auth.revoke_all_sessions(principal_id)
                            .map_err(AuthFailure::from),
                    );
                }
                WorkerCommand::PurgeExpiredSessions { reply } => {
                    let auth = AuthService::new(runtime.store());
                    let _ = reply.send(auth.purge_expired_sessions().map_err(AuthFailure::from));
                }
                WorkerCommand::AdminStatus { reply } => {
                    let auth = AuthService::new(runtime.store());
                    let _ = reply.send(auth.status().map_err(AuthFailure::from));
                }
                WorkerCommand::ProductSnapshot { reply } => {
                    let _ = reply.send(product_snapshot(&runtime));
                }
                WorkerCommand::ClientTelemetry { reply } => {
                    let _ = reply.send(client_telemetry(&runtime, mutation_reconcile_budget));
                }
                WorkerCommand::NetworkPrerequisites { reply } => {
                    let _ = reply.send(
                        runtime
                            .network_prerequisites_within(mutation_reconcile_budget)
                            .map_err(|_| ProductFailure::StateUnavailable),
                    );
                }
                WorkerCommand::AuditPage { before, reply } => {
                    let _ = reply.send(audit_page(&runtime, before));
                }
                WorkerCommand::SetupServer { command, reply } => {
                    let principal_id = command.principal_id;
                    let service = ProductService::new(runtime.store());
                    let result = run_product_mutation(&runtime, mutation_reconcile_budget, || {
                        service.setup_server(command)
                    })
                    .map(|(server, receipt)| SetupReply { server, receipt })
                    .map_err(product_failure);
                    if let Ok(reply_value) = &result {
                        publish_read_snapshot(&runtime, read_snapshot);
                        note_mutation_retry(&mut reconcile_retry_at, &reply_value.receipt);
                        record_degraded_enforcement_audit(
                            &runtime,
                            Some(principal_id),
                            reply_value.server.interface_id,
                            AuditResourceKind::Server,
                            &reply_value.receipt,
                        );
                    }
                    let _ = reply.send(result);
                }
                WorkerCommand::SetupAmneziaServer { command, reply } => {
                    let principal_id = command.principal_id;
                    let service = ProductService::new(runtime.store());
                    let result = run_product_mutation(&runtime, mutation_reconcile_budget, || {
                        service.setup_amnezia_server(command)
                    })
                    .map(|(server, receipt)| SetupReply { server, receipt })
                    .map_err(product_failure);
                    if let Ok(reply_value) = &result {
                        publish_read_snapshot(&runtime, read_snapshot);
                        note_mutation_retry(&mut reconcile_retry_at, &reply_value.receipt);
                        record_degraded_enforcement_audit(
                            &runtime,
                            Some(principal_id),
                            reply_value.server.interface_id,
                            AuditResourceKind::Server,
                            &reply_value.receipt,
                        );
                    }
                    let _ = reply.send(result);
                }
                WorkerCommand::CreateClient { command, reply } => {
                    let principal_id = command.principal_id;
                    let service = ProductService::new(runtime.store());
                    let result = run_product_mutation(&runtime, mutation_reconcile_budget, || {
                        service.create_client(command)
                    })
                    .map(|(client, receipt)| ClientMutationReply { client, receipt })
                    .map_err(product_failure);
                    if let Ok(reply_value) = &result {
                        publish_read_snapshot(&runtime, read_snapshot);
                        note_mutation_retry(&mut reconcile_retry_at, &reply_value.receipt);
                        record_degraded_enforcement_audit(
                            &runtime,
                            Some(principal_id),
                            reply_value.client.client_id,
                            AuditResourceKind::Client,
                            &reply_value.receipt,
                        );
                    }
                    let _ = reply.send(result);
                }
                WorkerCommand::UpdateClient { command, reply } => {
                    let principal_id = command.principal_id;
                    let service = ProductService::new(runtime.store());
                    let result = run_product_mutation(&runtime, mutation_reconcile_budget, || {
                        service.update_client(command)
                    })
                    .map(|(client, receipt)| ClientMutationReply { client, receipt })
                    .map_err(product_failure);
                    if let Ok(reply_value) = &result {
                        publish_read_snapshot(&runtime, read_snapshot);
                        note_mutation_retry(&mut reconcile_retry_at, &reply_value.receipt);
                        record_degraded_enforcement_audit(
                            &runtime,
                            Some(principal_id),
                            reply_value.client.client_id,
                            AuditResourceKind::Client,
                            &reply_value.receipt,
                        );
                    }
                    let _ = reply.send(result);
                }
                WorkerCommand::SetClientEnabled { command, reply } => {
                    let principal_id = command.principal_id;
                    let service = ProductService::new(runtime.store());
                    let result = run_product_mutation(&runtime, mutation_reconcile_budget, || {
                        service.set_client_enabled(command)
                    })
                    .map(|(client, receipt)| ClientMutationReply { client, receipt })
                    .map_err(product_failure);
                    if let Ok(reply_value) = &result {
                        publish_read_snapshot(&runtime, read_snapshot);
                        note_mutation_retry(&mut reconcile_retry_at, &reply_value.receipt);
                        record_degraded_enforcement_audit(
                            &runtime,
                            Some(principal_id),
                            reply_value.client.client_id,
                            AuditResourceKind::Client,
                            &reply_value.receipt,
                        );
                    }
                    let _ = reply.send(result);
                }
                WorkerCommand::DeleteClient { command, reply } => {
                    let principal_id = command.principal_id;
                    let client_id = command.client_id;
                    let service = ProductService::new(runtime.store());
                    let result = service
                        .delete_client(command)
                        .map(|pending| {
                            reconcile_receipt(&runtime, pending, mutation_reconcile_budget)
                        })
                        .map_err(|error| product_failure(error.into()));
                    if let Ok(receipt) = &result {
                        publish_read_snapshot(&runtime, read_snapshot);
                        note_mutation_retry(&mut reconcile_retry_at, receipt);
                        record_degraded_enforcement_audit(
                            &runtime,
                            Some(principal_id),
                            client_id,
                            AuditResourceKind::Client,
                            receipt,
                        );
                    }
                    let _ = reply.send(result);
                }
                WorkerCommand::ClientConfig { client_id, reply } => {
                    let store = runtime.store();
                    let result = (|| -> Result<SecretArtifact, ProductFailure> {
                        let loaded = store.load().map_err(|_| ProductFailure::StateUnavailable)?;
                        let product = store
                            .load_product()
                            .map_err(|_| ProductFailure::StateUnavailable)?;
                        crate::product::service::render_client_export(
                            &loaded.state,
                            &product.state,
                            client_id,
                        )
                        .map_err(|error| ProductFailure::classify(&error))
                    })();
                    let _ = reply.send(result);
                }
                WorkerCommand::CreateEnrollmentLink {
                    principal_id,
                    client_id,
                    ttl_seconds,
                    reply,
                } => {
                    let result = ProductService::new(runtime.store())
                        .create_enrollment_link(principal_id, client_id, ttl_seconds)
                        .map_err(|error| ProductFailure::classify(&error));
                    let _ = reply.send(result);
                }
                WorkerCommand::RevokeEnrollmentLink {
                    principal_id,
                    capability_id,
                    reply,
                } => {
                    let result = ProductService::new(runtime.store())
                        .revoke_enrollment_link(principal_id, capability_id)
                        .map_err(|error| ProductFailure::classify(&error));
                    let _ = reply.send(result);
                }
                WorkerCommand::ConsumeEnrollment {
                    capability_id,
                    token,
                    reply,
                } => {
                    let result = ProductService::new(runtime.store())
                        .consume_enrollment_link(capability_id, &token)
                        .map_err(|error| ProductFailure::classify(&error));
                    if result.is_ok() {
                        publish_read_snapshot(&runtime, read_snapshot);
                    }
                    let _ = reply.send(result);
                }
            }
        }
    });
    // Falling out of the loop drops `runtime`, which closes the state store.
}

/// Projects a principal that was just written into an [`AdminStatus`].
///
/// Used only when the re-read after a write is somehow unavailable, so the
/// caller still gets the identity and username it just stored rather than
/// nothing at all.
fn status_from(principal: &crate::state::PrincipalRecord) -> AdminStatus {
    AdminStatus {
        principal_id: principal.id,
        username: principal.username.clone(),
        enabled: principal.enabled,
        live_sessions: 0,
        created_at: principal.created_at,
        updated_at: principal.updated_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::StateStore;
    use std::fs;

    fn product_client(public_key: crate::domain::PublicKey) -> ProductClient {
        ProductClient {
            client_id: crate::domain::ClientId::new(),
            peer_id: crate::domain::PeerId::new(),
            interface_id: crate::domain::InterfaceId::new(),
            public_key,
            assigned_address: "10.8.0.2/32".parse().unwrap(),
            assigned_ipv6_address: None,
            settings: crate::product::ClientProductSettings {
                label: crate::product::ClientLabel::new("fixture").unwrap(),
                enabled: crate::product::ClientEnabled::Enabled,
                client_keepalive_seconds: None,
                created_at: 0,
                updated_at: 0,
            },
            route_policy: Default::default(),
            dns_servers: Vec::new(),
            expires_at: None,
            expiry_state: crate::product::ExpiryState::None,
            preshared_key_configured: false,
            mtu: None,
            private_key_held_on_device: false,
            dataplane_protocol: crate::domain::DataplaneProtocol::WireGuard,
        }
    }

    fn observed_peer(
        public_key: crate::domain::PublicKey,
    ) -> crate::wireguard::ObservedWireGuardPeer {
        crate::wireguard::ObservedWireGuardPeer {
            public_key,
            allowed_ips: Vec::new(),
            persistent_keepalive_seconds: None,
            endpoint: None,
            latest_handshake: None,
            rx_bytes: None,
            tx_bytes: None,
            preshared_key_configured: false,
        }
    }

    fn key_of(fill: u8) -> crate::domain::PublicKey {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode([fill; 32]);
        crate::domain::PublicKey::new(encoded).unwrap()
    }

    #[test]
    fn telemetry_projection_caps_a_maximum_sized_backend_snapshot() {
        let key = key_of(b'A');
        let clients = (0..4_096).map(|_| product_client(key.clone())).collect();
        let (telemetry, unassociated, truncated) =
            project_client_telemetry(clients, &[], 1_800_000_000);
        assert_eq!(telemetry.len(), CLIENT_TELEMETRY_LIMIT);
        assert_eq!(unassociated, 0);
        assert!(truncated);
        assert!(telemetry
            .iter()
            .all(|row| row.drift && row.observation == ClientObservationStatus::Missing));
    }

    #[test]
    fn telemetry_projects_clients_from_every_managed_interface() {
        let second_key = key_of(b'B');
        let stray_key = key_of(b'C');
        // `second_key` exists only on the second interface, so projecting its
        // client proves every managed interface was observed. `stray_key`
        // appears on both, so unassociated counting proves deduplication.
        let devices = vec![
            crate::wireguard::ObservedWireGuardDevice {
                interface: "wg0".parse().unwrap(),
                public_key: None,
                listen_port: None,
                peers: vec![observed_peer(stray_key.clone())],
            },
            crate::wireguard::ObservedWireGuardDevice {
                interface: "awg0".parse().unwrap(),
                public_key: None,
                listen_port: None,
                peers: vec![
                    observed_peer(second_key.clone()),
                    observed_peer(stray_key.clone()),
                ],
            },
        ];
        let peers = merge_observed_peers(&devices);
        assert_eq!(peers.len(), 2, "a duplicate peer key is merged once");
        assert_eq!(peers[0].public_key, stray_key);
        assert_eq!(peers[1].public_key, second_key);

        let clients = vec![product_client(second_key), product_client(key_of(b'A'))];
        let (telemetry, unassociated, truncated) =
            project_client_telemetry(clients, &peers, 1_800_000_000);
        assert!(!truncated);
        assert_eq!(
            unassociated, 1,
            "only the unknown observed peer is unassociated"
        );
        assert_eq!(telemetry.len(), 2);
        assert_eq!(telemetry[0].observation, ClientObservationStatus::Present);
        assert!(!telemetry[0].drift);
        assert_eq!(telemetry[1].observation, ClientObservationStatus::Missing);
        assert!(telemetry[1].drift);
    }

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "wg-basic-worker-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            crate::state::privacy::restrict_directory(&path).unwrap();
            Self { path }
        }

        fn db(&self) -> PathBuf {
            self.path.join("state.db")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// A socket path that cannot exist, so startup reconciliation is guaranteed
    /// to degrade rather than depend on a running netd.
    fn absent_socket(temp: &TempDir) -> PathBuf {
        #[cfg(windows)]
        {
            let label = temp
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .expect("temp directory name is Unicode");
            PathBuf::from(format!(r"\\.\pipe\{label}"))
        }
        #[cfg(not(windows))]
        {
            temp.path.join("no-such-netd.sock")
        }
    }

    /// A worker configuration for a host where no backend is running.
    ///
    /// The startup wait is zero: these tests are about the worker's command
    /// vocabulary and its degraded startup, and a backend that can never
    /// answer must not make them wait out the production budget.
    fn config_without_backend(temp: &TempDir) -> WorkerConfig {
        WorkerConfig {
            backend_startup_wait: Duration::ZERO,
            ..WorkerConfig::new(temp.db(), absent_socket(temp))
        }
    }

    #[tokio::test]
    async fn the_startup_wait_gives_up_on_a_backend_that_never_answers() {
        let temp = TempDir::new();
        // A backend that cannot exist is never ready, so the wait reports
        // "not ready" instead of blocking the listener forever.
        assert!(!wait_for_backend(&absent_socket(&temp), Duration::ZERO));
        assert!(!wait_for_backend(
            &absent_socket(&temp),
            Duration::from_millis(200)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn the_startup_wait_bounds_a_stalled_backend_probe() {
        use std::os::unix::net::UnixListener;
        let temp = TempDir::new();
        let socket = temp.path.join("stalled-netd.sock");
        let listener = UnixListener::bind(&socket).expect("bind stalled socket");
        let stall = thread::spawn(move || {
            if let Ok((_stream, _)) = listener.accept() {
                thread::sleep(Duration::from_secs(1));
            }
        });
        let started = std::time::Instant::now();
        assert!(!wait_for_backend(&socket, Duration::from_millis(100)));
        assert!(
            started.elapsed() < Duration::from_millis(600),
            "a stalled probe must not outlive the startup budget: {:?}",
            started.elapsed()
        );
        stall.join().unwrap();
    }

    #[tokio::test]
    async fn the_startup_wait_bound_is_darwin_specific() {
        // The wait exists because launchd starts the two jobs concurrently.
        // Linux's units order them, so the bound is zero there and the
        // listener must not be delayed.
        if cfg!(target_os = "macos") {
            assert_eq!(BACKEND_STARTUP_WAIT, Duration::from_secs(10));
        } else {
            assert_eq!(BACKEND_STARTUP_WAIT, Duration::ZERO);
        }
        // A zero budget is not a wait: it reports "not ready" without asking
        // the backend anything.
        let temp = TempDir::new();
        let started = std::time::Instant::now();
        assert!(!wait_for_backend(&absent_socket(&temp), Duration::ZERO));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "a zero budget must not probe or sleep"
        );
    }

    #[tokio::test]
    async fn a_started_worker_answers_health_and_shuts_down() {
        let temp = TempDir::new();
        let config = config_without_backend(&temp);
        let startup = spawn(config).expect("a fresh store and an absent netd still start");

        // The installation manages no interface, so there is nothing to apply.
        assert_eq!(startup.reconcile(), StartupReconcile::NothingToApply);

        let health = startup
            .client()
            .health()
            .await
            .expect("health is answerable without netd");
        assert!(health.database_healthy, "an opened store is healthy");

        startup.stop().await.expect("a clean shutdown");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_stalled_backend_cannot_block_the_worker_past_its_reply_deadline() {
        use std::os::unix::net::UnixListener;

        let temp = TempDir::new();
        let socket = temp.path.join("stalled-backend.sock");
        let listener = UnixListener::bind(&socket).expect("bind the stalled backend");
        let (release, released) = std::sync::mpsc::channel::<()>();
        let stall = thread::spawn(move || {
            let mut held = Vec::new();
            if let Ok((stream, _)) = listener.accept() {
                held.push(stream);
            }
            let _ = released.recv();
            drop(held);
        });

        // The command budget is this deadline minus the one-second reply
        // margin. A stalled probe must return inside its budget so a queued
        // command is still answered before the reply deadline. The queued
        // command is deliberately a cheap state read rather than a login:
        // Argon2 verification is CPU-bound and would measure hashing time
        // instead of the probe budget this test pins.
        let reply_deadline = Duration::from_secs(3);
        let startup = spawn(WorkerConfig {
            backend_startup_wait: Duration::ZERO,
            reply_deadline,
            ..WorkerConfig::new(temp.db(), socket)
        })
        .expect("a fresh store starts while the backend is stalled");
        assert_eq!(startup.reconcile(), StartupReconcile::NothingToApply);

        let client = startup.client();
        let started = std::time::Instant::now();
        let (probe, status) = tokio::join!(client.probe_backend(), client.admin_status());
        let elapsed = started.elapsed();

        let probe = probe.expect("a stalled backend is a non-answer, not a worker timeout");
        assert!(!probe.answered);
        let status = status.expect("the queued command is answered after the bounded probe");
        assert!(status.is_none(), "a fresh store has no administrator");
        assert!(
            elapsed < reply_deadline,
            "probe plus queued login must finish inside the reply deadline: {elapsed:?}"
        );

        release.send(()).ok();
        stall.join().unwrap();
        startup.stop().await.expect("a clean shutdown");
    }

    #[tokio::test]
    async fn a_degraded_startup_still_serves_health() {
        let temp = TempDir::new();
        // Commit a real desired state so startup reconciliation has work to do
        // and fails against the absent socket.
        let store = StateStore::initialize(temp.db()).unwrap();
        store
            .mutate(crate::domain::INITIAL_DESIRED_GENERATION, |_| {
                Ok(minimal_managed_state())
            })
            .unwrap();
        drop(store);

        let startup =
            spawn(config_without_backend(&temp)).expect("an absent netd is degraded, not fatal");
        assert!(
            startup.reconcile().is_degraded(),
            "{:?}",
            startup.reconcile()
        );
        assert_eq!(
            startup.reconcile(),
            StartupReconcile::Degraded {
                category: AttemptDisposition::BackendUnavailable
            }
        );

        // The listener-relevant promise: health is still answerable, because the
        // operator needs the surface to diagnose the outage.
        let health = startup.client().health().await.expect("degraded health");
        assert!(!health.netd_reachable);
        assert!(!health.is_healthy());

        startup.stop().await.expect("a clean shutdown");
    }

    #[tokio::test]
    async fn an_unusable_state_path_is_fatal() {
        let temp = TempDir::new();
        // A directory where the database should be cannot be opened.
        let bogus = temp.path.join("not-a-database");
        fs::create_dir(&bogus).unwrap();

        let error = spawn(WorkerConfig {
            backend_startup_wait: Duration::ZERO,
            ..WorkerConfig::new(&bogus, absent_socket(&temp))
        })
        .expect_err("an unopenable store has no authority to administer");
        assert!(error.is_fatal_without_authority(), "{error}");
    }

    #[tokio::test]
    async fn a_full_queue_is_refused_rather_than_queued() {
        // A hand-built channel makes the bound observable without depending on
        // worker drain timing, which is the property actually under test.
        let (sender, mut receiver) = mpsc::channel(1);
        let client = WorkerClient {
            sender: Arc::new(Mutex::new(Some(sender))),
            deadline: Duration::from_secs(5),
            stopping: Arc::new(AtomicBool::new(false)),
            read_snapshot: Arc::new(Mutex::new(None)),
        };

        // Occupy the only slot with a command nobody will ever answer.
        let (stranded, _unanswered) = oneshot::channel();
        client
            .admit(WorkerCommand::Health { reply: stranded })
            .await
            .expect("the first command fits in the bound");

        // The next one is refused, not queued: this is what stops a flood from
        // becoming an unbounded backlog.
        let (refused, _unanswered) = oneshot::channel();
        let refusal = client
            .admit(WorkerCommand::Health { reply: refused })
            .await
            .expect_err("a full queue refuses admission");
        assert!(
            matches!(refusal, WorkerError::Saturated),
            "{refusal} must be a saturation answer"
        );
        assert!(
            refusal.is_overload(),
            "saturation is an overload answer, not a product failure"
        );

        // Only draining the slot widens admission again.
        assert!(
            receiver.try_recv().is_ok(),
            "the worker drained one command"
        );
        let (admitted, _unanswered) = oneshot::channel();
        client
            .admit(WorkerCommand::Health { reply: admitted })
            .await
            .expect("admission resumes after a drain");
    }

    #[tokio::test]
    async fn a_stop_request_is_never_refused_by_a_full_queue() {
        // The stop request used to ride the bounded queue, where it was
        // refused exactly when the service was busiest. A refused stop leaves
        // the worker running with the state store open, so the stop now closes
        // the queue instead.
        let (sender, _receiver) = mpsc::channel(1);
        let client = WorkerClient {
            sender: Arc::new(Mutex::new(Some(sender))),
            deadline: Duration::from_secs(5),
            stopping: Arc::new(AtomicBool::new(false)),
            read_snapshot: Arc::new(Mutex::new(None)),
        };

        // Fill the queue so an admission would be refused.
        let (occupied, _unanswered) = oneshot::channel();
        client
            .admit(WorkerCommand::Health { reply: occupied })
            .await
            .expect("the first command fits in the bound");
        let (refused, _unanswered) = oneshot::channel();
        assert!(
            client
                .admit(WorkerCommand::Health { reply: refused })
                .await
                .is_err(),
            "the queue is full"
        );

        // The stop still goes through.
        client.request_stop();
        assert!(
            client.stopping.load(Ordering::Acquire),
            "the stop request was observed"
        );
        let error = client
            .health()
            .await
            .expect_err("a stopped worker answers nothing");
        assert!(matches!(error, WorkerError::Stopped), "{error}");
    }

    #[tokio::test]
    async fn a_stopped_worker_discards_the_backlog_and_closes_the_store() {
        // A stop request must not work through the backlog: every queued
        // command would hold the state store open for as long as it took to
        // answer them.
        let temp = TempDir::new();
        let startup = spawn(config_without_backend(&temp)).unwrap();
        let client = startup.client().clone();

        // Occupy the worker with a command nobody will ever answer, then stop
        // it. The stop must not wait for that command.
        let (stranded, _unanswered) = oneshot::channel();
        client
            .admit(WorkerCommand::ProductSnapshot { reply: stranded })
            .await
            .ok();

        let started = std::time::Instant::now();
        startup.stop().await.expect("a clean shutdown");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the stop waited for the backlog: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn a_closed_queue_reports_a_stopped_worker() {
        let temp = TempDir::new();
        let startup = spawn(config_without_backend(&temp)).unwrap();
        let client = startup.client().clone();
        startup.stop().await.expect("a clean shutdown");

        let error = client
            .health()
            .await
            .expect_err("a stopped worker answers nothing");
        assert!(matches!(error, WorkerError::Stopped), "{error}");
        assert!(error.is_overload());
    }

    #[tokio::test]
    async fn a_missed_reply_deadline_is_overload_not_success() {
        let temp = TempDir::new();
        let mut config = config_without_backend(&temp);
        // A deadline this short cannot be met by a healthy round trip, which is
        // the point: the caller is bounded even if the worker misbehaves.
        config.reply_deadline = Duration::ZERO;
        let startup = spawn(config).expect("worker starts");
        let client = startup.client().clone();

        // Either the reply beat the zero deadline or it did not; both are
        // truthful. What must never happen is a silent success on a dropped
        // channel.
        match client.health().await {
            Ok(_) => {}
            Err(error) => assert!(error.is_overload(), "{error}"),
        }
        let _ = startup.stop().await;
    }

    #[tokio::test]
    async fn telemetry_succeeds_when_the_network_is_operationally_disabled() {
        let temp = TempDir::new();
        let startup = spawn(config_without_backend(&temp)).expect("worker starts");
        let client = startup.client().clone();
        let admin = client
            .set_admin_password("admin".into(), "an administrator password".into())
            .await
            .expect("provision admin");
        let setup = client
            .setup_server(ServerSetupCommand {
                principal_id: admin.principal_id,
                expected_generation: DesiredGeneration::default(),
                interface_name: "wg0".parse().unwrap(),
                tunnel_prefix: crate::domain::NetworkPrefix::new("10.8.0.0/24".parse().unwrap()),
                ipv6_tunnel_prefix: None,
                server_address: None,
                ipv6_server_address: None,
                listen_port: 51820,
                advertised_endpoint: crate::product::AdvertisedEndpoint::new(
                    "vpn.example.com",
                    51820,
                )
                .unwrap(),
                egress_interface: "eth0".parse().unwrap(),
                ipv4_forwarding_required: true,
                ipv6_forwarding_required: false,
                masquerade: true,
                mode: None,
                destination_prefixes: Vec::new(),
                default_client_route_policy: crate::domain::ClientRoutePolicy::default(),
            })
            .await
            .expect("server setup");
        let created = client
            .create_client(ClientCreateCommand {
                principal_id: admin.principal_id,
                expected_generation: setup.receipt.generation,
                interface_id: setup.server.interface_id,
                label: crate::product::ClientLabel::new("disabled-network").unwrap(),
                requested_address: None,
                requested_ipv6_address: None,
                route_policy: None,
                dns_servers: Vec::new(),
                client_keepalive_seconds: None,
                expires_at: None,
                preshared_key: None,
                mtu: None,
                client_public_key: None,
            })
            .await
            .expect("client create");
        startup.stop().await.expect("clean shutdown");

        let store = StateStore::open(temp.db()).expect("state store");
        ProductService::new(&store)
            .set_network_enabled(created.receipt.generation, false)
            .expect("disable network");
        drop(store);

        let startup = spawn(config_without_backend(&temp)).expect("worker restarts");
        let telemetry = startup
            .client()
            .client_telemetry()
            .await
            .expect("disabled network telemetry is available");
        let observed = telemetry
            .clients
            .iter()
            .find(|telemetry| telemetry.client_id == created.client.client_id)
            .expect("configured client is present in telemetry");
        assert_eq!(
            observed.observation,
            crate::product::ClientObservationStatus::Missing
        );
        startup.stop().await.expect("clean shutdown");
    }

    #[tokio::test]
    async fn degraded_committed_mutations_emit_enforcement_degraded_audit_rows() {
        let temp = TempDir::new();
        let startup = spawn(config_without_backend(&temp)).expect("worker starts");
        let client = startup.client().clone();
        let admin = client
            .set_admin_password("admin".into(), "an administrator password".into())
            .await
            .expect("provision admin");

        let setup = client
            .setup_server(ServerSetupCommand {
                principal_id: admin.principal_id,
                expected_generation: DesiredGeneration::default(),
                interface_name: "wg0".parse().unwrap(),
                tunnel_prefix: crate::domain::NetworkPrefix::new("10.8.0.0/24".parse().unwrap()),
                ipv6_tunnel_prefix: None,
                server_address: None,
                ipv6_server_address: None,
                listen_port: 51820,
                advertised_endpoint: crate::product::AdvertisedEndpoint::new(
                    "vpn.example.com",
                    51820,
                )
                .unwrap(),
                egress_interface: "eth0".parse().unwrap(),
                ipv4_forwarding_required: true,
                ipv6_forwarding_required: false,
                masquerade: true,
                mode: None,
                destination_prefixes: Vec::new(),
                default_client_route_policy: crate::domain::ClientRoutePolicy::default(),
            })
            .await
            .expect("server setup");
        assert!(!setup.receipt.is_enforced());

        let created = client
            .create_client(ClientCreateCommand {
                principal_id: admin.principal_id,
                expected_generation: setup.receipt.generation,
                interface_id: setup.server.interface_id,
                label: crate::product::ClientLabel::new("degraded-audit").unwrap(),
                requested_address: None,
                requested_ipv6_address: None,
                route_policy: None,
                dns_servers: Vec::new(),
                client_keepalive_seconds: None,
                expires_at: None,
                preshared_key: None,
                mtu: None,
                client_public_key: None,
            })
            .await
            .expect("client create");
        assert!(!created.receipt.is_enforced());

        let deleted = client
            .delete_client(crate::product::ClientDeleteCommand {
                principal_id: admin.principal_id,
                expected_generation: created.receipt.generation,
                client_id: created.client.client_id,
            })
            .await
            .expect("client delete");
        assert!(!deleted.is_enforced());

        let page = client.audit_page(None).await.expect("audit page");
        let server_id = setup.server.interface_id.to_string();
        let client_id = created.client.client_id.to_string();
        let server_row = page
            .events
            .iter()
            .find(|event| {
                event.action == crate::product::AuditAction::EnforcementDegraded
                    && event.resource_kind == AuditResourceKind::Server
            })
            .expect("server degraded audit row");
        assert_eq!(server_row.resource_id.as_deref(), Some(server_id.as_str()));
        assert_eq!(server_row.principal_id, Some(admin.principal_id));
        let client_rows = page
            .events
            .iter()
            .filter(|event| {
                event.action == crate::product::AuditAction::EnforcementDegraded
                    && event.resource_kind == AuditResourceKind::Client
            })
            .collect::<Vec<_>>();
        assert_eq!(client_rows.len(), 2, "create and delete both emit rows");
        assert!(client_rows
            .iter()
            .all(|event| event.resource_id.as_deref() == Some(client_id.as_str())));
        assert!(client_rows
            .iter()
            .all(|event| event.principal_id == Some(admin.principal_id)));
        let serialized = serde_json::to_string(&page).expect("audit page is serializable");
        assert!(!serialized.contains("private_key"));
        assert!(!serialized.contains("preshared_key"));

        startup.stop().await.expect("clean shutdown");
    }

    #[test]
    fn a_post_commit_reconcile_failure_returns_the_committed_value_as_degraded() {
        let temp = TempDir::new();
        let store = StateStore::initialize(temp.db()).unwrap();
        // A present interface with no listen port cannot be projected. Durable
        // state written by an older binary can still carry that shape, so the
        // post-commit reconcile fails before it can reach the backend: a
        // state/projection fault rather than a backend refusal.
        let state = minimal_managed_state();
        let interface_id = state.interfaces[0].id;
        store
            .mutate(crate::domain::INITIAL_DESIRED_GENERATION, |_| Ok(state))
            .unwrap();
        {
            let connection = store.lock().unwrap();
            let updated = connection
                .execute(
                    "UPDATE managed_interfaces SET listen_port = NULL WHERE id = ?1",
                    rusqlite::params![interface_id.to_string()],
                )
                .unwrap();
            assert_eq!(updated, 1);
        }
        drop(store);
        let runtime = ManagementRuntime::open(&temp.db(), absent_socket(&temp)).unwrap();
        let generation = DesiredGeneration::new(1).unwrap();
        let (value, receipt) = run_product_mutation(&runtime, Duration::from_secs(4), || {
            Ok((7u32, ProductMutationReceipt::pending(generation)))
        })
        .expect("a committed value survives a reconcile failure");
        assert_eq!(value, 7);
        assert_eq!(receipt.generation, generation);
        assert_eq!(
            receipt.enforcement.degraded_category(),
            Some(crate::product::DegradedCategory::ReconcileUnavailable)
        );
        assert!(!receipt.is_enforced());
    }

    #[test]
    fn a_degraded_mutation_schedules_the_background_retry_and_convergence_clears_it() {
        let generation = DesiredGeneration::new(1).unwrap();
        let mut retry = None;
        note_mutation_retry(
            &mut retry,
            &ProductMutationReceipt::degraded(
                generation,
                crate::product::DegradedCategory::BackendTimeout,
                true,
            ),
        );
        assert!(retry.is_some());
        note_mutation_retry(&mut retry, &ProductMutationReceipt::converged(generation));
        assert!(retry.is_none());
        note_mutation_retry(&mut retry, &ProductMutationReceipt::pending(generation));
        assert!(retry.is_some());
        note_mutation_retry(
            &mut retry,
            &ProductMutationReceipt::degraded(
                generation,
                crate::product::DegradedCategory::BackendRefused,
                false,
            ),
        );
        assert!(
            retry.is_none(),
            "a fail-fast non-retryable outcome must clear the background retry"
        );
    }

    #[test]
    fn background_reconcile_budget_fits_below_reply_and_stop_deadlines() {
        assert_eq!(
            BACKGROUND_RECONCILE_BUDGET,
            DEFAULT_REPLY_DEADLINE - MUTATION_REPLY_MARGIN
        );
        assert!(BACKGROUND_RECONCILE_BUDGET < DEFAULT_REPLY_DEADLINE);
        assert!(BACKGROUND_RECONCILE_BUDGET < WORKER_STOP_DEADLINE);
    }

    #[test]
    fn pool_exhaustion_is_classified_as_address_unavailable() {
        let exhausted =
            crate::product::ProductError::State(crate::state::StateError::AddressPoolUnavailable);
        assert_eq!(
            ProductFailure::classify(&exhausted),
            ProductFailure::AddressUnavailable
        );
        let other =
            crate::product::ProductError::State(crate::state::StateError::Corrupt("broken"));
        assert_eq!(
            ProductFailure::classify(&other),
            ProductFailure::StateUnavailable,
            "a generic state error must not masquerade as an allocation refusal"
        );
    }

    fn minimal_managed_state() -> crate::domain::DesiredState {
        use crate::domain::{
            DesiredInterface, DesiredState, InterfaceId, LinkLifecycle, OwnershipDeclaration,
            PrivateKey,
        };
        DesiredState {
            interfaces: vec![DesiredInterface {
                id: InterfaceId::new(),
                name: "wg0".parse().unwrap(),
                dataplane_protocol: crate::domain::DataplaneProtocol::WireGuard,
                amnezia_profile: None,
                ownership: OwnershipDeclaration::Managed,
                lifecycle: LinkLifecycle::Present,
                admin_up: Some(true),
                private_key: PrivateKey::new("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=".into())
                    .unwrap(),
                listen_port: Some(51820),
                manage_all_peers: false,
                tunnel_prefixes: Vec::new(),
                addresses: Vec::new(),
                routes: Vec::new(),
                peers: Vec::new(),
                clients: Vec::new(),
            }],
            client_routes: Default::default(),
            network_policy: None,
        }
    }

    fn seed_expiring_client(
        temp: &TempDir,
        enabled: crate::product::ClientEnabled,
        expires_at: i64,
    ) -> crate::domain::ClientId {
        let now = crate::state::now_seconds();
        let mut state = minimal_managed_state();
        let peer_id = crate::domain::PeerId::new();
        let client_id = crate::domain::ClientId::new();
        let address: ipnet::IpNet = "10.8.0.2/32".parse().unwrap();
        let interface = &mut state.interfaces[0];
        interface
            .tunnel_prefixes
            .push("10.8.0.0/24".parse().unwrap());
        interface.manage_all_peers = true;
        interface.peers.push(crate::domain::DesiredPeer {
            id: peer_id,
            public_key: crate::domain::PublicKey::new(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            )
            .unwrap(),
            private_key: None,
            preshared_key: None,
            allowed_ips: vec![crate::domain::NetworkPrefix::new(address)],
            persistent_keepalive_seconds: None,
            endpoint: None,
        });
        interface.clients.push(crate::domain::DesiredClient {
            id: client_id,
            peer_id,
            assigned_address: address,
            assigned_ipv6_address: None,
            route_policy: Default::default(),
            dataplane_protocol: crate::domain::DataplaneProtocol::WireGuard,
        });

        let interface_id = state.interfaces[0].id;
        let store = StateStore::initialize(temp.db()).unwrap();
        let generation = store.load().unwrap().generation;
        store
            .mutate_product(generation, None, |_, product| {
                product.interfaces.insert(
                    interface_id,
                    crate::state::InterfaceProductState {
                        interface_id,
                        advertised_endpoint: crate::product::AdvertisedEndpoint::new(
                            "vpn.example.com",
                            51820,
                        )
                        .unwrap(),
                    },
                );
                product
                    .network_operational_enabled
                    .insert(interface_id, true);
                let mut record = crate::state::ClientProductRecord::new(
                    crate::product::ClientLabel::new("expiring").unwrap(),
                    now - 100,
                );
                record.settings.enabled = enabled;
                record.expires_at = Some(expires_at);
                product.clients.insert(client_id, record);
                Ok((
                    state,
                    crate::state::ProductAudit::client(
                        crate::product::AuditAction::ClientCreate,
                        client_id,
                    ),
                ))
            })
            .unwrap();
        drop(store);
        client_id
    }

    fn runtime_with_expiring_client(
        temp: &TempDir,
        enabled: crate::product::ClientEnabled,
        expires_at: i64,
    ) -> ManagementRuntime {
        let _ = seed_expiring_client(temp, enabled, expires_at);
        ManagementRuntime::open(&temp.db(), absent_socket(temp)).unwrap()
    }

    #[tokio::test]
    async fn degraded_auto_expiry_emits_an_enforcement_degraded_audit_row() {
        let temp = TempDir::new();
        let now = crate::state::now_seconds();
        let client_id =
            seed_expiring_client(&temp, crate::product::ClientEnabled::Enabled, now - 10);
        let startup = spawn(config_without_backend(&temp)).expect("worker starts");
        let page = startup.client().audit_page(None).await.expect("audit page");
        let id = client_id.to_string();
        let expired = page
            .events
            .iter()
            .find(|event| {
                event.action == crate::product::AuditAction::ClientExpire
                    && event.resource_id.as_deref() == Some(id.as_str())
            })
            .expect("client_expire audit row");
        assert_eq!(expired.principal_id, None);
        let degraded = page
            .events
            .iter()
            .find(|event| {
                event.action == crate::product::AuditAction::EnforcementDegraded
                    && event.resource_kind == AuditResourceKind::Client
                    && event.resource_id.as_deref() == Some(id.as_str())
            })
            .expect("degraded expiry audit row");
        assert_eq!(degraded.principal_id, None);
        startup.stop().await.expect("clean shutdown");
    }

    #[test]
    fn an_overdue_expiry_keeps_a_bounded_retry_scheduled() {
        let temp = TempDir::new();
        let runtime = runtime_with_expiring_client(
            &temp,
            crate::product::ClientEnabled::Enabled,
            crate::state::now_seconds() - 10,
        );
        assert_eq!(
            expiry_wait(&runtime),
            Some(EXPIRY_RETRY_INTERVAL),
            "an enabled client past its deadline must keep the retry wake alive"
        );

        let empty = TempDir::new();
        let empty_runtime = ManagementRuntime::open(&empty.db(), absent_socket(&empty)).unwrap();
        assert_eq!(
            expiry_wait(&empty_runtime),
            None,
            "no stored deadline means no wake timer"
        );
    }

    #[test]
    fn a_disabled_expiry_is_observed_without_a_busy_wake_loop() {
        let now = crate::state::now_seconds();
        let past = TempDir::new();
        let disabled_past =
            runtime_with_expiring_client(&past, crate::product::ClientEnabled::Disabled, now - 10);
        assert_eq!(
            expiry_wait(&disabled_past),
            None,
            "a disabled client past its deadline must not keep a one-second wake loop alive"
        );

        let future = TempDir::new();
        let disabled_future = runtime_with_expiring_client(
            &future,
            crate::product::ClientEnabled::Disabled,
            now + 120,
        );
        let wait = expiry_wait(&disabled_future).expect("a future stored deadline keeps a wake");
        assert!(
            wait > Duration::from_secs(60) && wait <= Duration::from_secs(120),
            "unexpected wait: {wait:?}"
        );
    }

    #[test]
    fn read_snapshot_capture_reports_health_and_client_counts_from_the_store() {
        let temp = TempDir::new();
        let mut state = minimal_managed_state();
        let peer_id = crate::domain::PeerId::new();
        let client_id = crate::domain::ClientId::new();
        let address: ipnet::IpNet = "10.8.0.2/32".parse().unwrap();
        let interface = &mut state.interfaces[0];
        interface
            .tunnel_prefixes
            .push("10.8.0.0/24".parse().unwrap());
        interface.manage_all_peers = true;
        interface.peers.push(crate::domain::DesiredPeer {
            id: peer_id,
            public_key: crate::domain::PublicKey::new(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            )
            .unwrap(),
            private_key: None,
            preshared_key: None,
            allowed_ips: vec![crate::domain::NetworkPrefix::new(address)],
            persistent_keepalive_seconds: None,
            endpoint: None,
        });
        interface.clients.push(crate::domain::DesiredClient {
            id: client_id,
            peer_id,
            assigned_address: address,
            assigned_ipv6_address: None,
            route_policy: Default::default(),
            dataplane_protocol: crate::domain::DataplaneProtocol::WireGuard,
        });

        let interface_id = state.interfaces[0].id;
        let store = StateStore::initialize(temp.db()).unwrap();
        let generation = store.load().unwrap().generation;
        store
            .mutate_product(generation, None, |_, product| {
                product.interfaces.insert(
                    interface_id,
                    crate::state::InterfaceProductState {
                        interface_id,
                        advertised_endpoint: crate::product::AdvertisedEndpoint::new(
                            "vpn.example.com",
                            51820,
                        )
                        .unwrap(),
                    },
                );
                product
                    .network_operational_enabled
                    .insert(interface_id, true);
                let mut record = crate::state::ClientProductRecord::new(
                    crate::product::ClientLabel::new("counted").unwrap(),
                    1_700_000_000,
                );
                record.settings.enabled = crate::product::ClientEnabled::Disabled;
                product.clients.insert(client_id, record);
                Ok((
                    state,
                    crate::state::ProductAudit::client(
                        crate::product::AuditAction::ClientCreate,
                        client_id,
                    ),
                ))
            })
            .unwrap();
        drop(store);

        let runtime = ManagementRuntime::open(&temp.db(), absent_socket(&temp)).unwrap();
        let snapshot = ReadSnapshot::capture(&runtime);
        assert!(snapshot.health.database_healthy);
        assert_eq!((snapshot.clients_total, snapshot.clients_enabled), (1, 0));
    }

    #[tokio::test]
    async fn health_and_metrics_read_the_published_snapshot_without_consuming_the_queue() {
        use crate::management::ConvergenceState;
        let (sender, mut receiver) = mpsc::channel(1);
        let snapshot = ReadSnapshot {
            health: ManagementHealth {
                database_healthy: true,
                netd_reachable: true,
                installation_id: None,
                current_desired_generation: None,
                last_converged_generation: None,
                convergence: ConvergenceState::Converged,
                last_failure_category: None,
            },
            clients_total: 3,
            clients_enabled: 2,
        };
        let client = WorkerClient {
            sender: Arc::new(Mutex::new(Some(sender))),
            deadline: Duration::from_secs(5),
            stopping: Arc::new(AtomicBool::new(false)),
            read_snapshot: Arc::new(Mutex::new(Some(snapshot))),
        };
        let (occupied, _unanswered) = oneshot::channel();
        client
            .admit(WorkerCommand::Health { reply: occupied })
            .await
            .expect("the only slot is occupied");
        let (refused, _unanswered) = oneshot::channel();
        assert!(matches!(
            client
                .admit(WorkerCommand::ProbeBackend { reply: refused })
                .await,
            Err(WorkerError::Saturated)
        ));

        assert_eq!(
            client.health().await.unwrap().convergence,
            ConvergenceState::Converged
        );
        let (health, total, enabled) = client.metrics_snapshot().await.unwrap();
        assert!(health.netd_reachable);
        assert_eq!((total, enabled), (3, 2));
        // Read-only routes never touched the queue: the one admitted command is
        // still the only thing in it.
        assert!(receiver.try_recv().is_ok());
        assert!(receiver.try_recv().is_err());
    }
}
