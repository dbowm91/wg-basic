//! The application layer that sits between the HTTP surface and durable state.
//! It exists so that configuration-mutating routes never touch SQLite, never
//! generate key material, and never decide for themselves what "committed"
//! means. Everything here is callable without HTTP in sight -- which is what
//! lets product behaviour stay independent of HTTP routing.

pub mod allocator;
pub mod enrollment;
pub mod export;
pub mod export_amnezia;
pub mod model;
pub mod service;

pub use allocator::{AddressRequest, AllocationContext, AllocationError, Ipv6AllocationContext};
pub use enrollment::{
    CreatedEnrollmentLink, EnrollmentToken, EnrollmentTokenError, DEFAULT_ENROLLMENT_TTL_SECONDS,
    MAX_ENROLLMENT_TTL_SECONDS,
};
pub use export::{
    render_client_artifact, render_config, render_qr_svg, ArtifactError, ClientConfigMaterial,
    SecretArtifact,
};
pub use export_amnezia::{render_amnezia_client_artifact, AmneziaClientConfigMaterial};
pub use model::{
    AdvertisedEndpoint, AdvertisedEndpointError, AuditAction, AuditCursor, AuditEvent,
    AuditEventId, AuditOutcome, AuditPage, AuditResourceKind, ClientEnabled, ClientLabel,
    ClientLabelError, ClientObservationStatus, ClientProductSettings, ClientTelemetry,
    ClientTelemetrySnapshot, DegradedCategory, EnforcementState, EnrollmentCapabilityId,
    ExpiryState, ProductClient, ProductMutationReceipt, ProductServer, MAX_ADVERTISED_HOST_BYTES,
    MAX_CLIENT_LABEL_BYTES, MAX_CLIENT_MTU, MIN_CLIENT_MTU,
};
pub use service::{
    AmneziaServerSetupCommand, ClientCreateCommand, ClientDeleteCommand, ClientUpdateCommand,
    PresharedKeyRequest, ProductError, ProductService, ServerSetupCommand, SetClientEnabledCommand,
    SetupResult,
};
