mod auth;
mod dataplane;
mod generation;
mod identifiers;
mod intent;
mod interface_name;
mod keys;
mod network;
mod owner;
mod secret;
mod state;

pub use auth::{
    argon2_params, check_password_policy, AuthError, CsrfToken, PasswordPolicyError,
    PasswordVerifier, SessionToken, SessionTokenDigest, ARGON2ID_PHC_PREFIX, ARGON2_ITERATIONS,
    ARGON2_MEMORY_KIB, ARGON2_PARALLELISM, CSRF_TOKEN_BITS, MAX_PASSWORD_BYTES, MIN_PASSWORD_BYTES,
    SESSION_TOKEN_BITS, TIMING_EQUALISER_VERIFIER,
};
pub use dataplane::{AmneziaInterfaceProfile, AmneziaProfileError, DataplaneProtocol};
pub use generation::{
    DesiredGeneration, InstallationId, INITIAL_DESIRED_GENERATION, MAX_DESIRED_GENERATION,
};
pub use identifiers::{ClientId, InterfaceId, PeerId, PrincipalId, SessionId};
pub use intent::{
    DesiredAddress, LinkLifecycle, ManagedRoute, OwnershipDeclaration, ResourcePresence,
};
pub use interface_name::InterfaceName;
// Key generation is platform-independent; keep it in `domain` so management
// can create identities even when no network backend is available.
pub use keys::{derive_public_key, generate_keypair, generate_preshared_key, WireGuardKeyPair};
pub use network::{
    validate_unique_client_addresses, ClientRoutePolicy, NetworkPrefix, RoutePolicyValidationError,
    MAX_CLIENT_ROUTE_PREFIXES,
};
pub use owner::{AliasMatch, OwnerTag, OwnerTagError, MAX_OWNER_TAG_LENGTH};
pub use secret::{KeyError, PresharedKey, PrivateKey, PublicKey};
pub use state::{
    validate_desired_state, DesiredClient, DesiredInterface, DesiredNetworkPolicy, DesiredPeer,
    DesiredState, NetworkPolicyMode, ObservedInterface, StateValidationError, TunnelIngressPolicy,
    MAX_NETWORK_POLICY_SOURCE_PREFIXES, MAX_ROUTED_LAN_DESTINATIONS, MAX_TUNNEL_INGRESS_INTERFACES,
    MAX_TUNNEL_INGRESS_PREFIXES,
};
