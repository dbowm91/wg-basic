//! In-memory record of unobservable kernel writes already applied.
//!
//! The kernel does not return preshared-key bytes on observe and the observed
//! device shape does not carry AmneziaWG profile fields, so steady-state
//! planning cannot treat an unchanged desired key or profile as satisfied
//! without metadata. This cache is process-local; after netd restarts one
//! redundant set is acceptable.

use super::model::DesiredManagedInterface;
use crate::domain::{AmneziaInterfaceProfile, InterfaceName, PresharedKey, PublicKey};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Default)]
pub(crate) struct PresharedKeyApplyCache {
    inner: Mutex<CacheState>,
}

#[derive(Default)]
struct CacheState {
    /// Current key digest per `(interface, public_key)`; replacement keeps the
    /// cache bounded and a rotated key from leaving its old digest satisfied.
    preshared_keys: HashMap<(String, String), String>,
    amnezia_profiles: HashMap<String, AmneziaInterfaceProfile>,
}

impl PresharedKeyApplyCache {
    pub(crate) fn satisfied(
        &self,
        interface: &InterfaceName,
        public_key: &PublicKey,
        key: &PresharedKey,
    ) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return false;
        };
        guard
            .preshared_keys
            .get(&key_identity(interface, public_key))
            .is_some_and(|digest| digest == &key_digest(key))
    }

    pub(crate) fn profile_satisfied(
        &self,
        interface: &InterfaceName,
        profile: &AmneziaInterfaceProfile,
    ) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return false;
        };
        guard.amnezia_profiles.get(interface.as_str()) == Some(profile)
    }

    pub(crate) fn record_desired_interface(&self, desired: &DesiredManagedInterface) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        match &desired.amnezia_profile {
            Some(profile) => {
                guard
                    .amnezia_profiles
                    .insert(desired.interface.as_str().to_owned(), profile.clone());
            }
            None => {
                guard.amnezia_profiles.remove(desired.interface.as_str());
            }
        }
        guard
            .preshared_keys
            .retain(|(interface, _), _| interface.as_str() != desired.interface.as_str());
        let Some(wireguard) = &desired.wireguard else {
            return;
        };
        for peer in &wireguard.peers {
            if let Some(key) = &peer.preshared_key {
                guard.preshared_keys.insert(
                    key_identity(&desired.interface, &peer.public_key),
                    key_digest(key),
                );
            }
        }
    }
}

fn key_identity(interface: &InterfaceName, public_key: &PublicKey) -> (String, String) {
    (
        interface.as_str().to_owned(),
        public_key.expose().to_owned(),
    )
}

fn key_digest(key: &PresharedKey) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.expose_secret().as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        DataplaneProtocol, InstallationId, InterfaceId, LinkLifecycle, OwnerTag,
        OwnershipDeclaration,
    };
    use crate::reconcile::model::{DesiredManagedPeer, DesiredWireGuardConfiguration};

    const PSK_ONE: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const PSK_TWO: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBE=";

    fn peer_key() -> PublicKey {
        PublicKey::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()).unwrap()
    }

    fn managed_peer(preshared_key: Option<PresharedKey>) -> DesiredManagedPeer {
        DesiredManagedPeer {
            public_key: peer_key(),
            preshared_key,
            allowed_ips: vec!["10.9.0.2/32".parse().unwrap()],
            persistent_keepalive_seconds: None,
            endpoint: None,
        }
    }

    fn desired(
        peers: Vec<DesiredManagedPeer>,
        amnezia_profile: Option<AmneziaInterfaceProfile>,
    ) -> DesiredManagedInterface {
        DesiredManagedInterface {
            interface: "wg-test".parse().unwrap(),
            ownership: OwnershipDeclaration::Managed,
            lifecycle: LinkLifecycle::Present,
            admin_up: Some(true),
            link_mtu: None,
            owner_tag: OwnerTag::new(InstallationId::new(), InterfaceId::new()),
            dataplane_protocol: DataplaneProtocol::WireGuard,
            amnezia_profile,
            wireguard: Some(DesiredWireGuardConfiguration {
                private_key: crate::wireguard::generate_keypair().unwrap().private_key,
                listen_port: 51820,
                peers,
                manage_all_peers: true,
            }),
            addresses: Vec::new(),
            routes: Vec::new(),
        }
    }

    #[test]
    fn a_rotated_preshared_key_invalidates_the_previous_digest() {
        let cache = PresharedKeyApplyCache::default();
        let interface: InterfaceName = "wg-test".parse().unwrap();
        let first = PresharedKey::new(PSK_ONE.into()).unwrap();
        let second = PresharedKey::new(PSK_TWO.into()).unwrap();
        cache.record_desired_interface(&desired(vec![managed_peer(Some(first.clone()))], None));
        assert!(cache.satisfied(&interface, &peer_key(), &first));

        cache.record_desired_interface(&desired(vec![managed_peer(Some(second.clone()))], None));
        assert!(!cache.satisfied(&interface, &peer_key(), &first));
        assert!(cache.satisfied(&interface, &peer_key(), &second));

        let guard = cache.inner.lock().unwrap();
        assert_eq!(guard.preshared_keys.len(), 1);
    }

    #[test]
    fn removing_a_peer_removes_its_satisfied_key() {
        let cache = PresharedKeyApplyCache::default();
        let interface: InterfaceName = "wg-test".parse().unwrap();
        let key = PresharedKey::new(PSK_ONE.into()).unwrap();
        cache.record_desired_interface(&desired(vec![managed_peer(Some(key.clone()))], None));
        assert!(cache.satisfied(&interface, &peer_key(), &key));

        cache.record_desired_interface(&desired(Vec::new(), None));
        assert!(!cache.satisfied(&interface, &peer_key(), &key));
        assert!(cache.inner.lock().unwrap().preshared_keys.is_empty());
    }

    #[test]
    fn clearing_the_amnezia_profile_removes_satisfaction() {
        let cache = PresharedKeyApplyCache::default();
        let interface: InterfaceName = "wg-test".parse().unwrap();
        let profile = AmneziaInterfaceProfile::recommended();
        cache.record_desired_interface(&desired(Vec::new(), Some(profile.clone())));
        assert!(cache.profile_satisfied(&interface, &profile));

        cache.record_desired_interface(&desired(Vec::new(), None));
        assert!(!cache.profile_satisfied(&interface, &profile));
    }
}
