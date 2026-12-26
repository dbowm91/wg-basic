//! In-memory record of unobservable kernel writes already applied.
//!
//! The kernel does not return preshared-key bytes on observe and AmneziaWG has
//! no UAPI profile readback, so steady-state planning cannot treat an unchanged
//! desired key or profile as satisfied without metadata. This cache is
//! process-local; after netd restarts one redundant set is acceptable.

use super::model::DesiredManagedInterface;
use crate::domain::{AmneziaInterfaceProfile, InterfaceName, PresharedKey, PublicKey};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

#[derive(Default)]
pub(crate) struct PresharedKeyApplyCache {
    inner: Mutex<CacheState>,
}

#[derive(Default)]
struct CacheState {
    preshared_keys: HashSet<CacheKey>,
    amnezia_profiles: HashMap<String, AmneziaInterfaceProfile>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct CacheKey {
    interface: String,
    public_key: String,
    key_digest: String,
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
            .contains(&cache_key(interface, public_key, key))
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
        if let Some(profile) = &desired.amnezia_profile {
            guard
                .amnezia_profiles
                .insert(desired.interface.as_str().to_owned(), profile.clone());
        }
        let Some(wireguard) = &desired.wireguard else {
            return;
        };
        for peer in &wireguard.peers {
            if let Some(key) = &peer.preshared_key {
                guard
                    .preshared_keys
                    .insert(cache_key(&desired.interface, &peer.public_key, key));
            }
        }
    }
}

fn cache_key(interface: &InterfaceName, public_key: &PublicKey, key: &PresharedKey) -> CacheKey {
    let mut hasher = Sha256::new();
    hasher.update(key.expose_secret().as_bytes());
    CacheKey {
        interface: interface.as_str().to_owned(),
        public_key: public_key.expose().to_owned(),
        key_digest: hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    }
}
