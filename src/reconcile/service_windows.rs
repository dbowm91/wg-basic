//! Windows reconciliation service. The portable planner decides the mutations.
//! This service only supplies the wireguard-nt and IP Helper backend.

use super::apply::{apply_with_backend_and_cache, plan_with_backend};
use super::backend_windows::WindowsNetworkBackend;
use super::model::{ApplyReceipt, DesiredManagedInterface, ReconcileError, ReconcilePlanSummary};
use super::psk_cache::PresharedKeyApplyCache;
use std::sync::Mutex;

pub struct ReconciliationService {
    backend: WindowsNetworkBackend,
    mutation_lock: Mutex<()>,
    psk_cache: PresharedKeyApplyCache,
}

impl Default for ReconciliationService {
    fn default() -> Self {
        Self {
            backend: WindowsNetworkBackend,
            mutation_lock: Mutex::new(()),
            psk_cache: PresharedKeyApplyCache::default(),
        }
    }
}

impl ReconciliationService {
    pub fn plan(
        &self,
        desired: &DesiredManagedInterface,
    ) -> Result<ReconcilePlanSummary, ReconcileError> {
        desired.validate()?;
        plan_with_backend(desired, &self.backend, Some(&self.psk_cache))
    }

    pub fn apply(&self, desired: &DesiredManagedInterface) -> Result<ApplyReceipt, ReconcileError> {
        desired.validate()?;
        let _guard = self
            .mutation_lock
            .lock()
            .map_err(|_| ReconcileError::BackendFailure)?;
        apply_with_backend_and_cache(desired, &self.backend, Some(&self.psk_cache))
    }
}
