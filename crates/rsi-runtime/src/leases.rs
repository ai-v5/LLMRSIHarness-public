use chrono::{Duration, Utc};
use rsi_core::id::new_lease_id;
use rsi_core::{scopes_overlap, LeaseMode, LeaseRecord, ResourceRequest, RsiError};
use rsi_storage::SqliteStore;

#[derive(Clone)]
pub struct LeaseManager {
    store: SqliteStore,
}

impl LeaseManager {
    pub fn new(store: SqliteStore) -> Self {
        Self { store }
    }

    pub fn configure_shared_capacity(
        &self,
        resource_id: &str,
        total_capacity: u64,
    ) -> Result<(), RsiError> {
        self.store
            .configure_shared_resource(resource_id, total_capacity)
    }

    pub fn acquire_all(
        &self,
        task_id: &str,
        holder_id: &str,
        requests: &[ResourceRequest],
    ) -> Result<Vec<LeaseRecord>, RsiError> {
        let mut acquired: Vec<LeaseRecord> = Vec::new();
        for req in requests {
            let lease = LeaseRecord {
                id: new_lease_id(),
                resource_id: req.resource_id.clone(),
                scope: req.scope.clone(),
                mode: req.mode,
                holder_id: holder_id.to_string(),
                task_id: task_id.to_string(),
                expires_at: Utc::now() + Duration::milliseconds(req.ttl_ms as i64),
                released: false,
                quarantined: false,
            };
            if let Err(err) = self.store.acquire_lease(&lease) {
                for prev in &acquired {
                    let _ = self.store.release_lease(&prev.id);
                }
                return Err(err);
            }
            acquired.push(lease);
        }
        Ok(acquired)
    }

    pub fn release_all(&self, lease_ids: &[String]) -> Result<(), RsiError> {
        for id in lease_ids {
            self.store.release_lease(id)?;
        }
        Ok(())
    }

    pub fn renew_lease(&self, lease_id: &str, ttl_ms: u64) -> Result<(), RsiError> {
        let new_exp = Utc::now() + Duration::milliseconds(ttl_ms as i64);
        self.store.renew_lease(lease_id, new_exp)
    }

    pub fn quarantine_leases_by_ids(&self, lease_ids: &[String]) -> Result<Vec<String>, RsiError> {
        let all = self.store.list_leases()?;
        let mut scopes = Vec::new();
        for mut lease in all {
            if lease_ids.contains(&lease.id) && !lease.released && !lease.quarantined {
                lease.quarantined = true;
                self.store.update_lease(&lease, "Quarantined")?;
                scopes.push(format!("{}:{}", lease.resource_id, lease.scope));
            }
        }
        Ok(scopes)
    }

    pub fn release_leases_for_holder(&self, holder_id: &str) -> Result<usize, RsiError> {
        self.store.release_leases_for_holder(holder_id)
    }

    pub fn quarantine_leases_for_holders(
        &self,
        holder_ids: &[String],
    ) -> Result<Vec<String>, RsiError> {
        self.store.quarantine_leases_for_holders(holder_ids)
    }

    pub fn can_satisfy_requests(&self, requests: &[ResourceRequest]) -> Result<(), RsiError> {
        let now = Utc::now();
        let active: Vec<LeaseRecord> = self
            .store
            .list_leases()?
            .into_iter()
            .filter(|l| {
                !l.released
                    && (l.quarantined
                        || l.expires_at > now
                        || matches!(l.mode, LeaseMode::ExclusiveWrite))
            })
            .collect();

        for req in requests {
            let matching: Vec<&LeaseRecord> = active
                .iter()
                .filter(|l| {
                    l.resource_id == req.resource_id && scopes_overlap(&l.scope, &req.scope)
                })
                .collect();

            if matching.iter().any(|l| l.quarantined) {
                return Err(RsiError::LeaseConflict {
                    resource: req.resource_id.clone(),
                    scope: req.scope.clone(),
                    detail: "resource scope quarantined".to_string(),
                });
            }

            match req.mode {
                LeaseMode::SharedRead => {
                    if matching
                        .iter()
                        .any(|l| matches!(l.mode, LeaseMode::ExclusiveWrite))
                    {
                        return Err(RsiError::LeaseConflict {
                            resource: req.resource_id.clone(),
                            scope: req.scope.clone(),
                            detail: "exclusive write active or unconfirmed".to_string(),
                        });
                    }
                }
                LeaseMode::ExclusiveWrite => {
                    if !matching.is_empty() {
                        return Err(RsiError::LeaseConflict {
                            resource: req.resource_id.clone(),
                            scope: req.scope.clone(),
                            detail: "conflict with active or unreleased lease".to_string(),
                        });
                    }
                }
                LeaseMode::Capacity(units) => {
                    let cap = self
                        .store
                        .get_shared_resource_capacity(&req.resource_id)?
                        .ok_or_else(|| RsiError::CapacityUnavailable {
                            resource: req.resource_id.clone(),
                            detail: "shared resource not registered".to_string(),
                        })?;
                    if cap.1 + units > cap.0 {
                        return Err(RsiError::CapacityUnavailable {
                            resource: req.resource_id.clone(),
                            detail: format!(
                                "needs {units}, remaining {}",
                                cap.0.saturating_sub(cap.1)
                            ),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    pub fn quarantine_active_leases_for_task(
        &self,
        task_id: &str,
    ) -> Result<Vec<String>, RsiError> {
        let leases = self.store.list_leases()?;
        let mut quarantined_scopes = Vec::new();
        for mut lease in leases {
            if !lease.released && lease.task_id == task_id && !lease.quarantined {
                lease.quarantined = true;
                self.store.update_lease(&lease, "Quarantined")?;
                quarantined_scopes.push(format!("{}:{}", lease.resource_id, lease.scope));
            }
        }
        Ok(quarantined_scopes)
    }

    pub fn quarantine_expired_leases(&self) -> Result<Vec<String>, RsiError> {
        let now = Utc::now();
        let leases = self.store.list_leases()?;
        let mut quarantined_scopes = Vec::new();
        for mut lease in leases {
            if !lease.released && lease.expires_at <= now && !lease.quarantined {
                lease.quarantined = true;
                self.store.update_lease(&lease, "QuarantinedExpired")?;
                quarantined_scopes.push(format!("{}:{}", lease.resource_id, lease.scope));
            }
        }
        Ok(quarantined_scopes)
    }
}
