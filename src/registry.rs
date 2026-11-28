// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use tokio::sync::RwLock;
use tracing::{info, warn};

use crate::model::{Device, DeviceId, LwM2mError, PendingOperation};

pub struct DeviceSnapshot {
    pub id: DeviceId,
    pub endpoint: String,
    pub addr: SocketAddr,
    pub lifetime: u32,
    pub objects: Vec<String>,
    pub object_versions: HashMap<u32, String>,
    pub lwm2m_version: String,
    pub binding_mode: String,
    /// Unix timestamp when the registration expires.
    pub end_of_life: u64,
}

struct RegistryInner {
    by_id: HashMap<DeviceId, Device>,
    by_endpoint: HashMap<String, DeviceId>,
    by_addr: HashMap<SocketAddr, DeviceId>,
    next_id: DeviceId,
}

#[derive(Clone)]
pub struct DeviceRegistry {
    inner: Arc<RwLock<RegistryInner>>,
    snapshot_version: Arc<AtomicU64>,
}

impl Default for DeviceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceRegistry {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(RegistryInner {
                by_id: HashMap::new(),
                by_endpoint: HashMap::new(),
                by_addr: HashMap::new(),
                next_id: 1,
            })),
            snapshot_version: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Register a new device or refresh an existing registration.
    /// Returns the assigned DeviceId.
    #[allow(clippy::too_many_arguments)]
    pub async fn register(
        &self,
        endpoint: String,
        addr: SocketAddr,
        lifetime: u32,
        objects: Vec<String>,
        object_versions: HashMap<u32, String>,
        lwm2m_version: String,
        binding_mode: String,
    ) -> DeviceId {
        let mut inner = self.inner.write().await;

        if let Some(&id) = inner.by_endpoint.get(&endpoint) {
            // Address may have changed on PPP re-connect — update addr index first.
            let old_addr = inner.by_id[&id].addr;
            if old_addr != addr {
                inner.by_addr.remove(&old_addr);
                inner.by_addr.insert(addr, id);
            }
            let dev = inner.by_id.get_mut(&id).unwrap();
            dev.addr = addr;
            dev.lifetime = lifetime;
            dev.objects = objects;
            dev.object_versions = object_versions;
            dev.lwm2m_version = lwm2m_version;
            dev.binding_mode = binding_mode;
            let now = std::time::Instant::now();
            dev.registered_at = now;
            dev.last_registered_at = now;
            dev.last_contact = now;
            info!(device = %endpoint, id, activity = "registration", "Device registered");
            return id;
        }

        let id = inner.next_id;
        inner.next_id = inner.next_id.wrapping_add(1).max(1);

        let dev = Device::new(
            id,
            endpoint.clone(),
            addr,
            lifetime,
            objects,
            object_versions,
            lwm2m_version,
            binding_mode,
        );
        inner.by_id.insert(id, dev);
        inner.by_endpoint.insert(endpoint.clone(), id);
        inner.by_addr.insert(addr, id);

        info!(device = %endpoint, id, activity = "registration", "New device registered");
        id
    }

    /// Record a registration update (POST /rd/<id>): reset the expiry timer and
    /// optionally apply a new lifetime when the device included lt= in the request.
    pub async fn renew_registration(&self, addr: SocketAddr, new_lifetime: Option<u32>) {
        let mut inner = self.inner.write().await;
        if let Some(&id) = inner.by_addr.get(&addr) {
            if let Some(dev) = inner.by_id.get_mut(&id) {
                dev.last_registered_at = std::time::Instant::now();
                if let Some(lt) = new_lifetime {
                    dev.lifetime = lt;
                }
            }
        }
    }

    /// Update last-contact timestamp. Returns the endpoint if the device just came online.
    pub async fn touch(&self, addr: SocketAddr) -> Option<String> {
        let mut inner = self.inner.write().await;
        let id = *inner.by_addr.get(&addr)?;
        let dev = inner.by_id.get_mut(&id).unwrap();
        dev.last_contact = std::time::Instant::now();
        dev.addr = addr;
        if dev.online != Some(true) {
            dev.online = Some(true);
            dev.offline_since = None;
            Some(dev.endpoint.clone())
        } else {
            None
        }
    }

    /// Mark device offline. Returns the endpoint if it was previously online.
    pub async fn set_device_offline(&self, addr: SocketAddr) -> Option<String> {
        let mut inner = self.inner.write().await;
        let id = *inner.by_addr.get(&addr)?;
        let dev = inner.by_id.get_mut(&id)?;
        if dev.online == Some(true) {
            dev.online = Some(false);
            dev.offline_since = Some(std::time::Instant::now());
            Some(dev.endpoint.clone())
        } else {
            None
        }
    }

    /// Collect devices that need a connectivity ping and mark them as attempted.
    ///
    /// - Online devices are pinged when no contact for `online_interval`.
    /// - Offline devices are pinged every `offline_interval` within `offline_max_duration`
    ///   of going offline.
    pub async fn take_ping_candidates(
        &self,
        offline_interval: std::time::Duration,
        online_interval: std::time::Duration,
        offline_max_duration: std::time::Duration,
    ) -> Vec<(String, std::net::SocketAddr)> {
        let mut inner = self.inner.write().await;
        let now = std::time::Instant::now();
        let mut candidates = Vec::new();

        for dev in inner.by_id.values_mut() {
            let needs_ping = match dev.online {
                Some(true) => {
                    dev.last_contact.elapsed() >= online_interval
                        && dev
                            .last_ping_attempt
                            .map_or(true, |t| t.elapsed() >= online_interval)
                }
                Some(false) => {
                    let within_window = dev
                        .offline_since
                        .is_some_and(|t| t.elapsed() < offline_max_duration);
                    within_window
                        && dev
                            .last_ping_attempt
                            .map_or(true, |t| t.elapsed() >= offline_interval)
                }
                None => false,
            };

            if needs_ping {
                dev.last_ping_attempt = Some(now);
                candidates.push((dev.endpoint.clone(), dev.addr));
            }
        }

        candidates
    }

    /// Drain all pending operations for the device at `addr`.
    /// Returns the ops and the device's current socket address.
    pub async fn drain_pending(&self, addr: SocketAddr) -> Vec<PendingOperation> {
        let mut inner = self.inner.write().await;
        let Some(&id) = inner.by_addr.get(&addr) else {
            return Vec::new();
        };
        let dev = inner.by_id.get_mut(&id).unwrap();
        dev.pending_ops.drain(..).collect()
    }

    /// Expire stale device registrations. Returns endpoints that were removed.
    /// Pending ops have their response channels fired with Timeout.
    pub async fn expire_stale(&self, grace_secs: u32) -> Vec<String> {
        let mut inner = self.inner.write().await;
        let expired: Vec<DeviceId> = inner
            .by_id
            .values()
            .filter(|d| d.is_expired(grace_secs))
            .map(|d| d.id)
            .collect();

        let mut removed = Vec::new();
        for id in expired {
            if let Some(dev) = inner.by_id.remove(&id) {
                warn!(device = %dev.endpoint, activity = "registration", "Registration expired, removing device");
                inner.by_endpoint.remove(&dev.endpoint);
                inner.by_addr.remove(&dev.addr);

                for op in dev.pending_ops {
                    let _ = op.response_tx.send(Err(LwM2mError::Timeout));
                }
                removed.push(dev.endpoint);
            }
        }
        removed
    }

    /// Return the endpoint name registered for this address, if any.
    pub async fn endpoint_by_addr(&self, addr: SocketAddr) -> Option<String> {
        let inner = self.inner.read().await;
        let id = inner.by_addr.get(&addr)?;
        Some(inner.by_id[id].endpoint.clone())
    }

    /// Look up a device by endpoint name, returning its address, registry ID, and object versions.
    pub async fn addr_and_id_by_endpoint(
        &self,
        endpoint: &str,
    ) -> Option<(SocketAddr, DeviceId, HashMap<u32, String>)> {
        let inner = self.inner.read().await;
        let &id = inner.by_endpoint.get(endpoint)?;
        let dev = &inner.by_id[&id];
        Some((dev.addr, id, dev.object_versions.clone()))
    }

    /// Return the object versions registered for the device at this address.
    pub async fn object_versions_by_addr(&self, addr: SocketAddr) -> Option<HashMap<u32, String>> {
        let inner = self.inner.read().await;
        let id = inner.by_addr.get(&addr)?;
        Some(inner.by_id[id].object_versions.clone())
    }

    /// Snapshot all registered devices for persistence.
    pub async fn snapshot(&self) -> Vec<DeviceSnapshot> {
        self.snapshot_with_version().await.1
    }

    /// Snapshot plus a version that grows with every snapshot. It is taken
    /// under the registry lock, so a higher version never holds older state.
    pub async fn snapshot_with_version(&self) -> (u64, Vec<DeviceSnapshot>) {
        let inner = self.inner.read().await;
        let version = self.snapshot_version.fetch_add(1, Ordering::Relaxed) + 1;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let devices = inner
            .by_id
            .values()
            .map(|dev| {
                let elapsed = dev.last_registered_at.elapsed().as_secs();
                let remaining = dev.lifetime.saturating_sub(elapsed as u32);
                DeviceSnapshot {
                    id: dev.id,
                    endpoint: dev.endpoint.clone(),
                    addr: dev.addr,
                    lifetime: remaining,
                    objects: dev.objects.clone(),
                    object_versions: dev.object_versions.clone(),
                    lwm2m_version: dev.lwm2m_version.clone(),
                    binding_mode: dev.binding_mode.clone(),
                    end_of_life: now_unix + remaining as u64,
                }
            })
            .collect();
        (version, devices)
    }

    /// Restore devices from persisted snapshots.
    /// Restored devices start as offline; the first contact triggers an online event.
    pub async fn restore(&self, snapshots: Vec<DeviceSnapshot>) {
        let mut inner = self.inner.write().await;
        for s in snapshots {
            if s.id >= inner.next_id {
                inner.next_id = s.id + 1;
            }
            let now = std::time::Instant::now();
            let dev = crate::model::Device {
                id: s.id,
                endpoint: s.endpoint.clone(),
                addr: s.addr,
                lifetime: s.lifetime,
                registered_at: now,
                last_registered_at: now,
                last_contact: now,
                objects: s.objects,
                object_versions: s.object_versions,
                lwm2m_version: s.lwm2m_version,
                binding_mode: s.binding_mode,
                state: serde_json::Value::Object(serde_json::Map::new()),
                online: Some(false),
                offline_since: Some(now),
                last_ping_attempt: None,
                pending_ops: std::collections::VecDeque::new(),
            };
            inner.by_endpoint.insert(s.endpoint, s.id);
            inner.by_addr.insert(s.addr, s.id);
            inner.by_id.insert(s.id, dev);
        }
    }

    /// Deep-merge IPSO state into the device at `addr`. Returns the full merged state.
    pub async fn merge_device_state_by_addr(
        &self,
        addr: SocketAddr,
        new_state: serde_json::Value,
    ) -> serde_json::Value {
        let mut inner = self.inner.write().await;
        let Some(&id) = inner.by_addr.get(&addr) else {
            return new_state;
        };
        let dev = inner.by_id.get_mut(&id).unwrap();
        json_merge(&mut dev.state, new_state);
        dev.state.clone()
    }

    /// Replace the sub-state at `path`, as Python's `_overwrite_state`.
    /// Returns the full new state, or `None` for an unknown device.
    pub async fn overwrite_device_state(
        &self,
        endpoint: &str,
        path: &str,
        payload: serde_json::Value,
    ) -> Option<serde_json::Value> {
        let mut inner = self.inner.write().await;
        let &id = inner.by_endpoint.get(endpoint)?;
        let dev = inner.by_id.get_mut(&id)?;
        let segments = state_path_segments(path);
        let (new_sub_state, provided_urn) = clean_new_state(&segments, payload);
        set_object_urn(&mut dev.state, &segments, provided_urn);
        *sub_state_mut(&mut dev.state, &segments) = new_sub_state;
        Some(dev.state.clone())
    }

    /// Patch the sub-state at `path` without removing values, as Python's
    /// `_update_state`. Returns the full new state, or `None` for an unknown device.
    pub async fn update_device_state(
        &self,
        endpoint: &str,
        path: &str,
        payload: serde_json::Value,
    ) -> Option<serde_json::Value> {
        let mut inner = self.inner.write().await;
        let &id = inner.by_endpoint.get(endpoint)?;
        let dev = inner.by_id.get_mut(&id)?;
        let segments = state_path_segments(path);
        let (new_sub_state, provided_urn) = clean_new_state(&segments, payload);
        set_object_urn(&mut dev.state, &segments, provided_urn);
        patch_without_removals(sub_state_mut(&mut dev.state, &segments), new_sub_state);
        Some(dev.state.clone())
    }

    /// Remove a device by socket address. Returns the endpoint name if found.
    /// Pending ops have their response channels fired with Timeout.
    pub async fn remove_by_addr(&self, addr: SocketAddr) -> Option<String> {
        let mut inner = self.inner.write().await;
        let id = *inner.by_addr.get(&addr)?;
        let dev = inner.by_id.remove(&id)?;
        inner.by_endpoint.remove(&dev.endpoint);
        inner.by_addr.remove(&addr);
        for op in dev.pending_ops {
            let _ = op.response_tx.send(Err(LwM2mError::Timeout));
        }
        Some(dev.endpoint)
    }

    /// Return the accumulated IPSO state and online status for a device identified by endpoint name.
    pub async fn device_state_by_endpoint(
        &self,
        endpoint: &str,
    ) -> Option<(serde_json::Value, Option<bool>)> {
        let inner = self.inner.read().await;
        let &id = inner.by_endpoint.get(endpoint)?;
        let dev = &inner.by_id[&id];
        Some((dev.state.clone(), dev.online))
    }

    /// Restore persisted IPSO state for a device identified by endpoint name.
    pub async fn restore_device_state(&self, endpoint: &str, state: serde_json::Value) {
        let mut inner = self.inner.write().await;
        let Some(&id) = inner.by_endpoint.get(endpoint) else {
            return;
        };
        if let Some(dev) = inner.by_id.get_mut(&id) {
            dev.state = state;
        }
    }
}

/// Split a state path as Python's `_convert_entity_to_diffpath`: trimmed,
/// one leading `/` removed, empty path has no segments.
fn state_path_segments(path: &str) -> Vec<&str> {
    let path = path.trim();
    let path = path.strip_prefix('/').unwrap_or(path);
    if path.is_empty() {
        Vec::new()
    } else {
        path.split('/').collect()
    }
}

/// Split `_urn` off the payload, as Python's `_get_cleaned_new_state`.
/// Only a path with exactly one segment keeps `_urn` in the payload.
fn clean_new_state(
    segments: &[&str],
    mut payload: serde_json::Value,
) -> (serde_json::Value, Option<serde_json::Value>) {
    let urn = match payload.as_object_mut() {
        Some(object) if segments.len() != 1 => object.remove("_urn"),
        _ => None,
    };
    (payload, urn)
}

/// Store the `_urn` on object level, as Python's `_update_urn_in_state`.
/// Only a path longer than one segment does that.
fn set_object_urn(
    state: &mut serde_json::Value,
    segments: &[&str],
    urn: Option<serde_json::Value>,
) {
    if let (Some(urn), true) = (urn, segments.len() > 1) {
        if let Some(object) = sub_state_mut(state, &segments[..1]).as_object_mut() {
            object.insert("_urn".to_owned(), urn);
        }
    }
}

/// The sub-state at `segments`; missing levels are created, as Python's
/// `_get_or_create_sub_state`.
fn sub_state_mut<'a>(
    state: &'a mut serde_json::Value,
    segments: &[&str],
) -> &'a mut serde_json::Value {
    segments.iter().fold(state, |node, segment| {
        if !node.is_object() {
            *node = serde_json::Value::Object(serde_json::Map::new());
        }
        node.as_object_mut()
            .unwrap()
            .entry(*segment)
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
    })
}

/// Apply `source` to `target` as Python's `dictdiffer` patch with the
/// removals filtered out: objects and arrays are patched per key and index,
/// other values are replaced.
fn patch_without_removals(target: &mut serde_json::Value, source: serde_json::Value) {
    use serde_json::Value;
    match (target, source) {
        (Value::Object(target), Value::Object(source)) => {
            for (key, value) in source {
                match target.get_mut(&key) {
                    Some(old) => patch_without_removals(old, value),
                    None => {
                        target.insert(key, value);
                    }
                }
            }
        }
        (Value::Array(target), Value::Array(source)) => {
            for (index, value) in source.into_iter().enumerate() {
                match target.get_mut(index) {
                    Some(old) => patch_without_removals(old, value),
                    None => target.push(value),
                }
            }
        }
        (target, source) => *target = source,
    }
}

fn json_merge(target: &mut serde_json::Value, source: serde_json::Value) {
    if let (Some(t), serde_json::Value::Object(s)) = (target.as_object_mut(), source) {
        for (k, v) in s {
            let entry = t.entry(k).or_insert(serde_json::Value::Null);
            if entry.is_object() && v.is_object() {
                json_merge(entry, v);
            } else {
                *entry = v;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn later_snapshots_get_higher_versions() {
        let registry = DeviceRegistry::new();
        let (first, _) = registry.snapshot_with_version().await;
        registry
            .register(
                "ep".to_owned(),
                "[::1]:5683".parse().unwrap(),
                60,
                Vec::new(),
                HashMap::new(),
                "1.1".to_owned(),
                "U".to_owned(),
            )
            .await;
        let (second, devices) = registry.snapshot_with_version().await;

        assert!(second > first);
        assert_eq!(devices.len(), 1);
    }

    async fn registry_with_state(state: serde_json::Value) -> DeviceRegistry {
        let registry = DeviceRegistry::new();
        let addr = "[::1]:5683".parse().unwrap();
        registry
            .register(
                "ep".to_owned(),
                addr,
                60,
                Vec::new(),
                HashMap::new(),
                "1.1".to_owned(),
                "U".to_owned(),
            )
            .await;
        registry.restore_device_state("ep", state).await;
        registry
    }

    #[tokio::test]
    async fn overwrite_replaces_sub_state_at_path() {
        let registry = registry_with_state(
            serde_json::json!({"testing": {"0": {"a": {"vs": "x"}, "b": {"vs": "y"}}}}),
        )
        .await;

        let state = registry
            .overwrite_device_state("ep", "testing/0", serde_json::json!({"a": {"vs": "z"}}))
            .await;

        assert_eq!(
            state,
            Some(serde_json::json!({"testing": {"0": {"a": {"vs": "z"}}}}))
        );
    }

    #[tokio::test]
    async fn overwrite_with_id_path_creates_number_keys() {
        let registry = registry_with_state(serde_json::json!({})).await;

        let state = registry
            .overwrite_device_state("ep", "32765/0/1", serde_json::json!({"vs": "x"}))
            .await
            .unwrap();

        assert_eq!(state["32765"]["0"]["1"], serde_json::json!({"vs": "x"}));
    }

    #[tokio::test]
    async fn overwrite_moves_urn_to_object() {
        let registry = registry_with_state(serde_json::json!({})).await;
        let payload = serde_json::json!({"vs": "x", "_urn": "urn:a"});

        let state = registry
            .overwrite_device_state("ep", "testing/0/a", payload)
            .await;

        assert_eq!(
            state,
            Some(serde_json::json!(
                {"testing": {"_urn": "urn:a", "0": {"a": {"vs": "x"}}}}
            ))
        );
    }

    #[tokio::test]
    async fn overwrite_keeps_urn_in_one_segment_path() {
        let registry = registry_with_state(serde_json::json!({})).await;
        let payload = serde_json::json!({"_urn": "urn:a", "0": {}});

        let state = registry.overwrite_device_state("ep", "/testing", payload.clone());

        assert_eq!(state.await, Some(serde_json::json!({"testing": payload})));
    }

    #[tokio::test]
    async fn overwrite_with_empty_path_replaces_state_and_drops_urn() {
        let registry = registry_with_state(serde_json::json!({"old": {}})).await;
        let payload = serde_json::json!({"_urn": "urn:a", "new": {}});

        let state = registry.overwrite_device_state("ep", " ", payload).await;

        assert_eq!(state, Some(serde_json::json!({"new": {}})));
    }

    #[tokio::test]
    async fn overwrite_unknown_device_returns_none() {
        let registry = DeviceRegistry::new();

        let state = registry
            .overwrite_device_state("ep", "a", serde_json::json!({}))
            .await;

        assert_eq!(state, None);
    }

    /// Python's `CasesUpdate` and `CasesUrn` (tests/test_state.py): initial
    /// state, update path, update payload, expected state.
    async fn assert_update(
        initial: serde_json::Value,
        path: &str,
        payload: serde_json::Value,
        expected: serde_json::Value,
    ) {
        let registry = registry_with_state(initial).await;

        let state = registry.update_device_state("ep", path, payload).await;

        assert_eq!(state, Some(expected));
    }

    #[tokio::test]
    async fn update_object_not_existing() {
        assert_update(json!({}), "device", json!({}), json!({"device": {}})).await;
    }

    #[tokio::test]
    async fn update_object_instance_not_existing() {
        let expected = json!({"device": {"0": {}}});
        assert_update(json!({}), "device/0", json!({}), expected).await;
    }

    #[tokio::test]
    async fn update_object_instance_resource_not_existing() {
        let expected = json!({"device": {"0": {"model_number": {"vs": "1"}}}});
        assert_update(
            json!({}),
            "device/0/model_number",
            json!({"vs": "1"}),
            expected,
        )
        .await;
    }

    #[tokio::test]
    async fn update_additional_object_instance() {
        let initial = json!({"device": {"0": {}}});
        let expected = json!({"device": {"0": {}, "1": {}}});
        assert_update(initial, "device/1", json!({}), expected).await;
    }

    fn model_and_firmware() -> serde_json::Value {
        json!({"device": {"0": {"model_number": {"vs": "1"}, "firmware_version": {"vs": "2"}}}})
    }

    #[tokio::test]
    async fn update_non_overlapping_path_root() {
        let initial = json!({"device": {"0": {"model_number": {"vs": "1"}}}});
        let payload = json!({"device": {"0": {"firmware_version": {"vs": "2"}}}});
        assert_update(initial, "", payload, model_and_firmware()).await;
    }

    #[tokio::test]
    async fn update_non_overlapping_path_object() {
        let initial = json!({"device": {"0": {"model_number": {"vs": "1"}}}});
        let payload = json!({"0": {"firmware_version": {"vs": "2"}}});
        assert_update(initial, "device", payload, model_and_firmware()).await;
    }

    #[tokio::test]
    async fn update_non_overlapping_path_object_instance() {
        let initial = json!({"device": {"0": {"model_number": {"vs": "1"}}}});
        let payload = json!({"firmware_version": {"vs": "2"}});
        assert_update(initial, "device/0", payload, model_and_firmware()).await;
    }

    #[tokio::test]
    async fn update_non_overlapping_path_resource() {
        let initial = json!({"device": {"0": {"model_number": {"vs": "1"}}}});
        let path = "device/0/firmware_version";
        assert_update(initial, path, json!({"vs": "2"}), model_and_firmware()).await;
    }

    #[tokio::test]
    async fn update_object_instance_resources_overlapping() {
        let payload = json!({
            "firmware_version": {"vs": "software"},
            "hardware_version": {"vs": "hardware"},
            "software_version": {"vs": "software"},
        });
        let expected = json!({"device": {"0": {
            "model_number": {"vs": "1"},
            "firmware_version": {"vs": "software"},
            "hardware_version": {"vs": "hardware"},
            "software_version": {"vs": "software"},
        }}});
        assert_update(model_and_firmware(), "device/0", payload, expected).await;
    }

    #[tokio::test]
    async fn update_object_resource_multiple_instances() {
        let expected = json!({"device": {"0": {"error_code": {"ai": [1, 2]}}}});
        let path = "device/0/error_code";
        assert_update(json!({}), path, json!({"ai": [1, 2]}), expected).await;
    }

    #[tokio::test]
    async fn update_object_resource_multiple_instances_overwrite() {
        let initial = json!({"device": {"0": {"error_code": {"ai": [1, 2]}}}});
        let expected = json!({"device": {"0": {"error_code": {"ai": [2, 4]}}}});
        let path = "device/0/error_code";
        assert_update(initial, path, json!({"ai": [2, 4]}), expected).await;
    }

    /// Python's patch keeps what the update does not have: a shorter array
    /// keeps its old tail and a new value key keeps the old one.
    #[tokio::test]
    async fn update_does_not_remove_old_values() {
        let initial = json!({"t": {"0": {"a": {"ai": [1, 2, 3]}, "b": {"vs": "1"}}}});
        let payload = json!({"a": {"ai": [4]}, "b": {"as": ["x"]}});
        let expected = json!({"t": {"0": {"a": {"ai": [4, 2, 3]}, "b": {"vs": "1", "as": ["x"]}}}});
        assert_update(initial, "t/0", payload, expected).await;
    }

    #[tokio::test]
    async fn update_replaces_value_of_other_type() {
        let initial = json!({"t": {"0": {"a": {"x": 1}, "b": [{"k": 1, "j": 2}]}}});
        let payload = json!({"a": [1], "b": [{"k": 3}]});
        let expected = json!({"t": {"0": {"a": [1], "b": [{"k": 3, "j": 2}]}}});
        assert_update(initial, "t/0", payload, expected).await;
    }

    const URN: &str = "urn:oma:lwm2m:oma:3:1.1";
    const URN_OLD: &str = "urn:oma:lwm2m:oma:3:1.0";

    #[tokio::test]
    async fn update_urn_object() {
        let expected = json!({"device": {"_urn": URN}});
        assert_update(json!({}), "device", json!({"_urn": URN}), expected).await;
    }

    #[tokio::test]
    async fn update_urn_object_instance() {
        let expected = json!({"device": {"0": {}, "_urn": URN}});
        assert_update(json!({}), "device/0", json!({"_urn": URN}), expected).await;
    }

    #[tokio::test]
    async fn update_urn_resource_instance() {
        let payload = json!({"vs": "1", "_urn": URN});
        let expected = json!({"device": {"_urn": URN, "0": {"model_number": {"vs": "1"}}}});
        assert_update(json!({}), "device/0/model_number", payload, expected).await;
    }

    #[tokio::test]
    async fn update_urn_change_object() {
        let initial = json!({"device": {"_urn": URN_OLD}});
        let expected = json!({"device": {"_urn": URN}});
        assert_update(initial, "device", json!({"_urn": URN}), expected).await;
    }

    #[tokio::test]
    async fn update_urn_change_object_instance() {
        let initial = json!({"device": {"_urn": URN_OLD}});
        let expected = json!({"device": {"0": {}, "_urn": URN}});
        assert_update(initial, "device/0", json!({"_urn": URN}), expected).await;
    }

    #[tokio::test]
    async fn update_urn_change_resource_instance() {
        let initial = json!({"device": {"_urn": URN_OLD}});
        let payload = json!({"vs": "1", "_urn": URN});
        let expected = json!({"device": {"_urn": URN, "0": {"model_number": {"vs": "1"}}}});
        assert_update(initial, "device/0/model_number", payload, expected).await;
    }

    #[tokio::test]
    async fn update_urn_missing_not_removing() {
        let initial = json!({"device": {"_urn": URN}});
        let expected = json!({"device": {"0": {}, "_urn": URN}});
        assert_update(initial, "device/0", json!({}), expected).await;
    }

    #[tokio::test]
    async fn update_urn_same() {
        let initial = json!({"device": {"_urn": URN}});
        let expected = json!({"device": {"0": {}, "_urn": URN}});
        assert_update(initial, "device/0", json!({"_urn": URN}), expected).await;
    }

    #[tokio::test]
    async fn update_unknown_device_returns_none() {
        let registry = DeviceRegistry::new();

        let state = registry.update_device_state("ep", "a", json!({})).await;

        assert_eq!(state, None);
    }
}
