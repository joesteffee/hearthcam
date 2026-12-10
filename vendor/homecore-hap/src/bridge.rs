//! `HapBridge` — owns the set of HOMECORE entities exposed as HAP accessories.
//!
//! The bridge owns mappings and their event stream. The feature-gated network
//! lifecycle is started separately with `start_server`.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use homecore::entity::EntityId;
use tokio::sync::broadcast;

use crate::accessory::{HapAccessoryType, HapCharacteristic, HapCharacteristicValue};
use crate::error::HapError;
use crate::mapping::{AccessoryMapping, EntityToAccessoryMapper};
use crate::mdns::{HapServiceRecord, MdnsAdvertiser, NullAdvertiser};

/// One HAP service inside an accessory: its kind plus the characteristic
/// values currently held. Legacy (single-service) accessories expose exactly
/// one `HapService` derived from their [`AccessoryMapping`]; camera
/// accessories expose up to eight (hearthcam Phase-1: one camera service per
/// camera on a shared accessory).
#[derive(Debug, Clone)]
pub struct HapService {
    pub kind: HapAccessoryType,
    pub characteristics: Vec<(HapCharacteristic, HapCharacteristicValue)>,
}

/// One registered HAP accessory — an entity + its last-known mapping.
#[derive(Debug, Clone)]
pub struct ExposedAccessory {
    pub entity_id: EntityId,
    /// Human-readable accessory name shown by the controller (HAP
    /// `AccessoryInformation.Name`, 0x23). Defaults to the entity id; camera
    /// accessories set it to the camera name so the Home app does not display
    /// a namespaced entity id as the tile title.
    pub display_name: String,
    pub accessory_type: HapAccessoryType,
    pub mapping: AccessoryMapping,
    /// hearthcam: service list. `services[0]` mirrors `mapping` for legacy
    /// accessories; camera accessories replace `mapping` with a stub and
    /// carry their real services here. IID layout in `server.rs`: service
    /// `s` at iid `7 + 8*s`, characteristic `j` at `8 + 8*s + j`.
    pub services: Vec<HapService>,
}

/// A characteristic snapshot emitted after a registered entity changes.
#[derive(Debug, Clone)]
pub struct CharacteristicEvent {
    pub entity_id: EntityId,
    pub accessory_type: HapAccessoryType,
    /// hearthcam: which service inside the accessory the changes belong to
    /// (0 for legacy single-service accessories).
    pub service_index: usize,
    pub characteristics: Vec<(HapCharacteristic, HapCharacteristicValue)>,
}

struct BridgeInner {
    accessories: HashMap<EntityId, ExposedAccessory>,
}

/// HOMECORE-to-HAP accessory bridge state.
///
/// Call [`HapBridge::add_accessory`] to register entities and
/// [`HapBridge::running_accessories`] to read back what is currently
/// registered. Use `start_server` for the bounded TCP lifecycle.
#[derive(Clone)]
pub struct HapBridge {
    inner: Arc<RwLock<BridgeInner>>,
    advertiser: Arc<dyn MdnsAdvertiser>,
    events: broadcast::Sender<CharacteristicEvent>,
    pub service_record: HapServiceRecord,
    /// hearthcam: standalone camera accessory — the accessory itself is aid 1
    /// (AccessoryInformation + camera service in one aid), not a bridge with a
    /// child accessory. Must be set before `start_server`.
    standalone: bool,
}

impl HapBridge {
    /// Create a bridge with the given service record and a `NullAdvertiser`.
    pub fn new(service_record: HapServiceRecord) -> Self {
        Self::with_advertiser(service_record, Arc::new(NullAdvertiser))
    }

    /// Create a bridge with a custom `MdnsAdvertiser`.
    pub fn with_advertiser(
        service_record: HapServiceRecord,
        advertiser: Arc<dyn MdnsAdvertiser>,
    ) -> Self {
        let (events, _) = broadcast::channel(128);
        Self {
            inner: Arc::new(RwLock::new(BridgeInner {
                accessories: HashMap::new(),
            })),
            advertiser,
            events,
            service_record,
            standalone: false,
        }
    }

    /// hearthcam: standalone camera accessory — the accessory itself is aid 1
    /// (AccessoryInformation + camera service in one aid), not a bridge with a
    /// child accessory. Must be set before `start_server`.
    pub fn set_standalone(&mut self, standalone: bool) {
        self.standalone = standalone;
    }

    /// hearthcam: whether this bridge is a standalone camera accessory.
    pub fn standalone(&self) -> bool {
        self.standalone
    }

    /// Register an entity as a HAP accessory.
    ///
    /// The entity's current mapping is computed from `state`; call
    /// `update_accessory` on each `StateChanged` event to keep it fresh.
    ///
    /// Returns `HapError::AlreadyRegistered` if the entity is already
    /// registered. Call `remove_accessory` first to replace it.
    pub fn add_accessory(
        &self,
        entity_id: &EntityId,
        state: &homecore::entity::State,
    ) -> Result<(), HapError> {
        let mapping = EntityToAccessoryMapper::map(entity_id, state)?;
        let accessory_type = mapping.accessory_type;
        // hearthcam: legacy accessories keep `mapping` authoritative and
        // expose a one-element service list mirroring it.
        let services = vec![HapService {
            kind: accessory_type,
            characteristics: mapping.characteristics.clone(),
        }];
        let exposed = ExposedAccessory {
            entity_id: entity_id.clone(),
            display_name: entity_id.as_str().to_owned(),
            accessory_type,
            mapping,
            services,
        };
        let mut inner = self.inner.write().unwrap();
        if inner.accessories.contains_key(entity_id) {
            return Err(HapError::AlreadyRegistered(entity_id.as_str().to_owned()));
        }
        inner.accessories.insert(entity_id.clone(), exposed);
        tracing::debug!(entity = %entity_id, ?accessory_type, "HAP accessory registered");
        Ok(())
    }

    /// Remove a registered accessory.
    ///
    /// Returns `HapError::EntityNotFound` if the entity was not registered.
    pub fn remove_accessory(&self, entity_id: &EntityId) -> Result<(), HapError> {
        let mut inner = self.inner.write().unwrap();
        if inner.accessories.remove(entity_id).is_none() {
            return Err(HapError::EntityNotFound(entity_id.as_str().to_owned()));
        }
        tracing::debug!(entity = %entity_id, "HAP accessory removed");
        Ok(())
    }

    /// Refresh a registered accessory and notify event subscribers.
    pub fn update_accessory(
        &self,
        entity_id: &EntityId,
        state: &homecore::entity::State,
    ) -> Result<(), HapError> {
        let mapping = EntityToAccessoryMapper::map(entity_id, state)?;
        let accessory_type = mapping.accessory_type;
        {
            let mut inner = self.inner.write().unwrap();
            let accessory = inner
                .accessories
                .get_mut(entity_id)
                .ok_or_else(|| HapError::EntityNotFound(entity_id.as_str().to_owned()))?;
            accessory.accessory_type = accessory_type;
            accessory.mapping = mapping.clone();
        }
        let _ = self.events.send(CharacteristicEvent {
            entity_id: entity_id.clone(),
            accessory_type,
            service_index: 0,
            characteristics: mapping.characteristics,
        });
        Ok(())
    }

    /// hearthcam: register a multi-service accessory (camera). `mapping` is
    /// replaced by a stub carrying `accessory_type = Camera` with empty
    /// characteristics; the real content lives in `services`.
    pub fn add_camera_accessory(
        &self,
        entity_id: &EntityId,
        services: Vec<HapService>,
    ) -> Result<(), HapError> {
        self.add_camera_accessory_named(entity_id, entity_id.as_str(), services)
    }

    /// Same as [`Self::add_camera_accessory`], but with the accessory's
    /// display name set explicitly (the camera's own name rather than the
    /// namespaced entity id).
    pub fn add_camera_accessory_named(
        &self,
        entity_id: &EntityId,
        display_name: &str,
        services: Vec<HapService>,
    ) -> Result<(), HapError> {
        let service_count = services.len();
        let exposed = ExposedAccessory {
            entity_id: entity_id.clone(),
            display_name: display_name.to_owned(),
            accessory_type: HapAccessoryType::Camera,
            mapping: AccessoryMapping {
                accessory_type: HapAccessoryType::Camera,
                characteristics: Vec::new(),
            },
            services,
        };
        let mut inner = self.inner.write().unwrap();
        if inner.accessories.contains_key(entity_id) {
            return Err(HapError::AlreadyRegistered(entity_id.as_str().to_owned()));
        }
        inner.accessories.insert(entity_id.clone(), exposed);
        tracing::debug!(entity = %entity_id, services = service_count, "HAP camera accessory registered");
        Ok(())
    }

    /// hearthcam: configuration number (`c#`) for mDNS. Hashes the exposed
    /// service set so a controller re-reads `/accessories` when cameras are
    /// added or removed. Unlike hearthwise (which hashes `mapping.characteristics`),
    /// hearthcam camera accessories carry a stub `mapping` and their real services
    /// in `services[]`, so we hash the service kinds + characteristic kinds.
    pub fn configuration_number(&self) -> u32 {
        let mut pairs: Vec<(String, String)> = self
            .running_accessories()
            .into_iter()
            .map(|accessory| {
                // Camera accessories: hash the real service list.
                // Legacy accessories: fall back to mapping.characteristics.
                let chars: Vec<String> = if accessory.services.is_empty() {
                    accessory
                        .mapping
                        .characteristics
                        .iter()
                        .map(|(kind, _)| format!("{kind:?}"))
                        .collect()
                } else {
                    accessory
                        .services
                        .iter()
                        .map(|svc| {
                            let char_names: Vec<String> = svc
                                .characteristics
                                .iter()
                                .map(|(kind, value)| match value {
                                    // Include the TLV8 payload digest: a value
                                    // fix (e.g. the little-endian video
                                    // attributes) must bump c# or iOS keeps
                                    // using its cached accessory definition.
                                    HapCharacteristicValue::Raw(bytes) => {
                                        format!("{kind:?}#{}", fnv1a_hex(bytes))
                                    }
                                    _ => format!("{kind:?}"),
                                })
                                .collect();
                            format!("{:?}({})", svc.kind, char_names.join(","))
                        })
                        .collect()
                };
                (accessory.entity_id.as_str().to_owned(), chars.join(","))
            })
            .collect();
        pairs.sort();
        // `c#` must change whenever the exposed payload changes, otherwise the
        // controller keeps serving its cached accessory definition (this is
        // exactly how the big-endian video attributes survived a redeploy).
        let mut hash: u32 = 0x811c_9dc5;
        for (entity, chars) in &pairs {
            for byte in entity.as_bytes() {
                hash ^= *byte as u32;
                hash = hash.wrapping_mul(0x0100_0193);
            }
            for byte in chars.as_bytes() {
                hash ^= *byte as u32;
                hash = hash.wrapping_mul(0x0100_0193);
            }
        }
        // c# must be >= 1 and != 0 (HAP spec: 0 means "unknown").
        if hash == 0 {
            1
        } else {
            hash
        }
    }

    /// hearthcam: update one stored characteristic inside a camera service
    /// and emit a targeted event (used by the camera stream sink to publish
    /// SetupEndpoints responses and StreamingStatus transitions).
    pub fn set_camera_characteristic(
        &self,
        entity_id: &EntityId,
        service_index: usize,
        kind: HapCharacteristic,
        value: HapCharacteristicValue,
    ) -> Result<(), HapError> {
        let mut inner = self.inner.write().unwrap();
        let accessory = inner
            .accessories
            .get_mut(entity_id)
            .ok_or_else(|| HapError::EntityNotFound(entity_id.as_str().to_owned()))?;
        let service = accessory
            .services
            .get_mut(service_index)
            .ok_or_else(|| HapError::EntityNotFound(format!("{entity_id}: service {service_index}")))?;
        match service
            .characteristics
            .iter_mut()
            .find(|(existing, _)| *existing == kind)
        {
            Some(slot) => slot.1 = value.clone(),
            None => service.characteristics.push((kind, value.clone())),
        }
        drop(inner);
        let _ = self.events.send(CharacteristicEvent {
            entity_id: entity_id.clone(),
            accessory_type: HapAccessoryType::Camera,
            service_index,
            characteristics: vec![(kind, value)],
        });
        Ok(())
    }

    /// Subscribe to bounded characteristic updates. Lagging receivers receive
    /// Tokio's explicit `Lagged` error and must resynchronize from a snapshot.
    pub fn subscribe_events(&self) -> broadcast::Receiver<CharacteristicEvent> {
        self.events.subscribe()
    }

    /// Snapshot all currently registered accessories.
    pub fn running_accessories(&self) -> Vec<ExposedAccessory> {
        self.inner
            .read()
            .unwrap()
            .accessories
            .values()
            .cloned()
            .collect()
    }

    /// Number of registered accessories.
    pub fn len(&self) -> usize {
        self.inner.read().unwrap().accessories.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Start advertisement only.
    ///
    /// This legacy lifecycle does not bind a TCP listener. New integrations
    /// should call `start_server`, which advertises only after binding.
    pub async fn start(&self) -> Result<(), HapError> {
        self.advertiser.advertise(&self.service_record).await?;
        tracing::info!(
            instance = %self.service_record.instance_name,
            port = self.service_record.port,
            "HAP advertisement started without a TCP server"
        );
        Ok(())
    }

    /// Graceful shutdown — retracts mDNS advertisement.
    pub async fn stop(&self) -> Result<(), HapError> {
        self.advertiser
            .retract(&self.service_record.instance_name)
            .await?;
        Ok(())
    }
}

/// FNV-1a over a TLV8 payload, hex-encoded — feeds `configuration_number` so a
/// payload-only fix still bumps `c#`.
fn fnv1a_hex(bytes: &[u8]) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in bytes {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("{hash:08x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use homecore::entity::{EntityId, State};
    use homecore::event::Context;

    fn make_bridge() -> HapBridge {
        HapBridge::new(HapServiceRecord::bridge(
            "RuView Sense",
            51826,
            "AA:BB:CC:DD:EE:FF",
        ))
    }

    fn light_state(name: &str, on: bool, brightness: u8) -> (EntityId, State) {
        let eid = EntityId::parse(format!("light.{name}")).unwrap();
        let attrs = serde_json::json!({"brightness": brightness});
        let s = State::new(
            eid.clone(),
            if on { "on" } else { "off" },
            attrs,
            Context::default(),
        );
        (eid, s)
    }

    #[test]
    fn add_remove_roundtrip() {
        let bridge = make_bridge();
        let (eid, s) = light_state("kitchen", true, 200);

        assert!(bridge.is_empty());
        bridge.add_accessory(&eid, &s).unwrap();
        assert_eq!(bridge.len(), 1);

        let acc = bridge.running_accessories();
        assert_eq!(acc.len(), 1);
        assert_eq!(acc[0].entity_id, eid);
        assert_eq!(acc[0].accessory_type, HapAccessoryType::Lightbulb);

        bridge.remove_accessory(&eid).unwrap();
        assert!(bridge.is_empty());
    }

    #[test]
    fn add_duplicate_returns_error() {
        let bridge = make_bridge();
        let (eid, s) = light_state("kitchen", true, 200);
        bridge.add_accessory(&eid, &s).unwrap();
        let err = bridge.add_accessory(&eid, &s).unwrap_err();
        assert!(matches!(err, HapError::AlreadyRegistered(_)));
    }

    #[test]
    fn remove_nonexistent_returns_error() {
        let bridge = make_bridge();
        let eid = EntityId::parse("light.ghost").unwrap();
        let err = bridge.remove_accessory(&eid).unwrap_err();
        assert!(matches!(err, HapError::EntityNotFound(_)));
    }

    #[tokio::test]
    async fn update_emits_characteristic_event() {
        let bridge = make_bridge();
        let (eid, initial) = light_state("kitchen", false, 10);
        bridge.add_accessory(&eid, &initial).unwrap();
        let mut events = bridge.subscribe_events();
        let (_, updated) = light_state("kitchen", true, 200);
        bridge.update_accessory(&eid, &updated).unwrap();

        let event = events.recv().await.unwrap();
        assert_eq!(event.entity_id, eid);
        assert!(event
            .characteristics
            .contains(&(HapCharacteristic::On, HapCharacteristicValue::Bool(true))));
    }

    #[tokio::test]
    async fn start_stop_with_null_advertiser() {
        let bridge = make_bridge();
        bridge.start().await.unwrap();
        bridge.stop().await.unwrap();
    }
}
