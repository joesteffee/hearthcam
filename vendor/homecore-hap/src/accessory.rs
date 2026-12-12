//! HAP service type and characteristic enum catalogues.
//!
//! Mirrors the HAP-1.1 service/characteristic namespace used by Apple Home
//! and the `hap` crate (https://crates.io/crates/hap). Keeping these as
//! plain Rust enums in P1 avoids the heavy `hap` dep until P2.

use serde::{Deserialize, Serialize};

/// HAP service types exposed by the RuView bridge.
///
/// Derived from HomeKit Accessory Protocol Specification §8 (service
/// definitions) and cross-checked against HA's `homekit` integration
/// service catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HapAccessoryType {
    /// HAP `Lightbulb` service — maps `light.*` entities.
    Lightbulb,
    /// HAP `Switch` service — maps generic boolean `switch.*` entities.
    Switch,
    /// HAP `OccupancySensor` — maps presence / occupancy binary sensors.
    OccupancySensor,
    /// HAP `MotionSensor` — maps motion binary sensors + RuView motion.
    MotionSensor,
    /// HAP `TemperatureSensor` — maps `sensor.*temperature*` entities.
    TemperatureSensor,
    /// HAP `HumiditySensor` — maps `sensor.*humidity*` entities.
    HumiditySensor,
    /// HAP `LeakSensor` — maps abnormal event sensors; used for fall detection
    /// following HA's homekit_controller convention (HAP §11.42).
    LeakSensor,
    /// HAP `ContactSensor` — maps door / window binary sensors.
    ContactSensor,
    /// HAP `Door` service — maps `cover.*door*` entities.
    Door,
    /// HAP `LockMechanism` service — maps `lock.*` entities.
    Lock,
    /// HAP `SecuritySystem` service — maps alarm / security panel entities.
    SecuritySystem,
    /// hearthcam: HAP `CameraRTPStreamManagement` service (0x110) — carries
    /// the six camera stream characteristics. Added by the hearthcam fork;
    /// upstream homecore-hap 0.1.0-alpha.0 has no camera support.
    Camera,
    /// hearthcam: HAP `Microphone` (0x112) — audio source for a camera
    /// accessory; required by the IP-camera profile when the camera sends
    /// audio. Added by the hearthcam fork.
    Microphone,
    /// hearthcam: HAP `ProtocolInformation` (0xA2) — carries the HAP protocol
    /// version (`Version`, 0x37 = "1.1.0"). HAP-NodeJS adds this service to
    /// every primary accessory at publish time; iOS uses it to decide which
    /// features it may use with the accessory.
    ProtocolInformation,
    /// hearthcam: HAP `DataStreamTransportManagement` (0x129) — required by
    /// HKSV for camera stream configuration.
    DataStreamTransportManagement,
    /// hearthcam: HAP `CameraEventRecordingManagement` (0x204) — required by
    /// HKSV for event recording configuration.
    CameraEventRecordingManagement,
    /// hearthcam: HAP `CameraOperatingMode` (0x21A) — required by HKSV for
    /// camera operating mode control.
    CameraOperatingMode,
}

impl HapAccessoryType {
    /// All defined variants — used in tests and for UI enumeration.
    pub const ALL: &'static [HapAccessoryType] = &[
        HapAccessoryType::Lightbulb,
        HapAccessoryType::Switch,
        HapAccessoryType::OccupancySensor,
        HapAccessoryType::MotionSensor,
        HapAccessoryType::TemperatureSensor,
        HapAccessoryType::HumiditySensor,
        HapAccessoryType::LeakSensor,
        HapAccessoryType::ContactSensor,
        HapAccessoryType::Door,
        HapAccessoryType::Lock,
        HapAccessoryType::SecuritySystem,
        // hearthcam: camera service added to the catalogue.
        HapAccessoryType::Camera,
        HapAccessoryType::Microphone,
        HapAccessoryType::ProtocolInformation,
        // hearthcam: HKSV-required services.
        HapAccessoryType::DataStreamTransportManagement,
        HapAccessoryType::CameraEventRecordingManagement,
        HapAccessoryType::CameraOperatingMode,
    ];
}

/// HAP characteristic identifiers that the bridge reads or writes.
///
/// Each variant corresponds to one HAP characteristic UUID as specified in
/// HomeKit Accessory Protocol Specification §9.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HapCharacteristic {
    /// `On` (bool) — Lightbulb / Switch power state.
    On,
    /// `Brightness` (uint8, 0–100) — Lightbulb brightness percentage.
    Brightness,
    /// `CurrentTemperature` (float, °C) — TemperatureSensor reading.
    CurrentTemperature,
    /// `CurrentRelativeHumidity` (float, %) — HumiditySensor reading.
    CurrentRelativeHumidity,
    /// `OccupancyDetected` (uint8, 0=not detected, 1=detected).
    OccupancyDetected,
    /// `MotionDetected` (bool).
    MotionDetected,
    /// `Name` (string) — generic name characteristic for services like MotionSensor.
    Name,
    /// `MotionEnabled` (bool) — MotionSensor enable/disable.
    MotionEnabled,
    /// `LeakDetected` (uint8, 0=no leak, 1=leak detected). Re-used for falls.
    LeakDetected,
    /// `ContactSensorState` (uint8, 0=in contact, 1=not in contact).
    ContactSensorState,
    /// `CurrentDoorState` (uint8, HAP §9.30). Read-only.
    CurrentDoorState,
    /// `TargetDoorState` (uint8, HAP §9.30). Writable: 0=open, 1=closed.
    TargetDoorState,
    /// `LockCurrentState` (uint8, HAP §9.56). Read-only.
    LockCurrentState,
    /// `LockTargetState` (uint8, HAP §9.56). Writable: 0=unsecured, 1=secured.
    LockTargetState,
    /// `SecuritySystemCurrentState` (uint8, HAP §9.97).
    SecuritySystemCurrentState,
    // hearthcam: camera RTP stream management characteristics (service
    // 0x110). TLV8 payloads travel as `HapCharacteristicValue::Raw`.
    /// `SupportedVideoStreamConfiguration` (0x114, tlv8, pr).
    SupportedVideoStreamConfiguration,
    /// `SupportedAudioStreamConfiguration` (0x115, tlv8, pr).
    SupportedAudioStreamConfiguration,
    /// `SupportedRTPConfiguration` (0x116, tlv8, pr).
    SupportedRTPConfiguration,
    /// `SelectedRTPStreamConfiguration` (0x117, tlv8, pr+pw).
    SelectedRTPStreamConfiguration,
    /// `SetupEndpoints` (0x118, tlv8, pr+pw).
    SetupEndpoints,
    /// `StreamingStatus` (0x120, tlv8, pr+ev).
    StreamingStatus,
    /// hearthcam: `Mute` (0x11A, bool, pr+pw+ev) — required by the HAP
    /// `Microphone` service (0x112) for listen-in audio.
    Mute,
    /// hearthcam: `Volume` (0x119, uint8 0-100, pr+pw+ev) — the other
    /// characteristic HAP-NodeJS always adds to the Microphone service.
    Volume,
    /// hearthcam: `Active` (0xB0, **uint8**, pr+pw+ev) — optional on
    /// CameraRTPStreamManagement (0x110) but set by every reference
    /// implementation (HAP-NodeJS `constructService`), and HAP-NodeJS gates
    /// stream setup on it (`streamingIsDisabled`).
    ///
    /// The format is uint8, not bool: HAP-NodeJS `Characteristic.Active`
    /// declares `format: "uint8"`, and a bool-typed B0 makes the controller
    /// reject the characteristic.
    Active,
    /// hearthcam: `Identify` (0x14, bool, pw) — required by
    /// `AccessoryInformation` (0x3E). HAP-NodeJS declares six required
    /// characteristics there and iOS validates the set.
    Identify,
    /// hearthcam: `Version` (0x37, string, pr) on `ProtocolInformation`
    /// (0xA2). HAP-NodeJS sets it to `"1.1.0"` for every accessory.
    Version,
    // hearthcam: Data Stream Transport Management (0x129) characteristics.
    /// `SupportedDataStreamTransportConfiguration` (0x12A, tlv8, pr).
    SupportedDataStreamTransportConfiguration,
    /// `SetupDataStreamTransport` (0x12B, tlv8, pr+pw).
    SetupDataStreamTransport,
    // hearthcam: Camera Event Recording Management (0x204) characteristics.
    /// `SupportedCameraRecordingConfiguration` (0x205, tlv8, pr).
    SupportedCameraRecordingConfiguration,
    /// `SupportedVideoRecordingConfiguration` (0x206, tlv8, pr).
    SupportedVideoRecordingConfiguration,
    /// `SupportedAudioRecordingConfiguration` (0x207, tlv8, pr).
    SupportedAudioRecordingConfiguration,
    /// `SelectedCameraRecordingConfiguration` (0x209, tlv8, pr+pw).
    SelectedCameraRecordingConfiguration,
    /// `RecordingAudioActive` (0x122, uint8, pr+pw+ev).
    RecordingAudioActive,
    // hearthcam: Camera Operating Mode (0x21A) characteristics.
    /// `EventSnapshotsActive` (0x21B, uint8, pr+pw+ev).
    EventSnapshotsActive,
    /// `HomekitCameraActive` (0x21C, uint8, pr+pw+ev).
    HomekitCameraActive,
    /// `PeriodicSnapshotsActive` (0x21D, uint8, pr+pw+ev).
    PeriodicSnapshotsActive,
    /// `CameraOperatingModeIndicator` (0x21E, uint8, pr+pw+ev).
    CameraOperatingModeIndicator,
}

/// Typed value carried by a HAP characteristic update.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum HapCharacteristicValue {
    Bool(bool),
    UInt8(u8),
    Float(f64),
    /// hearthcam: raw TLV8 bytes for camera characteristics (0x114–0x118,
    /// 0x120). The server serialises this as a base64 string (HAP+JSON
    /// `tlv8` format); serde form is only used in tests.
    Raw(Vec<u8>),
    /// hearthcam: plain `string` characteristic value — e.g. `Version` (0x37)
    /// on `ProtocolInformation` (0xA2).
    Text(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_accessory_types_defined() {
        // hearthcam: 14 now (Camera + Microphone + ProtocolInformation added
        // to the upstream 11).
        assert_eq!(HapAccessoryType::ALL.len(), 17);
        // Spot-check each variant is present.
        assert!(HapAccessoryType::ALL.contains(&HapAccessoryType::Lightbulb));
        assert!(HapAccessoryType::ALL.contains(&HapAccessoryType::Switch));
        assert!(HapAccessoryType::ALL.contains(&HapAccessoryType::OccupancySensor));
        assert!(HapAccessoryType::ALL.contains(&HapAccessoryType::MotionSensor));
        assert!(HapAccessoryType::ALL.contains(&HapAccessoryType::TemperatureSensor));
        assert!(HapAccessoryType::ALL.contains(&HapAccessoryType::HumiditySensor));
        assert!(HapAccessoryType::ALL.contains(&HapAccessoryType::LeakSensor));
        assert!(HapAccessoryType::ALL.contains(&HapAccessoryType::ContactSensor));
        assert!(HapAccessoryType::ALL.contains(&HapAccessoryType::Door));
        assert!(HapAccessoryType::ALL.contains(&HapAccessoryType::Lock));
        assert!(HapAccessoryType::ALL.contains(&HapAccessoryType::SecuritySystem));
        // hearthcam:
        assert!(HapAccessoryType::ALL.contains(&HapAccessoryType::Camera));
        assert!(HapAccessoryType::ALL.contains(&HapAccessoryType::Microphone));
    }

    #[test]
    fn characteristic_value_roundtrip_serde() {
        let v = HapCharacteristicValue::Float(22.5);
        let json = serde_json::to_string(&v).unwrap();
        let back: HapCharacteristicValue = serde_json::from_str(&json).unwrap();
        assert_eq!(v, back);
    }
}
