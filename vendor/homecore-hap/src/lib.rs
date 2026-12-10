//! `homecore-hap` — Apple Home HomeKit Accessory Protocol bridge (ADR-125).
//!
//! # Network foundation scope
//!
//! The crate provides persisted accessory/controller identity, SRP-6a
//! Pair-Setup, X25519/Ed25519 Pair-Verify, encrypted HAP IP framing, bounded
//! TLV8/HTTP parsing, characteristic event flow, and (with `hap-server`) a
//! bounded TCP listener plus real mDNS.
//!
//! # Module layout
//!
//! | Module | Purpose |
//! |--------|---------|
//! | [`accessory`] | HAP service / characteristic enum catalogue |
//! | [`camera`] | hearthcam: CameraRTPStreamManagement (0x110) TLV8 codec |
//! | [`mapping`] | `EntityToAccessoryMapper` — HOMECORE entity → HAP |
//! | [`bridge`] | `HapBridge` — owns exposed accessories |
//! | [`mdns`] | `MdnsAdvertiser` trait + `NullAdvertiser` stub |
//! | [`pairing`] | Atomic accessory identity, setup, and pairing persistence |
//! | [`protocol`] | Bounded TLV8 protocol primitives |
//! | [`ruview`] | `RuViewToHapMapper` — sensing primitives → HAP |
//! | [`session`] | Authenticated request-gating state machine |
//! | `server` | Feature-gated bounded TCP/HTTP lifecycle |
//! | [`error`] | Unified `HapError` type |

pub mod accessory;
pub mod bridge;
/// hearthcam: camera RTP stream management support (service 0x110) — pure
/// TLV8 codec + UUID constants, verified against HAP-NodeJS, go2rtc and the
/// homebridge-camera-ffmpeg references.
pub mod camera;
mod crypto;
pub mod error;
pub mod mapping;
pub mod mdns;
mod pair_setup;
mod pair_verify;
pub mod pairing;
pub mod protocol;
pub mod ruview;
#[cfg(feature = "hap-server")]
pub mod server;
pub mod session;
/// Hand-rolled SRTP (AES-CM-128 + HMAC-SHA1-80) for HAP camera RTP streaming.
/// Self-contained port of FFmpeg libavformat/srtp.c; no new dependencies.
pub mod srtp;

pub use accessory::{HapAccessoryType, HapCharacteristic, HapCharacteristicValue};
pub use srtp::{
    create_iv, Aes128, HmacSha1State, Sha1, SrtpSession, SrtpSuite, hmac_sha1,
};
pub use bridge::{CharacteristicEvent, ExposedAccessory, HapBridge};
pub use error::HapError;
pub use mapping::EntityToAccessoryMapper;
#[cfg(feature = "hap-server")]
pub use mdns::MdnsSdAdvertiser;
pub use mdns::{HapServiceRecord, MdnsAdvertiser, NullAdvertiser};
pub use pairing::{ControllerPairing, PairingStore, PairingStoreProvisioning, SetupCode};
pub use ruview::RuViewToHapMapper;
#[cfg(feature = "hap-server")]
pub use server::{
    start_server, CharacteristicWrite, CharacteristicWriteSink, HapServerConfig, HapServerHandle,
    ResourceSnapshotSource,
};
pub use session::{Session, SessionState};
