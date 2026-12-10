//! hearthcam — Rust NVR + HomeKit camera server.
//!
//! Module map:
//! - [`config`]: YAML configuration loading/validation (owned by maintainer).
//! - [`db`]: SQLite segment index (storage child).
//! - [`recorder`]: per-stream ffmpeg segment recorder (storage child).
//! - [`retention`]: tiered capacity-based retention governor (storage child).
//! - [`tap`]: RTSP ingest taps demuxed to [`TapFrame`]s on a broadcast hub (media child).
//! - [`restream`]: RTSP restream server, port 8554 (media child).
//! - [`rtp`]: RFC 6184 H.264 RTP packetization helpers, shared keystone (maintainer).
//! - [`web`]: axum web UI + API (web child).
//! - [`homekit`]: HomeKit camera accessory via the vendored homecore-hap fork (homekit child).

pub mod config;
pub mod db;
pub mod homekit;
pub mod recorder;
pub mod restream;
pub mod retention;
pub mod rtp;
pub mod tap;
pub mod web;

use config::{CameraConfig, Config};

/// One elementary-stream frame produced by a camera tap and broadcast to
/// consumers (HomeKit packetizer, RTSP restream server).
///
/// Video payloads are bare Annex-B NAL units (no start code). Audio payloads
/// are raw AAC access units (no ADTS header). `pts_ms` is milliseconds since
/// the Unix epoch when known, else monotonic-ish stream time; consumers use it
/// for RTP timestamping and gap detection.
#[derive(Clone, Debug)]
pub enum TapFrame {
    /// H.264 Annex-B NAL unit (single NAL, no start code).
    Video {
        nal: Vec<u8>,
        key: bool,
        pts_ms: u64,
    },
    /// Raw AAC access unit (one AU per frame).
    Audio { aac: Vec<u8>, pts_ms: u64 },
}

/// Identifies one stream: a camera name plus its tier ("main"/"sub"/...).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StreamKey {
    pub camera: String,
    pub tier: String,
}

impl StreamKey {
    pub fn new(camera: impl Into<String>, tier: impl Into<String>) -> Self {
        Self {
            camera: camera.into(),
            tier: tier.into(),
        }
    }
}

/// Shutdown broadcast channel. `main` holds the sender and fires it on
/// SIGTERM/SIGCTRL-C (or web-server exit); long-running tasks hold receivers
/// and treat `recv()` returning `Err` or `Ok(())` as "shut down now".
pub type ShutdownTx = tokio::sync::broadcast::Sender<()>;
pub type ShutdownRx = tokio::sync::broadcast::Receiver<()>;

/// Create a fresh shutdown channel.
pub fn shutdown_channel() -> (ShutdownTx, ShutdownRx) {
    tokio::sync::broadcast::channel(8)
}

/// Re-export for convenience in module signatures.
pub type Result<T> = anyhow::Result<T>;

/// Convenience: validate + load config from a YAML file.
pub fn load_config(path: &std::path::Path) -> anyhow::Result<Config> {
    config::load(path)
}

/// All camera/stream pairs in config order, flattened.
pub fn all_streams(cfg: &Config) -> impl Iterator<Item = (&CameraConfig, &config::StreamConfig)> {
    cfg.cameras
        .iter()
        .flat_map(|c| c.streams.iter().map(move |s| (c, s)))
}
