//! HomeKit camera accessory — the vendored `homecore-hap` fork
//! (`vendor/homecore-hap/`) extended with CameraRTPStreaming (service 0x118),
//! CameraControl (0x117), VideoSink (0x7B), and per-session SRTP; plus the
//! hearthcam wiring that feeds it from the tap hub.
//!
//! Topology is config-gated (`homekit.mode`):
//! - `"single"` (preferred): ONE accessory exposing up to 8 CameraRTPStreaming
//!   services. Spike-gated: the Home app may refuse multiple camera services
//!   on one accessory — the iPhone pairing test decides; `"per-camera"` is the
//!   fallback (one accessory per camera, own identifier + setup code, shared
//!   pairing-store directory).
//! - `homekit.only` restricts exposure to one camera (spike runs).
//!
//! Video path: subscribe to the [`crate::tap::TapHub`], filter frames for the
//! target (camera, tier), packetize H.264 with [`crate::rtp`]. For `h265: true`
//! streams, spawn an ffmpeg transcode subprocess (input: raw H.265 Annex-B via
//! `-f hevc` pipe; output: H.264 via `h264_nvenc` or `libx264` per
//! `transcode.engine`; GPU never a hard dependency). Audio (AAC-LC 16kHz mono)
//! rides the same tap frames; transcode via ffmpeg when the source format
//! doesn't conform.
//!
//! Pairing store: `<data_dir>/homekit/pairings.json` (fork's PairingStore).
//! Setup code(s) printed once at startup. mDNS via the fork's advertiser
//! (LAN IP detection like hearthwise) unless `homekit.advertise: false`.
//!
//! NOTE: exact RTP payload types, AVCC vs Annex-B packaging, sync source, and
//! the HAP camera session flow (how the controller receives RTP) MUST be
//! verified against the HAP spec + a reference implementation
//! (homebridge-camera-ffmpeg) during the Phase 1 spike — this module is
//! written against the spec as best understood; the spike validates.

use std::path::PathBuf;

use anyhow::Result;

use crate::config::{CameraConfig, HomekitConfig, TranscodeConfig};
use crate::tap::TapHub;
use crate::ShutdownRx;

/// Run the HomeKit accessory server until shutdown. `tokio::spawn` once
/// (when `homekit.enabled`).
#[allow(clippy::too_many_arguments)]
pub async fn run_homekit(
    cfg: HomekitConfig,
    hub: TapHub,
    cameras: Vec<CameraConfig>,
    transcode: TranscodeConfig,
    ffmpeg_bin: String,
    data_dir: PathBuf,
    shutdown: ShutdownRx,
) -> Result<()> {
    let _ = (cfg, hub, cameras, transcode, ffmpeg_bin, data_dir, shutdown);
    todo!("homekit::run_homekit")
}