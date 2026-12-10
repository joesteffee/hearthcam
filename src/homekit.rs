//! HomeKit camera accessory — the vendored `homecore-hap` fork
//! (`vendor/homecore-hap/`) extended with the Camera RTP Stream Management
//! service (0x110), its six tlv8 characteristics (0x114–0x118, 0x120), and
//! per-session SRTP (AES_CM_128_HMAC_SHA1_80); plus the hearthcam wiring
//! that feeds it from the tap hub. See `docs/spike-runbook.md` for the full
//! spec citations, TLV layouts, and the user-side spike procedure.
//!
//! Topology is config-gated (`homekit.mode`):
//! - `"single"` (preferred): ONE accessory exposing up to
//!   [`hapcam::MAX_CAMERAS_PER_ACCESSORY`] camera services. Spike-gated: the
//!   Home app may refuse multiple camera services on one accessory — the
//!   iPhone pairing test decides; `"per-camera"` is the fallback.
//! - `"per-camera"`: one accessory per camera (own instance name, pairing
//!   store `<data_dir>/homekit/pairings-<slug>.json`, own setup code, own
//!   mDNS instance, port `cfg.port + index`).
//! - `homekit.only` restricts exposure to one camera (spike runs — required
//!   while `TapHub` frames carry no camera key).
//!
//! Video path: subscribe to the [`crate::tap::TapHub`], group `TapFrame`
//! NALs into access units by PTS, packetize with [`crate::rtp`] (FU-A), and
//! SRTP-encrypt per session ([`hapcam`]). For `h265: true` streams the NALs
//! go through an ffmpeg transcode subprocess (HEVC Annex-B in → H.264 out,
//! `h264_nvenc` when available per `transcode.engine`, else libx264 with
//! zerolatency tuning). Audio (AAC-LC 16 kHz mono) rides the same tap
//! frames, RFC 3640 AAC-hbr framed ([`hapcam::aac_au_to_rtp_payload`]).
//!
//! Pairing store: `<data_dir>/homekit/pairings.json` (fork's PairingStore).
//! Setup code(s) printed once at startup. mDNS via the fork's advertiser
//! (LAN IP detection) unless `homekit.advertise: false`.

// hearthcam: `#[path]` keeps hapcam.rs at the src/ top level (a bare
// `mod hapcam;` inside src/homekit.rs would resolve to src/homekit/hapcam.rs).
#[path = "hapcam.rs"]
mod hapcam;

// Re-export the pure helpers + the service factory so integration tests
// (tests/homekit.rs) can exercise them without network/hardware.
pub use hapcam::{
    aac_au_to_rtp_payload, annexb_split, avcc_to_annexb, camera_service, camera_slug,
    encode_selected_suspend, encode_setup_endpoints_error, encode_streaming_status,
    encode_supported_audio, encode_supported_rtp, encode_supported_video,
    microphone_service, needs_transcode, new_shared_sessions, next_free_ts,
    protocol_information_service, rtp_ts, select_cameras,
    select_encoder, service_camera_map, transcode_args, HapCamSink, AUDIO_CLOCK, DEFAULT_AUDIO_PT,
    DEFAULT_MAX_MTU, DEFAULT_VIDEO_PT, MAX_AU_NALS, MAX_CAMERAS_PER_ACCESSORY, SESSION_TIMEOUT,
    VIDEO_CLOCK,
};

use std::collections::{HashMap, HashSet};
use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use homecore::entity::EntityId;
use homecore_hap::bridge::HapService;
use homecore_hap::{
    start_server, HapBridge, HapServerConfig, HapServerHandle, HapServiceRecord, MdnsAdvertiser,
    MdnsSdAdvertiser, NullAdvertiser, PairingStore, PairingStoreProvisioning,
};
use tracing::{info, warn};

use crate::config::{CameraConfig, HomekitConfig, TranscodeConfig};
use crate::tap::TapHub;
use crate::ShutdownRx;
use crate::TapFrame;

/// Nominal frame rate used for free-running RTP timestamps on the transcoded
/// video path (no source PTS available). 30 fps → 3000 ticks at 90 kHz.
const TRANSCODE_FPS: u8 = 30;

/// Run the HomeKit accessory server until shutdown. `tokio::spawn` once
/// (when `homekit.enabled`). Signature is the immutable public entry point
/// called from `src/main.rs`.
#[allow(clippy::too_many_arguments)]
pub async fn run_homekit(
    cfg: HomekitConfig,
    hub: TapHub,
    cameras: Vec<CameraConfig>,
    env: MediaEnv,
    shutdown: ShutdownRx,
) -> Result<()> {
    let total = cameras.len();
    let cameras = hapcam::select_cameras(&cameras, cfg.only.as_deref());
    if cameras.is_empty() {
        warn!(
            only = cfg.only.as_deref().unwrap_or("<none>"),
            configured = total,
            "homekit: no cameras match the filter — HomeKit disabled"
        );
        return Ok(());
    }
    match cfg.mode.as_str() {
        "single" => run_single(cfg, hub, cameras, &env, shutdown).await,
        "per-camera" => run_per_camera(cfg, hub, cameras, &env, shutdown).await,
        other => bail!("homekit.mode must be \"single\" or \"per-camera\", got {other:?}"),
    }
}

/// Best-effort LAN IP for the mDNS record: the local address used to route to
/// a public resolver (no packets are sent — UDP `connect` only sets the route).
fn lan_ip() -> Option<std::net::IpAddr> {
    let probe = UdpSocket::bind("0.0.0.0:0").ok()?;
    probe.connect("8.8.8.8:80").ok()?;
    probe.local_addr().ok().map(|a| a.ip())
}

fn build_advertiser(cfg: &HomekitConfig, instance: &str) -> Result<Arc<dyn MdnsAdvertiser>> {
    if !cfg.advertise {
        info!("homekit: mDNS advertisement disabled (advertise=false)");
        return Ok(Arc::new(NullAdvertiser));
    }
    match lan_ip() {
        Some(ip) => Ok(Arc::new(
            MdnsSdAdvertiser::new(instance, ip).context("start mDNS advertiser")?,
        )),
        None => {
            warn!("homekit: could not detect a LAN IP — running without mDNS");
            Ok(Arc::new(NullAdvertiser))
        }
    }
}

/// Immutable per-run environment shared by the accessory builders and the
/// media pump: which ffmpeg to run, where state and recordings live, and how
/// to reach our own restream for snapshots.
#[derive(Clone)]
pub struct MediaEnv {
    pub ffmpeg_bin: String,
    pub data_dir: PathBuf,
    pub restream: crate::config::RestreamConfig,
    pub recordings_root: PathBuf,
    pub transcode: TranscodeConfig,
}

/// Everything that identifies one accessory: its mDNS instance, port, pairing
/// store, entity id, and the services/cameras it exposes.
pub(crate) struct AccessorySpec {
    instance: String,
    port: u16,
    pairings_path: PathBuf,
    entity: String,
    services: Vec<HapService>,
    cameras: Vec<CameraConfig>,
}

/// One accessory (either mode): pairing store, bridge, camera services, sink,
/// server. Returns the running handle.
async fn bring_up(
    spec: AccessorySpec,
    cfg: &HomekitConfig,
    sessions: hapcam::SharedSessions,
    env: &MediaEnv,
) -> Result<HapServerHandle> {
    let AccessorySpec {
        instance,
        port,
        pairings_path,
        entity,
        services,
        cameras,
    } = spec;
    let instance = instance.as_str();
    let entity = entity.as_str();
    let recordings_root = env.recordings_root.clone();
    let ffmpeg_bin = env.ffmpeg_bin.as_str();
    let restream = &env.restream;
    std::fs::create_dir_all(pairings_path.parent().context("pairings dir")?)
        .context("create pairing store dir")?;
    let PairingStoreProvisioning { store, setup_code } =
        PairingStore::load_or_create(&pairings_path)
            .map_err(|e| anyhow!("pairing store {}: {e}", pairings_path.display()))?;
    if let Some(code) = &setup_code {
        // Printed once, at first provisioning only — not recoverable later.
        info!(
            instance,
            code = %code.expose(),
            "HomeKit setup code — record it now (not recoverable afterwards)"
        );
    } else {
        // A missing setup code only means the store already exists — it says
        // nothing about whether a controller has paired. Log the real state so
        // "why is pairing refused" debugging does not start from a lie.
        let paired = store.is_paired().unwrap_or(false);
        info!(
            instance,
            paired, "HomeKit accessory already provisioned (setup code no longer shown)"
        );
    }
    let device_id = store
        .accessory_id()
        .map_err(|e| anyhow!("accessory id: {e}"))?;

    // Compute the setup hash for the mDNS TXT record (sh= key).
    // The Home app uses it to bind the scanned QR setup-id to this accessory;
    // without it, iOS refuses the accessory even when the code is correct.
    let setup_id = "HOME"; // HAP standard setup ID for bridges
    let setup_hash = store
        .setup_hash(setup_id)
        .map_err(|e| anyhow!("setup hash: {e}"))?;

    let advertiser = build_advertiser(cfg, instance)?;
    let record = HapServiceRecord::bridge_with_setup_hash(instance, port, &device_id, setup_hash);
    let mut bridge = HapBridge::with_advertiser(record, advertiser.clone());
    // hearthcam: standalone IP-camera accessory — the accessory itself is
    // aid 1 (AccessoryInformation + camera service in one aid), not a bridge
    // with a child accessory. Home Assistant's HomeKit integration requires
    // standalone (non-bridged) cameras.
    bridge.set_standalone(true);
    let eid = EntityId::parse(entity).map_err(|e| anyhow!("entity id {entity}: {e}"))?;
    bridge
        .add_camera_accessory(&eid, services.clone())
        .map_err(|e| anyhow!("register camera accessory: {e}"))?;

    // Set c# from the exposed service set so a paired controller re-reads
    // /accessories when cameras are added or removed (hearthwise fix f294637).
    let c_number = bridge.configuration_number();
    bridge.service_record.configuration_number = c_number;
    // Set category to 17 (IP Camera) so the Home app recognizes this as a
    // camera accessory (11 is AlarmSystem; see Apple "Accessory Category
    // Types" / HAP-NodeJS Categories).
    bridge.service_record.category = 17;
    // Set model to "HOMECORE Camera" so the Home app doesn't show "Bridge".
    bridge.service_record.model = "HOMECORE Camera".into();
    info!(
        c_number,
        "mDNS configuration number set, category 17 (IP Camera), model HOMECORE Camera"
    );

    let sink = Arc::new(hapcam::HapCamSink::new(
        bridge.clone(),
        sessions,
        &services,
        &cameras,
    ));
    // Snapshot source for `POST /resource`: the Home app fills a camera tile
    // with a still before any video arrives, and shows "No Response" when the
    // request 404s. Prefer the live restream (a frame within ~1 s) over the
    // newest recorded segment (up to `segment_secs` stale).
    let live_base = restream.enabled.then(|| format!("rtsp://127.0.0.1:{}", restream.port));
    let snapshot = Arc::new(hapcam::RecorderSnapshotSource::for_accessory(
        &cameras,
        live_base.as_deref(),
        restream.token.as_deref(),
        recordings_root,
        ffmpeg_bin.to_owned(),
    ));

    let config = HapServerConfig {
        bind_addr: std::net::SocketAddr::from(([0, 0, 0, 0], port)),
        write_sink: Some(sink),
        snapshot_source: Some(snapshot),
        ..Default::default()
    };
    let handle = start_server(config, bridge, Arc::new(store), advertiser)
        .await
        .map_err(|e| anyhow!("HAP server on port {port}: {e}"))?;
    info!(instance, addr = %handle.local_addr(), "HAP server listening");
    Ok(handle)
}

/// `mode: single` — ONE accessory, one 0x110 service per camera (capped).
async fn run_single(
    cfg: HomekitConfig,
    hub: TapHub,
    cameras: Vec<CameraConfig>,
    env: &MediaEnv,
    mut shutdown: ShutdownRx,
) -> Result<()> {
    let mut cameras = cameras;
    if cameras.len() > hapcam::MAX_CAMERAS_PER_ACCESSORY {
        warn!(
            requested = cameras.len(),
            cap = hapcam::MAX_CAMERAS_PER_ACCESSORY,
            "homekit single mode: more cameras than services per accessory — truncating"
        );
        cameras.truncate(hapcam::MAX_CAMERAS_PER_ACCESSORY);
    }
    // Each camera gets its 0x110 service plus the 0x112 Microphone service
    // (required Mute characteristic) for listen-in audio.
    let mut services = Vec::new();
    for cam in &cameras {
        services.push(hapcam::camera_service(cam));
        services.push(hapcam::microphone_service());
    }
    services.push(hapcam::protocol_information_service());
    let sessions = hapcam::new_shared_sessions();
    let handle = bring_up(
        AccessorySpec {
            instance: "hearthcam".into(),
            port: cfg.port,
            pairings_path: env.data_dir.join("homekit").join("pairings.json"),
            entity: "hearthcam.camera".into(),
            services,
            cameras: cameras.clone(),
        },
        &cfg,
        sessions.clone(),
        env,
    )
    .await?;

    let pump = tokio::spawn(run_pump(
        hub,
        sessions,
        cameras,
        env.transcode.clone(),
        env.ffmpeg_bin.clone(),
        shutdown.resubscribe(),
    ));
    let _ = shutdown.recv().await;
    pump.abort();
    handle
        .shutdown()
        .await
        .map_err(|e| anyhow!("HAP shutdown: {e}"))?;
    info!("homekit single-mode server stopped");
    Ok(())
}

/// `mode: per-camera` — one accessory per camera; ports `cfg.port + index`;
/// pairing store `pairings-<slug>.json`; instance `hearthcam-<slug>`.
async fn run_per_camera(
    cfg: HomekitConfig,
    hub: TapHub,
    cameras: Vec<CameraConfig>,
    env: &MediaEnv,
    mut shutdown: ShutdownRx,
) -> Result<()> {
    let sessions = hapcam::new_shared_sessions();
    let mut handles = Vec::new();
    let mut exposed = Vec::new();
    for (i, cam) in cameras.iter().enumerate() {
        let slug = hapcam::camera_slug(&cam.name);
        let instance = format!("hearthcam-{slug}");
        let port = cfg
            .port
            .checked_add(i as u16)
            .ok_or_else(|| anyhow!("homekit port overflow at camera {i}"))?;
        // 0x110 camera service + 0x112 Microphone service (required Mute)
        // + 0xA2 ProtocolInformation (HAP version, added by HAP-NodeJS).
        let services = vec![
            hapcam::camera_service(cam),
            hapcam::microphone_service(),
            hapcam::protocol_information_service(),
        ];
        let handle = bring_up(
            AccessorySpec {
                instance,
                port,
                pairings_path: env
                    .data_dir
                    .join("homekit")
                    .join(format!("pairings-{slug}.json")),
                entity: format!("hearthcam.{slug}"),
                services,
                cameras: vec![cam.clone()],
            },
            &cfg,
            sessions.clone(),
            env,
        )
        .await?;
        exposed.push(cam.name.clone());
        handles.push(handle);
    }
    info!(cameras = %exposed.join(", "), "homekit per-camera mode: all accessories up");

    let pump = tokio::spawn(run_pump(
        hub,
        sessions,
        cameras,
        env.transcode.clone(),
        env.ffmpeg_bin.clone(),
        shutdown.resubscribe(),
    ));
    let _ = shutdown.recv().await;
    pump.abort();
    for handle in handles {
        let _ = handle.shutdown().await;
    }
    info!("homekit per-camera servers stopped");
    Ok(())
}

/// The media pump: hub frames → access units → SRTP RTP → controllers.
///
/// Video AU grouping is by equal `pts_ms` (same convention as
/// `src/restream.rs`): a PTS change flushes the accumulated NALs as one AU.
/// H.265 sources route every NAL through a per-camera ffmpeg transcoder; its
/// H.264 output AUs arrive on a shared tagged channel and are packetized
/// with a free-running timestamp (no source PTS survives the pipe).
async fn run_pump(
    hub: TapHub,
    sessions: hapcam::SharedSessions,
    cameras: Vec<CameraConfig>,
    transcode: TranscodeConfig,
    ffmpeg_bin: String,
    mut shutdown: ShutdownRx,
) {
    let mut rx = hub.subscribe();

    // Build the set of camera names we actually expose.
    let exposed: HashSet<String> = cameras.iter().map(|c| c.name.clone()).collect();

    // H.265 cameras get their own transcoder (one ffmpeg process each).
    let h265_cameras: Vec<String> = cameras
        .iter()
        .filter(|c| c.streams.iter().any(|s| s.h265))
        .map(|c| c.name.clone())
        .collect();
    let needs_tc = !h265_cameras.is_empty();

    // Per-camera transcoders: camera name → Transcoder.
    let mut transcoders: HashMap<String, hapcam::Transcoder> = HashMap::new();
    // Shared channel: all transcoders tag their output with the camera name.
    let (aux_tx, mut aux_rx) = tokio::sync::mpsc::channel::<(String, Vec<Vec<u8>>)>(64);

    if needs_tc {
        for cam_name in &h265_cameras {
            match hapcam::Transcoder::spawn(
                &ffmpeg_bin,
                &transcode.engine,
                cam_name,
                aux_tx.clone(),
            ) {
                Ok(t) => {
                    info!(camera = %cam_name, encoder = %t.encoder, "H.265 transcoder spawned");
                    transcoders.insert(cam_name.clone(), t);
                }
                Err(e) => {
                    warn!(camera = %cam_name, error = %format!("{e:#}"), "transcoder spawn failed");
                }
            }
        }
    }
    // Drop the pump's copy so aux_rx closes when all transcoders exit.
    drop(aux_tx);

    // Per-camera AU accumulator (direct / non-transcoded path).
    #[derive(Default)]
    struct AuAccum {
        nals: Vec<Vec<u8>>,
        pts: Option<u64>,
    }
    let mut accumulators: HashMap<String, AuAccum> = HashMap::new();
    let mut free_ts: u32 = 0;
    let mut reap = tokio::time::interval(Duration::from_secs(30));

    loop {
        tokio::select! {
            _ = shutdown.recv() => break,
            _ = reap.tick() => {
                for id in hapcam::reap_idle_sessions(&sessions) {
                    info!(session = %id, "reaped idle HomeKit RTP session (no traffic for {}s)", hapcam::SESSION_TIMEOUT.as_secs());
                }
                transcoders.retain(|name, t| {
                    if !t.alive() {
                        warn!(camera = %name, "ffmpeg transcoder exited — H.265 video stopped");
                        false
                    } else {
                        true
                    }
                });
            }
            frame = rx.recv() => {
                match frame {
                    Ok((key, TapFrame::Video { nal, pts_ms, .. })) => {
                        let cam = &key.camera;
                        if !exposed.contains(cam) {
                            continue;
                        }
                        if transcoders.contains_key(cam.as_str()) {
                            if let Some(t) = transcoders.get_mut(cam.as_str()) {
                                t.feed(&nal).await;
                            }
                        } else {
                            let acc = accumulators.entry(cam.clone()).or_default();
                            if acc.pts != Some(pts_ms) {
                                if let Some(pts) = acc.pts.take() {
                                    let nals = std::mem::take(&mut acc.nals);
                                    let _ = hapcam::send_video_au(&sessions, cam, &nals, pts);
                                }
                                acc.pts = Some(pts_ms);
                                acc.nals.push(nal);
                            } else {
                                acc.nals.push(nal);
                                if acc.nals.len() >= MAX_AU_NALS {
                                    if let Some(pts) = acc.pts.take() {
                                        let nals = std::mem::take(&mut acc.nals);
                                        let _ = hapcam::send_video_au(&sessions, cam, &nals, pts);
                                    }
                                }
                            }
                        }
                    }
                    Ok((key, TapFrame::Audio { aac, pts_ms })) => {
                        let cam = &key.camera;
                        if !exposed.contains(cam) {
                            continue;
                        }
                        let _ = hapcam::send_audio_au(&sessions, cam, &aac, pts_ms);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        info!("tap hub closed — homekit pump stopping");
                        break;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        warn!(skipped = n, "tap hub lagged — dropping frames");
                    }
                }
            }
            aux = aux_rx.recv() => {
                match aux {
                    Some((cam_name, au)) => {
                        free_ts = hapcam::next_free_ts(free_ts, hapcam::VIDEO_CLOCK, TRANSCODE_FPS);
                        let _ = hapcam::send_video_au_ts(&sessions, &cam_name, &au, free_ts);
                    }
                    None => {
                        warn!("transcoder output channel closed — H.265 video stopped");
                    }
                }
            }
        }
    }

    // Final flush so a controller mid-stream gets the last AU.
    for (cam, acc) in &mut accumulators {
        if !acc.nals.is_empty() {
            if let Some(pts) = acc.pts {
                let _ = hapcam::send_video_au(&sessions, cam, &acc.nals, pts);
            }
        }
    }
}
