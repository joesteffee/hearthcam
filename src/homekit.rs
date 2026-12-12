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
    encode_streaming_status,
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
use tracing::{debug, info, warn};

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
        "bridge" => run_bridge(cfg, hub, cameras, &env, shutdown).await,
        other => bail!(
            "homekit.mode must be \"single\", \"bridge\" or \"per-camera\", got {other:?}"
        ),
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

/// HAP services of one bridged camera accessory: CameraRTPStreamManagement
/// (0x110) + Microphone (0x112). ProtocolInformation (0xA2) belongs to the
/// publishing accessory only — HAP-NodeJS puts it on the bridge root (aid 1) and
/// never on bridged accessories.
fn camera_accessory_services(cam: &CameraConfig) -> Vec<HapService> {
    vec![
        hapcam::camera_service(cam),
        hapcam::microphone_service(),
        hapcam::motion_sensor_service(&cam.name),
        hapcam::data_stream_transport_service(),
        hapcam::camera_event_recording_service(),
        hapcam::camera_operating_mode_service(),
    ]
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

/// HAP topology of one server.
///
/// * `Standalone` — ONE accessory (aid 1) carrying every service. Several
///   `0x110` camera services under one aid are not usable: iOS renders only the
///   first one.
/// * `Bridge` — one bridge root (aid 1) plus ONE accessory per camera
///   (aid 2..n+1), which is what Scrypted and Homebridge publish. A single
///   pairing code covers all cameras and each appears as its own tile.
pub(crate) enum Topology {
    Standalone {
        entity: String,
        services: Vec<HapService>,
    },
    Bridge,
}

/// Everything that identifies one accessory: its mDNS instance, port, pairing
/// store, topology, and the cameras it exposes.
pub(crate) struct AccessorySpec {
    instance: String,
    port: u16,
    pairings_path: PathBuf,
    topology: Topology,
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
        topology,
        cameras,
    } = spec;
    let instance = instance.as_str();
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
    // entity id → camera name, for bridge mode: every camera is its own
    // accessory, so a controller write's entity id names the camera directly.
    let mut camera_by_entity: HashMap<String, String> = HashMap::new();
    // Services of the single accessory the sink maps by service index; empty
    // in bridge mode where the entity map is authoritative.
    let mut sink_services: Vec<HapService> = Vec::new();
    match topology {
        Topology::Standalone { entity, services } => {
            // Standalone IP-camera accessory — the accessory itself is aid 1
            // (AccessoryInformation + camera services in one aid), not a
            // bridge with child accessories.
            bridge.set_standalone(true);
            let eid =
                EntityId::parse(entity.clone()).map_err(|e| anyhow!("entity id {entity}: {e}"))?;
            let display = cameras.first().map(|c| c.name.as_str()).unwrap_or(&entity);
            bridge
                .add_camera_accessory_named(&eid, display, services.clone())
                .map_err(|e| anyhow!("register camera accessory: {e}"))?;
            sink_services = services;
        }
        Topology::Bridge => {
            // One bridge + one accessory per camera, so iOS sees N cameras from
            // a single pairing code (Scrypted / Homebridge layout).
            for cam in &cameras {
                let slug = hapcam::camera_slug(&cam.name);
                let entity = format!("hearthcam.{slug}");
                let eid = EntityId::parse(entity.clone())
                    .map_err(|e| anyhow!("entity id {entity}: {e}"))?;
                bridge
                    .add_camera_accessory_named(&eid, &cam.name, camera_accessory_services(cam))
                    .map_err(|e| anyhow!("register camera accessory {entity}: {e}"))?;
                camera_by_entity.insert(entity, cam.name.clone());
            }
        }
    }

    // Set c# from the exposed service set so a paired controller re-reads
    // /accessories when cameras are added or removed (hearthwise fix f294637).
    let c_number = bridge.configuration_number();
    bridge.service_record.configuration_number = c_number;
    // Category 17 = IP Camera on a standalone camera accessory; a bridge root
    // must advertise category 2 (Bridge) — HAP-NodeJS publishes bridges with
    // `Categories.BRIDGE` and iOS distinguishes the two.
    let (category, model) = match bridge.standalone() {
        true => (17u16, "HOMECORE Camera"),
        false => (2u16, "HOMECORE HAP Bridge"),
    };
    bridge.service_record.category = category;
    bridge.service_record.model = model.into();
    info!(
        c_number,
        category, model, "mDNS configuration number, category and model set"
    );

    // The sink resolves the camera from the write's entity id in bridge mode
    // and from the service index in standalone mode; both maps are derived from
    // the services actually registered above.
    let sink = Arc::new(
        hapcam::HapCamSink::new(bridge.clone(), sessions, &sink_services, &cameras)
            .with_entity_map(camera_by_entity),
    );

    // Snapshot source for `POST /resource`: the Home app fills a camera tile
    // with a still before any video arrives, and shows "No Response" when the
    // request 404s. Prefer the live restream (a frame within ~1 s) over the
    // newest recorded segment (up to `segment_secs` stale).
    let live_base = restream.enabled.then(|| format!("rtsp://127.0.0.1:{}", restream.port));
    // Accessory ids for snapshot lookup follow the same numbering the server
    // emits: standalone → aid 1; bridge → aid 2 + (index in entity-id order).
    let snapshot_cameras = if bridge.standalone() {
        cameras.clone()
    } else {
        let mut ordered = cameras.clone();
        ordered.sort_by_key(|cam| format!("hearthcam.{}", hapcam::camera_slug(&cam.name)));
        ordered
    };
    let first_aid = if bridge.standalone() { 1 } else { 2 };
    let snapshot = Arc::new(hapcam::RecorderSnapshotSource::for_accessory_from(
        &snapshot_cameras,
        first_aid,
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
    // Also add the HKSV-required services: 0x129, 0x204, 0x21A.
    let mut services = Vec::new();
    for cam in &cameras {
        services.push(hapcam::camera_service(cam));
        services.push(hapcam::microphone_service());
    }
    services.push(hapcam::protocol_information_service());
    services.push(hapcam::data_stream_transport_service());
    services.push(hapcam::camera_event_recording_service());
    services.push(hapcam::camera_operating_mode_service());
    let sessions = hapcam::new_shared_sessions();
    let handle = bring_up(
        AccessorySpec {
            instance: "hearthcam-single".into(),
            port: cfg.port,
            pairings_path: env.data_dir.join("homekit").join("pairings-single.json"),
            topology: Topology::Standalone {
                entity: "hearthcam.camera".into(),
                services,
            },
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

/// `mode: bridge` — ONE HAP server on `cfg.port` publishing a bridge root with
/// one bridged accessory per camera, so a single pairing code exposes every
/// camera as its own tile (Scrypted / Homebridge layout).
///
/// This is the topology to prefer: iOS renders only the first `0x110` service
/// of an accessory, so all cameras under one aid show up as one camera, while
/// separate bridged accessories share the bridge's pairing and each render as
/// an independent IP camera.
async fn run_bridge(
    cfg: HomekitConfig,
    hub: TapHub,
    cameras: Vec<CameraConfig>,
    env: &MediaEnv,
    mut shutdown: ShutdownRx,
) -> Result<()> {
    let sessions = hapcam::new_shared_sessions();
    let exposed: Vec<String> = cameras.iter().map(|cam| cam.name.clone()).collect();
    let handle = bring_up(
        AccessorySpec {
            instance: "hearthcam".into(),
            port: cfg.port,
            pairings_path: env.data_dir.join("homekit").join("pairings.json"),
            topology: Topology::Bridge,
            cameras: cameras.clone(),
        },
        &cfg,
        sessions.clone(),
        env,
    )
    .await?;
    info!(
        cameras = %exposed.join(", "),
        "homekit bridge mode: one pairing code, one accessory per camera"
    );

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
    info!("homekit bridge-mode server stopped");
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
        // + 0xA2 ProtocolInformation (HAP version, added by HAP-NodeJS)
        // + 0x129 Data Stream Transport Management (required for HKSV)
        // + 0x204 Camera Event Recording Management (required for HKSV)
        // + 0x21A Camera Operating Mode (required for HKSV).
        let services = vec![
            hapcam::camera_service(cam),
            hapcam::microphone_service(),
            hapcam::protocol_information_service(),
            hapcam::data_stream_transport_service(),
            hapcam::camera_event_recording_service(),
            hapcam::camera_operating_mode_service(),
        ];
        let handle = bring_up(
            AccessorySpec {
                instance,
                port,
                pairings_path: env
                    .data_dir
                    .join("homekit")
                    .join(format!("pairings-{slug}.json")),
                topology: Topology::Standalone {
                    entity: format!("hearthcam.{slug}"),
                    services,
                },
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

    // Build the set of camera names we actually expose, and the ONE tier each
    // is streamed from. Cameras can publish several tiers (a Reolink exposes
    // `main` + `sub`), and both taps are tagged with the same camera name, so
    // without this filter the pump would interleave two independent streams
    // into one HAP session (and feed the HEVC transcoder H.264 `sub` frames).
    // Prefer a tier that is already H.264: HomeKit only accepts H.264, and a
    // Reolink publishes an HEVC `main` next to an H.264 `sub`. Streaming the
    // sub costs no CPU at all, while transcoding main costs a full encode of a
    // 4608x1728 stream per camera. Only a camera with NO H.264 tier anywhere is
    // transcoded.
    let exposed: HashSet<String> = cameras.iter().map(|c| c.name.clone()).collect();
    let mut tier_by_camera: HashMap<String, String> = HashMap::new();
    let mut tier_is_h265: HashMap<String, bool> = HashMap::new();
    for cam in &cameras {
        let chosen = cam
            .streams
            .iter()
            .find(|s| s.tier == "main" && !s.h265)
            .or_else(|| cam.streams.iter().find(|s| !s.h265))
            .or_else(|| cam.streams.iter().find(|s| s.tier == "main"))
            .or_else(|| cam.streams.first());
        if let Some(stream) = chosen {
            tier_by_camera.insert(cam.name.clone(), stream.tier.clone());
            tier_is_h265.insert(cam.name.clone(), stream.h265);
        }
    }

    // Cameras whose chosen tier is HEVC get their own transcoder.
    let h265_cameras: Vec<String> = cameras
        .iter()
        .filter(|c| tier_is_h265.get(&c.name).copied().unwrap_or(false))
        .map(|c| c.name.clone())
        .collect();
    let needs_tc = !h265_cameras.is_empty();
    // With no transcoders the aux channel has no senders, so `recv()` returns
    // None immediately and forever: guarding the branch keeps that from
    // spinning the pump (and spamming a warning) on every loop iteration.
    let mut aux_closed = !needs_tc;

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
    // Frames actually received per (camera, tier) since the last reap tick.
    // Without this, a camera whose tap publishes nothing looks identical to a
    // working one with no viewers.
    let mut seen: HashMap<(String, String), u64> = HashMap::new();

    loop {
        tokio::select! {
            _ = shutdown.recv() => break,
            _ = reap.tick() => {
                for id in hapcam::reap_idle_sessions(&sessions) {
                    info!(session = %id, "reaped idle HomeKit RTP session (no traffic for {}s)", hapcam::SESSION_TIMEOUT.as_secs());
                }
                if !seen.is_empty() {
                    let summary: Vec<String> = seen
                        .iter()
                        .map(|((cam, tier), n)| format!("{cam}/{tier}={n}"))
                        .collect();
                    debug!(frames = %summary.join(" "), "tap frames in last 30s");
                    seen.clear();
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
                        if tier_by_camera.get(cam).is_some_and(|t| *t != key.tier) {
                            continue;
                        }
                        *seen.entry((cam.clone(), key.tier.clone())).or_default() += 1;
                        // Cache parameter sets so a session that starts
                        // mid-GOP can be primed immediately. Only for the
                        // stream-copy path: an H.265 tap's NAL header is
                        // (type << 1), so HEVC types alias onto the H.264
                        // SPS/PPS numbers and would be injected verbatim into
                        // an H.264 session. Transcoded cameras are primed from
                        // the encoder's own output instead (see the aux arm).
                        if !transcoders.contains_key(cam.as_str())
                            && (crate::rtp::is_sps(&nal) || crate::rtp::is_pps(&nal))
                        {
                            let mut st = sessions.lock().expect("sessions mutex");
                            let entry = st
                                .params_cache
                                .entry(cam.clone())
                                .or_insert_with(|| (Vec::new(), Vec::new()));
                            if crate::rtp::is_sps(&nal) {
                                entry.0 = nal.clone();
                            } else {
                                entry.1 = nal.clone();
                            }
                        }
                        // Both paths group NALs into access units: a HEVC
                        // frame can span many slice NALs, so the transcoder
                        // must receive whole frames or its decoder loses the
                        // reference state ("First slice in a frame missing").
                        let acc = accumulators.entry(cam.clone()).or_default();
                        if acc.pts != Some(pts_ms) {
                            if let Some(pts) = acc.pts.take() {
                                let nals = std::mem::take(&mut acc.nals);
                                if let Some(t) = transcoders.get_mut(cam.as_str()) {
                                    t.feed(&nals);
                                } else {
                                    let _ = hapcam::send_video_au(&sessions, cam, &nals, pts);
                                }
                            }
                            acc.pts = Some(pts_ms);
                            acc.nals.push(nal);
                        } else {
                            acc.nals.push(nal);
                            if acc.nals.len() >= MAX_AU_NALS {
                                if let Some(pts) = acc.pts.take() {
                                    let nals = std::mem::take(&mut acc.nals);
                                    if let Some(t) = transcoders.get_mut(cam.as_str()) {
                                        t.feed(&nals);
                                    } else {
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
                        if tier_by_camera.get(cam).is_some_and(|t| *t != key.tier) {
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
            aux = aux_rx.recv(), if !aux_closed => {
                match aux {
                    Some((cam_name, au)) => {
                        // x264 emits SPS/PPS ahead of every IDR; cache them so a
                        // new session can be primed from real H.264 parameter sets.
                        {
                            let mut st = sessions.lock().expect("sessions mutex");
                            for nal in &au {
                                if crate::rtp::is_sps(nal) || crate::rtp::is_pps(nal) {
                                    let entry = st
                                        .params_cache
                                        .entry(cam_name.clone())
                                        .or_insert_with(|| (Vec::new(), Vec::new()));
                                    if crate::rtp::is_sps(nal) {
                                        entry.0 = nal.clone();
                                    } else {
                                        entry.1 = nal.clone();
                                    }
                                }
                            }
                        }
                        free_ts = hapcam::next_free_ts(free_ts, hapcam::VIDEO_CLOCK, TRANSCODE_FPS);
                        let _ = hapcam::send_video_au_ts(&sessions, &cam_name, &au, free_ts);
                    }
                    None => {
                        aux_closed = true;
                        if needs_tc {
                            warn!("transcoder output channel closed — H.265 video stopped");
                        }
                    }
                }
            }
        }
    }

    // Final flush so a controller mid-stream gets the last AU.
    for (cam, acc) in &mut accumulators {
        if !acc.nals.is_empty() {
            if let Some(pts) = acc.pts {
                if let Some(t) = transcoders.get_mut(cam.as_str()) {
                    t.feed(&acc.nals);
                } else {
                    let _ = hapcam::send_video_au(&sessions, cam, &acc.nals, pts);
                }
            }
        }
    }
}
