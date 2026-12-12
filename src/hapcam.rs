//! hearthcam: HomeKit camera RTP plumbing (host side of the Phase-1 spike).
//!
//! Sits on top of the vendored `homecore-hap` fork (camera service 0x110,
//! TLV8 characteristics, [`SrtpSession`] with AES_CM_128_HMAC_SHA1_80) and
//! turns [`crate::tap::TapFrame`]s from the tap hub into SRTP-protected RTP
//! that HomeKit controllers can consume.
//!
//! Per-stream session flow (session UUID ties it all together):
//! 1. Controller writes SetupEndpoints (0x118) with its address + SRTP keys.
//!    [`HapCamSink`] parses the TLV, binds a UDP socket, generates SSRCs,
//!    stashes an [`RtpSession`], and publishes the response TLV as the 0x118
//!    characteristic value (the controller answers by READing 0x118).
//! 2. Controller writes SelectedRTPStreamConfiguration (0x117) with
//!    `Command=start` plus negotiated payload types / MTU; we flip
//!    StreamingStatus (0x120) to in-use.
//! 3. The pump (see `homekit::run_pump`) pushes video/audio frames through
//!    every streaming session as SRTP.
//! 4. `Command=end` drops the session; `suspend`/`resume` toggle streaming.
//!
//! Audio framing is RFC 3640 MPEG4-GENERIC/AAC-hbr (sizeLength=13,
//! indexLength=3, indexDeltaLength=3 — the parameters homebridge-camera-ffmpeg
//! negotiates): a 16-bit AU-headers-length (in bits), one 2-byte AU header
//! (13-bit size + 3-bit index), then the raw AAC access unit. Audio RTP clock
//! is the codec sample rate (16 kHz for our AAC-LC mono tap frames), video is
//! 90 kHz (RFC 6184). See `docs/spike-runbook.md` §1 for citations.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use homecore::entity::EntityId;
use homecore_hap::bridge::HapService;
use homecore_hap::camera::{
    self, AudioCodecConfiguration, SelectedRtpStream, SetupEndpointsRequest,
    CRYPTO_AES_CM_128_HMAC_SHA1_80, SESSION_COMMAND_END, SESSION_COMMAND_RECONFIGURE,
    SESSION_COMMAND_RESUME, SESSION_COMMAND_START, SESSION_COMMAND_SUSPEND,
    STREAMING_STATUS_AVAILABLE, STREAMING_STATUS_IN_USE, STREAMING_STATUS_UNAVAILABLE,
    VIDEO_CODEC_H264,
};
use homecore_hap::{
    CharacteristicWrite, CharacteristicWriteSink, HapAccessoryType, HapBridge, HapCharacteristic,
    HapCharacteristicValue, HapError, SrtpSession, SrtpSuite,
};
use rand::Rng as _;
use tracing::{debug, info, warn};

use crate::config::CameraConfig;
use crate::rtp;

/// H.264 RTP clock (RFC 6184 / HAP video).
pub const VIDEO_CLOCK: u32 = 90_000;
/// Audio RTP clock = codec sample rate; tap emits AAC-LC 16 kHz mono.
pub const AUDIO_CLOCK: u32 = 16_000;
/// Default payload types, matching `crate::rtp` (the controller's 0x117
/// write normally negotiates different ones; homebridge logs show 99/110).
pub const DEFAULT_VIDEO_PT: u8 = rtp::PT_VIDEO;
pub const DEFAULT_AUDIO_PT: u8 = rtp::PT_AUDIO;
/// Packetization ceiling for FU-A splitting; the controller may lower it via
/// RTPParams.MaxMTU in its 0x117 write.
pub const DEFAULT_MAX_MTU: usize = rtp::DEFAULT_MTU;
/// Home app practical cap on camera services per accessory (spike question
/// OQ-4; the fork bridge already enforces this bound).
pub const MAX_CAMERAS_PER_ACCESSORY: usize = 8;
/// Sessions with no traffic for this long are considered dead (the controller
/// stopped without sending `Command=end`); homebridge uses a similar liveness
/// rule keyed on RTCP, which we do not send (OQ-3).
pub const SESSION_TIMEOUT: Duration = Duration::from_secs(120);
/// Safety valve: never accumulate more NALs than this in one video AU.
pub const MAX_AU_NALS: usize = 64;

// ---------------------------------------------------------------------------
// Pure helpers (unit-tested in tests/homekit.rs — no sockets, no fork state)
// ---------------------------------------------------------------------------

/// Apply `homekit.only`: when set, keep only the camera with that exact name.
pub fn select_cameras(cameras: &[CameraConfig], only: Option<&str>) -> Vec<CameraConfig> {
    match only {
        Some(name) => cameras.iter().filter(|c| c.name == name).cloned().collect(),
        None => cameras.to_vec(),
    }
}

/// Filesystem/EntityId-safe slug for a camera name (per-camera mode uses this
/// for instance names and pairing-store file names).
pub fn camera_slug(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Encoded 0x114 SupportedVideoStreamConfiguration: one H.264 entry, high
/// profile, levels 3.1/3.2/4.0, 1920x1080@30 attribute (the tap's `-c:v copy`
/// streams vary; attributes are advisory — the controller negotiates from
/// what we can actually send).
pub fn encode_supported_video() -> Vec<u8> {
    let cfg = camera::VideoCodecConfiguration {
        codec_type: VIDEO_CODEC_H264,
        profile_ids: vec![0, 1, 2],
        levels: vec![0, 1, 2],
        attributes: vec![(1920, 1080, 30)],
        rtp_params: vec![],
    };
    camera::encode_supported_video(std::slice::from_ref(&cfg))
}

/// Encoded 0x115 SupportedAudioStreamConfiguration: AAC-ELD (codec type 2)
/// 16 kHz mono, 30 ms RTP time. NOTE OQ-2: HAP has no AAC-LC codec entry; we
/// advertise AAC-ELD and pass the tap's AAC-LC AUs through unchanged — the
/// spike validates whether the Home app accepts it (fallback: video-only).
pub fn encode_supported_audio() -> Vec<u8> {
    let cfg = AudioCodecConfiguration {
        codec_type: camera::AUDIO_CODEC_AAC_ELD,
        channels: 1,
        sample_rate: 1, // 16 kHz
        rtp_time_ms: 30,
        rtp_params: vec![],
    };
    camera::encode_supported_audio(std::slice::from_ref(&cfg), 0)
}

/// Encoded 0x116 SupportedRTPConfiguration: AES_CM_128_HMAC_SHA1_80 only.
pub fn encode_supported_rtp() -> Vec<u8> {
    camera::encode_supported_rtp(&[CRYPTO_AES_CM_128_HMAC_SHA1_80])
}

/// Encoded 0x120 StreamingStatus (single byte).
pub fn encode_streaming_status(status: u8) -> Vec<u8> {
    camera::encode_streaming_status(status)
}

/// One HAP camera service (0x110) for one camera: the six stream-management
/// characteristics with their initial values. `service_index` on the bridge
/// side maps writes back to the owning session.
pub fn camera_service(_camera: &CameraConfig) -> HapService {
    HapService {
        kind: HapAccessoryType::Camera,
        characteristics: vec![
            (
                HapCharacteristic::SupportedVideoStreamConfiguration,
                HapCharacteristicValue::Raw(encode_supported_video()),
            ),
            (
                HapCharacteristic::SupportedAudioStreamConfiguration,
                HapCharacteristicValue::Raw(encode_supported_audio()),
            ),
            (
                HapCharacteristic::SupportedRTPConfiguration,
                HapCharacteristicValue::Raw(encode_supported_rtp()),
            ),
            (
                HapCharacteristic::SelectedRTPStreamConfiguration,
                // Empty at rest. go2rtc — the only camera bridge iOS is
                // proven to pair with — leaves 0x117 empty until the
                // controller writes a selected stream. The write handler
                // parses the incoming value, never this at-rest seed.
                HapCharacteristicValue::Raw(vec![]),
            ),
            (
                HapCharacteristic::SetupEndpoints,
                // Empty at rest, same rationale as 0x117 (go2rtc parity).
                HapCharacteristicValue::Raw(vec![]),
            ),
            (
                HapCharacteristic::StreamingStatus,
                HapCharacteristicValue::Raw(encode_streaming_status(STREAMING_STATUS_AVAILABLE)),
            ),
            // Optional per HAP but set `true` by every reference implementation
            // (HAP-NodeJS `constructService`); HAP-NodeJS refuses stream setup
            // while it is false, so advertise it rather than omit it.
            (
                HapCharacteristic::Active,
                // HAP-NodeJS `Characteristic.Active` is uint8 0/1, not bool.
                HapCharacteristicValue::UInt8(1),
            ),
        ],
    }
}

// NOTE: HAP carries no per-service name for 0x110 services; the `camera`
// parameter of `camera_service` exists so callers can log/label and so a
// future per-service naming scheme has an obvious hook.

/// HAP Microphone service (0x112) for one camera accessory: the required
/// `Mute` characteristic. Listen-in audio (no two-way audio in Phase 1).
/// HAP Protocol Information service (0xA2) with the HAP protocol `Version`
/// (0x37) = "1.1.0".
///
/// HAP-NodeJS adds this to every primary accessory inside `publish()`
/// (`service.setCharacteristic(Characteristic.Version,
/// CiaoAdvertiser.protocolVersionService)`), and iOS reads it to decide which
/// HAP features the accessory supports. Omitting it makes an otherwise valid
/// camera accessory look incomplete to the Home app.
pub fn protocol_information_service() -> HapService {
    HapService {
        kind: HapAccessoryType::ProtocolInformation,
        characteristics: vec![(
            HapCharacteristic::Version,
            HapCharacteristicValue::Text("1.1.0".to_owned()),
        )],
    }
}

/// hearthcam: Data Stream Transport Management service (0x129).
/// Required for HomeKit Secure Video recordings.
pub fn data_stream_transport_service() -> HapService {
    HapService {
        kind: HapAccessoryType::DataStreamTransportManagement,
        characteristics: vec![
            (
                HapCharacteristic::SupportedDataStreamTransportConfiguration,
                // Empty TLV8 at rest — the controller writes the supported config.
                HapCharacteristicValue::Raw(vec![]),
            ),
            (
                HapCharacteristic::SetupDataStreamTransport,
                // Empty TLV8 at rest — the controller writes the setup request.
                HapCharacteristicValue::Raw(vec![]),
            ),
            (
                HapCharacteristic::Version,
                HapCharacteristicValue::Text("1.0".to_owned()),
            ),
        ],
    }
}

/// hearthcam: Camera Event Recording Management service (0x204).
/// Required for HomeKit Secure Video recordings.
pub fn camera_event_recording_service() -> HapService {
    HapService {
        kind: HapAccessoryType::CameraEventRecordingManagement,
        characteristics: vec![
            (
                HapCharacteristic::Active,
                HapCharacteristicValue::UInt8(0),
            ),
            (
                HapCharacteristic::SupportedCameraRecordingConfiguration,
                // Empty TLV8 at rest.
                HapCharacteristicValue::Raw(vec![]),
            ),
            (
                HapCharacteristic::SupportedVideoRecordingConfiguration,
                // Empty TLV8 at rest.
                HapCharacteristicValue::Raw(vec![]),
            ),
            (
                HapCharacteristic::SupportedAudioRecordingConfiguration,
                // Empty TLV8 at rest.
                HapCharacteristicValue::Raw(vec![]),
            ),
            (
                HapCharacteristic::SelectedCameraRecordingConfiguration,
                // Empty TLV8 at rest.
                HapCharacteristicValue::Raw(vec![]),
            ),
            (
                HapCharacteristic::RecordingAudioActive,
                HapCharacteristicValue::UInt8(0),
            ),
        ],
    }
}

/// hearthcam: Camera Operating Mode service (0x21A).
/// Required for HomeKit Secure Video recordings.
pub fn camera_operating_mode_service() -> HapService {
    HapService {
        kind: HapAccessoryType::CameraOperatingMode,
        characteristics: vec![
            (
                HapCharacteristic::EventSnapshotsActive,
                HapCharacteristicValue::UInt8(1),
            ),
            (
                HapCharacteristic::HomekitCameraActive,
                HapCharacteristicValue::UInt8(1),
            ),
            (
                HapCharacteristic::PeriodicSnapshotsActive,
                HapCharacteristicValue::UInt8(1),
            ),
            (
                HapCharacteristic::CameraOperatingModeIndicator,
                HapCharacteristicValue::UInt8(1),
            ),
        ],
    }
}

pub fn microphone_service() -> HapService {
    HapService {
        kind: HapAccessoryType::Microphone,
        // HAP-NodeJS `CameraController.constructServices` always adds both
        // Mute and Volume to the Microphone service.
        characteristics: vec![
            (HapCharacteristic::Mute, HapCharacteristicValue::Bool(false)),
            (HapCharacteristic::Volume, HapCharacteristicValue::UInt8(100)),
        ],
    }
}


/// hearthcam: MotionSensor service (0x85) for camera accessories.
/// Required by HKSV for motion detection events.
pub fn motion_sensor_service(name: &str) -> HapService {
    HapService {
        kind: HapAccessoryType::MotionSensor,
        characteristics: vec![
            (
                HapCharacteristic::MotionDetected,
                HapCharacteristicValue::Bool(false),
            ),
            (
                HapCharacteristic::Name,
                HapCharacteristicValue::Text(name.to_owned()),
            ),
            (
                HapCharacteristic::MotionEnabled,
                HapCharacteristicValue::Bool(true),
            ),
        ],
    }
}


/// RFC 3640 MPEG4-GENERIC/AAC-hbr framing of one AAC access unit:
/// 16-bit AU-headers-length in bits (0x0010 = one 2-byte AU header), then the
/// AU header (13-bit size + 3-bit index 0), then the raw AU bytes. Max AU
/// size 8191 bytes (13-bit field); larger frames must be split by the caller
/// (tap AUs are ~200 bytes at 16 kHz, so this never triggers in practice).
pub fn aac_au_to_rtp_payload(au: &[u8]) -> Vec<u8> {
    let size = au.len();
    debug_assert!(size <= 0x1FFF, "AAC AU too large for 13-bit size field");
    let mut out = Vec::with_capacity(4 + au.len());
    out.extend_from_slice(&[0x00, 0x10]); // AU-headers-length = 16 bits
    out.push((size >> 5) as u8); // top 8 bits of the 13-bit size
    out.push(((size & 0x1F) as u8) << 3); // low 5 bits of size + index(0)
    out.extend_from_slice(au);
    out
}

/// Convert AVCC (length-prefixed NALs, as stored by many recorders) to
/// Annex-B (4-byte start codes). Pure; used by tests and as a safety net if a
/// tap ever delivers AVCC-framed video.
pub fn avcc_to_annexb(avcc: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(avcc.len() + avcc.len() / 4);
    let mut i = 0;
    while i + 4 <= avcc.len() {
        let len = u32::from_be_bytes([avcc[i], avcc[i + 1], avcc[i + 2], avcc[i + 3]]) as usize;
        i += 4;
        if i + len > avcc.len() {
            break; // truncated final NAL — drop it
        }
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(&avcc[i..i + len]);
        i += len;
    }
    out
}

/// Split a COMPLETE Annex-B stream into NAL units (start codes stripped).
/// Unlike the transcoder's streaming splitter, the bytes after the last start
/// code are a full NAL here — no more data is coming.
pub fn annexb_split(stream: &[u8]) -> Vec<Vec<u8>> {
    let (mut nals, tail) = split_annexb_with_tail(stream);
    // Only promote the trailing bytes to a NAL when the stream actually
    // contains a start code — otherwise there is nothing to split.
    if !tail.is_empty() && find_start_code(stream, 0).is_some() {
        nals.push(tail);
    }
    nals
}

fn find_start_code(buf: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while i + 3 <= buf.len() {
        if buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 1 {
            // 4-byte start code when preceded by a zero
            if i > 0 && buf[i - 1] == 0 {
                return Some((i - 1, 4));
            }
            return Some((i, 3));
        }
        i += 1;
    }
    None
}

/// Timestamp helper: RTP timestamp for a millisecond clock value at `clock`
/// Hz, relative to `base_ms`, wrapped to 32 bits.
pub fn rtp_ts(pts_ms: u64, base_ms: u64, clock: u32) -> u32 {
    let ticks = pts_ms.saturating_sub(base_ms).saturating_mul(clock as u64) / 1000;
    (ticks & 0xFFFF_FFFF) as u32
}

/// Free-running timestamp helper for transcoded video (no source PTS):
/// advances `ts` by `clock / fps` per access unit.
pub fn next_free_ts(ts: u32, clock: u32, fps: u8) -> u32 {
    ts.wrapping_add(clock / u32::from(fps.max(1)))
}

// ---------------------------------------------------------------------------
// Per-session RTP state
// ---------------------------------------------------------------------------

/// One controller stream (tied to a SetupEndpoints session UUID).
pub struct RtpSession {
    /// Controller-provided session UUID (0x118 tag 1).
    pub id: String,
    /// Which camera service (by name) this session belongs to.
    pub camera: String,
    pub video_addr: SocketAddr,
    pub audio_addr: Option<SocketAddr>,
    /// SSRCs we advertise in the 0x118 response (our sender SSRCs).
    pub video_ssrc: u32,
    pub audio_ssrc: u32,
    pub video_srtp: SrtpSession,
    pub audio_srtp: Option<SrtpSession>,
    pub video_seq: u16,
    pub audio_seq: u16,
    /// Negotiated via 0x117 RTPParams (falls back to rtp.rs defaults).
    pub video_pt: u8,
    pub audio_pt: u8,
    pub max_mtu: usize,
    pub streaming: bool,
    /// First frame PTS per stream — RTP timestamps are relative to these.
    pub video_base: Option<u64>,
    pub audio_base: Option<u64>,
    pub last_send: Instant,
    pub socket: UdpSocket,
    /// Set when the session starts/resumes so the next video AU is prefixed
    /// with the camera's cached SPS/PPS (a decoder cannot start without them).
    pub need_params: bool,
    /// Set when the session starts/resumes: skip everything until the first
    /// IDR. A decoder that begins on a P-frame cannot produce a picture, and
    /// the Home app shows a black tile until the GOP happens to restart.
    pub need_keyframe: bool,
}

impl RtpSession {
    fn new(
        id: String,
        camera: String,
        video_addr: SocketAddr,
        audio_addr: Option<SocketAddr>,
        key: &[u8; 16],
        salt: &[u8; 14],
        suite: u8,
    ) -> Result<Self> {
        let suite = SrtpSuite::from_byte(suite)
            .ok_or_else(|| anyhow!("unsupported SRTP suite byte {suite}"))?;
        if suite != SrtpSuite::AesCm128HmacSha180 {
            bail!("only AES_CM_128_HMAC_SHA1_80 is implemented (suite byte 0)");
        }
        let mut rng = rand::thread_rng();
        let video_srtp = SrtpSession::new(suite, *key, salt);
        let audio_srtp = audio_addr.map(|_| SrtpSession::new(suite, *key, salt));
        Ok(Self {
            id,
            camera,
            video_addr,
            audio_addr,
            video_ssrc: rng.gen_range(1..=u32::MAX),
            audio_ssrc: rng.gen_range(1..=u32::MAX),
            video_srtp,
            audio_srtp,
            video_seq: rng.gen(),
            audio_seq: rng.gen(),
            video_pt: DEFAULT_VIDEO_PT,
            audio_pt: DEFAULT_AUDIO_PT,
            max_mtu: DEFAULT_MAX_MTU,
            streaming: false,
            video_base: None,
            audio_base: None,
            last_send: Instant::now(),
            socket: UdpSocket::bind("0.0.0.0:0").context("bind RTP send socket")?,
            need_params: true,
            need_keyframe: true,
        })
    }
}

/// Local IP of the interface used to reach `peer`, discovered without sending
/// a packet (UDP `connect` only installs a route).
fn route_local_ip(peer: SocketAddr) -> Option<String> {
    let probe = UdpSocket::bind("0.0.0.0:0").ok()?;
    probe.connect(peer).ok()?;
    let addr = probe.local_addr().ok()?;
    let ip = addr.ip();
    (!ip.is_unspecified()).then(|| ip.to_string())
}

/// All live camera sessions, keyed by session UUID. Shared between the HAP
/// write sink (insert/remove) and the pump (send). Locks are held only for
/// short synchronous spans — no await while locked.
#[derive(Default)]
pub struct SessionState {
    pub sessions: HashMap<String, RtpSession>,
    /// Latest SPS/PPS NAL pair seen per camera name.
    ///
    /// Cameras emit SPS/PPS only with some IDRs (a Reolink re-sends them every
    /// ~10 keyframes), but a decoder that joins mid-GOP needs them before the
    /// first frame it receives. The pump stores them here and every session
    /// replays them exactly once when it starts or resumes streaming.
    pub params_cache: HashMap<String, (Vec<u8>, Vec<u8>)>,
}

pub type SharedSessions = Arc<Mutex<SessionState>>;

pub fn new_shared_sessions() -> SharedSessions {
    Arc::new(Mutex::new(SessionState::default()))
}

/// Map each HAP service index to the camera name of the camera service at that
/// index (empty string for non-camera services).
///
/// Needed because the service list interleaves the HAP `Microphone` (0x112)
/// service between camera services; indexing `cameras` directly by
/// `service_index` would route camera 2's SetupEndpoints write to camera 3.
pub fn service_camera_map(services: &[HapService], cameras: &[CameraConfig]) -> Vec<String> {
    let mut map = Vec::with_capacity(services.len());
    let mut next = 0usize;
    for service in services {
        if service.kind == HapAccessoryType::Camera {
            map.push(
                cameras
                    .get(next)
                    .map(|c| c.name.clone())
                    .unwrap_or_default(),
            );
            next += 1;
        } else {
            map.push(String::new());
        }
    }
    map
}

// ---------------------------------------------------------------------------
// HAP write sink (SetupEndpoints 0x118 / SelectedRTPStreamConfiguration 0x117)
// ---------------------------------------------------------------------------

/// Receives controller writes for camera characteristics: performs the
/// 0x118/0x117 session dance and keeps the bridge's cached TLV values so the
/// controller's subsequent GETs return them.
pub struct HapCamSink {
    pub bridge: HapBridge,
    pub sessions: SharedSessions,
    /// `entity_id` → camera name. Bridge mode gives every camera its own
    /// accessory (and therefore its own entity id), so this is the natural
    /// lookup there; single-accessory mode shares one entity id and has to
    /// fall back to the service-index map below.
    pub camera_by_entity: HashMap<String, String>,
    /// Camera for each camera-service index, in the order the services were
    /// registered. Service lists interleave other services (the HAP
    /// `Microphone` 0x112 sits between camera services in multi-camera mode),
    /// so this is NOT a plain `Vec<CameraConfig>` indexed by `service_index`:
    /// it maps "the Nth Camera-kind service" to its camera. Empty string means
    /// the index had no camera (defensive).
    pub camera_by_service: Vec<String>,
}

impl HapCamSink {
    /// Build the sink, deriving the service-index → camera map from the very
    /// same `services` list handed to `add_camera_accessory`, so the mapping
    /// cannot drift from the emitted service order.
    pub fn new(
        bridge: HapBridge,
        sessions: SharedSessions,
        services: &[HapService],
        cameras: &[CameraConfig],
    ) -> Self {
        Self {
            bridge,
            sessions,
            camera_by_entity: HashMap::new(),
            camera_by_service: service_camera_map(services, cameras),
        }
    }

    /// Bridge mode: every camera is its own accessory, so the write's entity id
    /// identifies the camera directly. Entity ids follow
    /// `hearthcam.<slug>`; the map is built from the same list registered with
    /// the bridge.
    pub fn with_entity_map(mut self, camera_by_entity: HashMap<String, String>) -> Self {
        self.camera_by_entity = camera_by_entity;
        self
    }

    /// Camera a controller write belongs to: entity map first (bridge mode),
    /// then the per-accessory service-index map (single-accessory mode).
    fn camera_for(&self, w: &CharacteristicWrite) -> String {
        if let Some(camera) = self.camera_by_entity.get(&w.entity_id) {
            return camera.clone();
        }
        self.camera_by_service
            .get(w.service_index)
            .cloned()
            .unwrap_or_default()
    }

    fn decode_write(value: &serde_json::Value) -> Result<Vec<u8>, HapError> {
        let s = value.as_str().ok_or_else(|| {
            HapError::Protocol("camera write: value is not a base64 string".into())
        })?;
        B64.decode(s)
            .map_err(|e| HapError::Protocol(format!("camera write: bad base64: {e}")))
    }

    fn handle_setup_endpoints(&self, w: &CharacteristicWrite) -> Result<(), HapError> {
        let blob = Self::decode_write(&w.value)?;
        let req = SetupEndpointsRequest::parse(&blob)?;
        if req.address.crypto_suite != CRYPTO_AES_CM_128_HMAC_SHA1_80 {
            warn!(
                session = %req.session_id,
                suite = req.address.crypto_suite,
                "SetupEndpoints: non-AES_CM_128_HMAC_SHA1_80 suite; rejecting"
            );
            return Err(HapError::Protocol(format!(
                "unsupported SRTP suite {}",
                req.address.crypto_suite
            )));
        }
        let ctrl_ip =
            req.address.ip.parse::<IpAddr>().map_err(|e| {
                HapError::Protocol(format!("SetupEndpoints: bad controller IP: {e}"))
            })?;
        let video_addr = SocketAddr::new(ctrl_ip, req.address.video_rtp_port);
        let audio_addr = if req.address.audio_rtp_port > 0 {
            Some(SocketAddr::new(ctrl_ip, req.address.audio_rtp_port))
        } else {
            None
        };

        // RtpSession binds its own send socket (0.0.0.0:0); the 0x118
        // response carries the resulting local IP:port so the controller can
        // reach us (NAT/container-bridge case).
        let camera = self.camera_for(w);
        if camera.is_empty() {
            // A SetupEndpoints write that arrives on a non-camera service
            // index cannot be routed to a stream; answer with a live session
            // that simply never matches a camera (frames are filtered away).
            debug!(
                service_index = w.service_index,
                "SetupEndpoints on a non-camera service index"
            );
        }
        let session = RtpSession::new(
            req.session_id.clone(),
            camera,
            video_addr,
            audio_addr,
            &req.address.master_key,
            &req.address.master_salt,
            req.address.crypto_suite,
        )
        .map_err(|e| HapError::Protocol(format!("RtpSession::new: {e}")))?;
        let local_port = session.socket.local_addr().map(|a| a.port()).unwrap_or(0);
        // The send socket is bound to 0.0.0.0:0, so its own `local_addr()` is
        // 0.0.0.0 — an address the controller cannot send SRTP to, which leaves
        // the tile on "loading" forever. Resolve the address of the interface
        // that actually routes to this controller by UDP-connecting a throwaway
        // socket to it (no packets are sent; `connect` only sets the route).
        let local_ip = route_local_ip(video_addr).unwrap_or_else(|| "0.0.0.0".into());

        let resp = camera::encode_setup_endpoints_response(
            &req.session_id,
            0, // status: success
            &local_ip,
            local_port,
            req.address.audio_rtp_port,
            session.video_ssrc,
            session.audio_ssrc,
            req.address.crypto_suite,
            &req.address.master_key,
            &req.address.master_salt,
        );

        info!(
            session = %req.session_id,
            controller = %video_addr,
            video_ssrc = session.video_ssrc,
            audio_ssrc = session.audio_ssrc,
            audio = audio_addr.is_some(),
            "HomeKit SetupEndpoints accepted"
        );

        // Replace any stale session with the same UUID (controller retry).
        self.sessions
            .lock()
            .expect("sessions mutex")
            .sessions
            .insert(req.session_id.clone(), session);

        let entity = EntityId::parse(w.entity_id.clone())
            .map_err(|e| HapError::EntityNotFound(format!("{}: {e}", w.entity_id)))?;
        self.bridge.set_camera_characteristic(
            &entity,
            w.service_index,
            HapCharacteristic::SetupEndpoints,
            HapCharacteristicValue::Raw(resp),
        )
    }

    fn handle_selected_rtp(&self, w: &CharacteristicWrite) -> Result<(), HapError> {
        let blob = Self::decode_write(&w.value)?;
        let sel = SelectedRtpStream::parse(&blob)?;
        let session_id = sel.control.session_id.clone();
        let command = sel.control.command;

        let streaming = {
            let mut st = self.sessions.lock().expect("sessions mutex");
            if command == SESSION_COMMAND_END {
                st.sessions.remove(&session_id);
                debug!(session = %session_id, "stream ended");
                false
            } else {
                match st.sessions.get_mut(&session_id) {
                    None => {
                        warn!(session = %session_id, command, "0x117 write for unknown session");
                        return Ok(());
                    }
                    Some(sess) => {
                        match command {
                            SESSION_COMMAND_START => {
                                if let Some(v) = &sel.video {
                                    if let Some(p) = v.rtp_params.first() {
                                        sess.video_pt = p.payload_type;
                                        if p.max_mtu > 0 {
                                            sess.max_mtu = p.max_mtu as usize;
                                        }
                                    }
                                }
                                if let Some(a) = &sel.audio {
                                    if let Some(p) = a.rtp_params.first() {
                                        sess.audio_pt = p.payload_type;
                                    }
                                }
                                sess.streaming = true;
                                sess.need_params = true;
                                sess.need_keyframe = true;
                                sess.last_send = Instant::now();
                                debug!(session = %session_id, pt = sess.video_pt, apt = sess.audio_pt, mtu = sess.max_mtu, "streaming started");
                            }
                            SESSION_COMMAND_SUSPEND => {
                                sess.streaming = false;
                                debug!(session = %session_id, "stream suspended");
                            }
                            SESSION_COMMAND_RESUME => {
                                sess.streaming = true;
                                sess.need_params = true;
                                sess.need_keyframe = true;
                                sess.last_send = Instant::now();
                                debug!(session = %session_id, "stream resumed");
                            }
                            SESSION_COMMAND_RECONFIGURE => {
                                if let Some(v) = &sel.video {
                                    if let Some(p) = v.rtp_params.first() {
                                        sess.video_pt = p.payload_type;
                                        if p.max_mtu > 0 {
                                            sess.max_mtu = p.max_mtu as usize;
                                        }
                                    }
                                }
                                if let Some(a) = &sel.audio {
                                    if let Some(p) = a.rtp_params.first() {
                                        sess.audio_pt = p.payload_type;
                                    }
                                }
                                debug!(session = %session_id, "stream reconfigured");
                            }
                            other => {
                                warn!(session = %session_id, command = other, "unknown session command");
                            }
                        }
                        sess.streaming
                    }
                }
            }
        };

        // Mirror the new state into StreamingStatus (0x120). For END the
        // session is gone; report available again.
        let entity = EntityId::parse(w.entity_id.clone())
            .map_err(|e| HapError::EntityNotFound(format!("{}: {e}", w.entity_id)))?;
        let status = if command == SESSION_COMMAND_END {
            STREAMING_STATUS_AVAILABLE
        } else if streaming {
            STREAMING_STATUS_IN_USE
        } else {
            STREAMING_STATUS_AVAILABLE
        };
        let _ = STREAMING_STATUS_UNAVAILABLE; // reserved for a future "camera busy" state
        self.bridge.set_camera_characteristic(
            &entity,
            w.service_index,
            HapCharacteristic::StreamingStatus,
            HapCharacteristicValue::Raw(encode_streaming_status(status)),
        )
    }
}

/// hearthcam: `POST /resource` snapshot source. iOS asks for a still before
/// any video arrives (it fills the Home app tile), so without it the tile stays
/// blank until a stream starts. Snapshots are cut with ffmpeg from the live
/// restream when it is running, else from the newest recorded segment.
///
/// Snapshot generation shells out to ffmpeg and is invoked from a blocking
/// thread by the HAP server (`spawn_blocking`), so the synchronous signature
/// here is intentional.
pub struct RecorderSnapshotSource {
    /// camera name → RTSP URL of the live restream for that camera, when the
    /// restream is enabled. Falls back to recorded segments when absent.
    pub live_urls: HashMap<String, String>,
    /// `aid` (accessory id) → camera name, matching the accessory layout.
    pub camera_by_aid: HashMap<u64, String>,
    pub recordings_root: std::path::PathBuf,
    pub ffmpeg_bin: String,
}

impl RecorderSnapshotSource {
    /// Build the source for one server holding `cameras`; `first_aid` is the
    /// accessory id of the first camera in `cameras` (standalone accessory =
    /// 1, bridged accessories = 2 because aid 1 is the bridge root).
    /// `live_base` is the restream base URL (`rtsp://host:port`) when the
    /// restream is enabled.
    pub fn for_accessory_from(
        cameras: &[CameraConfig],
        first_aid: u64,
        live_base: Option<&str>,
        token: Option<&str>,
        recordings_root: std::path::PathBuf,
        ffmpeg_bin: String,
    ) -> Self {
        let mut live_urls = HashMap::new();
        let mut camera_by_aid = HashMap::new();
        for (index, camera) in cameras.iter().enumerate() {
            camera_by_aid.insert(index as u64 + first_aid, camera.name.clone());
            if let Some(base) = live_base {
                let tier = camera
                    .streams
                    .first()
                    .map(|stream| stream.tier.as_str())
                    .unwrap_or("main");
                let suffix = match token {
                    Some(token) => format!("/{}/{tier}?token={token}", camera.name),
                    None => format!("/{}/{tier}", camera.name),
                };
                live_urls.insert(camera.name.clone(), format!("{base}{suffix}"));
            }
        }
        Self {
            live_urls,
            camera_by_aid,
            recordings_root,
            ffmpeg_bin,
        }
    }

    fn live_url(&self, camera: &str) -> Option<&str> {
        self.live_urls.get(camera).map(String::as_str)
    }

    /// Newest *finished* segment for a camera/tier (`.part` files are still
    /// being written and would truncate).
    fn newest_segment(&self, camera: &str, tier: &str) -> Option<std::path::PathBuf> {
        let dir = newest_day_dir(&self.recordings_root, camera, tier)?;
        let mut best: Option<(u64, std::path::PathBuf)> = None;
        for entry in std::fs::read_dir(dir).ok()? {
            let entry = entry.ok()?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with("seg_") || !name.ends_with(".mp4") {
                continue;
            }
            let index = name
                .trim_start_matches("seg_")
                .trim_end_matches(".mp4")
                .parse::<u64>()
                .ok()?;
            if best.as_ref().is_none_or(|(current, _)| index >= *current) {
                best = Some((index, entry.path()));
            }
        }
        best.map(|(_, path)| path)
    }

    fn grab(&self, input: &str, seek_tail: bool, width: u16, height: u16) -> Result<Vec<u8>> {
        let mut command = std::process::Command::new(&self.ffmpeg_bin);
        command.args(["-hide_banner", "-loglevel", "error"]);
        if seek_tail {
            // Recorded segments are complete files: seek to the tail so ffmpeg
            // does not decode the whole segment for one frame.
            command.args(["-sseof", "-1"]);
        }
        command
            .args(["-i", input])
            .args(["-frames:v", "1"])
            .args([
                "-vf",
                &format!("scale={width}:{height}:force_original_aspect_ratio=decrease"),
            ])
            .args(["-f", "mjpeg", "-"]);
        let output = command
            .output()
            .with_context(|| format!("ffmpeg snapshot from {input}"))?;
        if !output.status.success() || output.stdout.is_empty() {
            bail!(
                "ffmpeg snapshot failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(output.stdout)
    }
}

/// Newest `YYYY/MM/DD` directory under `<root>/<camera>/<tier>/`, or `None`.
fn newest_day_dir(root: &std::path::Path, camera: &str, tier: &str) -> Option<std::path::PathBuf> {
    let mut best: Option<std::path::PathBuf> = None;
    let base = root.join(camera).join(tier);
    for year in std::fs::read_dir(&base).ok()? {
        let year = year.ok()?;
        for month in std::fs::read_dir(year.path()).ok()? {
            let month = month.ok()?;
            for day in std::fs::read_dir(month.path()).ok()? {
                let day = day.ok()?;
                if day.path().is_dir() {
                    best = Some(day.path());
                }
            }
        }
    }
    best
}

impl homecore_hap::ResourceSnapshotSource for RecorderSnapshotSource {
    fn snapshot(&self, aid: Option<u64>, width: u16, height: u16) -> Result<Vec<u8>, HapError> {
        // In per-camera mode each accessory is its own server with exactly one
        // camera, so an absent `aid` resolves to that one. In single mode the
        // aid identifies which camera the tile belongs to.
        let camera = match aid.and_then(|aid| self.camera_by_aid.get(&aid)) {
            Some(camera) => camera.clone(),
            None => self
                .camera_by_aid
                .values()
                .next()
                .cloned()
                .ok_or_else(|| HapError::Protocol("snapshot: no camera mapped".into()))?,
        };
        // Newest recorded segment FIRST. `-sseof -1` on a completed fMP4 file
        // decodes its last frame in ~0.5 s; grabbing the same frame from the
        // live restream takes ~12 s because ffmpeg must probe the RTSP stream
        // and wait for the next keyframe + SPS/PPS (measured live 2026-12-10).
        // The Home app's `POST /resource` times out well before 12 s, which is
        // what left the camera tile stuck on "loading". A segment is at most
        // `segment_secs` stale (10 s by default) — acceptable for a tile still.
        if let Some(segment) = self
            .newest_segment(&camera, "main")
            .or_else(|| self.newest_segment(&camera, "sub"))
        {
            let segment = segment.to_string_lossy().into_owned();
            match self.grab(&segment, true, width, height) {
                Ok(jpeg) => return Ok(jpeg),
                Err(error) => {
                    debug!(camera, %error, "snapshot: segment grab failed, trying live")
                }
            }
        }
        // Fall back to the live restream (slower, but fresher) when no
        // finished segment exists yet — e.g. the very first seconds after boot.
        if let Some(url) = self.live_url(&camera) {
            if let Ok(jpeg) = self.grab(url, false, width, height) {
                return Ok(jpeg);
            }
            debug!(camera, "snapshot: live grab failed too");
        }
        Err(HapError::Protocol(format!(
            "snapshot: no usable segment or live stream for {camera}"
        )))
    }
}

impl CharacteristicWriteSink for HapCamSink {
    fn write(&self, w: &CharacteristicWrite) -> Result<(), HapError> {
        match w.characteristic {
            HapCharacteristic::SetupEndpoints => self.handle_setup_endpoints(w),
            HapCharacteristic::SelectedRTPStreamConfiguration => self.handle_selected_rtp(w),
            // hearthcam: Mute (0x11A) and Volume (0x119) on the Microphone
            // service are accepted but no-ops in Phase 1 (listen-in audio
            // only, no two-way audio).
            HapCharacteristic::Mute | HapCharacteristic::Volume => {
                debug!(entity = %w.entity_id, value = %w.value, "microphone write accepted (no-op in Phase 1)");
                Ok(())
            }
            // hearthcam: camera `Active` (0xB0) — the Home app may toggle it;
            // streaming state is driven by 0x117 commands, so accept and log.
            HapCharacteristic::Active => {
                debug!(entity = %w.entity_id, value = %w.value, "Active write accepted");
                Ok(())
            }
            other => Err(HapError::Protocol(format!(
                "camera sink: characteristic {other:?} is not writable here"
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// Pump: TapFrame -> RTP -> SRTP -> controller
// ---------------------------------------------------------------------------

/// True when any exposed camera declares an H.265 stream (needs transcoding
/// to H.264 before HomeKit can consume it).
pub fn needs_transcode(cameras: &[CameraConfig]) -> bool {
    cameras.iter().any(|c| c.streams.iter().any(|s| s.h265))
}

/// Send one video access unit (list of bare NALs) to every streaming session
/// for the given camera. Returns the number of RTP packets written (diagnostics).
/// RTP timestamps are relative to each session's first frame PTS.
pub fn send_video_au(
    sessions: &SharedSessions,
    camera: &str,
    au: &[Vec<u8>],
    pts_ms: u64,
) -> anyhow::Result<usize> {
    send_video_au_ts_impl(sessions, camera, au, VideoTs::Pts(pts_ms))
}

/// Like [`send_video_au`] but with an explicit RTP timestamp — used by the
/// transcode path, where the source PTS is not available (free-running
/// 30 fps clock; see `next_free_ts`).
pub fn send_video_au_ts(
    sessions: &SharedSessions,
    camera: &str,
    au: &[Vec<u8>],
    ts: u32,
) -> anyhow::Result<usize> {
    send_video_au_ts_impl(sessions, camera, au, VideoTs::Explicit(ts))
}

enum VideoTs {
    Pts(u64),
    Explicit(u32),
}

fn send_video_au_ts_impl(
    sessions: &SharedSessions,
    camera: &str,
    au: &[Vec<u8>],
    ts_mode: VideoTs,
) -> anyhow::Result<usize> {
    if au.is_empty() {
        return Ok(0);
    }
    let mut st = sessions.lock().expect("sessions mutex");
    // Cloned before the mutable session iteration; the cache is tiny (two NALs).
    let params: HashMap<String, (Vec<u8>, Vec<u8>)> = st.params_cache.clone();
    let mut sent = 0;
    for sess in st.sessions.values_mut() {
        if sess.camera != camera {
            continue;
        }
        if !sess.streaming {
            continue;
        }
        // Never start a session mid-GOP: the decoder needs an IDR to produce a
        // picture, and sending P-frames ahead of it only burns bandwidth.
        if sess.need_keyframe {
            if !au.iter().any(|n| rtp::is_idr(n)) {
                let types: Vec<u8> = au.iter().map(|n| rtp::nal_unit_type(n)).collect();
                debug!(session = %sess.id, camera, ?types, "waiting for a keyframe, dropping AU");
                continue;
            }
            sess.need_keyframe = false;
            sess.need_params = true;
        }
        let ts = match ts_mode {
            VideoTs::Pts(pts_ms) => {
                let base = *sess.video_base.get_or_insert(pts_ms);
                rtp_ts(pts_ms, base, VIDEO_CLOCK)
            }
            VideoTs::Explicit(ts) => ts,
        };
        // Prefix the camera's cached SPS/PPS exactly once per session start:
        // without them the decoder cannot build a picture until the camera
        // happens to re-emit parameter sets (which can take a minute).
        let with_params: Vec<Vec<u8>>;
        let au = if sess.need_params {
            match params.get(&sess.camera) {
                Some((sps, pps)) if !sps.is_empty() && !pps.is_empty() => {
                    // Only consume the flag once the sets were actually sent: a
                    // session can start before the camera (or encoder) has
                    // produced any, and it would then never be primed.
                    sess.need_params = false;
                    let mut v = Vec::with_capacity(au.len() + 2);
                    v.push(sps.clone());
                    v.push(pps.clone());
                    v.extend(au.iter().cloned());
                    with_params = v;
                    with_params.as_slice()
                }
                _ => au,
            }
        } else {
            au
        };
        let payloads = rtp::h264_au_to_rtp_payloads(au, sess.max_mtu);
        let last = payloads.len().saturating_sub(1);
        for (i, payload) in payloads.into_iter().enumerate() {
            let mut pkt = Vec::with_capacity(12 + payload.len() + 10);
            pkt.extend_from_slice(&rtp::rtp_header(
                sess.video_pt,
                i == last,
                ts,
                sess.video_ssrc,
                sess.video_seq,
            ));
            pkt.extend_from_slice(&payload);
            sess.video_srtp.encrypt_rtp(&mut pkt);
            if let Err(e) = sess.socket.send_to(&pkt, sess.video_addr) {
                warn!(session = %sess.id, error = %e, "RTP video send failed");
                continue;
            }
            sess.video_seq = sess.video_seq.wrapping_add(1);
            sent += 1;
        }
        sess.last_send = Instant::now();
    }
    Ok(sent)
}

/// Send one AAC access unit (RFC 3640 framing) to every streaming session
/// for the given camera that has an audio endpoint.
pub fn send_audio_au(
    sessions: &SharedSessions,
    camera: &str,
    au: &[u8],
    pts_ms: u64,
) -> anyhow::Result<usize> {
    let payload = aac_au_to_rtp_payload(au);
    let mut st = sessions.lock().expect("sessions mutex");
    let mut sent = 0;
    for sess in st.sessions.values_mut() {
        if sess.camera != camera {
            continue;
        }
        let (Some(addr), Some(srtp)) = (sess.audio_addr, sess.audio_srtp.as_mut()) else {
            continue;
        };
        if !sess.streaming {
            continue;
        }
        let base = *sess.audio_base.get_or_insert(pts_ms);
        let ts = rtp_ts(pts_ms, base, AUDIO_CLOCK);
        let mut pkt = Vec::with_capacity(12 + payload.len() + 10);
        pkt.extend_from_slice(&rtp::rtp_header(
            sess.audio_pt,
            true, // one AU per packet
            ts,
            sess.audio_ssrc,
            sess.audio_seq,
        ));
        pkt.extend_from_slice(&payload);
        srtp.encrypt_rtp(&mut pkt);
        if let Err(e) = sess.socket.send_to(&pkt, addr) {
            warn!(session = %sess.id, error = %e, "RTP audio send failed");
            continue;
        }
        sess.audio_seq = sess.audio_seq.wrapping_add(1);
        sent += 1;
    }
    Ok(sent)
}

/// Drop sessions idle for longer than [`SESSION_TIMEOUT`] (controller died
/// without Command=end). Returns the removed session IDs.
pub fn reap_idle_sessions(sessions: &SharedSessions) -> Vec<String> {
    let mut st = sessions.lock().expect("sessions mutex");
    let mut dead = Vec::new();
    for (id, sess) in st.sessions.iter() {
        if sess.last_send.elapsed() > SESSION_TIMEOUT {
            dead.push(id.clone());
        }
    }
    for id in &dead {
        st.sessions.remove(id);
    }
    dead
}

// ---------------------------------------------------------------------------
// H.265 transcode pipe (ffmpeg subprocess)
// ---------------------------------------------------------------------------

/// Pick the ffmpeg H.264 encoder for `transcode.engine`:
/// `"nvenc"` -> h264_nvenc, `"cpu"` -> libx264, `"auto"` -> try to encode a
/// few synthetic frames with h264_nvenc, else libx264. GPU is never a hard
/// dependency (auto falls back silently).
pub fn select_encoder(engine: &str, ffmpeg_bin: &str) -> String {
    match engine {
        "cpu" => "libx264".to_string(),
        // "nvenc": the operator asked for it explicitly - honour it and let a
        // real failure surface in the logs rather than silently downgrading.
        "nvenc" => "h264_nvenc".to_string(),
        // "auto" (and anything unknown): an AVAILABILITY probe is not enough.
        // The image's ffmpeg may list h264_nvenc while the host driver is too
        // old to load it, which is exactly the failure seen on Tower
        // (driver 595.84 / NVENC API 13.0 vs ffmpeg requiring 13.1+):
        // "Driver does not support the required nvenc API version".
        // Probe by ENCODING a few synthetic frames instead.
        _ => {
            if encoder_works("h264_nvenc", ffmpeg_bin) {
                info!("transcode: h264_nvenc usable - using NVENC");
                "h264_nvenc".to_string()
            } else {
                info!("transcode: h264_nvenc unusable (driver/API mismatch?) - using libx264");
                "libx264".to_string()
            }
        }
    }
}

/// True when `encoder` can actually open an encode session with `ffmpeg_bin`.
///
/// Listing the encoder is not proof: NVENC needs a host driver new enough for
/// the ffmpeg build's NVENC API version, so a present encoder can still fail
/// at session open. Encoding a handful of synthetic frames to `-f null`
/// exercises the real path and costs ~200 ms, once per transcoder spawn.
fn encoder_works(encoder: &str, ffmpeg_bin: &str) -> bool {
    std::process::Command::new(ffmpeg_bin)
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=black:size=128x128:rate=5",
            "-frames:v",
            "4",
            "-c:v",
            encoder,
            "-f",
            "null",
            "-",
        ])
        .output()
        .map(|o| o.status.success() && o.stderr.is_empty())
        .unwrap_or(false)
}

/// ffmpeg args for the transcode subprocess: raw HEVC Annex-B in, H.264 out.
/// `zerolatency` tuning keeps glass-to-glass low for libx264; NVENC gets its
/// low-latency preset. Audio is never transcoded (AAC AU passthrough).
///
/// The camera's HEVC is typically 4-5 MP (driveway is 4608x1728) while the
/// HomeKit tile negotiates 1920x1080; scaling here keeps the RTP stream inside
/// the advertised configuration instead of sending 4608x1728 to a decoder that
/// was told to expect 1080p. The GOP is fixed at ~1 s so a controller that
/// joins mid-stream gets an IDR quickly — libx264's default keyint of 250
/// frames leaves a joining client without a decodable picture for ~8 s.
pub fn transcode_args(encoder: &str) -> Vec<String> {
    const GOP: &str = "30";
    const SCALE: &str = "scale=1920:1080:force_original_aspect_ratio=decrease";
    let mut args = vec![
        "-hide_banner".to_string(),
        "-loglevel".to_string(),
        "error".to_string(),
        "-f".to_string(),
        "hevc".to_string(),
        "-i".to_string(),
        "pipe:0".to_string(),
    ];
    match encoder {
        "h264_nvenc" => args.extend([
            "-vf".to_string(),
            SCALE.to_string(),
            "-c:v".to_string(),
            "h264_nvenc".to_string(),
            "-preset".to_string(),
            "p1".to_string(),
            "-tune".to_string(),
            "ll".to_string(),
            "-g".to_string(),
            GOP.to_string(),
            "-no-scenecut".to_string(),
            "1".to_string(),
        ]),
        _ => args.extend([
            "-vf".to_string(),
            SCALE.to_string(),
            "-c:v".to_string(),
            "libx264".to_string(),
            "-preset".to_string(),
            "veryfast".to_string(),
            "-tune".to_string(),
            "zerolatency".to_string(),
            "-g".to_string(),
            GOP.to_string(),
            "-sc_threshold".to_string(),
            "0".to_string(),
        ]),
    }
    args.extend(["-f".to_string(), "h264".to_string(), "pipe:1".to_string()]);
    args
}

/// Feed side of the transcode pipe: writes raw HEVC NALs (Annex-B) to
/// ffmpeg's stdin; a reader task drains ffmpeg's stdout, splits H.264
/// Annex-B into NALs, groups them into access units with the
/// paramset/VCL heuristic, and forwards complete AUs on an mpsc channel.
pub struct Transcoder {
    /// NALs queued for the writer task that owns ffmpeg's stdin.
    ///
    /// ffmpeg buffers its input while probing, so a direct `write_all` to its
    /// stdin blocks as soon as the pipe fills (64 KiB). Awaiting that inside
    /// the pump's `select!` froze the pump for EVERY camera — including the
    /// H.264 ones that need no transcode. The writer runs on its own task and
    /// the pump only does a non-blocking `try_send`, dropping frames when the
    /// encoder falls behind rather than stalling delivery.
    nal_tx: tokio::sync::mpsc::Sender<Vec<Vec<u8>>>,
    child: tokio::process::Child,
    /// Encoder actually in use ("h264_nvenc" or "libx264").
    pub encoder: String,
}

impl Transcoder {
    /// Spawn ffmpeg with `transcode_args(select_encoder(engine))`. Completed
    /// H.264 access units (Vec of bare NALs) are sent on `aux_tx`, tagged
    /// with `camera` so the pump can route them to the right sessions.
    pub fn spawn(
        ffmpeg_bin: &str,
        engine: &str,
        camera: &str,
        aux_tx: tokio::sync::mpsc::Sender<(String, Vec<Vec<u8>>)>,
    ) -> Result<Self> {
        let encoder = select_encoder(engine, ffmpeg_bin);
        let args = transcode_args(&encoder);
        let cam = camera.to_string();
        let tx = aux_tx;
        let mut cmd = tokio::process::Command::new(ffmpeg_bin);
        cmd.args(&args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().context("spawn ffmpeg transcoder")?;
        let mut stdin = child.stdin.take();
        let stdout = child.stdout.take().context("ffmpeg stdout")?;
        let stderr = child.stderr.take();
        info!(encoder = %encoder, "transcoder spawned (HEVC in -> H.264 out)");

        // Writer task: owns ffmpeg's stdin so a blocking pipe write can never
        // stall the pump.
        let (nal_tx, mut nal_rx) = tokio::sync::mpsc::channel::<Vec<Vec<u8>>>(8);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt as _;
            let Some(stdin) = stdin.as_mut() else {
                return;
            };
            while let Some(au) = nal_rx.recv().await {
                // Write whole access units. A HEVC frame can span many NALs
                // (slice segments); queueing NALs individually let the
                // non-blocking feeder drop one mid-frame, and ffmpeg then
                // reported "First slice in a frame missing" / "Could not find
                // ref with POC" and never recovered its reference state.
                let mut data = Vec::with_capacity(au.iter().map(|n| n.len() + 4).sum());
                for nal in &au {
                    data.extend_from_slice(&[0, 0, 0, 1]);
                    data.extend_from_slice(nal);
                }
                if stdin.write_all(&data).await.is_err() {
                    debug!("transcoder stdin closed — dropping queued frames");
                    return;
                }
            }
            let _ = stdin.flush().await;
        });

        // Reader task: stdout -> Annex-B split -> AU grouping -> tx.
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, BufReader};
            let mut reader = BufReader::new(stdout);
            let mut chunk = [0u8; 64 * 1024];
            let mut au: Vec<Vec<u8>> = Vec::new();
            let mut au_has_vcl = false;
            let mut leftover: Vec<u8> = Vec::new();
            loop {
                let n = match reader.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                // Prepend leftover (partial start code / NAL from last read).
                let mut data = std::mem::take(&mut leftover);
                data.extend_from_slice(&chunk[..n]);
                let (nals, tail) = split_annexb_with_tail(&data);
                leftover = tail;
                for nal in nals {
                    let t = rtp::nal_unit_type(&nal);
                    let is_vcl = t == 1 || t == 5;
                    // Flush the previous AU when a new VCL NAL arrives while
                    // the buffer already holds a VCL NAL. Paramsets (SPS/PPS,
                    // types 7/8) prepend to the current group, so SPS+PPS+IDR
                    // stay one AU.
                    if is_vcl
                        && au_has_vcl
                        && tx
                            .send((cam.clone(), std::mem::take(&mut au)))
                            .await
                            .is_err()
                    {
                        return; // pump gone
                    }
                    if is_vcl {
                        au_has_vcl = true;
                    }
                    au.push(nal);
                }
            }
            // Emit whatever partial AU remains on EOF.
            if !au.is_empty() {
                let _ = tx.send((cam.clone(), au)).await;
            }
        });

        // Drain stderr so a chatty ffmpeg cannot fill the pipe buffer.
        if let Some(stderr) = stderr {
            tokio::spawn(async move {
                use tokio::io::{AsyncBufReadExt as _, BufReader};
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if !line.trim().is_empty() {
                        debug!(target: "hearthcam::transcode", "ffmpeg: {line}");
                    }
                }
            });
        }

        Ok(Self {
            nal_tx,
            child,
            encoder,
        })
    }

    /// Queue one complete HEVC access unit for encoding. Never blocks: when
    /// the encoder is behind, the whole frame is dropped (video is real-time,
    /// not a file) instead of leaving a partial frame in the stream.
    pub fn feed(&self, au: &[Vec<u8>]) {
        match self.nal_tx.try_send(au.to_vec()) {
            Ok(()) => debug!(nals = au.len(), "transcoder fed an access unit"),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                debug!("transcoder behind — dropped a whole access unit")
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                debug!("transcoder queue closed — dropping video until restart")
            }
        }
    }

    /// True while the ffmpeg child is still running (also reaps exit).
    pub fn alive(&mut self) -> bool {
        match self.child.try_wait() {
            Ok(None) => true,
            Ok(Some(status)) => {
                warn!(%status, "ffmpeg transcoder exited");
                false
            }
            Err(_) => false,
        }
    }
}

/// Split Annex-B data into complete NALs plus a tail (trailing partial NAL or
/// partial start code that must be carried to the next read).
fn split_annexb_with_tail(data: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut nals = Vec::new();
    let mut i = 0;
    let mut last_end = 0;
    while i < data.len() {
        if let Some((start, sc_len)) = find_start_code(data, i) {
            let nal_start = start + sc_len;
            // Find the next start code after this NAL.
            match find_start_code(data, nal_start) {
                Some((next, _)) => {
                    if next > nal_start {
                        nals.push(data[nal_start..next].to_vec());
                    }
                    last_end = next;
                    // Never stall on back-to-back start codes (empty NAL).
                    i = next.max(nal_start + 1);
                }
                None => {
                    // Tail: partial NAL (or trailing zeros) — carry from the
                    // start of this NAL.
                    return (nals, data[nal_start..].to_vec());
                }
            }
        } else {
            break;
        }
    }
    (nals, data[last_end..].to_vec())
}
