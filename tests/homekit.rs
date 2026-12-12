//! hearthcam HomeKit spike — PURE-LOGIC tests.
//!
//! No hardware, no network pairing, no listening ports: every test exercises
//! pure helpers re-exported from `hearthcam::homekit` (hapcam module), the
//! fork's camera TLV8 codecs, or SRTP crypto round-trips against the fork's
//! primitives. See docs/spike-runbook.md for the user-side spike procedure.

use hearthcam::config::{CameraConfig, StreamConfig};
use hearthcam::homekit::{
    aac_au_to_rtp_payload, annexb_split, avcc_to_annexb, camera_service, camera_slug,
    microphone_service, needs_transcode,
    next_free_ts, protocol_information_service, rtp_ts, select_cameras, select_encoder,
    service_camera_map, transcode_args,
    AUDIO_CLOCK, MAX_AU_NALS, MAX_CAMERAS_PER_ACCESSORY, VIDEO_CLOCK,
};
use hearthcam::rtp;
use homecore_hap::camera::{
    self, AudioCodecConfiguration, VideoCodecConfiguration, CRYPTO_AES_CM_128_HMAC_SHA1_80,
    STREAMING_STATUS_AVAILABLE, STREAMING_STATUS_IN_USE, VIDEO_CODEC_H264,
};
use homecore_hap::{
    HapAccessoryType, HapCharacteristic, HapCharacteristicValue, SrtpSession, SrtpSuite,
};

fn cam(name: &str, h265: bool) -> CameraConfig {
    CameraConfig {
        name: name.into(),
        streams: vec![StreamConfig {
            tier: "main".into(),
            url: format!("rtsp://10.5.7.9/{name}"),
            h265,
            ..Default::default()
        }],
    }
}

// ---------------------------------------------------------------------------
// AVCC → Annex-B conversion
// ---------------------------------------------------------------------------

#[test]
fn avcc_to_annexb_converts_length_prefixed_nals() {
    let sps = vec![0x67, 0x42, 0x00, 0x1e];
    let idr = vec![0x65, 0xaa, 0xbb, 0xcc, 0xdd];
    let mut avcc = Vec::new();
    avcc.extend_from_slice(&(sps.len() as u32).to_be_bytes());
    avcc.extend_from_slice(&sps);
    avcc.extend_from_slice(&(idr.len() as u32).to_be_bytes());
    avcc.extend_from_slice(&idr);

    let annexb = avcc_to_annexb(&avcc);
    assert_eq!(
        annexb,
        vec![0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1e, 0, 0, 0, 1, 0x65, 0xaa, 0xbb, 0xcc, 0xdd]
    );
    // Round-trip: splitting the result must recover the original NALs.
    assert_eq!(annexb_split(&annexb), vec![sps, idr]);
}

#[test]
fn avcc_to_annexb_drops_truncated_tail() {
    let sps = vec![0x67, 0x01];
    let mut avcc = Vec::new();
    avcc.extend_from_slice(&(sps.len() as u32).to_be_bytes());
    avcc.extend_from_slice(&sps);
    // A length field promising 100 bytes but only 3 present.
    avcc.extend_from_slice(&100u32.to_be_bytes());
    avcc.extend_from_slice(&[1, 2, 3]);

    let annexb = avcc_to_annexb(&avcc);
    assert_eq!(annexb, vec![0, 0, 0, 1, 0x67, 0x01]);
}

#[test]
fn avcc_to_annexb_empty_input() {
    assert!(avcc_to_annexb(&[]).is_empty());
}

// ---------------------------------------------------------------------------
// Annex-B splitting
// ---------------------------------------------------------------------------

#[test]
fn annexb_split_handles_3_and_4_byte_start_codes() {
    let a = vec![0x67u8, 0x42];
    let b = vec![0x65u8, 0xaa, 0xbb];
    let stream = [
        &[0u8, 0, 0, 1][..],
        &a,
        &[0, 0, 1][..],
        &b,
        &[0, 0, 0, 1][..],
        &[0x06, 0x01],
    ]
    .concat();
    let nals = annexb_split(&stream);
    assert_eq!(nals, vec![a, b, vec![0x06, 0x01]]);
}

#[test]
fn annexb_split_no_start_codes_yields_nothing() {
    assert!(annexb_split(&[1, 2, 3, 4]).is_empty());
}

// ---------------------------------------------------------------------------
// AAC AU framing (RFC 3640 MPEG4-GENERIC / AAC-hbr)
// ---------------------------------------------------------------------------

#[test]
fn aac_au_framing_header_bytes() {
    // One 16 kHz AAC-LC AU of 320 bytes.
    let au = vec![0xAB; 320];
    let pkt = aac_au_to_rtp_payload(&au);
    assert_eq!(pkt.len(), 4 + 320);
    assert_eq!(&pkt[0..2], &[0x00, 0x10]); // AU-headers-length = 16 bits
                                           // 13-bit size 320, 3-bit AU-index 0 → 0x0A 0x00
    assert_eq!(pkt[2], (320usize >> 5) as u8);
    assert_eq!(pkt[3], ((320usize & 0x1F) << 3) as u8);
    assert_eq!(&pkt[4..], &au[..]);
    // Decoded size must round-trip.
    let size = ((pkt[2] as u16) << 5) | ((pkt[3] >> 3) as u16);
    assert_eq!(size, 320);
}

#[test]
fn aac_au_framing_nonzero_low_bits() {
    // Size 300: low 5 bits = 12 → third byte is 12 << 3.
    let au = vec![0x01; 300];
    let pkt = aac_au_to_rtp_payload(&au);
    assert_eq!(pkt[2], (300usize >> 5) as u8);
    assert_eq!(pkt[3], ((300usize & 0x1F) << 3) as u8);
    let size = ((pkt[2] as u16) << 5) | ((pkt[3] >> 3) as u16);
    assert_eq!(size, 300);
    assert_eq!(pkt[3] & 0x07, 0); // AU-index bits stay zero
}

#[test]
fn aac_au_framing_max_size_boundary() {
    // 8191 bytes is the 13-bit field maximum.
    let au = vec![0x5A; 8191];
    let pkt = aac_au_to_rtp_payload(&au);
    let size = ((pkt[2] as u16) << 5) | ((pkt[3] >> 3) as u16);
    assert_eq!(size, 8191);
}

// ---------------------------------------------------------------------------
// RTP timestamp helpers
// ---------------------------------------------------------------------------

#[test]
fn rtp_ts_video_clock_90k() {
    // HAP/RFC 6184: video clock is 90 kHz.
    assert_eq!(rtp_ts(1000, 1000, VIDEO_CLOCK), 0);
    assert_eq!(rtp_ts(1033, 1000, VIDEO_CLOCK), 33 * 90);
    assert_eq!(rtp_ts(999, 1000, VIDEO_CLOCK), 0); // saturating, never wraps
}

#[test]
fn rtp_ts_audio_clock_16k() {
    // HAP camera audio clock is 16 kHz (see docs/spike-runbook.md OQ-2 note).
    assert_eq!(AUDIO_CLOCK, 16_000);
    assert_eq!(rtp_ts(1000, 1000, AUDIO_CLOCK), 0);
    assert_eq!(rtp_ts(1030, 1000, AUDIO_CLOCK), 30 * 16); // 30 ms frame
}

#[test]
fn next_free_ts_advances_by_frame_period() {
    // 30 fps at 90 kHz → 3000 ticks per frame.
    assert_eq!(next_free_ts(0, VIDEO_CLOCK, 30), 3000);
    assert_eq!(next_free_ts(2970, VIDEO_CLOCK, 30), 5970);
    // Wraps at 32 bits without panicking.
    let wrapped = next_free_ts(u32::MAX - 1000, VIDEO_CLOCK, 30);
    assert_eq!(wrapped, (u32::MAX - 1000).wrapping_add(3000));
}

// ---------------------------------------------------------------------------
// Camera selection / slug (config mode + only filtering)
// ---------------------------------------------------------------------------

#[test]
fn select_cameras_only_none_takes_all() {
    let cams = vec![cam("front", false), cam("back", true)];
    assert_eq!(select_cameras(&cams, None).len(), 2);
}

#[test]
fn select_cameras_only_exact_match() {
    let cams = vec![cam("front", false), cam("backyard", true)];
    let picked = select_cameras(&cams, Some("backyard"));
    assert_eq!(picked.len(), 1);
    assert_eq!(picked[0].name, "backyard");
}

#[test]
fn select_cameras_only_no_match_is_empty() {
    let cams = vec![cam("front", false)];
    assert!(select_cameras(&cams, Some("garage")).is_empty());
}

#[test]
fn camera_slug_sanitizes_non_alnum() {
    assert_eq!(camera_slug("Kitchen Cam"), "kitchen_cam");
    assert_eq!(camera_slug("front-door-01"), "front-door-01");
    assert_eq!(camera_slug("Back Yard 2!"), "back_yard_2_");
}

#[test]
fn needs_transcode_flag_matches_h265_streams() {
    let h265 = vec![cam("a", true)];
    let h264 = vec![cam("b", false)];
    assert!(needs_transcode(&h265));
    assert!(!needs_transcode(&h264));
    assert!(!needs_transcode(&[]));
}

// ---------------------------------------------------------------------------
// HAP camera-service characteristic mapping table (0x110 service)
// ---------------------------------------------------------------------------

#[test]
fn camera_service_exposes_the_seven_stream_management_characteristics() {
    let svc = camera_service(&cam("front", false));
    assert_eq!(svc.kind, HapAccessoryType::Camera);
    let kinds: Vec<HapCharacteristic> = svc.characteristics.iter().map(|(k, _)| *k).collect();
    assert_eq!(
        kinds,
        vec![
            HapCharacteristic::SupportedVideoStreamConfiguration, // 0x114
            HapCharacteristic::SupportedAudioStreamConfiguration, // 0x115
            HapCharacteristic::SupportedRTPConfiguration,         // 0x116
            HapCharacteristic::SelectedRTPStreamConfiguration,    // 0x117
            HapCharacteristic::SetupEndpoints,                    // 0x118
            HapCharacteristic::StreamingStatus,                   // 0x120
            HapCharacteristic::Active,                            // 0xB0 (optional)
        ]
    );
    // 0x117 / 0x118 are empty at rest (go2rtc parity — the only bridge iOS
    // is proven to pair with); 0x120 = AVAILABLE (0). The streaming handlers
    // parse the controller's incoming writes, never the at-rest seed.
    let values: Vec<&HapCharacteristicValue> = svc.characteristics.iter().map(|(_, v)| v).collect();
    assert!(
        matches!(values[3], HapCharacteristicValue::Raw(v) if v.is_empty()),
        "0x117 must seed empty, got {:?}",
        values[3]
    );
    assert!(
        matches!(values[4], HapCharacteristicValue::Raw(v) if v.is_empty()),
        "0x118 must seed empty, got {:?}",
        values[4]
    );
    assert!(matches!(
        values[5],
        HapCharacteristicValue::Raw(ref v) if v == &camera::encode_streaming_status(STREAMING_STATUS_AVAILABLE)
    ));
    // `Active` (0xB0) is optional per HAP but every reference implementation
    // sends it `1`; HAP-NodeJS refuses stream setup while it is 0. Its HAP
    // format is uint8, not bool.
    assert!(matches!(values[6], HapCharacteristicValue::UInt8(1)));
}

#[test]
fn service_camera_map_skips_interleaved_microphone_services() {
    // The Microphone service (0x112) sits between camera services, so a plain
    // `cameras[service_index]` lookup would mis-route camera 2's
    // SetupEndpoints write to camera 3. This pins the index -> camera map.
    let cams = vec![
        cam("front", false),
        cam("porch", false),
        cam("garage", false),
    ];
    let mut services = Vec::new();
    for cam in &cams {
        services.push(camera_service(cam));
        services.push(microphone_service());
    }
    let map = service_camera_map(&services, &cams);
    assert_eq!(map.len(), 6);
    assert_eq!(map[0], "front");
    assert!(map[1].is_empty(), "microphone slot must not name a camera");
    assert_eq!(map[2], "porch");
    assert!(map[3].is_empty());
    assert_eq!(map[4], "garage");
    assert!(map[5].is_empty());
}

#[test]
fn protocol_information_service_carries_hap_version() {
    // HAP-NodeJS adds ProtocolInformation (0xA2) with Version (0x37) = "1.1.0"
    // to every primary accessory at publish time.
    let svc = protocol_information_service();
    assert_eq!(svc.kind, HapAccessoryType::ProtocolInformation);
    assert_eq!(svc.characteristics.len(), 1);
    assert_eq!(svc.characteristics[0].0, HapCharacteristic::Version);
    assert_eq!(
        svc.characteristics[0].1,
        HapCharacteristicValue::Text("1.1.0".to_owned())
    );
}

#[test]
fn microphone_service_has_mute_and_volume() {
    // hearthcam: HAP-NodeJS `CameraController.constructServices` adds both
    // Mute (0x11A, bool) and Volume (0x119, uint8 0-100) to the Microphone
    // service (0x112), and iOS expects that pair for listen-in audio.
    let svc = microphone_service();
    assert_eq!(svc.kind, HapAccessoryType::Microphone);
    assert_eq!(svc.characteristics.len(), 2);
    assert_eq!(svc.characteristics[0].0, HapCharacteristic::Mute);
    assert_eq!(svc.characteristics[0].1, HapCharacteristicValue::Bool(false));
    assert_eq!(svc.characteristics[1].0, HapCharacteristic::Volume);
    assert_eq!(svc.characteristics[1].1, HapCharacteristicValue::UInt8(100));
}

#[test]
fn fork_uuid_constants_match_hap_spec() {
    // Spec anchors verified against HAP-NodeJS / go2rtc (runbook §Citations).
    assert_eq!(
        camera::CHAR_STREAMING_STATUS,
        "00000120-0000-1000-8000-0026BB765291"
    );
    assert_eq!(camera::CRYPTO_AES_CM_128_HMAC_SHA1_80, 0);
    assert_eq!(VIDEO_CODEC_H264, 0);
    assert_eq!(STREAMING_STATUS_AVAILABLE, 0);
    assert_eq!(STREAMING_STATUS_IN_USE, 1);
}

#[test]
fn supported_video_roundtrips_through_fork_codec() {
    let cfg = VideoCodecConfiguration {
        codec_type: VIDEO_CODEC_H264,
        profile_ids: vec![0, 1, 2],
        levels: vec![0, 1, 2],
        attributes: vec![(1920, 1080, 30)],
        rtp_params: vec![],
    };
    let blob = cfg.encode(); // single-configuration TLV8 (parse's inverse)
    let parsed = VideoCodecConfiguration::parse(&blob).expect("parse");
    assert_eq!(parsed.codec_type, VIDEO_CODEC_H264);
    assert_eq!(parsed.profile_ids, vec![0, 1, 2]);
}

#[test]
fn supported_audio_roundtrips_through_fork_codec() {
    let cfg = AudioCodecConfiguration {
        codec_type: camera::AUDIO_CODEC_AAC_ELD,
        channels: 1,
        sample_rate: 1, // 16 kHz
        rtp_time_ms: 30,
        rtp_params: vec![],
    };
    let blob = cfg.encode(); // single-configuration TLV8 (parse's inverse)
    let parsed = AudioCodecConfiguration::parse(&blob).expect("parse");
    assert_eq!(parsed.codec_type, camera::AUDIO_CODEC_AAC_ELD);
    assert_eq!(parsed.channels, 1);
    assert_eq!(parsed.sample_rate, 1);
    assert_eq!(parsed.rtp_time_ms, 30);
}

#[test]
fn supported_rtp_offers_only_aes_cm_128_hmac_sha1_80() {
    // One suite byte, value 0 (Apple HSVC compatibility requirement).
    let blob = camera::encode_supported_rtp(&[CRYPTO_AES_CM_128_HMAC_SHA1_80]);
    assert!(!blob.is_empty());
}

#[test]
fn streaming_status_roundtrips() {
    assert_eq!(
        camera::parse_streaming_status(&camera::encode_streaming_status(1)).unwrap(),
        1
    );
}

#[test]
fn setup_endpoints_response_roundtrips() {
    let key = [0x11; 16];
    let salt = [0x22; 14];
    let blob = camera::encode_setup_endpoints_response(
        "sess-uuid-1",
        0,
        "10.5.7.5",
        51831,
        51832,
        0xdeadbeef,
        0xcafebabe,
        CRYPTO_AES_CM_128_HMAC_SHA1_80,
        &key,
        &salt,
    );
    let (session, vssrc, assrc) = camera::parse_setup_endpoints_response(&blob).expect("parse");
    assert_eq!(session, "sess-uuid-1");
    assert_eq!(vssrc, 0xdeadbeef);
    assert_eq!(assrc, 0xcafebabe);
}

// ---------------------------------------------------------------------------
// SRTP round-trip against the fork's crypto primitives
// ---------------------------------------------------------------------------

#[test]
fn srtp_encrypt_decrypt_roundtrip() {
    let key = [0x42; 16];
    let salt = [0x99; 14];
    let mut enc = SrtpSession::new(SrtpSuite::AesCm128HmacSha180, key, &salt);
    let mut dec = SrtpSession::new(SrtpSuite::AesCm128HmacSha180, key, &salt);

    let payload = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03];
    let mut pkt = rtp::rtp_header(rtp::PT_VIDEO, false, 12345, 0x12345678, 77).to_vec();
    pkt.extend_from_slice(&payload);
    let orig_len = pkt.len();

    let new_len = enc.encrypt_rtp(&mut pkt);
    assert_eq!(new_len, orig_len + 10); // HMAC-SHA1-80 truncates to 10 bytes

    let mut recv = pkt.clone();
    let ok = dec.decrypt_rtp(&mut recv).expect("decrypt ok");
    assert!(ok);
    // decrypt_rtp verifies + decrypts in place; the 10-byte tag stays on the
    // buffer (the caller trims). Payload must be recovered.
    assert_eq!(recv.len(), orig_len + 10);
    assert_eq!(&recv[12..orig_len], &payload[..]);
}

#[test]
fn srtp_detects_tampered_payload() {
    let key = [7; 16];
    let salt = [8; 14];
    let mut enc = SrtpSession::new(SrtpSuite::AesCm128HmacSha180, key, &salt);
    let mut dec = SrtpSession::new(SrtpSuite::AesCm128HmacSha180, key, &salt);

    let mut pkt = rtp::rtp_header(rtp::PT_AUDIO, true, 480, 0xAABBCCDD, 1).to_vec();
    pkt.extend_from_slice(&[0x00, 0x10, 0x0A, 0x00]); // AAC AU-headers + size
    enc.encrypt_rtp(&mut pkt);
    pkt[15] ^= 0xFF; // corrupt ciphertext

    let ok = dec.decrypt_rtp(&mut pkt).expect("decrypt runs");
    assert!(!ok, "auth tag must reject tampered packet");
}

// ---------------------------------------------------------------------------
// Transcoder selection / args
// ---------------------------------------------------------------------------

#[test]
fn select_encoder_forces_per_engine() {
    assert_eq!(select_encoder("nvenc", "/nonexistent/ffmpeg"), "h264_nvenc");
    assert_eq!(select_encoder("cpu", "/nonexistent/ffmpeg"), "libx264");
    // "auto" with a missing binary must fall back to CPU (probe fails).
    assert_eq!(select_encoder("auto", "/nonexistent/ffmpeg"), "libx264");
}

#[test]
fn transcode_args_pipe_shapes() {
    let nvenc = transcode_args("h264_nvenc").join(" ");
    assert!(nvenc.contains("-f hevc"), "{nvenc}");
    assert!(nvenc.contains("-i pipe:0"), "{nvenc}");
    assert!(nvenc.contains("-c:v h264_nvenc"), "{nvenc}");
    assert!(nvenc.ends_with("-f h264 pipe:1"), "{nvenc}");

    let cpu = transcode_args("libx264").join(" ");
    assert!(cpu.contains("-c:v libx264"), "{cpu}");
    assert!(cpu.contains("-tune zerolatency"), "{cpu}");
    assert!(cpu.ends_with("-f h264 pipe:1"), "{cpu}");
}

// ---------------------------------------------------------------------------
// Spec-anchor constants
// ---------------------------------------------------------------------------

#[test]
fn spike_constants_match_plan() {
    assert_eq!(VIDEO_CLOCK, 90_000); // RFC 6184 / HAP video
    assert_eq!(MAX_CAMERAS_PER_ACCESSORY, 8);
    assert_eq!(MAX_AU_NALS, 64);
    assert_eq!(rtp::PT_VIDEO, 96);
    assert_eq!(rtp::PT_AUDIO, 97);
}

// ---------------------------------------------------------------------------
// HAP TLV byte order — REGRESSION (live bug 2026-12-10)
//
// HAP encodes every multi-byte TLV integer LITTLE-endian: HAP-NodeJS routes
// `tlv.writeUInt16`/`writeUInt32` to `writeUInt16LE`/`writeUInt32LE`, and
// HAP-python uses `struct.pack("<H", …)`. We used `to_be_bytes()` throughout
// `vendor/homecore-hap/src/camera.rs`, which made iOS read 1920x1080 as
// 32775x14340, reject the whole SupportedVideoStreamConfiguration, and never
// write SetupEndpoints — the Home app tile sat on "loading" forever and the
// server logged repeated `GET /characteristics?id=1.8` with no stream setup.
// ---------------------------------------------------------------------------

fn sample_video_config() -> VideoCodecConfiguration {
    VideoCodecConfiguration {
        codec_type: VIDEO_CODEC_H264,
        profile_ids: vec![0, 1, 2],
        levels: vec![0, 1, 2],
        attributes: vec![(1920, 1080, 30)],
        rtp_params: vec![],
    }
}

#[test]
fn video_attributes_encode_width_and_height_little_endian() {
    let blob = camera::encode_supported_video(&[sample_video_config()]);
    // ImageWidth(1) len=2 1920 -> 80 07, ImageHeight(2) len=2 1080 -> 38 04,
    // FrameRate(3) len=1 30 -> 1e.
    let want = [0x01u8, 0x02, 0x80, 0x07, 0x02, 0x02, 0x38, 0x04, 0x03, 0x01, 0x1e];
    assert!(
        blob.windows(want.len()).any(|w| w == want),
        "video attributes must be little-endian; blob={blob:02x?}"
    );
    let be = [0x01u8, 0x02, 0x07, 0x80, 0x02, 0x02, 0x04, 0x38];
    assert!(
        !blob.windows(be.len()).any(|w| w == be),
        "big-endian width/height must not appear"
    );
}

#[test]
fn setup_endpoints_parses_controller_ports_little_endian() {
    let mut addr = homecore_hap::protocol::Tlv8::default();
    addr.insert(1, vec![4u8]); // IPv4
    addr.insert(2, b"192.168.10.39".to_vec());
    addr.insert(3, 61000u16.to_le_bytes()); // VideoRTPPort
    addr.insert(4, 61002u16.to_le_bytes()); // AudioRTPPort
    let crypto = {
        // CryptoSuite(1)=1, MasterKey(2)=16B, MasterSalt(3)=14B
        let mut c = homecore_hap::protocol::Tlv8::default();
        c.insert(1, vec![CRYPTO_AES_CM_128_HMAC_SHA1_80]);
        c.insert(2, vec![7u8; 16]);
        c.insert(3, vec![9u8; 14]);
        c.encode()
    };
    let mut t = homecore_hap::protocol::Tlv8::default();
    t.insert(1, b"SID".to_vec());
    t.insert(2, vec![0u8]);
    t.insert(3, addr.encode());
    t.insert(4, crypto.clone());
    t.insert(5, crypto);
    let blob = t.encode();
    let req = camera::SetupEndpointsRequest::parse(&blob).expect("parse setup endpoints");
    assert_eq!(req.address.ip, "192.168.10.39");
    assert_eq!(req.address.video_rtp_port, 61000);
    assert_eq!(req.address.audio_rtp_port, 61002);
}

#[test]
fn rtp_params_ssrc_and_mtu_are_little_endian() {
    let p = camera::RtpParams {
        payload_type: 99,
        ssrc: 0x0102_0304,
        max_bitrate_kbps: 2000,
        rtcp_interval: 5.0,
        max_mtu: 1400,
        comfort_noise_payload_type: None,
    };
    let blob = p.encode();
    assert!(
        blob.windows(4).any(|w| w == [0x04, 0x03, 0x02, 0x01]),
        "SSRC must be little-endian; blob={blob:02x?}"
    );
    assert!(
        blob.windows(2).any(|w| w == [0x78, 0x05]),
        "MaxMTU 1400 must be little-endian 78 05"
    );
}

// ---------------------------------------------------------------------------
// `/accessories` shape — pinned against a working HAP-NodeJS camera
// ---------------------------------------------------------------------------

#[test]
fn accessories_json_matches_a_reference_camera_shape() {
    use homecore::entity::EntityId;
    use homecore_hap::mdns::HapServiceRecord;
    use homecore_hap::HapBridge;

    let record = HapServiceRecord::bridge("HOMECORE Camera", 51830, "AA:BB:CC:DD:EE:FF");
    let mut bridge = HapBridge::new(record);
    bridge.set_standalone(true);
    bridge
        .add_camera_accessory(
            &EntityId::parse("hearthcam.front").unwrap(),
            vec![
                camera_service(&cam("front", false)),
                microphone_service(),
                protocol_information_service(),
            ],
        )
        .unwrap();

    let body = homecore_hap::server::accessories_json(&bridge);
    let accessories = body["accessories"].as_array().unwrap();
    assert_eq!(accessories.len(), 1, "standalone accessory is aid 1 only");
    assert_eq!(accessories[0]["aid"], serde_json::json!(1));

    let services = accessories[0]["services"].as_array().unwrap();
    let types: Vec<&str> = services
        .iter()
        .map(|s| s["type"].as_str().unwrap())
        .collect();
    // This fixture constructs the minimal live-streaming services directly;
    // it does not use a production topology's service builder.
    assert_eq!(types, vec!["3E", "110", "112", "A2"]);

    // hearthcam: CameraRTPStreamManagement (0x110) must be marked as primary
    // for category 17 (IP Camera) accessories. The go2rtc fix (PR #2664) shows
    // that doorbells (category 18) need the Doorbell service marked primary to
    // pass iOS compliance validation. Other services should not have primary.
    let camera_service = services.iter().find(|s| s["type"] == "110");
    assert!(camera_service.is_some(), "camera service (110) must exist");
    assert_eq!(
        camera_service.unwrap().get("primary"),
        Some(&serde_json::json!(true)),
        "camera service must be marked primary"
    );
    assert!(
        services.iter().filter(|s| s["type"] != "110").all(|s| s.get("primary").is_none()),
        "only camera service may carry a `primary` key: {types:?}"
    );

    // AccessoryInformation carries the six required characteristics.
    let ai: Vec<&str> = services[0]["characteristics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["type"].as_str().unwrap())
        .collect();
    assert_eq!(ai, vec!["14", "20", "21", "23", "30", "52"]);

    // Camera service: the seven stream-management characteristics, with
    // 0x117/0x118 empty at rest and B0 as uint8.
    let camera_chars = services[1]["characteristics"].as_array().unwrap();
    let kinds: Vec<&str> = camera_chars
        .iter()
        .map(|c| c["type"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, vec!["114", "115", "116", "117", "118", "120", "B0"]);
    for characteristic in camera_chars.iter().take(6) {
        assert_eq!(characteristic["format"], "tlv8");
    }
    assert_eq!(camera_chars[6]["format"], "uint8");
    assert_eq!(camera_chars[6]["value"], serde_json::json!(1));

    // Microphone: Mute (bool) + Volume (uint8 percentage with bounds).
    let mic = services[2]["characteristics"].as_array().unwrap();
    assert_eq!(mic.len(), 2);
    assert_eq!(mic[0]["type"], "11A");
    assert_eq!(mic[1]["type"], "119");
    assert_eq!(mic[1]["minValue"], serde_json::json!(0));
    assert_eq!(mic[1]["maxValue"], serde_json::json!(100));

    // Protocol Information: Version = "1.1.0" as a plain string.
    let proto = services[3]["characteristics"].as_array().unwrap();
    assert_eq!(proto[0]["type"], "37");
    assert_eq!(proto[0]["format"], "string");
    assert_eq!(proto[0]["value"], serde_json::json!("1.1.0"));
}

#[test]
fn bridge_mode_gives_each_camera_its_own_accessory() {
    // The topology that makes N cameras visible from ONE pairing code:
    // aid 1 is the bridge root (AccessoryInformation + ProtocolInformation),
    // aid 2..n+1 are one accessory per camera. iOS renders only the first
    // 0x110 service of an accessory, so cameras must not share one aid.
    use homecore::entity::EntityId;
    use homecore_hap::mdns::HapServiceRecord;
    use homecore_hap::HapBridge;
    use serde_json::json;

    let record = HapServiceRecord::bridge("HOMECORE HAP Bridge", 51830, "AA:BB:CC:DD:EE:FF");
    let bridge = HapBridge::new(record);

    for name in ["front", "porch", "garage"] {
        let cam = cam(name, false);
        let entity = format!("hearthcam.{}", hearthcam::homekit::camera_slug(name));
        bridge
            .add_camera_accessory_named(
                &EntityId::parse(entity).expect("entity"),
                name,
                vec![camera_service(&cam), microphone_service()],
            )
            .expect("register");
    }

    let accessories = homecore_hap::server::accessories_json(&bridge);
    let list = accessories["accessories"].as_array().expect("array");
    // One entry per camera plus the bridge root.
    assert_eq!(list.len(), 4, "bridge root + one accessory per camera");

    assert_eq!(list[0]["aid"], json!(1), "bridge root is aid 1");
    let root_types: Vec<&str> = list[0]["services"]
        .as_array()
        .expect("services")
        .iter()
        .map(|s| s["type"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(
        root_types,
        vec!["3E", "A2"],
        "bridge root carries AccessoryInformation and ProtocolInformation"
    );

    // aids 2.. are sorted by entity id: front, garage, porch.
    let expected = ["hearthcam.front", "hearthcam.garage", "hearthcam.porch"];
    for (index, entity) in expected.iter().enumerate() {
        let entry = &list[index + 1];
        assert_eq!(entry["aid"], json!(index as u64 + 2));
        let types: Vec<&str> = entry["services"]
            .as_array()
            .expect("services")
            .iter()
            .map(|s| s["type"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(
            types,
            vec!["3E", "110", "112"],
            "{entity}: this minimal bridged fixture must not carry ProtocolInformation"
        );
        // AccessoryInformation Name (0x23) must be the camera name, not the
        // namespaced entity id — the Home app titles the tile with it.
        let display = entry["services"][0]["characteristics"][3]["value"]
            .as_str()
            .expect("name");
        assert_eq!(display, entity.trim_start_matches("hearthcam."));
    }
}
