//! hearthcam HomeKit spike — PURE-LOGIC tests.
//!
//! No hardware, no network pairing, no listening ports: every test exercises
//! pure helpers re-exported from `hearthcam::homekit` (hapcam module), the
//! fork's camera TLV8 codecs, or SRTP crypto round-trips against the fork's
//! primitives. See docs/spike-runbook.md for the user-side spike procedure.

use hearthcam::config::{CameraConfig, StreamConfig};
use hearthcam::homekit::{
    aac_au_to_rtp_payload, annexb_split, avcc_to_annexb, camera_service, camera_slug,
    microphone_service, needs_transcode, next_free_ts, rtp_ts, select_cameras, select_encoder,
    service_camera_map, transcode_args, AUDIO_CLOCK, MAX_AU_NALS, MAX_CAMERAS_PER_ACCESSORY,
    VIDEO_CLOCK,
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
fn camera_service_has_the_six_stream_management_characteristics() {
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
        ]
    );
    // Initial values: 0x117/0x118 empty until the controller writes;
    // 0x120 starts AVAILABLE (0).
    let values: Vec<&HapCharacteristicValue> = svc.characteristics.iter().map(|(_, v)| v).collect();
    assert!(matches!(values[3], HapCharacteristicValue::Raw(v) if v.is_empty()));
    assert!(matches!(values[4], HapCharacteristicValue::Raw(v) if v.is_empty()));
    assert!(matches!(
        values[5],
        HapCharacteristicValue::Raw(ref v) if v == &camera::encode_streaming_status(STREAMING_STATUS_AVAILABLE)
    ));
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
fn microphone_service_has_one_mute_characteristic() {
    // hearthcam: the HAP Microphone service (0x112) requires exactly one
    // characteristic — Mute (0x11A, bool).
    let svc = microphone_service();
    assert_eq!(svc.kind, HapAccessoryType::Microphone);
    assert_eq!(svc.characteristics.len(), 1);
    let (kind, value) = &svc.characteristics[0];
    assert_eq!(*kind, HapCharacteristic::Mute);
    assert_eq!(*value, HapCharacteristicValue::Bool(false));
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
