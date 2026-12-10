//! Integration tests for the media pipeline: TS demuxing (`tap::TsDemuxer`),
//! RTP packetization (`rtp`), and the pure RTSP helpers (`restream`).
//!
//! Pure logic only — no network, no ffmpeg (except the optional,
//! existence-gated `e2e_ffmpeg_mpegts_pipe_demux` at the bottom).

use hearthcam::restream::{self, TransportSpec};
use hearthcam::rtp;
use hearthcam::tap::{TapHub, TsDemuxer};
use hearthcam::{StreamKey, TapFrame};

const TS: usize = 188;

// ---------------------------------------------------------------------------
// Synthetic MPEG-TS builders
// ---------------------------------------------------------------------------

/// Build one 188-byte TS packet: `pid`, optional `payload`, PUSI flag, cc.
/// Payload-only (no adaptation field) unless `payload` is `None` with
/// `adaptation_only`.
fn ts(pid: u16, payload: Option<&[u8]>, pusi: bool, cc: u8) -> [u8; TS] {
    let mut pkt = [0u8; TS];
    pkt[0] = 0x47;
    pkt[1] = ((pusi as u8) << 5) | ((pid >> 8) as u8 & 0x1f);
    pkt[2] = pid as u8;
    pkt[3] = 0x10 | (cc & 0x0f);
    if let Some(p) = payload {
        let n = p.len().min(TS - 4);
        pkt[4..4 + n].copy_from_slice(&p[..n]);
    }
    pkt
}

/// TS packet carrying an adaptation field (filler) *plus* payload.
fn ts_with_adaptation(pid: u16, payload: &[u8], pusi: bool, cc: u8) -> [u8; TS] {
    let mut pkt = ts(pid, Some(payload), pusi, cc);
    // Rewrite: adaptation-only prefix of `af_len` filler bytes, then payload.
    let af_len = 8usize; // adaptation field length byte + 8 filler bytes
    pkt[3] = (pkt[3] & 0x0f) | 0x30; // payload + adaptation field
    let mut adapted = [0u8; TS];
    adapted[0] = 0x47;
    adapted[1] = pkt[1];
    adapted[2] = pkt[2];
    adapted[3] = pkt[3];
    adapted[4] = (af_len - 1) as u8; // adaptation_field_length
    for b in adapted[5..5 + af_len - 1].iter_mut() {
        *b = 0xff; // filler
    }
    let start = 5 + af_len - 1;
    let n = payload.len().min(TS - start);
    adapted[start..start + n].copy_from_slice(&payload[..n]);
    adapted
}

/// Encode a 33-bit 90 kHz PTS into the 5 PES bytes (ISO 13818-1 layout).
#[allow(clippy::unnecessary_cast)]
// (the `as u8` casts are deliberate: they mirror the production encoder's
// bit layout exactly, which is what this helper is verifying)
fn pts_bytes(pts: u64) -> [u8; 5] {
    [
        0x20 | (((pts >> 30) as u8 & 0x07) << 1) | 0x01,
        ((pts >> 22) as u8),
        ((((pts >> 15) as u8) & 0x7f) << 1) | 0x01,
        ((pts >> 7) as u8),
        (((pts as u8) & 0x7f) << 1) | 0x01,
    ]
}

/// PAT section (single packet, pointer_field 0): program 1 → `pmt_pid`.
fn pat_packets(pmt_pid: u16) -> Vec<[u8; TS]> {
    // section: table_id(1) len(2) tsi(2) ver(1) sec(1) last(1) prog(4) crc(4)
    let mut sec = vec![0x00u8];
    let body_len = 4 /*prog*/ + 4 /*crc*/ + 4 /*tsi..last is in header*/;
    // section_length counts bytes after the length field:
    // tsi(2)+ver(1)+sec(1)+last(1) + prog(4) + crc(4) = 13
    let _ = body_len;
    sec.push(0x30 | ((13 >> 8) as u8 & 0x0f));
    sec.push(13_u8);
    sec.extend_from_slice(&[0x00, 0x01]); // transport_stream_id
    sec.push(0xc3); // version 0, current, section_number 0, last 0
    sec.push(0x00);
    sec.push(0x00);
    // program loop: program_number(2), reserved '111' + pid(13)
    sec.push(0x00);
    sec.push(0x01);
    sec.push(0xe0 | ((pmt_pid >> 8) as u8 & 0x1f));
    sec.push(pmt_pid as u8);
    // CRC placeholder (demuxer does not verify)
    sec.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    let mut payload = vec![0x00u8]; // pointer_field
    payload.extend_from_slice(&sec);
    vec![ts(0, Some(&payload), true, 0)]
}

/// PMT section (single packet): H.264 (0x1b) on `video_pid`, AAC (0x0f) on
/// `audio_pid`.
fn pmt_packets(video_pid: u16, audio_pid: u16) -> Vec<[u8; TS]> {
    let mut sec = vec![0x02u8];
    // section_length counts from after the length field:
    // prog(2)+ver(1)+sec(1)+last(1)+pcr(2)+info_len(2) + es1(5) + es2(5) + crc(4) = 25
    sec.push(0x30 | ((25 >> 8) as u8 & 0x0f));
    sec.push(25_u8);
    sec.extend_from_slice(&[0x00, 0x01]); // program_number
    sec.push(0xc1); // version 0 current, section 0, last
    sec.push(0x00);
    sec.push(0x00);
    sec.push(0xe0 | ((video_pid >> 8) as u8 & 0x1f)); // PCR pid
    sec.push(video_pid as u8);
    sec.push(0xf0); // program_info_length = 0
    sec.push(0x00);
    // ES loop: video
    sec.push(0x1b);
    sec.push(0xe0 | ((video_pid >> 8) as u8 & 0x1f));
    sec.push(video_pid as u8);
    sec.push(0xf0);
    sec.push(0x00);
    // ES loop: audio
    sec.push(0x0f);
    sec.push(0xe0 | ((audio_pid >> 8) as u8 & 0x1f));
    sec.push(audio_pid as u8);
    sec.push(0xf0);
    sec.push(0x00);
    sec.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // CRC placeholder
    let mut payload = vec![0x00u8]; // pointer_field
    payload.extend_from_slice(&sec);
    vec![ts(0x1000, Some(&payload), true, 0)]
}

/// Build the TS packets carrying one PES packet (PUSI + pointer_field on the
/// first, continuation packets after). Fits `payload` across packets of
/// `TS - 4` bytes each.
fn pes_packets(pid: u16, stream_id: u8, pts_ms: u64, payload: &[u8]) -> Vec<[u8; TS]> {
    let pts = pts_ms * 90;
    let pb = pts_bytes(pts);
    // ISO 13818-1 PES, byte-for-byte the layout real ffmpeg emits (verified
    // against `ffmpeg -f mpegts` output): 00 00 01 <sid> <len:2> 0x80
    // (marker byte) 0x80 (PTS_DTS_flags='10') 0x05 (PES_header_data_length)
    // <pts:5> <payload>. packet_length counts bytes after the length field:
    // 3 header bytes + 5 PTS bytes + payload.
    let pkt_len = (8 + payload.len()) as u32;
    let mut pes = vec![0x00, 0x00, 0x01, stream_id];
    pes.push(((pkt_len >> 8) & 0xff) as u8);
    pes.push((pkt_len & 0xff) as u8);
    pes.push(0x80); // marker byte
    pes.push(0x80); // flags byte: PTS_DTS_flags = '10' → PTS only
    pes.push(5); // PES_header_data_length = 5 (the PTS bytes)
    pes.extend_from_slice(&pb);
    pes.extend_from_slice(payload);

    let mut out = Vec::new();
    // First packet carries the PES head directly — PES payloads in MPEG-TS
    // have NO pointer_field (that exists only in PSI sections).
    let first_cap = TS - 4;
    let chunk0 = &pes[..pes.len().min(first_cap)];
    out.push(ts(pid, Some(chunk0), true, 0));
    // Continuation packets.
    let mut off = chunk0.len();
    let mut cc = 1u8;
    while off < pes.len() {
        let end = (off + TS - 4).min(pes.len());
        out.push(ts(pid, Some(&pes[off..end]), false, cc & 0x0f));
        cc = cc.wrapping_add(1);
        off = end;
    }
    out
}

/// Feed PAT+PMT and return the demuxer ready for stream packets.
fn demuxer_with_streams() -> TsDemuxer {
    let mut d = TsDemuxer::new();
    for pkt in pat_packets(0x1000) {
        d.push_packet(pkt);
    }
    for pkt in pmt_packets(0x101, 0x102) {
        d.push_packet(pkt);
    }
    d
}

// ---------------------------------------------------------------------------
// TsDemuxer tests
// ---------------------------------------------------------------------------

#[test]
fn ts_demux_video_and_audio_frames() {
    let mut d = demuxer_with_streams();

    // IDR NAL (type 5) with a 4-byte start code.
    let mut nal = vec![0x65u8];
    nal.extend(std::iter::repeat_n(0xabu8, 40));
    let mut annexb = vec![0x00, 0x00, 0x00, 0x01];
    annexb.extend_from_slice(&nal);

    let frames = {
        let mut all = Vec::new();
        for pkt in pes_packets(0x101, 0xe0, 1000, &annexb) {
            all.extend(d.push_packet(pkt));
        }
        all
    };
    assert_eq!(frames.len(), 1, "one video PES → one frame");
    match &frames[0] {
        TapFrame::Video {
            nal: got,
            key,
            pts_ms,
        } => {
            assert_eq!(got, &nal, "NAL bytes without start code");
            assert!(*key, "0x65 is an IDR → key");
            assert_eq!(*pts_ms, 1000);
        }
        other => panic!("expected video frame, got {other:?}"),
    }

    // Audio: one AAC AU per PES.
    let au = [0xffu8, 0xf1, 0x50, 0x80, 0x02, 0x00];
    let frames = {
        let mut all = Vec::new();
        for pkt in pes_packets(0x102, 0xc0, 1064, &au) {
            all.extend(d.push_packet(pkt));
        }
        all
    };
    assert_eq!(frames.len(), 1);
    match &frames[0] {
        TapFrame::Audio { aac, pts_ms } => {
            assert_eq!(aac, &au.to_vec());
            assert_eq!(*pts_ms, 1064);
        }
        other => panic!("expected audio frame, got {other:?}"),
    }
}

#[test]
fn ts_demux_non_idr_is_not_key() {
    let mut d = demuxer_with_streams();
    let mut nal = vec![0x41u8]; // type 1 → non-key
    nal.extend(std::iter::repeat_n(0x7fu8, 10));
    let mut annexb = vec![0x00, 0x00, 0x01]; // 3-byte start code
    annexb.extend_from_slice(&nal);
    let mut frames = Vec::new();
    for pkt in pes_packets(0x101, 0xe0, 500, &annexb) {
        frames.extend(d.push_packet(pkt));
    }
    assert_eq!(frames.len(), 1);
    match &frames[0] {
        TapFrame::Video { nal: got, key, .. } => {
            assert!(!key);
            assert_eq!(got, &nal);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn ts_demux_multi_packet_pes_reassembly() {
    let mut d = demuxer_with_streams();
    // A NAL big enough to span several TS packets.
    let mut nal = vec![0x65u8];
    nal.extend(std::iter::repeat_n(0x5au8, 3000));
    let mut annexb = vec![0x00, 0x00, 0x00, 0x01];
    annexb.extend_from_slice(&nal);

    let mut frames = Vec::new();
    for pkt in pes_packets(0x101, 0xe0, 2000, &annexb) {
        frames.extend(d.push_packet(pkt));
    }
    assert_eq!(frames.len(), 1, "reassembled across packets → one frame");
    match &frames[0] {
        TapFrame::Video { nal: got, key, .. } => {
            assert_eq!(got, &nal);
            assert!(key);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn ts_demux_continuity_error_does_not_panic() {
    let mut d = demuxer_with_streams();
    let nal = vec![0x65u8, 0x01, 0x02, 0x03];
    let mut annexb = vec![0x00, 0x00, 0x00, 0x01];
    annexb.extend_from_slice(&nal);
    let pkts = pes_packets(0x101, 0xe0, 100, &annexb);

    // Corrupt the continuity counters of the middle packets.
    let mut frames = Vec::new();
    for (i, mut pkt) in pkts.into_iter().enumerate() {
        if i == 1 {
            pkt[3] = (pkt[3] & 0xf0) | 0x09; // jump cc
        }
        frames.extend(d.push_packet(pkt));
    }
    // Implementation logs CC errors and keeps processing (no crash, no
    // silent data loss mid-PES); at minimum this must not panic.
    let _ = frames;
}

#[test]
fn ts_demux_pat_change_resyncs() {
    let mut d = TsDemuxer::new();
    for pkt in pat_packets(0x1000) {
        d.push_packet(pkt);
    }
    for pkt in pmt_packets(0x101, 0x102) {
        d.push_packet(pkt);
    }
    // Works with the first PID set.
    let nal = vec![0x65u8, 0x09];
    let mut annexb = vec![0x00, 0x00, 0x00, 0x01];
    annexb.extend_from_slice(&nal);
    let mut frames = Vec::new();
    for pkt in pes_packets(0x101, 0xe0, 100, &annexb) {
        frames.extend(d.push_packet(pkt));
    }
    assert_eq!(frames.len(), 1);

    // PAT now points at a *different* PMT PID → streams reset.
    // (0x1ffd, not 0x2000: TS PIDs are 13 bits, max 0x1fff — 0x2000 would
    // truncate to 0x0000, the PAT PID itself.)
    for pkt in pat_packets(0x1ffd) {
        d.push_packet(pkt);
    }
    let mut frames = Vec::new();
    for pkt in pes_packets(0x101, 0xe0, 200, &annexb) {
        frames.extend(d.push_packet(pkt));
    }
    assert!(
        frames.is_empty(),
        "old video PID must be ignored after PAT change"
    );

    // New PMT (carried on the new PMT PID 0x1ffd), then video flows again.
    for mut pkt in pmt_packets(0x103, 0x104) {
        pkt[1] = (pkt[1] & 0xe0) | ((0x1ffd >> 8) as u8 & 0x1f);
        pkt[2] = (0x1ffd & 0xff) as u8;
        d.push_packet(pkt);
    }
    let mut frames = Vec::new();
    for pkt in pes_packets(0x103, 0xe0, 300, &annexb) {
        frames.extend(d.push_packet(pkt));
    }
    assert_eq!(frames.len(), 1, "new PID set works after PAT resync");
}

#[test]
fn ts_demux_adaptation_field_packets() {
    let mut d = demuxer_with_streams();
    let nal = vec![0x65u8, 0x2a];
    let mut annexb = vec![0x00, 0x00, 0x00, 0x01];
    annexb.extend_from_slice(&nal);
    let pkts = pes_packets(0x101, 0xe0, 300, &annexb);

    // Rebuild the first (PUSI) packet with an adaptation field + payload.
    let adapted = ts_with_adaptation(0x101, &pkts[0][4..], true, 0);
    let frames = d.push_packet(adapted);
    // The demuxer sees the payload after the adaptation field.
    assert_eq!(frames.len(), 1, "adaptation-field packet still delivers");
    match &frames[0] {
        TapFrame::Video { nal: got, .. } => assert_eq!(got, &nal),
        other => panic!("{other:?}"),
    }

    // Adaptation-only packet (no payload) must be ignored without panic.
    let mut empty = [0u8; TS];
    empty[0] = 0x47;
    empty[1] = 0x01; // pid 0x101
    empty[2] = 0x01;
    empty[3] = 0x20; // adaptation only
    empty[4] = 10;
    let _ = d.push_packet(empty);
}

#[test]
fn ts_demux_garbage_and_lost_sync() {
    let mut d = TsDemuxer::new();
    let mut bad = [0u8; TS];
    bad[0] = 0x00; // lost sync
    assert!(d.push_packet(bad).is_empty());
    // Random garbage on a known PID: no panic, no frames.
    let mut d = demuxer_with_streams();
    let mut junk = ts(0x101, None, true, 0);
    for (i, b) in junk[4..].iter_mut().enumerate() {
        *b = (i * 7) as u8;
    }
    let _ = d.push_packet(junk);
}

#[test]
fn tap_hub_publish_and_subscribe() {
    let hub = TapHub::new(4);
    let mut rx = hub.subscribe();
    hub.publish(
        StreamKey::new("front", "main"),
        TapFrame::Video {
            nal: vec![0x65],
            key: true,
            pts_ms: 7,
        },
    );
    let (key, f) = rx.try_recv().expect("frame");
    assert_eq!(key.camera, "front");
    assert_eq!(key.tier, "main");
    match f {
        TapFrame::Video { key, pts_ms, .. } => {
            assert!(key);
            assert_eq!(pts_ms, 7);
        }
        other => panic!("{other:?}"),
    }
    // Publishing with no subscribers must not panic.
    let hub2 = TapHub::new(2);
    hub2.publish(
        StreamKey::new("front", "main"),
        TapFrame::Audio {
            aac: vec![0],
            pts_ms: 0,
        },
    );
}

// ---------------------------------------------------------------------------
// RTP packetization
// ---------------------------------------------------------------------------

#[test]
fn rtp_fu_a_fragmentation_and_roundtrip() {
    // Synthetic IDR: type 5, 5000-byte body.
    let mut nal = vec![0x65u8];
    nal.extend(std::iter::repeat_n(0xc3u8, 5000));

    let payloads = rtp::h264_nal_to_rtp_payloads(&nal, rtp::DEFAULT_MTU);
    assert!(payloads.len() > 1, "must fragment");
    for (i, p) in payloads.iter().enumerate() {
        assert!(p.len() + 12 <= rtp::DEFAULT_MTU, "fragment {i} exceeds MTU");
        assert_eq!(p[0], (nal[0] & 0xe0) | 28, "FU-A indicator");
        let first = i == 0;
        let last = i + 1 == payloads.len();
        assert_eq!(p[1] & 0x80 != 0, first, "S bit only on first");
        assert_eq!(p[1] & 0x40 != 0, last, "E bit only on last");
    }
    // Reassembly round-trips.
    let back = rtp::rtp_payloads_to_nal(&payloads).expect("reassembly");
    assert_eq!(back, nal);
}

#[test]
fn rtp_single_packet_nal_passthrough() {
    let nal = vec![0x67u8, 0x42, 0x00, 0x1e, 0xe9, 0x01]; // small SPS
    let payloads = rtp::h264_nal_to_rtp_payloads(&nal, rtp::DEFAULT_MTU);
    assert_eq!(payloads.len(), 1);
    assert_eq!(payloads[0], nal, "small NAL sent as one packet");
}

#[test]
fn rtp_header_layout() {
    let h = rtp::rtp_header(rtp::PT_VIDEO, true, 0xdead_beef, 0x0102_0304, 0x0707);
    assert_eq!(h[0], 0x80);
    assert_eq!(h[1], rtp::PT_VIDEO | 0x80);
    assert_eq!(&h[2..4], &[0x07, 0x07]); // seq BE
    assert_eq!(&h[4..8], &[0xde, 0xad, 0xbe, 0xef]); // ts BE
    assert_eq!(&h[8..12], &[0x01, 0x02, 0x03, 0x04]); // ssrc BE
}

// ---------------------------------------------------------------------------
// RTSP pure helpers
// ---------------------------------------------------------------------------

#[test]
fn rtsp_parse_request_line() {
    assert_eq!(
        restream::parse_request_line("DESCRIBE rtsp://h:8554/cam1/main RTSP/1.0"),
        Some((
            "DESCRIBE".to_string(),
            "rtsp://h:8554/cam1/main".to_string(),
            "RTSP/1.0".to_string()
        ))
    );
    // HTTP version is not an RTSP request.
    assert!(restream::parse_request_line("OPTIONS * HTTP/1.0").is_none());
    // Too few / too many tokens.
    assert!(restream::parse_request_line("OPTIONS *").is_none());
    assert!(restream::parse_request_line("A B C D").is_none());
}

#[test]
fn rtsp_parse_request_head() {
    let buf = b"SETUP rtsp://h/cam1/main RTSP/1.0\r\nCSeq: 2\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n";
    let head = restream::parse_request_head(buf).expect("complete head");
    assert_eq!(head.method, "SETUP");
    assert_eq!(head.target, "rtsp://h/cam1/main");
    assert_eq!(head.version, "RTSP/1.0");
    assert_eq!(
        restream::header_get(&head.headers, "cseq"),
        Some("2"),
        "header names lowercased"
    );
    assert!(restream::header_get(&head.headers, "transport")
        .unwrap()
        .starts_with("RTP/AVP/TCP"));
    // Incomplete head → None (caller reads more).
    assert!(restream::parse_request_head(b"DESCRIBE rtsp://x RTSP/1.0\r\n").is_none());
}

#[test]
fn rtsp_parse_target() {
    let (path, q) = restream::parse_target("rtsp://host:8554/cam1/main?token=abc");
    assert_eq!(path, "/cam1/main");
    assert_eq!(q.get("token").map(String::as_str), Some("abc"));

    // Per-track SETUP targets: the client appends `trackID=N` to the
    // Content-Base, so the path carries it and the query stays empty.
    let (path, q) = restream::parse_target("rtsp://host:8554/cam1/main/trackID=0");
    assert_eq!(path, "/cam1/main/trackID=0");
    assert!(q.is_empty());

    // Some clients put it in the query instead.
    let (path, q) = restream::parse_target("rtsp://host:8554/cam1/main?trackID=1");
    assert_eq!(path, "/cam1/main");
    assert_eq!(q.get("trackID").map(String::as_str), Some("1"));

    let (path, q) = restream::parse_target("/cam1/high");
    assert_eq!(path, "/cam1/high");
    assert!(q.is_empty());

    let (path, _) = restream::parse_target("rtsp://host");
    assert_eq!(path, "/");
}

#[test]
fn rtsp_parse_transport() {
    assert_eq!(
        restream::parse_transport("RTP/AVP/TCP;unicast;interleaved=0-1"),
        Some(TransportSpec::TcpInterleaved {
            video_ch: 0,
            audio_ch: 1
        }),
        "bare `unicast` param must not break parsing"
    );
    assert_eq!(
        restream::parse_transport("RTP/AVP;unicast;client_port=5000-5001;ssrc=1234"),
        Some(TransportSpec::Udp {
            client_rtp_port: 5000
        })
    );
    // ffprobe/libcurl send the explicit `RTP/AVP/UDP` profile; it must be
    // accepted (live 461 otherwise).
    assert_eq!(
        restream::parse_transport("RTP/AVP/UDP;unicast;client_port=20018-20019"),
        Some(TransportSpec::Udp {
            client_rtp_port: 20018
        })
    );
    // TCP without interleaved → unsupported.
    assert!(restream::parse_transport("RTP/AVP/TCP;unicast").is_none());
    // Multicast profile → unsupported.
    assert!(restream::parse_transport("RTP/AVP;multicast;client_port=5000").is_none());
}

#[test]
fn restream_rebase_base() {
    // The DTS-bug regression: source PTS is camera uptime (multi-day), and
    // the raw pts*clock computation overflows the 32-bit RTP timestamp
    // field, producing wrapped/discontinuous timestamps that clients reject
    // ("DTS ... invalid dropping", video never muxed). The pump must rebase
    // to the first PTS seen per session.
    //
    // First frame sets the base; later frames keep it (monotonic timestamps,
    // small values).
    let mut base: Option<u64> = None;
    let first = restream::rebase_base(&mut base, 267_612_000); // ~3.1 days uptime
    assert_eq!(first, 267_612_000);
    assert_eq!(base, Some(267_612_000));

    let later = restream::rebase_base(&mut base, 267_612_010); // +10 s
    assert_eq!(later, 267_612_000);

    // Rebased video timestamp is small and monotonic (no 32-bit wrap):
    // raw pts*90 for a 3.1-day uptime would be ~2.4e10 and wrap.
    let ts0 = hearthcam::homekit::rtp_ts(267_612_000, first, restream::VIDEO_CLOCK as u32);
    let ts10 = hearthcam::homekit::rtp_ts(267_612_010, first, restream::VIDEO_CLOCK as u32);
    assert_eq!(ts0, 0);
    // rtp_ts computes (pts - base) * clock / 1000 → 10 s * 90 = 900 ticks
    // (the 90 kHz clock is applied to seconds, not ms).
    assert_eq!(ts10, 900);
    assert!(ts0 < ts10, "rebased timestamps must be monotonic");

    // Audio shares the same base so video/audio stay comparable.
    let ats0 = hearthcam::homekit::rtp_ts(267_612_000, first, restream::AUDIO_CLOCK as u32);
    let ats10 = hearthcam::homekit::rtp_ts(267_612_010, first, restream::AUDIO_CLOCK as u32);
    assert_eq!(ats0, 0);
    assert_eq!(ats10, 160); // 10 s * 16 kHz / 1000

    // A fresh session (fresh base) starts from zero again.
    let mut base2: Option<u64> = None;
    let b2 = restream::rebase_base(&mut base2, 5_000);
    assert_eq!(b2, 5_000);
    assert_eq!(
        hearthcam::homekit::rtp_ts(5_000, b2, restream::VIDEO_CLOCK as u32),
        0
    );
}

#[test]
fn rtsp_parse_npt_range() {
    assert_eq!(restream::parse_npt_range_ms("npt=12.5-"), Some(12_500));
    assert_eq!(restream::parse_npt_range_ms("npt=0-"), Some(0));
    assert_eq!(restream::parse_npt_range_ms("npt=1-2.5"), Some(1_000));
    assert_eq!(restream::parse_npt_range_ms("npt=now-"), None);
    assert_eq!(restream::parse_npt_range_ms("smpte:38:00:00.00-"), None);
    assert_eq!(restream::parse_npt_range_ms("clock=ABC"), None);
    assert_eq!(restream::parse_npt_range_ms(""), None);
    // SMPTE-style Range (ffmpeg live edge uses smpte=; a numeric NPT range
    // must be honoured so the first-PTS rebase anchors near the client's
    // requested point, not the camera's multi-day uptime).
    assert_eq!(
        restream::parse_npt_range_ms("smpte=00:00:01.000-"),
        Some(1_000)
    );
    assert_eq!(
        restream::parse_npt_range_ms("smpte=00:01:30.500-"),
        Some(90_500)
    );
    assert_eq!(
        restream::parse_npt_range_ms("smpte=01:02:03-"),
        Some(3_723_000)
    );
}

#[test]
fn rtsp_check_auth() {
    use base64::Engine;
    // No token configured → open server.
    assert!(restream::check_auth(None, None, None));
    // Token configured.
    assert!(restream::check_auth(Some("sekrit"), Some("sekrit"), None));
    assert!(!restream::check_auth(Some("sekrit"), Some("wrong"), None));
    assert!(!restream::check_auth(Some("sekrit"), None, None));
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("user:sekrit")
    );
    assert!(restream::check_auth(Some("sekrit"), None, Some(&basic)));
    let bad = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("user:nope")
    );
    assert!(!restream::check_auth(Some("sekrit"), None, Some(&bad)));
}

#[test]
fn rtsp_interleave_frame_format() {
    // RFC 2326 §10.12: '$' + channel(1B) + len(2B BE) + payload.
    let f = restream::interleave_frame(1, &[0xaa, 0xbb]);
    assert_eq!(f, vec![b'$', 0x01, 0x00, 0x02, 0xaa, 0xbb]);
    let f = restream::interleave_frame(0, &[]);
    assert_eq!(f, vec![b'$', 0x00, 0x00, 0x00]);
}

#[test]
fn rtsp_build_sdp_contents() {
    let sdp = restream::build_sdp(42, "cam1", "main");
    assert!(sdp.contains("m=video 0 RTP/AVP 96"));
    assert!(sdp.contains("a=rtpmap:96 H264/90000"));
    assert!(sdp.contains("a=fmtp:96 packetization-mode=1"));
    assert!(sdp.contains("m=audio 0 RTP/AVP 97"));
    assert!(sdp.contains("a=rtpmap:97 MPEG4-GENERIC/16000/1"));
    assert!(sdp.contains("mode=AAC-hbr"));
    assert!(sdp.contains("config=1388"));
    assert!(sdp.contains("a=range:npt=now-"));
    assert!(sdp.contains("a=control:*"));
    assert!(sdp.ends_with("\r\n"), "CRLF line endings");
    assert!(!sdp.contains('\n') || !sdp.replace("\r\n", "").contains('\n'));
}

#[test]
fn rtsp_response_bytes() {
    let r = restream::response_bytes(
        200,
        "OK",
        "3",
        &[("Session", "abc;timeout=60".to_string())],
        None,
    );
    let s = String::from_utf8(r).unwrap();
    assert!(s.starts_with("RTSP/1.0 200 OK\r\n"));
    assert!(s.contains("CSeq: 3\r\n"));
    assert!(s.contains("Session: abc;timeout=60\r\n"));
    assert!(s.ends_with("\r\n\r\n"));

    let body = b"hello";
    let r = restream::response_bytes(
        200,
        "OK",
        "1",
        &[("Content-Type", "application/sdp".to_string())],
        Some(body),
    );
    let s = String::from_utf8_lossy(&r).to_string();
    assert!(s.contains("Content-Length: 5\r\n"));
    assert!(s.ends_with("\r\n\r\nhello"));
}

// ---------------------------------------------------------------------------
// Optional e2e: real ffmpeg → mpegts pipe → TsDemuxer. Skipped (passes
// trivially) when the ffmpeg binary is not present.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_ffmpeg_mpegts_pipe_demux() {
    use tokio::io::AsyncReadExt;
    use tokio::process::Command;

    let ffmpeg = std::path::Path::new("/home/herdr/bin/ffmpeg");
    if !ffmpeg.exists() {
        eprintln!("skipping e2e: {} not found", ffmpeg.display());
        return;
    }

    let mut child = Command::new(ffmpeg)
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc=size=320x240:rate=15",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:sample_rate=16000",
            "-t",
            "2",
            "-map",
            "0:v:0",
            "-map",
            "1:a:0",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-g",
            "15",
            "-c:a",
            "aac",
            "-ar",
            "16000",
            "-ac",
            "1",
            "-b:a",
            "32k",
            "-f",
            "mpegts",
            "pipe:1",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn ffmpeg");

    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut demux = TsDemuxer::new();
    let mut buf = vec![0u8; TS * 64];
    let mut video = 0u64;
    let mut keyframes = 0u64;
    let mut audio = 0u64;
    loop {
        let n = stdout.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        for chunk in buf[..n].as_chunks::<TS>().0 {
            let pkt: [u8; TS] = *chunk;
            for f in demux.push_packet(pkt) {
                match f {
                    TapFrame::Video { key, .. } => {
                        video += 1;
                        if key {
                            keyframes += 1;
                        }
                    }
                    TapFrame::Audio { .. } => audio += 1,
                }
            }
        }
    }
    let status = child.wait().await.expect("wait");
    assert!(status.success(), "ffmpeg exited successfully");

    eprintln!("e2e: video={video} keyframes={keyframes} audio={audio}");
    assert!(video > 0, "expected video frames from ffmpeg");
    assert!(keyframes >= 1, "expected at least one keyframe (-g 15)");
    assert!(audio > 0, "expected audio frames from ffmpeg");
}
