//! H.264 RTP packetization helpers (RFC 6184) — the shared keystone used by
//! the RTSP restream server and the HomeKit camera packetizer.
//!
//! Packetization returns *payloads only* (12-byte RTP headers are added by
//! each session with its own seq/timestamp/SSRC/marker decisions).

/// Default dynamic payload type for H.264 video.
pub const PT_VIDEO: u8 = 96;
/// Default dynamic payload type for AAC audio.
pub const PT_AUDIO: u8 = 97;
/// Conventional RTP payload size ceiling (fits typical 1500-byte MTU).
pub const DEFAULT_MTU: usize = 1400;

/// NAL unit type: low 5 bits of the first Annex-B NAL byte.
pub fn nal_unit_type(nal: &[u8]) -> u8 {
    nal.first().map(|b| b & 0x1f).unwrap_or(0)
}

/// Forbidden-zero-bit check (should be 0 in well-formed streams).
pub fn nal_has_forbidden_bit(nal: &[u8]) -> bool {
    nal.first().map(|b| b & 0x80 != 0).unwrap_or(false)
}

/// IDR slice (type 5) — the keyframe payload.
pub fn is_idr(nal: &[u8]) -> bool {
    nal_unit_type(nal) == 5
}

/// SPS (type 7).
pub fn is_sps(nal: &[u8]) -> bool {
    nal_unit_type(nal) == 7
}

/// PPS (type 8).
pub fn is_pps(nal: &[u8]) -> bool {
    nal_unit_type(nal) == 8
}

/// True for the NALs a decoder needs to start playback (SPS/PPS/IDR).
pub fn is_config_or_key(nal: &[u8]) -> bool {
    matches!(nal_unit_type(nal), 5 | 7 | 8)
}

/// Build a 12-byte RTP header (V=2, P=0, X=0, CC=0).
pub fn rtp_header(payload_type: u8, marker: bool, timestamp: u32, ssrc: u32, seq: u16) -> [u8; 12] {
    let mut h = [0u8; 12];
    h[0] = 0x80;
    h[1] = (payload_type & 0x7f) | if marker { 0x80 } else { 0x00 };
    h[2..4].copy_from_slice(&seq.to_be_bytes());
    h[4..8].copy_from_slice(&timestamp.to_be_bytes());
    h[8..12].copy_from_slice(&ssrc.to_be_bytes());
    h
}

/// Packetize one Annex-B NAL unit (no start code) into RTP payloads per
/// RFC 6184: a single-NAL packet when `12 + nal.len() <= mtu`, otherwise
/// FU-A fragmentation (FU indicator + FU header + chunk).
///
/// Returns payloads only. Callers prepend [`rtp_header`] with their own
/// seq/timestamp/SSRC and set the marker bit on the last packet of an access
/// unit. Empty input yields no packets.
pub fn h264_nal_to_rtp_payloads(nal: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    if nal.is_empty() {
        return Vec::new();
    }
    let header_len = 12;
    let max_payload = mtu.saturating_sub(header_len);
    debug_assert!(max_payload >= 4, "MTU too small for RTP");
    if nal.len() + header_len <= mtu || nal.len() < 3 {
        // Fits, or too small to fragment meaningfully: send as-is.
        return vec![nal.to_vec()];
    }
    let nri = nal[0] & 0x60;
    let fu_indicator = nri | 28; // type 28 = FU-A
    let nal_type = nal_unit_type(nal) & 0x1f;
    let chunk = max_payload - 2; // FU indicator + FU header overhead
    let mut out = Vec::new();
    let mut first = true;
    let mut i = 1usize;
    while i < nal.len() {
        let end = (i + chunk).min(nal.len());
        let last = end >= nal.len();
        let mut fu_header = nal_type;
        if first {
            fu_header |= 0x80; // S
        }
        if last {
            fu_header |= 0x40; // E
        }
        let mut pkt = Vec::with_capacity(2 + end - i);
        pkt.push(fu_indicator);
        pkt.push(fu_header);
        pkt.extend_from_slice(&nal[i..end]);
        out.push(pkt);
        first = false;
        i = end;
    }
    out
}

/// Packetize a whole access unit (several NALs, e.g. SPS+PPS+IDR) into RTP
/// payloads in order. Marker-bit placement is the caller's decision; this
/// returns payloads only.
pub fn h264_au_to_rtp_payloads(nals: &[Vec<u8>], mtu: usize) -> Vec<Vec<u8>> {
    nals.iter()
        .flat_map(|nal| h264_nal_to_rtp_payloads(nal, mtu))
        .collect()
}

/// Reassemble an FU-A sequence back into the original NAL (test/debug helper
/// and useful for loopback validation). Panics on inconsistent input is not
/// performed; malformed sequences yield `None`.
pub fn rtp_payloads_to_nal(payloads: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut it = payloads.iter();
    let first = it.next()?;
    if first.len() < 2 {
        return None;
    }
    if first[1] & 0x80 == 0 {
        return None; // not an FU-A start
    }
    let mut nal = vec![(first[0] & 0xe0) | (first[1] & 0x1f)];
    nal.extend_from_slice(&first[2..]);
    for p in it {
        if p.len() < 2 {
            return None;
        }
        if p[1] & 0x40 != 0 && p[1] & 0x80 != 0 && nal.len() > 2 {
            // E bit on a non-first packet: accept as final chunk below.
        }
        nal.extend_from_slice(&p[2..]);
        if p[1] & 0x40 != 0 {
            break; // end of fragmentation
        }
    }
    Some(nal)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nal(type_: u8, len: usize) -> Vec<u8> {
        let mut v = vec![0x60 | (type_ & 0x1f)]; // NRI=11, f=0, type in low 5 bits
        v.resize(len, 0xab);
        v
    }

    #[test]
    fn nal_classification() {
        assert!(is_sps(&nal(7, 20)));
        assert!(is_pps(&nal(8, 10)));
        assert!(is_idr(&nal(5, 100)));
        assert!(!is_idr(&nal(1, 100)));
        assert!(is_config_or_key(&nal(7, 20)));
        assert!(!nal_has_forbidden_bit(&nal(5, 10)));
    }

    #[test]
    fn single_nal_passthrough() {
        let n = nal(1, 100);
        let out = h264_nal_to_rtp_payloads(&n, DEFAULT_MTU);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], n);
        // Exactly-at-boundary NAL is still single-packet.
        let exact = nal(1, DEFAULT_MTU - 12);
        assert_eq!(h264_nal_to_rtp_payloads(&exact, DEFAULT_MTU).len(), 1);
        assert!(h264_nal_to_rtp_payloads(&[], DEFAULT_MTU).is_empty());
    }

    #[test]
    fn fu_a_fragmentation_roundtrip() {
        let n = nal(5, 5000);
        let out = h264_nal_to_rtp_payloads(&n, DEFAULT_MTU);
        assert!(out.len() > 1);
        for p in &out {
            assert!(p.len() + 12 <= DEFAULT_MTU, "payload exceeds MTU budget");
            assert_eq!(p[0] & 0x1f, 28, "FU-A type");
            assert_eq!(p[0] & 0xe0, n[0] & 0xe0, "NRI preserved");
        }
        assert_eq!(out[0][1] & 0x80, 0x80, "S bit on first");
        assert_eq!(out[0][1] & 0x40, 0, "E bit off first");
        assert_eq!(out.last().unwrap()[1] & 0x40, 0x40, "E bit on last");
        for p in &out[1..out.len() - 1] {
            assert_eq!(p[1] & 0xc0, 0, "middle packets have neither S nor E");
        }
        let rebuilt = rtp_payloads_to_nal(&out).unwrap();
        assert_eq!(rebuilt, n);
    }

    #[test]
    fn au_packetization_order() {
        let sps = nal(7, 20);
        let pps = nal(8, 10);
        let idr = nal(5, 3000);
        let out = h264_au_to_rtp_payloads(&[sps.clone(), pps.clone(), idr.clone()], DEFAULT_MTU);
        assert_eq!(
            out.len(),
            1 + 1 + h264_nal_to_rtp_payloads(&idr, DEFAULT_MTU).len()
        );
        assert_eq!(out[0], sps);
        assert_eq!(out[1], pps);
    }

    #[test]
    fn rtp_header_bytes() {
        let h = rtp_header(96, true, 0x1122_3344, 0xaabb_ccdd, 0x0102);
        assert_eq!(h[0], 0x80);
        assert_eq!(h[1], 0x80 | 96);
        assert_eq!(&h[2..4], &[0x01, 0x02]);
        assert_eq!(&h[4..8], &[0x11, 0x22, 0x33, 0x44]);
        assert_eq!(&h[8..12], &[0xaa, 0xbb, 0xcc, 0xdd]);
        let h2 = rtp_header(97, false, 0, 0, 0xffff);
        assert_eq!(h2[1] & 0x80, 0);
        assert_eq!(&h2[2..4], &[0xff, 0xff]);
    }
}
