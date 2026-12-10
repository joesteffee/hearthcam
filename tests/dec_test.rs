//! Decrypts a captured SRTP session and asserts the bitstream is usable.
//!
//! The capture in /tmp/pkts.txt is produced by /root/hapctl/verify.sh on Tower
//! (HAP pair-setup + 0x118/0x117, then plain UDP capture on the video port).
//! The test is skipped when the capture is absent so CI stays hermetic.

use homecore_hap::srtp::{SrtpSession, SrtpSuite};

fn load(path: &str) -> Option<Vec<Vec<u8>>> {
    let text = std::fs::read_to_string(path).ok()?;
    let pkts: Vec<Vec<u8>> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            (0..l.len() / 2)
                .map(|i| u8::from_str_radix(&l[i * 2..i * 2 + 2], 16).unwrap())
                .collect()
        })
        .collect();
    (!pkts.is_empty()).then_some(pkts)
}

#[test]
fn captured_srtp_decrypts_to_h264_starting_with_parameter_sets() {
    let Some(pkts) = load("/tmp/pkts.txt") else {
        eprintln!("no capture at /tmp/pkts.txt — skipping");
        return;
    };

    // Sequence numbers are 16-bit and start at a random value, so a capture can
    // begin after one or more wraps. Try each plausible ROC and keep the one
    // that authenticates the most packets.
    let mut best: Option<(usize, Vec<u8>)> = None;
    for roc in 0..4u32 {
        let mut s = SrtpSession::new(SrtpSuite::AesCm128HmacSha180, [0x11u8; 16], &[0x22u8; 14]);
        s.set_rollover_counter(roc);
        let mut ok = 0usize;
        let mut first_types = Vec::new();
    
        for p in &pkts {
            let mut c = p.clone();
            if !s.decrypt_rtp(&mut c).unwrap() {
                continue;
            }
            ok += 1;
            if first_types.len() < 64 {
                let off =
                    12 + ((c[0] & 0x0f) as usize) * 4 + if c[0] & 0x10 != 0 { 4 } else { 0 };
                let end = c.len().saturating_sub(10);
                if off < end {
                    let t = c[off] & 0x1f;
                    first_types.push(if t == 28 { c[off + 1] & 0x1f } else { t });
                }
            }
        }
        if best.as_ref().is_none_or(|(b, _)| ok > *b) {
            best = Some((ok, first_types));
        }
    }
    let (ok, first_types) = best.expect("at least one ROC candidate");
    println!("authenticated {ok}/{} packets; first NAL types {first_types:?}", pkts.len());
    assert_eq!(ok, pkts.len(), "every captured packet must authenticate");
    let pos = |want: u8| first_types.iter().position(|t| *t == want);
    let (sps, pps, idr) = (pos(7), pos(8), pos(5));
    assert!(
        sps.is_some() && pps.is_some(),
        "capture must contain parameter sets, got {first_types:?}"
    );
    if let Some(idr) = idr {
        assert!(
            sps.unwrap() < idr && pps.unwrap() < idr,
            "SPS/PPS must precede the first IDR so a decoder can start: {first_types:?}"
        );
    }
}
