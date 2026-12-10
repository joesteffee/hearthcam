//! Scratch diagnostic: decrypt /tmp/pkts.txt (hex, one SRTP datagram per line),
//! reassemble Annex-B, write /tmp/out.h264.
use homecore_hap::srtp::{SrtpSession, SrtpSuite};

fn main() {
    let Ok(text) = std::fs::read_to_string("/tmp/pkts.txt") else {
        eprintln!("no capture");
        return;
    };
    let raw: Vec<Vec<u8>> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            (0..l.len() / 2)
                .map(|i| u8::from_str_radix(&l[i * 2..i * 2 + 2], 16).unwrap())
                .collect()
        })
        .collect();
    let mut best: Option<(usize, Vec<Vec<u8>>)> = None;
    for roc in 0..8u32 {
        let mut s = SrtpSession::new(SrtpSuite::AesCm128HmacSha180, [0x11u8; 16], &[0x22u8; 14]);
        s.set_rollover_counter(roc);
        let mut ok = 0;
        let mut pls = Vec::new();
        for pkt in &raw {
            let mut p = pkt.clone();
            if s.decrypt_rtp(&mut p).unwrap_or(false) {
                ok += 1;
            } else {
                break;
            }
            let off = 12 + ((p[0] & 0x0f) as usize) * 4 + if p[0] & 0x10 != 0 { 4 } else { 0 };
            let end = p.len().saturating_sub(10);
            if off < end {
                pls.push(p[off..end].to_vec());
            }
        }
        if best.as_ref().is_none_or(|(b, _)| ok > *b) {
            best = Some((ok, pls));
        }
    }
    let (ok, pls) = best.expect("candidate");
    let mut out: Vec<u8> = Vec::new();
    for pl in &pls {
        let t = pl[0] & 0x1f;
        match t {
            24 => {
                let mut i = 1;
                while i + 2 <= pl.len() {
                    let len = u16::from_be_bytes([pl[i], pl[i + 1]]) as usize;
                    if i + 2 + len > pl.len() {
                        break;
                    }
                    out.extend_from_slice(&[0, 0, 0, 1]);
                    out.extend_from_slice(&pl[i + 2..i + 2 + len]);
                    i += 2 + len;
                }
            }
            28 => {
                if pl.len() > 2 && pl[1] & 0x80 != 0 {
                    out.extend_from_slice(&[0, 0, 0, 1]);
                    let hdr = (pl[0] & 0xe0) | (pl[1] & 0x1f);
                    out.push(hdr);
                }
                out.extend_from_slice(&pl[2..]);
            }
            0..=23 | 25..=27 => {
                out.extend_from_slice(&[0, 0, 0, 1]);
                out.extend_from_slice(pl);
            }
            _ => {}
        }
    }
    std::fs::write("/tmp/out.h264", &out).unwrap();
    println!("authenticated {ok}/{} packets, wrote {} bytes", raw.len(), out.len());
}
