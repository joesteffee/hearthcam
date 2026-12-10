//! RTSP ingest taps: one ffmpeg process per (camera, stream) that copies
//! video and transcodes/wraps audio into MPEG-TS on a pipe; the TS is
//! demuxed in Rust and published as [`crate::TapFrame`]s on the [`TapHub`].
//!
//! Reference command shape:
//!
//! ```text
//! {ffmpeg_bin} -hide_banner -loglevel warning -rtsp_transport tcp \
//!   -i {url} -map 0:v:0 -map 0:a? \
//!   -c:v copy -c:a aac -ar 16000 -ac 1 -b:a 32k \
//!   -f mpegts pipe:1
//! ```
//!
//! (Audio: Reolink sources are AAC; TRENDnet sources have no audio track —
//! `-map 0:a?` tolerates that. Resampling to 16k mono AAC keeps the HomeKit
//! listen-in path simple; restream consumers get whatever AAC comes out.)
//!
//! TS demuxing (188-byte packets):
//! - PID 0 PAT → PMT PID; PMT: `stream_type` 0x1b = H.264 video PID,
//!   0x24 = HEVC video PID (Reolink main streams), 0x0f = AAC audio PID.
//! - PES reassembly across TS packets; strip PES headers to get Annex-B
//!   (video) / raw AAC AUs (audio).
//! - Classify video NALs with [`crate::rtp`] helpers; `key` = IDR (type 5).
//! - PTS from PES (33-bit, 90kHz) → millis.
//! - Tolerate discontinuities and CC errors; on ffmpeg exit, respawn with
//!   exponential backoff (1s..60s).
//!
//! The recorder is a *separate* ffmpeg process (two connections per camera —
//! intentional: Scrypted does the same, and it isolates restart storms).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::Command;

use crate::rtp::is_idr;
use crate::ShutdownRx;
use crate::{StreamKey, TapFrame};

/// Broadcast hub of camera frames keyed by `(camera, tier)` ([`StreamKey`]).
///
/// The hub is a single global broadcast — one tap task per (camera, stream)
/// publishes, and consumers (RTSP restream, HomeKit) filter on the key
/// because the camera/tier a frame came from is lost at the demuxer. Frames
/// are delivered as `(StreamKey, TapFrame)` pairs.
///
/// Implementation: tokio broadcast channel. `publish` drops frames when no
/// (SPS, PPS) NAL units as the camera last sent them.
pub type SpsPps = (Vec<u8>, Vec<u8>);

/// Latest SPS/PPS per stream key, shared between all subscribers.
type ConfigCache = std::sync::Arc<std::sync::Mutex<std::collections::HashMap<StreamKey, SpsPps>>>;

/// subscriber keeps up (lagging receivers get `RecvError::Lagged` and resync).
#[derive(Clone)]
pub struct TapHub {
    tx: tokio::sync::broadcast::Sender<(StreamKey, TapFrame)>,
    /// Shared cache of the latest SPS/PPS NAL units per stream key.
    /// New subscribers can request these immediately instead of waiting
    /// for the camera to send them again (which can be 30-60 seconds).
    config_cache: ConfigCache,
}

impl TapHub {
    /// New hub with the given lag capacity.
    pub fn new(capacity: usize) -> Self {
        let (tx, _rx) = tokio::sync::broadcast::channel(capacity);
        Self {
            tx,
            config_cache: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
        }
    }

    /// Subscribe to the frame stream.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<(StreamKey, TapFrame)> {
        self.tx.subscribe()
    }

    /// Publish one frame under a stream key (no-op when there are no
    /// subscribers or a receiver is lagging).
    pub fn publish(&self, key: StreamKey, frame: TapFrame) {
        // Cache SPS/PPS as they arrive so new subscribers can get them
        // immediately without waiting for the camera to re-send.
        if let TapFrame::Video { nal, .. } = &frame {
            if crate::rtp::is_sps(nal) || crate::rtp::is_pps(nal) {
                if let Ok(mut cache) = self.config_cache.lock() {
                    let entry = cache
                        .entry(key.clone())
                        .or_insert_with(|| (Vec::new(), Vec::new()));
                    if crate::rtp::is_sps(nal) {
                        entry.0 = nal.clone();
                    } else {
                        entry.1 = nal.clone();
                    }
                }
            }
        }
        // Ignore send errors: no subscribers, or a lagging receiver — the
        // frame is dropped for everyone; lagging consumers resync on the
        // next keyframe (they see RecvError::Lagged and continue).
        let _ = self.tx.send((key, frame));
    }

    /// Get the cached SPS and PPS for a stream key, if available.
    /// Returns `(sps, pps)` where either may be empty if not yet seen.
    pub fn get_config(&self, key: &StreamKey) -> (Vec<u8>, Vec<u8>) {
        if let Ok(cache) = self.config_cache.lock() {
            cache.get(key).cloned().unwrap_or_default()
        } else {
            (Vec::new(), Vec::new())
        }
    }
}

/// TS packet size.
const TS_SIZE: usize = 188;
/// Sync byte at the start of every MPEG-TS packet.
const TS_SYNC: u8 = 0x47;
/// Guard: drop a PES reassembly buffer larger than this (desync recovery).
const MAX_PES_BYTES: usize = 8 * 1024 * 1024;

/// PES reassembly state for one PID.
#[derive(Default)]
struct PesBuf {
    /// Accumulated packet bytes starting at the PES start code.
    buf: Vec<u8>,
    /// Bytes of PES header consumed before the elementary payload.
    header_len: usize,
    /// Total PES packet length (6 + `PES_packet_length`), or 0 when unknown.
    required: usize,
    /// Presentation timestamp in milliseconds, once parsed.
    pts_ms: Option<u64>,
}

/// Pure MPEG-TS demuxer: feed 188-byte packets, get [`TapFrame`]s back.
///
/// Separated from the process plumbing so it can be unit-tested with
/// synthetic packets (see `tests/media.rs`). Handles:
/// - PAT (PID 0) → PMT PID; PMT → video PID (stream_type 0x1b for H.264,
///   0x24 for HEVC) and AAC audio PID (stream_type 0x0f). A PAT pointing at a *different* PMT
///   PID resets the demuxer state (re-sync).
/// - PES reassembly across TS packets (PUSI flush semantics, PES header,
///   33-bit 90 kHz PTS → ms). PES payloads carry NO pointer_field — that
///   exists only in PSI sections (PAT/PMT).
/// - Adaptation-field handling and continuity-counter error tolerance
///   (logged, never fatal).
///
/// Assumptions (documented per task contract):
/// - PAT/PMT sections fit in a single TS packet (true for single-program
///   streams; ffmpeg's muxer complies).
/// - Each completed audio PES payload is one AAC access unit (the normal
///   case for ffmpeg's `-c:a aac` in MPEG-TS).
pub struct TsDemuxer {
    pmt_pid: Option<u16>,
    video_pid: Option<u16>,
    /// True when the PMT declared the video PID as `stream_type` 0x24 (HEVC).
    /// The tap copies video, so HEVC cameras publish HEVC NALs; the HomeKit
    /// pump transcodes them and the restream re-tags them (`H265` in SDP).
    pub video_is_hevc: bool,
    audio_pid: Option<u16>,
    /// Expected next continuity counter per PID (for error logging only).
    cc: HashMap<u16, u8>,
    pes: HashMap<u16, PesBuf>,
}

impl Default for TsDemuxer {
    fn default() -> Self {
        Self::new()
    }
}

impl TsDemuxer {
    /// Fresh demuxer (no PAT seen yet — packets are ignored until the PMT
    /// is known).
    pub fn new() -> Self {
        Self {
            pmt_pid: None,
            video_pid: None,
            video_is_hevc: false,
            audio_pid: None,
            cc: HashMap::new(),
            pes: HashMap::new(),
        }
    }

    /// Feed one 188-byte TS packet; returns any frames completed by it.
    pub fn push_packet(&mut self, pkt: [u8; TS_SIZE]) -> Vec<TapFrame> {
        let mut out = Vec::new();
        if pkt[0] != TS_SYNC {
            tracing::warn!("ts: lost sync (no 0x47) — dropping packet");
            return out;
        }
        let pid = u16::from(pkt[1] & 0x1f) << 8 | u16::from(pkt[2]);
        let pusi = pkt[1] & 0x40 != 0;
        let afc = (pkt[3] >> 4) & 0x03;
        let cc = pkt[3] & 0x0f;

        // Payload extraction (adaptation field handling). Per ISO 13818-1
        // the payload starts at 4 + 1 + adaptation_field_length.
        let mut start = 4usize;
        if afc == 0x02 || afc == 0x03 {
            let af_total = usize::from(pkt[4]) + 1; // length byte + adaptation bytes
            if afc == 0x02 || 4 + af_total >= TS_SIZE {
                return out; // adaptation only, or corrupt: nothing to do
            }
            start = 4 + af_total;
        }
        if start >= TS_SIZE {
            return out;
        }
        let payload = &pkt[start..];

        // Continuity check: log mismatches, process the payload anyway
        // (dropping it would corrupt the following packets' expectations).
        match self.cc.get(&pid) {
            Some(&expected) if expected != cc => {
                tracing::debug!(pid, expected, got = cc, "ts: continuity error");
            }
            _ => {}
        }
        // Only advance the expected counter for packets that actually carry
        // payload: adaptation-only packets do not increment the CC.
        let has_payload = afc == 0x01 || afc == 0x03;
        if has_payload {
            self.cc.insert(pid, (cc + 1) & 0x0f);
        }

        if pid == 0 {
            self.handle_pat(payload, &mut out);
        } else if Some(pid) == self.pmt_pid {
            self.handle_pmt(payload);
        } else if Some(pid) == self.video_pid || Some(pid) == self.audio_pid {
            self.handle_pes(pid, pusi, payload, &mut out);
        }
        out
    }

    /// PAT: learn the PMT PID; reset stream state when it changes.
    fn handle_pat(&mut self, payload: &[u8], _out: &mut Vec<TapFrame>) {
        let pointer = usize::from(payload[0]);
        let t = &payload[1 + pointer..];
        if t.len() < 12 || t[0] != 0x00 {
            return;
        }
        let section_len = (usize::from(t[1] & 0x0f) << 8) | usize::from(t[2]);
        // The section ends 3 + section_len bytes in; the trailing 4 bytes
        // (CRC) are NOT part of the program loop. Clamp to what we have —
        // never parse packet padding or the next packet's bytes as entries.
        let end = (3 + section_len).saturating_sub(4).min(t.len());
        let mut pos = 8; // table_id..last_section_number = 8 bytes
        while pos + 4 <= end {
            let program_number = u16::from(t[pos]) << 8 | u16::from(t[pos + 1]);
            let prog_pid = u16::from(t[pos + 2] & 0x1f) << 8 | u16::from(t[pos + 3]);
            if program_number != 0 && self.pmt_pid != Some(prog_pid) {
                tracing::info!(pmt_pid = prog_pid, "ts: PAT updated PMT PID");
                self.reset_streams();
                self.pmt_pid = Some(prog_pid);
            }
            pos += 4;
        }
    }

    /// PMT: learn video/audio PIDs by stream_type.
    fn handle_pmt(&mut self, payload: &[u8]) {
        let pointer = usize::from(payload[0]);
        let t = &payload[1 + pointer..];
        if t.len() < 12 || t[0] != 0x02 {
            return;
        }
        let section_len = (usize::from(t[1] & 0x0f) << 8) | usize::from(t[2]);
        // Exclude the trailing 4-byte CRC from the ES loop range (see PAT).
        let end = (3 + section_len).saturating_sub(4).min(t.len());
        if end < 12 {
            return;
        }
        // program_number(2) version(1) sec(1) last(1) PCR_pid(2) info_len(2)
        let info_len = (usize::from(t[10] & 0x0f) << 8) | usize::from(t[11]);
        let mut pos = 12 + info_len;
        while pos + 5 <= end {
            let stream_type = t[pos];
            let es_pid = u16::from(t[pos + 1] & 0x1f) << 8 | u16::from(t[pos + 2]);
            let es_info_len = (usize::from(t[pos + 3] & 0x0f) << 8) | usize::from(t[pos + 4]);
            match stream_type {
                // 0x1b = H.264, 0x24 = HEVC. HEVC cameras (Reolink main
                // streams) are tapped with `-c:v copy`, so their PMT says
                // 0x24; only recognising 0x1b silently produced zero video
                // frames for them, which also starved the HomeKit
                // H.265→H.264 transcoder.
                0x1b | 0x24 => {
                    if self.video_pid != Some(es_pid) {
                        self.reset_streams();
                    }
                    self.video_pid = Some(es_pid);
                    self.video_is_hevc = stream_type == 0x24;
                }
                0x0f => self.audio_pid = Some(es_pid),
                _ => {}
            }
            pos += 5 + es_info_len;
        }
    }

    /// Clear per-stream PID knowledge and PES buffers (PAT/PMT change).
    fn reset_streams(&mut self) {
        self.video_pid = None;
        self.audio_pid = None;
        self.video_is_hevc = false;
        self.pes.clear();
    }

    /// PES reassembly for a known video/audio PID.
    fn handle_pes(&mut self, pid: u16, pusi: bool, payload: &[u8], out: &mut Vec<TapFrame>) {
        let entry = self.pes.entry(pid).or_default();
        if pusi && !entry.buf.is_empty() {
            // Previous PES never completed (truncated): flush what we have.
            Self::flush_pes(pid, entry, self.video_pid == Some(pid), out);
            // NOTE: PES payloads in MPEG-TS carry NO pointer_field (unlike
            // PSI sections); the PES start code begins at payload[0].
        }
        entry.buf.extend_from_slice(payload);

        // Parse the PES header once we have the fixed 9 bytes.
        if entry.header_len == 0 && entry.buf.len() >= 9 {
            let b = &entry.buf;
            if b[0] != 0 || b[1] != 0 || b[2] != 1 {
                tracing::warn!(pid, "ts: PES without start code — resyncing");
                entry.buf.clear();
                return;
            }
            let stream_id = b[3];
            let is_audio_stream = stream_id == 0xc0 || stream_id == 0xcb;
            if !is_audio_stream && stream_id != 0xe0 && !matches!(stream_id, 0xbd..=0xbf) {
                tracing::debug!(pid, stream_id, "ts: unexpected PES stream_id");
            }
            let pkt_len = (usize::from(b[4]) << 8) | usize::from(b[5]);
            entry.required = if pkt_len == 0 { 0 } else { 6 + pkt_len };
            let flags = b[7];
            if flags >> 6 >= 0b10 && b.len() >= 14 {
                // PTS present ('10' or '11' in the two high bits).
                entry.pts_ms = Some(parse_pts_33(&b[9..14]) / 90);
            }
            entry.header_len = 9 + usize::from(b[8]);
        }

        if entry.buf.len() > MAX_PES_BYTES {
            tracing::warn!(
                pid,
                len = entry.buf.len(),
                "ts: PES buffer overflow — dropping"
            );
            entry.buf.clear();
            entry.header_len = 0;
            entry.required = 0;
            return;
        }

        // Complete when we have the declared PES packet length.
        if entry.header_len != 0 && entry.required != 0 && entry.buf.len() >= entry.required {
            Self::flush_pes(pid, entry, self.video_pid == Some(pid), out);
        }
    }

    /// Emit frames from a completed (or truncated) PES and reset the buffer.
    fn flush_pes(pid: u16, entry: &mut PesBuf, is_video: bool, out: &mut Vec<TapFrame>) {
        let pts_ms = entry.pts_ms.unwrap_or(0);
        let header_len = entry.header_len;
        // Truncate to the declared PES packet length when known: TS packet
        // stuffing beyond the PES end (zero padding or adaptation fillers
        // counted into the buffer) must not leak into the emitted frame.
        // When the length is unknown (0, e.g. ffmpeg video PES), take all.
        let end = if entry.required != 0 {
            entry.required.min(entry.buf.len())
        } else {
            entry.buf.len()
        };
        let payload = &entry.buf[header_len.min(end)..end];
        if is_video {
            for nal in split_annexb(payload) {
                out.push(TapFrame::Video {
                    nal: nal.to_vec(),
                    key: is_idr(nal),
                    pts_ms,
                });
            }
        } else if !payload.is_empty() {
            // One AAC access unit per completed audio PES (documented
            // assumption; ffmpeg's mpegts muxer emits exactly this shape).
            out.push(TapFrame::Audio {
                aac: payload.to_vec(),
                pts_ms,
            });
        }
        let _ = pid;
        entry.buf.clear();
        entry.header_len = 0;
        entry.required = 0;
        entry.pts_ms = None;
    }
}

/// Split an Annex-B payload (start codes allowed) into bare NAL units.
///
/// A NAL never begins with a zero byte (RBSP emulation prevention), so for
/// `00 00 00 01` the extra zero belongs to the prefix.
fn split_annexb(payload: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let n = payload.len();
    let mut i = 0;
    // Find the first 00 00 01.
    while i + 2 < n && !(payload[i] == 0 && payload[i + 1] == 0 && payload[i + 2] == 1) {
        i += 1;
    }
    if i + 2 >= n {
        return out;
    }
    let mut start = i + 3;
    while start < n {
        // Find the next start code.
        let mut j = start;
        while j + 2 < n && !(payload[j] == 0 && payload[j + 1] == 0 && payload[j + 2] == 1) {
            j += 1;
        }
        if j + 2 >= n {
            break; // no further start code: rest belongs to current NAL
        }
        // Trim trailing zeros that belong to the next start code's prefix.
        let mut end = j;
        while end > start && payload[end - 1] == 0 {
            end -= 1;
        }
        if end > start {
            out.push(&payload[start..end]);
        }
        start = j + 3;
    }
    // Trailing NAL without a following start code.
    if start < n {
        let mut end = n;
        while end > start && payload[end - 1] == 0 {
            end -= 1;
        }
        if end > start {
            out.push(&payload[start..end]);
        }
    }
    out
}

/// Parse a 33-bit PTS/DTS from its 5 PES bytes (90 kHz).
///
/// ISO 13818-1 layout: byte0 = `0010 PPP 1` (P32..P30), byte1 = P29..P22,
/// byte2 = `PPPPPPP1` (P21..P15), byte3 = P14..P7, byte4 = `PPPPPPP1`
/// (P6..P0). The trailing `1`s are marker bits, masked off below.
fn parse_pts_33(b: &[u8]) -> u64 {
    ((u64::from(b[0]) & 0x0e) << 29)
        | (u64::from(b[1]) << 22)
        | ((u64::from(b[2]) & 0xfe) << 14)
        | (u64::from(b[3]) << 7)
        | (u64::from(b[4]) >> 1)
}

/// Outcome of one ffmpeg tap run.
enum RunOutcome {
    /// ffmpeg exited / stdout hit EOF.
    Exited,
    /// Shutdown signalled while running.
    Shutdown,
    /// Spawn or read failure.
    Failed(anyhow::Error),
}

/// Run one tap until shutdown: spawn ffmpeg, demux TS from its stdout,
/// publish frames to `hub`. `tokio::spawn` per (camera, stream).
///
/// On ffmpeg exit the child is reaped and the tap respawns with exponential
/// backoff (1s doubling to 60s; the backoff resets after a run that lasted
/// more than 30s). Shutdown kills the child and returns `Ok(())`.
pub async fn run_tap(
    camera: String,
    tier: String,
    url: String,
    ffmpeg_bin: String,
    hub: TapHub,
    mut shutdown: ShutdownRx,
) -> Result<()> {
    let mut backoff = Duration::from_secs(1);
    loop {
        // Already shutting down?
        match shutdown.try_recv() {
            Ok(()) | Err(tokio::sync::broadcast::error::TryRecvError::Closed) => return Ok(()),
            _ => {}
        }
        let started = Instant::now();
        match run_one_tap(&camera, &tier, &url, &ffmpeg_bin, &hub, &mut shutdown).await {
            RunOutcome::Shutdown => return Ok(()),
            RunOutcome::Exited => {
                tracing::warn!(camera, tier, "tap: ffmpeg exited, respawning");
            }
            RunOutcome::Failed(e) => {
                tracing::warn!(camera, tier, error = %e, "tap: failed, respawning");
            }
        }
        // Long-lived runs reset the backoff (a crash loop backs off, a
        // nightly disconnect does not).
        if started.elapsed() > Duration::from_secs(30) {
            backoff = Duration::from_secs(1);
        }
        tracing::debug!(camera, tier, ?backoff, "tap: backoff before respawn");
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = shutdown.recv() => return Ok(()),
        }
        backoff = (backoff * 2).min(Duration::from_secs(60));
    }
}

/// One ffmpeg session: pump TS packets into the demuxer until EOF, shutdown,
/// or error. Kills and reaps the child on every exit path.
async fn run_one_tap(
    camera: &str,
    tier: &str,
    url: &str,
    ffmpeg_bin: &str,
    hub: &TapHub,
    shutdown: &mut ShutdownRx,
) -> RunOutcome {
    let mut child = match Command::new(ffmpeg_bin)
        .args([
            "-hide_banner",
            "-loglevel",
            "warning",
            "-rtsp_transport",
            "tcp",
            "-i",
            url,
            "-map",
            "0:v:0",
            "-map",
            "0:a?",
            "-c:v",
            "copy",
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
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return RunOutcome::Failed(
                anyhow::Error::new(e).context(format!("spawning {ffmpeg_bin} for {camera}/{tier}")),
            );
        }
    };

    // Drain ffmpeg's stderr into the tracing log (loglevel warning output).
    if let Some(stderr) = child.stderr.take() {
        let camera = camera.to_string();
        let tier = tier.to_string();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr);
            let mut line = String::new();
            loop {
                line.clear();
                match lines.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let s = line.trim_end();
                        if !s.is_empty() {
                            tracing::debug!(target: "hearthcam::tap::ffmpeg", camera, tier, "{s}");
                        }
                    }
                }
            }
        });
    }

    let mut stdout = match child.stdout.take() {
        Some(s) => s,
        None => return RunOutcome::Failed(anyhow::anyhow!("no stdout pipe")),
    };
    let mut demux = TsDemuxer::new();
    let outcome = tokio::select! {
        r = pump_ts(&mut stdout, &mut demux, hub, camera, tier) => r,
        _ = shutdown.recv() => {
            tracing::debug!(camera, tier, "tap: shutdown, killing ffmpeg");
            let _ = child.start_kill();
            let _ = child.wait().await;
            return RunOutcome::Shutdown;
        }
    };
    match outcome {
        PumpResult::Eof => {
            // Reap so we don't leak a zombie and can log the exit status.
            match child.wait().await {
                Ok(status) => tracing::debug!(camera, tier, ?status, "tap: ffmpeg exited"),
                Err(e) => tracing::debug!(camera, tier, error = %e, "tap: reap failed"),
            }
            RunOutcome::Exited
        }
        PumpResult::Error(e) => {
            let _ = child.start_kill();
            let _ = child.wait().await;
            RunOutcome::Failed(e.context(format!("tap {camera}/{tier}")))
        }
    }
}

enum PumpResult {
    Eof,
    Error(anyhow::Error),
}

/// Read 188-aligned chunks from ffmpeg's stdout and publish demuxed frames.
async fn pump_ts(
    stdout: &mut (impl AsyncReadExt + Unpin),
    demux: &mut TsDemuxer,
    hub: &TapHub,
    camera: &str,
    tier: &str,
) -> PumpResult {
    const CHUNK_PKTS: usize = 64;
    let mut chunk = vec![0u8; TS_SIZE * CHUNK_PKTS];
    let mut filled = 0usize;
    let mut frames = 0u64;
    loop {
        while filled < chunk.len() {
            match stdout.read(&mut chunk[filled..]).await {
                Ok(0) => {
                    if filled > 0 {
                        tracing::debug!(camera, tier, "ts: EOF mid-packet, {filled} bytes dropped");
                    }
                    tracing::debug!(camera, tier, frames, "tap: stdout EOF");
                    return PumpResult::Eof;
                }
                Ok(n) => filled += n,
                Err(e) => return PumpResult::Error(anyhow::Error::new(e)),
            }
        }
        for pkt in chunk.as_chunks::<TS_SIZE>().0 {
            let arr: [u8; TS_SIZE] = *pkt;
            for frame in demux.push_packet(arr) {
                hub.publish(StreamKey::new(camera, tier), frame);
                frames += 1;
            }
        }
        // Carry the partial tail into the next read.
        let rem = filled % TS_SIZE;
        if rem > 0 {
            chunk.copy_within(filled - rem..filled, 0);
        }
        filled = rem;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hub_publish_subscribe_roundtrip() {
        let hub = TapHub::new(4);
        let mut rx = hub.subscribe();
        hub.publish(
            StreamKey::new("front", "main"),
            TapFrame::Audio {
                aac: vec![1, 2, 3],
                pts_ms: 42,
            },
        );
        let (key, f) = rx.try_recv().expect("frame");
        assert_eq!(key.camera, "front");
        assert_eq!(key.tier, "main");
        match f {
            TapFrame::Audio { aac, pts_ms } => {
                assert_eq!(aac, vec![1, 2, 3]);
                assert_eq!(pts_ms, 42);
            }
            _ => panic!("wrong frame kind"),
        }
        // Publish with no subscribers must not panic.
        hub.publish(
            StreamKey::new("front", "main"),
            TapFrame::Video {
                nal: vec![],
                key: false,
                pts_ms: 0,
            },
        );
    }

    #[test]
    // (The `as u8` casts inside are deliberate: they mirror the production
    // encoder's bit layout bit-for-bit, which is what this test verifies.)
    fn pts_33_bit_parse() {
        // Encode per ISO 13818-1 and parse back: 90000 * 1.5s = 135000 ticks.
        let pts: u64 = 135_000;
        // byte0: 0010 P32 P31 P30 1
        let b = [
            0x20 | (((pts >> 30) as u8 & 0x07) << 1) | 0x01,
            ((pts >> 22) as u8),
            ((((pts >> 15) as u8 & 0x7f) << 1) | 0x01),
            ((pts >> 7) as u8),
            (((pts as u8 & 0x7f) << 1) | 0x01),
        ];
        assert_eq!(parse_pts_33(&b), pts);
        assert_eq!(parse_pts_33(&b) / 90, 1500);
        // Max 33-bit value round-trips.
        let max: u64 = (1u64 << 33) - 1;
        let mb = [
            0x20 | (((max >> 30) as u8 & 0x07) << 1) | 0x01,
            ((max >> 22) as u8),
            ((((max >> 15) as u8 & 0x7f) << 1) | 0x01),
            ((max >> 7) as u8),
            (((max as u8 & 0x7f) << 1) | 0x01),
        ];
        // (The casts in `b`/`mb` above are deliberate: they mirror the
        // production encoder's bit layout bit-for-bit, which is what this
        // test verifies.)
        assert_eq!(parse_pts_33(&mb), max);
    }

    #[test]
    fn annexb_split() {
        let payload = [
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, // SPS
            0x00, 0x00, 0x01, 0x68, 0x43, // PPS
            0x00, 0x00, 0x01, 0x65, 0xaa, 0xbb, // IDR
        ];
        let nals = split_annexb(&payload);
        assert_eq!(nals.len(), 3);
        assert_eq!(nals[0], &[0x67, 0x42]);
        assert_eq!(nals[1], &[0x68, 0x43]);
        assert_eq!(nals[2], &[0x65, 0xaa, 0xbb]);
    }
}
