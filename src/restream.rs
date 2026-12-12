//! RTSP restream server (default port 8554): `rtsp://<host>:8554/<camera>/<tier>`.
//!
//! Serves the tap stream to arbitrary RTSP clients (VLC, ffmpeg, NVRs):
//! - Methods: OPTIONS, DESCRIBE (SDP with H.264 + AAC media lines), SETUP
//!   (TCP interleaved primary; UDP optional), PLAY, TEARDOWN, GET_PARAMETER.
//! - RTP: video packetized with [`crate::rtp`] (PT 96, 90kHz timestamps from
//!   `pts_ms`); audio AAC (PT 97, clock rate per RFC 3640 = sample rate).
//! - Fan-out: one [`crate::tap::TapHub`] subscription per client session.
//! - Auth: when `RestreamConfig.token` is set, require `?token=` query param
//!   or `Authorization: Basic` (any user, token as password); else open (LAN).
//! - Unknown camera/tier → 404-style RTSP error (404 Not Found).
//!
//! Implementation notes / documented choices:
//! - Hand-rolled RTSP over [`tokio::net::TcpListener`]; one task per
//!   connection (a reader/dispatcher plus a frame pump started at PLAY),
//!   writes funnelled through an mpsc channel to a writer task owning the
//!   socket's write half. No extra crates.
//! - SDP advertises `m=video 0 RTP/AVP 96` with `a=rtpmap:96 H264/90000` and
//!   `a=fmtp:96 packetization-mode=1`, and `m=audio 0 RTP/AVP 97` with the
//!   RFC 3640 AAC-HBR mapping `a=rtpmap:97 MPEG4-GENERIC/16000` +
//!   `a=fmtp:97 streamtype=5; profile-level-id=2; mode=AAC-hbr;
//!   sizelength=13; indexlength=3; indexdeltalength=3; config=1388`
//!   (AudioSpecificConfig for AAC-LC @ 16 kHz mono — exactly what the tap's
//!   ffmpeg `-c:a aac -ar 16000 -ac 1` produces). Transport profile in the
//!   SDP is plain `RTP/AVP` (the interleaved/UDP choice happens in SETUP
//!   per RFC 2326), which keeps both transport modes available.
//! - `profile-level-id` is omitted from the H.264 fmtp line: the level is an
//!   SPS property not known before frames flow, and omitting it is legal —
//!   clients take it from the bitstream.
//! - Audio RTP clock is 16000 Hz (RFC 3640 MPEG4-GENERIC uses the sample
//!   rate), so audio timestamps are `pts_ms * 16`; video is `pts_ms * 90`.
//!   Both wrap to u32 RTP timestamps.
//! - Marker bit: video RTP packets are buffered per access unit (grouped by
//!   `pts_ms`); when the next AU's first NAL arrives, the previous AU's last
//!   packet is flushed with marker=1. This adds up to one frame (~33 ms) of
//!   latency, which is the cost of knowing AU boundaries from single-NAL
//!   [`crate::TapFrame`]s.
//! - `Range: npt=<secs>-` on PLAY filters out frames older than the start;
//!   video additionally waits for the first keyframe at/after that point
//!   (there is no seekable buffer — the tap is live-only). `npt=now-`,
//!   `smpte:*`, and absent Range all mean live edge. SMPTE-style
//!   `smpte=HH:MM:SS.mmm` ranges are honoured too (ffmpeg sends them).
//! - Streams flagged `h265` in config are rejected with `415 Unsupported
//!   Media Type` (the packetizer here is H.264-only).
//! - The hub publishes `(StreamKey, TapFrame)` pairs; each session keeps
//!   only the frames whose key matches the (camera, tier) it DESCRIBEd.
//!   Without the key, a multi-camera deployment interleaved every stream
//!   into every session (observed live: DTS chaos — each camera's
//!   multi-day-uptime PTS arrived out of order).

use std::collections::HashMap;
use std::net::SocketAddr;

use anyhow::{Context, Result};
use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};

use crate::config::{CameraConfig, RestreamConfig};
use crate::rtp::{self, DEFAULT_MTU, PT_AUDIO, PT_VIDEO};
use crate::tap::TapHub;
use crate::{ShutdownRx, StreamKey, TapFrame};

/// Video RTP clock rate (Hz), per H.264 RFC 6184.
pub const VIDEO_CLOCK: u64 = 90_000;
/// Audio RTP clock rate (Hz) for MPEG4-GENERIC/AAC — the sample rate
/// (RFC 3640); matches the tap's `-ar 16000`.
pub const AUDIO_CLOCK: u64 = 16_000;
/// AudioSpecificConfig (hex) for AAC-LC, 16 kHz, mono — fed to RFC 3640
/// clients via `a=fmtp:97 ... config=...`.
const AAC_CONFIG_HEX: &str = "1388";
/// Max accepted request-head size (bytes); bodies are handled separately.
const MAX_HEAD_BYTES: usize = 16 * 1024;

// ---------------------------------------------------------------------------
// Pure parsing helpers (unit-tested in tests/media.rs; no I/O).
// ---------------------------------------------------------------------------

/// Parsed RTSP request head (request line + headers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    pub method: String,
    pub target: String,
    pub version: String,
    /// Header names lower-cased for case-insensitive lookup.
    pub headers: Vec<(String, String)>,
}

/// Case-insensitive header lookup.
pub fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Parse a request line like `DESCRIBE rtsp://h/cam/main RTSP/1.0`.
///
/// Returns `(method, target, version)` or `None` when malformed. The version
/// must start with `RTSP/` — requests (not responses) only.
pub fn parse_request_line(line: &str) -> Option<(String, String, String)> {
    let mut it = line.split_whitespace();
    let method = it.next()?.to_string();
    let target = it.next()?.to_string();
    let version = it.next()?.to_string();
    if it.next().is_some() || !version.starts_with("RTSP/") {
        return None;
    }
    Some((method, target, version))
}

/// Parse a full request-head byte buffer terminated by `\r\n\r\n`.
///
/// Returns `None` when the buffer holds no complete head yet (caller reads
/// more) or when it is malformed.
pub fn parse_request_head(buf: &[u8]) -> Option<RequestHead> {
    let sep = buf.windows(4).position(|w| w == b"\r\n\r\n").or_else(|| {
        // Tolerate a bare LF-only terminator at buffer end too.
        if buf.ends_with(b"\n\n") {
            Some(buf.len() - 1)
        } else {
            None
        }
    })?;
    let text = std::str::from_utf8(&buf[..sep]).ok()?;
    let mut lines = text.split(['\r', '\n']).filter(|l| !l.is_empty());
    let (method, target, version) = parse_request_line(lines.next()?)?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Some(RequestHead {
        method,
        target,
        version,
        headers,
    })
}

/// Split an RTSP target into `(path, query params)`.
///
/// Accepts absolute URIs (`rtsp://host:8554/cam/main?token=x`) and
/// server-absolute paths (`/cam/main?token=x`). Query values are taken
/// verbatim (no percent-decoding; tokens are alphanumeric in practice).
pub fn parse_target(target: &str) -> (String, HashMap<String, String>) {
    let mut rest = target;
    if let Some(idx) = rest.find("://") {
        // Strip scheme + authority.
        match rest[idx + 3..].find('/') {
            Some(slash) => rest = &rest[idx + 3 + slash..],
            None => rest = "/",
        }
    }
    let mut query = HashMap::new();
    if let Some(qpos) = rest.find('?') {
        for pair in rest[qpos + 1..].split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                query.insert(k.to_string(), v.to_string());
            }
        }
        rest = &rest[..qpos];
    }
    (rest.to_string(), query)
}

/// Parsed `Transport:` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportSpec {
    /// RTP over TCP interleaved on the given channels (video, audio).
    TcpInterleaved { video_ch: u16, audio_ch: u16 },
    /// RTP over UDP to the client's RTP port (RTCP port is client+1).
    Udp { client_rtp_port: u16 },
}

/// Parse an RTSP `Transport` header.
///
/// Recognises `RTP/AVP/TCP;unicast;interleaved=<v>-<a>` (TCP interleaved)
/// and `RTP/AVP;...;client_port=<rtp>-<rtcp>` (UDP). Anything else
/// (multicast, other profiles) → `None` → caller answers 461.
pub fn parse_transport(header: &str) -> Option<TransportSpec> {
    let mut parts = header.split(';');
    let profile = parts.next()?.trim().to_ascii_lowercase();
    // ffprobe/libcurl send `RTP/AVP/UDP` (and some clients `RTP/AVP/TCP`);
    // the bare profiles `RTP/AVP` (UDP) and `RTP/AVP/TCP` are accepted too.
    let udp_profile = profile == "rtp/avp" || profile == "rtp/avp/udp";
    let mut interleaved: Option<(u16, u16)> = None;
    let mut client_port: Option<u16> = None;
    for param in parts {
        let trimmed = param.trim();
        // Bare parameters (e.g. `unicast`) carry no `=`.
        if !trimmed.contains('=') {
            if trimmed.eq_ignore_ascii_case("multicast") {
                // Multicast SETUP would require joining a group address;
                // this server only supports unicast UDP, so reject.
                return None;
            }
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "interleaved" => {
                let (a, b) = v.split_once('-')?;
                interleaved = Some((a.trim().parse().ok()?, b.trim().parse().ok()?));
            }
            "client_port" => {
                let first = v.split('-').next()?.trim();
                client_port = Some(first.parse().ok()?);
            }
            _ => {}
        }
    }
    if profile == "rtp/avp/tcp" {
        let (video_ch, audio_ch) = interleaved?;
        Some(TransportSpec::TcpInterleaved { video_ch, audio_ch })
    } else if udp_profile {
        Some(TransportSpec::Udp {
            client_rtp_port: client_port?,
        })
    } else {
        None
    }
}

/// Parse a `Range` header value into a start time in milliseconds, or `None`
/// for live edge (`now-`, `smpte:*`, unparsable).
///
/// Accepts NPT (`npt=12.5-`) AND SMPTE-style (`smpte=00:01:30.000-`,
/// `HH:MM:SS.mmm`): FFmpeg's RTSP client sends SMPTE for live edge, and
/// treating an unparsable SMPTE as `now-` is fine too — but a numeric NPT
/// range must be honoured, or the first-seen-PTS rebase anchors at the
/// camera's multi-day uptime and the client sees a non-monotonic DTS
/// (observed live: `Non-monotonic DTS; previous: 1024, current: -17406976`).
pub fn parse_npt_range_ms(range: &str) -> Option<u64> {
    let value = range.trim();
    let (unit, rest) = if value.len() >= 4 && value[..4].eq_ignore_ascii_case("npt=") {
        ("npt", &value[4..])
    } else if value.len() >= 6 && value[..6].eq_ignore_ascii_case("smpte=") {
        ("smpte", &value[6..])
    } else {
        return None;
    };
    if unit == "npt"
        && (rest.to_ascii_lowercase().starts_with("now")
            || rest.to_ascii_lowercase().starts_with("smpte"))
    {
        return None;
    }
    let secs = rest.split('-').next()?.trim();
    if unit == "smpte" {
        // HH:MM:SS(.mmm) — take the whole field; sub-second precision is
        // irrelevant at segment granularity.
        let parts: Vec<&str> = secs.split(':').collect();
        if parts.len() < 2 || parts.len() > 3 {
            return None;
        }
        let mut acc: f64 = 0.0;
        for (i, p) in parts.iter().enumerate() {
            let f: f64 = p.parse().ok()?;
            if !f.is_finite() || f < 0.0 {
                return None;
            }
            match i {
                0 => acc += f * 3600.0,
                1 => acc += f * 60.0,
                _ => acc += f,
            }
        }
        return Some((acc * 1000.0) as u64);
    }
    let f: f64 = secs.parse().ok()?;
    if !f.is_finite() || f < 0.0 {
        return None;
    }
    Some((f * 1000.0) as u64)
}

/// Auth check for one request.
///
/// `token` = `None` → open server, always true. Otherwise true when the
/// query param `token` matches, or an `Authorization: Basic` header decodes
/// to `user:password` with `password == token` (any username accepted).
pub fn check_auth(
    token: Option<&str>,
    query_token: Option<&str>,
    auth_header: Option<&str>,
) -> bool {
    let Some(token) = token else { return true };
    if let Some(q) = query_token {
        if q == token {
            return true;
        }
    }
    let Some(header) = auth_header else {
        return false;
    };
    let Some(b64) = header
        .strip_prefix("Basic ")
        .or_else(|| header.strip_prefix("basic "))
    else {
        return false;
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return false;
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return false;
    };
    match text.split_once(':') {
        Some((_user, pass)) => pass == token,
        None => false,
    }
}

/// Build an RTP-over-TCP interleaved frame per RFC 2326 §10.12:
/// `$` + channel(1B) + len(2B BE) + payload.
pub fn interleave_frame(channel: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.push(b'$');
    out.push(channel as u8);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Build the SDP answer for a (camera, tier) session.
///
/// See module docs for the media-line choices. Both media lines are always
/// present; a tap without audio simply never publishes audio frames.
pub fn build_sdp(session_id: u32, camera: &str, tier: &str) -> String {
    format!(
        "v=0\r\n\
         o=hearthcam {session_id} {session_id} IN IP4 0.0.0.0\r\n\
         s=Hearthcam {camera}/{tier}\r\n\
         c=IN IP4 0.0.0.0\r\n\
         t=0 0\r\n\
         a=control:*\r\n\
         a=range:npt=now-\r\n\
         m=video 0 RTP/AVP {PT_VIDEO}\r\n\
         a=rtpmap:{PT_VIDEO} H264/{VIDEO_CLOCK}\r\n\
         a=fmtp:{PT_VIDEO} packetization-mode=1\r\n\
         a=control:trackID=0\r\n\
         m=audio 0 RTP/AVP {PT_AUDIO}\r\n\
         a=rtpmap:{PT_AUDIO} MPEG4-GENERIC/16000/1\r\n\
         a=fmtp:{PT_AUDIO} streamtype=5; profile-level-id=2; mode=AAC-hbr; sizelength=13; indexlength=3; indexdeltalength=3; config={AAC_CONFIG_HEX}\r\n\
         a=control:trackID=1\r\n"
    )
}

/// Build an RTSP response.
///
/// `extra` carries additional header pairs (e.g. `Session`, `Transport`,
/// `Content-Type`). A body adds `Content-Length` and the bytes.
pub fn response_bytes(
    code: u16,
    reason: &str,
    cseq: &str,
    extra: &[(&str, String)],
    body: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = format!("RTSP/1.0 {code} {reason}\r\nCSeq: {cseq}\r\n").into_bytes();
    for (k, v) in extra {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if let Some(body) = body {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    if let Some(body) = body {
        out.extend_from_slice(body);
    }
    out
}

// ---------------------------------------------------------------------------
// Server.
// ---------------------------------------------------------------------------

/// Run the restream server until shutdown. `tokio::spawn` once (when enabled).
pub async fn run_restream(
    hub: TapHub,
    cfg: RestreamConfig,
    cameras: Vec<CameraConfig>,
    mut shutdown: ShutdownRx,
) -> Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", cfg.port))
        .await
        .with_context(|| format!("restream: binding port {}", cfg.port))?;
    tracing::info!(
        port = cfg.port,
        auth = cfg.token.is_some(),
        "restream: RTSP server listening"
    );
    // `broadcast::Receiver` is not `Clone`, so fan the shutdown signal out to
    // the per-connection tasks through a watch channel.
    let (sd_tx, mut sd_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            match shutdown.recv().await {
                Ok(()) => {
                    let _ = sd_tx.send(true);
                    break;
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
    });
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let (rd, wr) = stream.into_split();
                        let (tx, rx) = mpsc::unbounded_channel();
                        tokio::spawn(writer_task(wr, rx));
                        tokio::spawn(connection_task(
                            rd, tx, hub.clone(), cfg.clone(), cameras.clone(),
                            sd_rx.clone(), peer,
                        ));
                    }
                    Err(e) => tracing::warn!(error = %e, "restream: accept failed"),
                }
            }
            _ = sd_rx.changed() => {
                tracing::info!("restream: shutdown");
                break;
            }
        }
    }
    Ok(())
}

/// Owns the socket write half; writes whatever the dispatcher or pump sends.
async fn writer_task(
    mut wr: tokio::net::tcp::OwnedWriteHalf,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
) {
    while let Some(buf) = rx.recv().await {
        if wr.write_all(&buf).await.is_err() {
            break;
        }
    }
}

/// Per-connection RTSP state.
struct ConnState {
    /// True once any request on this connection passed the token check.
    /// Subsequent requests (SETUP/PLAY/TEARDOWN/GET_PARAMETER) are trusted:
    /// clients like ffprobe build those URLs from the token-less Content-Base.
    authed: bool,
    /// (camera, tier) of the stream this connection DESCRIBEd — the pump
    /// keeps only hub frames under this key.
    stream_key: Option<StreamKey>,
    session_id: Option<u32>,
    /// Per-track transport (RFC 2326 §5.1 / §10.1): one SETUP per track
    /// control-URL (`…/trackID=0` video, `…/trackID=1` audio). Keyed by
    /// the track id; None when no track has been set up.
    tracks: HashMap<u8, TrackState>,
    cancel_tx: Option<watch::Sender<bool>>,
}

/// State for one SETUP track.
struct TrackState {
    transport: TransportSpec,
    /// UDP socket pair created at SETUP (rtp, rtcp); rtcp is bound but
    /// unused (no RTCP sender — documented limitation).
    udp_socks: Option<(tokio::net::UdpSocket, tokio::net::UdpSocket)>,
}

impl Clone for TrackState {
    fn clone(&self) -> Self {
        // The transport is the only part the pump needs; sockets are
        // consumed (taken) when PLAY builds the pump transport, so cloning
        // yields a fresh TrackState with no sockets. The caller that needs
        // the live sockets reads them from the stored entry, not the clone.
        Self {
            transport: self.transport,
            udp_socks: None,
        }
    }
}

/// Read + dispatch loop for one connection until EOF, TEARDOWN, or shutdown.
#[allow(clippy::too_many_arguments)]
async fn connection_task(
    mut rd: tokio::net::tcp::OwnedReadHalf,
    writer: mpsc::UnboundedSender<Vec<u8>>,
    hub: TapHub,
    cfg: RestreamConfig,
    cameras: Vec<CameraConfig>,
    mut sd_rx: watch::Receiver<bool>,
    peer: SocketAddr,
) {
    let mut state = ConnState {
        authed: false,
        stream_key: None,
        session_id: None,
        tracks: HashMap::new(),
        cancel_tx: None,
    };
    loop {
        let req = tokio::select! {
            r = read_request(&mut rd) => match r {
                Ok(Some(req)) => req,
                Ok(None) => break,
                Err(e) => {
                    tracing::debug!(peer = %peer, error = %e, "restream: read failed");
                    break;
                }
            },
            _ = sd_rx.changed() => break,
        };

        let (path, query) = parse_target(&req.target);
        let cseq = header_get(&req.headers, "cseq").unwrap_or("0").to_string();

        if !state.authed {
            if !check_auth(
                cfg.token.as_deref(),
                query.get("token").map(String::as_str),
                header_get(&req.headers, "authorization"),
            ) {
                let _ = writer.send(response_bytes(
                    401,
                    "Unauthorized",
                    &cseq,
                    &[("WWW-Authenticate", "Basic realm=\"hearthcam\"".to_string())],
                    None,
                ));
                continue;
            }
            state.authed = true;
        }
        let method = req.method.to_ascii_uppercase();
        match method.as_str() {
            "OPTIONS" => {
                let _ = writer.send(response_bytes(
                    200,
                    "OK",
                    &cseq,
                    &[(
                        "Public",
                        "DESCRIBE, SETUP, PLAY, TEARDOWN, GET_PARAMETER".to_string(),
                    )],
                    None,
                ));
            }
            "DESCRIBE" => {
                let (camera, tier, h265) = match resolve_stream(&cameras, &path) {
                    Some(found) => found,
                    None => {
                        let _ = writer.send(response_bytes(404, "Not Found", &cseq, &[], None));
                        continue;
                    }
                };
                if h265 {
                    // Packetizer here is H.264-only; refuse honestly.
                    let _ = writer.send(response_bytes(
                        415,
                        "Unsupported Media Type",
                        &cseq,
                        &[],
                        None,
                    ));
                    continue;
                }
                let sid = state.session_id.unwrap_or(0);
                state.stream_key = Some(StreamKey::new(camera.name.clone(), tier.tier.clone()));
                let sdp = build_sdp(sid, &camera.name, &tier.tier);
                let mut extra = vec![
                    ("Content-Type", "application/sdp".to_string()),
                    ("Content-Base", format!("rtsp://{peer}{path}/")),
                ];
                if let Some(sid) = state.session_id {
                    extra.push(("Session", sid.to_string()));
                }
                let _ = writer.send(response_bytes(
                    200,
                    "OK",
                    &cseq,
                    &extra,
                    Some(sdp.as_bytes()),
                ));
            }
            "SETUP" => {
                let Some(transport_hdr) = header_get(&req.headers, "transport") else {
                    let _ = writer.send(response_bytes(
                        461,
                        "Unsupported Transport",
                        &cseq,
                        &[],
                        None,
                    ));
                    continue;
                };
                let Some(spec) = parse_transport(transport_hdr) else {
                    let _ = writer.send(response_bytes(
                        461,
                        "Unsupported Transport",
                        &cseq,
                        &[],
                        None,
                    ));
                    continue;
                };
                // Per-track SETUP (RFC 2326 §10.1): the client names the
                // track via the control URL the SDP handed out
                // (`…/trackID=0` video, `…/trackID=1` audio). One SETUP per
                // track; the pump later reads both back out of `state.tracks`.
                //
                // The trackID may arrive in the query string OR as the last
                // path segment (RFC 2326 §10.3: the control URL is the
                // Content-Base + the SDP's a=control, which typically ends
                // with `/trackID=N` — clients send exactly that, with no
                // query). Check both; path takes precedence when present.
                let track_id = path
                    .rsplit_once("trackID=")
                    .and_then(|(_, v)| v.trim().parse::<u8>().ok())
                    .or_else(|| {
                        query
                            .get("trackID")
                            .or_else(|| query.get("trackid"))
                            .and_then(|v| v.trim().parse::<u8>().ok())
                    })
                    .unwrap_or(0);
                let udp_socks = match spec {
                    TransportSpec::TcpInterleaved { .. } => None,
                    TransportSpec::Udp { .. } => {
                        // Bind an rtp/rtcp socket pair so the client sees a
                        // legal even/odd server_port.
                        let rtp = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
                            Ok(s) => s,
                            Err(e) => {
                                tracing::warn!(error = %e, "restream: udp bind failed");
                                let _ = writer.send(response_bytes(
                                    500,
                                    "Internal Server Error",
                                    &cseq,
                                    &[],
                                    None,
                                ));
                                continue;
                            }
                        };
                        let rtcp = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
                            Ok(s) => s,
                            Err(e) => {
                                tracing::warn!(error = %e, "restream: rtcp bind failed");
                                let _ = writer.send(response_bytes(
                                    500,
                                    "Internal Server Error",
                                    &cseq,
                                    &[],
                                    None,
                                ));
                                continue;
                            }
                        };
                        Some((rtp, rtcp))
                    }
                };
                state.tracks.insert(
                    track_id,
                    TrackState {
                        transport: spec,
                        udp_socks,
                    },
                );
                if state.session_id.is_none() {
                    state.session_id = Some(rand::random::<u32>());
                }
                let transport_out = match spec {
                    TransportSpec::TcpInterleaved { video_ch, audio_ch } => {
                        format!("RTP/AVP/TCP;unicast;interleaved={video_ch}-{audio_ch}")
                    }
                    TransportSpec::Udp { .. } => {
                        let (rtp, rtcp) = state.tracks[&track_id]
                            .udp_socks
                            .as_ref()
                            .expect("sockets set");
                        let rtp_port = rtp.local_addr().map(|a| a.port()).unwrap_or(0);
                        let rtcp_port = rtcp.local_addr().map(|a| a.port()).unwrap_or(0);
                        format!("RTP/AVP;unicast;server_port={rtp_port}-{rtcp_port}")
                    }
                };
                let sid = state.session_id.expect("session set");
                let _ = writer.send(response_bytes(
                    200,
                    "OK",
                    &cseq,
                    &[
                        ("Session", format!("{sid};timeout=60")),
                        ("Transport", transport_out),
                    ],
                    None,
                ));
            }
            "PLAY" => {
                if state.session_id.is_none() {
                    // Lenient: PLAY without SETUP defaults to TCP 0-1.
                    state.session_id = Some(rand::random::<u32>());
                    state.tracks.insert(
                        0,
                        TrackState {
                            transport: TransportSpec::TcpInterleaved {
                                video_ch: 0,
                                audio_ch: 1,
                            },
                            udp_socks: None,
                        },
                    );
                }
                let start_ms = header_get(&req.headers, "range").and_then(parse_npt_range_ms);
                // Start the frame pump once.
                if state.cancel_tx.is_none() {
                    let Some(key) = state.stream_key.clone() else {
                        // No DESCRIBE on this connection (lenient PLAY):
                        // can't filter — refuse instead of interleaving
                        // every camera's frames into one session.
                        let _ =
                            writer.send(response_bytes(454, "Session Not Found", &cseq, &[], None));
                        continue;
                    };
                    let (ctx, crx) = watch::channel(false);
                    state.cancel_tx = Some(ctx);
                    let rx = hub.subscribe();
                    // Rebuild the pump transport from the per-track SETUPs.
                    // Video (track 0) is mandatory; audio (track 1) is
                    // optional. Each carries its own channels/sockets so a
                    // client that set up video and audio separately still
                    // gets both on their negotiated transports.
                    let video_track = state.tracks.get(&0).cloned();
                    let audio_track = state.tracks.get(&1).cloned();
                    let pump_transport = match video_track {
                        Some(TrackState {
                            transport: TransportSpec::TcpInterleaved { video_ch, .. },
                            ..
                        }) => PumpTransport::Tcp {
                            video_ch,
                            audio_ch: audio_rtp_channel(audio_track.as_ref()),
                        },
                        Some(TrackState {
                            transport: TransportSpec::Udp { .. },
                            ..
                        }) => {
                            let client_port = match video_track.as_ref().unwrap().transport {
                                TransportSpec::Udp { client_rtp_port } => client_rtp_port,
                                _ => 0,
                            };
                            // Move the sockets out of the stored track so the
                            // pump owns them; `take` leaves an empty Option
                            // behind, satisfying the borrow checker.
                            let (rtp, _rtcp) = state
                                .tracks
                                .get_mut(&0)
                                .and_then(|t| t.udp_socks.take())
                                .expect("udp sockets set at SETUP");
                            PumpTransport::Udp {
                                rtp,
                                client: SocketAddr::new(peer.ip(), client_port),
                            }
                        }
                        None => PumpTransport::Tcp {
                            video_ch: 0,
                            audio_ch: None,
                        },
                    };
                    tokio::spawn(pump_task(
                        rx,
                        key,
                        writer.clone(),
                        pump_transport,
                        start_ms,
                        crx,
                        hub.clone(),
                    ));
                }
                let sid = state.session_id.expect("session set");
                let mut extra = vec![("Session", format!("{sid};timeout=60"))];
                if let Some(range) = header_get(&req.headers, "range") {
                    extra.push(("Range", range.to_string()));
                }
                let _ = writer.send(response_bytes(200, "OK", &cseq, &extra, None));
            }
            "TEARDOWN" => {
                let _ = writer.send(response_bytes(200, "OK", &cseq, &[], None));
                break;
            }
            "GET_PARAMETER" | "SET_PARAMETER" | "KEEP_ALIVE" => {
                // Discard any request body, then ack.
                discard_body(&mut rd, &req).await;
                let _ = writer.send(response_bytes(200, "OK", &cseq, &[], None));
            }
            _ => {
                let _ = writer.send(response_bytes(501, "Not Implemented", &cseq, &[], None));
            }
        }
    }

    // Stop the pump (if any) and let the writer task drain + close.
    if let Some(tx) = state.cancel_tx.take() {
        let _ = tx.send(true);
    }
}

/// Resolve `/camera/tier` path against the camera config.
///
/// Returns `(camera, tier, h265_flag)`; `None` when camera or tier unknown.
fn resolve_stream<'a>(
    cameras: &'a [CameraConfig],
    path: &str,
) -> Option<(&'a CameraConfig, &'a crate::config::StreamConfig, bool)> {
    // Strip a trailing `/trackID=N` segment first (SETUP targets carry it;
    // the track itself is selected from the query/header, not the path).
    let base = match path.rsplit_once("trackID=") {
        Some((prefix, _)) => {
            let trimmed = prefix.trim_end_matches('/');
            if trimmed.is_empty() {
                "/"
            } else {
                trimmed
            }
        }
        None => path,
    };
    let mut segs = base.split('/').filter(|s| !s.is_empty());
    let cam_name = segs.next()?;
    let tier_name = segs.next()?;
    if segs.next().is_some() {
        return None;
    }
    let camera = cameras.iter().find(|c| c.name == cam_name)?;
    let stream = camera.stream(tier_name)?;
    Some((camera, stream, stream.h265))
}

/// Read one request head (plus discard its body if any) from the socket.
async fn read_request(rd: &mut (impl AsyncRead + Unpin)) -> anyhow::Result<Option<RequestHead>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let req = loop {
        if let Some(req) = parse_request_head(&buf) {
            break req;
        }
        if buf.len() > MAX_HEAD_BYTES {
            anyhow::bail!("request head too large");
        }
        let n = rd.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    // Discard a request body (GET_PARAMETER can carry one).
    if let Some(cl) = header_get(&req.headers, "content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
    {
        let mut left = cl;
        while left > 0 {
            let end = left.min(tmp.len());
            let n = rd.read(&mut tmp[..end]).await?;
            if n == 0 {
                break;
            }
            left -= n;
        }
    }
    Ok(Some(req))
}

/// Discard a request body if `Content-Length` says there is one (no-op when
/// `read_request` already consumed it — kept for clarity at call sites).
async fn discard_body(rd: &mut (impl AsyncRead + Unpin), req: &RequestHead) {
    let Some(cl) = header_get(&req.headers, "content-length").and_then(|v| v.parse::<usize>().ok())
    else {
        return;
    };
    let mut left = cl;
    let mut tmp = [0u8; 512];
    while left > 0 {
        // Best-effort: a body here was already drained by read_request, so
        // this normally never runs; guard against double-consumption by
        // capping at 64 KiB.
        let end = left.min(tmp.len());
        let n = match tokio::time::timeout(
            std::time::Duration::from_millis(50),
            rd.read(&mut tmp[..end]),
        )
        .await
        {
            Ok(Ok(n)) => n,
            _ => break,
        };
        if n == 0 {
            break;
        }
        left -= n;
        if left > 64 * 1024 {
            break;
        }
    }
}

#[cfg(test)]
mod interleaved_regression {
    use super::*;

    #[test]
    fn audio_requires_its_own_setup_and_uses_the_rtp_channel() {
        assert_eq!(audio_rtp_channel(None), None);
        let track = TrackState {
            transport: TransportSpec::TcpInterleaved { video_ch: 2, audio_ch: 3 },
            udp_socks: None,
        };
        assert_eq!(audio_rtp_channel(Some(&track)), Some(2));
    }
}

fn audio_rtp_channel(track: Option<&TrackState>) -> Option<u16> {
    match track?.transport {
        TransportSpec::TcpInterleaved { video_ch, .. } => Some(video_ch),
        _ => None,
    }
}

/// Transport the pump writes RTP to.
enum PumpTransport {
    Tcp {
        video_ch: u16,
        audio_ch: Option<u16>,
    },
    Udp {
        rtp: tokio::net::UdpSocket,
        client: SocketAddr,
    },
}

/// Send one RTP packet for a channel.
async fn send_rtp(
    writer: &mpsc::UnboundedSender<Vec<u8>>,
    transport: &PumpTransport,
    video: bool,
    pkt: &[u8],
) {
    match transport {
        PumpTransport::Tcp { video_ch, audio_ch } => {
            if let Some(ch) = if video { Some(*video_ch) } else { *audio_ch } {
                let _ = writer.send(interleave_frame(ch, pkt));
            }
        }
        PumpTransport::Udp { rtp, client } => {
            let _ = rtp.send_to(pkt, client).await;
        }
    }
}

/// Pump frames from the hub to one client until cancel, TEARDOWN, or lag-out.
///
/// Frames arrive on the global hub as `(StreamKey, TapFrame)` pairs; only the
/// frames whose key matches the connection's DESCRIBEd stream are sent
/// (multi-camera deployments otherwise interleave every tap into one
/// session).
///
/// Buffers video packets per access unit (grouped by `pts_ms`) so the marker
/// bit lands on the last packet of an AU; flushes the previous AU when the
/// next one starts. Audio AUs go out immediately as single packets.
///
/// RTP timestamps are REBASED to the first PTS seen per stream (see
/// `rebase_base`): source PTS is camera uptime, and a multi-day uptime
/// overflows the 32-bit timestamp field when scaled by the clock — the
/// wrapped values jump discontinuously and clients reject the stream with
/// negative/increasing-DTS errors (observed live: ffprobe muxed only the
/// audio, dropped every video packet with "DTS ... invalid dropping").
/// One base per session for both streams (the source muxes video+audio
/// from the same clock, so a shared base keeps them comparable); rebasing
/// per stream would drift them apart by their first-PTS offset.
async fn pump_task(
    mut rx: broadcast::Receiver<(StreamKey, TapFrame)>,
    key: StreamKey,
    writer: mpsc::UnboundedSender<Vec<u8>>,
    transport: PumpTransport,
    start_ms: Option<u64>,
    mut cancel_rx: watch::Receiver<bool>,
    hub: TapHub,
) {
    let mut seq_v: u16 = rand::random();
    let mut seq_a: u16 = rand::random();
    let ssrc_v: u32 = rand::random();
    let ssrc_a: u32 = rand::random();
    let mut pending: Vec<Vec<u8>> = Vec::new();
    let mut pending_pts: Option<u64> = None;
    // With a start time, wait for the first keyframe at/after it (no seeking
    // possible — live-only source).
    let mut video_started = start_ms.is_none();
    // Shared base for both streams: set from the first PTS frame that
    // survives the start filter (a late-start session skips old frames
    // before this point, so the base lands near the first sent frame).
    let mut base: Option<u64> = None;
    // Cache of the latest SPS and PPS NAL units. A new subscriber joining
    // mid-GOP receives no decodable frames until the next keyframe (which
    // can be seconds away). We re-emit the cached SPS+PPS immediately
    // before each keyframe so the client can initialise its decoder without
    // waiting for the next in-band config.
    let mut cached_sps: Option<Vec<u8>> = None;
    let mut cached_pps: Option<Vec<u8>> = None;
    // For live (no start_ms) sessions: hold all video until we have seen
    // at least one SPS, one PPS, and one IDR — then flush everything.
    let mut waiting_for_keyframe = start_ms.is_none();
    // Try to get cached SPS/PPS from the hub immediately (shared across
    // all subscribers). This lets a new client decode right away even if
    // the camera hasn't sent config NALs in the last 30-60 seconds.
    let (hub_sps, hub_pps) = hub.get_config(&key);
    if !hub_sps.is_empty() {
        cached_sps = Some(hub_sps);
    }
    if !hub_pps.is_empty() {
        cached_pps = Some(hub_pps);
    }

    loop {
        let frame = tokio::select! {
            r = rx.recv() => match r {
                Ok((fk, f)) => {
                    if fk != key {
                        continue; // another camera/tier — not ours
                    }
                    f
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(skipped = n, "restream: client lagged, resyncing on next keyframe");
                    continue;
                }
                Err(broadcast::error::RecvError::Closed) => break,
            },
            _ = cancel_rx.changed() => break,
        };

        match frame {
            TapFrame::Video { nal, key, pts_ms } => {
                // Cache SPS/PPS as they arrive (for re-emission to new
                // subscribers and before each keyframe).
                if rtp::is_sps(&nal) {
                    cached_sps = Some(nal.clone());
                } else if rtp::is_pps(&nal) {
                    cached_pps = Some(nal.clone());
                }

                // Live session: hold video until we have SPS+PPS+IDR so the
                // client gets a complete decoder initialisation burst.
                if waiting_for_keyframe {
                    if !key {
                        continue; // wait for a keyframe
                    }
                    // We have an IDR — but do we also have SPS+PPS cached?
                    if cached_sps.is_none() || cached_pps.is_none() {
                        // Keep waiting: the camera may not have sent config
                        // NALs yet (some cameras only send them with IDR).
                        continue;
                    }
                    waiting_for_keyframe = false;
                    // Re-emit cached SPS+PPS before the IDR so the client
                    // has decoder params in hand.
                    let base_ms = rebase_base(&mut base, pts_ms);
                    if let Some(sps) = &cached_sps {
                        for payload in rtp::h264_nal_to_rtp_payloads(sps, DEFAULT_MTU) {
                            seq_v = seq_v.wrapping_add(1);
                            let hdr = rtp::rtp_header(
                                PT_VIDEO,
                                false,
                                crate::homekit::rtp_ts(pts_ms, base_ms, VIDEO_CLOCK as u32),
                                ssrc_v,
                                seq_v,
                            );
                            let mut pkt = Vec::with_capacity(12 + payload.len());
                            pkt.extend_from_slice(&hdr);
                            pkt.extend_from_slice(&payload);
                            pending.push(pkt);
                        }
                    }
                    if let Some(pps) = &cached_pps {
                        for payload in rtp::h264_nal_to_rtp_payloads(pps, DEFAULT_MTU) {
                            seq_v = seq_v.wrapping_add(1);
                            let hdr = rtp::rtp_header(
                                PT_VIDEO,
                                false,
                                crate::homekit::rtp_ts(pts_ms, base_ms, VIDEO_CLOCK as u32),
                                ssrc_v,
                                seq_v,
                            );
                            let mut pkt = Vec::with_capacity(12 + payload.len());
                            pkt.extend_from_slice(&hdr);
                            pkt.extend_from_slice(&payload);
                            pending.push(pkt);
                        }
                    }
                    // Fall through to send the IDR itself below.
                }

                if let Some(start) = start_ms {
                    if pts_ms + 1000 < start {
                        continue; // clearly before the requested point
                    }
                    if !video_started {
                        if !key {
                            continue; // wait for a keyframe
                        }
                        video_started = true;
                    }
                }
                let base_ms = rebase_base(&mut base, pts_ms);
                // New AU? Flush the previous one with its marker bit.
                if pending_pts != Some(pts_ms) {
                    flush_pending(&mut pending, &writer, &transport).await;
                    pending_pts = Some(pts_ms);
                }
                let ts = crate::homekit::rtp_ts(pts_ms, base_ms, VIDEO_CLOCK as u32);
                for payload in rtp::h264_nal_to_rtp_payloads(&nal, DEFAULT_MTU) {
                    seq_v = seq_v.wrapping_add(1);
                    let hdr = rtp::rtp_header(PT_VIDEO, false, ts, ssrc_v, seq_v);
                    let mut pkt = Vec::with_capacity(12 + payload.len());
                    pkt.extend_from_slice(&hdr);
                    pkt.extend_from_slice(&payload);
                    pending.push(pkt);
                }
            }
            TapFrame::Audio { aac, pts_ms } => {
                if start_ms.is_some_and(|start| pts_ms + 100 < start) {
                    continue;
                }
                let base_ms = rebase_base(&mut base, pts_ms);
                flush_pending(&mut pending, &writer, &transport).await;
                pending_pts = None;
                // The SDP advertises RFC 3640 AAC-hbr (sizelength=13), so the
                // payload must carry the AU header — raw AUs make clients fail
                // with "Error parsing AU headers". Oversized AUs are skipped
                // (tap AUs are ~200 B at 32 kbps; the 13-bit field caps at
                // 8191).
                if aac.len() > 0x1FFF {
                    tracing::warn!(
                        bytes = aac.len(),
                        "restream: AAC AU too large for RFC 3640 13-bit size; dropping"
                    );
                    continue;
                }
                let payload = crate::homekit::aac_au_to_rtp_payload(&aac);
                seq_a = seq_a.wrapping_add(1);
                let ts = crate::homekit::rtp_ts(pts_ms, base_ms, AUDIO_CLOCK as u32);
                let hdr = rtp::rtp_header(PT_AUDIO, true, ts, ssrc_a, seq_a);
                let mut pkt = Vec::with_capacity(12 + payload.len());
                pkt.extend_from_slice(&hdr);
                pkt.extend_from_slice(&payload);
                send_rtp(&writer, &transport, false, &pkt).await;
            }
        }
    }
    // Flush whatever AU was in flight.
    flush_pending(&mut pending, &writer, &transport).await;
}

/// Set the shared rebase base from the first PTS seen, or keep the existing
/// one. Returns the base to use for this frame. `base` is `Option<u64>` so
/// the helper is unit-testable without touching the pump's state machine.
pub fn rebase_base(base: &mut Option<u64>, pts_ms: u64) -> u64 {
    if base.is_none() {
        *base = Some(pts_ms);
    }
    base.unwrap()
}

/// Send buffered video packets, setting the marker bit on the last one.
async fn flush_pending(
    pending: &mut Vec<Vec<u8>>,
    writer: &mpsc::UnboundedSender<Vec<u8>>,
    transport: &PumpTransport,
) {
    if let Some(last) = pending.last_mut() {
        if last.len() >= 2 {
            last[1] |= 0x80; // RTP marker bit
        }
    }
    for pkt in pending.drain(..) {
        send_rtp(writer, transport, true, &pkt).await;
    }
}
