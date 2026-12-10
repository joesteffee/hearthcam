// hearthcam: camera RTP stream management support (HAP service 0x110).
// Pure TLV8 codec for the six camera characteristics — no I/O, fully unit
// tested. All TLV layouts were verified against:
//   * go2rtc pkg/hap/camera/ch114..ch120 (field tags copied 1:1)
//   * HAP-NodeJS CharacteristicDefinitions.ts / ServiceDefinitions.ts
//   * homebridge-camera-ffmpeg streamingDelegate.ts (SRTP + PT negotiation)
//   * HAP spec R6/R7 (camera services), RFC 3640 (audio AU framing)
use crate::error::HapError;
use crate::protocol::{encode_items, encode_list_items, Tlv8};

/// HAP Camera RTP Stream Management service UUID (0x110).
/// HAP-NodeJS ServiceDefinitions.ts: `CameraRTPStreamManagement =
/// "00000110-0000-1000-8000-0026BB765291"`.
pub const SERVICE_CAMERA_RTP_STREAM_MANAGEMENT: &str = "00000110-0000-1000-8000-0026BB765291";
/// SupportedVideoStreamConfiguration (0x114).
pub const CHAR_SUPPORTED_VIDEO_STREAM_CONFIGURATION: &str =
    "00000114-0000-1000-8000-0026BB765291";
/// SupportedAudioStreamConfiguration (0x115).
pub const CHAR_SUPPORTED_AUDIO_STREAM_CONFIGURATION: &str =
    "00000115-0000-1000-8000-0026BB765291";
/// SupportedRTPConfiguration (0x116).
pub const CHAR_SUPPORTED_RTP_CONFIGURATION: &str = "00000116-0000-1000-8000-0026BB765291";
/// SelectedRTPStreamConfiguration (0x117).
pub const CHAR_SELECTED_RTP_STREAM_CONFIGURATION: &str =
    "00000117-0000-1000-8000-0026BB765291";
/// SetupEndpoints (0x118).
pub const CHAR_SETUP_ENDPOINTS: &str = "00000118-0000-1000-8000-0026BB765291";
/// StreamingStatus (0x120). HAP short UUIDs are hex strings, so "120"
/// maps to 00000120-0000-1000-8000-0026BB765291 (HAP-NodeJS
/// CharacteristicDefinitions.ts; go2rtc `TypeStreamingStatus = "120"`).
pub const CHAR_STREAMING_STATUS: &str = "00000120-0000-1000-8000-0026BB765291";

/// Video codec type: H.264 (go2rtc ch114 `VideoCodecTypeH264 = 0`).
pub const VIDEO_CODEC_H264: u8 = 0;
/// Audio codec type: AAC-ELD (go2rtc ch115 `AudioCodecTypeAACELD = 2`).
pub const AUDIO_CODEC_AAC_ELD: u8 = 2;
/// Audio codec type: Opus (go2rtc ch115 `AudioCodecTypeOpus = 3`).
pub const AUDIO_CODEC_OPUS: u8 = 3;

/// SRTP crypto suite byte: AES_CM_128_HMAC_SHA1_80 (go2rtc ch116;
/// homebridge-camera-ffmpeg `-srtp_out_suite AES_CM_128_HMAC_SHA1_80`).
pub const CRYPTO_AES_CM_128_HMAC_SHA1_80: u8 = 0;

/// SelectedRTPStreamConfiguration session commands (go2rtc ch117).
pub const SESSION_COMMAND_END: u8 = 0;
pub const SESSION_COMMAND_START: u8 = 1;
pub const SESSION_COMMAND_SUSPEND: u8 = 2;
pub const SESSION_COMMAND_RESUME: u8 = 3;
pub const SESSION_COMMAND_RECONFIGURE: u8 = 4;

/// StreamingStatus values (go2rtc ch120 / HAP spec).
pub const STREAMING_STATUS_AVAILABLE: u8 = 0;
pub const STREAMING_STATUS_IN_USE: u8 = 1;
pub const STREAMING_STATUS_UNAVAILABLE: u8 = 2;

/// RTP transport parameters offered/selected per stream (go2rtc ch114/115
/// `RTPParams`). Field tags: 1 PT, 2 SSRC, 3 MaxBitrate(kbps), 4 RTCPInterval
/// (float32 seconds), 5 MaxMTU, 6 ComfortNoisePayloadType.
#[derive(Debug, Clone, PartialEq)]
pub struct RtpParams {
    pub payload_type: u8,
    pub ssrc: u32,
    pub max_bitrate_kbps: u16,
    pub rtcp_interval: f32,
    pub max_mtu: u16,
    pub comfort_noise_payload_type: Option<u8>,
}

impl RtpParams {
    /// Encode as a TLV8 blob (tags 1..=6).
    pub fn encode(&self) -> Vec<u8> {
        let mut t = Tlv8::default();
        t.insert(1, vec![self.payload_type]);
        t.insert(2, self.ssrc.to_le_bytes());
        t.insert(3, self.max_bitrate_kbps.to_le_bytes());
        t.insert(4, self.rtcp_interval.to_le_bytes());
        t.insert(5, self.max_mtu.to_le_bytes());
        if let Some(cn) = self.comfort_noise_payload_type {
            t.insert(6, vec![cn]);
        }
        t.encode()
    }

    /// Parse a TLV8 blob; PT and SSRC are required (they are always present
    /// in controller-selected configurations).
    pub fn parse(blob: &[u8]) -> Result<Self, HapError> {
        let t = Tlv8::parse(blob)?;
        let pt = t
            .byte(1)
            .ok_or_else(|| HapError::Protocol("RTPParams: missing PayloadType".into()))?;
        let ssrc = t
            .get(2)
            .and_then(|v| v.try_into().ok())
            .map(u32::from_le_bytes)
            .ok_or_else(|| HapError::Protocol("RTPParams: missing SSRC".into()))?;
        let bitrate = t
            .get(3)
            .and_then(|v| v.try_into().ok())
            .map(u16::from_le_bytes)
            .unwrap_or(0);
        let rtcp = t
            .get(4)
            .and_then(|v| v.try_into().ok())
            .map(f32::from_le_bytes)
            .unwrap_or(5.0);
        let mtu = t
            .get(5)
            .and_then(|v| v.try_into().ok())
            .map(u16::from_le_bytes)
            .unwrap_or(1400);
        let cn = t.byte(6);
        Ok(Self {
            payload_type: pt,
            ssrc,
            max_bitrate_kbps: bitrate,
            rtcp_interval: rtcp,
            max_mtu: mtu,
            comfort_noise_payload_type: cn,
        })
    }
}

/// One video codec configuration entry inside 0x114 / selected inside 0x117
/// (go2rtc ch114 `VideoCodecConfiguration`).
#[derive(Debug, Clone, PartialEq)]
pub struct VideoCodecConfiguration {
    pub codec_type: u8,
    /// Profile IDs offered (0 baseline, 1 main, 2 high).
    pub profile_ids: Vec<u8>,
    /// Levels offered (0=3.1, 1=3.2, 2=4.0).
    pub levels: Vec<u8>,
    /// (width, height, framerate) attribute tuples.
    pub attributes: Vec<(u16, u16, u8)>,
    /// RTP parameter sets (usually one).
    pub rtp_params: Vec<RtpParams>,
}

impl VideoCodecConfiguration {
    /// Encode as a TLV8 blob (tags 1..=4).
    ///
    /// Profiles, levels, attributes and RTP params are HAP TLV **lists**: each
    /// element is its own item of the same type with a `00 00` separator
    /// between elements (HAP-NodeJS `tlv.encode(type, array)`). Concatenating
    /// them into one item — which this used to do — produces a blob the
    /// controller cannot parse, and iOS then silently refuses to open a stream.
    pub fn encode(&self) -> Vec<u8> {
        // CodecParameters (tag 2) is itself a TLV: profile list, level list,
        // then the single PacketizationMode. HAP puts a `00 00` separator
        // between entries of the SAME type only — never between different
        // types (HAP-NodeJS `tlv.encode(type, array)`).
        let profile_items: Vec<[u8; 1]> = self.profile_ids.iter().map(|p| [*p]).collect();
        let level_items: Vec<[u8; 1]> = self.levels.iter().map(|l| [*l]).collect();
        let mut params = Vec::new();
        params.extend_from_slice(&encode_list_items(
            1,
            profile_items.iter().map(|p| p.as_slice()),
        ));
        params.extend_from_slice(&encode_list_items(
            2,
            level_items.iter().map(|l| l.as_slice()),
        ));
        // PacketizationMode: non-interleaved only.
        params.extend_from_slice(&[3, 1, 0]);
        // Attributes (tag 3) — one item per (width, height, framerate).
        // ImageWidth/ImageHeight are 16-bit LITTLE-endian per HAP
        // (HAP-NodeJS `writeUInt16LE`, HAP-python `struct.pack("<H", …)`).
        // Encoding them big-endian makes iOS read 1920 as 32775 and reject the
        // whole supported-video configuration (2026-12-10).
        let attributes: Vec<Vec<u8>> = self
            .attributes
            .iter()
            .map(|(w, h, f)| {
                let mut t = Tlv8::default();
                t.insert(1, w.to_le_bytes());
                t.insert(2, h.to_le_bytes());
                t.insert(3, vec![*f]);
                t.encode()
            })
            .collect();
        // RTP params (tag 4) — one item each.
        let rtp: Vec<Vec<u8>> = self.rtp_params.iter().map(|p| p.encode()).collect();

        // Outer level: build the byte stream directly so the attribute and RTP
        // param lists are appended as raw TLV items (wrapping them again
        // through `items` would nest a second tag 3/4 header inside the
        // first). Tags 1/2/3/4 are all DIFFERENT types, so no separator is
        // needed between them.
        let mut encoded = Vec::new();
        encoded.extend_from_slice(&[1, 1, self.codec_type]);
        encoded.extend_from_slice(&[2, params.len() as u8]);
        encoded.extend_from_slice(&params);
        if !attributes.is_empty() {
            encoded.extend_from_slice(&encode_list_items(
                3,
                attributes.iter().map(|b| b.as_slice()),
            ));
        }
        if !rtp.is_empty() {
            encoded.extend_from_slice(&encode_list_items(4, rtp.iter().map(|b| b.as_slice())));
        }
        encoded
    }

    /// Parse a TLV8 blob (tags 1..=4; RTP params optional for supported-list
    /// entries).
    pub fn parse(blob: &[u8]) -> Result<Self, HapError> {
        let t = Tlv8::parse(blob)?;
        let codec_type = t
            .byte(1)
            .ok_or_else(|| HapError::Protocol("VideoCodecConfiguration: missing CodecType".into()))?;
        let mut profile_ids = Vec::new();
        let mut levels = Vec::new();
        if let Some(pb) = t.get(2) {
            let pt = Tlv8::parse(pb)?;
            if let Some(v) = pt.get(1) {
                profile_ids = v.to_vec();
            }
            if let Some(v) = pt.get(2) {
                levels = v.to_vec();
            }
        }
        let mut attributes = Vec::new();
        if let Some(ab) = t.get(3) {
            // hearthcam: tag 3 is a sequence of attribute structs; Tlv8::parse
            // concatenates repeated items, so re-split into structs first.
            for sb in split_structs(ab)? {
                let a = Tlv8::parse(sb)?;
                // Little-endian, matching the encoder above and HAP-NodeJS.
                let w = a
                    .get(1)
                    .and_then(|v| v.try_into().ok())
                    .map(u16::from_le_bytes)
                    .unwrap_or(0);
                let h = a
                    .get(2)
                    .and_then(|v| v.try_into().ok())
                    .map(u16::from_le_bytes)
                    .unwrap_or(0);
                let f = a.byte(3).unwrap_or(0);
                attributes.push((w, h, f));
            }
        }
        let mut rtp_params = Vec::new();
        if let Some(rb) = t.get(4) {
            for sb in split_structs(rb)? {
                rtp_params.push(RtpParams::parse(sb)?);
            }
        }
        Ok(Self {
            codec_type,
            profile_ids,
            levels,
            attributes,
            rtp_params,
        })
    }
}

/// One audio codec configuration entry (go2rtc ch115
/// `AudioCodecConfiguration`).
#[derive(Debug, Clone, PartialEq)]
pub struct AudioCodecConfiguration {
    pub codec_type: u8,
    /// 1 = mono, 2 = stereo.
    pub channels: u8,
    /// Sample-rate index (0=8k, 1=16k, 2=24k).
    pub sample_rate: u8,
    /// RTP time per packet in ms (AAC: 8k→60, 16k→30, 24k→20).
    pub rtp_time_ms: u8,
    pub rtp_params: Vec<RtpParams>,
}

impl AudioCodecConfiguration {
    pub fn encode(&self) -> Vec<u8> {
        // CodecParameters carries CHANNEL, BIT_RATE and SAMPLE_RATE only.
        // PACKET_TIME (tag 4) belongs to the SELECTED audio codec parameters
        // in 0x117, never to the supported list — HAP-NodeJS
        // (`AudioCodecParametersTypes.PACKET_TIME`: "only present in selected
        // audio codec parameters tlv") and HAP-python both omit it here, and
        // iOS rejects a supported-audio configuration that carries it.
        let mut params = Tlv8::default();
        params.insert(1, vec![self.channels]);
        params.insert(2, vec![0u8]); // BitrateMode: variable
        params.insert(3, vec![self.sample_rate]);
        let mut items: Vec<(u8, Vec<u8>)> = vec![
            (1, vec![self.codec_type]),
            (2, params.encode()),
        ];
        // RTPParams (tag 3) is a list: separate entries need `00 00` between.
        if !self.rtp_params.is_empty() {
            let encoded: Vec<Vec<u8>> = self.rtp_params.iter().map(|p| p.encode()).collect();
            items.push((
                3,
                encode_list_items(3, encoded.iter().map(|b| b.as_slice())),
            ));
        }
        encode_items(items.iter().map(|(k, v)| (*k, v.as_slice())))
    }

    pub fn parse(blob: &[u8]) -> Result<Self, HapError> {
        let t = Tlv8::parse(blob)?;
        let codec_type = t
            .byte(1)
            .ok_or_else(|| HapError::Protocol("AudioCodecConfiguration: missing CodecType".into()))?;
        let (channels, sample_rate, rtp_time_ms) = if let Some(pb) = t.get(2) {
            let pt = Tlv8::parse(pb)?;
            (
                pt.byte(1).unwrap_or(1),
                pt.byte(3).unwrap_or(1),
                pt.byte(4).unwrap_or(30),
            )
        } else {
            (1, 1, 30)
        };
        let mut rtp_params = Vec::new();
        if let Some(rb) = t.get(3) {
            // hearthcam: re-split the concatenated struct sequence.
            for sb in split_structs(rb)? {
                rtp_params.push(RtpParams::parse(sb)?);
            }
        }
        Ok(Self {
            codec_type,
            channels,
            sample_rate,
            rtp_time_ms,
            rtp_params,
        })
    }
}

/// Session control block of 0x117 (go2rtc ch117 `SessionControl`).
#[derive(Debug, Clone, PartialEq)]
pub struct SessionControl {
    /// UUID string tying this stream's exchanges together.
    pub session_id: String,
    pub command: u8,
}

/// Parsed SelectedRTPStreamConfiguration (0x117) write from the controller.
#[derive(Debug, Clone, PartialEq)]
pub struct SelectedRtpStream {
    pub control: SessionControl,
    pub video: Option<VideoCodecConfiguration>,
    pub audio: Option<AudioCodecConfiguration>,
}

impl SelectedRtpStream {
    /// Parse the TLV8 value of a 0x117 characteristic write.
    pub fn parse(blob: &[u8]) -> Result<Self, HapError> {
        let t = Tlv8::parse(blob)?;
        let cb = t
            .get(1)
            .ok_or_else(|| HapError::Protocol("SelectedRTPStream: missing SessionControl".into()))?;
        let ct = Tlv8::parse(cb)?;
        let session_id = ct
            .get(1)
            .map(|v| String::from_utf8_lossy(v).to_string())
            .unwrap_or_default();
        let command = ct.byte(2).unwrap_or(SESSION_COMMAND_START);
        let video = t.get(2).and_then(|b| VideoCodecConfiguration::parse(b).ok());
        let audio = t.get(3).and_then(|b| AudioCodecConfiguration::parse(b).ok());
        Ok(Self {
            control: SessionControl {
                session_id,
                command,
            },
            video,
            audio,
        })
    }
}

/// Endpoint address + SRTP crypto info of a 0x118 SetupEndpoints exchange
/// (go2rtc ch118).
#[derive(Debug, Clone, PartialEq)]
pub struct SetupEndpoint {
    /// Controller's address (IP version 4, IP string, video RTP port, audio
    /// RTP port). For the accessory response we fill our own bind info.
    pub ip_version: u8,
    pub ip: String,
    pub video_rtp_port: u16,
    pub audio_rtp_port: u16,
    /// SRTP suite byte + 16-byte master key + 14-byte master salt.
    pub crypto_suite: u8,
    pub master_key: [u8; 16],
    pub master_salt: [u8; 14],
}

/// Parsed SetupEndpoints request (controller → accessory, 0x118 write).
#[derive(Debug, Clone, PartialEq)]
pub struct SetupEndpointsRequest {
    pub session_id: String,
    pub address: SetupEndpoint,
}

impl SetupEndpointsRequest {
    /// Parse a 0x118 write. Tags: 1 SessionID, 3 Address, 4 VideoCrypto,
    /// 5 AudioCrypto.
    pub fn parse(blob: &[u8]) -> Result<Self, HapError> {
        let t = Tlv8::parse(blob)?;
        let session_id = t
            .get(1)
            .map(|v| String::from_utf8_lossy(v).to_string())
            .unwrap_or_default();
        let ab = t
            .get(3)
            .ok_or_else(|| HapError::Protocol("SetupEndpoints: missing Address".into()))?;
        let at = Tlv8::parse(ab)?;
        let ip_version = at.byte(1).unwrap_or(4);
        let ip = at
            .get(2)
            .map(|v| String::from_utf8_lossy(v).to_string())
            .unwrap_or_default();
        let video_rtp_port = at
            .get(3)
            .and_then(|v| v.try_into().ok())
            .map(u16::from_le_bytes)
            .ok_or_else(|| HapError::Protocol("SetupEndpoints: missing VideoRTPPort".into()))?;
        let audio_rtp_port = at
            .get(4)
            .and_then(|v| v.try_into().ok())
            .map(u16::from_le_bytes)
            .unwrap_or(0);
        let cb = t
            .get(4)
            .ok_or_else(|| HapError::Protocol("SetupEndpoints: missing VideoCrypto".into()))?;
        let (crypto_suite, master_key, master_salt) = parse_crypto(cb)?;
        Ok(Self {
            session_id,
            address: SetupEndpoint {
                ip_version,
                ip,
                video_rtp_port,
                audio_rtp_port,
                crypto_suite,
                master_key,
                master_salt,
            },
        })
    }
}

/// Encode the 0x118 SetupEndpoints *response* TLV:
/// 1 SessionID, 2 Status(0), 3 Address, 4 VideoCrypto, 5 AudioCrypto,
/// 6 VideoSSRC, 7 AudioSSRC (go2rtc ch118 `SetupEndpointsResponse`).
/// Crypto entries echo the controller-supplied keys (HAP convention: the
/// accessory returns the same suite/key/salt it was given).
#[allow(clippy::too_many_arguments)]
pub fn encode_setup_endpoints_response(
    session_id: &str,
    status: u8,
    ip: &str,
    video_rtp_port: u16,
    audio_rtp_port: u16,
    video_ssrc: u32,
    audio_ssrc: u32,
    crypto_suite: u8,
    master_key: &[u8; 16],
    master_salt: &[u8; 14],
) -> Vec<u8> {
    let mut addr = Tlv8::default();
    addr.insert(1, vec![4u8]); // IPv4
    addr.insert(2, ip.as_bytes().to_vec());
    addr.insert(3, video_rtp_port.to_le_bytes());
    addr.insert(4, audio_rtp_port.to_le_bytes());
    let crypto = encode_crypto(crypto_suite, master_key, master_salt);
    encode_items([
        (1, session_id.as_bytes()),
        (2, [status].as_slice()),
        (3, &addr.encode()),
        (4, &crypto),
        (5, &crypto),
        (6, video_ssrc.to_le_bytes().as_slice()),
        (7, audio_ssrc.to_le_bytes().as_slice()),
    ])
}

/// Parse a SetupEndpoints response (used by tests / potential controller
/// role; kept for symmetry).
pub fn parse_setup_endpoints_response(blob: &[u8]) -> Result<(String, u32, u32), HapError> {
    let t = Tlv8::parse(blob)?;
    let session_id = t
        .get(1)
        .map(|v| String::from_utf8_lossy(v).to_string())
        .unwrap_or_default();
    let vssrc = t
        .get(6)
        .and_then(|v| v.try_into().ok())
        .map(u32::from_le_bytes)
        .unwrap_or(0);
    let assrc = t
        .get(7)
        .and_then(|v| v.try_into().ok())
        .map(u32::from_le_bytes)
        .unwrap_or(0);
    Ok((session_id, vssrc, assrc))
}

/// Encode 0x114 SupportedVideoStreamConfiguration: one TLV entry per codec
/// configuration under tag 1 (go2rtc ch114).
pub fn encode_supported_video(configs: &[VideoCodecConfiguration]) -> Vec<u8> {
    // Tag 1 is a list of codec configurations: `00 00` between entries.
    let blobs: Vec<Vec<u8>> = configs.iter().map(|c| c.encode()).collect();
    encode_list_items(1, blobs.iter().map(|b| b.as_slice()))
}

/// Encode 0x115 SupportedAudioStreamConfiguration: tag 1 = codec
/// configurations, tag 2 = ComfortNoiseSupport (0 = none).
pub fn encode_supported_audio(configs: &[AudioCodecConfiguration], comfort_noise_support: u8) -> Vec<u8> {
    // Tag 1 is a list (separate entries need `00 00`); tag 2 follows it.
    let blobs: Vec<Vec<u8>> = configs.iter().map(|c| c.encode()).collect();
    let mut encoded = encode_list_items(1, blobs.iter().map(|b| b.as_slice()));
    encoded.extend_from_slice(&[2, 1, comfort_noise_support]);
    encoded
}

/// Encode 0x116 SupportedRTPConfiguration: tag 2 = list of crypto suite
/// bytes (go2rtc ch116 `SRTPCryptoType`).
pub fn encode_supported_rtp(suites: &[u8]) -> Vec<u8> {
    encode_items([(2, suites)])
}

/// Encode 0x120 StreamingStatus: single-byte TLV under tag 1 (go2rtc ch120
/// `StreamingStatus { Status byte tlv8:"1" }`).
pub fn encode_streaming_status(status: u8) -> Vec<u8> {
    encode_items([(1, [status].as_slice())])
}

/// Parse a 0x120 StreamingStatus value.
pub fn parse_streaming_status(blob: &[u8]) -> Result<u8, HapError> {
    let t = Tlv8::parse(blob)?;
    t.byte(1)
        .ok_or_else(|| HapError::Protocol("StreamingStatus: missing status".into()))
}

fn encode_crypto(suite: u8, master_key: &[u8; 16], master_salt: &[u8; 14]) -> Vec<u8> {
    encode_items([
        (1, [suite].as_slice()),
        (2, master_key),
        (3, master_salt),
    ])
}

fn parse_crypto(blob: &[u8]) -> Result<(u8, [u8; 16], [u8; 14]), HapError> {
    let t = Tlv8::parse(blob)?;
    let suite = t
        .byte(1)
        .ok_or_else(|| HapError::Protocol("SRTPCryptoSuite: missing suite".into()))?;
    let key: [u8; 16] = t
        .get(2)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| HapError::Protocol("SRTPCryptoSuite: bad MasterKey length".into()))?;
    let salt: [u8; 14] = t
        .get(3)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| HapError::Protocol("SRTPCryptoSuite: bad MasterSalt length".into()))?;
    Ok((suite, key, salt))
}

/// Split one TLV item off the front of `buf`, returning (value, consumed).
/// Needed because nested sequences (attributes, RTP params) are
/// concatenations of TLV items, and `Tlv8::parse` indexes by *kind* rather
/// than preserving sequence order.
fn take_tlv(buf: &[u8]) -> Result<(&[u8], usize), HapError> {
    if buf.len() < 2 {
        return Err(HapError::Protocol("truncated TLV".into()));
    }
    // hearthcam: kind byte is not needed for the walk.
    let len = buf[1] as usize;
    if buf.len() < 2 + len {
        return Err(HapError::Protocol("truncated TLV value".into()));
    }
    Ok((&buf[2..2 + len], 2 + len))
}

/// hearthcam: split a concatenated sequence of TLV8 struct blobs (the
/// go2rtc `[]Struct` tlv8 marshalling: one TLV item per struct member,
/// members in ascending tag order starting at 1) back into individual
/// struct blobs. A new struct starts whenever the kind does not increase.
fn split_structs(blob: &[u8]) -> Result<Vec<&[u8]>, HapError> {
    let mut out: Vec<&[u8]> = Vec::new();
    let mut start = 0usize;
    let mut prev = 0u8;
    let mut offset = 0usize;
    while offset < blob.len() {
        let (_, used) = take_tlv(&blob[offset..])?;
        let kind = blob[offset];
        if kind <= prev && offset > start {
            out.push(&blob[start..offset]);
            start = offset;
        }
        prev = kind;
        offset += used;
    }
    if start < blob.len() {
        out.push(&blob[start..]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rtp() -> RtpParams {
        RtpParams {
            payload_type: 99,
            ssrc: 0xDEADBEEF,
            max_bitrate_kbps: 2000,
            rtcp_interval: 5.0,
            max_mtu: 1400,
            comfort_noise_payload_type: None,
        }
    }

    #[test]
    fn rtp_params_roundtrip() {
        let p = sample_rtp();
        let q = RtpParams::parse(&p.encode()).unwrap();
        assert_eq!(p, q);
    }

    #[test]
    fn video_codec_config_roundtrip() {
        let v = VideoCodecConfiguration {
            codec_type: VIDEO_CODEC_H264,
            profile_ids: vec![1, 2],
            levels: vec![0, 2],
            attributes: vec![(1920, 1080, 30), (1280, 720, 30)],
            rtp_params: vec![sample_rtp()],
        };
        let back = VideoCodecConfiguration::parse(&v.encode()).unwrap();
        assert_eq!(v, back);
    }

    #[test]
    fn audio_codec_config_roundtrip() {
        let a = AudioCodecConfiguration {
            codec_type: AUDIO_CODEC_AAC_ELD,
            channels: 1,
            sample_rate: 1, // 16 kHz
            rtp_time_ms: 30,
            rtp_params: vec![sample_rtp()],
        };
        let back = AudioCodecConfiguration::parse(&a.encode()).unwrap();
        assert_eq!(a, back);
    }

    #[test]
    fn supported_video_encodes_single_tag1_blob() {
        let blob = encode_supported_video(&[VideoCodecConfiguration {
            codec_type: VIDEO_CODEC_H264,
            profile_ids: vec![1],
            levels: vec![2],
            attributes: vec![(640, 480, 15)],
            rtp_params: vec![],
        }]);
        let t = Tlv8::parse(&blob).unwrap();
        let inner = Tlv8::parse(t.get(1).unwrap()).unwrap();
        assert_eq!(inner.byte(1), Some(VIDEO_CODEC_H264));
    }

    #[test]
    fn streaming_status_roundtrip() {
        for s in [
            STREAMING_STATUS_AVAILABLE,
            STREAMING_STATUS_IN_USE,
            STREAMING_STATUS_UNAVAILABLE,
        ] {
            assert_eq!(parse_streaming_status(&encode_streaming_status(s)).unwrap(), s);
        }
    }

    #[test]
    fn setup_endpoints_request_parse() {
        // Build a controller-style request: SessionID + Address + VideoCrypto.
        let mut addr = Tlv8::default();
        addr.insert(1, vec![4u8]);
        addr.insert(2, b"192.168.10.50".to_vec());
        addr.insert(3, 5000u16.to_le_bytes());
        addr.insert(4, 5002u16.to_le_bytes());
        let crypto = encode_crypto(CRYPTO_AES_CM_128_HMAC_SHA1_80, &[7u8; 16], &[9u8; 14]);
        let req = encode_items([
            (1, b"session-uuid-1".as_slice()),
            (3, addr.encode().as_slice()),
            (4, crypto.as_slice()),
            (5, crypto.as_slice()),
        ]);
        let parsed = SetupEndpointsRequest::parse(&req).unwrap();
        assert_eq!(parsed.session_id, "session-uuid-1");
        assert_eq!(parsed.address.ip, "192.168.10.50");
        assert_eq!(parsed.address.video_rtp_port, 5000);
        assert_eq!(parsed.address.audio_rtp_port, 5002);
        assert_eq!(parsed.address.crypto_suite, CRYPTO_AES_CM_128_HMAC_SHA1_80);
        assert_eq!(parsed.address.master_key, [7u8; 16]);
        assert_eq!(parsed.address.master_salt, [9u8; 14]);
    }

    #[test]
    fn setup_endpoints_response_roundtrip() {
        let resp = encode_setup_endpoints_response(
            "sid", 0, "10.0.0.5", 51831, 51832, 0x11112222, 0x33334444,
            CRYPTO_AES_CM_128_HMAC_SHA1_80, &[3u8; 16], &[4u8; 14],
        );
        let (sid, v, a) = parse_setup_endpoints_response(&resp).unwrap();
        assert_eq!(sid, "sid");
        assert_eq!(v, 0x11112222);
        assert_eq!(a, 0x33334444);
        // Status + echoed crypto must be present.
        let t = Tlv8::parse(&resp).unwrap();
        assert_eq!(t.byte(2), Some(0));
        assert!(t.get(4).is_some() && t.get(5).is_some());
    }

    #[test]
    fn selected_rtp_stream_parse_start() {
        let v = VideoCodecConfiguration {
            codec_type: VIDEO_CODEC_H264,
            profile_ids: vec![1],
            levels: vec![2],
            attributes: vec![(1280, 720, 30)],
            rtp_params: vec![sample_rtp()],
        };
        let a = AudioCodecConfiguration {
            codec_type: AUDIO_CODEC_AAC_ELD,
            channels: 1,
            sample_rate: 1,
            rtp_time_ms: 30,
            rtp_params: vec![sample_rtp()],
        };
        let mut control = Tlv8::default();
        control.insert(1, b"uuid-42".to_vec());
        control.insert(2, vec![SESSION_COMMAND_START]);
        let blob = encode_items([
            (1, control.encode().as_slice()),
            (2, v.encode().as_slice()),
            (3, a.encode().as_slice()),
        ]);
        let s = SelectedRtpStream::parse(&blob).unwrap();
        assert_eq!(s.control.session_id, "uuid-42");
        assert_eq!(s.control.command, SESSION_COMMAND_START);
        let vv = s.video.unwrap();
        assert_eq!(vv.rtp_params[0].payload_type, 99);
        assert_eq!(s.audio.unwrap().codec_type, AUDIO_CODEC_AAC_ELD);
    }

    #[test]
    fn take_tlv_rejects_truncation() {
        assert!(take_tlv(&[1]).is_err());
        assert!(take_tlv(&[1, 5, 2, 3]).is_err());
        let (v, used) = take_tlv(&[1, 2, 3, 4]).unwrap();
        assert_eq!(v, &[3, 4]);
        assert_eq!(used, 4);
    }
}
