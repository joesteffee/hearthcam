# Phase-1 HomeKit spike runbook (hearthcam)

Status: implementation notes + user-side spike procedure for the HomeKit camera
path. Spec citations were verified against the HAP spec, HAP-NodeJS,
homebridge-camera-ffmpeg / @homebridge/camera-utils, go2rtc, and Apple's
HSVC compatibility notes (research round 2026-12-06/07).

## 1. Verified UUIDs and characteristic semantics

Source of truth checks (all fetched/read 2026-12-07):

- HAP-NodeJS `ServiceDefinitions.ts` (latest master):
  `CameraRTPStreamManagement = "00000110-0000-1000-8000-0026BB765291"` (line 289).
  **There is no `000000B3` VideoSink/AudioSink anywhere in HAP-NodeJS** — the
  prior plan's "VideoSink 0x7B" and the "0x000000B3" candidate are both
  unsupported; 0xB3 is not a public HAP service UUID. **Decision: do not
  implement a VideoSink service in Phase-1** (Open question OQ-1 below).
- Characteristic UUIDs confirmed in HAP-NodeJS `CharacteristicDefinitions.ts`:
  - `0x114` SupportedVideoStreamConfiguration (line 4097)
  - `0x115` SupportedAudioStreamConfiguration (line 3870)
  - `0x116` SupportedRTPConfiguration (line 4016)
  - `0x117` SelectedRTPStreamConfiguration (line 3236)
  - `0x118` SetupEndpoints (line 3400)
  - `0x120` StreamingStatus (line 3803)
- All six are **format `tlv8`** (base64-encoded TLV in HAP+JSON) per
  brutalella/hap `service/camera_rtp_stream_management.go` and the HAP spec
  camera section. Perms: 0x114/0x115/0x116 `pr`; 0x117/0x118 `pr pw`;
  0x120 `pr ev` (go2rtc `pkg/hap/camera/accessory.go` template uses
  `EVPR`/`PR`/`PRPW` the same way).
- Camera RTP Stream Management service is **0x110**, not 0x118 — 0x118 is the
  SetupEndpoints *characteristic* inside it. (Task brief correction confirmed.)

### TLV layouts (verbatim from go2rtc `pkg/hap/camera/ch1*.go`, cross-checked
against homebridge-camera-ffmpeg `streamingDelegate.ts`)

- **0x114 SupportedVideoStreamConfiguration** — repeated TLV-1 entries:
  `VideoCodecConfiguration { 1: CodecType (0=H264), 2: [VideoCodecParameters {
  1: ProfileID (0 baseline / 1 main / 2 high), 2: Level (0=3.1, 1=3.2, 2=4.0),
  3: PacketizationMode (0=non-interleaved), 4: CVOEnabled, 5: CVOID }],
  3: [VideoCodecAttributes { 1: Width u16, 2: Height u16, 3: Framerate u8 }],
  4: [RTPParams] }`
- **RTPParams** `{ 1: PayloadType u8, 2: SSRC u32, 3: MaxBitrate u16 (kbps),
  4: RTCPInterval f32, 5: MaxMTU u16, 6: ComfortNoisePayloadType }`
- **0x115 SupportedAudioStreamConfiguration** — `{ 1: [AudioCodecConfiguration
  { 1: CodecType (0 PCMU, 1 PCMA, 2 AAC-ELD, 3 Opus, 4 MSBC, 5 AMR, 6 ARMWB),
  2: [AudioCodecParameters { 1: Channels u8, 2: BitrateMode (0 var, 1 const),
  3: SampleRate (0=8k, 1=16k, 2=24k), 4: RTPTime ms (20/30/40/60) }],
  3: [RTPParams], 4: ComfortNoise }, 2: ComfortNoiseSupport }`.
  RTPTime for AAC: 8 kHz→60 ms, 16 kHz→30 ms, 24 kHz→20 ms (480 samples).
- **0x116 SupportedRTPConfiguration** — `{ 2: [CryptoSuite] }`, suite bytes
  `0 = AES_CM_128_HMAC_SHA1_80`, `1 = AES_CM_256_HMAC_SHA1_80`, `2 = disabled`.
- **0x117 SelectedRTPStreamConfiguration** — `{ 1: SessionControl {
  1: SessionID (uuid string), 2: Command (0 end, 1 start, 2 suspend, 3 resume,
  4 reconfigure) }, 2: VideoCodecConfiguration, 3: AudioCodecConfiguration }`.
- **0x118 SetupEndpoints** — request `{ 1: SessionID, 3: Address, 4: VideoCrypto,
  5: AudioCrypto }`; response `{ 1: SessionID, 2: Status, 3: Address,
  4: VideoCrypto, 5: AudioCrypto, 6: VideoSSRC u32, 7: AudioSSRC u32 }`.
  `Address { 1: IPVersion, 2: IPAddr, 3: VideoRTPPort u16, 4: AudioRTPPort u16 }`.
  `SRTPCryptoSuite { 1: Suite byte, 2: MasterKey (16 B for AES-128),
  3: MasterSalt (14 B) }`.
- **0x120 StreamingStatus** — single byte: `0 = streaming available,
  1 = in use, 2 = streaming unavailable` (HAP spec; brutalella/hap).

### SRTP suite (verified)

**AES_CM_128_HMAC_SHA1_80** (suite byte 0x00) is what HAP cameras use:
homebridge-camera-ffmpeg spawns ffmpeg with `-srtp_out_suite
AES_CM_128_HMAC_SHA1_80 -srtp_out_params base64(key||salt)`;
@homebridge/camera-utils `dist/srtp.js` builds `srtp_out_params` as
`base64(randomBytes(16) || randomBytes(14))` → 16-byte key + 14-byte salt.
go2rtc lists suite 0 first. The older plan text "AES-CM/128 GCM" is **wrong**
for HAP RTP media. The vendored fork's `src/srtp.rs` already implements
exactly this suite (FFmpeg `ff_srtp_encrypt` parity: RFC 3711 KDF,
`create_iv` with SSRC XOR overlap, 10-byte truncated HMAC tag, FFmpeg's
skip-whole-extension semantics) with FIPS-197 / RFC 3711 / RFC 2202 test
vectors passing. **Decision: use fork `SrtpSession` as-is; no crypto changes.**

### Audio RTP clock (verified)

HAP video RTP clock = **90 kHz** (RFC 6184 H.264). Audio RTP clock = **the
codec sample rate**, NOT 90 kHz: homebridge maps audio as
`a=rtpmap:110 MPEG4-GENERIC/16000/1` with
`a=fmtp:110 profile-level-id=1;mode=AAC-hbr;sizelength=13;indexlength=3;indexdeltalength=3;config=F8F0212C00BC00`
(RFC 3640 MPEG4-GENERIC). Hearthcam's tap emits AAC-LC @ 16 kHz mono, so
**audio timestamps are `pts_ms * 16`** (same convention as `src/restream.rs`,
`AUDIO_CLOCK = 16_000`).

**Payload types are negotiated by the controller** — homebridge logs show
video PT 99 and audio PT 110, not 96/97. `src/rtp.rs` PT_VIDEO=96/PT_AUDIO=97
are only defaults; the pump MUST take PT from the RTPParams inside the
controller's 0x117 SelectedRTPStreamConfiguration write (fall back to
96/97 when absent).

**Open question OQ-2 (audio codec):** HAP's AudioCodecConfiguration enum has
no AAC-LC entry — homebridge uses AAC-**ELD** (`-profile:a aac_eld`) or Opus,
with the MPEG4-GENERIC/AAC-hbr RTP mapping. We advertise codec type 2
(AAC-ELD) @ 16 kHz mono and pass the tap's AAC-LC AUs through unchanged.
Whether the Home app accepts AAC-LC frames on an AAC-ELD negotiation is
unverified; fallback per §4 step 7 is video-only.

**Framing (implemented):** `hapcam::aac_au_to_rtp_payload` emits exactly the
homebridge fmtp mapping — RFC 3640 MPEG4-GENERIC/AAC-hbr with SizeLength=13,
IndexLength=3, IndexDeltaLength=3: per packet, `0x00 0x10` (AU-headers-length
= 16 bits), then a 2-byte AU header (13-bit AU size + 3-bit AU-index 0), then
the raw AAC AU. Max AU size 8191 B (13-bit field; tap AUs are ~120–320 B at
16 kHz so this never binds). Unit-tested in `tests/homekit.rs`
(`aac_au_framing_*`).

### Session flow (verified)

1. Controller GETs /accessories, reads 0x114/0x115/0x116/0x120.
2. Controller writes 0x118 SetupEndpoints with its SessionID (uuid),
   Address (its IP + video/audio RTP ports), Video/AudioCrypto suites.
3. Accessory processes the 0x118 **write** (sink parses it, creates the
   per-session SrtpSessions, caches the response TLV in the bridge) and
   answers **on read of 0x118** (GET returns the response TLV: echoed crypto,
   accessory-chosen Video/Audio SSRCs, status 0) — this is the
   go2rtc/HAP-NodeJS behaviour ("accessory answers on read").
4. Controller writes 0x117 SelectedRTPStreamConfiguration with
   SessionControl.Command=start plus the negotiated Video/Audio
   CodecConfiguration incl. RTPParams (PT, SSRC of the controller's sender,
   MaxBitrate kbps, RTCPInterval, MaxMTU).
5. Media flows SRTP/UDP accessory→controller on the ports from step 2;
   controller→accessory RTCP on the same sockets (liveness). Session UUID
   ties 2–5 together; multiple concurrent streams get distinct SessionIDs.
6. Command=end (0) or connection loss → accessory stops, sets 0x120 back to 0.

homebridge liveness rule (streamingDelegate.ts): timeout =
`max(30s, min(rtcp_interval * 5, 300s))`; no RTCP received in that window →
force-stop the session.

## 2. Architecture decisions

- **Fork strategy:** the vendored `homecore-hap` server dispatch is
  entity-enum based (`HapBridge`/`EntityId`/`HapCharacteristic`). Camera
  support is added as: (a) new pure module `vendor/homecore-hap/src/camera.rs`
  (TLV builders/parsers + tests), (b) enum extensions in `accessory.rs`
  (`HapAccessoryType::Camera`, six camera characteristics,
  `HapCharacteristicValue::Raw(Vec<u8>)`), (c) multi-service accessory model
  in `bridge.rs` (`HapService` list + `add_camera_accessory` +
  `set_characteristic`), (d) iid-layout-aware dispatch in `server.rs`.
  Every deviation from upstream carries a `// hearthcam:` comment.
- **No new dependencies anywhere** — the root `Cargo.lock` is patched
  (`[patch.crates-io] homecore-hap = { path = "vendor/homecore-hap" }`) and
  `--locked` must stay green, so the fork may only use deps already in its
  manifest (Tlv8, base64, uuid, srtp, tokio…).
- **iid layout:** legacy accessories keep service iid 7 / chars 8+; camera
  accessories allocate services at iid 7, 14, 21, … (7 + 7·n) with six
  characteristics each (8–13, 15–20, …). A single layout function in
  `server.rs` serves GET/PUT/events.
- **SetupEndpoints response-on-read:** the write sink (hearthcam `hapcam.rs`)
  parses the request TLV, creates per-session `SrtpSession`s (video+audio from
  the controller's keys), stores the response TLV, and updates the bridge
  mapping so the controller's subsequent GET of 0x118 returns it.
- **Modes:** `single` → one aid, one CameraRTPStreamManagement (0x110) service
  per camera, capped at 8 (Home app multi-camera acceptance is the spike
  question); `per-camera` → one accessory (own PairingStore
  `<data_dir>/homekit/pairings-<slug>.json`, own setup code, own mDNS instance,
  port `cfg.port + index`) per camera. `homekit.only` filters by camera name.
- **Hub limitation (inherited, documented in `src/restream.rs` too):**
  `TapHub` broadcasts `TapFrame`s with **no camera key** and `src/tap.rs` /
  `src/lib.rs` are off-limits, so per-camera demux is impossible. With >1
  camera every pump receives every camera's frames. Spike mitigation: run
  `homekit.only: <name>` (single camera) for the first hardware test.
- **H.265 sources:** tap runs `-c:v copy`, so an `h265: true` stream emits
  HEVC NALs tagged as H.264. `hapcam.rs` routes those NALs through an ffmpeg
  transcode subprocess (stdin: raw HEVC Annex-B with 4-byte start codes;
  stdout: H.264 Annex-B) using `h264_nvenc` when `transcode.engine` is
  `auto`/`nvenc` **and** `ffmpeg -encoders` lists it, else `libx264
  -preset veryfast -tune zerolatency`. Audio is never transcoded (AAC-LC AU
  passthrough).

## 3. Open questions / risks

- **OQ-1 VideoSink (resolved — skip):** the task brief's two candidates were
  both checked against HAP-NodeJS `ServiceDefinitions.ts` / `CharacteristicDefinitions.ts`:
  0x7B is not a camera UUID anywhere, and 0xB3 is
  `CurrentHumidifierDehumidifierState` — a *characteristic* of the
  HumidifierDehumidifier service, not a service and not video-related.
  Conclusion: no public HAP UUID for a "VideoSink" exists; Phase-1 implements
  no VideoSink (homebridge-camera-ffmpeg and go2rtc both work without one).
  If the Home app ever demands it, it would be an Apple-private UUID — open.
- **OQ-2 AAC-LC vs AAC-ELD:** see §1. Video-only fallback if audio fails.
- **OQ-3 RTCP from accessory:** Phase-1 sends RTP only and *receives* RTCP for
  liveness; no SR/RR sender. homebridge relies on ffmpeg's RTCP SR. If the
  Home app stalls without SR, add a minimal RTCP SR sender (open).
- **OQ-4 multi-camera on one aid:** Home app may refuse or merge camera
  services on a single accessory — that is exactly what the spike decides
  (`single` vs `per-camera`).
- **OQ-5 setup hash / QR:** mDNS `sh` TXT requires the setup ID; the fork's
  `PairingStore::setup_hash(setup_id)` needs the QR setup-id which is derived
  from the setup code — verify pairing works by manual 8-digit code entry
  first (Home app supports it), QR as follow-up.
- **Risk:** per-camera mode binds N TCP ports (cfg.port+i) and N mDNS
  instances; pfSense/Kea notes in §4 assume the base port only.
- **Risk:** hub limitation (§2) — multi-camera single accessory will show
  merged video until TapFrame keying exists (maintainer change, out of scope).

## 4. User-side spike procedure (Tower container)

Prereqs: hearthcam runs in the Tower LXC/container on **br0.2**; the WiFi
subnet is **192.168.10.0/24**.

1. **Network reachability** (pfSense):
   - mDNS: UDP 5353 from 192.168.10.0/24 must reach the container's bridge
     interface. If the WiFi VLAN/route blocks multicast, either add a pfSense
     rule allowing UDP 5353 (and reflector) or run an mDNS reflector
     (avahi-reflector) on the router side. Note the container IP in a pfSense
     host alias `hearthcam` for clean rules.
   - Kea: create a **reservation** for the container's MAC → fixed IP (the
     mDNS/HAP pairing binds to the advertised address; a changing IP breaks
     re-pairing).
   - TCP 51830 (HAP control) must be reachable from the WiFi subnet.
2. **Config** (`/etc/hearthcam/hearthcam.yaml`):
   ```yaml
   homekit:
     enabled: true
     mode: single        # fallback: per-camera
     port: 51830
     advertise: true
     only: front-door    # spike: ONE camera (hub limitation §2)
   ```
3. **Start with logs:** `RUST_LOG=hearthcam=debug hearthcam` — watch for
   `hearthcam: HomeKit accessory identity`, the printed **setup code**
   (once, at first provisioning only — it is not recoverable afterwards),
   `HAP advertisement started`, and per-request debug lines.
4. **iPhone pairing:** Home app → Add Accessory → More options… → enter the
   8-digit code manually (QR needs the setup-id/sh path, OQ-5). The camera
   should appear as a camera tile.
5. **Observe / decide mode:**
   - Does the tile stream live video? (Core acceptance.)
   - With `mode: single` and >1 camera service: does Home show one tile per
     service or refuse/merge? (OQ-4 → choose `single` vs `per-camera`.)
   - Is there audio? (OQ-2; if not → video-only fallback: drop the 0x115
     audio codec entry / ignore audio writes.)
6. **Acceptance criteria (Phase-1 spike):**
   - Pairing succeeds with the printed code; accessory survives restart
     (pairings.json persisted).
   - Live H.264 video in the Home app with <2 s glass-to-glass latency feel.
   - StreamingStatus (0x120) flips 1 while streaming, back to 0 after stop.
   - No SRTP decrypt failures in controller logs (Home app is silent; use
     `RUST_LOG=homecore_hap=debug` + our own debug counters).
7. **Fallback:** video-only HomeKit (skip 0x115/audio pump) if audio negotiation
   fails; `per-camera` mode if multi-service single accessory misbehaves.

## 5. Implementation status (2026-12-07)

**Fork (`vendor/homecore-hap`, all deviations marked `// hearthcam:`):**
- `src/camera.rs` (new, ~700 lines): pure TLV8 builders/parsers for 0x114–
  0x118/0x120 payloads (RtpParams, VideoCodecConfiguration,
  AudioCodecConfiguration, SessionControl/SelectedRtpStream,
  SetupEndpointsRequest/Response, StreamingStatus) + UUID constants + unit
  tests. Layouts cross-checked against go2rtc `pkg/hap/camera/ch1*.go`
  (repeated-tag marshalling) and HAP-NodeJS.
- `src/srtp.rs`: bug fixed in the session-state machine (sequence-number
  handling per FFmpeg `ff_srtp_encrypt` parity); fork test suite 60/60 green.
- `src/accessory.rs`: `HapAccessoryType::Camera`, the six camera
  `HapCharacteristic` variants, `HapCharacteristicValue::Raw(Vec<u8>)` (tlv8).
- `src/bridge.rs`: multi-service accessories — `HapService` list,
  `add_camera_accessory(EntityId, Vec<HapService>)`,
  `set_camera_characteristic(entity, service_index, char, value)`.
- `src/server.rs`: iid layout for multi-service camera accessories
  (service i at 7+7·i, six chars each), `CharacteristicWrite.service_index`,
  `write_sink` hook, base64 tlv8 values on the wire.
- `src/lib.rs`: re-exports (camera module, srtp primitives, mdns, pairing).

**Host (`src/hapcam.rs` ~950 lines, `src/homekit.rs` ~330 lines):**
- `hapcam.rs`: camera service factory (0x110 with the six chars),
  `HapCamSink` (0x118 session setup → `SrtpSession` video+audio with the
  controller's master key/salt; 0x117 start/suspend/resume/reconfigure/end →
  `streaming` flag + 0x120 StreamingStatus mirror), per-session RTP send
  paths (`send_video_au`, `send_video_au_ts`, `send_audio_au`), RFC 3640 AAC
  framing, AVCC→Annex-B, idle-session reaper (120 s), ffmpeg transcoder
  (HEVC Annex-B stdin → H.264 Annex-B stdout, AU grouping, nvenc probe).
- `homekit.rs`: `run_homekit` (signature unchanged — `src/main.rs` call site
  untouched), mode dispatch (single ≤8 services / per-camera with
  `pairings-<slug>.json` + `port+i` + own mDNS instance + own setup code),
  `only` filter, mDNS via fork advertiser (LAN-IP probe), media pump
  (hub → PTS-grouped video AUs / AAC audio AUs → SRTP RTP), transcode wiring
  with free-running 30 fps timestamps, 30 s reap tick, final-AU flush.
- `#[path = "hapcam.rs"] mod hapcam;` — a bare `mod hapcam;` inside
  `src/homekit.rs` would resolve to `src/homekit/hapcam.rs`; the attribute
  keeps both files at the `src/` top level as the task brief requires.
- Pure helpers re-exported `pub use hapcam::{...}` from `homekit` so
  `tests/homekit.rs` can exercise them.

**Tests:** `tests/homekit.rs` 28/28 (pure logic: AVCC→Annex-B, Annex-B
split, AAC framing bytes, RTP ts/clocks, camera filter/slug, service mapping
table, fork codec round-trips, SetupEndpoints response round-trip, SRTP
encrypt/decrypt + tamper detection, transcoder selection/args). Full suite:
lib 37/37, media 21/21, storage 12/12, web 10/10, homekit 28/28; fork
60/60 standalone. `cargo check --locked` green; clippy clean on all owned
files (fork retains 3 pre-existing upstream warnings in untouched code).

## 6. Log reading

- `RUST_LOG=hearthcam=debug` — hearthcam homekit/hapcam events (session
  setup, start/stop, transcode spawn, RTCP liveness).
- `RUST_LOG=homecore_hap=debug` — fork server request dispatch.
- Key strings: `HAP request`, `characteristic write accepted`,
  `SetupEndpoints`, `SelectedRTPStreamConfiguration`, `streaming started`.