# hearthcam

A Rust NVR + Apple HomeKit camera server. Replaces Scrypted on the same
recording drive: records RTSP streams to segmented MP4 on disk, exposes every
camera to Apple Home as a HomeKit camera (live video + listen-in audio),
serves a web UI (live grid, history timeline, downloads, status), and can
restream any camera/tier over RTSP.

Single binary, no database server, no frontend build step. ffmpeg does the
media work (record, segment, transcode); Rust owns the pipelines, the SQLite
segment index, retention, HomeKit, and the web layer.

## Apple Home setup

For the setup verified with Apple Home, keep Hearthcam as the recorder and use the [separate RTSP-to-HomeKit bridge](docs/homekit-sidecar.md) to publish cameras. It pairs each camera individually and does not require Matter.

## Features

- **Recording** — one ffmpeg process per (camera, tier) copies RTSP →
  segmented MP4 (`{root}/{camera}/{tier}/YYYY/MM/DD/seg_*.mp4`, 10 s default),
  each segment indexed in SQLite (WAL). Segment writes are temp-name →
  rename → DB-row (crash-safe); restarts use exponential backoff.
- **Tiered retention** — per-(camera, tier) `max_age`, plus capacity-based
  deletion: above the high watermark (default 0.92 of the recording volume)
  the globally oldest segments are deleted until the low watermark (0.85);
  above a 0.99 hard floor, `max_age` is ignored. Orphan files (>1 h, not in
  the DB, not `*.part`) are swept.
- **HomeKit** — a fork of the vendored `homecore-hap` library extended with
  CameraRTPStreaming (0x118), CameraControl (0x117), VideoSink (0x7B) and
  per-session SRTP. Two topologies: `single` (one accessory, one camera
  service per stream — preferred) and `per-camera` (one accessory per camera,
  own setup code — fallback if the Home app rejects multi-camera accessories).
  H.265 sources are transcoded to H.264 for HomeKit (NVENC with CPU
  libx264 fallback — a GPU is never a hard dependency).
- **Web UI** — live grid (MSE, muted by default, per-tile unmute), history
  timeline from the SQLite index with visible gaps and 1x/2x/4x scrub,
  segment downloads (streaming fMP4 concat, optional ffmpeg fast-start
  remux), status page (disk usage vs watermarks, per-camera freshness).
  Single admin: argon2 password hash, HMAC session cookie, CSRF header.
- **RTSP restream** (optional) — `rtsp://<host>:8554/<camera>/<tier>`,
  RTP-over-TCP interleaved, for VLC/ffmpeg/other NVRs.

Architecture: each (camera, tier) runs **two** ffmpeg processes — a recorder
(segmenting to disk) and a tap (MPEG-TS to a pipe, demuxed in Rust, published
on an in-process broadcast hub). HomeKit, restream, and the web live player
all consume the hub; the recorder never depends on them. Cameras therefore see
two connections each (Scrypted does the same), which isolates restart storms.

## Build

```sh
cargo build --release        # binary at target/release/hearthcam
cargo test                   # unit + integration tests
```

The vendored `homecore-hap` fork builds with the standard toolchain (SQLite is
bundled; a C compiler is required, as with any rusqlite/bundled build).

## Docker

```sh
docker build -t hearthcam .
docker run --rm hearthcam ffmpeg -hide_banner -encoders | grep nvenc   # sanity check
```

The image carries ffmpeg with NVENC/NVDEC (BtbN build) plus libx264. Run with
`--gpus=all` for NVENC transcode; `transcode.engine: cpu` works without a GPU.

## Configuration

`/etc/hearthcam/hearthcam.yaml` (see [`hearthcam.example.yaml`](hearthcam.example.yaml)
— fill in real credentials, `chmod 600`, never commit):

```yaml
listen: "0.0.0.0:3000"
data_dir: "/data"
recordings:
  root: "/recordings"
  segment_secs: 10
  high_watermark: 0.92
  low_watermark: 0.85
homekit:
  enabled: true
  mode: "single"        # or "per-camera"
  port: 51830
restream:
  enabled: false
  port: 8554
transcode:
  engine: "auto"        # auto | nvenc | cpu
cameras:
  - name: front
    streams:
      - tier: main
        url: "rtsp://admin:PASSWORD@10.2.0.5:554/unicast"
        retention: { max_age: "7d" }
```

Admin password for the web UI: set `HEARTHCAM_ADMIN_PASSWORD` (plaintext;
hashed once to `<data_dir>/users.toml` at first boot) or
`HEARTHCAM_ADMIN_PASSWORD_HASH` (argon2 PHC, takes precedence).

## Deployment (unRAID "Tower")

- Image: `ghcr.io/joesteffee/hearthcam:latest` (GitHub Actions publishes on
  push to `main` and `v*.*.*` tags).
- CA template: [`templates/hearthcam.xml`](templates/hearthcam.xml) — network
  `br0.2` (same as Scrypted), mounts `/mnt/cache/appdata/hearthcam` → `/data`
  and `/mnt/disks/SEC_CAMERAS` → `/recordings`, config mounted read-only,
  `--gpus=all`, Traefik label for `hearthcam.int.somewhat.me`.
- HomeKit needs mDNS (UDP 5353) on the container network and the container IP
  reachable from the Wi-Fi subnet (pfSense: add to the appropriate alias /
  pin a DHCP reservation — see README of the house network wiki).
- Cutover from Scrypted: run both for 48 h on the same drive (different
  subdirectories), verify 8 cameras recording with no gaps, then stop
  Scrypted. See `docs/spike-runbook.md` for the HomeKit pairing spike that
  decides `homekit.mode`.

## Phase status

- [x] Recorder core (segmenting, index, retention)
- [x] RTSP restream
- [x] Web UI (live, history, downloads, status)
- [~] HomeKit camera support — implemented against the HAP spec; the
  iPhone pairing spike (`docs/spike-runbook.md`) is the hardware gate that
  validates topology + protocol assumptions before cutover.

## License

MIT — see [LICENSE](LICENSE).