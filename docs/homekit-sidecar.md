# Apple Home via a separate RTSP bridge

Use Hearthcam for local recording and the web UI, and [hksv-rtsp-bridge](https://github.com/Im-Fran/hksv-rtsp-bridge) to publish the cameras in Apple Home. This is the configuration verified on an iPhone after the built-in HAP publisher repeatedly failed with “Accessory out of compliance.” It uses classic HAP, not Matter or HSV3.

## Build the bridge

The tested bridge was upstream v0.1.2 with the [compatibility patch](homekit/bridge-compat.patch): the patch redacts Hearthcam’s RTSP query token and represents unsigned RTP SSRCs in FFmpeg’s signed `-ssrc` option without changing the bits on the wire. The upstream bridge is GPL-3.0 and runs as a separate container.

```sh
# Run from the Hearthcam checkout.
patch="$PWD/docs/homekit/bridge-compat.patch"
git clone --branch v0.1.2 https://github.com/Im-Fran/hksv-rtsp-bridge.git
cd hksv-rtsp-bridge
git checkout --detach 33557a74b64e174e00f05a13a78882c9a477a785
git apply "$patch"
docker build --build-arg TARGETARCH=amd64 -t local/hksv-rtsp-bridge:0.1.2-hearthcam .
```

Use a Hearthcam build that includes the RTSP TCP track-routing fix in `src/restream.rs`. Without it, a video-only RTSP client can receive unrequested AAC on the RTCP channel. To reproduce the recorder used in the initial deployment exactly, apply only the `src/restream.rs` change to revision `8ccb52270703b06326259e03f3f76f4791172b3e`.

## Configure and pair

1. Enable the authenticated Hearthcam RTSP restream. Turn off Hearthcam’s built-in publisher (`homekit.enabled: false`) once the replacement is ready; otherwise old accessories can still appear in discovery. Keep the recorder, recordings, and web settings intact. Pulling an image and restarting an existing container does not update its image; recreate the container and check the running revision.
2. Create the bridge `config.toml` using the upstream example. Set `hsv3 = false`, choose a fresh private `setup_code`, and define one `[[camera]]` per camera. Use a reachable Hearthcam LAN address in `rtsp://RECORDER:8554/CAMERA/TIER?token=REPLACE_ME`. Supply that URL as both `main` and `sub` if only one H.264 tier is available. Prefer the H.264 substream if the main tier uses HEVC: Hearthcam’s RTSP restream does not serve HEVC. This does not change which tiers Hearthcam records.
   RTSP sends the query token over the network without TLS; keep the connection on a trusted LAN.
3. Start the bridge using the upstream Docker Compose setup, substituting the image built above. Put it on a LAN where Apple Home can discover and reach its `_hap._tcp` advertisements. If using a LAN-attached container network, give the bridge a stable address; do not route HAP through an HTTP proxy. Mount `config.toml` read-only and keep the bridge’s state directory on persistent storage. Keep the setup code, token and pairing database out of version control.
4. In Apple Home, use Add Accessory → More Options and choose the new camera name. Pair each camera separately using the shared `setup_code` from the bridge config. Keep existing bridge state across upgrades; deleting it changes the accessory identities.

The verified scope is live video, snapshots and listen-in audio. Hearthcam’s RTSP restream provides AAC audio; the bridge decodes it with a small ffmpeg (to G.711 A-law, 8 kHz mono) and publishes it as the 16 kHz Opus stream Apple Home expects. Motion triggers and iCloud recording were not configured or verified. A camera can advertise and pair even if its RTSP source is offline.

## Run both processes in one container (optional)

For one Docker container rather than two, build [the combined image](../deploy/homekit/Dockerfile.combined). It builds the recorder and the bridge from source in one multi-stage Dockerfile and ships a single ffmpeg in `/usr/local/bin` (the BtbN NVENC build), used by both processes. The bridge source is the fork `joesteffee/hksv-rtsp-bridge`, pinned by `BRIDGE_REV` in the Dockerfile; it carries the compatibility patch (token redaction, unsigned SSRC) plus the HomeKit streaming fixes: one H.264 slice per frame, non-interleaved packetization, HAP StreamingStatus parity, and audio timestamps that work with ffmpeg 6+.

CI publishes the combined image on every push to `main` as `ghcr.io/joesteffee/hearthcam:homekit` (and `:homekit-<sha>`). To build it locally from the Hearthcam checkout:

```sh
docker build -f deploy/homekit/Dockerfile.combined -t hearthcam-homekit .
```

Use the recorder's existing runtime options and mounts, plus the bridge config file at `/etc/hksv-rtsp-bridge/config.toml` (read-only) and its persistent state at the configured `state_dir`. Keep the existing recorder address and stop the standalone bridge before starting the combined image. The HomeKit publisher discovers on the recorder’s address after the move. Keep the bridge’s device IDs, controller records, and setup code by reusing its state and configuration. Do not run two copies with the same accessory identities.

## Verify or roll back

Verify DNS-SD discovery, then pair in Apple Home and open a live stream. For automated testing, use an independent controller on disposable bridge state: Pair Setup claims an accessory, so do not use disposable controller credentials against live identities. Check the recorder’s HTTPS login page and ongoing local recordings after a container change.

To revert, stop the separate bridge and restore the previous recorder image and configuration. Preserve both the built-in publisher’s pairing files and the bridge’s state in case you switch again.
