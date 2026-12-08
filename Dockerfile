# syntax=docker/dockerfile:1
# Build stage: compile the Rust binary (vendored homecore-hap fork included).
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY vendor ./vendor
COPY src ./src
# src/web.rs include_str!()s ../web/static/* — the web tree is a build input.
COPY web ./web
RUN cargo build --release --locked

# Runtime stage: Debian slim + ffmpeg with NVENC/NVDEC/ffnvcodec.
# BtbN's linux64-gpl build ships h264_nvenc/hevc_nvenc/cuvid and libx264 as a
# CPU fallback; the NVIDIA libraries are dlopened at runtime, so the image
# needs `--gpus=all` only when NVENC transcode is actually used (engine: cpu
# works without a GPU).
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tzdata curl xz-utils \
 && rm -rf /var/lib/apt/lists/*
ADD https://github.com/BtbN/FFmpeg-Builds/releases/download/latest/ffmpeg-master-latest-linux64-gpl.tar.xz /tmp/ffmpeg.tar.xz
# BtbN nests binaries under <release>/bin/ — extract fully, locate with find
# (glob patterns are brittle across tar implementations; --wildcards needed).
RUN set -eux; \
    mkdir -p /tmp/ff; \
    tar -xf /tmp/ffmpeg.tar.xz -C /tmp/ff; \
    install -m 755 "$(find /tmp/ff -name ffmpeg -type f | head -1)" /usr/local/bin/ffmpeg; \
    install -m 755 "$(find /tmp/ff -name ffprobe -type f | head -1)" /usr/local/bin/ffprobe; \
    rm -rf /tmp/ff /tmp/ffmpeg.tar.xz; \
    ffmpeg -hide_banner -encoders 2>/dev/null | grep -q h264_nvenc
COPY --from=build /src/target/release/hearthcam /usr/local/bin/hearthcam
EXPOSE 3000 51830 8554
VOLUME /data /recordings
CMD ["hearthcam", "--config", "/etc/hearthcam/hearthcam.yaml"]