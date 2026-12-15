#!/usr/bin/env bash
# Start the recorder and HomeKit publisher under a single Docker lifecycle.
set -euo pipefail
pids=()
stop() {
    trap '' TERM INT
    if ((${#pids[@]})); then
        kill -TERM "${pids[@]}" 2>/dev/null || true
        wait "${pids[@]}" 2>/dev/null || true
    fi
}
trap 'stop; exit 0' TERM INT
"$@" &
pids+=("$!")
# Bridge and recorder share the single ffmpeg in /usr/local/bin (BtbN build, NVENC).
PATH=/usr/local/bin:/usr/bin:/bin /usr/local/bin/hksv-rtsp-bridge --config /etc/hksv-rtsp-bridge/config.toml &
pids+=("$!")
# If either required process fails or exits unexpectedly, restart the whole unit.
status=0
wait -n "${pids[@]}" || status=$?
stop
if ((status == 0)); then status=1; fi
exit "$status"
