#!/usr/bin/env bash
# Starts a private PulseAudio server with two null sinks for audio tests (WSL only, no host audio).
set -euo pipefail
RUNTIME=/tmp/chrix-audio-pa
pkill -f "pulseaudio.*chrix-audio-pa" 2>/dev/null || true
rm -rf "$RUNTIME"; mkdir -p "$RUNTIME/pulse"; chmod 700 "$RUNTIME"
export XDG_RUNTIME_DIR="$RUNTIME"
unset PULSE_SERVER || true
pulseaudio --daemonize=no --exit-idle-time=-1 --disallow-exit -n \
  --load="module-native-protocol-unix socket=$RUNTIME/pulse/native auth-anonymous=1" \
  --load="module-null-sink sink_name=chrix_out sink_properties=device.description=ChrixOut" \
  --load="module-null-sink sink_name=chrix_mic sink_properties=device.description=ChrixMic" \
  --load="module-always-sink" > /tmp/chrix-audio-pa.log 2>&1 &
sleep 1.2
export PULSE_SERVER="unix:$RUNTIME/pulse/native"
pactl info | sed -n '1,6p'
pactl list short sinks
pactl list short sources
