#!/usr/bin/env bash
# Builds the Linux guest relay and runs its targeted tests inside WSL (repository layout).
# Usage: wsl -d Ubuntu-26.04 -- bash <repo>/tests/audio/scripts/wsl-test-guest.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT"
WORK=/tmp/chrix-audio-build
rm -rf "$WORK"; mkdir -p "$WORK"

echo "== compile: guest relay (production binary, vsock only) =="
gcc -O2 -Wall -Wextra -Werror -o "$WORK/chrix-audio" native/g3/guest/chrix-audio.c -ldl -lpthread
echo "== compile: guest relay (test endpoint hook) =="
gcc -O2 -Wall -Wextra -Werror -DCHRIX_AUDIO_TEST_ENDPOINT -o "$WORK/chrix-audio-test" native/g3/guest/chrix-audio.c -ldl -lpthread
echo "== compile: relay tests =="
gcc -O2 -Wall -Wextra -Werror -pthread -o "$WORK/relay-tests" tests/audio/guest/relay-tests.c -ldl
echo "== compile: pa-live =="
gcc -O2 -Wall -Wextra -Werror -pthread -o "$WORK/pa-live" tests/audio/guest/pa-live.c -ldl -lm

echo "== compile: init script syntax =="
sh -n native/g3/guest/chrix-audio-init.sh
echo "== run: relay tests (socketpair fake host) =="
"$WORK/relay-tests"

echo "== start private PulseAudio (null sinks) =="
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
PA_PID=$!
sleep 1.2
export PULSE_SERVER="unix:$RUNTIME/pulse/native"
pactl list short sinks

echo "== run: pa-live (dlopen libpulse-simple against real PulseAudio null sinks) =="
"$WORK/pa-live"
RC=$?
kill "$PA_PID" 2>/dev/null || true
exit $RC
