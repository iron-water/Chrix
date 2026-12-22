#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# WSL smoke only. Uses a private Unix socket and an explicit synthetic monitor.
set -eu
umask 077
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || { echo 'usage: verify-software.sh pulseaudio|pipewire-pulse [elf-only]' >&2; exit 2; }
backend=$1
variant=${2:-playback}
case "$variant" in elf-only|playback) ;; *) exit 2;; esac
case "$backend" in pulseaudio|pipewire-pulse) ;; *) exit 2;; esac
case "$(uname -r)" in *microsoft*|*WSL*) ;; *) echo 'WSL required' >&2; exit 2;; esac
[ "$(id -u)" = 1000 ] && [ "$(id -g)" = 1000 ] || { echo 'run as fixture UID/GID 1000' >&2; exit 2; }
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
tests="$root/tests/g7/audio"
out="$root/.work/product-v1/merge-v326/g7-audio-final"
profile="$out/payloads/$backend.tar.gz"
expected=$(python3 -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["profiles"][sys.argv[2]]["sha256"])' "$out/payloads/payloads.json" "$backend")
# Use a short name for sun_path. Checkout files, DEBs and logs stay inside the
# authorized output. If DrvFs rejects AF_UNIX here, only the real guest can run
# this check under the current write boundary.
scratch=${G7_AUDIO_SCRATCH:-$out}
case "$(realpath "$scratch")" in "$out"|"$out"/wsl-tmpfs.*) ;; *) echo 'unexpected audio fixture scratch' >&2; exit 2;; esac
work=$(mktemp -d "$scratch/wsl-${backend}.XXXXXX")
exec 9<"$work"
private="/proc/$$/fd/9"
export G7_WSL_SOFTWARE_ONLY=1
trap 'rmdir "$work" 2>/dev/null || true' EXIT
if [ "$variant" = elf-only ]; then
    trap 'rm -rf -- "$work"' EXIT
    sh "$tests/guest-sync.sh" prepare "$backend" "$private/." "$profile" "$expected"
    sh "$tests/guest-sync.sh" verify-elf "$backend" "$private/."
    exit 0
fi
# Fail immediately, before extracting or starting an audio process, if the
# owning filesystem cannot provide Linux Unix sockets.
python3 -I -S -B - "$private/socket-check" <<'PY'
from pathlib import Path
import socket
import sys
path = Path(sys.argv[1])
try:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(path))
except OSError as error:
    raise SystemExit(f'private AF_UNIX unavailable on this filesystem: {error}')
finally:
    path.unlink(missing_ok=True)
PY
server= reader=
cleanup() {
    for process in "$reader" "$server"; do
        [ -z "$process" ] || { kill "$process" 2>/dev/null || true; wait "$process" 2>/dev/null || true; }
    done
    for f in server.log pipewire.log pipewire-pulse.log wireplumber.log pactl-info.log pactl-error.log monitor.log; do
        [ ! -f "$work/$f" ] || cp "$work/$f" "$out/wsl-${backend}-$f"
    done
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
sh "$tests/guest-sync.sh" prepare "$backend" "$private/." "$profile" "$expected"
sh "$tests/guest-sync.sh" serve "$backend" "$private/." >"$private/server.log" 2>&1 & server=$!
sh "$tests/guest-sync.sh" discover "$backend" "$private/."
[ "$(test -S "$private/run/pulse/native" && echo yes)" = yes ]
export PATH="$private/tree/usr/bin:/usr/bin:/bin"
export LD_LIBRARY_PATH="$private/tree/usr/lib/x86_64-linux-gnu:$private/tree/usr/lib/x86_64-linux-gnu/pulseaudio"
if [ "$backend" = pulseaudio ]; then
    for modules in "$private/tree"/usr/lib/pulse-*/modules; do LD_LIBRARY_PATH="$LD_LIBRARY_PATH:$modules"; done
fi
export PULSE_SERVER="unix:$private/run/pulse/native" PULSE_CLIENTCONFIG="$private/client.conf" PULSE_COOKIE="$private/run/cookie"
export XDG_RUNTIME_DIR="$private/run" HOME="$private/home"
# The only record stream in this smoke is the named software monitor. The output
# graph has already been verified to contain no other source or output.
timeout 4 parec --raw --format=s16le --rate=48000 --channels=2 --latency-msec=20 \
  --device=chrix_out.monitor >"$private/monitor.raw" 2>"$private/monitor.log" & reader=$!
sleep 0.2
G7_PCM_PATTERN=witness sh "$tests/guest-sync.sh" play "$backend" "$private/."
code=0
wait "$reader" || code=$?
reader=
[ "$code" -eq 0 ] || [ "$code" -eq 124 ]
python3 -I -S -B - "$private/monitor.raw" <<'PY'
from pathlib import Path
import struct
import sys
pcm = Path(sys.argv[1]).read_bytes()
assert len(pcm) % 4 == 0
positive = negative = 0
for left, right in struct.iter_unpack('<hh', pcm):
    assert abs(left) <= 32 and abs(right) <= 32, (left, right)
    positive += left >= 8 and right <= -8
    negative += left <= -8 and right >= 8
assert positive >= 240 and negative >= 240, (positive, negative)
print(f'PASS software monitor returned {len(pcm)//4} stereo frames; witness positive={positive} negative={negative}')
PY
