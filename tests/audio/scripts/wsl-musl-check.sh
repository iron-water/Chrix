#!/usr/bin/env bash
# Static musl build check for the guest relay (mirrors zig cc -target *-linux-musl).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT"
WORK=/tmp/chrix-audio-build
mkdir -p "$WORK"
echo "== musl static build: chrix-audio =="
musl-gcc -static -Os -s -Wall -Wextra -Werror -o "$WORK/chrix-audio-musl" native/g3/guest/chrix-audio.c -ldl -lpthread
file "$WORK/chrix-audio-musl" || true
ls -la "$WORK/chrix-audio-musl"
echo "musl build ok"
