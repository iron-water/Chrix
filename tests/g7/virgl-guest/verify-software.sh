#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# WSL-local verification for the Chrix virgl-guest deliverable. Everything is local:
# socketpair() and AF_UNIX peers replace AF_VSOCK, the Mesa packages are the existing
# gui-assets debs, and no software is downloaded or installed. Nothing here touches a
# microphone, an audio device or a network interface.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
OUT="$ROOT/.work/product-v1/merge-v326/virgl-guest"
BUILD="$OUT/build"
EV="$OUT/evidence"
mkdir -p "$BUILD" "$EV"
cd "$ROOT"

echo "== build: relay (glibc), relay (musl static), relay test-endpoint build, tests, demo =="
gcc -O2 -Wall -Wextra -Werror -o "$BUILD/chrix-virgl-relay" native/g3/guest/chrix-virgl-relay.c
musl-gcc -static -Os -s -Wall -Wextra -Werror -o "$BUILD/chrix-virgl-relay.musl" native/g3/guest/chrix-virgl-relay.c
gcc -O2 -Wall -Wextra -Werror -DCHRIX_VIRGL_TEST_ENDPOINT -o "$BUILD/chrix-virgl-relay.test" native/g3/guest/chrix-virgl-relay.c
gcc -O2 -Wall -Wextra -Werror -pthread -DCHRIX_VIRGL_TEST_ENDPOINT -o "$BUILD/chrix-virgl-relay-tests" tests/g7/virgl-guest/chrix-virgl-relay-tests.c
gcc -O2 -Wall -Wextra -Werror -o "$BUILD/egl-gles2-demo" tests/g7/virgl-guest/egl-gles2-demo.c -ldl
file "$BUILD/chrix-virgl-relay.musl"

echo "== run: chrix-virgl-relay-tests (socketpair + local AF_UNIX peers) =="
timeout 180 "$BUILD/chrix-virgl-relay-tests" 2>&1 | tee "$EV/relay-tests.log"

echo "== Mesa package tree from the existing gui-assets debs =="
if [ ! -e "$OUT/mesa-tree/usr/lib/x86_64-linux-gnu/libgallium-26.0.8-1ubuntu0.3.so" ]; then
    bash tests/g7/virgl-guest/extract-mesa-tree.sh 2>&1 | tee "$EV/mesa-tree-inspect.log"
else
    {
        echo "mesa-tree present (use rm -rf $OUT/mesa-tree to re-extract)"
        ls "$OUT/mesa-tree/usr/lib/x86_64-linux-gnu/dri"
    } | tee "$EV/mesa-tree-inspect.log"
fi

echo "== run: EGL/GLES2 demo on the software renderer (llvmpipe, EGL surfaceless) =="
bash tests/g7/virgl-guest/verify-mesa-demo.sh --require-software 2>&1 | tee "$EV/demo-software.log"

echo "== run: virpipe -> private VTEST_SOCKET_NAME -> relay -> host peer (no real vtest server) =="
timeout 120 python3 -B -u tests/g7/virgl-guest/virpipe-socket-check.py "$OUT" 2>&1 | tee "$EV/virpipe-socket-check.log"
