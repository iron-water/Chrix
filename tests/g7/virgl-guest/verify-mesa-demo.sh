#!/bin/bash
# Software-path verification of the EGL/GLES2 demo against the existing gui-assets Mesa
# packages (extracted private tree). No downloads, no hardware GPU, no display server:
# EGL surfaceless + llvmpipe only. This script must not and does not touch any microphone
# or audio device; it only creates an offscreen renderbuffer.
set -euo pipefail
ROOT=/mnt/c/Projects/Chrix
OUT="$ROOT/.work/product-v1/merge-v326/virgl-guest"
TREE="$OUT/mesa-tree"
BUILD="$OUT/build"
mkdir -p "$BUILD" "$OUT/evidence"
cd "$ROOT"

echo "== compile: egl-gles2-demo (no EGL/GLES headers, dlopen at runtime) =="
gcc -O2 -Wall -Wextra -Werror -o "$BUILD/egl-gles2-demo" tests/g7/virgl-guest/egl-gles2-demo.c -ldl

echo "== run: demo on the extracted gui-assets Mesa 26.0.8 tree (libgallium has virpipe) =="
export LD_LIBRARY_PATH="$TREE/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export LIBGL_DRIVERS_PATH="$TREE/usr/lib/x86_64-linux-gnu/dri"
export __EGL_VENDOR_LIBRARY_FILENAMES="$TREE/usr/share/glvnd/egl_vendor.d/50_mesa.json"
export LIBGL_ALWAYS_SOFTWARE=1
unset DISPLAY WAYLAND_DISPLAY || true
timeout 120 "$BUILD/egl-gles2-demo" --require-software "$@"
