#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Builds the guest side of the WHP FUSE + overlayfs experiment:
#   1. compiles guest/fuse-guest.c into a static x86-64 ELF (twice, byte-compare)
#   2. packs a newc initramfs with guest/task/pack.py using the existing
#      task-init PID 1 agent, the overlayfs module and the guest binary.
#
# Run from WSL (Ubuntu-26.04):
#   bash tests/whp/projection/build_guest.sh
#
# Environment:
#   OUT_DIR  output directory (default: <repo>/.work/whp-projection)
#   CC       compiler (default: gcc)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
out="${OUT_DIR:-$repo/.work/whp-projection}"
cc="${CC:-gcc}"

mkdir -p "$out"

src="$here/guest/fuse-guest.c"
[ -f "$src" ] || { echo "build_guest.sh: missing $src" >&2; exit 1; }

bash "$repo/guest/task/build.sh" --out "$out/agent" --no-pack
task_init="$out/agent/task-init"
overlay_ko="${OVERLAY_MODULE:-$repo/.work/whp-assets/drivers/rootfs/usr/lib/modules/7.0.0-56-generic/kernel/fs/overlayfs/overlay.ko.zst}"
if [ ! -f "$overlay_ko" ]; then
    echo "build_guest.sh: missing overlay module: $overlay_ko" >&2
    exit 1
fi

echo "== compiling guest binary (static, -Wall -Wextra -Werror)"
flags=(-static -O2 -pthread -Wall -Wextra -Werror)
"$cc" "${flags[@]}" -o "$out/fuse-guest.build1" "$src"
"$cc" "${flags[@]}" -o "$out/fuse-guest.build2" "$src"
h1="$(sha256sum "$out/fuse-guest.build1" | awk '{print $1}')"
h2="$(sha256sum "$out/fuse-guest.build2" | awk '{print $1}')"
if [ "$h1" != "$h2" ]; then
    echo "build_guest.sh: non-deterministic compile ($h1 != $h2)" >&2
    exit 1
fi
mv "$out/fuse-guest.build1" "$out/fuse-guest"
rm -f "$out/fuse-guest.build2"
echo "fuse-guest sha256=$h1 bytes=$(stat -c %s "$out/fuse-guest")"

echo "== packing initramfs"
python3 "$repo/guest/task/pack.py" \
    --agent "$task_init" \
    --exec "$out/fuse-guest=/task/fuse-guest" \
    --file "$overlay_ko=/task/overlay.ko:0644" \
    --timeout 120 \
    --out "$out/initramfs.cpio" \
    -- /task/fuse-guest

echo "initramfs sha256=$(sha256sum "$out/initramfs.cpio" | awk '{print $1}') bytes=$(stat -c %s "$out/initramfs.cpio")"
echo "build_guest.sh: ok"
