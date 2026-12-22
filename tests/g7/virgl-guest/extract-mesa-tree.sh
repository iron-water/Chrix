#!/bin/bash
# Extract the existing gui-assets Mesa/EGL/GLES debs into a private tree (no downloads).
# The tree is the "existing Mesa software package" selection for the virgl-guest demo:
#   mesa-libgallium (libgallium with virpipe), libgl1-mesa-dri (dri loader + swrast links),
#   libegl-mesa0, libglx-mesa0, glvnd (libEGL/libGLESv2/libGLdispatch/libGLX/libGL).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
OUT="$ROOT/.work/product-v1/merge-v326/virgl-guest"
TREE="$OUT/mesa-tree"
DEBS="$ROOT/.work/product-v1/gui-assets/debs/amd64"
rm -rf "$TREE"
mkdir -p "$TREE"
cd "$DEBS"
n=0
for deb in \
  libglvnd0_1.7.0-3_amd64.deb \
  libegl1_1.7.0-3_amd64.deb \
  libgles2_1.7.0-3_amd64.deb \
  libglx0_1.7.0-3_amd64.deb \
  libgl1_1.7.0-3_amd64.deb \
  libegl-mesa0_26.0.8-1ubuntu0.3_amd64.deb \
  libglx-mesa0_26.0.8-1ubuntu0.3_amd64.deb \
  libgl1-mesa-dri_26.0.8-1ubuntu0.3_amd64.deb \
  mesa-libgallium_26.0.8-1ubuntu0.3_amd64.deb ; do
  dpkg-deb -x "$deb" "$TREE"
  n=$((n + 1))
done
echo "extracted $n debs into $TREE"
G=$(ls "$TREE"/usr/lib/x86_64-linux-gnu/libgallium-*.so | head -1)
echo "== virpipe evidence inside $(basename "$G") =="
strings "$G" | grep -i -E '^GALLIUM_DRIVER$|VTEST_SOCKET_NAME|\.virgl_test|^virpipe$' | sort -u
echo "== dri modules in the tree =="
ls "$TREE/usr/lib/x86_64-linux-gnu/dri"
