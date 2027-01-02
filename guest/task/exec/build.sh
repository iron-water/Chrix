#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Repeatable build of the Chrix guest command executor (run inside WSL/Linux).
#
#   bash guest/task/exec/build.sh [--out DIR]
#
# Outputs (default DIR = <repo>/.work/guest-exec, which is gitignored):
#   task-exec    static C17 guest executor (guest/task/exec/exec.c)
#
# The binary is compiled twice into separate directories and compared
# byte-for-byte, so a non-reproducible build fails here instead of drifting.
# Pack it into the initramfs as /task/exec (see README.md):
#   python3 guest/task/pack.py --agent <task-init> --exec <task-exec>:/task/exec ...
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
out="$root/.work/guest-exec"

usage() {
    sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --out) [ $# -ge 2 ] || { echo "build.sh: --out needs a directory" >&2; exit 2; }
               out="$2"; shift 2 ;;
        --out=*) out="${1#*=}"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "build.sh: unknown argument: $1" >&2; exit 2 ;;
    esac
done

case "$out" in
    /*) ;;
    *) out="$PWD/$out" ;;
esac

cc="${CC:-gcc}"
if ! command -v "$cc" >/dev/null 2>&1; then
    echo "build.sh: C compiler '$cc' not found; run this script inside WSL or Linux" >&2
    exit 127
fi

# Fixed flags: C17, static, no PIE, no build-id, source path mapped to '.' so
# the object bytes do not depend on the checkout location.
cflags=(-std=c17 -Os -static -fno-pie -no-pie -Wl,--build-id=none
        -Wall -Wextra -Werror "-ffile-prefix-map=$root=.")

mkdir -p "$out"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

"$cc" "${cflags[@]}" -o "$out/task-exec" "$here/exec.c"

# Second, independent compile into a different directory: must be identical.
mkdir -p "$tmp/rebuild"
"$cc" "${cflags[@]}" -o "$tmp/rebuild/task-exec" "$here/exec.c"
if ! cmp -s "$out/task-exec" "$tmp/rebuild/task-exec"; then
    echo "build.sh: task-exec is not reproducible (two builds differ)" >&2
    exit 1
fi

echo "build.sh: built $out/task-exec (reproducible)"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$out/task-exec"
fi
