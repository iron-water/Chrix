#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Repeatable build of the Chrix guest task agent and probe (run inside WSL/Linux).
#
#   bash guest/task/build.sh [--out DIR] [--no-pack] [--timeout SEC]
#
# Outputs (default DIR = <repo>/.work/guest-task, which is gitignored):
#   task-init    static C17 PID 1 agent (guest/task/task-init.c)
#   task-probe   static test probe        (guest/task/task-probe.c)
#   task.cpio    deterministic initramfs  (via guest/task/pack.py)
#
# Every binary is compiled twice into separate directories and compared
# byte-for-byte, so a non-reproducible build fails here instead of drifting.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
out="$root/.work/guest-task"
do_pack=1
timeout_sec=30

usage() {
    sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --out) [ $# -ge 2 ] || { echo "build.sh: --out needs a directory" >&2; exit 2; }
               out="$2"; shift 2 ;;
        --out=*) out="${1#*=}"; shift ;;
        --no-pack) do_pack=0; shift ;;
        --timeout) [ $# -ge 2 ] || { echo "build.sh: --timeout needs seconds" >&2; exit 2; }
                   timeout_sec="$2"; shift 2 ;;
        --timeout=*) timeout_sec="${1#*=}"; shift ;;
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

"$cc" "${cflags[@]}" -o "$out/task-init" "$here/task-init.c"
"$cc" "${cflags[@]}" -o "$out/task-probe" "$here/task-probe.c"

# Second, independent compile into a different directory: must be identical.
mkdir -p "$tmp/rebuild"
"$cc" "${cflags[@]}" -o "$tmp/rebuild/task-init" "$here/task-init.c"
"$cc" "${cflags[@]}" -o "$tmp/rebuild/task-probe" "$here/task-probe.c"
for name in task-init task-probe; do
    if ! cmp -s "$out/$name" "$tmp/rebuild/$name"; then
        echo "build.sh: $name is not reproducible (two builds differ)" >&2
        exit 1
    fi
done

echo "build.sh: built $out/task-init and $out/task-probe (reproducible)"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$out/task-init" "$out/task-probe"
fi

if [ "$do_pack" = 1 ]; then
    if ! command -v python3 >/dev/null 2>&1; then
        echo "build.sh: python3 not found; skipping initramfs pack (use --no-pack)" >&2
        exit 127
    fi
    python3 "$here/pack.py" --agent "$out/task-init" --probe "$out/task-probe" \
        --timeout "$timeout_sec" --out "$out/task.cpio" -- /task/probe echo chrix-smoke
fi
