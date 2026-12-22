#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Software-only validation in a process-private mount/user namespace. The only
# mount, an ephemeral RAM-backed directory, lives under the allowed G7 output.
set -eu
[ "$#" -eq 1 ] || { echo 'usage: verify-private-wsl.sh pulseaudio|pipewire-pulse' >&2; exit 2; }
case "$1" in pulseaudio|pipewire-pulse) ;; *) exit 2;; esac
case "$(uname -r)" in *microsoft*|*WSL*) ;; *) exit 2;; esac
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
out="$root/.work/product-v1/merge-v326/g7-audio-final"
# Do not mount over the repository or any shared system path. The fresh leaf
# starts empty, and disappears from the process namespace at exit.
work=$(mktemp -d "$out/wsl-tmpfs.XXXXXX")
trap 'rmdir "$work"' EXIT
# Retain capabilities only in the new user/mount namespace for the temporary
# mount. Subsequent audio executables run as unprivileged UID 1000.
unshare --user --map-current-user --keep-caps --mount --propagation private --fork /bin/sh -eu -c '
    out=$1 script=$2 backend=$3
    tmpdir=$4
    mount -t tmpfs -o mode=0700,size=168m,nodev,nosuid tmpfs "$tmpdir"
    trap "umount -l \"$tmpdir\"" EXIT
    G7_AUDIO_SCRATCH="$tmpdir" setpriv --no-new-privs --ambient-caps=-all --bounding-set=-all /bin/sh "$script" "$backend"
' g7-audio "$out" "$root/tests/g7/audio/verify-software.sh" "$1" "$work"
