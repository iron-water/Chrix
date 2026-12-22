#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ "$(id -u)" = 0 ] && grep -Eq '(^|[[:space:]])chrix[.]isolated=1([[:space:]]|$)' /proc/cmdline || exit 126
case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) exit 126 ;;
esac
root=/var/lib/chrix-isolated
run=/run/chrix-isolated
backing=isolated-data
check() {
    [ "$(findmnt -rn --mountpoint "$root" -o FSTYPE,FSROOT,MAJ:MIN)" = "ext4 /$backing $(cat /sys/class/block/vdb/dev)" ] &&
        [ "$(cat "$root/.chrix-isolated-v1")" = "$arch" ]
}
if ! check 2>/dev/null; then
    ! mountpoint -q "$root"
    install -d -m0700 "$root" "$run"
    dir=$(mktemp -d "$run/disk.XXXXXXXX")
    trap 'if mountpoint -q "$dir"; then umount "$dir"; fi; rmdir "$dir"' EXIT
    mount -t ext4 -o rw,nosuid,nodev /dev/vdb "$dir"
    [ -d "$dir/$backing" ] && [ ! -L "$dir/$backing" ] && [ "$(cat "$dir/$backing/.chrix-isolated-v1")" = "$arch" ]
    mount --bind "$dir/$backing" "$root"
fi
check
