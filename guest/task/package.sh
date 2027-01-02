#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Staging runs on Linux to preserve symlinks and POSIX modes. Never install anything on the host.
set -euo pipefail
assets="${1:?expected an empty asset directory}"
mode="${2:-local}"
module="${3:--}"
shell_args=()
if [[ "${4:--}" != - ]]; then shell_args=(--srbk "$4"); fi
root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
cd "$root"
if [[ "$mode" == fetch ]]; then
    (cd "$tmp" && apt-get download linux-image-7.0.0-56-generic=7.0.0-56.56 &&
        echo '8151b2f53785fdd46b228b1765ab64bc4ba43e6f5b700e83357f5844a3bbfdba  linux-image-7.0.0-56-generic_7.0.0-56.56_amd64.deb' | sha256sum -c - &&
        dpkg-deb -x linux-image-*.deb extracted && cp extracted/boot/vmlinuz-7.0.0-56-generic "$assets/bzImage")
    (cd "$tmp" && apt-get download linux-modules-7.0.0-56-generic=7.0.0-56.56 &&
        echo '2434e3476eb8f77d37905fd3faddf87026507e4a66aa3e04d12ddccf2e3d34ae  linux-modules-7.0.0-56-generic_7.0.0-56.56_amd64.deb' | sha256sum -c - &&
        dpkg-deb -x linux-modules-*.deb extracted)
    module="$tmp/extracted/usr/lib/modules/7.0.0-56-generic/kernel/drivers/virt/vmgenid.ko.zst"
fi
[[ "$(dd if="$assets/bzImage" bs=1 skip=514 count=4 status=none)" == HdrS ]] || { echo 'missing Linux x86 boot header' >&2; exit 2; }
bash guest/task/build.sh --out "$tmp/agent" --no-pack
bash guest/task/exec/build.sh --out "$tmp/agent"
/usr/bin/python3 -B tests/whp/workloads/stage_initramfs.py --out "$tmp/root"
/usr/bin/python3 -B tests/whp/workloads/pack_orders.py --stage "$tmp/root" --agent "$tmp/agent/task-init" --out "$assets/orders.cpio"
/usr/bin/python3 -B guest/task/pack_exec.py --agent "$tmp/agent/task-init" --exec "$tmp/agent/task-exec" --out "$assets/exec.cpio" "${shell_args[@]}"
if [[ "$module" != - ]]; then
    /usr/bin/python3 -B guest/task/add_vmgenid.py "$module" "$assets/orders.cpio" "$assets/exec.cpio"
fi
