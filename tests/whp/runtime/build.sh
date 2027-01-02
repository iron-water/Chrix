#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# WSL Ubuntu 26.04 entry point for the Chrix WHP runtime test initramfs.
#
#   bash tests/whp/runtime/build.sh --out <dir> [--agent <task-init>] [...]
#
# Run from the repository root. Pass --help for all build_initrd.py options.
#   wsl.exe -d Ubuntu-26.04 -- bash tests/whp/runtime/build.sh --out .work/whp-runtime
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 -B "$here/build_initrd.py" "$@"
