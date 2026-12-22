#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Real Fufucode FUI package workload for tests/agent-ops. Uses an explicit local
# FUI Linux root (current.txt + versions/<ver>, or a version directory directly).
set -eu
ROOT=${1:?usage: scenario_fui.sh ROOT [check]}
CHECK=${2:-}
[ -d "$ROOT" ] || { echo "BLOCKED: fui scenario root is not a directory" >&2; exit 77; }
if [ -f "$ROOT/current.txt" ]; then
	VER=$(tr -d '[:space:]' <"$ROOT/current.txt")
	ROOT="$ROOT/versions/$VER"
fi
for f in fui fui.dll FumoHost FumoHost.dll; do
	[ -f "$ROOT/$f" ] || { echo "BLOCKED: FUI root missing $f" >&2; exit 77; }
done
DOTNET=$(command -v dotnet 2>/dev/null || true)
for candidate in "$(cd "$ROOT" && pwd)/.dotnet" "${DOTNET_ROOT:-}" /opt/dotnet "${HOME:-}/.dotnet"; do
    if [ -n "$candidate" ] && [ -x "$candidate/dotnet" ]; then
        DOTNET_ROOT=$candidate
        DOTNET=$DOTNET_ROOT/dotnet
        export DOTNET_ROOT
        break
    fi
done
if [ -z "$DOTNET" ]; then
	echo "BLOCKED: .NET runtime not found for FUI" >&2
	exit 77
fi
export DOTNET_CLI_TELEMETRY_OPTOUT=1
# Leave the supplied installation and its file modes intact.
run_fumohost() {
    if [ -x "$ROOT/FumoHost" ]; then "$ROOT/FumoHost" "$@"
    else "$DOTNET" "$ROOT/FumoHost.dll" "$@"
    fi
}
if [ "$CHECK" = check ]; then
	run_fumohost --version >/dev/null 2>&1 || {
		echo "BLOCKED: FumoHost cannot start (missing .NET or FUI native deps)" >&2
		exit 77
	}
	printf '%s\n' 'agent-ops scenario fui ok'
	exit 0
fi
if ! run_fumohost --version >/dev/null; then
	echo "FAIL: FumoHost --version failed" >&2
	exit 1
fi
if ! run_fumohost --help >/dev/null; then
	echo "FAIL: FumoHost --help failed" >&2
	exit 1
fi
printf '%s\n' 'agent-ops scenario fui ok'
