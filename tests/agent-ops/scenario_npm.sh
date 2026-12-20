#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Real offline npm workload for tests/agent-ops. The explicit local project
# must already have node_modules; no network fetch is attempted.
set -eu
ROOT=${1:?usage: scenario_npm.sh ROOT [check]}
CHECK=${2:-}
[ -d "$ROOT" ] || { echo "BLOCKED: npm scenario root is not a directory" >&2; exit 77; }
# Keep Node and the npm entry accessible after changing into the project.
ROOT=$(cd "$ROOT" && pwd -P)
[ -f "$ROOT/package.json" ] || { echo "BLOCKED: npm scenario root has no package.json" >&2; exit 77; }
[ -d "$ROOT/node_modules" ] || { echo "BLOCKED: npm scenario root has no node_modules (offline only)" >&2; exit 77; }
find_exe() {
	for cand in "$@"; do
		[ -n "$cand" ] || continue
		if [ -f "$cand" ]; then
			[ -x "$cand" ] || chmod +x "$cand" 2>/dev/null || true
			if [ -x "$cand" ]; then printf '%s\n' "$cand"; return 0; fi
		fi
	done
	return 1
}
NODE=$(find_exe "$ROOT/node" "$ROOT/bin/node" "$(command -v node 2>/dev/null || true)") || {
	echo "BLOCKED: node runtime not found in scenario root or guest PATH" >&2
	exit 77
}
PATH="$(dirname "$NODE"):$PATH"
export PATH
NPM=""
for cand in "$ROOT/npm" "$ROOT/bin/npm" "$ROOT/bin/npm-cli.js" "$ROOT/node_modules/npm/bin/npm-cli.js" "$(command -v npm 2>/dev/null || true)"; do
	[ -n "$cand" ] || continue
	if [ -f "$cand" ]; then NPM=$cand; break; fi
done
if [ -z "$NPM" ]; then
	echo "BLOCKED: npm CLI not found in scenario root or guest PATH" >&2
	exit 77
fi
run_npm() {
	case "$NPM" in
		*.js) "$NODE" "$NPM" "$@" ;;
		*) if [ -x "$NPM" ]; then "$NPM" "$@"; else "$NODE" "$NPM" "$@"; fi ;;
	esac
}
export npm_config_offline=true npm_config_audit=false npm_config_fund=false
export npm_config_update_notifier=false npm_config_progress=false
export npm_config_cache="${TMPDIR:-/tmp}/agent-ops-npm-cache-$$"
if [ "$CHECK" = check ]; then
	run_npm --version >/dev/null 2>&1 || { echo "BLOCKED: npm CLI does not execute" >&2; exit 77; }
	printf '%s\n' 'agent-ops scenario npm ok'
	exit 0
fi
if ! (cd "$ROOT" && run_npm ls --all --json --offline >/dev/null); then
	echo "FAIL: npm ls --all --json --offline failed" >&2
	exit 1
fi
printf '%s\n' 'agent-ops scenario npm ok'
