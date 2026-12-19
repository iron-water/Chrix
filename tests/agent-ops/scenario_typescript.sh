#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Real TypeScript workload for tests/agent-ops. Runs offline with an explicit
# local toolchain/project root supplied by the caller. Missing tools are BLOCKED.
set -eu
ROOT=${1:?usage: scenario_typescript.sh ROOT [check]}
CHECK=${2:-}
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
TSC=""
for cand in "$ROOT/tsc" "$ROOT/bin/tsc" "$ROOT/typescript/bin/tsc" "$ROOT/lib/tsc.js" "$ROOT/typescript/lib/tsc.js" "$ROOT/node_modules/typescript/bin/tsc" "$ROOT/node_modules/.bin/tsc" "$(command -v tsc 2>/dev/null || true)"; do
	[ -n "$cand" ] || continue
	if [ -f "$cand" ]; then TSC=$cand; break; fi
done
if [ -z "$TSC" ] && [ -f "$ROOT/node_modules/typescript/lib/tsc.js" ]; then
	TSC="$ROOT/node_modules/typescript/lib/tsc.js"
fi
if [ -z "$TSC" ]; then
	echo "BLOCKED: TypeScript compiler (tsc) not found in scenario root or guest PATH" >&2
	exit 77
fi
run_tsc() {
	case "$TSC" in
		*.js|*/typescript/bin/tsc) "$NODE" "$TSC" "$@" ;;
		*) if [ -x "$TSC" ]; then "$TSC" "$@"; else "$NODE" "$TSC" "$@"; fi ;;
	esac
}
if [ "$CHECK" = check ]; then
	"$NODE" --version >/dev/null 2>&1 || { echo "BLOCKED: node runtime does not execute" >&2; exit 77; }
	run_tsc --version >/dev/null 2>&1 || { echo "BLOCKED: tsc does not execute" >&2; exit 77; }
	printf '%s\n' 'agent-ops scenario typescript ok'
	exit 0
fi
CLEANUP=0
if [ -f "$ROOT/tsconfig.json" ]; then
	PROJECT=$ROOT
else
	PROJECT=$(mktemp -d "${TMPDIR:-/tmp}/agent-ops-ts.XXXXXX")
	CLEANUP=1
	trap 'rm -rf "$PROJECT"' EXIT HUP INT TERM
	mkdir -p "$PROJECT/src"
	cat >"$PROJECT/tsconfig.json" <<'JSON'
{
  "compilerOptions": {
    "strict": true,
    "target": "ES2022",
    "module": "ESNext",
    "moduleResolution": "Bundler",
    "noEmit": true,
    "skipLibCheck": true
  },
  "include": ["src/**/*.ts"]
}
JSON
	cat >"$PROJECT/src/model.ts" <<'TS'
export interface Item { id: number; name: string; }
export class Registry<T extends Item> {
  readonly items = new Map<number, T>();
  add(item: T): T { this.items.set(item.id, item); return item; }
  names(): string[] { return [...this.items.values()].map(item => item.name).sort(); }
}
TS
	cat >"$PROJECT/src/main.ts" <<'TS'
import { Registry, type Item } from './model';
interface Task extends Item { done: boolean; }
const registry = new Registry<Task>();
registry.add({ id: 1, name: 'alpha', done: false });
registry.add({ id: 2, name: 'beta', done: true });
const names: string[] = registry.names();
if (names.join(',') !== 'alpha,beta') throw new Error('bad registry');
console.log(names.length);
TS
fi
if ! run_tsc -p "$PROJECT" --pretty false --noEmit >&2; then
	echo "FAIL: tsc compilation failed" >&2
	exit 1
fi
if [ "$CLEANUP" = 1 ]; then
	rm -rf "$PROJECT"
	trap - EXIT HUP INT TERM
fi
printf '%s\n' 'agent-ops scenario typescript ok'
