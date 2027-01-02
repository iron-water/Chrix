#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# In-guest /bin/sh (dash) probe for the Chrix WHP runtime test image.
# POSIX sh has no /dev/tcp, so this probe proves the shell itself: it must run
# under a non-bash POSIX shell, exercise functions, arithmetic, parameter
# expansion and a loop, then write its fact for probe.py finalize.
set -u

guest=${1:-}
if [ -z "$guest" ]; then
  echo 'RT_ERROR=sh:usage'
  exit 2
fi
if [ -n "${BASH_VERSION:-}" ]; then
  echo 'RT_ERROR=sh:not-posix'
  exit 5
fi

add() {
  echo $(( $1 + $2 ))
}
arith=$(add 20 22)
if [ "$arith" -ne 42 ]; then
  echo 'RT_ERROR=sh:arith'
  exit 6
fi

x='alpha-beta'
if [ "${x#alpha-}" != 'beta' ] || [ "${x%-beta}" != 'alpha' ]; then
  echo 'RT_ERROR=sh:expand'
  exit 7
fi

i=0
while [ "$i" -lt 3 ]; do
  i=$((i + 1))
done
if [ "$i" -ne 3 ]; then
  echo 'RT_ERROR=sh:loop'
  exit 8
fi

json=$(printf '{"component":"sh","shell":"posix-sh","bashVarUnset":true,"arith":%d,"loop":%d,"guest":"%s"}' \
  "$arith" "$i" "$guest")
printf '%s' "$json" > /tmp/fact-sh.json || { echo 'RT_ERROR=sh:fact'; exit 9; }
printf 'RT_PROBE=%s\n' "$json"
