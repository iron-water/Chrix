#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# In-guest bash probe for the Chrix WHP runtime test image.
# The image ships no curl/wget/nc, so bash talks HTTP/1.1 over its own /dev/tcp
# redirection: GET /healthz, verify this guest's markers, POST /fact/bash.
set -u

if [ "$#" -ne 4 ]; then
  echo 'RT_ERROR=bash:usage'
  exit 2
fi
port=$1
guest=$2
token=$3
nonce=$4

RES=''

http_get() {
  local path=$1
  exec 3<>"/dev/tcp/127.0.0.1/$port" || return 3
  printf 'GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' "$path" >&3 || { exec 3<&- 3>&-; return 4; }
  IFS= read -r -t 15 -d '' RES <&3 || true
  exec 3<&- 3>&-
  [ -n "$RES" ]
}

http_post() {
  local path=$1
  local body=$2
  exec 3<>"/dev/tcp/127.0.0.1/$port" || return 3
  printf 'POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s' \
    "$path" "${#body}" "$body" >&3 || { exec 3<&- 3>&-; return 4; }
  IFS= read -r -t 15 -d '' RES <&3 || true
  exec 3<&- 3>&-
  [ -n "$RES" ]
}

have() {
  case "$RES" in
    *"$1"*) return 0 ;;
    *) return 1 ;;
  esac
}

[ -n "${BASH_VERSION:-}" ] || { echo 'RT_ERROR=bash:not-bash'; exit 5; }

http_get /healthz || { echo 'RT_ERROR=bash:healthz-connect'; exit 4; }
have 'HTTP/1.1 200' || { echo 'RT_ERROR=bash:healthz-status'; exit 4; }
have "\"guest\":\"$guest\"" || { echo 'RT_ERROR=bash:health-guest'; exit 4; }
have "\"token\":\"$token\"" || { echo 'RT_ERROR=bash:health-token'; exit 4; }
have "\"nonce\":\"$nonce\"" || { echo 'RT_ERROR=bash:health-nonce'; exit 4; }
have "\"port\":$port" || { echo 'RT_ERROR=bash:health-port'; exit 4; }
have '"ok":true' || { echo 'RT_ERROR=bash:health-ok'; exit 4; }

arith=$((6 * 7))
body=$(printf '{"component":"bash","guest":"%s","token":"%s","nonce":"%s","bash":"%s","arith":%d,"http":true}' \
  "$guest" "$token" "$nonce" "$BASH_VERSION" "$arith")
http_post /fact/bash "$body" || { echo 'RT_ERROR=bash:fact-connect'; exit 4; }
have 'HTTP/1.1 200' || { echo 'RT_ERROR=bash:fact-status'; exit 4; }
have '"accepted":true' || { echo 'RT_ERROR=bash:fact-rejected'; exit 4; }
have "\"guest\":\"$guest\"" || { echo 'RT_ERROR=bash:fact-guest'; exit 4; }

printf 'RT_PROBE={"component":"bash","bash":"%s","guest":"%s","token":"%s","nonce":"%s","arith":%d,"http":true,"accepted":true}\n' \
  "$BASH_VERSION" "$guest" "$token" "$nonce" "$arith"
