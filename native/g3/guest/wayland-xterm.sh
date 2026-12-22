#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Opt-in rootful XWayland smoke workload. No resident X server or host X11 bridge.
set -eu
restart=0
if [ "$#" -eq 1 ] && [ "$1" = --restart-on-relay-loss ]; then restart=1
elif [ "$#" -ne 0 ]; then echo 'usage: wayland-xterm.sh [--restart-on-relay-loss]' >&2; exit 2
fi
for dependency in Xwayland xauth xterm; do
    command -v "$dependency" >/dev/null || { echo "Missing guest dependency: $dependency" >&2; exit 1; }
done
has_tty=1
if ! ( : </dev/tty ) 2>/dev/null; then
    has_tty=0
    command -v script >/dev/null || { echo 'xterm needs a guest controlling terminal or script' >&2; exit 1; }
fi
runtime=${XDG_RUNTIME_DIR:-/run/chrix-wayland}
export XDG_RUNTIME_DIR="$runtime"
case "$runtime" in /*) ;; *) echo 'Private XDG_RUNTIME_DIR required' >&2; exit 1;; esac
[ ! -L "$runtime" ] && [ "$(stat -c %u:%a -- "$runtime")" = "$(id -u):700" ] || {
    echo 'Private user-owned XDG_RUNTIME_DIR required' >&2; exit 1;
}
WAYLAND_DISPLAY=chrix-wayland-0
export WAYLAND_DISPLAY
unset WAYLAND_SOCKET
[ -S "$runtime/$WAYLAND_DISPLAY" ] || { echo 'The private Chrix Wayland socket is unavailable' >&2; exit 1; }
umask 077
base=$(mktemp -d "$runtime/chrix-xwayland.XXXXXXXX")
xpid=
tpid=
cleanup() {
    if [ -n "$tpid" ]; then kill "$tpid" 2>/dev/null || :; wait "$tpid" 2>/dev/null || :; tpid=; fi
    if [ -n "$xpid" ]; then kill "$xpid" 2>/dev/null || :; wait "$xpid" 2>/dev/null || :; xpid=; fi
}
trap 'cleanup; rm -f -- "$base/ready" "$base/xserver.auth" "$base/xterm.auth"; rmdir -- "$base"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

start() {
    : >"$base/xserver.auth"
    : >"$base/xterm.auth"
    : >"$base/ready"
    cookie=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    [ "${#cookie}" -eq 32 ] || return 1
    # xauth reads from stdin; the cookie never becomes an argument, environment variable, or log.
    # The X server loads the authorization record independent of display number.
    printf 'add :0 . %s\n' "$cookie" | xauth -q -f "$base/xserver.auth" source - || return 1
    Xwayland -displayfd 3 -nolisten tcp -shm -auth "$base/xserver.auth" -geometry 1024x768 3>"$base/ready" &
    xpid=$!
    attempt=0
    until IFS= read -r display <"$base/ready"; do
        kill -0 "$xpid" 2>/dev/null || return 1
        attempt=$((attempt+1)); [ "$attempt" -lt 50 ] || return 1
        sleep 0.1
    done
    case "$display" in ''|*[!0-9]*) return 1;; esac
    [ "${#display}" -le 5 ] && kill -0 "$xpid" 2>/dev/null || return 1
    printf 'add :%s . %s\n' "$display" "$cookie" | xauth -q -f "$base/xterm.auth" source - || return 1
    unset cookie
    # A detached guest job has no controlling terminal. Give just this xterm a
    # Linux PTY so its startup can read the normal /dev/tty termios settings.
    if [ "$has_tty" -eq 1 ]; then
        DISPLAY=":$display" XAUTHORITY="$base/xterm.auth" xterm -title 'Chrix guest xterm' &
    else
        DISPLAY=":$display" XAUTHORITY="$base/xterm.auth" SHELL=/bin/sh \
            script -q -e -c "exec xterm -title 'Chrix guest xterm'" /dev/null &
    fi
    tpid=$!
    printf 'Chrix XWayland :%s pid=%s terminal=%s\n' "$display" "$xpid" "$tpid"
}

attempts=0
while :; do
    if start; then
        while kill -0 "$xpid" 2>/dev/null && kill -0 "$tpid" 2>/dev/null; do sleep 0.1; done
        if ! kill -0 "$tpid" 2>/dev/null; then
            code=0; wait "$tpid" || code=$?; tpid=
            # A user closing xterm, or an xterm-only error, never triggers a relaunch.
            if [ "$code" -eq 0 ] || kill -0 "$xpid" 2>/dev/null; then exit "$code"; fi
        fi
    fi
    cleanup
    [ "$restart" -eq 1 ] || { echo 'No live XWayland display; reopen the application after relay reconnection' >&2; exit 1; }
    # Relaunch only this user-selected disposable xterm workload, with new X11/Wayland
    # objects. No previous process, terminal stream, window pixels or authority is replayed.
    # A startup while the newly restored relay is backing off can itself fail.
    attempts=$((attempts+1)); [ "$attempts" -le 5 ] || { echo 'XWayland reconnection retries exhausted' >&2; exit 1; }
    sleep "$attempts"
done
