#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Fixture-only alternative to /chrix-audio-init.sh in the pinned initrd.
# The existing guest PID 1 / systemd service still owns the one audio relay.
# Wait for this test's explicitly prepared playback graph. Never use a session
# default from a different runtime or start any host-to-guest capture stream.
set -eu
prefix=/opt/chrix-g7-audio
[ "$(id -u)" = 1000 ] && [ "$(id -g)" = 1000 ] || exit 1
backend=
while [ -z "$backend" ]; do
    if [ -r "$prefix/relay.ready" ]; then
        IFS= read -r backend <"$prefix/relay.ready" || backend=
        case "$backend" in pulseaudio|pipewire-pulse) ;; *) exit 1;; esac
    else
        sleep 0.2
    fi
done
[ -r "$prefix/guest-sync.sh" ] && [ -S "$prefix/run/pulse/native" ] || exit 1
exec /bin/sh "$prefix/guest-sync.sh" relay "$backend" "$prefix" >>"$prefix/relay.log" 2>&1
