#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Chrix guest audio bootstrap: wait for the session PulseAudio socket, create the null
# sinks the VM has no sound card for, then exec the relay. Host microphone capture is an
# explicit opt-in: set CHRIX_AUDIO_INPUT_SINK=chrix_mic (e.g. in /etc/chrix-audio.conf).
RUNTIME="${XDG_RUNTIME_DIR:-/run/user/1000}"
SOCK="$RUNTIME/pulse/native"
i=0
while [ ! -S "$SOCK" ] && [ "$i" -lt 50 ]; do i=$((i + 1)); sleep 0.2; done
if command -v pactl >/dev/null 2>&1; then
    if ! pactl list short sinks 2>/dev/null | grep -q 'chrix_out'; then
        pactl load-module module-null-sink sink_name=chrix_out \
            sink_properties=device.description=ChrixOut >/dev/null 2>&1 || true
    fi
    pactl set-default-sink chrix_out >/dev/null 2>&1 || true
    if [ -n "${CHRIX_AUDIO_INPUT_SINK:-}" ] && ! pactl list short sinks 2>/dev/null | grep -q 'chrix_mic'; then
        pactl load-module module-null-sink sink_name=chrix_mic \
            sink_properties=device.description=ChrixMic >/dev/null 2>&1 || true
    fi
fi
exec /usr/local/lib/chrix/chrix-audio "$@"
