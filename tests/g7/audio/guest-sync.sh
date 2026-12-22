#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Run only in the private G7 guest or in the explicit WSL software-only fixture.
set -eu
umask 077
export LC_ALL=C

fail() { echo "G7 audio: $*" >&2; exit 1; }
[ "$#" -ge 3 ] || fail 'usage: guest-sync.sh prepare|verify-elf|discover|playback-ready|serve|relay|play BACKEND PREFIX [PAYLOAD SHA]'
mode=$1 backend=$2 prefix=$3
shift 3
case "$backend" in pulseaudio|pipewire-pulse) ;; *) fail 'unknown backend';; esac
case "$prefix" in /*) ;; *) fail 'expected absolute private prefix';; esac
[ ! -L "$prefix" ] && [ -d "$prefix" ] || fail 'expected a separate, real fixture directory'
case "${G7_WSL_SOFTWARE_ONLY:-0}" in
    0)
        [ "$(uname -m)" = x86_64 ] || fail 'expected amd64 guest'
        case "$(uname -r)" in *-chrix-g5*|*-chrix-g3*) ;; *) fail 'this is not a Chrix guest';; esac
        grep -qw 'chrix.audio=1' /proc/cmdline || fail 'verified guest audio transport is not enabled'
        [ ! -e /run/chrix-safe-mode ] || fail 'guest uses safe mode'
        ;;
    1) case "$(uname -r)" in *microsoft*|*WSL*) ;; *) fail 'software-only check requires WSL';; esac;;
    *) fail 'unexpected software-only setting';;
esac

lib="$prefix/tree/usr/lib/x86_64-linux-gnu"
libraries="$lib:$lib/pulseaudio"
if [ "$backend" = pulseaudio ]; then
    for modules in "$prefix/tree"/usr/lib/pulse-*/modules; do libraries="$libraries:$modules"; done
fi

if [ "$mode" = prepare ]; then
    [ "$#" -eq 2 ] || fail 'expected PAYLOAD and SHA-256'
    file=$1 expected=$2
    case "$expected" in *[!0-9a-f]*|'') fail 'invalid SHA-256';; esac
    [ "${#expected}" -eq 64 ] || fail 'invalid SHA-256 length'
    actual=$(sha256sum "$file")
    [ "${actual%% *}" = "$expected" ] || fail 'guest playback payload checksum mismatch'
    [ ! -e "$prefix/tree" ] && [ ! -e "$prefix/.tree" ] || fail 'audio prefix already exists'
    mkdir -m 0755 "$prefix/.tree"
    trap 'rm -rf -- "$prefix/.tree"' EXIT
    (umask 022; tar --no-same-owner --no-same-permissions -xzf "$file" -C "$prefix/.tree")
    mv "$prefix/.tree" "$prefix/tree"
    trap - EXIT
    mkdir -m 0700 "$prefix/run" "$prefix/home"
    mkdir -m 0755 "$prefix/conf"
    printf '%s\n' 'autospawn = no' 'enable-shm = no' 'enable-memfd = no' >"$prefix/client.conf"
    dd if=/dev/urandom of="$prefix/run/cookie" bs=256 count=1 status=none
    if [ "$(id -u)" = 0 ]; then
        chmod 0755 "$prefix"
        chown -R 1000:1000 "$prefix/run" "$prefix/home" "$prefix/conf" "$prefix/client.conf"
    fi
    [ -x "$prefix/tree/usr/bin/$backend" ] || fail 'playback backend missing from payload'
    [ -x "$prefix/tree/usr/bin/pactl" ] && [ -x "$prefix/tree/usr/bin/pacat" ] && [ -x "$prefix/tree/usr/bin/parec" ] || fail 'playback utilities missing'
    chmod 0755 "$prefix"
    echo "PASS guest SHA-256 $expected; private $backend files extracted"
    exit 0
fi
[ "$#" -eq 0 ] || fail 'unexpected playback arguments'
[ -d "$prefix/tree" ] && [ -d "$prefix/run" ] && [ -f "$prefix/client.conf" ] || fail 'prepare the private prefix and runtime directory'

if [ "$mode" = verify-elf ]; then
    # Dynamic linker resolution only. No audio client, listener or device opens.
    export LD_LIBRARY_PATH="$libraries"
    loader=/lib64/ld-linux-x86-64.so.2
    for binary in "$prefix/tree/usr/bin/$backend" "$prefix/tree/usr/bin/pactl" "$prefix/tree/usr/bin/pacat"; do
        "$loader" --list "$binary"
    done
    if [ "$backend" = pulseaudio ]; then
        for library in "$prefix/tree"/usr/lib/pulse-*/modules/*.so "$lib/libpulse-simple.so.0"; do "$loader" --list "$library"; done
    else
        for library in "$lib"/pipewire-0.3/*.so "$lib"/spa-0.2/*/*.so "$lib/libpulse-simple.so.0"; do "$loader" --list "$library"; done
    fi
    echo "PASS $backend playback executables, modules and DT_NEEDED dependencies"
    exit 0
fi

# Override inherited session and device configuration before launching anything.
bin="$prefix/tree/usr/bin"
export PATH="$bin:/usr/bin:/bin"
export LD_LIBRARY_PATH="$libraries"
export HOME="$prefix/home" XDG_RUNTIME_DIR="$prefix/run" XDG_CONFIG_HOME="$prefix/home/config"
export XDG_CACHE_HOME="$prefix/home/cache" XDG_STATE_HOME="$prefix/home/state"
export PULSE_SERVER="unix:$prefix/run/pulse/native" PULSE_SINK=chrix_out
export PULSE_SOURCE=chrix_out.monitor PULSE_CLIENTCONFIG="$prefix/client.conf"
export PULSE_COOKIE="$prefix/run/cookie"
export PIPEWIRE_RUNTIME_DIR="$prefix/run" PIPEWIRE_MODULE_DIR="$lib/pipewire-0.3" SPA_PLUGIN_DIR="$lib/spa-0.2"
export PIPEWIRE_CONFIG_DIR="$prefix/conf"
export DBUS_SESSION_BUS_ADDRESS="unix:path=$prefix/run/no-dbus" DBUS_SYSTEM_BUS_ADDRESS="unix:path=$prefix/run/no-dbus"
unset CHRIX_AUDIO_INPUT_SINK CHRIX_AUDIO_ENDPOINT

if [ "$mode" = discover ]; then
    # Production relay opens the default monitor, so expose exactly one null
    # output and its synthetic monitor on this fixture's private socket.
    deadline=$(( $(date +%s) + 20 ))
    until [ -S "$prefix/run/pulse/native" ]; do
        if [ -s "$prefix/run/server.exit" ]; then
            fail "private $backend exited $(cat "$prefix/run/server.exit") before discovery"
        fi
        [ "$(date +%s)" -lt "$deadline" ] || fail "no private $backend socket"
        sleep 0.25
    done
    status=0
    (
        if [ -f "$prefix/trace-child.so" ]; then export LD_PRELOAD="$prefix/trace-child.so"; fi
        export PULSE_LOG=4
        exec pactl info
    ) >"$prefix/run/pactl-info.log" 2>"$prefix/run/pactl-error.log" &
    probe=$!
    deadline=$(( $(date +%s) + 12 ))
    while kill -0 "$probe" 2>/dev/null && [ "$(date +%s)" -lt "$deadline" ]; do sleep 0.2; done
    if kill -0 "$probe" 2>/dev/null; then
        { ps -o pid,stat,wchan,comm -p "$probe"; ls -l "/proc/$probe/fd"; } >>"$prefix/run/pactl-error.log" 2>&1 || true
        kill -KILL "$probe" 2>/dev/null || true
        wait "$probe" || true
        fail "private $backend did not answer pactl info in 12s"
    fi
    wait "$probe" || status=$?
    [ "$status" -eq 0 ] || fail "private $backend pactl info exited $status"
    # The controlling guest session sets an overall deadline. Run pactl in
    # that process group so cancellation retires the entire client tree.
    pactl list short sinks >"$prefix/run/sinks" || fail 'sink discovery failed'
    pactl list short sources >"$prefix/run/sources" || fail 'source discovery failed'
    sinks=$(awk '{print $2}' "$prefix/run/sinks")
    sources=$(awk '{print $2}' "$prefix/run/sources")
    [ "$sinks" = chrix_out ] && [ "$sources" = chrix_out.monitor ] || fail "unexpected device graph sinks=$sinks sources=$sources"
    if [ "$backend" = pipewire-pulse ]; then
        # Assign defaults only on this process's authenticated private server.
        pactl set-default-sink chrix_out
        pactl set-default-source chrix_out.monitor
    fi
    [ "$(pactl get-default-sink)" = chrix_out ] || fail 'unexpected default output'
    [ "$(pactl get-default-source)" = chrix_out.monitor ] || fail 'unexpected default monitor'
    echo "PASS $backend private output chrix_out and synthetic chrix_out.monitor only"
    exit 0
fi

if [ "$mode" = playback-ready ]; then
    deadline=$(( $(date +%s) + 30 ))
    while :; do
        monitor=$(pactl list short sources | awk '$2 == "chrix_out.monitor" { print $1 }')
        [ -n "$monitor" ] || fail 'synthetic playback monitor missing'
        if pactl list short source-outputs | awk -v id="$monitor" '$2 == id { found=1 } END { exit !found }'; then break; fi
        [ "$(date +%s)" -lt "$deadline" ] || fail 'relay did not open the synthetic monitor'
        sleep 0.2
    done
    echo "PASS $backend guest relay input is the private chrix_out.monitor"
    exit 0
fi

if [ "$mode" = relay ]; then
    [ "${G7_WSL_SOFTWARE_ONLY:-0}" = 0 ] || fail 'relay requires the real Chrix guest'
    export CHRIX_AUDIO_PA=tools CHRIX_AUDIO_INPUT_SINK=
    exec /usr/local/lib/chrix/chrix-audio --rate 48000 --channels 2 --chunk-frames 480
fi

if [ "$mode" = serve ]; then
    [ "$(id -u)" = 1000 ] && [ "$(id -g)" = 1000 ] || fail 'private audio server requires fixture UID and GID 1000'
    mkdir -p "$prefix/run/pulse"
    [ ! -S "$prefix/run/pulse/native" ] || fail 'private socket already in use'
    if [ "$backend" = pulseaudio ]; then
        set -- "$prefix/tree"/usr/lib/pulse-*/modules
        [ "$#" -eq 1 ] && [ -f "$1/module-null-sink.so" ] && [ -f "$1/module-native-protocol-unix.so" ] || fail 'unexpected PulseAudio module layout'
        set -- pulseaudio -n --daemonize=no --exit-idle-time=-1 --use-pid-file=no --disallow-exit \
            --disable-shm=yes --log-target=stderr --log-level=debug --dl-search-path="$1" \
            --load="module-native-protocol-unix socket=$prefix/run/pulse/native auth-cookie=$PULSE_COOKIE" \
            --load='module-null-sink sink_name=chrix_out rate=48000 channels=2 format=s16le'
        if [ -f "$prefix/trace-child.so" ]; then export LD_PRELOAD="$prefix/trace-child.so"; fi
        exec "$@"
    fi
    # A minimal private PipeWire graph. Do not load RTKit, device, session
    # bus or restore-volume modules from the distribution desktop profile.
    cat >"$prefix/conf/pipewire.conf" <<'EOF'
context.properties = {
    core.daemon = true
    core.name = pipewire-0
    default.clock.rate = 48000
    default.clock.allowed-rates = [ 48000 ]
    support.dbus = false
    mem.warn-mlock = false
}
context.spa-libs = {
    audio.convert.* = audioconvert/libspa-audioconvert
    support.* = support/libspa-support
}
context.modules = [
    { name = libpipewire-module-protocol-native }
    { name = libpipewire-module-access }
    { name = libpipewire-module-metadata }
    { name = libpipewire-module-spa-node-factory }
    { name = libpipewire-module-spa-device-factory }
    { name = libpipewire-module-client-device }
    { name = libpipewire-module-client-node }
    { name = libpipewire-module-adapter }
    { name = libpipewire-module-link-factory }
    { name = libpipewire-module-session-manager }
]
context.objects = [
    { factory = spa-node-factory args = {
        factory.name = support.node.driver node.name = Dummy-Driver
        node.group = pipewire.dummy node.driver = true priority.driver = 20000
    } }
]
EOF
    cat >"$prefix/conf/pipewire-pulse.conf" <<'EOF'
context.properties = { support.dbus = false }
context.spa-libs = {
    audio.convert.* = audioconvert/libspa-audioconvert
    support.* = support/libspa-support
}
context.modules = [
    { name = libpipewire-module-protocol-native }
    { name = libpipewire-module-client-node }
    { name = libpipewire-module-adapter }
    { name = libpipewire-module-metadata }
    { name = libpipewire-module-protocol-pulse }
]
pulse.properties = { server.address = [ "unix:native" ] }
pulse.cmd = [
    { cmd = "load-module" args = "module-null-sink sink_name=chrix_out rate=48000 channels=2" flags = [ ] }
]
EOF
    mkdir -p "$prefix/conf/wireplumber.conf.d"
    cp "$prefix/tree/usr/share/wireplumber/wireplumber.conf" "$prefix/conf/wireplumber.conf"
    cat >"$prefix/conf/wireplumber.conf.d/90-chrix.conf" <<'EOF'
context.properties = { support.dbus = false }

wireplumber.profiles = {
    chrix-playback = {
        inherits = [ policy, mixin.systemwide-session, mixin.stateless ]
        hardware.audio = disabled
        hardware.bluetooth = disabled
        hardware.video-capture = disabled
        support.dbus = disabled
        support.session-services = disabled
        support.snapd-permission-prompting = disabled
        support.settings = required
        support.logind = disabled
        support.reserve-device = disabled
        monitor.alsa = disabled
        monitor.alsa-midi = disabled
        monitor.bluez = disabled
        monitor.bluez-midi = disabled
        monitor.libcamera = disabled
        monitor.v4l2 = disabled
        script.client.access-portal = disabled
    }
}
EOF
    # WirePlumber only supplies policy, metadata and automatic linking for the
    # private graph. Its hardware-monitor features are explicitly disabled.
    export WIREPLUMBER_CONFIG_DIR="$prefix/conf"
    export WIREPLUMBER_DATA_DIR="$prefix/tree/usr/share/wireplumber"
    export WIREPLUMBER_MODULE_DIR="$lib/wireplumber-0.5"
    pipewire >"$prefix/run/pipewire.log" 2>&1 & core=$!
    policy= pulse=
    cleanup() {
        for process in "$pulse" "$policy" "$core"; do
            [ -z "$process" ] || kill "$process" 2>/dev/null || true
        done
        for process in "$pulse" "$policy" "$core"; do
            [ -z "$process" ] || wait "$process" 2>/dev/null || true
        done
    }
    trap cleanup EXIT
    trap 'exit 0' INT TERM
    i=0
    while [ ! -S "$prefix/run/pipewire-0" ] && [ "$i" -lt 80 ]; do
        kill -0 "$core" || fail 'private PipeWire core exited'
        i=$((i+1)); sleep 0.1
    done
    [ -S "$prefix/run/pipewire-0" ] || fail 'private PipeWire core did not become ready'
    wireplumber --profile=chrix-playback >"$prefix/run/wireplumber.log" 2>&1 & policy=$!
    sleep 0.3
    kill -0 "$policy" || fail 'private WirePlumber policy exited'
    PIPEWIRE_DEBUG='2,mod.protocol-pulse*:4' pipewire-pulse >"$prefix/run/pipewire-pulse.log" 2>&1 & pulse=$!
    wait "$pulse"
    exit 0
fi

if [ "$mode" = play ]; then
    # No host devices or volumes are changed. The 200-ms witness is below
    # -66 dBFS and only requested when the host explicitly uses its test sink.
    pattern=${G7_PCM_PATTERN:-silence}
    python3 -I -S -B - "$prefix/run/probe.raw" "$pattern" <<'PY'
from array import array
import sys
width = 16 if sys.argv[2] == 'witness' else 0
if sys.argv[2] not in ('silence', 'witness'):
    raise SystemExit('unknown playback fixture')
with open(sys.argv[1], 'wb') as stream:
    frames = array('h')
    for i in range(9600):
        value = width if (i // 32) & 1 else -width
        frames.extend((value, -value))
    frames.tofile(stream)
PY
    test "$(wc -c <"$prefix/run/probe.raw")" -eq 38400
    pacat --playback --raw --format=s16le --rate=48000 --channels=2 --latency-msec=20 \
        --device=chrix_out --client-name=chrix-g7-test <"$prefix/run/probe.raw"
    echo "PASS pacat drained 9600 frames s16le 48000 Hz stereo to $backend/chrix_out ($pattern)"
    exit 0
fi
fail "unknown mode $mode"
