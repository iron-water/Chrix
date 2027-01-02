#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Chrix WHP runtime guest orchestrator.  Runs as PID 1's task (task-init execs
# "/bin/sh /rt/guest.sh"), so the whole script executes under /bin/sh -> dash.
#
# Per-guest identity comes from the kernel command line:
#   chrix.rt.id=<guest>   chrix.rt.token=<host token>   chrix.rt.port=<port>
# The per-boot nonce is /proc/sys/kernel/random/boot_id.  The script starts the
# loopback HTTP service on the requested port, runs every runtime probe against
# 127.0.0.1:<port> (each probe checks the guest/token/nonce it sees and POSTs
# its own real version back), then prints one machine-checkable
#   RT_RUNTIME=<json>
# line with CPU, clock, versions, port and markers.
#
# The two large runtimes live in /rt/payload/*.rtp.gz.  They are streamed into
# the rootfs right before their probe and dropped right after, which keeps the
# 384 MiB guest well inside its RAM budget.
set -u

PATH=/usr/bin:/bin
export PATH

fail() {
    printf 'RT_ERROR=%s\n' "$1"
    exit "${2:-1}"
}

# ---- kernel command line markers -------------------------------------------
cmdline=''
read -r cmdline < /proc/cmdline || true
id=''
token=''
port=''
set -f
for kv in $cmdline; do
    case "$kv" in
        chrix.rt.id=*) id=${kv#chrix.rt.id=} ;;
        chrix.rt.token=*) token=${kv#chrix.rt.token=} ;;
        chrix.rt.port=*) port=${kv#chrix.rt.port=} ;;
    esac
done
set +f
[ -n "$id" ] || fail cmdline-id 2
[ -n "$token" ] || fail cmdline-token 2
case "$port" in
    ''|*[!0-9]*) fail cmdline-port 2 ;;
esac

nonce=''
read -r nonce < /proc/sys/kernel/random/boot_id || true
[ -n "$nonce" ] || fail boot-id 2

# ---- kernel / cpu / memory / uptime ----------------------------------------
osrelease='unknown'
read -r osrelease < /proc/sys/kernel/osrelease || true
kernel='unknown'
read -r kernel < /proc/version || true
uptime_start='0'
read -r uptime_start _ < /proc/uptime || true

cpus=0
model='unknown'
while IFS= read -r line; do
    case "$line" in
        processor*|processor\ *) cpus=$((cpus + 1)) ;;
        "model name"*)
            model=${line#*:}
            while [ "${model# }" != "$model" ]; do model=${model# }; done
            while [ "${model% }" != "$model" ]; do model=${model% }; done
            ;;
    esac
done < /proc/cpuinfo
[ "$cpus" -gt 0 ] || fail cpuinfo 3

online='unknown'
if [ -r /sys/devices/system/cpu/online ]; then
    read -r online < /sys/devices/system/cpu/online || online='unknown'
fi

memtotal='0'
memfree='0'
memavail='0'
while IFS= read -r line; do
    case "$line" in
        MemTotal:*) memtotal=${line#MemTotal:}; memtotal=${memtotal%%kB*} ;;
        MemFree:*) memfree=${line#MemFree:}; memfree=${memfree%%kB*} ;;
        MemAvailable:*) memavail=${line#MemAvailable:}; memavail=${memavail%%kB*} ;;
    esac
done < /proc/meminfo

# ---- loopback HTTP service (also brings up "lo") ---------------------------
: > /tmp/rt-http.ready
: > /tmp/rt-http.log
: > /tmp/rt-env.txt
: > /tmp/fact-sh.json

printf 'RT_STAGE=service\n'
/rt/rt-http --port "$port" --guest "$id" --token "$token" --nonce "$nonce" \
    --ready-file /tmp/rt-http.ready >/tmp/rt-http.log 2>&1 &
svc_pid=$!

i=0
while [ ! -s /tmp/rt-http.ready ]; do
    i=$((i + 1))
    if [ "$i" -ge 5000000 ]; then
        printf 'RT_ERROR=service-not-ready\n'
        while IFS= read -r line; do printf 'RT_HTTP_LOG=%s\n' "$line"; done < /tmp/rt-http.log
        exit 3
    fi
done
ready_line=''
read -r ready_line < /tmp/rt-http.ready || true
printf 'RT_HTTP_READY=%s\n' "$ready_line"

PY=/usr/bin/python3

# ---- runtime workspace tmpfs + probes --------------------------------------
# The initramfs rootfs is a tmpfs capped at 50% of guest RAM, so the streamed
# runtimes are extracted below a dedicated, sized tmpfs at /rt/work.
printf 'RT_STAGE=mount\n'
/rt/rt-mount /rt/work 220m || fail mount-work 3

rc_python=0
rc_dotnet=0
rc_node=0
rc_bash=0
rc_sh=0
rc_payload=0

printf 'RT_STAGE=python\n'
$PY -I -S -B /rt/py/probe.py fact \
    --port "$port" --guest "$id" --token "$token" --nonce "$nonce" || rc_python=$?

printf 'RT_STAGE=unpack-dotnet\n'
$PY -I -S -B /rt/unpack.py /rt/payload/dotnet.rtp.gz --root /rt/work || rc_payload=$?

printf 'RT_STAGE=dotnet\n'
DOTNET_EnableDiagnostics=0 DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 \
DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_ROOT=/rt/work/usr/share/dotnet \
HOME=/tmp TMPDIR=/tmp \
    /usr/bin/dotnet /rt/app/RuntimeProbe.dll \
    --port "$port" --guest "$id" --token "$token" --nonce "$nonce" || rc_dotnet=$?

printf 'RT_STAGE=drop-dotnet\n'
$PY -I -S -B /rt/unpack.py --drop /rt/work/usr/share/dotnet || rc_payload=1

printf 'RT_STAGE=unpack-node\n'
$PY -I -S -B /rt/unpack.py /rt/payload/node.rtp.gz --root /rt/work || rc_payload=1

printf 'RT_STAGE=node\n'
/rt/work/usr/bin/node /rt/node/probe.js \
    --port "$port" --guest "$id" --token "$token" --nonce "$nonce" || rc_node=$?

printf 'RT_STAGE=drop-node\n'
$PY -I -S -B /rt/unpack.py --drop /rt/work/usr/bin/node || rc_payload=1

printf 'RT_STAGE=bash\n'
/usr/bin/bash /rt/probes/bash.sh "$port" "$id" "$token" "$nonce" || rc_bash=$?

printf 'RT_STAGE=sh\n'
/bin/sh /rt/probes/sh.sh "$id" || rc_sh=$?

# ---- collect environment facts and finalize the report ---------------------
uptime_end='0'
read -r uptime_end _ < /proc/uptime || true

printf 'RT_STAGE=finalize\n'
printf 'guest=%s\ntoken=%s\nnonce=%s\nport=%s\ncmdline=%s\nosrelease=%s\nkernel=%s\ncpus=%s\nmodel=%s\nonline=%s\nmemtotal_kb=%s\nmemfree_kb=%s\nmemavail_kb=%s\nuptime_start_s=%s\nuptime_end_s=%s\nrc_python=%s\nrc_dotnet=%s\nrc_node=%s\nrc_bash=%s\nrc_sh=%s\nrc_payload=%s\n' \
    "$id" "$token" "$nonce" "$port" "$cmdline" "$osrelease" "$kernel" "$cpus" \
    "$model" "$online" "$memtotal" "$memfree" "$memavail" "$uptime_start" \
    "$uptime_end" "$rc_python" "$rc_dotnet" "$rc_node" "$rc_bash" "$rc_sh" \
    "$rc_payload" > /tmp/rt-env.txt

rc_final=0
$PY -I -S -B /rt/py/probe.py finalize \
    --port "$port" --guest "$id" --token "$token" --nonce "$nonce" \
    --env /tmp/rt-env.txt --sh-fact /tmp/fact-sh.json || rc_final=$?

printf 'RT_STAGE=stop-service\n'
kill "$svc_pid" 2>/dev/null || true
wait "$svc_pid" 2>/dev/null || true

rc=0
for r in "$rc_python" "$rc_dotnet" "$rc_node" "$rc_bash" "$rc_sh" "$rc_payload" "$rc_final"; do
    [ "$r" -eq 0 ] || rc=1
done
printf 'RT_STAGE=exit rc=%s\n' "$rc"
exit "$rc"
