#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Intended only for the pinned Chrix engine guest, not a Linux/Windows host.
set -eu
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
run=/run/chrix-docker
state=/var/lib/chrix-engine-data
case "$(uname -m):$(uname -r)" in x86_64:*-chrix-g3*|x86_64:*-chrix-g5*) ;; *) exit 126;; esac
[ "$(id -u)" = 0 ] && grep -Eq '(^|[[:space:]])chrix[.]docker=1([[:space:]]|$)' /proc/cmdline || exit 126
[ ! -e /run/chrix-safe-mode ] || exit 126
[ "$(findmnt -n --mountpoint /sys/fs/cgroup -o FSTYPE)" = cgroup2 ] || { echo 'Docker requires cgroup v2' >&2; exit 1; }
shares=/run/chrix-docker/shares
if [ "$#" -ne 0 ]; then
    [ "$#" -ge 2 ] && [ "${#2}" -eq 32 ] || exit 64
    case "$2" in *[!0-9a-f]*) exit 64;; esac
    target="$shares/$2"
    is_share() { [ "$(findmnt -rn --mountpoint "$target" -o FSTYPE,SOURCE)" = '9p host' ]; }
    case "$1:$#" in
        mount:3)
            case "$3" in ro|rw) ;; *) exit 64;; esac
            install -d -m0700 /run/chrix-engine "$shares"
            mkdir -m0700 "$target" || exit 1
            if ! mount -t 9p -o "trans=virtio,version=9p2000.L,access=client,cache=none,msize=65536,aname=$2,nosuid,nodev,$3" host "$target"; then
                rmdir "$target" || :
                exit 1
            fi
            is_share ;;
        check:2) is_share ;;
        unmount:2)
            if is_share; then umount -l "$target" || exit 1; fi
            [ ! -d "$target" ] || rmdir "$target" ;;
        *) exit 64 ;;
    esac
    exit
fi
install -d -m0700 "$run" /run/chrix-engine "$shares"
exec 7>"$run/supervisor.lock"
flock -n 7 || exit 73

has_data() {
    [ "$(findmnt -rn --mountpoint "$state" -o FSTYPE,FSROOT,MAJ:MIN)" = "ext4 /docker-data $(cat /sys/class/block/vdb/dev)" ] &&
        [ "$(cat "$state/.chrix-engine-data-v1")" = 'amd64 containers' ]
}
# The AMD64 initrd already mounts vdb for the root overlay. A private second
# view of the same ext4 superblock gives overlay2 a real backing directory,
# NOT an overlay-on-overlay. Never format or silently substitute a fresh disk.
if ! has_data 2>/dev/null; then
    ! mountpoint -q "$state" || exit 1
    install -d -m0700 "$state"
    (
        raw=$(mktemp -d "$run/data.XXXXXXXX")
        trap 'if mountpoint -q "$raw"; then umount "$raw"; fi; rmdir "$raw"' EXIT
        mount -t ext4 -o rw,nosuid,nodev /dev/vdb "$raw"
        [ -d "$raw/docker-data" ] && [ ! -L "$raw/docker-data" ] &&
            [ "$(cat "$raw/docker-data/.chrix-engine-data-v1")" = 'amd64 containers' ] || exit 1
        mount --bind "$raw/docker-data" "$state"
    )
fi
has_data || { echo 'Docker requires the pinned ext4 data layout' >&2; exit 1; }
install -d -m0700 "$state/docker" "$state/containerd"
# Publish the private engine socket at the conventional client path inside this
# dedicated engine guest. Testcontainers/Ryuk binds /var/run/docker.sock, while
# the engine guest dockerd only listens on /run/chrix-docker/docker.sock. The
# link is created here (guest-local) instead of by an external test injection.
if [ ! -e /var/run/docker.sock ] && [ ! -L /var/run/docker.sock ]; then
    ln -s "$run/docker.sock" /var/run/docker.sock
fi
pid_c= pid_d= pid_r=
clean() {
    trap - EXIT INT TERM
    for p in "$pid_r" "$pid_d" "$pid_c"; do [ -z "$p" ] || kill -TERM "$p" 2>/dev/null || :; done
    # Terminate only children that this guest supervisor launched.
    for p in "$pid_r" "$pid_d" "$pid_c"; do [ -z "$p" ] || wait "$p" 2>/dev/null || :; done
}
trap clean EXIT
trap 'exit 0' INT TERM
n=0
while ! ip -4 -o addr show dev eth0 2>/dev/null | grep -Eq ' inet 192[.]168[.]127[.]2/'; do
    n=$((n+1)); [ "$n" -lt 120 ] || { echo 'engine guest IPv4 unavailable' >&2; exit 1; }; sleep 1
done
/usr/bin/containerd --address "$run/containerd.sock" --root "$state/containerd" --state "$run/containerd" 7>&- &
pid_c=$!
n=0
while ! /usr/bin/ctr --address "$run/containerd.sock" --timeout 2s version 7>&- 2>/dev/null | grep -q '^Server:'; do
    kill -0 "$pid_c" 2>/dev/null || exit 1
    n=$((n+1)); [ "$n" -lt 180 ] || { echo 'engine guest containerd did not become ready' >&2; exit 1; }; sleep 1
done
/usr/bin/dockerd --config-file /etc/chrix-docker/daemon.json 7>&- &
pid_d=$!
# The broker injects the current run's key through the private guest argv channel's
# stdin. Waiting here avoids repeated dockerd starts while the control agent boots.
n=0
while [ ! -s "$run/relay.key" ]; do
    kill -0 "$pid_c" 2>/dev/null && kill -0 "$pid_d" 2>/dev/null || exit 1
    n=$((n+1)); [ "$n" -lt 120 ] || exit 1; sleep 1
done
/usr/local/lib/chrix-docker/relay 7>&- &
pid_r=$!
# The host checks the real /version before advertising the Docker capability.
# If a child exits, let the machine's supervisor restart this private service.
while kill -0 "$pid_c" 2>/dev/null && kill -0 "$pid_d" 2>/dev/null && kill -0 "$pid_r" 2>/dev/null; do sleep 1; done
exit 1
