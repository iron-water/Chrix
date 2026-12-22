#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# P7 amd64 kernel, isolated Linux checkout. Existing builder/cache is read only.
set -euo pipefail
r=$(realpath "$1")
cache=${CHRIX_G8_BUILD_CACHE:-$HOME/.cache}
b=$cache/chrix-core-m1
p=$cache/chrix-p60-llvm22/prefix
profile=${CHRIX_KERNEL_PROFILE:-standard}
case "$profile" in
    standard) artifact=kernel ;;
    containers) artifact=kernel-accounting ;;
    *) echo 'expected CHRIX_KERNEL_PROFILE=standard|containers' >&2; exit 2 ;;
esac
artifact=${CHRIX_G8_KERNEL_ARTIFACTS:-$artifact}
[[ $artifact =~ ^kernel(-[a-z0-9]+)*$ ]] || { echo 'expected a private kernel artifact directory name' >&2; exit 2; }
out=$r/.p7/$artifact
export CHRIX_KERNEL_PROFILE="$profile"
w=$r/.p7/linux-$profile
mkdir -p "$out" "$w"
# Use a case-sensitive directory in a private, unprivileged mount namespace.
# The mount disappears with the builder. Only the selected artifacts persist.
if [[ ${CHRIX_G8_PRIVATE_MOUNT:-0} != 1 ]]; then
    exec unshare --user --map-root-user --mount --propagation private bash -c '
        set -e
        mount -t tmpfs -o size=6G,mode=0700 tmpfs "$2"
        export CHRIX_G8_PRIVATE_MOUNT=1
        exec bash "$1/tests/telemetry/build-kernel.sh" "$1"
    ' bash "$r" "$w"
fi
printf '%s\n' "$w" > "$out/scratch.txt"
finish(){ code=$?; printf '%s\n' "$code" > "$out/exit"; }
trap finish EXIT
export PATH="$p/usr/lib/llvm-22/bin:$b/tools/usr/lib/llvm-22/bin:$b/tools/usr/bin:$PATH"
export LD_LIBRARY_PATH="$p/usr/lib/x86_64-linux-gnu:$b/tools/usr/lib/x86_64-linux-gnu:$b/rootfs/usr/lib/x86_64-linux-gnu"
export BISON_PKGDATADIR="$b/tools/usr/share/bison" M4="$b/tools/usr/bin/m4"
export HOSTCFLAGS="-I$b/tools/usr/include" HOSTLDFLAGS="-L$b/tools/usr/lib/x86_64-linux-gnu"
export STAGE=g5 CHRIX_SMP=1 JOBS=${JOBS:-8} LC_ALL=C
mkdir -p "$w"/{g1,g2,g3,tmp,home}
export HOME="$w/home" TMPDIR="$w/tmp" GIT_CONFIG_GLOBAL=/dev/null
cp "$r"/native/g1/kernel/{Makefile,platform.c,host.h,prepare.py,pe.py} "$w/g1/"
cp "$r"/native/g2/bridge/{adapter.c,pack.py} "$w/g2/"
cp "$r"/native/g3/{build-linux.sh,mmio.c,mmio-access.h,relocations.py,smp-kernel.py,psi-park.py,event-*} "$r"/native/x64/{abi.py,signal.inc} "$w/g3/"
python3 -B - "$w" "$b" <<'PY'
from pathlib import Path
import sys
w, b = map(Path, sys.argv[1:]); original = (w/'g3/build-linux.sh').read_text()
s = original.replace('cd "/work/${BUILD_SLOT:-${STAGE:-g3}}"', 'cd "' + str(w) + '"')
s = s.replace('/src/vendor/', str(b) + '/src/vendor/').replace('-I/src/include', '-I' + str(b) + '/src/include').replace('cp /work/g1/kout/', f'cp {b}/work/g1/kout/')
(w/'local-build.sh').write_text(s)
PY
cd "$w"
# Opt in IPv6 only in this test build so loopback v4 and v6 can both be exercised.
export CHRIX_HAS_CFRAG=1
printf '%s\n' 'CONFIG_IPV6=y' >g3/exp-config.frag
if [[ $profile == containers ]]; then
    printf '%s\n' 'CONFIG_PSI=y' 'CONFIG_FHANDLE=y' >>g3/exp-config.frag
fi
bash ./local-build.sh
if [[ $profile == containers ]]; then
    grep -qx 'CONFIG_PSI=y' kout/.config
    grep -qx 'CONFIG_FHANDLE=y' kout/.config
    {
        sha256sum g3/psi-park.py kenv/kernel/sched/psi.c kout/kernel/sched/build_utility.o g3-linked.elf chrix-kernel.dll
        grep -nF 'kw_park_point(psi_rtpoll_loop, group)' kenv/kernel/sched/psi.c
        llvm-nm --defined-only g3-linked.elf | grep -E ' [tT] psi_rtpoll_(loop|worker)$'
        llvm-objdump -d --disassemble-symbols=psi_rtpoll_loop g3-linked.elf | grep -E 'psi_rtpoll_loop>|__kw_park|kw_park_'
    } >"$out/psi-overlay.txt"
    grep -Eq '[[:space:]][tT][[:space:]]psi_rtpoll_loop$' "$out/psi-overlay.txt"
    grep -Eq '(call|jmp).*<(__)?kw_park_' "$out/psi-overlay.txt"
fi
# Keep the matching symbols locally. The private mount vanishes at exit.
cp chrix-kernel.dll g3-linked.elf build-inputs.txt "$out/"
llvm-nm -n g3-linked.elf >"$out/kernel.nm"
cp kout/.config "$out/kernel.config"
