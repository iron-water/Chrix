#!/usr/bin/env bash
set -euo pipefail
r=$(cd "$(dirname "$0")/.." && pwd);b=${G01_WORK:-"$HOME/.local/share/chrix/g0.1-a406e9d"};case ${CHRIX_ISA:-arm64} in arm64) stage=g3;sub=worker;; amd64) stage=g5;sub=x64;; *) exit 2;; esac
profile=${CHRIX_KERNEL_PROFILE:-standard};case "$profile:$stage" in standard:*) slot=$stage;; containers:g3|containers:g5) slot=$stage-containers;; *) echo 'expected standard or containers profile' >&2;exit 2;; esac
io_uring=${CHRIX_IO_URING:-auto};case "$io_uring" in auto|0|1) ;; *) echo 'expected CHRIX_IO_URING=0|1|auto' >&2;exit 2;; esac
if [[ -n ${CHRIX_BUILD_SLOT:-} ]];then [[ $CHRIX_BUILD_SLOT =~ ^[a-z][a-z0-9-]{0,31}$ ]] || { echo 'invalid private build slot';exit 2; };slot="$slot-$CHRIX_BUILD_SLOT";fi
jobs=${JOBS:-12};[[ $jobs =~ ^[1-9][0-9]?$ ]] || { echo 'invalid job count';exit 2; }
w="$b/work/$slot";out=${1:-"$r/.work/product/$sub"};mkdir -p "$w/g1" "$w/g2" "$w/g3" "$out"
cp "$r/native/g1/kernel/"{Makefile,platform.c,host.h,prepare.py,pe.py} "$w/g1/";cp "$r/native/g2/bridge/"{adapter.c,pack.py} "$w/g2/";cp "$r/native/g3/"{build-linux.sh,mmio.c,mmio-access.h,relocations.py,smp-kernel.py} "$w/g3/"
rm -f "$w/g3/exp-config.frag" "$w/g3/exp.patch"
has_cfrag=0; if [[ -n ${CHRIX_CONFIG_FRAG:-} ]];then [[ -f $CHRIX_CONFIG_FRAG && ! -L $CHRIX_CONFIG_FRAG ]] || { echo 'invalid CHRIX_CONFIG_FRAG' >&2;exit 2; }; cp "$CHRIX_CONFIG_FRAG" "$w/g3/exp-config.frag"; has_cfrag=1; fi
has_patch=0; if [[ -n ${CHRIX_KERNEL_PATCH:-} ]];then [[ -f $CHRIX_KERNEL_PATCH && ! -L $CHRIX_KERNEL_PATCH ]] || { echo 'invalid CHRIX_KERNEL_PATCH' >&2;exit 2; }; cp "$CHRIX_KERNEL_PATCH" "$w/g3/exp.patch"; has_patch=1; fi
if [[ $stage == g5 ]];then
    cp "$r/native/x64/"{abi.py,signal.inc} "$w/g3/"
    cp "$r/native/g3/"{event-kernel.py,event-kernel.c,event-kernel.h,event-wire.h,event-stamp.py} "$w/g3/"
fi
if [[ $stage == g3 || $profile == containers ]];then cp "$r/native/g3/psi-park.py" "$w/g3/";fi
sudo -n unshare --mount --propagation private bash -c '
set -eu;b=$1;r=$b/rootfs;mount --rbind /dev "$r/dev";mount -t proc proc "$r/proc";mount --bind "$b/src" "$r/src";mount --bind "$b/work" "$r/work";cd /
exec chroot --userspec="$2:$3" "$r" /usr/bin/env -i HOME=/work/home LC_ALL=C STAGE="$4" BUILD_SLOT="$5" JOBS="$6" CHRIX_KERNEL_PROFILE="$7" CHRIX_X64_XFP4="$8" CHRIX_SMP="$9" CHRIX_IO_URING="${10}" CHRIX_HAS_CFRAG="${11}" CHRIX_HAS_PATCH="${12}" PATH=/usr/lib/llvm-22/bin:/usr/sbin:/usr/bin:/sbin:/bin bash "/work/$5/g3/build-linux.sh"' bash "$b" "$(id -u)" "$(id -g)" "$stage" "$slot" "$jobs" "$profile" "${CHRIX_X64_XFP4:-1}" "${CHRIX_SMP:-1}" "$io_uring" "$has_cfrag" "$has_patch" >"$w/build.log" 2>&1 || { tail -60 "$w/build.log";exit 1; }
cp "$w/chrix-kernel.dll" "$w/build-inputs.txt" "$out/";cp "$w/kout/.config" "$out/kernel.config";tail -4 "$w/build.log"
