#!/usr/bin/env bash
# In the private Linux builder; separate checkout and output, no edits to archived G0–G2 inputs.
set -euo pipefail
cd "/work/${BUILD_SLOT:-${STAGE:-g3}}"; src=$PWD/kenv; out=$PWD/kout; mkdir -p "$out"
if [[ ! -f .chrix-g1-owned ]];then [[ ! -e "$src" ]];git clone --shared -q /src/vendor/src/linux-wasm-kernel "$src";touch .chrix-g1-owned;fi
test "$(git -C "$src" rev-parse HEAD^{tree})" = d358427bea2270855259bd68ee02fd40c11fd702
python3 g1/prepare.py "$src"
python3 - "$src" <<'PY'
from pathlib import Path
import sys
k=Path(sys.argv[1]);p=Path.cwd()
def put(dst,b):
    if not dst.exists() or dst.read_bytes()!=b: dst.write_bytes(b)
for name,target in [('mmio.c','arch/wasm/kernel/chrix_mmio.c'),('mmio-access.h','drivers/virtio/chrix-mmio-access.h')]: put(k/target,(p/'g3'/name).read_bytes())
mk=k/'arch/wasm/Makefile';put(mk,mk.read_bytes().replace(b'-fno-pie',b'-fPIE -fvisibility=hidden'))
lds=k/'arch/wasm/kernel/vmlinux.lds.S';t=lds.read_text();t=t.replace('RO_DATA(PAGE_SIZE)', '.got ALIGN(PAGE_SIZE) : { *(.got .got.plt) }\n\t. = ALIGN(PAGE_SIZE);\n\tRO_DATA(PAGE_SIZE)');put(lds,t.encode())
h=k/'arch/wasm/kernel/chrix_host.h';put(h,h.read_bytes().replace(b'unsigned long long cpio_size;',b'unsigned long long cpio_size; unsigned long long heap_origin;'))
c=k/'arch/wasm/kernel/chrix_platform.c';put(c,c.read_bytes().replace(b'unsigned long chrix_ram_base;',b'unsigned long chrix_ram_base, chrix_image_base;').replace(b'chrix_ram_base = (unsigned long)chrix_image_start;',b'chrix_image_base=(unsigned long)chrix_image_start; chrix_ram_base=ops->heap_origin;'))
h=k/'arch/wasm/include/asm/page.h';t=h.read_text();t=t.replace('extern unsigned long chrix_ram_base;', 'extern unsigned long chrix_ram_base, chrix_image_base, chrix_reserved;');t=t.replace('#define __va(x)\t\t((void *)(chrix_ram_base + (unsigned long)(x)))','#define __va(x) ({unsigned long __p=(unsigned long)(x); (void *)((__p<chrix_reserved?chrix_image_base:chrix_ram_base)+__p);})');t=t.replace('#define __pa(x)\t\t((unsigned long)(x) - chrix_ram_base)','#define __pa(x) ({unsigned long __a=(unsigned long)(x); __a-(__a-chrix_image_base<chrix_reserved?chrix_image_base:chrix_ram_base);})');assert '__a-chrix_image_base' in t;put(h,t.encode());
mk=k/'arch/wasm/kernel/Makefile';put(mk,mk.read_bytes()+b'\nobj-y += chrix_mmio.o\n');
import subprocess
for path,token,repl in [('drivers/virtio/virtio_mmio.c','#include <linux/virtio_ring.h>','#include <linux/virtio_ring.h>\n#include "chrix-mmio-access.h"'),('arch/wasm/kernel/irq.c','static u32 wasm_pending_irqs(void)\n{','extern void chrix_device_poll(void);\nstatic u32 wasm_pending_irqs(void)\n{\n\tchrix_device_poll();')]:
    s=subprocess.check_output(['git','-C',str(k),'show','HEAD:'+path]).decode();assert s.count(token)==1;put(k/path,s.replace(token,repl).encode())
PY
machine=183;extra=();if [[ ${STAGE:-g3} == g5 ]];then python3 g3/abi.py "$src";machine=62;extra=(g3/abi.py g3/signal.inc);else python3 g3/psi-park.py "$src";extra=(g3/psi-park.py);fi
python3 g3/smp-kernel.py "$src";extra+=(g3/smp-kernel.py)
clang --target=x86_64-linux-gnu -mno-red-zone -fPIE -fvisibility=hidden -mcmodel=small -O2 -ffreestanding -fno-builtin -I/src/include -c g2/adapter.c -o adapter.o
llvm-ar rcs libcpu-adapter.a adapter.o
export KBUILD_BUILD_USER=chrix KBUILD_BUILD_HOST=chrix KBUILD_BUILD_TIMESTAMP='Tue Dec 1 05:18:16 UTC 2026'
profile=${CHRIX_KERNEL_PROFILE:-standard}
smp=${CHRIX_SMP:-1}
xfp4=${CHRIX_X64_XFP4:-1}
export KBUILD_BUILD_VERSION="$({ printf 'profile=%s smp=%s xfp4=%s\n' "$profile" "$smp" "$xfp4"; sha256sum g1/{Makefile,host.h,platform.c,prepare.py} g2/adapter.c g3/{build-linux.sh,mmio.c,mmio-access.h,relocations.py} "${extra[@]}"; }|sha256sum|cut -c1-12)"
m=(make -C "$src" O="$out" ARCH=wasm LLVM=1 HOSTCC=gcc KWEMU="$PWD/libcpu-adapter.a" LOCALVERSION=-chrix-${STAGE:-g3})
cp /work/g1/kout/.config "$out/.config"; "$src/scripts/config" --file "$out/.config" --set-str DEFAULT_HOSTNAME NaiLoong -d HVC_WASM -d BLK_DEV_KWBLK -e VIRTIO_MENU -e VIRTIO_MMIO -e VIRTIO_CONSOLE -e VIRTIO_BLK -e VIRTIO_NET -e VIRTIO_VSOCKETS -e NET_9P_VIRTIO
if [[ $machine == 62 ]];then "$src/scripts/config" --file "$out/.config" -d COREDUMP -d BINFMT_MISC;fi
required=(VIRTIO_MMIO VIRTIO_CONSOLE VIRTIO_BLK VIRTIO_NET VIRTIO_VSOCKETS NET_9P_VIRTIO)
if [[ $smp == 1 ]];then "$src/scripts/config" --file "$out/.config" -e SMP --set-val NR_CPUS 8; required+=(SMP); fi
case "$profile:$machine" in
    standard:*) ;;
    containers:183) for c in CGROUP_PIDS MEMCG CGROUP_SCHED FAIR_GROUP_SCHED CFS_BANDWIDTH;do "$src/scripts/config" --file "$out/.config" -e "$c";required+=("$c");done;;
    *) echo 'unsupported kernel profile' >&2;exit 2;;
esac
"${m[@]}" olddefconfig;for c in "${required[@]}";do grep -qx CONFIG_$c=y "$out/.config" || { echo "missing $c" >&2;exit 2; };done; grep -qx 'CONFIG_DEFAULT_HOSTNAME="NaiLoong"' "$out/.config" || { echo "missing DEFAULT_HOSTNAME=NaiLoong" >&2;exit 2; }
"${m[@]}" -j"${JOBS:-12}" vmlinux
(cd "$out"; ld.lld --no-relax -z noexecstack --build-id=sha1 --emit-relocs -T arch/wasm/kernel/vmlinux.lds -o ../g3-linked.elf --whole-archive vmlinux.a .vmlinux.export.o init/version-timestamp.o --no-whole-archive --start-group ../libcpu-adapter.a --end-group)
elf=$PWD/g3-linked.elf; python3 g1/pe.py "$elf" chrix-kernel.dll;python3 g2/pack.py chrix-kernel.dll "$elf"
python3 - "$elf" "$machine" <<'PY'
from pathlib import Path
import subprocess,sys,struct
syms={p[0]:int(p[2],16) for l in subprocess.check_output(['llvm-nm','--defined-only','-P',sys.argv[1]],text=True).splitlines() if len(p:=l.split())>=3}
p=Path('chrix-kernel.dll');b=bytearray(p.read_bytes());i=b.index(b'CHRXG1\0\0')+112; assert b[i:i+16]==bytes(16);struct.pack_into('<QQ',b,i,0x334d4d494f435258,syms['chrix_mmio_hook']);p.write_bytes(b)
assert b[i+16:i+24]==bytes(8);struct.pack_into('<II',b,i+16,int(sys.argv[2]),1);p.write_bytes(b)
assert 'vm_probe' in syms or 'virtio_mmio_probe' in syms;assert 'hvc_wasm_put_chars' not in syms and 'kwblk_queue_rq' not in syms
PY
python3 g3/relocations.py "$elf" chrix-kernel.dll
{ echo "build=$KBUILD_BUILD_VERSION"; sha256sum "$elf" "$out/.config" chrix-kernel.dll adapter.o; } >build-inputs.txt
