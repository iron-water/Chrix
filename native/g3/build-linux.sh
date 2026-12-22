#!/usr/bin/env bash
# In the private Linux builder; separate checkout and output, no edits to archived G0–G2 inputs.
set -euo pipefail
cd "/work/${BUILD_SLOT:-${STAGE:-g3}}"; src=$PWD/kenv; out=$PWD/kout; mkdir -p "$out"
if [[ ! -f .chrix-g1-owned ]];then [[ ! -e "$src" ]];git clone --shared -q /src/vendor/src/linux-wasm-kernel "$src";touch .chrix-g1-owned;fi
test "$(git -C "$src" rev-parse HEAD^{tree})" = d358427bea2270855259bd68ee02fd40c11fd702
if [[ ${CHRIX_HAS_PATCH:-0} == 1 || -f .chrix-exp-patched ]];then
    git -C "$src" checkout -q -- .
    git -C "$src" clean -q -fd
    rm -f .chrix-exp-patched
fi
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
profile=${CHRIX_KERNEL_PROFILE:-standard}
machine=183;extra=()
if [[ ${STAGE:-g3} == g5 ]];then
    python3 g3/abi.py "$src"; machine=62; extra+=(g3/abi.py g3/signal.inc)
fi
if [[ $machine == 183 || $profile == containers ]];then
    python3 g3/psi-park.py "$src"; extra+=(g3/psi-park.py)
fi
python3 g3/smp-kernel.py "$src";extra+=(g3/smp-kernel.py)
if [[ $machine == 62 ]]; then
    python3 g3/event-kernel.py "$src"
    extra+=(g3/event-kernel.py g3/event-kernel.c g3/event-kernel.h g3/event-wire.h g3/event-stamp.py)
fi
if [[ ${CHRIX_HAS_PATCH:-0} == 1 ]];then
    [[ -f g3/exp.patch ]] || { echo 'missing g3/exp.patch' >&2;exit 2; }
    git -C "$src" apply --check --whitespace=nowarn "$PWD/g3/exp.patch"
    git -C "$src" apply --whitespace=nowarn "$PWD/g3/exp.patch"
    touch .chrix-exp-patched
    extra+=(g3/exp.patch)
fi
if [[ ${CHRIX_HAS_CFRAG:-0} == 1 ]];then
    [[ -f g3/exp-config.frag ]] || { echo 'missing g3/exp-config.frag' >&2;exit 2; }
    extra+=(g3/exp-config.frag)
fi
clang --target=x86_64-linux-gnu -mno-red-zone -fPIE -fvisibility=hidden -mcmodel=small -O2 -ffreestanding -fno-builtin -I/src/include -c g2/adapter.c -o adapter.o
llvm-ar rcs libcpu-adapter.a adapter.o
export KBUILD_BUILD_USER=chrix KBUILD_BUILD_HOST=chrix KBUILD_BUILD_TIMESTAMP='Tue Dec 1 05:18:16 UTC 2026'
smp=${CHRIX_SMP:-1}
xfp4=${CHRIX_X64_XFP4:-1}
io_uring=${CHRIX_IO_URING:-auto}
case "$io_uring" in
    auto) if [[ $profile == containers && $machine == 62 ]];then io_uring=1; else io_uring=0; fi ;;
    0|1) ;;
    *) echo 'expected CHRIX_IO_URING=0|1|auto' >&2;exit 2;;
esac
export KBUILD_BUILD_VERSION="$({ printf 'profile=%s smp=%s xfp4=%s io_uring=%s\n' "$profile" "$smp" "$xfp4" "$io_uring"; sha256sum g1/{Makefile,host.h,platform.c,prepare.py} g2/adapter.c g3/{build-linux.sh,mmio.c,mmio-access.h,relocations.py} "${extra[@]}"; }|sha256sum|cut -c1-12)"
m=(make -C "$src" O="$out" ARCH=wasm LLVM=1 HOSTCC=gcc KWEMU="$PWD/libcpu-adapter.a" LOCALVERSION=-chrix-${STAGE:-g3})
cp /work/g1/kout/.config "$out/.config"; "$src/scripts/config" --file "$out/.config" --set-str DEFAULT_HOSTNAME NaiLoong -d HVC_WASM -d BLK_DEV_KWBLK -e VIRTIO_MENU -e VIRTIO_MMIO -e VIRTIO_CONSOLE -e VIRTIO_BLK -e VIRTIO_NET -e VIRTIO_VSOCKETS -e NET_9P_VIRTIO
if [[ $machine == 62 ]];then "$src/scripts/config" --file "$out/.config" -d COREDUMP -d BINFMT_MISC;fi
required=(VIRTIO_MMIO VIRTIO_CONSOLE VIRTIO_BLK VIRTIO_NET VIRTIO_VSOCKETS NET_9P_VIRTIO)
if [[ $smp == 1 ]];then "$src/scripts/config" --file "$out/.config" -e SMP --set-val NR_CPUS 8; required+=(SMP); fi
# ARM64 native live means Linux can actually park and resume guest tasks. A
# config fragment disabling KW_PARK must not produce a purported live image.
if [[ $machine == 183 ]];then "$src/scripts/config" --file "$out/.config" -e KW_PARK; required+=(KW_PARK 64BIT); fi
case "$profile:$machine" in
    standard:*) ;;
    containers:62|containers:183)
        "$src/scripts/config" --file "$out/.config" -d BPF_CGDEV_ONLY
        for c in CGROUPS CGROUP_PIDS CGROUP_DEVICE MEMCG CGROUP_SCHED FAIR_GROUP_SCHED CFS_BANDWIDTH CGROUP_CPUACCT \
                 NAMESPACES UTS_NS SYSVIPC IPC_NS USER_NS PID_NS NET_NS TIME_NS OVERLAY_FS FUSE_FS \
                 EROFS_FS EROFS_FS_XATTR EROFS_FS_POSIX_ACL EROFS_FS_BACKED_BY_FILE \
                 NETFILTER_XT_MATCH_COMMENT NETFILTER_XT_MARK NETFILTER_XT_MATCH_MULTIPORT NFT_FIB_IPV4 \
                 TUN VETH BRIDGE BRIDGE_NETFILTER NF_TABLES NF_TABLES_IPV4 NFT_COMPAT NFT_NAT NFT_MASQ NFT_CT NFT_REJECT \
                 SECCOMP SECCOMP_FILTER SECURITY SECURITY_NETWORK SECURITY_PATH SECURITY_LANDLOCK \
                 BPF BPF_SYSCALL BPF_UNPRIV_DEFAULT_OFF CGROUP_BPF;do
            "$src/scripts/config" --file "$out/.config" -e "$c"; required+=("$c")
        done
        ;;
    *) echo 'unsupported kernel profile' >&2;exit 2;;
esac
if [[ $io_uring == 1 ]];then
    "$src/scripts/config" --file "$out/.config" -e IO_URING -d NET_RX_BUSY_POLL
    required+=(IO_URING)
else
    "$src/scripts/config" --file "$out/.config" -d IO_URING
fi
if [[ ${CHRIX_HAS_CFRAG:-0} == 1 ]];then
    python3 - "$src/scripts/config" "$out/.config" "g3/exp-config.frag" <<'PY'
import re, subprocess, sys
cfg_tool, dotcfg, frag_path = sys.argv[1], sys.argv[2], sys.argv[3]
forbidden_exact = {'PCI', 'DRM', 'SOUND', 'SND', 'USB', 'ACPI', 'IO_URING_ZCRX', 'MODULES', 'KVM', 'HYPERV', 'XEN'}
forbidden_prefix = ('PCI_', 'DRM_', 'SND_', 'USB_', 'ACPI_', 'KVM_')
protected_core = {'VIRTIO_MMIO', 'VIRTIO_CONSOLE', 'VIRTIO_BLK', 'VIRTIO_NET', 'VIRTIO_VSOCKETS', 'NET_9P_VIRTIO'}
for raw in open(frag_path, 'r', encoding='utf-8'):
    line = raw.strip()
    if not line: continue
    m_off = re.fullmatch(r'#\s*CONFIG_([A-Z0-9_]{2,64})\s+is not set', line)
    if m_off:
        sym = m_off.group(1)
        if sym in protected_core: raise SystemExit(f'cannot disable protected symbol {sym}')
        subprocess.run([cfg_tool, '--file', dotcfg, '-d', sym], check=True)
        continue
    if line.startswith('#'): continue
    m = re.fullmatch(r'CONFIG_([A-Z0-9_]{2,64})=(.+)', line)
    if not m: raise SystemExit(f'invalid config fragment line: {line}')
    sym, val = m.group(1), m.group(2)
    if 'unkernel' in val.lower(): raise SystemExit(f'forbidden brand string in {sym}')
    if sym == 'DEFAULT_HOSTNAME' and val != '"NaiLoong"': raise SystemExit('DEFAULT_HOSTNAME must stay "NaiLoong"')
    if val != 'n' and (sym in forbidden_exact or sym.startswith(forbidden_prefix)):
        raise SystemExit(f'forbidden kernel config symbol: {sym}')
    if val == 'n' and sym in protected_core:
        raise SystemExit(f'cannot disable protected symbol: {sym}')
    if val == 'y':
        subprocess.run([cfg_tool, '--file', dotcfg, '-e', sym], check=True)
    elif val == 'n':
        subprocess.run([cfg_tool, '--file', dotcfg, '-d', sym], check=True)
    elif re.fullmatch(r'(?:0x[0-9a-fA-F]+|[0-9]+)', val):
        subprocess.run([cfg_tool, '--file', dotcfg, '--set-val', sym, val], check=True)
    elif len(val) >= 2 and val[0] == '"' and val[-1] == '"' and all(32 <= ord(c) <= 126 and c not in '\\"' for c in val[1:-1]):
        subprocess.run([cfg_tool, '--file', dotcfg, '--set-str', sym, val[1:-1]], check=True)
    else:
        raise SystemExit(f'unsupported config value for {sym}: {val}')
PY
fi
"${m[@]}" olddefconfig;for c in "${required[@]}";do grep -qx CONFIG_$c=y "$out/.config" || { echo "missing $c" >&2;exit 2; };done; grep -qx 'CONFIG_DEFAULT_HOSTNAME="NaiLoong"' "$out/.config" || { echo "missing DEFAULT_HOSTNAME=NaiLoong" >&2;exit 2; }
if [[ $profile == containers && $machine == 62 ]];then grep -Eq '^CONFIG_LSM="[^"]*landlock' "$out/.config" || { echo 'missing landlock in CONFIG_LSM' >&2;exit 2; }; fi
if [[ $io_uring == 0 ]];then ! grep -qx CONFIG_IO_URING=y "$out/.config" || { echo 'unexpected IO_URING=y' >&2;exit 2; }; fi
for forbidden in PCI DRM SOUND USB ACPI IO_URING_ZCRX MODULES KVM HYPERV XEN;do ! grep -qx CONFIG_$forbidden=y "$out/.config" || { echo "forbidden driver/feature enabled: $forbidden" >&2;exit 2; }; done
"${m[@]}" -j"${JOBS:-12}" vmlinux
(cd "$out"; ld.lld --no-relax -z noexecstack --build-id=sha1 --emit-relocs -T arch/wasm/kernel/vmlinux.lds -o ../g3-linked.elf --whole-archive vmlinux.a .vmlinux.export.o init/version-timestamp.o --no-whole-archive --start-group ../libcpu-adapter.a --end-group)
elf=$PWD/g3-linked.elf; python3 g1/pe.py "$elf" chrix-kernel.dll;python3 g2/pack.py chrix-kernel.dll "$elf"
python3 - "$elf" "$machine" "$out/.config" <<'PY'
from pathlib import Path
import subprocess,sys,struct

def stamp_live(image, at, machine, config, symbols):
    entries=('chrix_resume','chrix_snapshot_hook','wasm_host_irqs')
    if machine==62:
        if 'chrix_resume' not in symbols: return  # existing cold-only amd64 builds
        signature=0x31504b5258585243
        extra=()
    elif machine==183:
        if not {'CONFIG_KW_PARK=y','CONFIG_64BIT=y'}<=config:
            raise SystemExit('ARM64 live requires CONFIG_KW_PARK=y and CONFIG_64BIT=y')
        required={*entries,'__kw_resume','wasm_snapshot_point'}
        cpus=1
        if 'CONFIG_SMP=y' in config:
            required.update(('chrix_cpu_restart','kw_secondary_restart'))
            limits=[s.split('=',1)[1] for s in config if s.startswith('CONFIG_NR_CPUS=')]
            if len(limits)!=1 or not limits[0].isdecimal() or int(limits[0])<2:
                raise SystemExit('ARM64 SMP live requires a valid CONFIG_NR_CPUS')
            cpus=min(int(limits[0]),8)  # the native shim exposes at most 8 vCPUs
        if missing:=required-symbols.keys():
            raise SystemExit('ARM64 live requires native KW_PARK resume ABI; missing symbols: '+', '.join(sorted(missing)))
        signature=0x3150524158524843  # CHRXARP1, checked by native/g3/live-machine.h
        extra=(cpus,)
    else:
        raise SystemExit('unsupported live machine type')
    size=8*(4+len(extra))
    if image[at:at+size]!=bytes(size): raise SystemExit('live descriptor slots already in use')
    # RVAs, not absolute addresses; no changes to the PE relocation table.
    base=symbols['chrix_image_start']-65536
    struct.pack_into('<'+'Q'*(4+len(extra)),image,at,signature,*(symbols[name]-base for name in entries),*extra)

syms={p[0]:int(p[2],16) for l in subprocess.check_output(['llvm-nm','--defined-only','-P',sys.argv[1]],text=True).splitlines() if len(p:=l.split())>=3}
machine=int(sys.argv[2]);config=set(Path(sys.argv[3]).read_text().splitlines())
p=Path('chrix-kernel.dll');b=bytearray(p.read_bytes());i=b.index(b'CHRXG1\0\0')+112
assert b[i:i+24]==bytes(24)
struct.pack_into('<QQII',b,i,0x334d4d494f435258,syms['chrix_mmio_hook'],machine,1)
stamp_live(b,i+24,machine,config,syms)
assert 'vm_probe' in syms or 'virtio_mmio_probe' in syms;assert 'hvc_wasm_put_chars' not in syms and 'kwblk_queue_rq' not in syms
p.write_bytes(b)
PY
if [[ $machine == 62 ]]; then python3 g3/event-stamp.py "$elf" chrix-kernel.dll; fi
python3 g3/relocations.py "$elf" chrix-kernel.dll
{ echo "build=$KBUILD_BUILD_VERSION"; sha256sum "$elf" "$out/.config" chrix-kernel.dll adapter.o; } >build-inputs.txt
