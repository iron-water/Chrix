"""Reuse the immutable G2 vCPU and G1 Fiber shim. Extend rendezvous for devices, XFP4 TLS, and SMP."""
from pathlib import Path
import runpy,subprocess,sys
root,out=map(Path,sys.argv[1:]);subprocess.run([sys.executable,root/'native/g2/bridge/prepare-shim.py',root,out],check=True)
s=(out/'g2shim.c').read_text();token='static int bind_cpu(';assert s.count(token)==1
s=s.replace(token,(root/'native/g3/shim-device.c').read_text()+'\n'+
            (root/'native/g2/bridge/ram-atomic128.h').read_text()+'\n'+token)
s=s.replace('if(!bind_cpu(img,d))','if(!bind_cpu(img,d)||!bind_devices(img,d))').replace('if(parked)return 256;\n    completed','if(parked)return 256;if(io_fiber)return 257;\n    completed')
s=s.replace('if(parked && tid==GetCurrentThreadId() && GetCurrentFiber()==caller)return 256;', 'if(tid==GetCurrentThreadId() && GetCurrentFiber()==caller){if(parked)return 256;if(io_fiber)return 257;}')
assert 'if(!bind_cpu(img,d)||!bind_devices(img,d))' in s and s.count('if(io_fiber)return 257;')==4
def once(a,b):
    global s
    if s.count(a)!=1:raise ValueError('pinned G2 shim changed: '+a)
    s=s.replace(a,b)
once('!mib||mib>1536','mib<48u||mib>8192u')  # G3 only; G1/G2 keep their fixed reference apertures.
once('(uintptr_t)img!=0x17ff0000||','');once('d->base!=0x18000000','d->base!=(uintptr_t)img+65536')
once('wcscpy_s(slash+1,32768-(slash+1-path),L"chrix-kernel.dll");','chrix_resolve_kernel_path(path,32768,slash);')
once('HMODULE img=LoadLibraryExW(path,NULL,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);if(!img)return load_error("loading statically linked kernel image");','HMODULE img=LoadLibraryExW(path,NULL,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);if(!img)return load_error("loading statically linked kernel image");\n    (void)g3_prefetch_module(img);')
once('uintptr_t start=(d->end+65535)&~(uintptr_t)65535, end=d->base+(uintptr_t)mib*1024*1024;',
     'if(d->end>UINTPTR_MAX-65535u)return 252; uintptr_t start=(d->end+65535u)&~(uintptr_t)65535u, end;')
once('if(start>=end||VirtualAlloc((void*)start,end-start,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE)!=(void*)start)return load_error("guest RAM unavailable");',
     '''uint64_t prefix=start-d->base, bytes=(uint64_t)mib<<20;if(prefix>=bytes)return 252;
    struct live_descriptor restored_desc;
    if(live_restoring&&live->base!=(uintptr_t)img){
        img=live_map_kernel(path,img,d,(size_t)(bytes-prefix),&restored_desc);
        if(!img)return 252;
        d=&restored_desc.image;
        if(!kernel_rx(d->entry,img)||!kernel_rx(d->linux_start,img)||!kernel_rx(d->kw_run,img))
            return load_error("invalid exact kernel entry protections");
    }
    void *heap=chrix_alloc_guest_ram((size_t)(bytes-prefix),args);if(!heap)return load_error("guest RAM unavailable");
    start=(uintptr_t)heap;if(start<prefix||bytes-prefix>UINTPTR_MAX-start)return 252;end=start+(uintptr_t)(bytes-prefix);''')
once('ops=(struct g1_host_ops){host_clock,host_write,host_read,host_idle,host_entropy,host_halt,host_switch,host_block,{0,0},start-d->base,end-d->base,cmdline,archive,length};','ops=(struct g1_host_ops){host_clock,host_write_smp,host_read,host_idle_smp,host_entropy,host_halt_smp,host_switch,host_block,{0,0},prefix,bytes,cmdline,archive,length,start-prefix,host_vcpu_tls,host_cpu_count,host_cpu_start,host_stack_drop,host_atomic_wait32,host_atomic_notify};')
once('vcpu=1 guest=arm64 ram=%u MiB\\n",mib','vcpu=%u guest=%s ram=%u MiB largePages=%d\\n",smp_cpus,machine==62?"amd64":"arm64",mib,g_large_pages_active')
once('static void host_write(const void *p,unsigned n)','static void __chrix_unused_write(const void *p,unsigned n)')
once('static void host_idle(long long ns)','static void __chrix_unused_idle(long long ns)')
# Silence /W4 /WX unused-function warnings for superseded G1 static helpers
s=s.replace('static void __chrix_unused_write','#if 0\nstatic void __chrix_unused_write',1)
s=s.replace('static unsigned host_read(','\n#endif\nstatic unsigned host_read(',1)
s=s.replace('static void __chrix_unused_idle','#if 0\nstatic void __chrix_unused_idle',1)
s=s.replace('static void host_entropy(','\n#endif\nstatic void host_entropy(',1)
s=s.replace('static void fatal(const char *msg) {fprintf(stderr,"[chrix] %s (%lu)\\n",msg,GetLastError());fflush(stderr);host_halt(254);}','static void host_halt_smp(int);\nstatic void fatal(const char *msg) {fprintf(stderr,"[chrix] %s (%lu)\\n",msg,GetLastError());fflush(stderr);host_halt_smp(254);}')
s=s.replace('static void host_halt(int code) {reason=code;SwitchToFiber(caller);TerminateProcess(GetCurrentProcess(),255);}','/* superseded by host_halt_smp */')
h=out/'host.h';h.write_text(h.read_text().replace('struct g1_host_ops {','struct chrix_vcpu_tls { void *current_task,*last_task; unsigned int *irq_word,irq_flags,cpu_id; unsigned long long *xcr0_ptr,*ymmh_ptr; long long *timer_expiry_ptr; unsigned long long mm_tlb_gen,global_tlb_epoch; };\nstruct g1_host_ops {').replace('unsigned long long cpio_size;','unsigned long long cpio_size; unsigned long long heap_origin; struct chrix_vcpu_tls *(G1_WIN *vcpu_tls)(void); unsigned int (G1_WIN *cpu_count)(void); int (G1_WIN *cpu_start)(unsigned int,void *,void *); void (G1_WIN *stack_drop)(void *); int (G1_WIN *atomic_wait32)(volatile unsigned int *,unsigned int,long long); unsigned int (G1_WIN *atomic_notify)(volatile unsigned int *,unsigned int);'))
# The reference G1/G2 Fiber path is unchanged. A live worker enters the
# cooperative kernel dispatcher from the same three P/Invoke entry points.
once('void *heap=chrix_alloc_guest_ram((size_t)(bytes-prefix),args);',
     'void *heap=live?live_alloc_ram((size_t)(bytes-prefix)):chrix_alloc_guest_ram((size_t)(bytes-prefix),args);')
once('caller=ConvertThreadToFiberEx(NULL,FIBER_FLAG_FLOAT_SWITCH);if(!caller)return load_error', '''if(live){
        if(!live_bind(img,d))return load_error("incompatible live machine image");
        if(live_restoring)return 258;
    }
    caller=ConvertThreadToFiberEx(NULL,FIBER_FLAG_FLOAT_SWITCH);if(!caller)return load_error''')
once('#include "live-machine.h"',(root/'native/g3/live-machine.h').read_text())
s=runpy.run_path(str(root/'native/g3/event-integrate.py'))['add_events'](s)
s=runpy.run_path(str(root/'native/g3/replay-integrate.py'))['add_replay'](s)
(out/'g3shim.c').write_text(s)
p=(root/'probes/g0/sandbox.cpp').read_text();assert p.count('static void sendline(')==1 and p.count('static std::wstring quoted(')==1
prefix=p.split('static void sendline(')[0];quote=next(line for line in p.splitlines() if line.startswith('static std::wstring quoted('))
(out/'aot_jitcache.h').write_text((root/'tools/aot/aot_jitcache.h').read_text(encoding='utf-8'),encoding='utf-8')
for header in ('jitcache-broker.hpp','live-warm.hpp','io-ring.hpp'):
    (out/header).write_text((root/'native/g3'/header).read_text(encoding='utf-8'),encoding='utf-8')
(out/'chrix-launch.cpp').write_text(prefix+'\n#include <objbase.h>\n#include <memory>\n#include "jitcache-broker.hpp"\n#include "io-ring.hpp"\n'+quote+'\n'+(root/'native/g3/runtime-owner.cpp').read_text()+'\n'+(root/'native/g3/isolated-process.cpp').read_text())
