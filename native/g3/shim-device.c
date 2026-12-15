/* SPDX-License-Identifier: GPL-2.0-or-later
 * Included in a private build of the G2 shim. Native Linux calls native leaves here, never C#.
 * Return code 257 unwinds the ordinary P/Invoke on its original thread/stack.
 * Supports 1..8 native Windows SMP vCPU threads + XFP4 YMM_Hi128 TLS + checked _Interlocked guest atomics.
 */
#include <intrin.h>
#define CHRIX_MAX_CPUS 8U
struct g3_io_box {uint32_t version,size,slot,off,width,write,value,tag;uint64_t base,first,end;};
static __declspec(thread) struct g3_io_box io_box;
static __declspec(thread) void *io_fiber;
static __declspec(thread) uint64_t io_answer;
static __declspec(thread) uint32_t io_tag;
static uint32_t machine;
static uint32_t smp_cpus=1U;
static HANDLE sec_start_ev[CHRIX_MAX_CPUS];
static void * volatile sec_idle[CHRIX_MAX_CPUS];
static void * volatile sec_entry[CHRIX_MAX_CPUS];
static volatile unsigned int * volatile wait_addrs[CHRIX_MAX_CPUS];
static volatile unsigned int * volatile idle_irq_addrs[CHRIX_MAX_CPUS];
static HANDLE vcpu_wake_ev[CHRIX_MAX_CPUS];
static HANDLE g_net_wake_ev=NULL;
static volatile LONG g_net_wake_seq=0;
static __declspec(thread) HANDLE tls_hr_timer=NULL;
static __declspec(thread) int tls_hr_timer_init=0;
#ifndef CREATE_WAITABLE_TIMER_MANUAL_RESET
#define CREATE_WAITABLE_TIMER_MANUAL_RESET 0x00000001
#endif
#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002
#endif
static volatile LONG g_halted;
static volatile LONG g_halt_code;
static SRWLOCK console_lock=SRWLOCK_INIT;
static HANDLE g_ram_section=NULL;
static int g_large_pages_active=0;
static size_t g_large_page_bytes=0;

__declspec(dllexport) int g3_set_net_wake(void *ev_handle){
    if(!ev_handle||ev_handle==INVALID_HANDLE_VALUE)return 0;
    DWORD flags=0;
    if(!GetHandleInformation((HANDLE)ev_handle,&flags))return 0;
    g_net_wake_ev=(HANDLE)ev_handle;
    return 1;
}
__declspec(dllexport) uint32_t g3_net_wake_seq(void){
    return (uint32_t)InterlockedCompareExchange(&g_net_wake_seq,0,0);
}
__declspec(dllexport) uint32_t g3_net_wake_poll(void){
    HANDLE ev=g_net_wake_ev;
    if(ev&&WaitForSingleObject(ev,0)==WAIT_OBJECT_0){
        InterlockedIncrement(&g_net_wake_seq);
    }
    return (uint32_t)InterlockedCompareExchange(&g_net_wake_seq,0,0);
}
static HANDLE chrix_get_vcpu_ev(unsigned cid){
    if(cid>=CHRIX_MAX_CPUS)return NULL;
    HANDLE ev=vcpu_wake_ev[cid];
    if(ev)return ev;
    HANDLE created=CreateEventW(NULL,FALSE,FALSE,NULL);
    if(!created)return NULL;
    HANDLE prev=(HANDLE)InterlockedCompareExchangePointer((PVOID*)&vcpu_wake_ev[cid],created,NULL);
    if(prev){CloseHandle(created);return prev;}
    return created;
}
static HANDLE chrix_get_hr_timer(void){
    if(!tls_hr_timer_init){
        tls_hr_timer_init=1;
        tls_hr_timer=CreateWaitableTimerExW(NULL,NULL,CREATE_WAITABLE_TIMER_MANUAL_RESET|CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,SYNCHRONIZE|TIMER_MODIFY_STATE);
        if(!tls_hr_timer)tls_hr_timer=CreateWaitableTimerW(NULL,TRUE,NULL);
    }
    return tls_hr_timer;
}

__declspec(dllexport) int g3_set_ram_section(void *section_handle){
    if(!section_handle||section_handle==INVALID_HANDLE_VALUE)return 0;
    g_ram_section=(HANDLE)section_handle;
    return 1;
}
__declspec(dllexport) int g3_large_pages_active(void){return g_large_pages_active;}
__declspec(dllexport) size_t g3_large_page_size(void){return g_large_page_bytes;}
typedef struct chrix_win32_mem_range { PVOID VirtualAddress; SIZE_T NumberOfBytes; } chrix_win32_mem_range;
typedef BOOL (WINAPI *ChrixPrefetchVmFn)(HANDLE,ULONG_PTR,chrix_win32_mem_range*,ULONG);
__declspec(dllexport) int g3_prefetch_module(void *hmod){
    if(!hmod)return 0;
    HMODULE k32=GetModuleHandleW(L"kernel32.dll");
    if(!k32)return 0;
    ChrixPrefetchVmFn fn=(ChrixPrefetchVmFn)GetProcAddress(k32,"PrefetchVirtualMemory");
    if(!fn)return 0;
    chrix_win32_mem_range ranges[16];
    ULONG_PTR count=0;
    uintptr_t cur=(uintptr_t)hmod;
    MEMORY_BASIC_INFORMATION m;
    while(count<16&&VirtualQuery((void*)cur,&m,sizeof(m))==sizeof(m)&&m.AllocationBase==hmod){
        if(m.State==MEM_COMMIT&&(m.Protect==PAGE_EXECUTE_READ||m.Protect==PAGE_READONLY)&&m.RegionSize>0){
            ranges[count].VirtualAddress=m.BaseAddress;
            ranges[count].NumberOfBytes=m.RegionSize;
            count++;
        }
        if(m.RegionSize==0||cur+m.RegionSize<cur)break;
        cur=(uintptr_t)m.BaseAddress+m.RegionSize;
    }
    if(count==0)return 0;
    return fn(GetCurrentProcess(),count,ranges,0)?1:0;
}
static int chrix_read_path_file(const wchar_t *filePath,wchar_t *outPath,size_t cap){
    HANDLE h=CreateFileW(filePath,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if(h==INVALID_HANDLE_VALUE)return 0;
    char buf[4096];DWORD got=0;
    BOOL ok=ReadFile(h,buf,sizeof(buf)-1,&got,NULL);
    CloseHandle(h);
    if(!ok||got==0)return 0;
    while(got>0&&(buf[got-1]=='\r'||buf[got-1]=='\n'||buf[got-1]==' '||buf[got-1]=='\t'))got--;
    buf[got]='\0';
    if(got<3)return 0;
    int wn=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,buf,(int)got,outPath,(int)(cap-1));
    if(wn<=2||(size_t)wn>=cap)return 0;
    outPath[wn]=L'\0';
    // Accept only absolute canonical paths (\\?\... or X:\...).
    if((outPath[0]==L'\\'&&outPath[1]==L'\\'&&outPath[2]==L'?'&&outPath[3]==L'\\')||
       (((outPath[0]>=L'A'&&outPath[0]<=L'Z')||(outPath[0]>=L'a'&&outPath[0]<=L'z'))&&outPath[1]==L':'&&outPath[2]==L'\\'))
        return 1;
    return 0;
}
static void chrix_resolve_kernel_path(wchar_t *path,size_t cap,wchar_t *slash){
    wchar_t refPath[4096];
    if(chrix_read_path_file(L"kernel.path",refPath,4096)){
        wcscpy_s(path,cap,refPath);
        return;
    }
    wcscpy_s(slash+1,cap-(size_t)(slash+1-path),L"kernel.path");
    if(chrix_read_path_file(path,refPath,4096)){
        wcscpy_s(path,cap,refPath);
        return;
    }
    wcscpy_s(slash+1,cap-(size_t)(slash+1-path),L"chrix-kernel.dll");
}
static void *chrix_alloc_guest_ram(size_t need_bytes,const char *args){
    g_large_pages_active=0;g_large_page_bytes=0;
    size_t lp_min=GetLargePageMinimum();
    if(g_ram_section&&lp_min>=4096){
        size_t map_bytes=(need_bytes+lp_min-1)&~(lp_min-1);
        void *mapped=MapViewOfFile(g_ram_section,FILE_MAP_READ|FILE_MAP_WRITE,0,0,map_bytes);
        CloseHandle(g_ram_section);g_ram_section=NULL;
        if(mapped){g_large_pages_active=1;g_large_page_bytes=lp_min;return mapped;}
    }
    if(g_ram_section){CloseHandle(g_ram_section);g_ram_section=NULL;}
    if(args&&strstr(args,"chrix.largepages=1")!=NULL&&lp_min>=4096){
        size_t alloc_bytes=(need_bytes+lp_min-1)&~(lp_min-1);
        void *lp=VirtualAlloc(NULL,alloc_bytes,MEM_RESERVE|MEM_COMMIT|MEM_LARGE_PAGES,PAGE_READWRITE);
        if(lp){g_large_pages_active=1;g_large_page_bytes=lp_min;return lp;}
    }
    return VirtualAlloc(NULL,need_bytes,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
}

__declspec(dllexport) int g3_select_machine(uint32_t id){if(machine||(id!=62&&id!=183))return 0;machine=id;return 1;}
__declspec(dllexport) int g3_set_cpus(uint32_t count){
    if(count<1U||count>CHRIX_MAX_CPUS)return 0;
    smp_cpus=count;
    for(uint32_t i=1U;i<count;i++){
        if(!sec_start_ev[i]){sec_start_ev[i]=CreateEventW(NULL,TRUE,FALSE,NULL);if(!sec_start_ev[i])return 0;}
    }
    return 1;
}
static struct chrix_vcpu_tls *host_vcpu_tls(void){return &vcpu_tls;}
static unsigned int host_cpu_count(void){return smp_cpus;}
static int host_cpu_start(unsigned int cpu,void *idle_task,void *entry_fn){
    if(cpu<1U||cpu>=smp_cpus||!sec_start_ev[cpu]||!idle_task||!entry_fn)return -22;
    sec_idle[cpu]=idle_task;sec_entry[cpu]=entry_fn;
    MemoryBarrier();
    return SetEvent(sec_start_ev[cpu])?0:-5;
}
static void host_stack_drop(void *task){
    if(tid!=GetCurrentThreadId())fatal("cross-thread stack drop");
    reap();
    fiber **link=&tasks;
    while(*link&&(*link)->task!=task)link=&(*link)->next;
    if(!*link)return;
    fiber *f=*link;*link=f->next;
    if(f->handle==GetCurrentFiber()){retire=f;}
    else{DeleteFiber(f->handle);HeapFree(GetProcessHeap(),0,f);}
}
static void host_halt_smp(int code){
    if(InterlockedCompareExchange(&g_halted,1,0)==0)InterlockedExchange(&g_halt_code,code);
    for(unsigned i=0;i<CHRIX_MAX_CPUS;i++){
        if(i>0&&sec_start_ev[i])SetEvent(sec_start_ev[i]);
        volatile unsigned int *wa=wait_addrs[i];
        if(wa)WakeByAddressAll((PVOID)wa);
        HANDLE we=vcpu_wake_ev[i];
        if(we)SetEvent(we);
    }
    reason=(int)g_halt_code;
    SwitchToFiber(caller);
    TerminateProcess(GetCurrentProcess(),255);
}
/* Per-vCPU host blocking accounting (chrix.x64-stats=1 only). Each vCPU writes only its own row. */
#define CHRIX_WS_TOP 24U
typedef struct {uintptr_t a;uint64_t n,t;} chrix_ws_ent;
static int g_ws_on;
static uint64_t ws_idle_n[CHRIX_MAX_CPUS],ws_idle_t[CHRIX_MAX_CPUS],ws_aw_n[CHRIX_MAX_CPUS],ws_aw_t[CHRIX_MAX_CPUS],ws_aw_fast[CHRIX_MAX_CPUS];
static chrix_ws_ent ws_tab[CHRIX_MAX_CPUS][CHRIX_WS_TOP];
static __forceinline uint64_t ws_now(void){LARGE_INTEGER q;QueryPerformanceCounter(&q);return (uint64_t)q.QuadPart;}
static void ws_note_addr(unsigned cid,uintptr_t a,uint64_t dt){
    chrix_ws_ent *t=ws_tab[cid];unsigned lo=0;
    for(unsigned i=0;i<CHRIX_WS_TOP;i++){if(t[i].a==a){t[i].n++;t[i].t+=dt;return;}if(t[i].t<t[lo].t)lo=i;}
    t[lo].a=a;t[lo].n=1;t[lo].t=dt;
}
__declspec(dllexport) void g3_set_wait_stats(int on){g_ws_on=on?1:0;}
static void chrix_ws_dump(void){
    if(!g_ws_on)return;
    LARGE_INTEGER f;QueryPerformanceFrequency(&f);double ms=1000.0/(double)f.QuadPart;
    for(unsigned c=0;c<CHRIX_MAX_CPUS;c++){
        if(!ws_idle_n[c]&&!ws_aw_n[c])continue;
        fprintf(stderr,"[waits] cpu=%u idle=%llu/%.0fms atomic_wait=%llu/%.0fms (nowait=%llu) top:",c,ws_idle_n[c],ws_idle_t[c]*ms,ws_aw_n[c],ws_aw_t[c]*ms,ws_aw_fast[c]);
        for(unsigned k=0;k<6U;k++){unsigned b=CHRIX_WS_TOP;for(unsigned i=0;i<CHRIX_WS_TOP;i++)if(ws_tab[c][i].n&&(b==CHRIX_WS_TOP||ws_tab[c][i].t>ws_tab[c][b].t))b=i;
            if(b==CHRIX_WS_TOP)break;chrix_ws_ent e=ws_tab[c][b];ws_tab[c][b].n=0;HMODULE m=NULL;
            if(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,(LPCWSTR)e.a,&m)&&m)
                fprintf(stderr," mod+0x%llx:%llu/%.0fms",(unsigned long long)(e.a-(uintptr_t)m),e.n,e.t*ms);
            else fprintf(stderr," 0x%llx:%llu/%.0fms",(unsigned long long)e.a,e.n,e.t*ms);}
        fprintf(stderr,"\n");
    }
    fflush(stderr);
}
/* Event-driven high-resolution wait on a vCPU's irq_word: pairs with host_atomic_notify() via
 * Dekker barriers (zero lost wakeups) and wakes vCPU 0 immediately on Broker RX doorbell events
 * without global timeBeginPeriod(1) or extra Worker threads. Returns 0 on wakeup/mismatch, 1 on timeout. */
static int chrix_wait_irq_word(volatile unsigned int *addr,unsigned int expected,long long timeout_ns,int allow_net_wake){
    if(*addr!=expected)return 0;
    if(timeout_ns==0)return 1;
    unsigned cid=vcpu_tls.cpu_id;
    HANDLE ev=chrix_get_vcpu_ev(cid);
    if(!ev){
        DWORD ms=INFINITE;
        if(timeout_ns>0){
            unsigned long long u=(unsigned long long)timeout_ns;
            unsigned long long m=(u+999999ULL)/1000000ULL;
            ms=(m>0x7fffffffULL)?0x7fffffffUL:(DWORD)(m==0?1ULL:m);
        }
        return WaitOnAddress((volatile VOID*)addr,&expected,4,ms)?0:1;
    }
    idle_irq_addrs[cid]=addr;
    MemoryBarrier();
    if(*addr!=expected||InterlockedCompareExchange(&g_halted,0,0)){
        idle_irq_addrs[cid]=NULL;
        return 0;
    }
    HANDLE hs[3];
    DWORD nh=0;
    int timer_idx=-1,net_idx=-1;
    DWORD fallback_ms=INFINITE;
    hs[nh++]=ev;
    if(timeout_ns>0){
        HANDLE tm=chrix_get_hr_timer();
        if(tm){
            LARGE_INTEGER due;
            long long t100=timeout_ns/100LL;
            if(t100<1LL)t100=1LL;
            due.QuadPart=-t100;
            if(SetWaitableTimer(tm,&due,0,NULL,NULL,FALSE)){
                timer_idx=(int)nh;
                hs[nh++]=tm;
            }
        }
        if(timer_idx<0){
            unsigned long long u=(unsigned long long)timeout_ns;
            unsigned long long m=(u+999999ULL)/1000000ULL;
            fallback_ms=(m>0x7fffffffULL)?0x7fffffffUL:(DWORD)(m==0?1ULL:m);
        }
    }
    HANDLE net_ev=(allow_net_wake&&cid==0U)?g_net_wake_ev:NULL;
    if(net_ev){
        net_idx=(int)nh;
        hs[nh++]=net_ev;
    }
    DWORD wr=WaitForMultipleObjects(nh,hs,FALSE,timer_idx>=0?INFINITE:fallback_ms);
    idle_irq_addrs[cid]=NULL;
    if(timer_idx>=0&&wr!=WAIT_OBJECT_0+(DWORD)timer_idx){
        CancelWaitableTimer(hs[timer_idx]);
    }
    if(wr==WAIT_FAILED){
        if(net_idx>=0)g_net_wake_ev=NULL;
        DWORD ms=INFINITE;
        if(timeout_ns>0){
            unsigned long long u=(unsigned long long)timeout_ns;
            unsigned long long m=(u+999999ULL)/1000000ULL;
            ms=(m>0x7fffffffULL)?0x7fffffffUL:(DWORD)(m==0?1ULL:m);
        }
        return WaitOnAddress((volatile VOID*)addr,&expected,4,ms)?0:1;
    }
    if(net_idx>=0&&wr==WAIT_OBJECT_0+(DWORD)net_idx){
        InterlockedIncrement(&g_net_wake_seq);
        return 0;
    }
    if(wr==WAIT_TIMEOUT||(timer_idx>=0&&wr==WAIT_OBJECT_0+(DWORD)timer_idx))return 1;
    return 0;
}
static int host_atomic_wait32(volatile unsigned int *addr,unsigned int expected,long long timeout_ns){
    if(InterlockedCompareExchange(&g_halted,0,0)){
        if(vcpu_tls.cpu_id!=0)host_halt_smp((int)g_halt_code);
        return 0;
    }
    unsigned cid=vcpu_tls.cpu_id;
    if(addr==vcpu_tls.irq_word&&cid<CHRIX_MAX_CPUS){
        uint64_t w0=g_ws_on?ws_now():0;
        if(g_ws_on&&*addr!=expected)ws_aw_fast[cid]++;
        int rc=chrix_wait_irq_word(addr,expected,timeout_ns,cid==0U);
        if(g_ws_on){uint64_t dt=ws_now()-w0;ws_aw_n[cid]++;ws_aw_t[cid]+=dt;ws_note_addr(cid,(uintptr_t)addr,dt);}
        if(InterlockedCompareExchange(&g_halted,0,0)&&cid!=0)host_halt_smp((int)g_halt_code);
        return rc;
    }
    DWORD ms=INFINITE;
    if(timeout_ns==0)ms=0;
    else if(timeout_ns>0){
        unsigned long long u=(unsigned long long)timeout_ns;
        unsigned long long m=(u+999999ULL)/1000000ULL;
        ms=(m>0x7fffffffULL)?0x7fffffffUL:(DWORD)(m==0?1ULL:m);
    }
    if(cid<CHRIX_MAX_CPUS)wait_addrs[cid]=addr;
    uint64_t w0=g_ws_on?ws_now():0;
    if(g_ws_on&&cid<CHRIX_MAX_CPUS&&*addr!=expected)ws_aw_fast[cid]++;
    BOOL ok=WaitOnAddress((volatile VOID*)addr,&expected,4,ms);
    if(g_ws_on&&cid<CHRIX_MAX_CPUS){uint64_t dt=ws_now()-w0;ws_aw_n[cid]++;ws_aw_t[cid]+=dt;ws_note_addr(cid,(uintptr_t)addr,dt);}
    if(cid<CHRIX_MAX_CPUS)wait_addrs[cid]=NULL;
    if(InterlockedCompareExchange(&g_halted,0,0)&&cid!=0)host_halt_smp((int)g_halt_code);
    return ok?0:1;
}
static unsigned int host_atomic_notify(volatile unsigned int *addr,unsigned int count){
    MemoryBarrier();
    if(count==1U)WakeByAddressSingle((PVOID)addr);
    else WakeByAddressAll((PVOID)addr);
    for(unsigned i=0;i<CHRIX_MAX_CPUS;i++){
        if(idle_irq_addrs[i]==addr){
            HANDLE ev=vcpu_wake_ev[i];
            if(ev)SetEvent(ev);
            if(count==1U)break;
        }
    }
    return count;
}
static void host_idle_smp(long long ns){
    if(InterlockedCompareExchange(&g_halted,0,0)){host_halt_smp((int)g_halt_code);return;}
    if(vcpu_tls.irq_word&&ns!=0){
        long long wait_ns=(ns<0||ns>5000000LL)?5000000LL:ns;
        if(wait_ns<100000LL)wait_ns=100000LL;
        unsigned cid=vcpu_tls.cpu_id;
        uint64_t w0=g_ws_on?ws_now():0;
        (void)chrix_wait_irq_word(vcpu_tls.irq_word,0U,wait_ns,cid==0U);
        if(g_ws_on&&cid<CHRIX_MAX_CPUS){ws_idle_n[cid]++;ws_idle_t[cid]+=ws_now()-w0;}
        if(InterlockedCompareExchange(&g_halted,0,0))host_halt_smp((int)g_halt_code);
        return;
    }
    if(ns==0){Sleep(0);return;}
    HANDLE tm=chrix_get_hr_timer();
    if(tm){
        long long wait_ns=(ns<0||ns>5000000LL)?5000000LL:ns;
        if(wait_ns<100000LL)wait_ns=100000LL;
        LARGE_INTEGER due;due.QuadPart=-(wait_ns/100LL);
        if(SetWaitableTimer(tm,&due,0,NULL,NULL,FALSE)){
            WaitForSingleObject(tm,INFINITE);
            return;
        }
    }
    Sleep(ns<0?5:(DWORD)(ns>=5000000?5:(ns+999999)/1000000));
}
static void host_write_smp(const void *p,unsigned n){
    AcquireSRWLockExclusive(&console_lock);
    const char *s=p;while(n){DWORD m=0;if(!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),s,n,&m,NULL)||!m){ReleaseSRWLockExclusive(&console_lock);fatal("console write");}s+=m;n-=m;}
    ReleaseSRWLockExclusive(&console_lock);
}
/* Hybrid CPUs (P+E cores): a hidden, non-foreground worker gets low scheduling QoS and its vCPU threads
 * drift onto efficiency cores even with EcoQoS disabled.
 * On 1-vCPU runs, softly prefer all allowed highest-EfficiencyClass CPU sets.
 * On multi-vCPU runs, passing an identical multi-core soft CPU set to every vCPU thread causes the Windows 11
 * balanced heterogeneous scheduler to stack 2..8 background vCPU threads onto 1-2 P-cores; assign each vCPU
 * a distinct 1-element soft CPU set (P-cores first, then lower-efficiency cores if vCPU count exceeds P-core
 * count), strictly intersected with the process affinity mask (unprivileged; no-op on homogeneous CPUs). */
__declspec(dllexport) void g3_prefer_perf_cores(void);
static void chrix_prefer_perf_cores(void){
    ULONG len=0;GetSystemCpuSetInformation(NULL,0,&len,GetCurrentProcess(),0);
    if(len==0||len>1u<<20)return;
    uint8_t *buf=(uint8_t*)HeapAlloc(GetProcessHeap(),0,len);if(!buf)return;
    DWORD_PTR procMask=0,sysMask=0;
    BOOL hasAff=GetProcessAffinityMask(GetCurrentProcess(),&procMask,&sysMask);
    ULONG p_ids[64],e_ids[64];unsigned np=0,ne=0;BYTE maxc=0,minc=255;
    if(GetSystemCpuSetInformation((PSYSTEM_CPU_SET_INFORMATION)buf,len,&len,GetCurrentProcess(),0)){
        for(int pass=0;pass<2;pass++)for(ULONG o=0;o+sizeof(DWORD)*2<=len;){
            const SYSTEM_CPU_SET_INFORMATION *ci=(const SYSTEM_CPU_SET_INFORMATION*)(buf+o);if(ci->Size==0)break;
            if(ci->Type==CpuSetInformation&&!ci->CpuSet.Allocated){ /* parked cores unpark on demand: keep them */
                if(hasAff&&ci->CpuSet.Group==0&&ci->CpuSet.LogicalProcessorIndex<64){
                    if((procMask&(((DWORD_PTR)1)<<ci->CpuSet.LogicalProcessorIndex))==0){o+=ci->Size;continue;}
                }
                BYTE c=ci->CpuSet.EfficiencyClass;
                if(pass==0){if(c>maxc)maxc=c;if(c<minc)minc=c;}
                else if(c==maxc&&np<64U)p_ids[np++]=ci->CpuSet.Id;
                else if(c<maxc&&ne<64U)e_ids[ne++]=ci->CpuSet.Id;
            }
            o+=ci->Size;
        }
        if(maxc>minc&&np>0U){
            if(smp_cpus<=1U){
                SetThreadSelectedCpuSets(GetCurrentThread(),p_ids,np);
            }else{
                unsigned cid=vcpu_tls.cpu_id;
                ULONG pick=(cid<np)?p_ids[cid]:(ne>0U?e_ids[(cid-np)%ne]:p_ids[cid%np]);
                SetThreadSelectedCpuSets(GetCurrentThread(),&pick,1U);
            }
        }
    }
    HeapFree(GetProcessHeap(),0,buf);
}
__declspec(dllexport) void g3_prefer_perf_cores(void){chrix_prefer_perf_cores();}
__declspec(dllexport) int g3_secondary_boot(uint32_t cpu_id){
    if(cpu_id<1U||cpu_id>=smp_cpus||!sec_start_ev[cpu_id])return 252;
    WaitForSingleObject(sec_start_ev[cpu_id],INFINITE);
    if(InterlockedCompareExchange(&g_halted,0,0)||!sec_entry[cpu_id])return 0;
    tid=GetCurrentThreadId();
    vcpu_tls.cpu_id=cpu_id;
    chrix_prefer_perf_cores();
    caller=ConvertThreadToFiberEx(NULL,FIBER_FLAG_FLOAT_SWITCH);if(!caller)return 252;
    void *first=CreateFiberEx(64*1024,1024*1024,FIBER_FLAG_FLOAT_SWITCH,(LPFIBER_START_ROUTINE)sec_entry[cpu_id],sec_idle[cpu_id]);
    if(!first){ConvertFiberToThread();return 252;}
    reason=255;SwitchToFiber(first);
    if(tid==GetCurrentThreadId()&&GetCurrentFiber()==caller){if(parked)return 256;if(io_fiber)return 257;}
    completed=1;return ConvertFiberToThread()?reason:255;
}
/* Checked hardware-atomic guest RAM helpers (zero unsafe in C#, SMP-coherent with Linux futexes). */
static int ram_ptr_checked(uint32_t paddr,uint32_t width,uintptr_t *out_va){
    if(!ops.heap_origin||(width!=1U&&width!=2U&&width!=4U&&width!=8U))return 0;
    uintptr_t va=(uintptr_t)ops.heap_origin+(uintptr_t)paddr;
    if(va<ram_lo||va>ram_hi||width>ram_hi-va)return 0;
    if((va&(width-1U))!=0)return 2;
    *out_va=va;return 1;
}
__declspec(dllexport) int g3_ram_cmpxchg(uint32_t paddr,uint32_t width,uint64_t expected,uint64_t desired,uint64_t *old_out){
    uintptr_t va=0;int ok=ram_ptr_checked(paddr,width,&va);if(ok!=1)return ok;
    uint64_t old=0;
    if(width==8U)old=(uint64_t)_InterlockedCompareExchange64((volatile long long*)va,(long long)desired,(long long)expected);
    else if(width==4U)old=(uint32_t)_InterlockedCompareExchange((volatile long*)va,(long)(uint32_t)desired,(long)(uint32_t)expected);
    else if(width==2U)old=(uint16_t)_InterlockedCompareExchange16((volatile short*)va,(short)(uint16_t)desired,(short)(uint16_t)expected);
    else old=(uint8_t)_InterlockedCompareExchange8((volatile char*)va,(char)(uint8_t)desired,(char)(uint8_t)expected);
    *old_out=old;return 1;
}
__declspec(dllexport) int g3_ram_xadd(uint32_t paddr,uint32_t width,uint64_t add,uint64_t *old_out){
    uintptr_t va=0;int ok=ram_ptr_checked(paddr,width,&va);if(ok!=1)return ok;
    if(width==8U){*old_out=(uint64_t)_InterlockedExchangeAdd64((volatile long long*)va,(long long)add);return 1;}
    if(width==4U){*old_out=(uint32_t)_InterlockedExchangeAdd((volatile long*)va,(long)(uint32_t)add);return 1;}
    if(width==2U){for(;;){short cur=*(volatile short*)va;short nxt=(short)((uint16_t)cur+(uint16_t)add);if(_InterlockedCompareExchange16((volatile short*)va,nxt,cur)==cur){*old_out=(uint16_t)cur;return 1;}}}
    for(;;){char cur=*(volatile char*)va;char nxt=(char)((uint8_t)cur+(uint8_t)add);if(_InterlockedCompareExchange8((volatile char*)va,nxt,cur)==cur){*old_out=(uint8_t)cur;return 1;}}
}
__declspec(dllexport) int g3_ram_xchg(uint32_t paddr,uint32_t width,uint64_t val,uint64_t *old_out){
    uintptr_t va=0;int ok=ram_ptr_checked(paddr,width,&va);if(ok!=1)return ok;
    if(width==8U)*old_out=(uint64_t)_InterlockedExchange64((volatile long long*)va,(long long)val);
    else if(width==4U)*old_out=(uint32_t)_InterlockedExchange((volatile long*)va,(long)(uint32_t)val);
    else if(width==2U)*old_out=(uint16_t)_InterlockedExchange16((volatile short*)va,(short)(uint16_t)val);
    else *old_out=(uint8_t)_InterlockedExchange8((volatile char*)va,(char)(uint8_t)val);
    return 1;
}
/* op: 0=ADD,1=OR,4=AND,5=SUB,6=XOR,8=INC,9=DEC,10=NOT,11=NEG,12=BTS,13=BTR,14=BTC */
static uint64_t rmw_calc(uint32_t op,uint64_t cur,uint64_t arg){
    switch(op){
        case 0U:return cur+arg; case 1U:return cur|arg; case 4U:return cur&arg; case 5U:return cur-arg; case 6U:return cur^arg;
        case 8U:return cur+1ULL; case 9U:return cur-1ULL; case 10U:return ~cur; case 11U:return 0ULL-cur;
        case 12U:return cur|arg; case 13U:return cur&~arg; case 14U:return cur^arg; default:return cur;
    }
}
__declspec(dllexport) int g3_ram_rmw(uint32_t paddr,uint32_t width,uint32_t op,uint64_t arg,uint64_t *old_out,uint64_t *new_out){
    uintptr_t va=0;int ok=ram_ptr_checked(paddr,width,&va);if(ok!=1)return ok;
    if(width==8U){for(;;){long long cur=*(volatile long long*)va;uint64_t nv=rmw_calc(op,(uint64_t)cur,arg);if(_InterlockedCompareExchange64((volatile long long*)va,(long long)nv,cur)==cur){*old_out=(uint64_t)cur;*new_out=nv;return 1;}}}
    if(width==4U){for(;;){long cur=*(volatile long*)va;uint32_t nv=(uint32_t)rmw_calc(op,(uint32_t)cur,(uint32_t)arg);if(_InterlockedCompareExchange((volatile long*)va,(long)nv,cur)==cur){*old_out=(uint32_t)cur;*new_out=nv;return 1;}}}
    if(width==2U){for(;;){short cur=*(volatile short*)va;uint16_t nv=(uint16_t)rmw_calc(op,(uint16_t)cur,(uint16_t)arg);if(_InterlockedCompareExchange16((volatile short*)va,(short)nv,cur)==cur){*old_out=(uint16_t)cur;*new_out=nv;return 1;}}}
    for(;;){char cur=*(volatile char*)va;uint8_t nv=(uint8_t)rmw_calc(op,(uint8_t)cur,(uint8_t)arg);if(_InterlockedCompareExchange8((volatile char*)va,(char)nv,cur)==cur){*old_out=(uint8_t)cur;*new_out=nv;return 1;}}
}
static uint64_t g3_access(uint32_t slot,uint32_t off,uint32_t width,uint32_t wr,uint32_t val){
    if(parked||io_fiber||GetCurrentThreadId()!=tid||GetCurrentFiber()==caller)fatal("invalid device rendezvous");
    io_box=(struct g3_io_box){1,sizeof(io_box),slot,off,width,wr,val,++io_tag,ops.heap_origin,ram_lo-ops.heap_origin,ram_hi-ops.heap_origin};
    io_fiber=GetCurrentFiber();SwitchToFiber(caller);
    if(io_fiber||GetCurrentThreadId()!=tid)fatal("device return stack");return io_answer;
}
static int bind_devices(HMODULE img,const struct image_desc *d){
    const uintptr_t *x=(const uintptr_t*)(d+1)+4;MEMORY_BASIC_INFORMATION m;
    if(x[2]!=(0x100000000ULL|machine)||!machine||x[0]!=0x334d4d494f435258ULL||!VirtualQuery((void*)x[1],&m,sizeof(m))||m.AllocationBase!=img||
       (m.Protect!=PAGE_READWRITE&&m.Protect!=PAGE_WRITECOPY))return 0;
    *(uint64_t (**)(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t))x[1]=g3_access;return 1;
}
__declspec(dllexport) void *g3_io_packet(void){return &io_box;}
__declspec(dllexport) int g3_io_resume(uint32_t tag,uint32_t result,uint32_t irqs){
    if(!io_fiber||parked||completed||GetCurrentThreadId()!=tid||GetCurrentFiber()!=caller||tag!=io_tag||(irqs&~0x003f0000U))return 252;
    io_answer=((uint64_t)irqs<<32)|result;void *f=io_fiber;io_fiber=NULL;SwitchToFiber(f);
    if(GetCurrentThreadId()!=tid||GetCurrentFiber()!=caller)return 255;
    if(parked)return 256;if(io_fiber)return 257;completed=1;
    if(vcpu_tls.cpu_id==0){fprintf(stderr,"[chrix] returned to original stack; reason=%d switches=%llu\n",reason,switches);fflush(stderr);chrix_ws_dump();}
    return ConvertFiberToThread()?reason:255;
}

#include <bcrypt.h>
__declspec(dllexport) int g2_boot(const unsigned char *, unsigned, const char *, unsigned, HANDLE, HANDLE);
static int g2_warmup_kernel_only(uint32_t id);

static int chrix_sha256_digest_eq(const uint8_t *data, size_t len, const char *hex64) {
    if (!hex64 || strlen(hex64) != 64) return 0;
    BCRYPT_ALG_HANDLE alg = NULL; BCRYPT_HASH_HANDLE hash = NULL;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0) return 0;
    int ok = 0;
    if (BCryptCreateHash(alg, &hash, NULL, 0, NULL, 0, 0) >= 0) {
        if (BCryptHashData(hash, (PUCHAR)data, (ULONG)len, 0) >= 0) {
            uint8_t digest[32];
            if (BCryptFinishHash(hash, digest, 32, 0) >= 0) {
                static const char H[] = "0123456789abcdef";
                ok = 1;
                for (int i = 0; i < 32; i++) {
                    char a = hex64[2 * i], b = hex64[2 * i + 1];
                    if (a >= 'A' && a <= 'Z') a += 32;
                    if (b >= 'A' && b <= 'Z') b += 32;
                    if (a != H[digest[i] >> 4] || b != H[digest[i] & 15]) { ok = 0; break; }
                }
            }
        }
        BCryptDestroyHash(hash);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}
__declspec(dllexport) int g3_verify_sha256(const uint8_t *data, uint32_t len, const char *hex64) {
    return chrix_sha256_digest_eq(data, len, hex64);
}
__declspec(dllexport) int g3_stdin_live(void) {
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    if (!h || h == INVALID_HANDLE_VALUE) return 0;
    DWORD ft = GetFileType(h);
    if (ft == FILE_TYPE_PIPE) {
        DWORD avail = 0;
        if (!PeekNamedPipe(h, NULL, 0, NULL, &avail, NULL)) return 0;
        return 1;
    }
    return ft == FILE_TYPE_DISK ? 1 : 0;
}

typedef uint32_t (*pfn_u32_t)(void);
typedef int (*pfn_run_t)(void *);
typedef void (*pfn_mark_t)(uint32_t, uint32_t);
typedef void (*pfn_inv_t)(uint32_t);
typedef int (*pfn_enable_dj_t)(void *, void *, void *, uint32_t);
typedef void (*pfn_dj_stats_t)(uint32_t, uint64_t *, uint64_t *, uint64_t *, uint64_t *);
typedef void (*pfn_prof_t)(uint64_t *);
typedef void (*pfn_bind_tlb_t)(uint32_t, const volatile uint64_t *);
typedef void (*pfn_set_jc_t)(const void *, uint32_t, void *, uint32_t);
static LONG g_jc_attached = 0;
static uint64_t chrix_parse_u64_adv(const wchar_t **pp) {
    const wchar_t *p = *pp;
    uint64_t v = 0;
    while (*p >= L'0' && *p <= L'9') { v = v * 10ULL + (uint64_t)(*p - L'0'); p++; }
    if (*p == L',') p++;
    *pp = p;
    return v;
}
static void chrix_attach_jitcache_once(HMODULE mod) {
    if (InterlockedCompareExchange(&g_jc_attached, 1, 0) != 0) return;
    pfn_set_jc_t set_jc = (pfn_set_jc_t)(void *)GetProcAddress(mod, "chrix_aot_set_jitcache");
    if (!set_jc) return;
    wchar_t buf[256];
    DWORD n = GetEnvironmentVariableW(L"CHRIX_JIT_CACHE", buf, 256);
    if (n == 0 || n >= 256) return;
    const wchar_t *p = buf;
    uint64_t roH = chrix_parse_u64_adv(&p);
    uint32_t roSz = (uint32_t)chrix_parse_u64_adv(&p);
    uint64_t missH = chrix_parse_u64_adv(&p);
    uint32_t missSz = (uint32_t)chrix_parse_u64_adv(&p);
    const void *roView = NULL;
    void *missView = NULL;
    if (roH && roSz >= 32u) roView = MapViewOfFile((HANDLE)(uintptr_t)roH, FILE_MAP_READ, 0, 0, roSz);
    if (missH && missSz >= 65536u) missView = MapViewOfFile((HANDLE)(uintptr_t)missH, FILE_MAP_WRITE, 0, 0, missSz);
    if (roView || missView) set_jc(roView, roView ? roSz : 0u, missView, missView ? missSz : 0u);
}

typedef struct {
    HMODULE mod;
    pfn_run_t run;
    pfn_mark_t mark;
    pfn_inv_t inv;
    pfn_dj_stats_t dj_stats;
    pfn_prof_t prof;
    pfn_bind_tlb_t bind_tlb;
    uint32_t pages;
    uint32_t entries;
    uint32_t has_dynjit;
} g3_aot_ctx;

static g3_aot_ctx *g_async_aot_ctx = NULL;
static HANDLE g_async_aot_thread = NULL;
static wchar_t g_async_aot_path[4096];
static uint32_t g_async_no_dj = 0;

static g3_aot_ctx *load_aot_ctx(const wchar_t *path, uint32_t noDynJit) {
    if (!path || !*path) return NULL;
    HMODULE mod = LoadLibraryW(path);
    if (!mod) return NULL;
    pfn_u32_t abi = (pfn_u32_t)(void *)GetProcAddress(mod, "chrix_aot_abi_version");
    pfn_u32_t pg = (pfn_u32_t)(void *)GetProcAddress(mod, "chrix_aot_page_count");
    pfn_u32_t ent = (pfn_u32_t)(void *)GetProcAddress(mod, "chrix_aot_entry_count");
    pfn_run_t run = (pfn_run_t)(void *)GetProcAddress(mod, "chrix_aot_run");
    pfn_mark_t mark = (pfn_mark_t)(void *)GetProcAddress(mod, "chrix_aot_mark_code_frame");
    pfn_inv_t inv = (pfn_inv_t)(void *)GetProcAddress(mod, "chrix_aot_invalidate_frame");
    if (!abi || !pg || !ent || !run || !mark || !inv || abi() != 1u) { FreeLibrary(mod); return NULL; }
    g3_aot_ctx *ctx = (g3_aot_ctx *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(g3_aot_ctx));
    if (!ctx) { FreeLibrary(mod); return NULL; }
    ctx->mod = mod; ctx->run = run; ctx->mark = mark; ctx->inv = inv;
    ctx->pages = pg(); ctx->entries = ent();
    ctx->prof = (pfn_prof_t)(void *)GetProcAddress(mod, "chrix_aot_prof");
    ctx->bind_tlb = (pfn_bind_tlb_t)(void *)GetProcAddress(mod, "chrix_aot_bind_tlb_log");
    if (!noDynJit) {
        pfn_enable_dj_t en = (pfn_enable_dj_t)(void *)GetProcAddress(mod, "chrix_aot_enable_dynjit");
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        if (en && k32) {
            void *va = (void *)GetProcAddress(k32, "VirtualAlloc");
            void *vp = (void *)GetProcAddress(k32, "VirtualProtect");
            void *vf = (void *)GetProcAddress(k32, "VirtualFree");
            if (va && vp && vf && en(va, vp, vf, 448u) != 0) {
                ctx->has_dynjit = 1;
                ctx->dj_stats = (pfn_dj_stats_t)(void *)GetProcAddress(mod, "chrix_aot_dynjit_stats");
                chrix_attach_jitcache_once(mod);
            }
        }
    }
    return ctx;
}
static HANDLE g_async_mach_thread = NULL;
static int g_async_mach_ok = 0;
static uint32_t g_async_mach_id = 0;
static DWORD WINAPI aot_bg_thread(LPVOID unused) {
    (void)unused;
    g_async_aot_ctx = load_aot_ctx(g_async_aot_path, g_async_no_dj);
    return 0;
}
static int g2_warmup_kernel_only(uint32_t id) {
    if (!g3_select_machine(id)) return 0;
    HMODULE hm = NULL;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)(void *)g2_warmup_kernel_only, &hm);
    wchar_t kp[4096];
    DWORD kn = GetModuleFileNameW(hm, kp, 4096);
    if (kn > 0 && kn < 4096) {
        wchar_t *sl = wcsrchr(kp, L'\\');
        if (sl) { chrix_resolve_kernel_path(kp, 4096, sl); return LoadLibraryW(kp) != NULL ? 1 : 0; }
    }
    return 1;
}
static DWORD WINAPI mach_bg_thread(LPVOID unused) {
    (void)unused;
    g_async_mach_ok = g2_warmup_kernel_only(g_async_mach_id);
    return 0;
}
__declspec(dllexport) void g3_begin_startup_async(uint32_t mach, const wchar_t *aotPath, uint32_t noDynJit) {
    if (!g_async_mach_thread && !machine && (mach == 62u || mach == 183u)) {
        g_async_mach_id = mach;
        g_async_mach_thread = CreateThread(NULL, 0, mach_bg_thread, NULL, 0, NULL);
    }
    if (!g_async_aot_thread && aotPath && *aotPath) {
        wcscpy_s(g_async_aot_path, 4096, aotPath);
        g_async_no_dj = noDynJit;
        g_async_aot_thread = CreateThread(NULL, 0, aot_bg_thread, NULL, 0, NULL);
    }
}
__declspec(dllexport) int g3_finish_machine_async(uint32_t mach) {
    if (g_async_mach_thread) {
        WaitForSingleObject(g_async_mach_thread, INFINITE);
        CloseHandle(g_async_mach_thread);
        g_async_mach_thread = NULL;
        return (g_async_mach_ok && g_async_mach_id == mach) ? 1 : 0;
    }
    if (machine == mach) return 1;
    return g3_select_machine(mach);
}
__declspec(dllexport) void g3_aot_preload_async(const wchar_t *path, uint32_t noDynJit) {
    if (g_async_aot_thread || !path || !*path) return;
    wcscpy_s(g_async_aot_path, 4096, path);
    g_async_no_dj = noDynJit;
    g_async_aot_thread = CreateThread(NULL, 0, aot_bg_thread, NULL, 0, NULL);
}
__declspec(dllexport) void *g3_aot_open(const wchar_t *path, uint32_t noDynJit, uint32_t *outMeta4) {
    g3_aot_ctx *ctx = NULL;
    if (g_async_aot_thread && wcscmp(path, g_async_aot_path) == 0 && noDynJit == g_async_no_dj) {
        WaitForSingleObject(g_async_aot_thread, INFINITE);
        CloseHandle(g_async_aot_thread);
        g_async_aot_thread = NULL;
        ctx = g_async_aot_ctx;
    } else {
        ctx = load_aot_ctx(path, noDynJit);
    }
    if (!ctx) return NULL;
    if (outMeta4) {
        outMeta4[0] = ctx->pages; outMeta4[1] = ctx->entries; outMeta4[2] = ctx->has_dynjit; outMeta4[3] = ctx->prof ? 1u : 0u;
    }
    return ctx;
}
/* The vCPU thread's g2_packet (shim-extra.c `box`) carries the kernel's flushed-range log; hand the DLL a
 * read-only pointer to it once per thread. AotState.vcpu_id is at offset 772 (aot_runtime.h ABI assert). */
static __declspec(thread) const void *g_tlb_bound_ctx;
__declspec(dllexport) int g3_aot_run(void *ctx, void *state) {
    g3_aot_ctx *c = (g3_aot_ctx *)ctx;
    if (c->bind_tlb && g_tlb_bound_ctx != ctx) {
        c->bind_tlb(*(const uint32_t *)((const uint8_t *)state + 772), (const volatile uint64_t *)&box.tlb_magic);
        g_tlb_bound_ctx = ctx;
    }
    return c->run(state);
}
__declspec(dllexport) void g3_aot_mark(void *ctx, uint32_t vcpu, uint32_t frame) { ((g3_aot_ctx *)ctx)->mark(vcpu, frame); }
__declspec(dllexport) void g3_aot_inv(void *ctx, uint32_t frame) { ((g3_aot_ctx *)ctx)->inv(frame); }
__declspec(dllexport) void g3_aot_dynjit_stats(void *ctx, uint32_t vcpu, uint64_t *c, uint64_t *s, uint64_t *b, uint64_t *f) {
    g3_aot_ctx *p = (g3_aot_ctx *)ctx;
    if (p && p->dj_stats) p->dj_stats(vcpu, c, s, b, f); else { *c=*s=*b=*f=0; }
}
__declspec(dllexport) void g3_aot_prof(void *ctx, uint64_t *out12) {
    g3_aot_ctx *p = (g3_aot_ctx *)ctx;
    if (p && p->prof) p->prof(out12);
}
__declspec(dllexport) void *g3_aot_mod(void *ctx) { return ctx ? ((g3_aot_ctx *)ctx)->mod : NULL; }
__declspec(dllexport) int g3_boot_section(void *secHandle, uint32_t size, const char *hex64, const char *cmdStr, uint32_t memoryMiB, uint32_t reqMachine, int verify) {
    if (!secHandle || secHandle == INVALID_HANDLE_VALUE || size == 0) return 2;
    void *view = MapViewOfFile((HANDLE)secHandle, FILE_MAP_READ, 0, 0, size);
    CloseHandle((HANDLE)secHandle);
    if (!view) return 2;
    if (!g3_finish_machine_async(reqMachine)) { UnmapViewOfFile(view); return 252; }
    int rc;
    if (verify && !chrix_sha256_digest_eq((const uint8_t *)view, size, hex64)) {
        rc = 3;
    } else {
        rc = g2_boot((const unsigned char *)view, size, cmdStr, memoryMiB, NULL, NULL);
    }
    UnmapViewOfFile(view);
    return rc;
}
