/* SPDX-License-Identifier: GPL-2.0-or-later
 * Linux KW_PARK owns process continuations. Its idle rendezvous has no live
 * task state on any Windows stack. A child starts __kw_resume on a new Fiber
 * per vCPU, with its own host ops, handles, TLS and JIT. No host stack is
 * serialized. All callbacks in the loaded kernel are rebound before entry.
 */
/* Stay clear of the low-address process heaps and CLR reserve ranges. */
#define LIVE_RAM ((void *)0x300000000000ULL)
#define LIVE_BASE ((void *)0x301000000000ULL)
#define LIVE_IMAGE (64u*1024u)
#define LIVE_BYTES (64u*1024u*1024u)
#define LIVE_MAGIC 0x3245524f43585243ULL
#define LIVE_CHUNK (1U<<20)
typedef struct {
    uint64_t magic,base,ram,ram_bytes,image_bytes;
    uint32_t cpus,version;
    unsigned char kernel[32];
} live_header;
_Static_assert(sizeof(live_header)<=LIVE_IMAGE,"live header size");
static live_header *live;
static HANDLE live_ram_file;
static int live_restoring;
static HMODULE live_image;
static entry_fn live_restart;
static uintptr_t live_hooks[3];
static int live_error(const char *operation,DWORD code){
    fprintf(stderr,"[live] %s failed (%lu)\n",operation,code);fflush(stderr);return 0;
}
static void *live_map(void *base,size_t bytes,HANDLE file,int reserve){
    if(!file)file=CreateFileMappingW(INVALID_HANDLE_VALUE,NULL,PAGE_READWRITE|(reserve?SEC_RESERVE:0),(DWORD)(bytes>>32),(DWORD)bytes,NULL);
    if(!file){live_error("create section",GetLastError());return NULL;}
    void *hold=VirtualAlloc2(GetCurrentProcess(),base,bytes,MEM_RESERVE|MEM_RESERVE_PLACEHOLDER,PAGE_NOACCESS,NULL,0);
    void *p=hold==base?MapViewOfFile3(file,GetCurrentProcess(),base,0,bytes,MEM_REPLACE_PLACEHOLDER,live_restoring?PAGE_WRITECOPY:PAGE_READWRITE,NULL,0):NULL;
    if(!p)live_error(hold?"replace placeholder":"reserve placeholder",GetLastError());
    CloseHandle(file);
    if(!p&&hold)VirtualFree(hold,0,MEM_RELEASE);
    return p;
}
__declspec(dllexport) int g3_live_prepare(HANDLE ram,HANDLE kernel){
    if(live||(!ram)!=(!kernel))return 0;
    live_restoring=ram!=NULL;live_ram_file=ram;
    live=live_map(LIVE_BASE,LIVE_BYTES,kernel,1);
    if(!live)return 0;
    if(!live_restoring&&!VirtualAlloc(live,LIVE_IMAGE,MEM_COMMIT,PAGE_READWRITE))return live_error("commit machine header",GetLastError());
    return 1;
}
static void *live_alloc_ram(size_t bytes){
    void *p=live_map(LIVE_RAM,bytes,live_ram_file,bytes>(1536ULL<<20));
    if(p&&!live_restoring&&bytes>(1536ULL<<20)){
        if(!AddVectoredExceptionHandler(1,chrix_commit_ram))return NULL;
        g_reserved_size=bytes;InterlockedExchangePointer(&g_reserved_ram,p);
    }
    return p;
}
/* Only copy writable regions from the matching installed PE. Neither the
 * descriptor nor the executable pages can be replaced by checkpoint data. */
static int live_image_data(int restore){
    uintptr_t base=(uintptr_t)live_image,end=base+live->image_bytes;
    for(uintptr_t va=base;va<end;){
        MEMORY_BASIC_INFORMATION m;
        if(!VirtualQuery((void *)va,&m,sizeof(m))||m.AllocationBase!=live_image||!m.RegionSize)return 0;
        size_t n=(uintptr_t)m.BaseAddress+m.RegionSize-va;if(n>end-va)n=end-va;
        if(!n)return 0;
        if(m.State==MEM_COMMIT&&(m.Protect==PAGE_READWRITE||m.Protect==PAGE_WRITECOPY)){
            BYTE *p=(BYTE *)live+LIVE_IMAGE+(va-base);
            if(restore)memcpy((void *)va,p,n);
            else{
                if(!live_restoring&&!VirtualAlloc(p,n,MEM_COMMIT,PAGE_READWRITE))return 0;
                memcpy(p,(const void *)va,n);
            }
        }
        va+=n;
    }
    if(!restore)for(unsigned i=0;i<3;i++)memset((BYTE *)live+LIVE_IMAGE+live_hooks[i]-base,0,sizeof(void *));
    return 1;
}
static int live_data_at(HMODULE img,uintptr_t p,uintptr_t end){
    MEMORY_BASIC_INFORMATION m;
    return p>=(uintptr_t)img&&p<=end-8&&!(p&3)&&VirtualQuery((void *)p,&m,sizeof(m))&&m.AllocationBase==img&&
           (m.Protect==PAGE_READWRITE||m.Protect==PAGE_WRITECOPY);
}
static int live_bind(HMODULE img,const struct image_desc *d){
    uintptr_t base=(uintptr_t)img,size=d->end-base;
    const uintptr_t *ext=(const uintptr_t *)(d+1);
    if(size>LIVE_BYTES-LIVE_IMAGE||machine!=62||ext[7]!=0x31504b5258585243ULL||
       ext[8]>=size||!kernel_rx(base+ext[8],img)||ext[9]>=size||ext[10]>=size||
       !live_data_at(img,base+ext[9],d->end)||!live_data_at(img,base+ext[10],d->end))return 0;
    live_image=img;live_restart=(entry_fn)(base+ext[8]);
    live_hooks[0]=ext[1];live_hooks[1]=ext[5];live_hooks[2]=base+ext[9];
    if(live_restoring){
        if(live->magic!=LIVE_MAGIC||live->version!=2||live->base!=base||live->image_bytes!=size||
           live->ram!=ram_lo||live->ram_bytes!=ram_hi-ram_lo||live->cpus!=smp_cpus||memcmp(live->kernel,d->elf_hash,32))return 0;
        if(!live_image_data(1))return 0;
        *(void (**)(struct kw_public*,uint8_t*,uint64_t,uint64_t))ext[1]=g2_yield;
        *(uint64_t (**)(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t))ext[5]=g3_access;
    }else{
        live->magic=LIVE_MAGIC;live->version=2;live->base=base;live->image_bytes=size;
        live->ram=ram_lo;live->ram_bytes=ram_hi-ram_lo;live->cpus=smp_cpus;memcpy(live->kernel,d->elf_hash,32);
    }
    *(int (**)(int,const char *,const unsigned long long *,uint64_t))live_hooks[2]=chrix_snapshot_point;
    g_live_irq=(volatile LONG *)(base+ext[10]);
    return 1;
}
static VOID WINAPI live_idle_resume(void *unused){
    (void)unused;live_restart(&ops);fatal("idle restore returned");
}
__declspec(dllexport) int g3_live_resume(void){
    if(!live||!live_restoring||!live_restart||tid!=GetCurrentThreadId()||caller)return 252;
    caller=ConvertThreadToFiberEx(NULL,FIBER_FLAG_FLOAT_SWITCH);if(!caller)return 252;
    void *first=CreateFiberEx(64*1024,1024*1024,FIBER_FLAG_FLOAT_SWITCH,live_idle_resume,NULL);
    if(!first){ConvertFiberToThread();return 252;}
    reason=255;SwitchToFiber(first);
    if(tid!=GetCurrentThreadId()||GetCurrentFiber()!=caller)return 255;
    if(parked)return 256;
    if(io_fiber)return 257;
    completed=1;return ConvertFiberToThread()?reason:255;
}
__declspec(dllexport) int g3_live_seal(void){
    if(!live||g3_hot_parked_mask()!=(1u<<smp_cpus)-1u||!live_image_data(0))return 0;
    return LIVE_BYTES;
}
/* Uncommitted pages are holes. The snapshot reader never faults them in. */
__declspec(dllexport) int g3_live_chunk(unsigned bank,uint64_t off,BYTE *dst,unsigned n){
    if(!live||!dst||bank>1||!n||n>LIVE_CHUNK||off%LIVE_CHUNK||g3_hot_parked_mask()!=(1u<<smp_cpus)-1u)return -1;
    size_t size=bank?LIVE_BYTES:ram_hi-ram_lo;
    if(off>size||n>size-off)return -1;
    uintptr_t base=bank?(uintptr_t)live:ram_lo;
    memset(dst,0,n);
    for(size_t i=0;i<n;){
        MEMORY_BASIC_INFORMATION m;uintptr_t p=base+off+i;
        if(!VirtualQuery((void *)p,&m,sizeof(m))||m.AllocationBase!=(void *)base)return -1;
        size_t available=(uintptr_t)m.BaseAddress+m.RegionSize-p;
        if(!available)return -1;
        size_t len=n-i;if(len>available)len=available;
        if(m.State==MEM_COMMIT&&m.Protect!=PAGE_NOACCESS){
            if(bank||!g_live_free_map)memcpy(dst+i,(void *)p,len);
            else{
                if((p|len)&4095u)return -1;
                // Leave buddy free pages as holes. Never read an untouched guest
                // page just to discover that it was zero. Preserve page metadata.
                uint64_t pfn=(p-ops.heap_origin)>>12;
                size_t run=0;
                for(size_t j=0;j<len;j+=4096u,pfn++){
                    if(pfn>=g_live_free_bits||!(g_live_free_map[pfn>>6]&(1ULL<<(pfn&63u))))continue;
                    if(j>run)memcpy(dst+i+run,(void *)(p+run),j-run);
                    run=j+4096u;
                }
                if(run<len)memcpy(dst+i+run,(void *)(p+run),len-run);
            }
        }
        i+=len;
    }
    return (int)n;
}
