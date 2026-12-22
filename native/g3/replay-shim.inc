/* SPDX-License-Identifier: GPL-2.0-or-later
 * Replay is restricted to one vCPU. The clock belongs to its thread and
 * crosses to managed code only through the existing IO/CPU return paths.
 */
#define REPLAY_NS_PER_INSN 20ULL
#define REPLAY_IDLE_MAX_NS 5000000ULL
#define REPLAY_NATIVE_SLOT 0xfffffffdU
#define REPLAY_MAX_ENTROPY 4096U
#define REPLAY_IMAGE ((uintptr_t)0x17ff0000ULL)

static uint32_t replay_mode;
static uint64_t replay_epoch, replay_now;
static int replay_collecting;
static BCRYPT_HASH_HANDLE replay_console_hash;
#define REPLAY_MAX_STACKS 4096U
struct replay_stack {
    uintptr_t allocation, top, anchor;
    void *handle;
    int retired;
};
static struct replay_stack replay_stacks[REPLAY_MAX_STACKS];
static uint32_t replay_stack_count;
static __declspec(thread) void *replay_entropy_buffer;
static __declspec(thread) unsigned replay_entropy_size;

__declspec(dllexport) unsigned g3_replay_version(void){return 1;}
__declspec(dllexport) int g3_replay_enable(uint32_t mode,uint64_t epoch){
    if(replay_mode||mode<1||mode>2||!epoch||epoch>INT64_MAX||smp_cpus!=1||machine!=62)return 0;
    if(BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE,&replay_console_hash,NULL,0,NULL,0,0)<0)return 0;
    replay_mode=mode;replay_epoch=epoch;replay_collecting=1;return 1;
}

static void replay_track_stack(void *anchor){
    if(!replay_collecting)return;
    if(replay_stack_count==REPLAY_MAX_STACKS){fatal("replay Fiber lifetime limit");return;}
    ULONG_PTR committed,top;
    MEMORY_BASIC_INFORMATION info;
    GetCurrentThreadStackLimits(&committed,&top);
    if((uintptr_t)anchor<committed||(uintptr_t)anchor>=top||!VirtualQuery(anchor,&info,sizeof(info))||
       info.Type!=MEM_PRIVATE||!info.AllocationBase||top-(uintptr_t)info.AllocationBase>1024u*1024u){
        fatal("replay Fiber stack bounds");return;
    }
    replay_stacks[replay_stack_count++]=(struct replay_stack){(uintptr_t)info.AllocationBase,top,
        (uintptr_t)anchor,GetCurrentFiber(),0};
}

static VOID WINAPI replay_task_entry(void *fn){
    replay_track_stack(_AddressOfReturnAddress());
    ((LPFIBER_START_ROUTINE)fn)(NULL);
}

static void *replay_create_fiber(void *fn){
    if(!replay_collecting)return CreateFiberEx(64*1024,1024*1024,FIBER_FLAG_FLOAT_SWITCH,(LPFIBER_START_ROUTINE)fn,NULL);
    return CreateFiberEx(64*1024,1024*1024,FIBER_FLAG_FLOAT_SWITCH,replay_task_entry,fn);
}

static void replay_delete_fiber(void *handle){
    if(replay_collecting){
        for(uint32_t i=replay_stack_count;i>0;i--){
            struct replay_stack *stack=&replay_stacks[i-1];
            if(stack->handle==handle){stack->retired=1;return;}
        }
    }
    DeleteFiber(handle);
}

__declspec(dllexport) int g3_replay_stack_ranges(uint64_t *ranges,uint32_t capacity){
    if(!replay_collecting||!ranges||capacity<replay_stack_count||(!parked&&!io_fiber)||
       tid!=GetCurrentThreadId()||GetCurrentFiber()!=caller)return 0;
    for(uint32_t i=0;i<replay_stack_count;i++){
        const struct replay_stack *stack=&replay_stacks[i];
        uintptr_t committed=stack->allocation;
        while(committed<stack->top){
            MEMORY_BASIC_INFORMATION info;
            if(!VirtualQuery((void *)committed,&info,sizeof(info))||info.AllocationBase!=(void *)stack->allocation)return 0;
            if(info.State==MEM_COMMIT&&info.Protect==PAGE_READWRITE)break;
            uintptr_t end=(uintptr_t)info.BaseAddress+info.RegionSize;
            if(end<=committed)return 0;
            committed=end;
        }
        if(committed>stack->anchor)return 0;
        ranges[4*i+0]=stack->allocation;
        ranges[4*i+1]=committed;
        ranges[4*i+2]=stack->top;
        ranges[4*i+3]=stack->anchor;
    }
    return (int)replay_stack_count;
}

static void replay_console_write(const void *bytes,unsigned len){
    if(replay_collecting&&len&&BCryptHashData(replay_console_hash,(PUCHAR)bytes,len,0)<0)
        fatal("replay native console digest");
}

__declspec(dllexport) int g3_replay_console_digest(BYTE *digest,uint32_t len){
    if(!replay_collecting||!digest||len!=32||(!parked&&!io_fiber)||
       tid!=GetCurrentThreadId()||GetCurrentFiber()!=caller)return 0;
    return BCryptFinishHash(replay_console_hash,digest,len,0)>=0;
}

__declspec(dllexport) uint64_t g3_replay_now(void){return replay_now;}

__declspec(dllexport) uint64_t g3_replay_slice(uint64_t budget){
    if(!replay_mode||!parked||tid!=GetCurrentThreadId()||GetCurrentFiber()!=caller)return 0;
    const volatile int64_t *timer=vcpu_tls.timer_expiry_ptr?
        (const volatile int64_t *)vcpu_tls.timer_expiry_ptr:next_timer_ns;
    int64_t expiry=timer?*timer:-1;
    if(expiry<0)return budget;
    if((uint64_t)expiry<=replay_now)return 0;
    const uint64_t remaining=(uint64_t)expiry-replay_now;
    const uint64_t instructions=1+(remaining-1)/REPLAY_NS_PER_INSN;
    return instructions<budget?instructions:budget;
}

__declspec(dllexport) uint64_t g3_replay_advance(uint64_t retired){
    if(!replay_mode||!parked||tid!=GetCurrentThreadId()||GetCurrentFiber()!=caller||
       retired>((uint64_t)INT64_MAX-replay_epoch-replay_now)/REPLAY_NS_PER_INSN)return 0;
    replay_now+=retired*REPLAY_NS_PER_INSN;
    return replay_now+1;
}

static void replay_step_time(uint64_t ns){
    if(ns>(uint64_t)INT64_MAX-replay_now-replay_epoch)fatal("replay virtual clock exhausted");
    replay_now+=ns;
}

static unsigned long long replay_clock(unsigned mono){
    if(!replay_mode)return host_clock(mono);
    replay_step_time(1);
    return mono?replay_now:replay_epoch+replay_now;
}

static unsigned replay_read(void *p,unsigned n){return replay_mode?0:host_read(p,n);}

static void replay_entropy(void *p,unsigned n){
    if(!replay_mode){host_entropy(p,n);return;}
    if(!p||!n||n>REPLAY_MAX_ENTROPY||replay_entropy_buffer)fatal("replay entropy request");
    replay_entropy_buffer=p;replay_entropy_size=n;
    if(g3_access(REPLAY_NATIVE_SLOT,0,0,0,n)!=1||replay_entropy_buffer)fatal("replay entropy response");
}

__declspec(dllexport) int g3_replay_supply_entropy(const void *p,uint32_t n){
    if(!replay_mode||!io_fiber||tid!=GetCurrentThreadId()||GetCurrentFiber()!=caller||
       !p||!replay_entropy_buffer||n!=replay_entropy_size)return 0;
    memcpy(replay_entropy_buffer,p,n);replay_entropy_buffer=NULL;replay_entropy_size=0;return 1;
}

__declspec(dllexport) int g3_replay_leave(void){
    if(!replay_collecting||(!parked&&!io_fiber)||tid!=GetCurrentThreadId()||GetCurrentFiber()!=caller)return 0;
    replay_collecting=0;
    BCryptDestroyHash(replay_console_hash);replay_console_hash=NULL;
    for(uint32_t i=0;i<replay_stack_count;i++)if(replay_stacks[i].retired)DeleteFiber(replay_stacks[i].handle);
    replay_stack_count=0;
    // The source may continue. The playback process exits on its original
    // CLR stack with the native guest still at this boundary.
    return replay_mode==1||ConvertFiberToThread();
}

static int replay_wait(volatile unsigned int *address,unsigned int expected,long long ns){
    if(*address!=expected)return 0;
    if(ns==0)return 1;
    if(ns>0){replay_step_time((uint64_t)ns);return 1;}
    replay_step_time(REPLAY_IDLE_MAX_NS);
    return 0;
}

static void replay_idle(long long ns){
    if(!ns)return;
    uint64_t duration=ns<0?REPLAY_IDLE_MAX_NS:(uint64_t)ns;
    replay_step_time(duration>REPLAY_IDLE_MAX_NS?REPLAY_IDLE_MAX_NS:duration);
}

static HMODULE replay_map_kernel(const wchar_t *path,HMODULE loaded,const struct image_desc *d,
                                 size_t ram_bytes,struct live_descriptor *descriptor){
    // Reuse the live loader's image and range checks without importing any bank.
    live->base=REPLAY_IMAGE;
    live->magic=LIVE_MAGIC;live->version=LIVE_BANK_AMD64;
    live->image_bytes=d->end-(uintptr_t)loaded;
    live->ram=(uintptr_t)LIVE_RAM;live->ram_bytes=ram_bytes;live->cpus=1;
    memcpy(live->kernel,d->elf_hash,sizeof(live->kernel));
    return live_map_kernel(path,loaded,d,ram_bytes,descriptor);
}
