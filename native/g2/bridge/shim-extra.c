/* SPDX-License-Identifier: GPL-2.0-or-later
 * Appended only to a build-directory copy of the pinned G1 Win32 shim. No reverse P/Invoke.
 */
struct kw_event_wire {uint32_t kind,access;uint64_t address,word;};
struct kw_public {uint64_t base,pgd;const volatile uint32_t *irq;uint64_t budget,icount;struct kw_event_wire ev;};
struct g2_hint {uint64_t mm_id,lo,hi;uint32_t old_access,new_access;};
struct g2_packet {uint32_t version,size;uint64_t pgd,serial,budget,count,features,pend,base,first,end,zero,deadline_qpc;struct kw_event_wire ev;uint8_t regs[800];uint64_t xcr0;uint64_t ymmh[32];
    /* Copy of the adapter's flushed-range log (adapter.c chrix_cpu_state.tlb_*); tlb_n>8 = full flush. */
    uint64_t tlb_magic,tlb_base,tlb_n,tlb_lo[8],tlb_hi[8];
    /* Copy of the adapter's exec-permission hint log (adapter.c chrix_cpu_state.hint_*):
     * magic, accepted seq, n (0xFF = log untrustworthy), dropped, then {mm_id,lo,hi,old,new}. */
    uint64_t hint_magic,hint_seq,hint_n,hint_dropped;struct g2_hint hints[8];};
_Static_assert(sizeof(struct g2_packet)==1624&&offsetof(struct g2_packet,tlb_magic)==1184&&offsetof(struct g2_packet,hint_magic)==1336&&offsetof(struct g2_packet,hints)==1368,"G2 packet ABI");
_Static_assert(sizeof(struct g2_hint)==32&&offsetof(struct g2_hint,old_access)==24,"G2 hint record ABI");
/* struct kw_cpu (kw_emu.h ABI 4) is 72 bytes; the adapter's private tail follows, TLB log at +24,
 * hint log at +176 (magic/seq/n/dropped) and +208 (8 x 32-byte records). */
#define G2_KW_CPU_SIZE 72
#define G2_TLB_LOG_MAGIC 0x31424C5458524843ULL
#define G2_HINT_LOG_MAGIC 0x32544E4858524843ULL
/* Thread-local, NOT Fiber-local: the ordinary managed caller stack and all Linux
 * Fibers belonging to this vCPU intentionally rendezvous through the same packet.
 * A different Windows thread must never see its parked stack or register packet. */
static __declspec(thread) struct g2_packet box;
static __declspec(thread) struct kw_public *kcpu;
static __declspec(thread) const volatile uint32_t *k_irq_word;
static __declspec(thread) uint8_t *kregs;
static __declspec(thread) void *parked;
static __declspec(thread) int fast_loop_active;
static __declspec(thread) int (*g2_fast_inline_cb)(struct kw_public *, uint8_t *, uint64_t, uint64_t);
static __declspec(thread) uint64_t fast_serial,fast_isa;
static __declspec(thread) struct chrix_vcpu_tls vcpu_tls;
static uintptr_t zero_pa;static __declspec(thread) int completed;static const volatile int64_t *next_timer_ns;
__declspec(dllexport) unsigned g2_version(void){return 1;}
/* Mirror the adapter's per-vCPU exec-permission hint log into the packet tail. Only copies when the
 * accepted seq, visible count or dropped counter changed; a bad magic or n>8 is published as
 * magic=0, n=0xFF so the reader stays conservative. */
static void g2_copy_hints(const struct kw_public *cpu){
    const uint8_t *base=(const uint8_t *)cpu+G2_KW_CPU_SIZE;const uint64_t *h=(const uint64_t *)(base+176);
    if(h[0]!=G2_HINT_LOG_MAGIC){box.hint_magic=0;box.hint_seq=0;box.hint_n=0xFF;box.hint_dropped=0;return;}
    if(box.hint_magic==G2_HINT_LOG_MAGIC&&box.hint_seq==h[1]&&box.hint_n==h[2]&&box.hint_dropped==h[3])return;
    box.hint_magic=h[0];box.hint_seq=h[1];box.hint_n=h[2];box.hint_dropped=h[3];
    if(box.hint_n<=8)memcpy(box.hints,base+208,sizeof(box.hints));
    else{box.hint_magic=0;box.hint_n=0xFF;}
}
static void g2_materialize_box(struct kw_public *cpu,uint8_t *regs,uint64_t serial,uint64_t isa){
    box.version=1;box.size=sizeof(box);box.pgd=cpu->pgd;box.serial=serial;box.budget=cpu->budget;box.count=cpu->icount;
    box.features=isa;box.pend=cpu->irq?*cpu->irq:0;box.base=cpu->base;box.first=ram_lo-cpu->base;box.end=ram_hi-cpu->base;box.zero=zero_pa;
    const volatile int64_t *tptr=vcpu_tls.timer_expiry_ptr?(const volatile int64_t*)vcpu_tls.timer_expiry_ptr:next_timer_ns;
    int64_t t=tptr?*tptr:-1;box.deadline_qpc=t<0?UINT64_MAX:(t/1000000000ULL)*frequency.QuadPart+(t%1000000000ULL)*frequency.QuadPart/1000000000ULL;
    memcpy(box.regs,regs,sizeof(box.regs));
    if(vcpu_tls.ymmh_ptr&&vcpu_tls.xcr0_ptr){box.xcr0=*vcpu_tls.xcr0_ptr;memcpy(box.ymmh,vcpu_tls.ymmh_ptr,sizeof(box.ymmh));}
    else{box.xcr0=7ULL;}
    {const uint64_t *log=(const uint64_t*)((const uint8_t*)cpu+G2_KW_CPU_SIZE+24);
     box.tlb_magic=log[0];box.tlb_base=log[1];box.tlb_n=log[2];
     if(box.tlb_magic==G2_TLB_LOG_MAGIC&&box.tlb_n<=8){memcpy(box.tlb_lo,log+3,sizeof(box.tlb_lo));memcpy(box.tlb_hi,log+11,sizeof(box.tlb_hi));}
     else{box.tlb_magic=0;box.tlb_n=0xFF;}}
    g2_copy_hints(cpu);
}
static void g2_yield(struct kw_public *cpu,uint8_t *regs,uint64_t serial,uint64_t isa){
    if(tid!=GetCurrentThreadId()||parked||GetCurrentFiber()==caller)fatal("invalid CPU handoff");
    if(fast_loop_active){
        fast_serial=serial;fast_isa=isa;g2_copy_hints(cpu);
        if(g2_fast_inline_cb&&g2_fast_inline_cb(cpu,regs,serial,isa))return;
    }
    else{g2_materialize_box(cpu,regs,serial,isa);}
    kcpu=cpu;k_irq_word=cpu->irq;kregs=regs;parked=GetCurrentFiber();
    SwitchToFiber(caller);
    if(parked||GetCurrentThreadId()!=tid)fatal("resumed invalid kernel stack");
}
static int bind_cpu(HMODULE img,const struct image_desc *d){
    /* Only two build-time manifest fields, never a user-controlled runtime symbol lookup. */
    const uintptr_t *ext=(const uintptr_t *)(d+1);MEMORY_BASIC_INFORMATION m={0};
    if(ext[0]!=0x3247505543505543ULL || !VirtualQuery((void*)ext[1],&m,sizeof(m))||m.AllocationBase!=img||(m.Protect!=PAGE_READWRITE && m.Protect!=PAGE_WRITECOPY)||ext[2]>=d->end-d->base||ext[2]%4096)return 0;
    if(ext[3]<d->base||ext[3]>d->end-sizeof(int64_t)||!VirtualQuery((void*)ext[3],&m,sizeof(m))||m.AllocationBase!=img||
       (m.Protect!=PAGE_READWRITE && m.Protect!=PAGE_WRITECOPY))return 0;
    *(void (**) (struct kw_public*,uint8_t*,uint64_t,uint64_t))ext[1]=g2_yield;zero_pa=ext[2];next_timer_ns=(const volatile int64_t*)ext[3];return 1;
}
__declspec(dllexport) void *g2_packet(void){return &box;}
__declspec(dllexport) const void *g2_irq_ptr(void){return (const void *)k_irq_word;}
/* Status 256 = an actual kernel Fiber is parked at kw_run. Halt values are G1's 0..255. */
__declspec(dllexport) int g2_resume(uint32_t event,uint32_t access,uint64_t addr,uint64_t insn,uint64_t left,uint64_t count){
    if(!parked||completed||GetCurrentThreadId()!=tid||GetCurrentFiber()!=caller||event>6||access>2||left>box.budget||count-box.count!=box.budget-left)return 252;
    kcpu->ev=(struct kw_event_wire){event,access,addr,insn};kcpu->budget=left;kcpu->icount=count;memcpy(kregs,box.regs,sizeof(box.regs));
    if(vcpu_tls.ymmh_ptr&&vcpu_tls.xcr0_ptr){*vcpu_tls.xcr0_ptr=box.xcr0;memcpy(vcpu_tls.ymmh_ptr,box.ymmh,sizeof(box.ymmh));}
    void *f=parked;parked=NULL;SwitchToFiber(f);
    if(tid!=GetCurrentThreadId()||GetCurrentFiber()!=caller)return 255;
    if(parked)return 256;
    completed=1;if(vcpu_tls.cpu_id==0){fprintf(stderr,"[chrix] returned to original stack; reason=%d switches=%llu\n",reason,switches);fflush(stderr);chrix_ws_dump();}
    return ConvertFiberToThread()?reason:255;
}
