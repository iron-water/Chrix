/* SPDX-License-Identifier: GPL-2.0-or-later
 * The only CPU object linked to the frozen G1 Linux objects. No instruction handler lives here.
 */
#include "kw_emu.h"
#include <stddef.h>
#define MS __attribute__((ms_abi))
typedef void (MS *yield_fn)(struct kw_cpu *, struct kw_regs *,uint64_t,uint64_t);
yield_fn g2_yield_hook;
/* kw_emu.h reserves an aligned KW_CPU_SIZE allocation per CPU. Its public prefix
 * belongs to the kernel; use only a fixed-size private tail for adapter state. No
 * host pointer, per-thread static, or shared mutable last-PC/reservation epoch. */
/* tlb_*: the user ranges flushed since the last kw_run returned, published to the host at the next kw_run
 * so its translation caches can drop just those pages. tlb_n > CHRIX_TLB_LOG_MAX means "flush everything"
 * (kw_flush_tlb_all, kw_set_pgd, kw_host_reset or more ranges than fit). tlb_base is the serial the log
 * starts from; every logged range advanced serial by exactly one. The host trusts the log only when its own
 * last-seen serial equals tlb_base and the new serial equals tlb_base + tlb_n. */
#define CHRIX_TLB_LOG_MAGIC 0x31424C5458524843ULL /* "CHRXTLB1" */
#define CHRIX_TLB_LOG_MAX 8
#define CHRIX_TLB_LOG_FULL 0xFFULL
struct chrix_cpu_state {uint64_t serial,features,last_pc,tlb_magic,tlb_base,tlb_n,tlb_lo[CHRIX_TLB_LOG_MAX],tlb_hi[CHRIX_TLB_LOG_MAX];};
_Static_assert(offsetof(struct chrix_cpu_state,tlb_magic)==24&&sizeof(struct chrix_cpu_state)==24+152,"TLB log layout is read by the shim at kw_cpu+sizeof(kw_cpu)+24");
_Static_assert(sizeof(struct kw_cpu)%8==0 && sizeof(struct kw_cpu)+sizeof(struct chrix_cpu_state)<=KW_CPU_SIZE,"private vCPU state does not fit ABI reservation");
static inline struct chrix_cpu_state *state(struct kw_cpu *c){return (struct chrix_cpu_state *)((unsigned char *)c+sizeof(*c));}
uint32_t kw_abi_version(void){return KW_ABI_VERSION;}
uint64_t kw_isa_supported(void){return 255;}
uint64_t kw_set_isa(struct kw_cpu *c,uint64_t want){uint64_t f=want&255;if(!(f&8))f&=~64ULL;return state(c)->features=f;}
void kw_cpu_init(struct kw_cpu *c){__builtin_memset(c,0,sizeof(*c));*state(c)=(struct chrix_cpu_state){.serial=1,.features=255,.tlb_magic=CHRIX_TLB_LOG_MAGIC,.tlb_base=1,.tlb_n=CHRIX_TLB_LOG_FULL};}
static void tlb_full(struct chrix_cpu_state *s){s->tlb_n=CHRIX_TLB_LOG_FULL;}
void kw_clear_reservation(struct kw_cpu *c){state(c)->serial+=0x100000000ULL;}
void kw_set_pgd(struct kw_cpu *c,uint64_t pgd){c->pgd=pgd;state(c)->serial+=0x100000001ULL;tlb_full(state(c));}
void kw_flush_tlb_all(struct kw_cpu *c){state(c)->serial++;tlb_full(state(c));}
void kw_flush_tlb_range(struct kw_cpu *c,uint64_t start,uint64_t end){struct chrix_cpu_state *s=state(c);s->serial++;
    if(s->tlb_n<CHRIX_TLB_LOG_MAX&&start<end){s->tlb_lo[s->tlb_n]=start;s->tlb_hi[s->tlb_n]=end;s->tlb_n++;}else tlb_full(s);}
void kw_host_reset(struct kw_cpu *c){state(c)->serial+=0x100000001ULL;tlb_full(state(c));}
uint32_t kw_run(struct kw_cpu *c,struct kw_regs *r){struct chrix_cpu_state *s=state(c);g2_yield_hook(c,r,s->serial,s->features);s->last_pc=r->pc;
    s->tlb_base=s->serial;s->tlb_n=0;return c->ev.kind;}
uint32_t kw_debug_last_stop(struct kw_cpu *c,uint64_t *pc){*pc=state(c)->last_pc;return 2;}
_Static_assert(sizeof(struct kw_regs)==800 && offsetof(struct kw_cpu,ev)==40 && sizeof(struct kw_event)==24,"ABI 4");
