/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Compile with /I:<build-worker.py output> and link bcrypt.lib Synchronization.lib
 * onecore.lib. Include the generated shim so this uses the shipping range check
 * and hardware instructions, not a second implementation of the ABI. */
#include "g3shim.c"

#define NEED(test) do { if(!(test)){fprintf(stderr,"native RAM check failed at %d: %s\n",__LINE__,#test);return 1;} } while(0)
static const uint64_t high_pa=UINT64_C(0x100000000);

static DWORD WINAPI add_many(void *unused){
    (void)unused;
    for(unsigned i=0;i<10000;i++){
        uint64_t lo=0,hi=0;
        if(g3_ram_xadd(high_pa+32,8,1,&lo)!=1)return 1;
        // Compare both halves as one unit; the complement invariant catches a
        // torn observation as well as lost updates between concurrent callers.
        for(;;){
            uint64_t was_lo,was_hi;
            if(g3_ram_cmpxchg128(high_pa,lo,hi,lo+1,~(lo+1),&was_lo,&was_hi)!=1||was_hi!=~was_lo)return 1;
            if(lo==was_lo&&hi==was_hi)break;
            lo=was_lo;hi=was_hi;
        }
    }
    return 0;
}

int main(void){
    const size_t span=(size_t)high_pa+65536;
    unsigned char *base=VirtualAlloc(NULL,span,MEM_RESERVE,PAGE_READWRITE);
    NEED(base!=NULL);
    NEED(VirtualAlloc(base+65536,4096,MEM_COMMIT,PAGE_READWRITE)==base+65536);
    NEED(VirtualAlloc(base+(size_t)high_pa,4096,MEM_COMMIT,PAGE_READWRITE)==base+(size_t)high_pa);
    ops.heap_origin=(uintptr_t)base;ram_lo=(uintptr_t)(base+65536);ram_hi=(uintptr_t)base+span;
    uint64_t old_lo,old_hi;
    NEED(g3_ram_cmpxchg128(high_pa,0,0,0,UINT64_MAX,&old_lo,&old_hi)==1&&old_lo==0&&old_hi==0);
    NEED(g3_ram_cmpxchg128(high_pa,1,UINT64_MAX,5,6,&old_lo,&old_hi)==1&&old_lo==0&&old_hi==UINT64_MAX);
    NEED(g3_ram_cmpxchg128(high_pa+8,0,0,0,0,&old_lo,&old_hi)==2);
    NEED(g3_ram_cmpxchg128((uint64_t)span-8,0,0,0,0,&old_lo,&old_hi)==0);
    NEED(g3_ram_cmpxchg128(UINT64_MAX,0,0,0,0,&old_lo,&old_hi)==0);
    NEED(g3_ram_cmpxchg128(0,0,0,0,0,&old_lo,&old_hi)==0);
    HANDLE runs[4];
    for(unsigned i=0;i<4;i++){runs[i]=CreateThread(NULL,0,add_many,NULL,0,NULL);NEED(runs[i]!=NULL);}
    NEED(WaitForMultipleObjects(4,runs,TRUE,5000)==WAIT_OBJECT_0);
    for(unsigned i=0;i<4;i++){
        DWORD rc;NEED(GetExitCodeThread(runs[i],&rc)&&rc==0);CloseHandle(runs[i]);
    }
    NEED(g3_ram_cmpxchg128(high_pa,0,0,0,0,&old_lo,&old_hi)==1&&old_lo==40000&&old_hi==~UINT64_C(40000));
    NEED(g3_ram_xadd(high_pa+32,8,0,&old_lo)==1&&old_lo==40000);
    NEED(g3_ram_xadd(65536+32,8,0,&old_lo)==1&&old_lo==0);
    NEED(VirtualFree(base,0,MEM_RELEASE));
    puts("PASS native sparse 4GiB+ aperture: CASP+XADD x4, exact 40000 totals, lower/range/alignment checks");
    return 0;
}
