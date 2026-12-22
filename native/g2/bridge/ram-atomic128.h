/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Included after the G3 shim's checked physical RAM helpers. The native Linux
 * kernel uses these same bytes: two unrelated 64-bit CAS operations (or a
 * managed lock by itself) cannot implement a 128-bit atomic access here. */
_Static_assert(sizeof(uintptr_t)==8,"physical RAM shim must run in a 64-bit process");
__declspec(dllexport) int g3_ram_cmpxchg128(uint64_t paddr,uint64_t expected_lo,uint64_t expected_hi,
                                         uint64_t desired_lo,uint64_t desired_hi,uint64_t *old_lo,uint64_t *old_hi){
    uintptr_t p=0;
    int checked=ram_ptr_checked(paddr,8U,&p);
    if(checked!=1)return checked;
    if(!old_lo||!old_hi||ram_hi-p<16U)return 0;
    if((paddr&15U)||(p&15U))return 2;
    if(!IsProcessorFeaturePresent(PF_COMPARE_EXCHANGE128))return 0;
    __declspec(align(16)) long long expected[2]={(long long)expected_lo,(long long)expected_hi};
    (void)_InterlockedCompareExchange128((volatile long long*)p,(long long)desired_hi,(long long)desired_lo,expected);
    *old_lo=(uint64_t)expected[0];*old_hi=(uint64_t)expected[1];
    return 1;
}
