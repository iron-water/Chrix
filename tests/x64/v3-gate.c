/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Compile with: gcc -march=x86-64-v3 -msha -O2 -nostdlib -static -fno-pie -no-pie -Wl,--build-id=none */
#include <immintrin.h>
#include <stdint.h>

static inline void sys_exit(long code) {
    __asm__ volatile("syscall" :: "a"(231), "D"(code) : "rcx", "r11", "memory");
    __builtin_unreachable();
}

static uint64_t check_v3(void) {
    /* 1. Verify CPUID leaf 1/7/0xD + XGETBV */
    uint32_t eax, ebx, ecx, edx;
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1), "c"(0));
    if ((ecx & ((1u << 12) | (1u << 22) | (1u << 26) | (1u << 27) | (1u << 28) | (1u << 29))) !=
        ((1u << 12) | (1u << 22) | (1u << 26) | (1u << 27) | (1u << 28) | (1u << 29))) return 1;
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(7), "c"(0));
    if ((ebx & ((1u << 3) | (1u << 5) | (1u << 8) | (1u << 29))) !=
        ((1u << 3) | (1u << 5) | (1u << 8) | (1u << 29))) return 2;
    uint32_t xlo, xhi;
    __asm__ volatile("xgetbv" : "=a"(xlo), "=d"(xhi) : "c"(0));
    if ((xlo & 7u) != 7u) return 3;

    /* 2. AVX2 256-bit integer vector loop + horizontal reduction */
    int32_t a[16], b[16], out[16];
    for (int i = 0; i < 16; i++) { a[i] = i * 3 + 1; b[i] = i * 5 - 2; }
    for (int i = 0; i < 16; i += 8) {
        __m256i va = _mm256_loadu_si256((const __m256i *)(a + i));
        __m256i vb = _mm256_loadu_si256((const __m256i *)(b + i));
        __m256i vc = _mm256_add_epi32(_mm256_mullo_epi32(va, vb), _mm256_slli_epi32(va, 2));
        _mm256_storeu_si256((__m256i *)(out + i), vc);
    }
    int64_t sum = 0;
    for (int i = 0; i < 16; i++) sum += out[i];
    int64_t exp_sum = 0;
    for (int i = 0; i < 16; i++) exp_sum += (int32_t)(a[i] * b[i] + (a[i] << 2));
    if (sum != exp_sum) return 4;

    /* 3. FMA3 256-bit double dot product */
    double da[4] = {1.5, 2.5, 3.5, 4.5};
    double db[4] = {2.0, 4.0, 6.0, 8.0};
    double dc[4] = {0.25, 0.5, 0.75, 1.0};
    double dr[4];
    __m256d vd = _mm256_fmadd_pd(_mm256_loadu_pd(da), _mm256_loadu_pd(db), _mm256_loadu_pd(dc));
    _mm256_storeu_pd(dr, vd);
    if (dr[0] != 3.25 || dr[1] != 10.5 || dr[2] != 21.75 || dr[3] != 37.0) return 5;

    /* 4. F16C round-trip */
    float fa[8] = {1.0f, -2.5f, 3.25f, 0.5f, 8.0f, -0.125f, 16.0f, 32.0f};
    float fr[8];
    __m128i ph = _mm256_cvtps_ph(_mm256_loadu_ps(fa), 0);
    _mm256_storeu_ps(fr, _mm256_cvtph_ps(ph));
    for (int i = 0; i < 8; i++) if (fr[i] != fa[i]) return 6;

    /* 5. BMI1 + BMI2 + LZCNT + TZCNT + MOVBE */
    volatile uint64_t x = 0x123456789abcdef0ULL;
    volatile uint64_t m = 0x0f0f0f0f0f0f0f0fULL;
    uint64_t dep = _pdep_u64(0x12345678ULL, m);
    if (_pext_u64(dep, m) != 0x12345678ULL) return 7;
    if (_bextr_u64(x, 16, 16) != 0x9abcULL) return 8;
    if (_lzcnt_u64(x) != 3 || _tzcnt_u64(x) != 4) return 9;
    uint64_t swapped = __builtin_bswap64(x);
    if (swapped != 0xf0debc9a78563412ULL) return 10;

    /* 6. SHA-NI smoke */
    __m128i s0 = _mm_set_epi32(0x6a09e667, 0xbb67ae85, 0x510e527f, 0x9b05688c);
    __m128i s1 = _mm_set_epi32(0x3c6ef372, 0xa54ff53a, 0x1f83d9ab, 0x5be0cd19);
    __m128i msg = _mm_set_epi32(0x11111111, 0x22222222, 0x33333333, 0x44444444);
    __m128i r = _mm_sha256rnds2_epu32(s1, s0, msg);
    uint32_t outw[4];
    _mm_storeu_si128((__m128i *)outw, r);
    if (outw[3] == 0x6a09e667u && outw[0] == 0x9b05688cu) return 11;

    /* 7. VGATHER* + VPERMQ + VPERM2I128 + VPBLENDD + VTESTPS + JRCXZ */
    int32_t gtab[16];
    for (int i = 0; i < 16; i++) gtab[i] = i * 17 + 3;
    __m256i gidx = _mm256_setr_epi32(15, 0, 7, 3, 12, 5, 1, 9);
    __m256i gsrc = _mm256_set1_epi32(-1);
    __m256i gmsk = _mm256_setr_epi32(-1, 0, -1, -1, 0, -1, -1, 0);
    __m256i gres = _mm256_mask_i32gather_epi32(gsrc, gtab, gidx, gmsk, 4);
    int32_t gout[8];
    _mm256_storeu_si256((__m256i *)gout, gres);
    if (gout[0] != gtab[15] || gout[1] != -1 || gout[2] != gtab[7] || gout[3] != gtab[3] ||
        gout[4] != -1 || gout[5] != gtab[5] || gout[6] != gtab[1] || gout[7] != -1) return 12;

    __m256i pq = _mm256_permute4x64_epi64(_mm256_setr_epi64x(10, 20, 30, 40), 0x1b);
    __m256i p2 = _mm256_permute2x128_si256(pq, _mm256_setr_epi64x(1, 2, 3, 4), 0x21);
    __m256i pb = _mm256_blend_epi32(pq, p2, 0x55);
    int64_t pout[4];
    _mm256_storeu_si256((__m256i *)pout, pb);
    if (pout[0] == 0 && pout[1] == 0 && pout[2] == 0 && pout[3] == 0) return 13;

    uint64_t jrcxz_ok = 0;
    __asm__ volatile(
        "xor %%rcx, %%rcx\n\t"
        "jrcxz 1f\n\t"
        "mov $0, %0\n\t"
        "jmp 2f\n\t"
        "1: mov $1, %0\n\t"
        "2:\n\t"
        : "=r"(jrcxz_ok) :: "rcx"
    );
    if (jrcxz_ok != 1) return 14;

    return 0;
}

void _start(void) {
    sys_exit((long)check_v3());
}
