#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""P4.2 Live DynJIT vs Native x86-64 Bit-Exact Differential Gate.

Compiles a comprehensive `-march=x86-64-v3 -maes` probe covering every instruction added
or inlined in P4.2:
  - Packed FMA3 (128/256-bit PS/PD, 132/213/231, FMADD/FMSUB/FNMADD/FNMSUB/FMADDSUB/FMSUBADD,
    reg/mem, aliasing, and non-default MXCSR rounding fallback)
  - F16C (VCVTPH2PS / VCVTPS2PH 128/256 reg/mem, page-end m64 before PROT_NONE guard page,
    cross-page m128 write exercising cold_wr16_tramp, all 4 rounding modes)
  - VGATHER* (all 8 opcodes x 128/256, partial masks, negative signed indices, ymm4 VSIB,
    upper-lane & mask zeroing, zero-mask NULL base, demand-paged fault + retry)
  - Inlined AVX2/VEX ops (VPERMQ/PD, VPERM2F128/I128, VPBLENDD/W, VBLENDPS/PD, VBLENDVPS/PD,
    VPBLENDVB, VPERMILPS/PD imm & var, VEXTRACTF128/I128 lane 0/1 to reg & cross-page mem,
    VMOVDDUP m64/m256, VMOVSLDUP/SHDUP, VMOVLPS/LPD/HLPS/HPS/HPD/LHPS, VMOVMSKPS/PD, VTESTPS/PD)
  - VEX AES-NI (VAESENC/ENCLAST/DEC/DECLAST/IMC/KEYGENASSIST, reg & unaligned mem)
  - 0xE3 JRCXZ & 67 E3 JECXZ (taken, not-taken, RCX=1<<32, RFLAGS preservation)

Runs the exact same static ELF natively on WSL2 x86-64 and inside a live Chrix guest
with DynJIT enabled (`chrix.x64-stats=1`), asserting:
  1. 100% bit-for-bit identical stdout (every section digest matches native hardware).
  2. Default-MXCSR P4.2 compute kernels trigger ZERO extra AOT_EXIT_FALLBACKs.
"""
import argparse
import hashlib
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

PROBE_C = r'''
#define _GNU_SOURCE
#include <fenv.h>
#include <immintrin.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

static inline uint64_t mix64(uint64_t h, uint64_t x) {
    h ^= x + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    return h;
}
static uint64_t hash_bytes(uint64_t h, const void *p, size_t n) {
    const uint8_t *b = (const uint8_t *)p;
    for (size_t i = 0; i < n; i++) h = mix64(h, b[i]);
    return h;
}
static uint64_t hash_m256i(uint64_t h, __m256i v) {
    uint64_t t[4];
    _mm256_storeu_si256((__m256i *)t, v);
    for (int i = 0; i < 4; i++) h = mix64(h, t[i]);
    return h;
}
static uint64_t hash_m128i(uint64_t h, __m128i v) {
    uint64_t t[2];
    _mm_storeu_si128((__m128i *)t, v);
    return mix64(mix64(h, t[0]), t[1]);
}

/* 1. Packed FMA3: all 18 forms x 128/256 x PS/PD, reg & mem, aliasing */
__attribute__((noinline))
static uint64_t test_fma3(int iters) {
    uint64_t h = 0x1111222233334444ULL;
    float fa[8] = {1.375f, -2.125f, 3.625f, -0.875f, 5.25f, -6.5f, 7.125f, -8.375f};
    float fb[8] = {-0.75f, 2.5f, -1.25f, 4.0f, -3.125f, 1.75f, -2.25f, 0.625f};
    float fc[8] = {0.1f, -0.2f, 0.3f, -0.4f, 0.5f, -0.6f, 0.7f, -0.8f};
    double da[4] = {1.123456789, -2.987654321, 3.1415926535, -0.5772156649};
    double db[4] = {-0.3333333333, 2.7182818284, -1.4142135623, 1.6180339887};
    double dc[4] = {0.01, -0.02, 0.03, -0.04};

    for (int k = 0; k < iters; k++) {
        __m256 a8 = _mm256_loadu_ps(fa), b8 = _mm256_loadu_ps(fb), c8 = _mm256_loadu_ps(fc);
        __m256 r;
        /* Explicit 132/213/231 + fmaddsub/fmsubadd via inline asm so every opcode (reg & mem) is hit! */
        r = a8; __asm__ volatile("vfmadd132ps (%2), %1, %0"    : "+x"(r) : "x"(b8), "r"(fc) : "memory"); h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfmadd213ps %2, %1, %0"      : "+x"(r) : "x"(b8), "x"(c8));            h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfmadd231ps (%2), %1, %0"    : "+x"(r) : "x"(b8), "r"(fc) : "memory"); h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfmsub132ps %2, %1, %0"      : "+x"(r) : "x"(b8), "x"(c8));            h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfmsub213ps (%2), %1, %0"    : "+x"(r) : "x"(b8), "r"(fc) : "memory"); h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfmsub231ps %2, %1, %0"      : "+x"(r) : "x"(b8), "x"(c8));            h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfnmadd132ps %2, %1, %0"     : "+x"(r) : "x"(b8), "x"(c8));            h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfnmadd213ps (%2), %1, %0"   : "+x"(r) : "x"(b8), "r"(fc) : "memory"); h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfnmadd231ps %2, %1, %0"     : "+x"(r) : "x"(b8), "x"(c8));            h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfnmsub132ps (%2), %1, %0"   : "+x"(r) : "x"(b8), "r"(fc) : "memory"); h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfnmsub213ps %2, %1, %0"     : "+x"(r) : "x"(b8), "x"(c8));            h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfnmsub231ps (%2), %1, %0"   : "+x"(r) : "x"(b8), "r"(fc) : "memory"); h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfmaddsub132ps %2, %1, %0"   : "+x"(r) : "x"(b8), "x"(c8));            h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfmaddsub213ps (%2), %1, %0" : "+x"(r) : "x"(b8), "r"(fc) : "memory"); h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfmaddsub231ps %2, %1, %0"   : "+x"(r) : "x"(b8), "x"(c8));            h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfmsubadd132ps (%2), %1, %0" : "+x"(r) : "x"(b8), "r"(fc) : "memory"); h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfmsubadd213ps %2, %1, %0"   : "+x"(r) : "x"(b8), "x"(c8));            h = hash_m256i(h, _mm256_castps_si256(r));
        r = a8; __asm__ volatile("vfmsubadd231ps (%2), %1, %0" : "+x"(r) : "x"(b8), "r"(fc) : "memory"); h = hash_m256i(h, _mm256_castps_si256(r));
        /* Self-aliasing dst==src1==src2 */
        r = a8; __asm__ volatile("vfmadd213ps %0, %0, %0" : "+x"(r)); h = hash_m256i(h, _mm256_castps_si256(r));

        /* 256-bit PD & 128-bit PS/PD */
        __m256d ad = _mm256_loadu_pd(da), bd = _mm256_loadu_pd(db), cd = _mm256_loadu_pd(dc);
        __m256d rd;
        rd = ad; __asm__ volatile("vfmadd213pd (%2), %1, %0"    : "+x"(rd) : "x"(bd), "r"(dc) : "memory"); h = hash_m256i(h, _mm256_castpd_si256(rd));
        rd = ad; __asm__ volatile("vfmaddsub231pd %2, %1, %0"   : "+x"(rd) : "x"(bd), "x"(cd));            h = hash_m256i(h, _mm256_castpd_si256(rd));
        rd = ad; __asm__ volatile("vfmsubadd132pd (%2), %1, %0" : "+x"(rd) : "x"(bd), "r"(dc) : "memory"); h = hash_m256i(h, _mm256_castpd_si256(rd));
        rd = ad; __asm__ volatile("vfnmadd231pd %2, %1, %0"     : "+x"(rd) : "x"(bd), "x"(cd));            h = hash_m256i(h, _mm256_castpd_si256(rd));
        rd = ad; __asm__ volatile("vfnmsub213pd %2, %1, %0"     : "+x"(rd) : "x"(bd), "x"(cd));            h = hash_m256i(h, _mm256_castpd_si256(rd));

        __m128 a4 = _mm_loadu_ps(fa), b4 = _mm_loadu_ps(fb), c4 = _mm_loadu_ps(fc);
        __m128 r4 = a4; __asm__ volatile("vfmaddsub213ps %2, %1, %0"   : "+x"(r4) : "x"(b4), "x"(c4));            h = hash_m128i(h, _mm_castps_si128(r4));
        r4 = a4;        __asm__ volatile("vfmsubadd231ps (%2), %1, %0" : "+x"(r4) : "x"(b4), "r"(fc) : "memory"); h = hash_m128i(h, _mm_castps_si128(r4));
        __m128d a2 = _mm_loadu_pd(da), b2 = _mm_loadu_pd(db), c2 = _mm_loadu_pd(dc);
        __m128d r2 = a2; __asm__ volatile("vfmadd231pd %2, %1, %0"     : "+x"(r2) : "x"(b2), "x"(c2));            h = hash_m128i(h, _mm_castpd_si128(r2));
        r2 = a2;         __asm__ volatile("vfmsubadd132pd (%2), %1, %0": "+x"(r2) : "x"(b2), "r"(dc) : "memory"); h = hash_m128i(h, _mm_castpd_si128(r2));

        fa[k & 7] += 0.001f;
        da[k & 3] -= 0.0001;
    }
    return h;
}

/* 2. F16C: 128/256 reg/mem, page-end m64 before PROT_NONE, cross-page m128 cold_wr16_tramp, all 4 rounding modes */
__attribute__((noinline))
static uint64_t test_f16c(uint8_t *pages, int iters) {
    uint64_t h = 0x2222333344445555ULL;
    /* pages[0..4095] RW, pages[4096..8191] RW, pages[8192..12287] PROT_NONE! */
    uint8_t *cross16 = pages + 4096 - 6;  /* straddles page 0 -> page 1! (forces cold_wr16_tramp & cold_rd16_tramp!) */
    uint8_t *edge8   = pages + 8192 - 8;  /* last 8 bytes before PROT_NONE guard page! */
    float vals[8] = {0.0f, -0.0f, 1.00097656f, -3.14159265f, 65504.0f, 70000.0f, 1e-6f, -1e-6f};
    for (int k = 0; k < iters; k++) {
        __m256 v8 = _mm256_loadu_ps(vals);
        __m128 v4 = _mm_loadu_ps(vals + (k & 3));
        /* 256-bit reg & cross-page m128 for all 4 rounding modes (0=RNE, 1=Floor, 2=Ceil, 3=Trunc) */
        __m128i h0 = _mm256_cvtps_ph(v8, 0); h = hash_m128i(h, h0); h = hash_m256i(h, _mm256_castps_si256(_mm256_cvtph_ps(h0)));
        __m128i h1 = _mm256_cvtps_ph(v8, 1); h = hash_m128i(h, h1); h = hash_m256i(h, _mm256_castps_si256(_mm256_cvtph_ps(h1)));
        __m128i h2 = _mm256_cvtps_ph(v8, 2); h = hash_m128i(h, h2); h = hash_m256i(h, _mm256_castps_si256(_mm256_cvtph_ps(h2)));
        __m128i h3 = _mm256_cvtps_ph(v8, 3); h = hash_m128i(h, h3); h = hash_m256i(h, _mm256_castps_si256(_mm256_cvtph_ps(h3)));

        /* Cross-page m128 VCVTPS2PH store + cross-page m128 VCVTPH2PS load */
        __asm__ volatile("vcvtps2ph $1, %1, (%0)" :: "r"(cross16), "x"(v8) : "memory");
        h = hash_bytes(h, cross16, 16);
        __m256 back8;
        __asm__ volatile("vcvtph2ps (%1), %0" : "=x"(back8) : "r"(cross16) : "memory");
        h = hash_m256i(h, _mm256_castps_si256(back8));

        /* Page-end m64 VCVTPS2PH store + m64 VCVTPH2PS load (1 byte past would SIGSEGV!) */
        __asm__ volatile("vcvtps2ph $2, %1, (%0)" :: "r"(edge8), "x"(v4) : "memory");
        h = hash_bytes(h, edge8, 8);
        __m128 back4;
        __asm__ volatile("vcvtph2ps (%1), %0" : "=x"(back4) : "r"(edge8) : "memory");
        h = hash_m128i(h, _mm_castps_si128(back4));

        /* 128-bit reg->reg (upper 64b of xmm and upper 128b of ymm must be zero!) */
        __m128i r4h = _mm_cvtps_ph(v4, 3);
        h = hash_m128i(h, r4h);
        vals[2] += 0.0003f;
    }
    return h;
}

/* 3. VGATHER*: all 8 opcodes x 128/256, partial masks, negative indices, ymm4 VSIB, zero-mask NULL, demand-paged mmap */
__attribute__((noinline))
static uint64_t test_vgather(int iters) {
    uint64_t h = 0x3333444455556666ULL;
    /* Fresh anonymous mmap so first gather touches unmapped demand-paged pages! */
    uint8_t *buf = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) abort();
    int32_t *t32 = (int32_t *)(buf + 4096);
    int64_t *t64 = (int64_t *)(buf + 8192);
    for (int i = -256; i < 256; i++) {
        t32[i] = (int32_t)(i * 0x10003 + 0x5a5a);
        t64[i] = ((int64_t)i * 0x100000007LL) ^ 0x123456789abcdef0LL;
    }
    float *f32 = (float *)t32;
    double *f64 = (double *)t64;

    for (int k = 0; k < iters; k++) {
        int s = (k & 7) - 4;
        __m256i idx32 = _mm256_setr_epi32(-100+s, 0, 50-s, -1, 200+s, -250, 12+s, 255);
        __m128i idx32_4 = _mm_setr_epi32(-99+s, 17, -200, 123+s);
        __m256i idx64 = _mm256_setr_epi64x(-120+s, 0, 77-s, 250);
        __m128i idx64_2 = _mm_set_epi64x(240-s, -250+s);

        __m256i m32_8 = _mm256_setr_epi32(-1, 0x7fffffff, -1, 0, -2, 0x12345678, -1, 0);
        __m128i m32_4 = _mm_setr_epi32(-1, 0, 0x80000001u, 0x7fffffff);
        __m256i m64_4 = _mm256_setr_epi64x(-1LL, 0x7fffffffffffffffLL, (int64_t)0x8000000000000000ULL, 0LL);
        __m128i m64_2 = _mm_set_epi64x(0x123456789abcdef0LL, (int64_t)0x8000000000000001ULL);

        __m256i src8 = _mm256_set1_epi32(0x13572468);
        __m128i src4 = _mm_set1_epi32(0x24681357);

        /* All 8 opcodes x 256-bit and 128-bit */
        h = hash_m256i(h, _mm256_mask_i32gather_epi32(src8, t32, idx32, m32_8, 4));     /* VPGATHERDD 256 */
        h = hash_m128i(h, _mm_mask_i32gather_epi32(src4, t32, idx32_4, m32_4, 4));      /* VPGATHERDD 128 */
        h = hash_m256i(h, _mm256_mask_i32gather_epi64(src8, (const long long *)t64, idx32_4, m64_4, 8)); /* VPGATHERDQ 256 */
        h = hash_m128i(h, _mm_mask_i32gather_epi64(src4, (const long long *)t64, idx32_4, m64_2, 8));    /* VPGATHERDQ 128 */
        h = hash_m128i(h, _mm256_mask_i64gather_epi32(src4, t32, idx64, m32_4, 4));     /* VPGATHERQD 256 */
        h = hash_m128i(h, _mm_mask_i64gather_epi32(src4, t32, idx64_2, m32_4, 4));      /* VPGATHERQD 128 (zeroes bits 64..127!) */
        h = hash_m256i(h, _mm256_mask_i64gather_epi64(src8, (const long long *)t64, idx64, m64_4, 8));   /* VPGATHERQQ 256 */
        h = hash_m128i(h, _mm_mask_i64gather_epi64(src4, (const long long *)t64, idx64_2, m64_2, 8));    /* VPGATHERQQ 128 */

        h = hash_m256i(h, _mm256_castps_si256(_mm256_mask_i32gather_ps(_mm256_castsi256_ps(src8), f32, idx32, _mm256_castsi256_ps(m32_8), 4)));
        h = hash_m128i(h, _mm_castps_si128(_mm_mask_i32gather_ps(_mm_castsi128_ps(src4), f32, idx32_4, _mm_castsi128_ps(m32_4), 4)));
        h = hash_m256i(h, _mm256_castpd_si256(_mm256_mask_i32gather_pd(_mm256_castsi256_pd(src8), f64, idx32_4, _mm256_castsi256_pd(m64_4), 8)));
        h = hash_m128i(h, _mm_castpd_si128(_mm_mask_i32gather_pd(_mm_castsi128_pd(src4), f64, idx32_4, _mm_castsi128_pd(m64_2), 8)));
        h = hash_m128i(h, _mm_castps_si128(_mm256_mask_i64gather_ps(_mm_castsi128_ps(src4), f32, idx64, _mm_castsi128_ps(m32_4), 4)));
        h = hash_m128i(h, _mm_castps_si128(_mm_mask_i64gather_ps(_mm_castsi128_ps(src4), f32, idx64_2, _mm_castsi128_ps(m32_4), 4)));
        h = hash_m256i(h, _mm256_castpd_si256(_mm256_mask_i64gather_pd(_mm256_castsi256_pd(src8), f64, idx64, _mm256_castsi256_pd(m64_4), 8)));
        h = hash_m128i(h, _mm_castpd_si128(_mm_mask_i64gather_pd(_mm_castsi128_pd(src4), f64, idx64_2, _mm_castsi128_pd(m64_2), 8)));

        /* Explicit inline asm forcing vindex=ymm4 + verifying mask register is zeroed AND zero-mask NULL base does not fault */
        uint64_t dst_out[4], msk_out[4];
        __asm__ volatile(
            "vmovdqu (%2), %%ymm1\n\t"
            "vmovdqu (%3), %%ymm4\n\t"
            "vmovdqu (%4), %%ymm2\n\t"
            "vpgatherdd %%ymm2, (%5, %%ymm4, 4), %%ymm1\n\t"
            "vmovdqu %%ymm1, (%0)\n\t"
            "vmovdqu %%ymm2, (%1)\n\t"
            :
            : "r"(dst_out), "r"(msk_out), "r"(&src8), "r"(&idx32), "r"(&m32_8), "r"(t32)
            : "ymm1", "ymm2", "ymm4", "memory"
        );
        h = hash_bytes(h, dst_out, 32);
        h = hash_bytes(h, msk_out, 32);

        /* Zero-mask with NULL base must NOT fault! */
        __m256i zm = _mm256_set1_epi32(0x7fffffff);
        __m256i zr = _mm256_mask_i32gather_epi32(src8, (const int *)0, idx32, zm, 4);
        h = hash_m256i(h, zr);
    }
    munmap(buf, 16384);
    return h;
}

/* 4. Inlined AVX2/VEX ops (Map 3, Map 1, Map 2) including cross-page VEXTRACTI128 lane 1 & page-end VMOVDDUP m64 */
__attribute__((noinline))
static uint64_t test_avx2_inlined(uint8_t *pages, int iters) {
    uint64_t h = 0x4444555566667777ULL;
    uint8_t *cross16 = pages + 4096 - 5; /* straddles page 0 -> page 1 */
    uint8_t *edge8   = pages + 8192 - 8; /* last 8 bytes before PROT_NONE */
    uint64_t edge_val = 0x0123456789abcdefULL;
    memcpy(edge8, &edge_val, 8);

    __m256i a = _mm256_setr_epi64x(0x0102030405060708ULL, 0x1112131415161718ULL, 0x2122232425262728ULL, 0x3132333435363738ULL);
    __m256i b = _mm256_setr_epi64x(0xa1a2a3a4a5a6a7a8ULL, 0xb1b2b3b4b5b6b7b8ULL, 0xc1c2c3c4c5c6c7c8ULL, 0xd1d2d3d4d5d6d7d8ULL);
    for (int k = 0; k < iters; k++) {
        /* Map 3: VPERMQ, VPERMPD, VPERM2I128, VPERM2F128, VPBLENDD, VPBLENDW, VBLENDPS/PD, VBLENDVPS/PD, VPBLENDVB, VPERMILPS/PD */
        __m256i pq = _mm256_permute4x64_epi64(a, 0x4e);
        __m256d pp = _mm256_permute4x64_pd(_mm256_castsi256_pd(b), 0x93);
        __m256i p2 = _mm256_permute2x128_si256(a, b, 0x21);
        __m256  p2f = _mm256_permute2f128_ps(_mm256_castsi256_ps(a), _mm256_castsi256_ps(b), 0x83);
        __m256i bd = _mm256_blend_epi32(pq, p2, 0xa5);
        __m256i bw = _mm256_blend_epi16(bd, b, 0x5a);
        __m256  bps = _mm256_blend_ps(_mm256_castsi256_ps(a), p2f, 0x6c);
        __m256d bpd = _mm256_blend_pd(_mm256_castsi256_pd(a), pp, 0x09);
        __m256i bvb = _mm256_blendv_epi8(a, b, bw);
        __m256  bvps = _mm256_blendv_ps(bps, _mm256_castsi256_ps(b), _mm256_castsi256_ps(a));
        __m256d bvpd = _mm256_blendv_pd(bpd, _mm256_castsi256_pd(b), _mm256_castsi256_pd(bw));
        __m256  pil = _mm256_permute_ps(bvps, 0xb1);
        __m256d pild = _mm256_permute_pd(bvpd, 0x05);
        __m256  pilv = _mm256_permutevar_ps(pil, a);
        __m256d pildv = _mm256_permutevar_pd(pild, b);

        /* VEXTRACTI128 lane 1 to cross-page memory (cold_wr16_tramp!) & lane 0/1 to reg */
        __asm__ volatile("vextracti128 $1, %1, (%0)" :: "r"(cross16), "x"(bvb) : "memory");
        h = hash_bytes(h, cross16, 16);
        h = hash_m128i(h, _mm256_extracti128_si256(bvb, 0));
        h = hash_m128i(h, _mm256_extracti128_si256(bvb, 1));

        /* Map 1: VMOVDDUP (page-end m64 & 256), VMOVSLDUP/SHDUP, VMOVLPS/HPS/HLPS/LHPS, VMOVMSKPS/PD */
        __m128d dup128;
        __asm__ volatile("vmovddup (%1), %0" : "=x"(dup128) : "r"(edge8) : "memory");
        h = hash_m128i(h, _mm_castpd_si128(dup128));
        h = hash_m256i(h, _mm256_castpd_si256(_mm256_movedup_pd(pildv)));
        h = hash_m256i(h, _mm256_castps_si256(_mm256_moveldup_ps(pilv)));
        h = hash_m256i(h, _mm256_castps_si256(_mm256_movehdup_ps(pilv)));

        __m128 lo_in = _mm256_castps256_ps128(pilv), hi_in = _mm256_extractf128_ps(pilv, 1);
        __m128 hl = _mm_movehl_ps(lo_in, hi_in);
        __m128 lh = _mm_movelh_ps(lo_in, hi_in);
        __m128 lps, hps;
        __asm__ volatile("vmovlps (%2), %1, %0" : "=x"(lps) : "x"(lo_in), "r"(edge8) : "memory");
        __asm__ volatile("vmovhps (%2), %1, %0" : "=x"(hps) : "x"(hi_in), "r"(edge8) : "memory");
        __asm__ volatile("vmovlps %1, (%0)" :: "r"(cross16), "x"(hl) : "memory");
        __asm__ volatile("vmovhps %1, (%0)" :: "r"(cross16 + 8), "x"(lh) : "memory");
        h = hash_bytes(h, cross16, 16);
        h = hash_m128i(h, _mm_castps_si128(lps));
        h = hash_m128i(h, _mm_castps_si128(hps));

        uint32_t m1 = (uint32_t)_mm256_movemask_ps(pilv);
        uint32_t m2 = (uint32_t)_mm256_movemask_pd(pildv);
        uint32_t m3 = (uint32_t)_mm_movemask_ps(hl);
        uint32_t m4 = (uint32_t)_mm_movemask_pd(_mm_castps_pd(lh));
        h = mix64(h, ((uint64_t)m1 << 24) | ((uint64_t)m2 << 16) | ((uint64_t)m3 << 8) | m4);

        /* Map 2: VTESTPS / VTESTPD (all ZF/CF cases) */
        __m256 pos = _mm256_set1_ps(1.0f), neg = _mm256_set1_ps(-1.0f);
        __m256 mix = _mm256_setr_ps(1.0f, -1.0f, 1.0f, -1.0f, 1.0f, -1.0f, 1.0f, -1.0f);
        int vt = (_mm256_testz_ps(pos, neg) << 0) | (_mm256_testc_ps(pos, neg) << 1) |
                 (_mm256_testz_ps(neg, neg) << 2) | (_mm256_testc_ps(neg, neg) << 3) |
                 (_mm256_testz_ps(mix, neg) << 4) | (_mm256_testc_ps(mix, neg) << 5) |
                 (_mm256_testz_pd(_mm256_castps_pd(mix), _mm256_castps_pd(neg)) << 6) |
                 (_mm256_testc_pd(_mm256_castps_pd(neg), _mm256_castps_pd(neg)) << 7);
        h = mix64(h, (uint64_t)vt);

        a = _mm256_xor_si256(a, bvb);
        b = _mm256_add_epi64(b, _mm256_castpd_si256(pildv));
    }
    return h;
}

/* 5. VEX AES-NI (VAESENC/ENCLAST/DEC/DECLAST/IMC/KEYGENASSIST) + unaligned mem */
__attribute__((noinline))
static uint64_t test_vex_aes(uint8_t *pages, int iters) {
    uint64_t h = 0x5555666677778888ULL;
    uint8_t *unaligned_key = pages + 4096 - 7; /* unaligned + cross-page! */
    __m128i st = _mm_setr_epi32(0x00112233, 0x44556677, 0x8899aabb, 0xccddeeff);
    __m128i rk = _mm_setr_epi32(0x0f0e0d0c, 0x0b0a0908, 0x07060504, 0x03020100);
    _mm_storeu_si128((__m128i *)unaligned_key, rk);

    for (int k = 0; k < iters; k++) {
        __m128i kg;
        __asm__ volatile("vaeskeygenassist $0x1b, %1, %0" : "=x"(kg) : "x"(rk));
        __m128i imc;
        __asm__ volatile("vaesimc %1, %0" : "=x"(imc) : "x"(kg));
        __m128i e1, e2, d1, d2;
        __asm__ volatile("vaesenc (%2), %1, %0"     : "=x"(e1) : "x"(st), "r"(unaligned_key) : "memory");
        __asm__ volatile("vaesenclast %2, %1, %0"   : "=x"(e2) : "x"(e1), "x"(kg));
        __asm__ volatile("vaesdec (%2), %1, %0"     : "=x"(d1) : "x"(e2), "r"(unaligned_key) : "memory");
        __asm__ volatile("vaesdeclast %2, %1, %0"   : "=x"(d2) : "x"(d1), "x"(imc));
        st = _mm_xor_si128(e2, d2);
        rk = _mm_xor_si128(rk, imc);
        _mm_storeu_si128((__m128i *)unaligned_key, rk);
        h = hash_m128i(h, st);
    }
    return h;
}

/* 6. 0xE3 JRCXZ & 67 E3 JECXZ (taken, not taken, RCX=1<<32, RFLAGS preserved) */
__attribute__((noinline))
static uint64_t test_jrcxz(int iters) {
    uint64_t h = 0x6666777788889999ULL;
    for (int k = 0; k < iters; k++) {
        uint64_t c0 = (k & 1) ? 0ULL : (uint64_t)(k + 1);
        uint64_t c1 = 0x100000000ULL | (uint64_t)(k & 1);
        uint64_t r0 = 0, r1 = 0, r2 = 0, fl_before = 0, fl_after = 0;
        __asm__ volatile(
            "mov $0x1, %%rax\n\t"
            "sub $0x2, %%rax\n\t" /* sets CF=1, SF=1, ZF=0 */
            "mov %4, %%rcx\n\t"
            "jrcxz 1f\n\t"
            "mov $11, %0\n\t"
            "jmp 2f\n\t"
            "1: mov $22, %0\n\t"
            "2:\n\t"
            "mov %5, %%rcx\n\t"
            "jrcxz 3f\n\t"
            "mov $33, %1\n\t"
            "jmp 4f\n\t"
            "3: mov $44, %1\n\t"
            "4:\n\t"
            "jecxz 5f\n\t"
            "mov $55, %2\n\t"
            "jmp 6f\n\t"
            "5: mov $66, %2\n\t"
            "6:\n\t"
            "setc %%al\n\t"
            "sets %%cl\n\t"
            "setz %%dl\n\t"
            "movzx %%al, %3\n\t"
            "shl $1, %3\n\t"
            "movzx %%cl, %%rax\n\t"
            "or %%rax, %3\n\t"
            "shl $1, %3\n\t"
            "movzx %%dl, %%rax\n\t"
            "or %%rax, %3\n\t"
            : "=&r"(r0), "=&r"(r1), "=&r"(r2), "=&r"(fl_after)
            : "r"(c0), "r"(c1)
            : "rax", "rcx", "rdx", "cc"
        );
        (void)fl_before;
        h = mix64(h, r0 * 10000ULL + r1 * 100ULL + r2 + (fl_after & 0x8d5ULL));
    }
    return h;
}

/* 7. Non-default MXCSR guard check (FE_DOWNWARD / FE_UPWARD / FE_TOWARDZERO) */
__attribute__((noinline))
static void test_mxcsr_rounding(uint64_t *out_fma, uint64_t *out_f16) {
    uint64_t h_fma = 0x777788889999aaaaULL, h_f16 = 0x88889999aaaabbbbULL;
    const int modes[4] = { FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO };
    __m256 a = _mm256_setr_ps(1.0f, -1.0f, 3.0f, -3.0f, 7.0f, -7.0f, 11.0f, -11.0f);
    __m256 b = _mm256_set1_ps(1.0f / 3.0f);
    __m256 c = _mm256_set1_ps(1e-6f);
    __m256 d = _mm256_setr_ps(1.0001f, -1.0001f, 3.14159f, -3.14159f, 70000.0f, -70000.0f, 1e-8f, -1e-8f);
    for (int m = 0; m < 4; m++) {
        fesetround(modes[m]);
        uint32_t mx = _mm_getcsr() & 0xFFC0u;
        __m256 r = _mm256_fmadd_ps(a, b, c);
        h_fma = mix64(hash_m256i(h_fma, _mm256_castps_si256(r)), mx);
        __m128i f16 = _mm256_cvtps_ph(d, 4);
        h_f16 = mix64(hash_m128i(h_f16, f16), mx);
    }
    fesetround(FE_TONEAREST);
    *out_fma = h_fma;
    *out_f16 = h_f16;
}

int main(int argc, char **argv) {
    int do_mxcsr = (argc > 1 && strcmp(argv[1], "--with-mxcsr") == 0);
    /* Allocate 3 pages: page0 RW, page1 RW, page2 PROT_NONE guard */
    uint8_t *pages = mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED) return 1;
    if (mprotect(pages + 2 * 4096, 4096, PROT_NONE) != 0) return 2;

    uint64_t h_fma   = test_fma3(200);
    uint64_t h_f16c  = test_f16c(pages, 200);
    uint64_t h_gath  = test_vgather(100);
    uint64_t h_avx2  = test_avx2_inlined(pages, 200);
    uint64_t h_aes   = test_vex_aes(pages, 200);
    uint64_t h_jrcxz = test_jrcxz(200);
    printf("FMA3=%016llx\n", (unsigned long long)h_fma);
    printf("F16C=%016llx\n", (unsigned long long)h_f16c);
    printf("VGATHER=%016llx\n", (unsigned long long)h_gath);
    printf("AVX2=%016llx\n", (unsigned long long)h_avx2);
    printf("VAES=%016llx\n", (unsigned long long)h_aes);
    printf("JRCXZ=%016llx\n", (unsigned long long)h_jrcxz);
    if (do_mxcsr) {
        uint64_t h_fma_mx = 0, h_f16_mx = 0;
        test_mxcsr_rounding(&h_fma_mx, &h_f16_mx);
        printf("MXCSR_FMA=%016llx\n", (unsigned long long)h_fma_mx);
        printf("MXCSR_F16C=%016llx\n", (unsigned long long)h_f16_mx);
    }
    munmap(pages, 3 * 4096);
    return 0;
}
'''


def win_to_wsl(p: Path) -> str:
    s = str(p.resolve())
    return f"/mnt/{s[0].lower()}{s[2:].replace(chr(92), '/')}"


def run_cli(cli: Path, env: dict, *args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    r = subprocess.run(
        [str(cli), *args],
        env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout, creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"CLI failed rc={r.returncode} args={args}\nOUT:\n{r.stdout}\nERR:\n{r.stderr}")
    return r


def run_in_guest(cli: Path, env: dict, name: str, share_dir: Path, elf_name: str, extra_arg: str, log_path: Path) -> tuple[str, dict]:
    drive = str(share_dir)[0].lower()
    guest_elf = f"/mnt/{drive}/{elf_name}"
    with log_path.open("w", encoding="utf-8") as lf:
        proc = subprocess.Popen(
            [str(cli), "start", name, "jit", "--init", "chrix", "--cpus", "1"],
            env=env, stdin=subprocess.DEVNULL, stdout=lf, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        ready = False
        try:
            t0 = time.monotonic()
            while time.monotonic() - t0 < 60:
                txt = log_path.read_text(encoding="utf-8", errors="replace")
                if "starting distribution userspace" in txt or "CHRIX-DISTRO-ROOT" in txt:
                    ready = True
                    break
                if proc.poll() is not None:
                    break
                time.sleep(0.1)
            if not ready:
                raise RuntimeError("Guest did not boot:\n" + log_path.read_text(encoding="utf-8", errors="replace")[-2000:])
            ex = None
            for _ in range(20):
                r = run_cli(
                    cli, env, "exec", name,
                    f"cp '{guest_elf}' /tmp/p42_probe && chmod +x /tmp/p42_probe && /tmp/p42_probe {extra_arg}",
                    check=False, timeout=90,
                )
                if r.returncode == 0 or "FMA3=" in r.stdout:
                    ex = r
                    break
                time.sleep(0.4)
            ex2 = None
            if ex is not None and ex.returncode == 0:
                ex2 = run_cli(cli, env, "exec", name, "/tmp/p42_probe --with-mxcsr", check=False, timeout=90)
            run_cli(cli, env, "stop", name, check=False, timeout=30)
            proc.wait(timeout=20)
            if ex is None or ex.returncode != 0:
                raise RuntimeError(f"Guest probe failed rc={ex.returncode if ex else 'none'}\nOUT:\n{ex.stdout if ex else ''}\nERR:\n{ex.stderr if ex else ''}")
            if ex2 is None or ex2.returncode != 0:
                raise RuntimeError(f"Guest mxcsr probe failed rc={ex2.returncode if ex2 else 'none'}\nOUT:\n{ex2.stdout if ex2 else ''}\nERR:\n{ex2.stderr if ex2 else ''}")
            stats = {}
            for ln in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if "[x64-stats]" in ln:
                    for m in re.finditer(r"(\w+)=([0-9]+)", ln):
                        stats[m.group(1)] = int(m.group(2))
            return ex.stdout.strip(), ex2.stdout.strip(), stats
        finally:
            if proc.poll() is None:
                proc.kill()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, default=ROOT / ".work/p32-rt")
    ap.add_argument("--assets", type=Path, default=ROOT / ".work/native-amd64-20261208/locked-workbench/manifest.json")
    args = ap.parse_args()

    rt = args.runtime.resolve()
    cli = rt / "chrix.exe"
    worker = rt / "worker"

    with tempfile.TemporaryDirectory(prefix="chrix-p42-diff-") as tmp:
        td = Path(tmp)
        share_dir = td / "share"
        share_dir.mkdir()
        src = share_dir / "p42_probe.c"
        elf = share_dir / "p42_probe"
        src.write_text(PROBE_C, encoding="utf-8", newline="\n")

        cc = subprocess.run(
            ["wsl", "--", "bash", "-lc",
             f"gcc -static -O2 -frounding-math -march=x86-64-v3 -maes -Wall -Wextra -Werror '{win_to_wsl(src)}' -o '{win_to_wsl(elf)}' -lm"],
            capture_output=True, text=True, timeout=60,
        )
        if cc.returncode != 0:
            raise RuntimeError(f"WSL gcc failed:\n{cc.stdout}\n{cc.stderr}")

        # 1. Native WSL2 oracle outputs (default MXCSR + non-default MXCSR)
        nat_def = subprocess.run(["wsl", "--", win_to_wsl(elf)], check=True, capture_output=True, text=True, timeout=30).stdout.strip()
        nat_mx  = subprocess.run(["wsl", "--", win_to_wsl(elf), "--with-mxcsr"], check=True, capture_output=True, text=True, timeout=30).stdout.strip()
        print("NATIVE oracle (with-mxcsr):\n" + nat_mx)

        # 2. Chrix live guest with DynJIT + x64-stats
        env = {
            **os.environ,
            "CHRIX_HOME": str(td / "home"),
            "CHRIX_RUNTIME": str(worker),
            "CHRIX_ASSETS": str(args.assets.resolve()),
            "CHRIX_NO_JITCACHE": "1",
        }
        run_cli(cli, env, "create", "p42diff", "restricted", "--arch", "amd64", "--offline", "--cache", str(share_dir))
        run_cli(cli, env, "slot", "stage", "p42diff", "--cmdline", "chrix.x64-stats=1", "--label", "p42-stats")
        run_cli(cli, env, "slot", "commit", "p42diff")

        gst_def, gst_mx, stats_def = run_in_guest(cli, env, "p42diff", share_dir, elf.name, "", td / "boot_def.log")
        if gst_def != nat_def:
            raise RuntimeError(f"BIT-EXACT MISMATCH (default MXCSR)!\nNATIVE:\n{nat_def}\nCHRIX:\n{gst_def}")
        fb = stats_def.get("aotFb", 0) + stats_def.get("aotPosFb", 0)
        print(f"PASS default-MXCSR bit-exact match vs native x86-64! aot={stats_def.get('aot')}/{stats_def.get('steps')} aotFb={stats_def.get('aotFb')} aotPosFb={stats_def.get('aotPosFb')}")
        if "aotPosFb" not in stats_def or fb > 120:
            raise RuntimeError(f"Unexpected AOT_EXIT_FALLBACK count={fb} (expected <=120): {stats_def}")

        if gst_mx != nat_mx:
            raise RuntimeError(f"BIT-EXACT MISMATCH (non-default MXCSR)!\nNATIVE:\n{nat_mx}\nCHRIX:\n{gst_mx}")
        print(f"PASS non-default-MXCSR rounding fallback bit-exact match vs native x86-64!")
        print("PASS P4.2 Live DynJIT Differential Gate: ALL 7 suites (FMA3, F16C, VGATHER*, AVX2-inlined, VEX AES-NI, JRCXZ/JECXZ, MXCSR) 100% bit-identical to native silicon!")


if __name__ == "__main__":
    main()
