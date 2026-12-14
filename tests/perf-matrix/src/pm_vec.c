/* SPDX-License-Identifier: GPL-2.0-or-later
 * P4.1 Vector / FP / FMA3 / F16C / x87 micro & kernel benchmark suite.
 * Compile with: gcc -O3 -march=x86-64-v3 -mfma -mf16c -mavx2 pm_vec.c -o pm_vec -lm
 *
 * Output contract (machine-parsed by tests/perf-matrix/run.py):
 *   PM_RESULT bench=<name> ms=<double> rate=<double> unit=<unit> digest=<16hex>
 */
#define _GNU_SOURCE
#include <immintrin.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static uint64_t fnv1a_bytes(const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

/* 1. Packed 256-bit FMA3 PS (vfmadd231ps) - directly probes AOT_EXIT_FALLBACK gap */
__attribute__((noinline))
static uint64_t bench_fma3_ps(double *out_ms, double *out_rate) {
    const int N = 4096; /* floats = 512 x __m256 */
    const int REPS = 256;
    float *a = (float *)aligned_alloc(32, N * sizeof(float));
    float *b = (float *)aligned_alloc(32, N * sizeof(float));
    float *c = (float *)aligned_alloc(32, N * sizeof(float));
    for (int i = 0; i < N; i++) {
        a[i] = 1.0f + (float)(i & 63) * 0.0078125f;
        b[i] = 0.5f + (float)((i * 7) & 63) * 0.00390625f;
        c[i] = 0.25f + (float)((i * 13) & 31) * 0.001953125f;
    }
    __m256 s0 = _mm256_set1_ps(0.125f), s1 = _mm256_set1_ps(0.25f);
    __m256 s2 = _mm256_set1_ps(0.375f), s3 = _mm256_set1_ps(0.5f);
    __m256 k0 = _mm256_set1_ps(0.9999f);

    double t0 = now_ms();
    for (int r = 0; r < REPS; r++) {
        for (int i = 0; i < N; i += 32) {
            __m256 a0 = _mm256_load_ps(a + i + 0),  b0 = _mm256_load_ps(b + i + 0);
            __m256 a1 = _mm256_load_ps(a + i + 8),  b1 = _mm256_load_ps(b + i + 8);
            __m256 a2 = _mm256_load_ps(a + i + 16), b2 = _mm256_load_ps(b + i + 16);
            __m256 a3 = _mm256_load_ps(a + i + 24), b3 = _mm256_load_ps(b + i + 24);
            s0 = _mm256_fmadd_ps(a0, b0, _mm256_mul_ps(s0, k0));
            s1 = _mm256_fmadd_ps(a1, b1, _mm256_mul_ps(s1, k0));
            s2 = _mm256_fmadd_ps(a2, b2, _mm256_mul_ps(s2, k0));
            s3 = _mm256_fmadd_ps(a3, b3, _mm256_mul_ps(s3, k0));
            s0 = _mm256_fmsub_ps(s0, k0, _mm256_load_ps(c + i + 0));
            s1 = _mm256_fmsub_ps(s1, k0, _mm256_load_ps(c + i + 8));
            s2 = _mm256_fmsub_ps(s2, k0, _mm256_load_ps(c + i + 16));
            s3 = _mm256_fmsub_ps(s3, k0, _mm256_load_ps(c + i + 24));
        }
    }
    double dt = now_ms() - t0;

    float out[32] __attribute__((aligned(32)));
    _mm256_store_ps(out + 0, s0);
    _mm256_store_ps(out + 8, s1);
    _mm256_store_ps(out + 16, s2);
    _mm256_store_ps(out + 24, s3);
    uint64_t dig = fnv1a_bytes(out, sizeof(out));
    free(a); free(b); free(c);
    /* 8 FMA/FMSUB (2 FLOPs x 8 lanes = 16) + 4 mul (8 FLOPs) = 160 FLOPs per 32 floats */
    double flops = (double)REPS * (double)(N / 32) * 160.0;
    *out_ms = dt;
    *out_rate = (flops / 1e9) / (dt / 1e3);
    return dig;
}

/* 2. Packed 128-bit & 256-bit FMA3 PD + FMADDSUB PD */
__attribute__((noinline))
static uint64_t bench_fma3_pd(double *out_ms, double *out_rate) {
    const int N = 2048;
    const int REPS = 256;
    double *a = (double *)aligned_alloc(32, N * sizeof(double));
    double *b = (double *)aligned_alloc(32, N * sizeof(double));
    for (int i = 0; i < N; i++) {
        a[i] = 1.0 + (double)(i & 63) * 0.0078125;
        b[i] = 0.5 + (double)((i * 5) & 63) * 0.00390625;
    }
    __m256d y0 = _mm256_set1_pd(0.25), y1 = _mm256_set1_pd(0.5);
    __m128d x0 = _mm_set1_pd(0.125),   x1 = _mm_set1_pd(0.375);
    __m256d ky = _mm256_set1_pd(0.9999);
    __m128d kx = _mm_set1_pd(0.9999);

    double t0 = now_ms();
    for (int r = 0; r < REPS; r++) {
        for (int i = 0; i < N; i += 8) {
            __m256d a0 = _mm256_load_pd(a + i + 0), b0 = _mm256_load_pd(b + i + 0);
            __m256d a1 = _mm256_load_pd(a + i + 4), b1 = _mm256_load_pd(b + i + 4);
            y0 = _mm256_fmadd_pd(a0, b0, _mm256_mul_pd(y0, ky));
            y1 = _mm256_fmaddsub_pd(a1, b1, _mm256_mul_pd(y1, ky));
            __m128d al = _mm_load_pd(a + i + 0), bl = _mm_load_pd(b + i + 2);
            __m128d ah = _mm_load_pd(a + i + 4), bh = _mm_load_pd(b + i + 6);
            x0 = _mm_fmadd_pd(al, bl, _mm_mul_pd(x0, kx));
            x1 = _mm_fmsubadd_pd(ah, bh, _mm_mul_pd(x1, kx));
        }
    }
    double dt = now_ms() - t0;

    double out[12] __attribute__((aligned(32)));
    _mm256_store_pd(out + 0, y0);
    _mm256_store_pd(out + 4, y1);
    _mm_store_pd(out + 8, x0);
    _mm_store_pd(out + 10, x1);
    uint64_t dig = fnv1a_bytes(out, sizeof(out));
    free(a); free(b);
    /* 2x 256d FMA (16) + 2x 256d mul (8) + 2x 128d FMA (8) + 2x 128d mul (4) = 36 FLOPs per 8 doubles */
    double flops = (double)REPS * (double)(N / 8) * 36.0;
    *out_ms = dt;
    *out_rate = (flops / 1e9) / (dt / 1e3);
    return dig;
}

/* 3. AVX2 permute/blend/movmsk/vtest kernel (probes dyn_vex_helper C-call path in audit 3.2) */
__attribute__((noinline))
static uint64_t bench_avx2_perm_blend(double *out_ms, double *out_rate) {
    const int N = 4096; /* uint32_t */
    const int REPS = 1024;
    uint32_t *src = (uint32_t *)aligned_alloc(32, N * sizeof(uint32_t));
    for (int i = 0; i < N; i++) src[i] = 0x9e3779b9u * (uint32_t)(i + 1) ^ (uint32_t)(i << 17);

    __m256i acc = _mm256_set1_epi32(0x13579bdf);
    __m256  facc = _mm256_set1_ps(1.0f);
    uint64_t mask_sum = 0;

    double t0 = now_ms();
    for (int r = 0; r < REPS; r++) {
        for (int i = 0; i < N; i += 16) {
            __m256i v0 = _mm256_load_si256((const __m256i *)(src + i));
            __m256i v1 = _mm256_load_si256((const __m256i *)(src + i + 8));
            /* vpermq (0F 3A 00), vperm2i128 (0F 3A 46), vpblendd (0F 3A 02) */
            __m256i q0 = _mm256_permute4x64_epi64(v0, 0x4E);
            __m256i p0 = _mm256_permute2x128_si256(q0, v1, 0x21);
            __m256i b0 = _mm256_blend_epi32(p0, v0, 0xAA);
            acc = _mm256_xor_si256(acc, b0);
            /* vperm2f128 (0F 3A 06), vmovmskps (0F 50), vtestps (0F 38 0E) */
            __m256 fp0 = _mm256_castsi256_ps(b0);
            __m256 fp1 = _mm256_permute2f128_ps(facc, fp0, 0x31);
            facc = _mm256_xor_ps(facc, fp1);
            int m = _mm256_movemask_ps(facc);
            int tz = _mm256_testz_ps(facc, fp0);
            mask_sum += (uint64_t)((m << 1) | tz);
        }
    }
    double dt = now_ms() - t0;

    uint32_t out[16] __attribute__((aligned(32)));
    _mm256_store_si256((__m256i *)out, acc);
    _mm256_store_ps((float *)(out + 8), facc);
    uint64_t dig = fnv1a_bytes(out, sizeof(out)) ^ (mask_sum * 0xbf58476d1ce4e5b9ULL);
    free(src);
    /* 6 target dyn_vex_helper ops per iteration */
    double ops = (double)REPS * (double)(N / 16) * 6.0;
    *out_ms = dt;
    *out_rate = (ops / 1e6) / (dt / 1e3); /* MOps/s */
    return dig;
}

/* 4. F16C FP32 <-> FP16 conversion (vcvtps2ph + vcvtph2ps) - probes AOT_EXIT_FALLBACK gap */
__attribute__((noinline))
static uint64_t bench_f16c_cvt(double *out_ms, double *out_rate) {
    const int N = 4096; /* floats */
    const int REPS = 128;
    float *src = (float *)aligned_alloc(32, N * sizeof(float));
    uint16_t *mid = (uint16_t *)aligned_alloc(32, N * sizeof(uint16_t));
    float *dst = (float *)aligned_alloc(32, N * sizeof(float));
    for (int i = 0; i < N; i++) {
        src[i] = ((float)(i - 2048)) * 0.03125f + 0.0009765625f * (float)(i & 7);
    }

    double t0 = now_ms();
    for (int r = 0; r < REPS; r++) {
        src[r & 63] += 0.0009765625f;
        for (int i = 0; i < N; i += 8) {
            __m256 v = _mm256_load_ps(src + i);
            __m128i h = _mm256_cvtps_ph(v, _MM_FROUND_TO_NEAREST_INT);
            _mm_store_si128((__m128i *)(mid + i), h);
            __m256 back = _mm256_cvtph_ps(h);
            _mm256_store_ps(dst + i, back);
        }
        asm volatile("" : "+r"(src) : "r"(mid), "r"(dst) : "memory");
    }
    double dt = now_ms() - t0;

    uint64_t dig = fnv1a_bytes(mid, N * sizeof(uint16_t)) ^ (fnv1a_bytes(dst, N * sizeof(float)) * 0x9e3779b97f4a7c15ULL);
    free(src); free(mid); free(dst);
    /* 2 conversions (ps->ph + ph->ps) per float */
    double convs = (double)REPS * (double)N * 2.0;
    *out_ms = dt;
    *out_rate = (convs / 1e6) / (dt / 1e3); /* MConv/s */
    return dig;
}

/* 5. Small blocked 192x192 SGEMM using AVX2 + FMA3 */
__attribute__((noinline))
static uint64_t bench_gemm_f32(double *out_ms, double *out_rate) {
    const int M = 192, N = 192, K = 192;
    const int REPS = 2;
    float *A = (float *)aligned_alloc(32, M * K * sizeof(float));
    float *B = (float *)aligned_alloc(32, K * N * sizeof(float));
    float *C = (float *)aligned_alloc(32, M * N * sizeof(float));
    for (int i = 0; i < M * K; i++) A[i] = (float)((i * 17) & 63) * 0.015625f - 0.5f;
    for (int i = 0; i < K * N; i++) B[i] = (float)((i * 31) & 63) * 0.015625f - 0.5f;

    double t0 = now_ms();
    for (int r = 0; r < REPS; r++) {
        memset(C, 0, M * N * sizeof(float));
        for (int i = 0; i < M; i += 4) {
            for (int j = 0; j < N; j += 16) {
                __m256 c00 = _mm256_setzero_ps(), c01 = _mm256_setzero_ps();
                __m256 c10 = _mm256_setzero_ps(), c11 = _mm256_setzero_ps();
                __m256 c20 = _mm256_setzero_ps(), c21 = _mm256_setzero_ps();
                __m256 c30 = _mm256_setzero_ps(), c31 = _mm256_setzero_ps();
                for (int k = 0; k < K; k++) {
                    __m256 b0 = _mm256_load_ps(B + k * N + j);
                    __m256 b1 = _mm256_load_ps(B + k * N + j + 8);
                    __m256 a0 = _mm256_broadcast_ss(A + (i + 0) * K + k);
                    __m256 a1 = _mm256_broadcast_ss(A + (i + 1) * K + k);
                    __m256 a2 = _mm256_broadcast_ss(A + (i + 2) * K + k);
                    __m256 a3 = _mm256_broadcast_ss(A + (i + 3) * K + k);
                    c00 = _mm256_fmadd_ps(a0, b0, c00); c01 = _mm256_fmadd_ps(a0, b1, c01);
                    c10 = _mm256_fmadd_ps(a1, b0, c10); c11 = _mm256_fmadd_ps(a1, b1, c11);
                    c20 = _mm256_fmadd_ps(a2, b0, c20); c21 = _mm256_fmadd_ps(a2, b1, c21);
                    c30 = _mm256_fmadd_ps(a3, b0, c30); c31 = _mm256_fmadd_ps(a3, b1, c31);
                }
                _mm256_store_ps(C + (i + 0) * N + j, c00); _mm256_store_ps(C + (i + 0) * N + j + 8, c01);
                _mm256_store_ps(C + (i + 1) * N + j, c10); _mm256_store_ps(C + (i + 1) * N + j + 8, c11);
                _mm256_store_ps(C + (i + 2) * N + j, c20); _mm256_store_ps(C + (i + 2) * N + j + 8, c21);
                _mm256_store_ps(C + (i + 3) * N + j, c30); _mm256_store_ps(C + (i + 3) * N + j + 8, c31);
            }
        }
        asm volatile("" : "+r"(A), "+r"(B) : "r"(C) : "memory");
    }
    double dt = now_ms() - t0;

    uint64_t dig = fnv1a_bytes(C, M * N * sizeof(float));
    free(A); free(B); free(C);
    double flops = (double)REPS * 2.0 * (double)M * (double)N * (double)K;
    *out_ms = dt;
    *out_rate = (flops / 1e9) / (dt / 1e3); /* GFLOP/s */
    return dig;
}

/* 6. 256x256 3x3 2D image convolution (AVX2 + FMA3 stencil) */
__attribute__((noinline))
static uint64_t bench_conv2d_f32(double *out_ms, double *out_rate) {
    const int H = 258, W = 256; /* 256x256 output with 1-row top/bottom halo */
    const int REPS = 4;
    float *in  = (float *)aligned_alloc(32, (size_t)H * (W + 8) * sizeof(float));
    float *out = (float *)aligned_alloc(32, (size_t)(H - 2) * W * sizeof(float));
    for (int i = 0; i < H * (W + 8); i++) in[i] = (float)((i * 23) & 255) * 0.00390625f;
    const __m256 k00 = _mm256_set1_ps(0.0625f), k01 = _mm256_set1_ps(0.125f), k02 = _mm256_set1_ps(0.0625f);
    const __m256 k10 = _mm256_set1_ps(0.125f),  k11 = _mm256_set1_ps(0.25f),  k12 = _mm256_set1_ps(0.125f);
    const __m256 k20 = _mm256_set1_ps(0.0625f), k21 = _mm256_set1_ps(0.125f), k22 = _mm256_set1_ps(0.0625f);
    const int stride = W + 8;

    double t0 = now_ms();
    for (int r = 0; r < REPS; r++) {
        for (int y = 0; y < H - 2; y++) {
            const float *r0 = in + (y + 0) * stride;
            const float *r1 = in + (y + 1) * stride;
            const float *r2 = in + (y + 2) * stride;
            float *dst = out + y * W;
            for (int x = 0; x < W; x += 8) {
                __m256 acc = _mm256_mul_ps(_mm256_loadu_ps(r0 + x + 0), k00);
                acc = _mm256_fmadd_ps(_mm256_loadu_ps(r0 + x + 1), k01, acc);
                acc = _mm256_fmadd_ps(_mm256_loadu_ps(r0 + x + 2), k02, acc);
                acc = _mm256_fmadd_ps(_mm256_loadu_ps(r1 + x + 0), k10, acc);
                acc = _mm256_fmadd_ps(_mm256_loadu_ps(r1 + x + 1), k11, acc);
                acc = _mm256_fmadd_ps(_mm256_loadu_ps(r1 + x + 2), k12, acc);
                acc = _mm256_fmadd_ps(_mm256_loadu_ps(r2 + x + 0), k20, acc);
                acc = _mm256_fmadd_ps(_mm256_loadu_ps(r2 + x + 1), k21, acc);
                acc = _mm256_fmadd_ps(_mm256_loadu_ps(r2 + x + 2), k22, acc);
                _mm256_store_ps(dst + x, acc);
            }
        }
        in[r & 63] += 0.0009765625f;
        asm volatile("" : "+r"(in) : "r"(out) : "memory");
    }
    double dt = now_ms() - t0;

    uint64_t dig = fnv1a_bytes(out, (size_t)(H - 2) * W * sizeof(float));
    free(in); free(out);
    double mpix = (double)REPS * (double)(H - 2) * (double)W / 1e6;
    *out_ms = dt;
    *out_rate = mpix / (dt / 1e3); /* MPix/s */
    return dig;
}

/* 7. x87 80-bit long double arithmetic (probes 0xD8..0xDF fallback to Engine.X87.cs) */
__attribute__((noinline))
static uint64_t bench_x87_ldbl(double *out_ms, double *out_rate) {
    const int N = 65536;
    volatile long double a = 1.000003L;
    volatile long double b = 0.999997L;
    long double acc0 = 0.5L, acc1 = 1.25L;

    double t0 = now_ms();
    for (int i = 1; i <= N; i++) {
        long double x = (long double)(i & 255) * 0.00390625L + a;
        acc0 = acc0 * b + x * 0.125L;
        acc1 = acc1 + (x / (acc0 + 2.0L));
    }
    double dt = now_ms() - t0;

    /* Hash canonical 10-byte 80-bit payloads (ignore 6-byte struct padding) */
    uint8_t raw[20];
    memcpy(raw, &acc0, 10);
    memcpy(raw + 10, &acc1, 10);
    uint64_t dig = fnv1a_bytes(raw, sizeof(raw));
    *out_ms = dt;
    *out_rate = ((double)N * 5.0 / 1e6) / (dt / 1e3); /* MFlop/s (x87) */
    return dig;
}

static int run_one(const char *name) {
    double ms = 0.0, rate = 0.0;
    uint64_t dig = 0;
    const char *unit = "";
    if (!strcmp(name, "fma3_ps"))              { dig = bench_fma3_ps(&ms, &rate); unit = "GFLOP/s"; }
    else if (!strcmp(name, "fma3_pd"))         { dig = bench_fma3_pd(&ms, &rate); unit = "GFLOP/s"; }
    else if (!strcmp(name, "avx2_perm_blend")) { dig = bench_avx2_perm_blend(&ms, &rate); unit = "MOps/s"; }
    else if (!strcmp(name, "f16c_cvt"))        { dig = bench_f16c_cvt(&ms, &rate); unit = "MConv/s"; }
    else if (!strcmp(name, "gemm_f32"))        { dig = bench_gemm_f32(&ms, &rate); unit = "GFLOP/s"; }
    else if (!strcmp(name, "conv2d_f32"))      { dig = bench_conv2d_f32(&ms, &rate); unit = "MPix/s"; }
    else if (!strcmp(name, "x87_ldbl"))        { dig = bench_x87_ldbl(&ms, &rate); unit = "MFlop/s"; }
    else { fprintf(stderr, "unknown bench: %s\n", name); return 2; }
    printf("PM_RESULT bench=%s ms=%.3f rate=%.4f unit=%s digest=%016llx\n",
           name, ms, rate, unit, (unsigned long long)dig);
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: pm_vec <fma3_ps|fma3_pd|avx2_perm_blend|f16c_cvt|gemm_f32|conv2d_f32|x87_ldbl> [reps]\n");
        return 2;
    }
    int reps = (argc >= 3) ? atoi(argv[2]) : 1;
    if (reps < 1) reps = 1;
    for (int i = 0; i < reps; i++) {
        int rc = run_one(argv[1]);
        if (rc != 0) return rc;
    }
    return 0;
}
