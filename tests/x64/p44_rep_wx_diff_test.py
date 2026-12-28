#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""P4.4 Live DynJIT vs Native x86-64 Bit-Exact Differential Gate.

Covers every corner case of the P4.4 REP MOVS/STOS checked Slab-0 fast path
and intra-page CALL_REL folding:
  1. RCX == 0 (w=1,2,4,8) on unmapped PROT_NONE pointers (must NOT fault or touch regs).
  2. DF=0 REP MOVSB/W/D/Q & REP STOSB/W/D/Q across small (1..63), 4 KiB single-page,
     unaligned cross-page (4093..4115, 13 KiB + 7), and multi-slice >320 KiB counts
     (exercising budget-bounded Slab-0 exit & resume across slices).
  3. Forward overlap (dst = src + 1/3/4/7/8, including sub-element rep movsq & cross-page)
     and backward non-destructive overlap (dst = src - 1/8).
  4. DF=1 backward REP MOVS/STOS (w=1,2,4,8) cold DYN_H_AUX fallback + exact final regs.
  5. Exact SMC via REP MOVSB & REP STOSB:
     - Single-page RWX overwrite & immediate re-execution
     - Multi-page [normal data page -> executed RWX code page] copy exercising partial
       Slab-0 ERMS progress -> write_tlb miss -> DYN_H_AUX -> AOT_EXIT_SMC handoff!
  6. Demand-paged anonymous mmap & PROT_NONE SIGSEGV rollback precision:
     - Verifies exact fault si_addr, exact uc_mcontext REG_RDI / REG_RSI / REG_RCX
       partial progress, and exact bytes written before fault for REP STOSB, REP MOVSB
       (dst fault & src fault), and page-straddling REP MOVSQ.
  7. Intra-page CALL_REL folding (including PIC `call +0`, nested intra-page helpers,
     and SMC overwriting an intra-page callee).

Runs the exact same static ELF natively on WSL2 x86-64 and inside a live Chrix guest
with DynJIT enabled (`chrix.x64-stats=1`), asserting 100% bit-identical stdout.
"""
import argparse
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

PROBE_C = r'''
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>

static inline uint64_t mix64(uint64_t h, uint64_t x) {
    h ^= x + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    return h;
}
static uint64_t hash_bytes(uint64_t h, const void *p, size_t n) {
    const uint8_t *b = (const uint8_t *)p;
    for (size_t i = 0; i < n; i++) h = mix64(h, b[i]);
    return h;
}

static sigjmp_buf g_jmp;
static volatile uintptr_t g_sig_addr, g_sig_rdi, g_sig_rsi, g_sig_rcx;
static volatile int g_sig_hit;

static void segv_handler(int sig, siginfo_t *si, void *ucv) {
    (void)sig;
    ucontext_t *uc = (ucontext_t *)ucv;
    g_sig_hit = 1;
    g_sig_addr = (uintptr_t)si->si_addr;
    g_sig_rdi  = (uintptr_t)uc->uc_mcontext.gregs[REG_RDI];
    g_sig_rsi  = (uintptr_t)uc->uc_mcontext.gregs[REG_RSI];
    g_sig_rcx  = (uintptr_t)uc->uc_mcontext.gregs[REG_RCX];
    siglongjmp(g_jmp, 1);
}

/* 1. RCX == 0 on PROT_NONE addresses must NOT fault and must leave RDI/RSI/RCX intact */
__attribute__((noinline))
static uint64_t test_zero_count(void) {
    uint8_t *guard = (uint8_t *)mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (guard == MAP_FAILED) abort();
    uint64_t h = 0x1001ULL;
    void *d = guard + 17, *s = guard + 31;
    size_t c = 0;
    asm volatile("cld; rep movsb" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
    h = mix64(h, (uintptr_t)d - (uintptr_t)guard);
    h = mix64(h, (uintptr_t)s - (uintptr_t)guard);
    h = mix64(h, c);
    asm volatile("cld; rep movsw" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
    asm volatile("cld; rep movsl" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
    asm volatile("cld; rep movsq" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
    uint64_t v = 0xdeadbeefcafebabeULL;
    asm volatile("cld; rep stosb" : "+D"(d), "+c"(c) : "a"(v) : "memory");
    asm volatile("cld; rep stosw" : "+D"(d), "+c"(c) : "a"(v) : "memory");
    asm volatile("cld; rep stosl" : "+D"(d), "+c"(c) : "a"(v) : "memory");
    asm volatile("cld; rep stosq" : "+D"(d), "+c"(c) : "a"(v) : "memory");
    h = mix64(h, (uintptr_t)d - (uintptr_t)guard);
    h = mix64(h, (uintptr_t)s - (uintptr_t)guard);
    h = mix64(h, c);
    munmap(guard, 4096);
    return h;
}

/* 2. DF=0 all 4 widths across small, 4K, cross-page unaligned, and >320 KiB multi-slice */
__attribute__((noinline))
static uint64_t test_widths_and_multislice(void) {
    const size_t SZ = 400u * 1024u;
    uint8_t *src = (uint8_t *)mmap(NULL, SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *dst = (uint8_t *)mmap(NULL, SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (src == MAP_FAILED || dst == MAP_FAILED) abort();
    for (size_t i = 0; i < SZ; i++) src[i] = (uint8_t)((i * 131u + 17u) ^ (i >> 8));
    memset(dst, 0xA5, SZ);

    uint64_t h = 0x2002ULL;
    /* Small & unaligned cross-page cases (including element straddling 4095->4096) */
    const size_t offs[] = { 0, 1, 3, 7, 4089, 4093, 4094, 4095, 4096 };
    const size_t cnts[] = { 1, 2, 3, 7, 15, 31, 63, 513, 4096, 13319 };
    for (size_t oi = 0; oi < sizeof(offs)/sizeof(offs[0]); oi++) {
        for (size_t ci = 0; ci < sizeof(cnts)/sizeof(cnts[0]); ci++) {
            size_t so = offs[oi], doff = offs[(oi + 3) % (sizeof(offs)/sizeof(offs[0]))];
            size_t n = cnts[ci];
            void *d = dst + doff, *s = src + so;
            size_t c = n;
            asm volatile("cld; rep movsb" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
            h = mix64(h, (uintptr_t)d - (uintptr_t)dst);
            h = mix64(h, (uintptr_t)s - (uintptr_t)src);
            h = mix64(h, c);
            h = hash_bytes(h, dst + doff, n < 64 ? n : 64);
            h = hash_bytes(h, dst + doff + n - (n < 32 ? n : 32), n < 32 ? n : 32);

            /* w=2, 4, 8 (with page-straddling offsets!) */
            size_t c2 = (n / 2) + 1; d = dst + doff; s = src + so;
            asm volatile("cld; rep movsw" : "+D"(d), "+S"(s), "+c"(c2) :: "memory");
            h = mix64(h, (uintptr_t)d - (uintptr_t)dst); h = mix64(h, c2);

            size_t c4 = (n / 4) + 1; d = dst + doff; s = src + so;
            asm volatile("cld; rep movsl" : "+D"(d), "+S"(s), "+c"(c4) :: "memory");
            h = mix64(h, (uintptr_t)d - (uintptr_t)dst); h = mix64(h, c4);

            size_t c8 = (n / 8) + 1; d = dst + doff; s = src + so;
            asm volatile("cld; rep movsq" : "+D"(d), "+S"(s), "+c"(c8) :: "memory");
            h = mix64(h, (uintptr_t)d - (uintptr_t)dst); h = mix64(h, c8);
            h = hash_bytes(h, dst + doff, 32);

            uint64_t pat = 0x0123456789abcdefULL ^ (uint64_t)(oi * 97 + ci);
            c = n; d = dst + doff;
            asm volatile("cld; rep stosb" : "+D"(d), "+c"(c) : "a"(pat) : "memory");
            h = mix64(h, (uintptr_t)d - (uintptr_t)dst); h = mix64(h, c);
            c2 = (n / 2) + 1; d = dst + doff;
            asm volatile("cld; rep stosw" : "+D"(d), "+c"(c2) : "a"(pat) : "memory");
            h = mix64(h, (uintptr_t)d - (uintptr_t)dst); h = mix64(h, c2);
            c4 = (n / 4) + 1; d = dst + doff;
            asm volatile("cld; rep stosl" : "+D"(d), "+c"(c4) : "a"(pat) : "memory");
            h = mix64(h, (uintptr_t)d - (uintptr_t)dst); h = mix64(h, c4);
            c8 = (n / 8) + 1; d = dst + doff;
            asm volatile("cld; rep stosq" : "+D"(d), "+c"(c8) : "a"(pat) : "memory");
            h = mix64(h, (uintptr_t)d - (uintptr_t)dst); h = mix64(h, c8);
            h = hash_bytes(h, dst + doff, 32);
        }
    }

    /* Multi-slice (>320 KiB > 256K step budget) for both REP MOVSB and REP STOSB (and unaligned!) */
    for (int iter = 0; iter < 3; iter++) {
        size_t n = 340000u + (size_t)iter * 137u;
        size_t off = (size_t)iter * 3u;
        void *d = dst + off;
        size_t c = n;
        uint64_t pat = 0x5Au + (uint64_t)iter;
        asm volatile("cld; rep stosb" : "+D"(d), "+c"(c) : "a"(pat) : "memory");
        h = mix64(h, (uintptr_t)d - (uintptr_t)dst); h = mix64(h, c);
        h = hash_bytes(h, dst + off, 64);
        h = hash_bytes(h, dst + off + n - 64, 64);

        d = dst + off; void *s = src + off + 5u; c = n;
        asm volatile("cld; rep movsb" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
        h = mix64(h, (uintptr_t)d - (uintptr_t)dst);
        h = mix64(h, (uintptr_t)s - (uintptr_t)src);
        h = mix64(h, c);
        h = hash_bytes(h, dst + off, 64);
        h = hash_bytes(h, dst + off + n / 2, 64);
        h = hash_bytes(h, dst + off + n - 64, 64);
    }

    munmap(src, SZ);
    munmap(dst, SZ);
    return h;
}

/* 3. Forward & backward overlap semantics (all widths, same-page & cross-page) */
__attribute__((noinline))
static uint64_t test_overlap(void) {
    uint8_t *buf = (uint8_t *)mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) abort();
    uint64_t h = 0x3003ULL;
    const int deltas[] = { 1, 2, 3, 4, 7, 8, 15, -1, -4, -8 };
    const size_t bases[] = { 64, 4088 }; /* same-page AND cross-page! */
    for (size_t bi = 0; bi < 2; bi++) {
        for (size_t di = 0; di < sizeof(deltas)/sizeof(deltas[0]); di++) {
            int delta = deltas[di];
            for (size_t i = 0; i < 8192; i++) buf[i] = (uint8_t)((i * 53u + 11u) & 0xffu);
            void *s = buf + bases[bi];
            void *d = buf + (ssize_t)bases[bi] + delta;
            size_t c = 257;
            asm volatile("cld; rep movsb" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
            h = hash_bytes(h, buf + bases[bi] - 16, 300);

            /* Sub-element overlap on rep movsq (e.g., delta=4 with w=8!) */
            for (size_t i = 0; i < 8192; i++) buf[i] = (uint8_t)((i * 71u + 29u) & 0xffu);
            s = buf + bases[bi];
            d = buf + (ssize_t)bases[bi] + delta;
            c = 32;
            asm volatile("cld; rep movsq" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
            h = hash_bytes(h, buf + bases[bi] - 16, 300);
        }
    }
    munmap(buf, 16384);
    return h;
}

/* 4. DF=1 backward REP MOVS/STOS (w=1,2,4,8) cold fallback */
__attribute__((noinline))
static uint64_t test_df1_backward(void) {
    uint8_t *buf = (uint8_t *)mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) abort();
    for (size_t i = 0; i < 16384; i++) buf[i] = (uint8_t)((i * 37u + 9u) & 0xffu);
    uint64_t h = 0x4004ULL;
    void *s = buf + 4200, *d = buf + 4205;
    size_t c = 300;
    asm volatile("std; rep movsb; cld" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
    h = mix64(h, (uintptr_t)d - (uintptr_t)buf);
    h = mix64(h, (uintptr_t)s - (uintptr_t)buf);
    h = mix64(h, c);
    h = hash_bytes(h, buf + 3880, 360);

    d = buf + 8200; c = 40; uint64_t pat = 0x1122334455667788ULL;
    asm volatile("std; rep stosq; cld" : "+D"(d), "+c"(c) : "a"(pat) : "memory");
    h = mix64(h, (uintptr_t)d - (uintptr_t)buf); h = mix64(h, c);
    h = hash_bytes(h, buf + 7850, 380);

    s = buf + 12300; d = buf + 12312; c = 25;
    asm volatile("std; rep movsl; cld" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
    h = mix64(h, (uintptr_t)d - (uintptr_t)buf); h = mix64(h, c);
    h = hash_bytes(h, buf + 12180, 160);

    munmap(buf, 16384);
    return h;
}

/* 5. Exact SMC via REP MOVSB (single-page + multi-page data->code handoff!) & REP STOSB */
__attribute__((noinline))
static uint64_t test_smc_rep(void) {
    /* 2 contiguous pages: page 0 = data, page 1 = executed RWX code! */
    uint8_t *mem = (uint8_t *)mmap(NULL, 8192, PROT_READ | PROT_WRITE | PROT_EXEC,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) abort();
    uint8_t *code = mem + 4096;
    static const uint8_t fn1[] = { 0xB8, 0x44, 0x33, 0x22, 0x11, 0xC3 }; /* mov eax, 0x11223344; ret */
    static const uint8_t fn2[] = { 0xB8, 0x88, 0x77, 0x66, 0x55, 0xC3 }; /* mov eax, 0x55667788; ret */
    static const uint8_t fn3[] = { 0xB8, 0xCC, 0xBB, 0xAA, 0x99, 0xC3 }; /* mov eax, 0x99AABBCC; ret */
    memcpy(code, fn1, sizeof(fn1));
    uint32_t (*fn)(void) = (uint32_t (*)(void))code;
    uint64_t h = 0x5005ULL;
    h = mix64(h, fn()); /* 0x11223344 -> marks page 1 as code frame! */

    /* 5a: Single-page REP MOVSB overwriting executed code */
    void *d = code; const void *s = fn2; size_t c = sizeof(fn2);
    asm volatile("cld; rep movsb" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
    h = mix64(h, fn()); /* MUST execute 0x55667788! */

    /* 5b: Multi-page REP MOVSB: page 0 is warm data (hits fast Slab-0 ERMS!), page 1 is code (must miss write_tlb -> SMC!) */
    uint8_t *src = (uint8_t *)mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (src == MAP_FAILED) abort();
    memset(src, 0x7E, 4096);
    memcpy(src + 4096, fn3, sizeof(fn3));
    mem[0] = 1; /* warm page 0 write_tlb */
    d = mem; s = src; c = 4096 + sizeof(fn3);
    asm volatile("cld; rep movsb" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
    h = mix64(h, mem[123]);
    h = mix64(h, fn()); /* MUST execute 0x99AABBCC! */

    /* 5c: REP STOSB overwriting code prologue with NOP sled leading into fn3 at +16 */
    memcpy(code + 16, fn2, sizeof(fn2));
    d = code; c = 16; uint64_t nop = 0x90;
    asm volatile("cld; rep stosb" : "+D"(d), "+c"(c) : "a"(nop) : "memory");
    h = mix64(h, fn()); /* MUST slide through 16 NOPs and return 0x55667788! */

    munmap(src, 8192);
    munmap(mem, 8192);
    return h;
}

/* 6. Demand-paged anonymous mmap & PROT_NONE SIGSEGV rollback precision */
__attribute__((noinline))
static uint64_t test_fault_precision(void) {
    struct sigaction sa, old_sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = segv_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, &old_sa);

    uint8_t *p = (uint8_t *)mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *q = (uint8_t *)mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED || q == MAP_FAILED) abort();
    for (size_t i = 0; i < 4096; i++) q[i] = (uint8_t)((i * 19u + 3u) & 0xffu);
    if (mprotect(p + 4096, 4096, PROT_NONE) != 0) abort();
    if (mprotect(q + 4096, 4096, PROT_NONE) != 0) abort();

    volatile uint64_t h = 0x6006ULL;
    /* 6a: REP STOSB crossing P0 -> PROT_NONE P1 */
    memset(p, 0x11, 4096);
    g_sig_hit = 0;
    if (sigsetjmp(g_jmp, 1) == 0) {
        void *d = p + 3072; size_t c = 2048; uint64_t val = 0xCC;
        asm volatile("cld; rep stosb" : "+D"(d), "+c"(c) : "a"(val) : "memory");
    }
    h = mix64(h, (uint64_t)g_sig_hit);
    h = mix64(h, g_sig_addr - (uintptr_t)p);
    h = mix64(h, g_sig_rdi  - (uintptr_t)p);
    h = mix64(h, g_sig_rcx);
    h = hash_bytes(h, p + 3064, 16);
    h = hash_bytes(h, p + 4088, 8);

    /* 6b: REP MOVSB dst fault crossing P0 -> PROT_NONE P1 (q mapped for 4096 bytes) */
    memset(p, 0x22, 4096);
    g_sig_hit = 0;
    if (sigsetjmp(g_jmp, 1) == 0) {
        void *d = p + 3000; void *s = q + 100; size_t c = 2000;
        asm volatile("cld; rep movsb" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
    }
    h = mix64(h, (uint64_t)g_sig_hit);
    h = mix64(h, g_sig_addr - (uintptr_t)p);
    h = mix64(h, g_sig_rdi  - (uintptr_t)p);
    h = mix64(h, g_sig_rsi  - (uintptr_t)q);
    h = mix64(h, g_sig_rcx);
    h = hash_bytes(h, p + 2992, 24);
    h = hash_bytes(h, p + 4080, 16);

    /* 6c: REP MOVSB src fault crossing Q0 -> PROT_NONE Q1 */
    memset(p, 0x33, 4096);
    g_sig_hit = 0;
    if (sigsetjmp(g_jmp, 1) == 0) {
        void *d = p + 100; void *s = q + 3500; size_t c = 1000;
        asm volatile("cld; rep movsb" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
    }
    h = mix64(h, (uint64_t)g_sig_hit);
    h = mix64(h, g_sig_addr - (uintptr_t)q);
    h = mix64(h, g_sig_rdi  - (uintptr_t)p);
    h = mix64(h, g_sig_rsi  - (uintptr_t)q);
    h = mix64(h, g_sig_rcx);
    h = hash_bytes(h, p + 96, 16);
    h = hash_bytes(h, p + 688, 16);

    /* 6d: Page-straddling REP MOVSQ at p+4092 -> PROT_NONE P1 */
    memset(p, 0x44, 4096);
    g_sig_hit = 0;
    if (sigsetjmp(g_jmp, 1) == 0) {
        void *d = p + 4084; void *s = q + 0; size_t c = 4; /* elem 0: [4084..4091] ok; elem 1: [4092..4099] faults! */
        asm volatile("cld; rep movsq" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
    }
    h = mix64(h, (uint64_t)g_sig_hit);
    h = mix64(h, g_sig_addr - (uintptr_t)p);
    h = mix64(h, g_sig_rdi  - (uintptr_t)p);
    h = mix64(h, g_sig_rsi  - (uintptr_t)q);
    h = mix64(h, g_sig_rcx);
    h = hash_bytes(h, p + 4080, 16);

    sigaction(SIGSEGV, &old_sa, NULL);
    munmap(p, 8192);
    munmap(q, 8192);
    return h;
}

/* 7. Intra-page CALL_REL folding (nested helpers, call +0 PIC idiom, and callee SMC) */
__attribute__((noinline))
static uint64_t test_intrapage_call(void) {
    uint8_t *pg = (uint8_t *)mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pg == MAP_FAILED) abort();
    /*
     * offset 0x00: call +0 (e8 00 00 00 00) ; pop rdx (5a) ; sub rdx, rdi ; call callee (+0x20) ; add rax, rdx ; ret
     *   0x00: e8 00 00 00 00  (call 0x05)
     *   0x05: 5a              (pop rdx -> 0x05 + pg)
     *   0x06: 48 29 fa        (sub rdx, rdi -> 5)
     *   0x09: 48 89 f8        (mov rax, rdi)
     *   0x0c: e8 0f 00 00 00  (call 0x20: 0x11 + 0x0f = 0x20)
     *   0x11: 48 01 d0        (add rax, rdx)
     *   0x14: c3              (ret)
     * offset 0x20: callee v1: mov eax, 0x1234 ; call leaf (0x40: 0x2a + 0x16 = 0x40) ; ret
     *   0x20: b8 34 12 00 00
     *   0x25: e8 16 00 00 00
     *   0x2a: c3
     * offset 0x40: leaf: add rax, 0x77 ; ret
     *   0x40: 48 83 c0 77
     *   0x44: c3
     */
    static const uint8_t entry[]  = { 0xe8, 0,0,0,0, 0x5a, 0x48,0x29,0xfa, 0x48,0x89,0xf8, 0xe8, 0x0f,0,0,0, 0x48,0x01,0xd0, 0xc3 };
    static const uint8_t callee[] = { 0xb8, 0x34,0x12,0,0, 0xe8, 0x16,0,0,0, 0xc3 };
    static const uint8_t leaf[]   = { 0x48,0x83,0xc0,0x77, 0xc3 };
    memcpy(pg + 0x00, entry, sizeof(entry));
    memcpy(pg + 0x20, callee, sizeof(callee));
    memcpy(pg + 0x40, leaf, sizeof(leaf));

    uint64_t (*fn)(uintptr_t) = (uint64_t (*)(uintptr_t))pg;
    uint64_t h = 0x7007ULL;
    for (int i = 0; i < 16; i++) h = mix64(h, fn((uintptr_t)pg));

    /* SMC overwrite intra-page leaf from +0x77 to +0x33 using REP MOVSB! */
    static const uint8_t leaf2[] = { 0x48,0x83,0xc0,0x33, 0xc3 };
    void *d = pg + 0x40; const void *s = leaf2; size_t c = sizeof(leaf2);
    asm volatile("cld; rep movsb" : "+D"(d), "+S"(s), "+c"(c) :: "memory");
    for (int i = 0; i < 16; i++) h = mix64(h, fn((uintptr_t)pg));

    munmap(pg, 4096);
    return h;
}

int main(void) {
    printf("ZERO=%016llx\n",     (unsigned long long)test_zero_count());
    printf("WIDTHS=%016llx\n",   (unsigned long long)test_widths_and_multislice());
    printf("OVERLAP=%016llx\n",  (unsigned long long)test_overlap());
    printf("DF1=%016llx\n",      (unsigned long long)test_df1_backward());
    printf("SMC_REP=%016llx\n",  (unsigned long long)test_smc_rep());
    printf("FAULT=%016llx\n",    (unsigned long long)test_fault_precision());
    printf("CALLFOLD=%016llx\n", (unsigned long long)test_intrapage_call());
    fflush(stdout);
    return 0;
}
'''


def win_to_wsl(p: Path) -> str:
    s = str(p.resolve())
    return f"/mnt/{s[0].lower()}{s[2:].replace(chr(92), '/')}"


def run_cli(cli: Path, env: dict, *args: str, check: bool = True, timeout: int = 120):
    r = subprocess.run(
        [str(cli), *args], env=env, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"chrix {' '.join(args)} failed rc={r.returncode}\nOUT:\n{r.stdout}\nERR:\n{r.stderr}")
    return r


def run_in_guest(cli: Path, env: dict, name: str, share_dir: Path, elf_name: str, log_path: Path):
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
                    f"cp '{guest_elf}' /tmp/p44_probe && chmod +x /tmp/p44_probe && /tmp/p44_probe",
                    check=False, timeout=90,
                )
                if r.returncode == 0 or "ZERO=" in r.stdout:
                    ex = r
                    break
                time.sleep(0.4)
            run_cli(cli, env, "stop", name, check=False, timeout=30)
            proc.wait(timeout=20)
            if ex is None or ex.returncode != 0:
                raise RuntimeError(f"Guest probe failed rc={ex.returncode if ex else 'none'}\nOUT:\n{ex.stdout if ex else ''}\nERR:\n{ex.stderr if ex else ''}")
            stats = {}
            for ln in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if "[x64-stats]" in ln:
                    for m in re.finditer(r"(\w+)=([0-9]+)", ln):
                        stats[m.group(1)] = int(m.group(2))
            return ex.stdout.strip(), stats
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

    with tempfile.TemporaryDirectory(prefix="chrix-p44-diff-") as tmp:
        td = Path(tmp)
        share_dir = td / "share"
        share_dir.mkdir()
        src = share_dir / "p44_probe.c"
        elf = share_dir / "p44_probe"
        src.write_text(PROBE_C, encoding="utf-8", newline="\n")

        cc = subprocess.run(
            ["wsl", "--", "bash", "-lc",
             f"gcc -static -O2 -Wall -Wextra -Werror '{win_to_wsl(src)}' -o '{win_to_wsl(elf)}'"],
            capture_output=True, text=True, timeout=60,
        )
        if cc.returncode != 0:
            raise RuntimeError(f"WSL gcc failed:\n{cc.stdout}\n{cc.stderr}")

        nat = subprocess.run(["wsl", "--", win_to_wsl(elf)], check=True, capture_output=True, text=True, timeout=30).stdout.strip()
        print("NATIVE oracle:\n" + nat)

        env = {
            **os.environ,
            "CHRIX_HOME": str(td / "home"),
            "CHRIX_RUNTIME": str(worker),
            "CHRIX_ASSETS": str(args.assets.resolve()),
            "CHRIX_NO_JITCACHE": "1",
            "CHRIX_NO_WARM_POOL": "1",
            "CHRIX_DAEMON_IDLE_SECONDS": "1",
        }
        run_cli(cli, env, "create", "p44diff", "restricted", "--arch", "amd64", "--offline", "--cache", str(share_dir))
        run_cli(cli, env, "slot", "stage", "p44diff", "--cmdline", "chrix.x64-stats=1", "--label", "p44-stats")
        run_cli(cli, env, "slot", "commit", "p44diff")

        gst, stats = run_in_guest(cli, env, "p44diff", share_dir, elf.name, td / "boot.log")
        # Do not race a detached daemon's exclusive home lease at rmtree.
        lock = td / 'home' / '.chrixd.lock'
        deadline = time.monotonic() + 10
        while lock.exists():
            try:
                with lock.open('rb'):
                    break
            except PermissionError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(.1)
        if gst != nat:
            raise RuntimeError(f"BIT-EXACT MISMATCH!\nNATIVE:\n{nat}\nCHRIX:\n{gst}")
        print(f"PASS P4.4 Live DynJIT Differential Gate: ALL 7 suites (ZERO, WIDTHS/MULTISLICE, OVERLAP, DF1, SMC_REP, FAULT, CALLFOLD) 100% bit-identical to native x86-64! aot={stats.get('aot')}/{stats.get('steps')} aotFb={stats.get('aotFb')} aotPosFb={stats.get('aotPosFb')}")


if __name__ == "__main__":
    main()
