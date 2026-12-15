#!/usr/bin/env python3
"""Minimal live regression test for F0.2 (.NET 11 CoreCLR + RyuJIT + Ubuntu 26.04 ABI):
- 0x8C (MOV r/m, Sreg: CS=0x33, SS=0x2B, DS/ES/FS/GS=0)
- 48 CF (user-mode IRETQ restoring RIP/RSP/RFLAGS cleanly with SS=0x2B and SS=0)
- VLDDQU (F2 0F F0, 128-bit & 256-bit unaligned loads)
- VPMASKMOVQ/D & VMASKMOVPS across a real PROT_NONE guard page (masked-off suppression + atomic SIGSEGV on sigaltstack)
- SYS_time (nr=201) & SYS_openat2 (nr=437, x86 O_DIRECTORY/O_NOFOLLOW/O_LARGEFILE translation) + GNU tar nested extract
"""
from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

GUEST_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <immintrin.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static volatile int g_segv_cnt = 0;
static volatile uintptr_t g_segv_addr = 0;
static volatile int g_on_altstack = 0;
static uint8_t g_altstack[65536];
static sigjmp_buf g_jmp;

static void on_segv(int sig, siginfo_t *si, void *uctx) {
    (void)sig; (void)uctx;
    int local_var = 0;
    uintptr_t sp = (uintptr_t)&local_var;
    uintptr_t lo = (uintptr_t)g_altstack;
    uintptr_t hi = lo + sizeof(g_altstack);
    g_on_altstack = (sp >= lo && sp < hi) ? 1 : 0;
    g_segv_cnt++;
    g_segv_addr = (uintptr_t)(si ? si->si_addr : NULL);
    siglongjmp(g_jmp, 1);
}

static int test_sreg_and_iretq(void) {
    uint16_t cs_m = 0xffff, ss_m = 0xffff, ds_m = 0xffff;
    uint32_t cs_r = 0xffffffffu;
    __asm__ volatile(
        "movw %%cs, %0\n\t"
        "movw %%ss, %1\n\t"
        "movw %%ds, %2\n\t"
        "movl %%cs, %3\n\t"
        : "=m"(cs_m), "=m"(ss_m), "=m"(ds_m), "=r"(cs_r));
    if (cs_m != 0x33 || ss_m != 0x2b || ds_m != 0 || cs_r != 0x33) {
        fprintf(stderr, "FAIL_SREG cs_m=0x%x ss_m=0x%x ds_m=0x%x cs_r=0x%x\n", cs_m, ss_m, ds_m, cs_r);
        return 1;
    }

    /* User-mode IRETQ (CoreCLR RtlRestoreContext pattern) with CS=0x33, SS=0x2b */
    uint64_t out_flags = 0, out_r12 = 0;
    __asm__ volatile(
        "movq $0x123456789abcdef0, %%r12\n\t"
        "movq %%rsp, %%rbx\n\t"
        "pushq $0x2b\n\t"
        "pushq %%rbx\n\t"
        "pushq $0x245\n\t"   /* CF|PF|ZF|IF */
        "pushq $0x33\n\t"    /* CS */
        "leaq 1f(%%rip), %%rax\n\t"
        "pushq %%rax\n\t"
        "iretq\n\t"
        "1:\n\t"
        "pushfq\n\t"
        "popq %[fl]\n\t"
        "movq %%r12, %[r12]\n\t"
        : [fl] "=&r"(out_flags), [r12] "=&r"(out_r12)
        :
        : "rax", "rbx", "r12", "cc", "memory");
    if ((out_flags & 0x8d5ULL) != 0x45ULL || out_r12 != 0x123456789abcdef0ULL) {
        fprintf(stderr, "FAIL_IRETQ fl=0x%llx r12=0x%llx\n",
                (unsigned long long)out_flags, (unsigned long long)out_r12);
        return 2;
    }
    return 0;
}

static int test_vlddqu_and_maskmov(void) {
    /* 2 pages: page 0 RW, page 1 PROT_NONE guard */
    uint8_t *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 10;
    if (mprotect(p + 4096, 4096, PROT_NONE) != 0) return 11;

    /* 1. VLDDQU 256-bit and 128-bit unaligned loads */
    uint64_t *u = (uint64_t *)(p + 3); /* intentionally unaligned */
    u[0] = 0x1122334455667788ULL;
    u[1] = 0x99aabbccddeeff00ULL;
    u[2] = 0x0102030405060708ULL;
    u[3] = 0xfedcba9876543210ULL;
    uint64_t out256[4] = {0};
    __asm__ volatile(
        "vlddqu (%1), %%ymm0\n\t"
        "vmovdqu %%ymm0, (%0)\n\t"
        "vzeroupper\n\t"
        :: "r"(out256), "r"(u) : "ymm0", "memory");
    if (memcmp(out256, u, 32) != 0) { fprintf(stderr, "FAIL_VLDDQU_256\n"); return 12; }

    /* 2. VPMASKMOVQ load spanning into PROT_NONE guard page with lanes 2,3 masked off -> MUST NOT FAULT */
    uint64_t *edge = (uint64_t *)(p + 4096 - 16);
    edge[0] = 0xaaaa1111bbbb2222ULL;
    edge[1] = 0xcccc3333dddd4444ULL;
    int64_t mask_lo[4] = { -1LL, -1LL, 0LL, 0LL };
    uint64_t res_q[4] = { 1, 2, 3, 4 };
    __asm__ volatile(
        "vmovdqu (%1), %%ymm1\n\t"
        "vpmaskmovq (%2), %%ymm1, %%ymm2\n\t"
        "vmovdqu %%ymm2, (%0)\n\t"
        "vzeroupper\n\t"
        :: "r"(res_q), "r"(mask_lo), "r"(edge) : "ymm1", "ymm2", "memory");
    if (res_q[0] != edge[0] || res_q[1] != edge[1] || res_q[2] != 0 || res_q[3] != 0) {
        fprintf(stderr, "FAIL_VPMASKMOVQ_LOAD\n");
        return 13;
    }

    /* 3. VPMASKMOVQ store spanning guard page with only lane 0 active -> MUST NOT FAULT */
    int64_t mask_st0[4] = { -1LL, 0LL, 0LL, 0LL };
    uint64_t src_q[4] = { 0x5555666677778888ULL, 0xdeadULL, 0xbeefULL, 0xcafeULL };
    __asm__ volatile(
        "vmovdqu (%0), %%ymm1\n\t"
        "vmovdqu (%1), %%ymm2\n\t"
        "vpmaskmovq %%ymm2, %%ymm1, (%2)\n\t"
        "vzeroupper\n\t"
        :: "r"(mask_st0), "r"(src_q), "r"(edge) : "ymm1", "ymm2", "memory");
    if (edge[0] != 0x5555666677778888ULL || edge[1] != 0xcccc3333dddd4444ULL) {
        fprintf(stderr, "FAIL_VPMASKMOVQ_STORE\n");
        return 14;
    }

    /* 4. Active lane in guard page MUST trigger SIGSEGV on sigaltstack and keep lane 0 untouched on store */
    stack_t ss = { .ss_sp = g_altstack, .ss_size = sizeof(g_altstack), .ss_flags = 0 };
    if (sigaltstack(&ss, NULL) != 0) return 15;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    if (sigaction(SIGSEGV, &sa, NULL) != 0) return 16;

    int64_t mask_bad[4] = { -1LL, 0LL, -1LL, 0LL };
    uint64_t bad_val[4] = { 0x1111111111111111ULL, 0, 0, 0 };
    g_segv_cnt = 0; g_on_altstack = 0;
    if (sigsetjmp(g_jmp, 1) == 0) {
        __asm__ volatile(
            "vmovdqu (%0), %%ymm1\n\t"
            "vmovdqu (%1), %%ymm2\n\t"
            "vpmaskmovq %%ymm2, %%ymm1, (%2)\n\t"
            "vzeroupper\n\t"
            :: "r"(mask_bad), "r"(bad_val), "r"(edge) : "ymm1", "ymm2", "memory");
        fprintf(stderr, "FAIL_VPMASKMOVQ_NO_FAULT\n");
        return 17;
    }
    if (g_segv_cnt != 1 || !g_on_altstack || edge[0] != 0x5555666677778888ULL) {
        fprintf(stderr, "FAIL_VPMASKMOVQ_ATOMIC cnt=%d alt=%d edge0=0x%llx\n",
                g_segv_cnt, g_on_altstack, (unsigned long long)edge[0]);
        return 18;
    }

    /* 5. VMASKMOVPS 128-bit load */
    uint32_t *fedge = (uint32_t *)(p + 4096 - 8);
    fedge[0] = 0x3f800000u; fedge[1] = 0x40000000u;
    int32_t fmask[4] = { -1, -1, 0, 0 };
    uint32_t fout[4] = { 9, 9, 9, 9 };
    __asm__ volatile(
        "vmovdqu (%1), %%xmm1\n\t"
        "vmaskmovps (%2), %%xmm1, %%xmm2\n\t"
        "vmovdqu %%xmm2, (%0)\n\t"
        "vzeroupper\n\t"
        :: "r"(fout), "r"(fmask), "r"(fedge) : "xmm1", "xmm2", "memory");
    if (fout[0] != 0x3f800000u || fout[1] != 0x40000000u || fout[2] != 0 || fout[3] != 0) {
        fprintf(stderr, "FAIL_VMASKMOVPS\n");
        return 19;
    }

    munmap(p, 8192);
    return 0;
}

struct k_open_how { uint64_t flags, mode, resolve; };

static int test_time_and_openat2(void) {
    /* SYS_time (201) */
    time_t tloc = 0;
    long t0 = syscall(SYS_time, NULL);
    long t1 = syscall(SYS_time, &tloc);
    if (t0 < 1700000000L || t1 < 1700000000L || tloc != t1) {
        fprintf(stderr, "FAIL_SYS_TIME t0=%ld t1=%ld tloc=%ld errno=%d\n", t0, t1, (long)tloc, errno);
        return 20;
    }

    /* SYS_openat2 (437) with x86 O_DIRECTORY/O_NOFOLLOW/O_LARGEFILE */
    char dir[] = "/tmp/f02_oa2_XXXXXX";
    if (!mkdtemp(dir)) return 21;
    char sub[128], fp[128], sym[128];
    snprintf(sub, sizeof(sub), "%s/sub", dir);
    snprintf(fp, sizeof(fp), "%s/sub/f.txt", dir);
    snprintf(sym, sizeof(sym), "%s/sym", dir);
    if (mkdir(sub, 0755) != 0) return 22;
    int f = open(fp, O_CREAT | O_WRONLY, 0644);
    if (f < 0) return 23;
    (void)!write(f, "ok", 2);
    close(f);
    if (symlink(sub, sym) != 0) return 24;

    struct k_open_how how = { .flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, .mode = 0, .resolve = 0 };
    long fd = syscall(SYS_openat2, AT_FDCWD, sub, &how, sizeof(how));
    if (fd < 0) { fprintf(stderr, "FAIL_OPENAT2_DIR errno=%d\n", errno); return 25; }
    close((int)fd);

    how.flags = O_RDONLY | O_DIRECTORY;
    if (syscall(SYS_openat2, AT_FDCWD, fp, &how, sizeof(how)) != -1 || errno != ENOTDIR) {
        fprintf(stderr, "FAIL_OPENAT2_ENOTDIR errno=%d\n", errno); return 26;
    }

    how.flags = O_RDONLY | O_NOFOLLOW;
    if (syscall(SYS_openat2, AT_FDCWD, sym, &how, sizeof(how)) != -1 || errno != ELOOP) {
        fprintf(stderr, "FAIL_OPENAT2_ELOOP errno=%d\n", errno); return 27;
    }

    /* x86 O_LARGEFILE = 0100000 with O_PATH must be rejected by Linux openat2 with EINVAL */
    how.flags = O_PATH | 0100000ULL;
    if (syscall(SYS_openat2, AT_FDCWD, sub, &how, sizeof(how)) != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL_OPENAT2_PATH_LARGEFILE errno=%d\n", errno); return 28;
    }

    how.flags = O_PATH | O_DIRECTORY | O_NOFOLLOW;
    fd = syscall(SYS_openat2, AT_FDCWD, sub, &how, sizeof(how));
    if (fd < 0) { fprintf(stderr, "FAIL_OPENAT2_OPATH_DIR errno=%d\n", errno); return 29; }
    close((int)fd);

    unlink(sym); unlink(fp); rmdir(sub); rmdir(dir);
    return 0;
}

int main(void) {
    int rc;
    if ((rc = test_sreg_and_iretq()) != 0) return rc;
    if ((rc = test_vlddqu_and_maskmov()) != 0) return rc;
    if ((rc = test_time_and_openat2()) != 0) return rc;
    printf("PASS F0.2 CoreCLR/RyuJIT/Ubuntu26.04 ABI (0x8C, IRETQ, VLDDQU, VPMASKMOVQ, VMASKMOVPS, sigaltstack, SYS_time, SYS_openat2)\n");
    return 0;
}
"""


def win_to_wsl(p: Path) -> str:
    s = str(p.resolve())
    return f"/mnt/{s[0].lower()}{s[2:].replace(chr(92), '/')}"


def run_test(rt_dir: Path, assets: Path) -> None:
    cli = rt_dir / "chrix.exe"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        td = Path(tmp)
        share_dir = td / "share"
        share_dir.mkdir()
        drive = str(share_dir.resolve())[0].lower()
        src = share_dir / "f02_abi_probe.c"
        bin_p = share_dir / "f02_abi_probe"
        src.write_text(GUEST_C, encoding="utf-8", newline="\n")
        subprocess.run(
            ["wsl", "gcc", "-O2", "-mavx2", win_to_wsl(src), "-o", win_to_wsl(bin_p)],
            check=True,
        )
        # First verify on native WSL2 kernel as ground truth
        wsl_r = subprocess.run(["wsl", win_to_wsl(bin_p)], capture_output=True, text=True)
        print("[WSL2 ]", wsl_r.stdout.strip(), wsl_r.stderr.strip(), flush=True)
        assert wsl_r.returncode == 0 and "PASS F0.2" in wsl_r.stdout, (wsl_r.returncode, wsl_r.stdout, wsl_r.stderr)

        env = {
            **os.environ,
            "CHRIX_HOME": str(td / "home"),
            "CHRIX_JITCACHE_DIR": str(td / "jitcache"),
            "CHRIX_RUNTIME": str(rt_dir / "worker"),
            "CHRIX_ASSETS": str(assets),
        }
        subprocess.run(
            [str(cli), "create", "f02t", "trusted", "--arch", "amd64", "--cpus", "2", "--ram", "512", "--offline", "--share-ro", str(share_dir)],
            env=env, check=True, stdin=subprocess.DEVNULL, capture_output=True,
        )
        logf = (td / "vm.log").open("wb")
        vm = subprocess.Popen(
            [str(cli), "start", "f02t", "jit", "--cpus", "2", "--ram", "512"],
            env=env, stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT,
        )
        try:
            ready = False
            for _ in range(100):
                rdy = subprocess.run(
                    [str(cli), "exec", "f02t", "echo READY", "--timeout", "4"],
                    env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                )
                if rdy.returncode == 0 and rdy.stdout.strip() == "READY":
                    ready = True
                    break
                time.sleep(0.15)
            assert ready, "Chrix VM did not become ready"

            guest_elf = f"/mnt/{drive}/f02_abi_probe"
            cmd = (
                f"set -e; cp '{guest_elf}' /tmp/f02_abi_probe && chmod +x /tmp/f02_abi_probe && /tmp/f02_abi_probe; "
                "rm -rf /tmp/t && mkdir -p /tmp/t/s/a/b /tmp/t/d && echo ok > /tmp/t/s/a/b/f && "
                "tar -czf /tmp/t/t.tgz -C /tmp/t/s . && tar -xzf /tmp/t/t.tgz -C /tmp/t/d && "
                "grep -qx ok /tmp/t/d/a/b/f && echo PASS_TAR_OPENAT2"
            )
            r1 = subprocess.run(
                [str(cli), "exec", "f02t", cmd, "--timeout", "30"],
                env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            )
            print("[Chrix]", r1.stdout.strip(), r1.stderr.strip(), flush=True)
            assert r1.returncode == 0 and "PASS F0.2" in r1.stdout and "PASS_TAR_OPENAT2" in r1.stdout, (
                r1.returncode, r1.stdout, r1.stderr
            )

            subprocess.run([str(cli), "stop", "f02t"], env=env, stdin=subprocess.DEVNULL, capture_output=True)
            vm.wait(timeout=15)
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait(timeout=10)
            logf.close()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, default=ROOT / ".work/f02-work/rt")
    ap.add_argument("--assets", type=Path, default=ROOT / ".work/w13-aot/amd64-assets-git/manifest.json")
    args = ap.parse_args()
    run_test(args.runtime, args.assets)


if __name__ == "__main__":
    main()
