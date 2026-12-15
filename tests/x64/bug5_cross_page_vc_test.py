#!/usr/bin/env python3
"""Regression test for Bug #5 (cross-page instruction stamping stale vc_pre / XMM2 corruption)."""
from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

GUEST_C = r"""
#include <stdint.h>

typedef uint32_t (*gadget_fn)(const uint8_t *a, const uint8_t *b, uint8_t *out_xmm);

static long sys1(long nr, long a1) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
    return ret;
}
static long sys2(long nr, long a1, long a2) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return ret;
}
static long sys3(long nr, long a1, long a2, long a3) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return ret;
}
static long sys6(long nr, long a1, long a2, long a3, long a4, long a5, long a6) {
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8  __asm__("r8")  = a5;
    register long r9  __asm__("r9")  = a6;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}

static void puts_str(const char *s) {
    long n = 0;
    while (s[n]) n++;
    (void)sys3(1 /* SYS_write */, 1, (long)s, n);
}

static void *xmemset(void *p, int c, uint64_t n) {
    uint8_t *d = (uint8_t *)p;
    for (uint64_t i = 0; i < n; i++) d[i] = (uint8_t)c;
    return p;
}

static void xmemcpy(void *dst, const void *src, uint64_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (uint64_t i = 0; i < n; i++) d[i] = s[i];
}

static int xmemcmp(const void *a, const void *b, uint64_t n) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
    for (uint64_t i = 0; i < n; i++) if (pa[i] != pb[i]) return 1;
    return 0;
}

static uint32_t ref_eval(const uint8_t a[16], const uint8_t b[16],
                         uint8_t exp0[16], uint8_t exp1[16], uint8_t exp2[16]) {
    uint8_t sh[16];
    xmemset(sh, 0, sizeof(sh));
    xmemcpy(sh + 7, a, 9);
    xmemcpy(exp1, b, 16);
    for (int i = 0; i < 16; i++) {
        exp0[i] = (b[i] == 0) ? 0xFFu : 0u;
        uint8_t eq = (sh[i] == b[i]) ? 0xFFu : 0u;
        exp2[i] = (uint8_t)(eq - exp0[i]);
    }
    uint32_t mask = 0;
    for (int i = 0; i < 16; i++) {
        if (exp2[i] & 0x80u) mask |= (1u << i);
    }
    return mask;
}

__attribute__((naked)) void _start(void) {
    __asm__ volatile(
        "andq $-16, %rsp\n"
        "call c_main\n"
        "movq %rax, %rdi\n"
        "movl $231, %eax\n"
        "syscall\n"
    );
}

int c_main(void) {
    /* PROT_READ(1)|PROT_WRITE(2)|PROT_EXEC(4)=7, MAP_PRIVATE(2)|MAP_ANONYMOUS(0x20)=0x22 */
    long addr = sys6(9 /* SYS_mmap */, 0, 8192, 7, 0x22, -1, 0);
    if (addr < 0 && addr > -4096) return 2;
    uint8_t *code = (uint8_t *)addr;

    static const uint8_t gadget[] = {
        0x66, 0x0f, 0xef, 0xc0,                   /* pxor xmm0, xmm0 */
        0x66, 0x0f, 0x6f, 0x17,                   /* movdqa xmm2, [rdi] */
        0x66, 0x0f, 0x6f, 0x0e,                   /* movdqa xmm1, [rsi] */
        0x66, 0x0f, 0x74, 0xc1,                   /* pcmpeqb xmm0, xmm1 */
        0x66, 0x0f, 0x73, 0xfa, 0x07,             /* pslldq xmm2, 7 */
        0x66, 0x0f, 0x74, 0xd1,                   /* pcmpeqb xmm2, xmm1 */
        0x66, 0x0f, 0xf8, 0xd0,                   /* psubb xmm2, xmm0 */
        0x66, 0x44, 0x0f, 0xd7, 0xc2,             /* pmovmskb r8d, xmm2 (0xffd..0x1002 crosses page boundary!) */
        0xf3, 0x0f, 0x7f, 0x02,                   /* movdqu [rdx], xmm0 */
        0xf3, 0x0f, 0x7f, 0x4a, 0x10,             /* movdqu [rdx+16], xmm1 */
        0xf3, 0x0f, 0x7f, 0x52, 0x20,             /* movdqu [rdx+32], xmm2 */
        0x44, 0x89, 0xc0,                         /* mov eax, r8d */
        0xc3                                      /* ret */
    };
    xmemset(code, 0xCC, 8192);
    xmemcpy(code + 0xfe0, gadget, sizeof(gadget));
    gadget_fn fn = (gadget_fn)(code + 0xfe0);

    for (int iter = 0; iter < 64; iter++) {
        long paddr = sys6(9 /* SYS_mmap */, 0, 4096, 3 /* RW */, 0x22, -1, 0);
        if (paddr < 0 && paddr > -4096) return 3;
        uint8_t *pg = (uint8_t *)paddr;
        uint8_t *a = pg;
        uint8_t *b = pg + 16;
        for (int i = 0; i < 16; i++) {
            a[i] = (uint8_t)(((iter * 37 + i * 13) & 0x7F) | 1);
            b[i] = (i == (iter % 15)) ? 0 : (uint8_t)((i >= 7) ? a[i - 7] : (iter + i));
        }

        /* Flip page 2 generation via mprotect RW -> RX to force cold_cross_tramp on cross-page pmovmskb. */
        if (sys3(10 /* SYS_mprotect */, (long)(code + 4096), 4096, 3) != 0) return 4;
        code[0x1800] = (uint8_t)iter;
        if (sys3(10 /* SYS_mprotect */, (long)(code + 4096), 4096, 5) != 0) return 5;

        uint8_t got[48], exp0[16], exp1[16], exp2[16];
        xmemset(got, 0xAA, sizeof(got));
        uint32_t got_mask = fn(a, b, got);
        uint32_t exp_mask = ref_eval(a, b, exp0, exp1, exp2);
        if (got_mask != exp_mask ||
            xmemcmp(got, exp0, 16) != 0 ||
            xmemcmp(got + 16, exp1, 16) != 0 ||
            xmemcmp(got + 32, exp2, 16) != 0) {
            puts_str("FAIL cross-page vc_pre\n");
            return 1;
        }
        (void)sys2(11 /* SYS_munmap */, (long)pg, 4096);
    }
    (void)sys2(11 /* SYS_munmap */, (long)code, 8192);
    puts_str("PASS cross-page vc_pre + mprotect gen-flip (64 iters)\n");
    return 0;
}
"""


def win_to_wsl(p: Path) -> str:
    s = p.resolve().as_posix()
    return f"/mnt/{s[0].lower()}{s[2:]}"


def run_test(rt_dir: Path, assets: Path, bundle_ip_check: bool) -> None:
    cli = rt_dir / "chrix.exe"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        td = Path(tmp)
        share_dir = td / "share"
        share_dir.mkdir()
        drive = str(share_dir.resolve())[0].lower()
        src = share_dir / "bug5_probe.c"
        bin_p = share_dir / "bug5_probe"
        src.write_text(GUEST_C, encoding="utf-8", newline="\n")
        subprocess.run(
            ["wsl", "gcc", "-O2", "-nostdlib", "-static", "-s", "-fno-asynchronous-unwind-tables",
             "-fcf-protection=none", win_to_wsl(src), "-o", win_to_wsl(bin_p)],
            check=True,
        )

        env = {
            **os.environ,
            "CHRIX_HOME": str(td / "home"),
            "CHRIX_RUNTIME": str(rt_dir / "worker"),
            "CHRIX_ASSETS": str(assets),
        }
        subprocess.run(
            [str(cli), "create", "b5", "trusted", "--arch", "amd64", "--cpus", "1", "--ram", "512", "--cache", str(share_dir)],
            env=env, check=True, stdin=subprocess.DEVNULL, capture_output=True,
        )
        logf = (td / "vm.log").open("wb")
        vm = subprocess.Popen(
            [str(cli), "start", "b5", "jit", "--cpus", "1", "--ram", "512"],
            env=env, stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT,
        )
        try:
            for _ in range(100):
                rdy = subprocess.run(
                    [str(cli), "exec", "b5", "echo READY", "--timeout", "4"],
                    env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                )
                if rdy.returncode == 0 and rdy.stdout.strip() == "READY":
                    break
                time.sleep(0.15)

            guest_elf = f"/mnt/{drive}/bug5_probe"
            r1 = subprocess.run(
                [str(cli), "exec", "b5", f"cp '{guest_elf}' /tmp/bug5_probe && chmod +x /tmp/bug5_probe && /tmp/bug5_probe", "--timeout", "30"],
                env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            )
            print(r1.stdout.strip(), r1.stderr.strip(), flush=True)
            assert r1.returncode == 0 and "PASS cross-page vc_pre" in r1.stdout, (r1.returncode, r1.stdout, r1.stderr)

            if bundle_ip_check:
                ip_cmd = (
                    "set -e; for i in $(seq 1 50); do "
                    "/sbin/ip -4 -o addr show | grep -q 127.0.0.1; "
                    "done; echo PASS_IP_50"
                )
                r2 = subprocess.run(
                    [str(cli), "exec", "b5", ip_cmd, "--timeout", "30"],
                    env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                )
                print(r2.stdout.strip(), r2.stderr.strip(), flush=True)
                assert r2.returncode == 0 and "PASS_IP_50" in r2.stdout, (r2.returncode, r2.stdout, r2.stderr)

            subprocess.run([str(cli), "stop", "b5"], env=env, stdin=subprocess.DEVNULL, capture_output=True)
            vm.wait(timeout=15)
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait(timeout=10)
            logf.close()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, default=ROOT / ".work/p32-rt")
    ap.add_argument("--assets", type=Path, default=ROOT / ".work/w13-aot/amd64-assets-git/manifest.json")
    ap.add_argument("--no-ip", action="store_true", help="Skip /sbin/ip Ubuntu loop (for minimal initramfs images)")
    args = ap.parse_args()
    run_test(args.runtime, args.assets, bundle_ip_check=not args.no_ip)


if __name__ == "__main__":
    main()
