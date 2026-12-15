#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""P5.4b Mandatory Gate: Adversarial SMP Cross-Core ASID / munmap / mprotect(PROT_READ) / fork COW Stress Test.

Tests that a vCPU (CPU 0) whose ASID slot is cached while swapped out to a decoy process (different mm/pgd)
NEVER observes stale read_tlb or write_tlb entries after CPU 1 concurrently executes:
  1. munmap + re-mmap(MAP_FIXED) at the exact same VA with new physical page & unique nonce (500 rounds)
  2. mprotect(PROT_READ) on a previously written page -> CPU 0 write MUST trap SIGSEGV 100% (200 rounds)
  3. fork() COW write-protection while CPU 0 is swapped out -> CPU 0 write after switch-back MUST trigger COW
     and NEVER corrupt child's snapshot (100 rounds)
Runs on BOTH cpus=2 and cpus=4.
"""
import argparse, json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / ".work" / "smp-asid-cow"
WORK.mkdir(parents=True, exist_ok=True)
ASSETS_DIR = ROOT / ".work" / "w13-aot" / "amd64-assets-git"
MANIFEST = json.loads((ASSETS_DIR / "manifest.json").read_text(encoding="utf-8"))
BASE_CPIO = ASSETS_DIR / MANIFEST["Initrd"]
LOWER_IMG = ASSETS_DIR / MANIFEST["Root"]
LOWER_SHA = MANIFEST["RootSha"]
OVERLAY_SRC = ROOT / ".work" / "p41-matrix" / "bench-overlay.ext4"

sys.path.insert(0, str(ROOT / "tests" / "perf-matrix"))
import run as pm

C_SRC = r'''
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile int g_phase = 0;
static volatile uint64_t g_expected = 0;
static volatile int g_segv_caught = 0;
static sigjmp_buf g_jmp;
static void *g_va = NULL;
static int g_p2d[2], g_d2p[2];

static void pin_cpu(int cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) {
        perror("sched_setaffinity");
        exit(10);
    }
}

static void segv_handler(int sig) {
    (void)sig;
    g_segv_caught = 1;
    siglongjmp(g_jmp, 1);
}

/* Force CPU 0 to switch_mm() away to decoy process and back, keeping main mm cached in CPU 0 ASID table */
static void swap_out_and_back_cpu0(void) {
    char c = 'x';
    if (write(g_p2d[1], &c, 1) != 1) { perror("write p2d"); exit(11); }
    if (read(g_d2p[0], &c, 1) != 1)  { perror("read d2p");  exit(12); }
}

/* Worker thread pinned to CPU 1 performing concurrent munmap/mmap, mprotect(PROT_READ), and fork COW */
static void *cpu1_mutator(void *arg) {
    int n_unmap = ((int *)arg)[0];
    int n_mprot = ((int *)arg)[1];
    int n_cow   = ((int *)arg)[2];
    pin_cpu(1);

    /* Phase 1: munmap + re-mmap(MAP_FIXED) while CPU 0 is swapped out in decoy */
    for (int i = 0; i < n_unmap; i++) {
        while (__atomic_load_n(&g_phase, __ATOMIC_ACQUIRE) != 1) sched_yield();
        /* Give CPU 0 a moment to be inside decoy (or race directly with switch_mm!) */
        if ((i & 3) == 0) usleep(50);
        if (munmap(g_va, 4096) != 0) { perror("munmap"); exit(20); }
        void *np = mmap(g_va, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (np != g_va) { perror("re-mmap"); exit(21); }
        uint64_t nonce = 0xA500000000000000ULL | ((uint64_t)(i + 1) << 16) | 0xBEEFULL;
        volatile uint64_t *p = (volatile uint64_t *)g_va;
        p[0] = nonce;
        p[1] = ~nonce;
        p[511] = nonce ^ 0x123456789ABCDEF0ULL;
        __atomic_store_n(&g_expected, nonce, __ATOMIC_RELEASE);
        __atomic_store_n(&g_phase, 2, __ATOMIC_RELEASE);
    }

    /* Phase 2: mprotect(PROT_READ) while CPU 0 is swapped out -> CPU 0 write MUST trap SIGSEGV */
    for (int i = 0; i < n_mprot; i++) {
        while (__atomic_load_n(&g_phase, __ATOMIC_ACQUIRE) != 11) sched_yield();
        if ((i & 3) == 0) usleep(50);
        if (mprotect(g_va, 4096, PROT_READ) != 0) { perror("mprotect RO"); exit(30); }
        __atomic_store_n(&g_phase, 12, __ATOMIC_RELEASE);
        while (__atomic_load_n(&g_phase, __ATOMIC_ACQUIRE) != 13) sched_yield();
        if (mprotect(g_va, 4096, PROT_READ | PROT_WRITE) != 0) { perror("mprotect RW"); exit(31); }
        __atomic_store_n(&g_phase, 14, __ATOMIC_RELEASE);
    }

    /* Phase 3: fork() COW write-protect while CPU 0 is swapped out -> CPU 0 write must NOT corrupt child! */
    for (int i = 0; i < n_cow; i++) {
        while (__atomic_load_n(&g_phase, __ATOMIC_ACQUIRE) != 21) sched_yield();
        uint64_t orig_val = __atomic_load_n(&g_expected, __ATOMIC_ACQUIRE);
        int c2p[2], p2c[2];
        if (pipe(c2p) || pipe(p2c)) { perror("cow pipe"); exit(40); }
        pid_t pid = fork();
        if (pid < 0) { perror("fork"); exit(41); }
        if (pid == 0) {
            /* Child: wait for parent CPU 0 to write new value, then verify OUR copy still has orig_val! */
            close(p2c[1]); close(c2p[0]);
            char ch;
            if (read(p2c[0], &ch, 1) != 1) _exit(42);
            volatile uint64_t *p = (volatile uint64_t *)g_va;
            uint64_t got0 = p[0], got1 = p[1], got511 = p[511];
            int ok = (got0 == orig_val && got1 == ~orig_val && got511 == (orig_val ^ 0x55AA55AAULL));
            char res = ok ? 'K' : 'F';
            (void)write(c2p[1], &res, 1);
            _exit(ok ? 0 : 43);
        }
        close(p2c[0]); close(c2p[1]);
        /* Tell CPU 0: fork() is complete (PTE is now COW RO), wake up and overwrite g_va! */
        __atomic_store_n(&g_phase, 22, __ATOMIC_RELEASE);
        while (__atomic_load_n(&g_phase, __ATOMIC_ACQUIRE) != 23) sched_yield();
        char go = 'G', res = 0;
        if (write(p2c[1], &go, 1) != 1) { perror("cow write"); exit(44); }
        if (read(c2p[0], &res, 1) != 1) { perror("cow read"); exit(45); }
        int st = 0;
        waitpid(pid, &st, 0);
        close(p2c[1]); close(c2p[0]);
        if (res != 'K' || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            fprintf(stderr, "FAIL_COW iter=%d res=%c status=%d\n", i, res, st);
            exit(46);
        }
        __atomic_store_n(&g_phase, 24, __ATOMIC_RELEASE);
    }
    return NULL;
}

int main(void) {
    if (pipe(g_p2d) || pipe(g_d2p)) { perror("pipe"); return 1; }
    pid_t decoy = fork();
    if (decoy < 0) { perror("decoy fork"); return 2; }
    if (decoy == 0) {
        /* Decoy process pinned to CPU 0: forces CPU 0 to switch_mm() on every token */
        pin_cpu(0);
        close(g_p2d[1]); close(g_d2p[0]);
        char c;
        volatile uint64_t dummy = 0;
        while (read(g_p2d[0], &c, 1) == 1) {
            for (int k = 0; k < 64; k++) dummy += (uint64_t)k;
            if (write(g_d2p[1], &c, 1) != 1) break;
        }
        _exit(0);
    }
    close(g_p2d[0]); close(g_d2p[1]);

    pin_cpu(0);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = segv_handler;
    sa.sa_flags = SA_NODEFER;
    if (sigaction(SIGSEGV, &sa, NULL) != 0) { perror("sigaction"); return 3; }

    g_va = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_va == MAP_FAILED) { perror("mmap"); return 4; }

    int counts[3] = { 500, 200, 100 };
    pthread_t th;
    if (pthread_create(&th, NULL, cpu1_mutator, counts) != 0) { perror("pthread_create"); return 5; }

    /* Test 1: munmap + re-mmap(MAP_FIXED) across swapped-out ASID */
    for (int i = 0; i < counts[0]; i++) {
        volatile uint64_t *p = (volatile uint64_t *)g_va;
        uint64_t oldv = 0x11110000ULL | (uint64_t)i;
        p[0] = oldv;
        p[1] = ~oldv;
        p[511] = oldv ^ 0x5555ULL;
        /* Read back to warm CPU 0 read_tlb & write_tlb for g_va */
        if (p[0] != oldv || p[511] != (oldv ^ 0x5555ULL)) { fprintf(stderr, "precheck fail\n"); return 6; }
        __atomic_store_n(&g_phase, 1, __ATOMIC_RELEASE);
        swap_out_and_back_cpu0();
        while (__atomic_load_n(&g_phase, __ATOMIC_ACQUIRE) != 2) swap_out_and_back_cpu0();
        uint64_t exp = __atomic_load_n(&g_expected, __ATOMIC_ACQUIRE);
        uint64_t g0 = p[0], g1 = p[1], g511 = p[511];
        if (g0 != exp || g1 != ~exp || g511 != (exp ^ 0x123456789ABCDEF0ULL)) {
            fprintf(stderr, "FAIL_MUNMAP_STALE iter=%d exp=%llx got=%llx/%llx/%llx\n",
                    i, (unsigned long long)exp, (unsigned long long)g0, (unsigned long long)g1, (unsigned long long)g511);
            return 7;
        }
        __atomic_store_n(&g_phase, 0, __ATOMIC_RELEASE);
    }

    /* Test 2: mprotect(PROT_READ) across swapped-out ASID -> write MUST trap SIGSEGV */
    for (int i = 0; i < counts[1]; i++) {
        volatile uint64_t *p = (volatile uint64_t *)g_va;
        uint64_t orig = 0x22220000ULL | (uint64_t)i;
        p[0] = orig; /* warm write_tlb on CPU 0! */
        if (p[0] != orig) return 8;
        __atomic_store_n(&g_phase, 11, __ATOMIC_RELEASE);
        swap_out_and_back_cpu0();
        while (__atomic_load_n(&g_phase, __ATOMIC_ACQUIRE) != 12) swap_out_and_back_cpu0();
        g_segv_caught = 0;
        if (sigsetjmp(g_jmp, 1) == 0) {
            p[0] = 0xDEADDEADULL; /* MUST FAULT! */
            fprintf(stderr, "FAIL_MPROTECT_NO_SEGV iter=%d val=%llx\n", i, (unsigned long long)p[0]);
            return 9;
        }
        if (!g_segv_caught || p[0] != orig) {
            fprintf(stderr, "FAIL_MPROTECT_CORRUPT iter=%d caught=%d val=%llx\n", i, g_segv_caught, (unsigned long long)p[0]);
            return 10;
        }
        __atomic_store_n(&g_phase, 13, __ATOMIC_RELEASE);
        while (__atomic_load_n(&g_phase, __ATOMIC_ACQUIRE) != 14) sched_yield();
    }

    /* Test 3: fork() COW across swapped-out ASID -> CPU 0 write must NOT corrupt child */
    for (int i = 0; i < counts[2]; i++) {
        volatile uint64_t *p = (volatile uint64_t *)g_va;
        uint64_t orig = 0x3333000000000000ULL | (uint64_t)(i + 1);
        p[0] = orig;
        p[1] = ~orig;
        p[511] = orig ^ 0x55AA55AAULL; /* warm write_tlb on CPU 0! */
        __atomic_store_n(&g_expected, orig, __ATOMIC_RELEASE);
        __atomic_store_n(&g_phase, 21, __ATOMIC_RELEASE);
        swap_out_and_back_cpu0();
        while (__atomic_load_n(&g_phase, __ATOMIC_ACQUIRE) != 22) swap_out_and_back_cpu0();
        /* Overwrite g_va on CPU 0: MUST fault COW onto private page, leaving child untouched! */
        uint64_t newv = 0x9999000000000000ULL | (uint64_t)(i + 1);
        p[0] = newv;
        p[1] = ~newv;
        p[511] = newv ^ 0x1111ULL;
        __atomic_store_n(&g_phase, 23, __ATOMIC_RELEASE);
        while (__atomic_load_n(&g_phase, __ATOMIC_ACQUIRE) != 24) sched_yield();
        if (p[0] != newv) { fprintf(stderr, "FAIL_COW_PARENT iter=%d\n", i); return 11; }
    }

    pthread_join(th, NULL);
    close(g_p2d[1]); close(g_d2p[0]);
    waitpid(decoy, NULL, 0);
    printf("PASS_SMP_ASID_COW munmap=%d mprotect=%d cow=%d\n", counts[0], counts[1], counts[2]);
    return 0;
}
'''

def compile_guest_bin(out_bin: Path):
    src = WORK / "smp_asid_cow.c"
    src.write_text(C_SRC, encoding="utf-8")
    wsl_src = "/mnt/c/" + str(src.resolve())[3:].replace("\\", "/")
    wsl_out = "/mnt/c/" + str(out_bin.resolve())[3:].replace("\\", "/")
    subprocess.run(["wsl", "--", "gcc", "-O2", "-Wall", "-Wextra", "-pthread", wsl_src, "-o", wsl_out], check=True)
    assert out_bin.exists()

def run_on_cpus(rt_dir: Path, guest_bin: Path, cpus: int):
    rdir = WORK / f"cow-run-{cpus}c"
    shutil.rmtree(rdir, ignore_errors=True)
    rdir.mkdir(parents=True, exist_ok=True)
    rw = rdir / "overlay.ext4"
    shutil.copyfile(OVERLAY_SRC, rw)
    share = rdir / "share"
    share.mkdir()
    shutil.copyfile(guest_bin, share / "smp_asid_cow")
    cpio = rdir / "job.cpio"
    pm.build_job_cpio(BASE_CPIO, "#!/bin/sh\nset -e\ncp /mnt/host/smp_asid_cow /tmp/smp_asid_cow\nchmod +x /tmp/smp_asid_cow\n/tmp/smp_asid_cow\n", cpio)
    job_sha = pm.sha256_file(cpio)
    env = dict(os.environ)
    env["CHRIX_HOME"] = str(rdir / "home")
    env["CHRIX_RUNTIME"] = str(rt_dir / "worker")
    env["CHRIX_NO_WARM_POOL"] = "1"
    env["CHRIX_NO_JITCACHE"] = "1"
    cmd = [
        str(rt_dir / "chrix.exe"), "boot", str(cpio), job_sha,
        "console=hvc0 rdinit=/init chrix.share=rw:host chrix.x64-stats=1",
        "512", "jit", "--arch", "amd64",
        "--lower", str(LOWER_IMG), LOWER_SHA,
        "--upper", str(rw), "--share-rw", str(share),
        "--offline", "--timeout", "120",
        "--cpus", str(cpus), "--disk-cache=unsafe",
    ]
    p = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       timeout=150, creationflags=subprocess.CREATE_NO_WINDOW)
    out = p.stdout + "\n" + p.stderr
    rw.unlink(missing_ok=True)
    if p.returncode != 0 or "PASS_SMP_ASID_COW" not in out:
        raise RuntimeError(f"SMP ASID COW FAILED on cpus={cpus} rc={p.returncode}\n{out[-2000:]}")
    line = [l for l in out.splitlines() if "PASS_SMP_ASID_COW" in l][0]
    print(f"[cpus={cpus}] {line}", flush=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime", type=Path, default=WORK / "rt-p54b")
    args = ap.parse_args()
    gbin = WORK / "smp_asid_cow"
    compile_guest_bin(gbin)
    for cpus in (2, 4):
        run_on_cpus(args.runtime, gbin, cpus)
    print("ALL SMP ASID COW GATES PASSED!", flush=True)

if __name__ == "__main__":
    main()
