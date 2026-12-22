#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""W3 Step 4 verification: Windows native multi-vCPU Linux SMP (--cpus 1 / 2 / 4) gate & scaling benchmark.

Compiles a static multi-threaded Linux ELF probe and runs it inside live Chrix guests configured
with --cpus 1, --cpus 2, and --cpus 4 (inside zero-capability AppContainer), proving:
1. Online CPU topology (`nproc`, `sysconf(_SC_NPROCESSORS_ONLN)`, `/proc/cpuinfo`) matches 1, 2, 4.
2. Concurrent 4-thread shared-memory atomics (`LOCK XADD`, `LOCK CMPXCHG`, `pthread_mutex`/futex,
   and `pipe` I/O) produce bit-exact totals with zero lost updates or deadlocks.
3. Real wall-clock parallel speedup on 4 CPU-bound threads across 1 vs 2 vs 4 vCPUs.
4. Clean shutdown (`chrix stop`) tears down all secondary Win32 vCPU threads with rc=0 and zero errors.
"""
import argparse
import contextlib
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

SMP_PROBE_C = r'''
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static int count_proc_cpuinfo(void) {
    FILE *f = fopen("/proc/cpuinfo", "r");
    if (!f) return -1;
    char line[256];
    int n = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "processor", 9) == 0) n++;
    }
    fclose(f);
    return n;
}

/* --- Check 2: Atomics + Futex/Mutex + Pipe stress --- */
static volatile uint64_t g_xadd = 0;
static volatile uint64_t g_cas = 0;
static volatile uint64_t g_xchg_sum = 0;
static uint64_t g_mutex_cnt = 0;
static pthread_mutex_t g_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_barrier_t g_bar;
static int g_pipe_fd[2];

static void *stress_worker(void *arg) {
    uint64_t tid = (uint64_t)(uintptr_t)arg;
    pthread_barrier_wait(&g_bar);

    for (int i = 0; i < 100000; i++) {
        __atomic_fetch_add(&g_xadd, 1ULL, __ATOMIC_ACQ_REL);
    }

    for (int i = 0; i < 50000; i++) {
        uint64_t cur = __atomic_load_n(&g_cas, __ATOMIC_RELAXED);
        while (!__atomic_compare_exchange_n(&g_cas, &cur, cur + 1ULL, 1, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        }
    }

    uint64_t local_xchg = 0;
    for (int i = 0; i < 10000; i++) {
        uint64_t prev = __atomic_exchange_n(&g_xchg_sum, tid + 1ULL, __ATOMIC_ACQ_REL);
        local_xchg += prev;
        pthread_mutex_lock(&g_mtx);
        g_mutex_cnt++;
        pthread_mutex_unlock(&g_mtx);
    }
    (void)local_xchg;

    uint8_t buf[64];
    memset(buf, (int)('A' + tid), sizeof(buf));
    for (int i = 0; i < 16; i++) {
        ssize_t w = write(g_pipe_fd[1], buf, sizeof(buf));
        if (w != (ssize_t)sizeof(buf)) {
            fprintf(stderr, "FAIL pipe write w=%zd\n", w);
            exit(11);
        }
    }
    return NULL;
}

/* --- Check 3: Parallel CPU-bound scaling workload --- */
static pthread_barrier_t g_scale_bar;
static uint64_t g_scale_out[4];

static void *compute_worker(void *arg) {
    int tid = (int)(intptr_t)arg;
    pthread_barrier_wait(&g_scale_bar);
    sched_yield();
    uint64_t x = 0x9e3779b97f4a7c15ULL ^ (uint64_t)(tid + 1) * 0xbf58476d1ce4e5b9ULL;
    uint64_t acc = 0;
    for (uint64_t i = 0; i < 40000000ULL; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        acc += (x * 0x2545f4914f6cdd1dULL) ^ i;
    }
    g_scale_out[tid] = acc;
    return NULL;
}

int main(int argc, char **argv) {
    int expect_cpus = argc > 1 ? atoi(argv[1]) : 1;
    long onln = sysconf(_SC_NPROCESSORS_ONLN);
    int info_cpus = count_proc_cpuinfo();
    if (onln != expect_cpus || info_cpus != expect_cpus) {
        fprintf(stderr, "FAIL topology: expect=%d onln=%ld cpuinfo=%d\n", expect_cpus, onln, info_cpus);
        return 10;
    }
    printf("SMP-TOPO=PASS cpus=%ld cpuinfo=%d\n", onln, info_cpus);

    if (pipe(g_pipe_fd) != 0) { perror("pipe"); return 12; }
    pthread_barrier_init(&g_bar, NULL, 4);
    pthread_t st[4];
    double t_s0 = now_ms();
    for (int i = 0; i < 4; i++) {
        if (pthread_create(&st[i], NULL, stress_worker, (void *)(uintptr_t)i) != 0) return 13;
    }
    for (int i = 0; i < 4; i++) pthread_join(st[i], NULL);
    double stress_ms = now_ms() - t_s0;
    pthread_barrier_destroy(&g_bar);
    close(g_pipe_fd[1]);

    uint8_t rbuf[512];
    size_t got_bytes = 0;
    for (;;) {
        ssize_t r = read(g_pipe_fd[0], rbuf, sizeof(rbuf));
        if (r <= 0) break;
        got_bytes += (size_t)r;
    }
    close(g_pipe_fd[0]);

    if (g_xadd != 400000ULL || g_cas != 200000ULL || g_mutex_cnt != 40000ULL || got_bytes != 4096) {
        fprintf(stderr, "FAIL stress: xadd=%llu cas=%llu mtx=%llu pipe=%zu\n",
                (unsigned long long)g_xadd, (unsigned long long)g_cas,
                (unsigned long long)g_mutex_cnt, got_bytes);
        return 14;
    }
    printf("SMP-STRESS=PASS xadd=%llu cas=%llu mtx=%llu pipe=%zu ms=%.2f\n",
           (unsigned long long)g_xadd, (unsigned long long)g_cas,
           (unsigned long long)g_mutex_cnt, got_bytes, stress_ms);

    pthread_barrier_init(&g_scale_bar, NULL, 4);
    pthread_t ct[4];
    double t_c0 = now_ms();
    for (int i = 0; i < 4; i++) {
        if (pthread_create(&ct[i], NULL, compute_worker, (void *)(intptr_t)i) != 0) return 15;
    }
    for (int i = 0; i < 4; i++) pthread_join(ct[i], NULL);
    double compute_ms = now_ms() - t_c0;
    pthread_barrier_destroy(&g_scale_bar);
    uint64_t chk = g_scale_out[0] ^ g_scale_out[1] ^ g_scale_out[2] ^ g_scale_out[3];
    printf("SMP-COMPUTE=PASS cpus=%d ms=%.2f checksum=%016llx\n", expect_cpus, compute_ms, (unsigned long long)chk);
    return 0;
}
'''


def win_to_wsl(p: Path) -> str:
    s = str(p.resolve())
    return f"/mnt/{s[0].lower()}{s[2:].replace(chr(92), '/')}"


def run_cli(cli: Path, env: dict, *args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    r = subprocess.run(
        [str(cli), *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"chrix {' '.join(args)} failed rc={r.returncode}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r


def run_smp_trial(cli: Path, env: dict, name: str, cpus: int, share_dir: Path, elf_name: str) -> dict:
    drive = str(share_dir)[0].lower()
    guest_elf = f"/mnt/{drive}/{elf_name}"
    proc = subprocess.Popen(
        [str(cli), "start", name, "jit", "--init", "chrix", "--cpus", str(cpus)],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    assert proc.stdout is not None
    lines: list[str] = []
    t0 = time.perf_counter()
    ready = False
    try:
        while time.perf_counter() - t0 < 45:
            ln = proc.stdout.readline()
            if not ln:
                break
            lines.append(ln.rstrip())
            if "starting distribution userspace" in ln or "CHRIX-DISTRO-ROOT" in ln:
                ready = True
                break
        if not ready:
            raise RuntimeError(f"Guest did not reach ready state for cpus={cpus}:\n" + "\n".join(lines[-40:]))
        boot_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        ex = None
        for _ in range(20):
            r = run_cli(cli, env, "exec", name, f"cp '{guest_elf}' /tmp/smp_probe && chmod +x /tmp/smp_probe && /tmp/smp_probe {cpus}", check=False, timeout=120)
            if r.returncode == 0 or "SMP-" in r.stdout or "FAIL " in r.stderr:
                ex = r
                break
            time.sleep(0.5)
        if ex is None or ex.returncode != 0:
            raise RuntimeError(f"SMP probe failed (cpus={cpus}) rc={ex.returncode if ex else 'none'}\nSTDOUT:\n{ex.stdout if ex else ''}\nSTDERR:\n{ex.stderr if ex else ''}")

        nproc_out = run_cli(cli, env, "exec", name, "nproc", timeout=30).stdout.strip()
        if nproc_out != str(cpus):
            raise RuntimeError(f"nproc mismatch for cpus={cpus}: got '{nproc_out}'")

        run_cli(cli, env, "stop", name, timeout=30)
        rest = proc.stdout.read()
        lines.extend(rest.splitlines())
        vm_rc = proc.wait(timeout=20)
    finally:
        if proc.poll() is None:
            run_cli(cli, env, "stop", name, check=False, timeout=15)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    full_vm_log = "\n".join(lines)
    if vm_rc != 0:
        raise RuntimeError(f"VM shutdown rc={vm_rc} for cpus={cpus}:\n{full_vm_log[-1500:]}")
    if "[chrix-smp] secondary error" in full_vm_log:
        raise RuntimeError(f"Secondary vCPU error in cpus={cpus}:\n{full_vm_log[-1500:]}")

    out = ex.stdout
    m_st = re.search(r"SMP-STRESS=PASS xadd=(\d+) cas=(\d+) mtx=(\d+) pipe=(\d+) ms=([0-9.]+)", out)
    m_cp = re.search(r"SMP-COMPUTE=PASS cpus=(\d+) ms=([0-9.]+) checksum=([0-9a-f]+)", out)
    if "SMP-TOPO=PASS" not in out or not m_st or not m_cp:
        raise RuntimeError(f"SMP probe output incomplete for cpus={cpus}:\n{out}")

    dev_line = next((l for l in lines if l.startswith("[devices] ")), "")
    dev_json = json.loads(dev_line[len("[devices] "):]) if dev_line else {}
    return {
        "cpus": cpus,
        "nproc": int(nproc_out),
        "bootMs": boot_ms,
        "stressMs": float(m_st.group(5)),
        "computeMs": float(m_cp.group(2)),
        "checksum": m_cp.group(3),
        "vmRc": vm_rc,
        "devices": {k: dev_json.get(k) for k in ("rc", "cpus", "retired", "compiled", "aotSteps", "handoffs")},
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cli", type=Path, default=ROOT / ".work/wave0-20261209/runtime/chrix.exe")
    ap.add_argument("--worker", type=Path, default=ROOT / ".work/wave0-20261209/runtime/worker")
    ap.add_argument("--assets", type=Path, default=ROOT / ".work/native-amd64-20261208/locked-workbench/manifest.json")
    ap.add_argument("--report", type=Path, default=None)
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="chrix-smp-") as tmp, contextlib.ExitStack() as cleanup:
        td = Path(tmp)
        # A detached daemon may still hold the private home lease after the last
        # CLI call. Drain it before TemporaryDirectory starts removing files.
        def drain_daemon():
            lease = td / 'home' / '.chrixd.lock'
            deadline = time.monotonic() + 12
            while lease.exists():
                if time.monotonic() >= deadline:
                    raise TimeoutError(f'private daemon did not release {lease}')
                time.sleep(0.1)
        cleanup.callback(drain_daemon)
        share_dir = td / "share"
        share_dir.mkdir()
        src = share_dir / "smp_probe.c"
        elf = share_dir / "smp_probe"
        src.write_text(SMP_PROBE_C, encoding="utf-8", newline="\n")

        cc = subprocess.run(
            ["wsl", "--", "bash", "-lc", f"gcc -static -O2 -pthread -Wall -Werror '{win_to_wsl(src)}' -o '{win_to_wsl(elf)}'"],
            capture_output=True, text=True, timeout=60,
        )
        if cc.returncode != 0:
            raise RuntimeError(f"WSL gcc failed ({cc.returncode}):\n{cc.stdout}\n{cc.stderr}")

        env = {
            **os.environ,
            "CHRIX_HOME": str(td / "home"),
            "CHRIX_DAEMON_IDLE_SECONDS": "1",
            "CHRIX_PIPE": "chrix-smp-" + os.urandom(12).hex(),
            "CHRIX_RUNTIME": str(args.worker.resolve()),
            "CHRIX_ASSETS": str(args.assets.resolve()),
        }
        run_cli(args.cli, env, "create", "smptest", "restricted", "--arch", "amd64", "--offline", "--cache", str(share_dir))

        trials = {}
        for cpus in (1, 2, 4):
            res = run_smp_trial(args.cli, env, "smptest", cpus, share_dir, elf.name)
            trials[cpus] = res
            print(f"PASS SMP cpus={cpus}: nproc={res['nproc']} stress={res['stressMs']}ms compute={res['computeMs']}ms chk={res['checksum']} vmRc={res['vmRc']}")

        # Checksums must be bit-identical across 1, 2, 4 vCPUs!
        chks = {trials[c]["checksum"] for c in (1, 2, 4)}
        if len(chks) != 1:
            raise RuntimeError(f"Checksum mismatch across SMP counts: {chks}")

        s2 = round(trials[1]["computeMs"] / trials[2]["computeMs"], 2)
        s4 = round(trials[1]["computeMs"] / trials[4]["computeMs"], 2)
        print(f"SMP Scaling: 1c={trials[1]['computeMs']}ms -> 2c={trials[2]['computeMs']}ms ({s2}x) -> 4c={trials[4]['computeMs']}ms ({s4}x)")
        if s2 < 1.35 or s4 < 2.0:
            raise RuntimeError(f"Insufficient SMP scaling: 2c={s2}x (need >=1.35x), 4c={s4}x (need >=2.0x)")

        report = {
            "ok": True,
            "probeSha256": hashlib.sha256(elf.read_bytes()).hexdigest(),
            "trials": {str(k): v for k, v in trials.items()},
            "speedup2c": s2,
            "speedup4c": s4,
        }
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"PASS W3 Step 4 native multi-vCPU SMP gate: 1/2/4 vCPU topology, 4-thread atomics+futex+pipe exactness, {s2}x (2c) / {s4}x (4c) speedup, and clean teardown verified!")


if __name__ == "__main__":
    main()
