#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""P4.1 Non-npm CPU & I/O Performance Benchmark Matrix.

Reproducible, self-verifying benchmark suite covering four non-npm domains:
  1. Vector / FP / FMA3 / F16C / x87 (pm_vec)
  2. Crypto / Hash / Compression (pm_crypto: OpenSSL 3 AES-256-GCM & SHA-256, SSE4.2 CRC32C, libz, libzstd)
  3. Static C Compilation (GCC 15 cc1 -O2 at 1c/2c/4c/8c), High R8-R15 / Branch Pressure, & SQLite 3
  4. Memory Copy/Fill (glibc memcpy/memset + explicit REP MOVSB/STOSB) & 9P --share-rw I/O

Every benchmark:
  - Executes the EXACT same Linux x86-64 ELF binary (and cc1 + 16 C units) in Chrix and WSL2.
  - Verifies exit code == 0 and exact bit-level output digest against the WSL2 reference oracle.
  - Collects >= 1 warmup + N measured rounds (default 3) for:
      * WSL2 native reference (plus WSL2 /mnt/c DrvFs 9P reference for 9P benchmarks)
      * Chrix Cold jitcache (CHRIX_NO_JITCACHE=1)
      * Chrix Warm jitcache (1 cache-fill warmup into isolated CHRIX_JITCACHE_DIR + N warm boots)
  - Collects per-benchmark telemetry (chrix.x64-stats=1) on both cold and warm jitcache:
      * AOT/DynJIT coverage (compiled/retired, aotSteps/steps)
      * AOT_EXIT_FALLBACK counts (aotPosFb + aotZeroFb, aotFb, aotSkipRej, topAotFb)
      * DynJIT compiles, code cache KB, flushes, oneMs, aotWalks, aotMs
      * W0 execution envelope: execution-layer instruction counts, exit reason
        counts (SMC/MARKCODE/FALLBACK/FAULT/SYSCALL/BUDGET), aot_sync_context
        count and per-page SMC counts (validated against real-evidence rules)
  - Retains ALL failed samples verbatim in the JSON report and exits non-zero on any failure.
"""
import argparse
import hashlib
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from host_info import collect_environment
from pair_stats import paired_summary
from telemetry import parse_chrix_telemetry, validate_telemetry as validate_execution_telemetry

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
SRC_DIR = HERE / "src"

DEFAULT_RUNTIME = ROOT / ".work" / "p32-rt"
ADMIN_OPT_IN = False
KEEP_LOG = False
DEFAULT_ASSETS = ROOT / ".work" / "w13-aot" / "amd64-assets-git" / "manifest.json"
DEFAULT_WORK = ROOT / ".work" / "p41-matrix"
DEFAULT_DISTRO = "Ubuntu-26.04"
EXPECTED_P32_AOT_SHA = "87112711ebfb651b6ad9762d76dfca564b27e0cf3a5f4649b50845e3a1b4dd91"
STATES = ("cold", "warm", "persistent", "io-steady")
G5_TARGET_RATIO = 2.0
# G5 is a ladder, not a single npm <= 2.0 switch: tier1 <= 29x (TCG parity),
# tier2 <= 10x, tier3 <= 5x, target <= 2.0x.  Reports never claim G5 verified.
G5_LADDER = {"tier1": 29.0, "tier2": 10.0, "tier3": 5.0, "target": G5_TARGET_RATIO}


def sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def win_to_wsl(p: Path) -> str:
    s = str(p.resolve())
    return f"/mnt/{s[0].lower()}{s[2:].replace(chr(92), '/')}"


def run_wsl(distro: str, cmd: str, timeout: int = 300, check: bool = True) -> subprocess.CompletedProcess:
    r = subprocess.run(
        ["wsl", "-d", distro, "--exec", "bash", "-c", cmd],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if check and r.returncode != 0:
        raise RuntimeError(
            f"WSL command failed (rc={r.returncode}):\n--- STDOUT ---\n{r.stdout[-2000:]}\n--- STDERR ---\n{r.stderr[-2000:]}"
        )
    return r


def make_newc_cpio(entries: list[tuple[str, int, bytes]]) -> bytes:
    """Build a minimal SVR4 newc cpio archive terminated by TRAILER!!! padded to 512 B."""
    out = bytearray()
    ino = 9001

    def add(name: str, mode: int, data: bytes) -> None:
        nonlocal ino
        nb = name.encode("ascii") + b"\x00"
        hdr = (
            f"070701{ino:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(data):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(nb):08x}{0:08x}"
        ).encode("ascii")
        ino += 1
        out.extend(hdr)
        out.extend(nb)
        if len(out) % 4:
            out.extend(b"\x00" * (4 - (len(out) % 4)))
        out.extend(data)
        if len(out) % 4:
            out.extend(b"\x00" * (4 - (len(out) % 4)))

    for name, mode, data in entries:
        add(name, mode, data)
    add("TRAILER!!!", 0, b"")
    if len(out) % 512:
        out.extend(b"\x00" * (512 - (len(out) % 512)))
    return bytes(out)


def build_job_cpio(base_cpio: Path, job_script: str, out_path: Path) -> tuple[Path, str]:
    base = base_cpio.read_bytes()
    if len(base) % 4:
        base += b"\x00" * (4 - (len(base) % 4))
    suffix = make_newc_cpio([("job", 0o100755, job_script.encode("utf-8"))])
    blob = base + suffix
    out_path.write_bytes(blob)
    return out_path, hashlib.sha256(blob).hexdigest()


def generate_c_units(dst_dir: Path, count: int = 16) -> None:
    """Generate `count` deterministic, header-free, non-trivial C translation units for GCC cc1 -O2."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    for idx in range(count):
        salt = (idx + 1) * 0x9E3779B9
        # Varied real compiler patterns: switch/CFG, SSA loops, struct bitfields, pointer-chasing,
        # unrolled matrix/hash kernels, recursive/iterative state machines.
        code = f"""/* Auto-generated deterministic P4.1 C compilation unit u{idx:02d}.c */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;

struct Node_{idx} {{
    u32 key;
    u32 flags;
    u64 val;
    struct Node_{idx} *next;
    struct Node_{idx} *alt;
}};

struct State_{idx} {{
    u64 reg[16];
    u32 pc;
    u32 sp;
    u32 status;
    u32 pad;
}};

static inline u64 rotl_{idx}(u64 x, unsigned k) {{
    return (x << (k & 63u)) | (x >> ((64u - k) & 63u));
}}

__attribute__((noinline))
u64 mix_block_{idx}(const u64 *in, u64 *out, u32 n, u64 seed) {{
    u64 a = seed ^ {salt}ULL;
    u64 b = seed + {salt * 3}ULL;
    u64 c = rotl_{idx}(seed, {(idx % 17) + 5}u);
    u64 d = ~seed ^ {salt * 7}ULL;
    for (u32 i = 0; i < n; i++) {{
        u64 v = in[i];
        a += v ^ rotl_{idx}(b, 13u);
        b ^= (a * 6364136223846793005ULL) + c;
        c += rotl_{idx}(d ^ v, 29u);
        d ^= (c + a) * 0x9e3779b97f4a7c15ULL;
        if ((v & 7u) == {(idx & 7)}u) {{
            a ^= d >> 11;
            b += c << 3;
        }} else if ((v & 3u) == 1u) {{
            c ^= a >> 7;
            d -= b;
        }} else {{
            a += b ^ c;
            d = rotl_{idx}(d, 19u);
        }}
        out[i] = a ^ b ^ c ^ d;
    }}
    return a + b + c + d;
}}

__attribute__((noinline))
u64 eval_vm_{idx}(struct State_{idx} *st, const u8 *code, u32 len) {{
    u64 acc = {salt}ULL;
    for (u32 i = 0; i < len; i++) {{
        u8 op = code[i];
        u32 rd = op & 15u;
        u32 rs = (op >> 4) & 15u;
        switch ((op + {idx}u) & 15u) {{
            case 0:  st->reg[rd] += st->reg[rs] ^ acc; break;
            case 1:  st->reg[rd] -= st->reg[rs] + i; break;
            case 2:  st->reg[rd] ^= rotl_{idx}(st->reg[rs], rd + 1u); break;
            case 3:  st->reg[rd] *= (st->reg[rs] | 1ULL); break;
            case 4:  st->reg[rd] = (st->reg[rd] >> 3) ^ (st->reg[rs] << 5); break;
            case 5:  if (st->reg[rd] < st->reg[rs]) st->reg[rd] += acc; else st->reg[rd] ^= acc; break;
            case 6:  st->reg[rd] = (st->reg[rd] & 0xffffffffULL) * (st->reg[rs] & 0xffffffffULL); break;
            case 7:  st->reg[rd] += st->reg[(rs + 3u) & 15u] - st->reg[(rd + 7u) & 15u]; break;
            case 8:  st->reg[rd] = rotl_{idx}(st->reg[rd] + st->reg[rs], 17u); break;
            case 9:  st->reg[rd] ^= (acc >> (rs & 31u)) + {idx + 17}ULL; break;
            case 10: st->reg[rd] += (st->reg[rs] & 255u) * {idx * 13 + 3}ULL; break;
            case 11: st->reg[rd] = ~(st->reg[rd] ^ st->reg[rs]); break;
            case 12: st->status ^= (u32)(st->reg[rd] >> 32); st->reg[rd] += st->status; break;
            case 13: st->reg[rd] ^= st->reg[(rd + 1u) & 15u] + st->reg[(rs + 5u) & 15u]; break;
            case 14: st->reg[rd] = (st->reg[rd] + 1ULL) ^ (st->reg[rs] >> 1); break;
            default: acc ^= st->reg[rd] + st->reg[rs]; break;
        }}
        acc = rotl_{idx}(acc ^ st->reg[rd], 7u) + i;
    }}
    return acc ^ st->reg[0] ^ st->reg[15];
}}

__attribute__((noinline))
void mat_mul_{idx}(const double *A, const double *B, double *C, int n) {{
    for (int i = 0; i < n; i++) {{
        for (int j = 0; j < n; j++) {{
            double s0 = 0.0, s1 = 0.0;
            int k = 0;
            for (; k + 1 < n; k += 2) {{
                s0 += A[i * n + k] * B[k * n + j];
                s1 += A[i * n + k + 1] * B[(k + 1) * n + j];
            }}
            if (k < n) s0 += A[i * n + k] * B[k * n + j];
            C[i * n + j] = s0 + s1 + (double){idx} * 0.001;
        }}
    }}
}}

__attribute__((noinline))
u64 graph_walk_{idx}(struct Node_{idx} *head, u32 limit) {{
    u64 sum = 0;
    struct Node_{idx} *cur = head;
    for (u32 step = 0; step < limit && cur != 0; step++) {{
        sum += cur->val ^ ((u64)cur->key << 16);
        if ((cur->flags ^ step) & 1u) {{
            cur->val = rotl_{idx}(cur->val + sum, 9u);
            cur = cur->next;
        }} else {{
            cur->flags ^= (u32)(sum & 0xffu);
            cur = cur->alt ? cur->alt : cur->next;
        }}
    }}
    return sum;
}}

__attribute__((noinline))
u32 lz_scan_{idx}(const u8 *buf, u32 len, u16 *htab, u32 hmask) {{
    u32 matches = 0;
    for (u32 p = 0; p + 4u < len; p++) {{
        u32 v = (u32)buf[p] | ((u32)buf[p + 1] << 8) | ((u32)buf[p + 2] << 16) | ((u32)buf[p + 3] << 24);
        u32 h = ((v * 2654435761u) >> 18) & hmask;
        u32 prev = htab[h];
        htab[h] = (u16)(p & 0xffffu);
        if (prev < p && (p - prev) < 4096u) {{
            u32 ml = 0;
            while (ml < 64u && p + ml < len && buf[prev + ml] == buf[p + ml]) ml++;
            if (ml >= 4u) {{
                matches += ml;
                p += ml - 1u;
            }}
        }}
    }}
    return matches;
}}

__attribute__((noinline))
void sort_u32_{idx}(u32 *a, u32 n) {{
    for (u32 gap = n >> 1; gap > 0; gap >>= 1) {{
        for (u32 i = gap; i < n; i++) {{
            u32 tmp = a[i];
            u32 j = i;
            while (j >= gap && a[j - gap] > tmp) {{
                a[j] = a[j - gap];
                j -= gap;
            }}
            a[j] = tmp;
        }}
    }}
}}
"""
        # Add 6 distinct unrolled specialized helper functions per TU so cc1 does realistic O2 work
        extra = []
        for fn_i in range(6):
            k1 = (idx * 31 + fn_i * 17 + 7) & 63
            k2 = (idx * 13 + fn_i * 29 + 11) & 63
            extra.append(f"""
__attribute__((noinline))
u64 poly_kernel_{idx}_{fn_i}(const u64 *xs, u32 n, u64 init) {{
    u64 r0 = init ^ {k1 + 1}ULL, r1 = init + {k2 + 3}ULL, r2 = ~init, r3 = init * 3ULL;
    u64 r4 = r0 ^ r1, r5 = r2 + r3, r6 = r0 + r3, r7 = r1 ^ r2;
    for (u32 i = 0; i < n; i++) {{
        u64 x = xs[i];
        r0 = rotl_{idx}(r0 + x, {(k1 % 29) + 1}u) ^ r4;
        r1 = (r1 * {2 * fn_i + 3}ULL) + (x >> 3) + r5;
        r2 ^= rotl_{idx}(r2 - x, {(k2 % 23) + 2}u) + r6;
        r3 += (r0 ^ r1) + (r7 >> 5);
        r4 ^= r2 + (x * {fn_i + 5}ULL);
        r5 = rotl_{idx}(r5 ^ r3, 11u) + r0;
        r6 -= r4 ^ (r1 >> 7);
        r7 ^= (r5 + r6) * 0x2545f4914f6cdd1dULL;
        if ((r0 ^ r7) & (1ULL << {(fn_i + idx) & 15})) {{
            u64 t = r1; r1 = r6 ^ r2; r6 = t + r3;
        }}
    }}
    return r0 ^ r1 ^ r2 ^ r3 ^ r4 ^ r5 ^ r6 ^ r7;
}}
""")
        (dst_dir / f"u{idx:02d}.c").write_text(code + "".join(extra), encoding="utf-8", newline="\n")


def build_artifacts(work_dir: Path, distro: str) -> dict:
    """Build ELF binaries in WSL2, verify emitted x86-64-v3/FMA/F16C/x87/REP instructions,
    stage GCC 15 cc1 + 4 libs + 16 C units, and create bench-overlay.ext4."""
    stage = work_dir / "stage"
    bin_dir = stage / "upper" / "opt" / "pm"
    lib_dir = bin_dir / "lib"
    csrc_dir = bin_dir / "src"
    (stage / "work").mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)
    lib_dir.mkdir(parents=True, exist_ok=True)
    generate_c_units(csrc_dir, 16)

    w_src = win_to_wsl(SRC_DIR)
    w_bin = win_to_wsl(bin_dir)
    w_lib = win_to_wsl(lib_dir)
    w_stage = win_to_wsl(stage)
    overlay = work_dir / "bench-overlay.ext4"
    w_ov = win_to_wsl(overlay)

    build_sh = f"""set -euo pipefail
gcc -O3 -march=x86-64-v3 -mfma -mf16c -mavx2 "{w_src}/pm_vec.c" -o "{w_bin}/pm_vec" -lm
gcc -O3 -march=x86-64-v3 -msse4.2 "{w_src}/pm_crypto.c" -o "{w_bin}/pm_crypto" -ldl
gcc -O2 -march=x86-64-v3 "{w_src}/pm_cpu_db.c" -o "{w_bin}/pm_cpu_db" -ldl
gcc -O3 -march=x86-64-v3 "{w_src}/pm_mem_io.c" -o "{w_bin}/pm_mem_io"
gcc -O2 "{w_src}/pm_compile.c" -o "{w_bin}/pm_compile"

# Verify target instructions were genuinely emitted (never silently optimized away)
# Avoid piping large variables to `grep -q` under `set -o pipefail` (SIGPIPE 141).
TMP_ASM=$(mktemp -d)
trap 'rm -rf "$TMP_ASM"' EXIT
objdump -d "{w_bin}/pm_vec" > "$TMP_ASM/vec.asm"
for insn in vfmadd231ps vfmadd231pd vfmaddsub231pd vperm2f128 vperm2i128 vpermq vpblendd vmovmskps vtestps vcvtps2ph vcvtph2ps fldt fmulp; do
  grep -q "\\b$insn\\b" "$TMP_ASM/vec.asm" || {{ echo "MISSING_INSN $insn in pm_vec" >&2; exit 21; }}
done
objdump -d "{w_bin}/pm_mem_io" > "$TMP_ASM/mem.asm"
grep -qE "f3 a4.*rep movsb" "$TMP_ASM/mem.asm" || {{ echo "MISSING_INSN rep movsb (f3 a4) in pm_mem_io" >&2; exit 22; }}
grep -qE "f3 aa.*rep stos" "$TMP_ASM/mem.asm" || {{ echo "MISSING_INSN rep stosb (f3 aa) in pm_mem_io" >&2; exit 22; }}
objdump -d "{w_bin}/pm_crypto" > "$TMP_ASM/crypto.asm"
grep -q "crc32" "$TMP_ASM/crypto.asm" || {{ echo "MISSING_INSN crc32 in pm_crypto" >&2; exit 23; }}

# Stage real GCC 15 cc1 + its 4 non-base shared libraries (~39.3 MiB total)
CC1=$(gcc -print-prog-name=cc1)
cp -fL "$CC1" "{w_bin}/cc1"
chmod 755 "{w_bin}/cc1"
for lib in libisl.so.23 libmpc.so.3 libmpfr.so.6 libgmp.so.10; do
  p=$(ldd "$CC1" | awk -v l="$lib" '$1 == l {{print $3}}')
  test -n "$p" && cp -fL "$p" "{w_lib}/$lib"
done

rm -f "{w_ov}"
/sbin/mke2fs -q -t ext4 -L chrix-g1-rw -d "{w_stage}" -F "{w_ov}" 256M
# Mirror exact binaries/libs/sources into persistent WSL2 native ext4 ($HOME/.cache)
# so WSL2 idle auto-shutdown never wipes tmpfs /tmp and WSL2 runs never incur /mnt/c DrvFs overhead.
WSL_OPT="$HOME/.cache/chrix_p41_opt/pm"
rm -rf "$WSL_OPT"
mkdir -p "$HOME/.cache/chrix_p41_opt"
cp -a "{w_bin}" "$WSL_OPT"
echo "WSL_OPT=$WSL_OPT"
echo "BUILD_OK gcc=$(gcc --version | head -n 1)"
"""
    r = run_wsl(distro, build_sh, timeout=180, check=True)
    wsl_opt = ""
    for ln in r.stdout.splitlines():
        if ln.startswith("WSL_OPT="):
            wsl_opt = ln.split("=", 1)[1].strip()
    return {
        "overlay": overlay,
        "bin_dir": bin_dir,
        "lib_dir": lib_dir,
        "csrc_dir": csrc_dir,
        "wsl_native_opt": wsl_opt,
        "gcc_info": r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "",
        "binaries": {
            n: sha256_file(bin_dir / n)
            for n in ("pm_vec", "pm_crypto", "pm_cpu_db", "pm_mem_io", "pm_compile", "cc1")
        },
    }


def parse_pm_result(text: str, expected_bench: str) -> dict | None:
    for line in text.splitlines():
        if "PM_RESULT " in line:
            kv = dict(re.findall(r"([a-zA-Z0-9_]+)=([^\s]+)", line))
            if kv.get("bench") == expected_bench:
                out = {"bench": expected_bench, "raw": line.strip()}
                for k, v in kv.items():
                    if k in ("bench", "unit", "digest"):
                        out[k] = v
                    else:
                        try:
                            out[k] = float(v)
                        except ValueError:
                            out[k] = v
                if (not out.get('digest') or not out.get('unit') or
                        any(not isinstance(out.get(k), (int, float)) or not math.isfinite(out[k])
                            for k in ('ms', 'rate')) or out['ms'] <= 0 or out['rate'] < 0 or
                        any(isinstance(v, float) and not math.isfinite(v) for v in out.values())):
                    return None
                return out
    return None


def summarize_samples(samples: list[dict]) -> dict:
    ok = [s for s in samples if s.get("ok")]
    failed = [s for s in samples if not s.get("ok")]
    if not ok:
        return {"count": len(samples), "okCount": 0, "failedCount": len(failed), "failedSamples": failed}
    ms_vals = [s["ms"] for s in ok]
    rate_vals = [s["rate"] for s in ok]
    wall_vals = [s["wallMs"] for s in ok if "wallMs" in s]
    res = {
        "count": len(samples),
        "okCount": len(ok),
        "failedCount": len(failed),
        "msMedian": round(statistics.median(ms_vals), 3),
        "msMin": round(min(ms_vals), 3),
        "msMax": round(max(ms_vals), 3),
        "rateMedian": round(statistics.median(rate_vals), 4),
        "rateMin": round(min(rate_vals), 4),
        "rateMax": round(max(rate_vals), 4),
        "unit": ok[0].get("unit", ""),
        "digest": ok[0].get("digest", ""),
        "samples": ok,
    }
    if wall_vals:
        res["wallMsMedian"] = round(statistics.median(wall_vals), 1)
        res["wallMsMin"] = round(min(wall_vals), 1)
        res["wallMsMax"] = round(max(wall_vals), 1)
    # Propagate extra numeric sub-metrics (e.g., enc_mbs, dec_mbs, comp_mbs, decomp_mbs, write_mbs, read_mbs)
    extra_keys = [
        k for k in ok[0].get("extra", {}).keys()
        if isinstance(ok[0]["extra"][k], (int, float))
    ]
    if extra_keys:
        res["extraMedian"] = {
            k: round(statistics.median([s["extra"][k] for s in ok if k in s.get("extra", {})]), 3)
            for k in extra_keys
        }
    if failed:
        res["failedSamples"] = failed
    return res


def define_benchmarks() -> list[dict]:
    return [
        # Category 1: Vector / FP / FMA3 / F16C / x87
        {"id": "vec_fma3_ps",         "cat": "1_vec_fp",     "bench": "fma3_ps",         "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_vec fma3_ps"},
        {"id": "vec_fma3_pd",         "cat": "1_vec_fp",     "bench": "fma3_pd",         "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_vec fma3_pd"},
        {"id": "vec_avx2_perm_blend", "cat": "1_vec_fp",     "bench": "avx2_perm_blend", "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_vec avx2_perm_blend"},
        {"id": "vec_f16c_cvt",        "cat": "1_vec_fp",     "bench": "f16c_cvt",        "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_vec f16c_cvt"},
        {"id": "vec_gemm_f32",        "cat": "1_vec_fp",     "bench": "gemm_f32",        "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_vec gemm_f32"},
        {"id": "vec_conv2d_f32",      "cat": "1_vec_fp",     "bench": "conv2d_f32",      "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_vec conv2d_f32"},
        {"id": "vec_x87_ldbl",        "cat": "1_vec_fp",     "bench": "x87_ldbl",        "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_vec x87_ldbl"},
        # Category 2: Crypto / Hash / Compression
        {"id": "crypto_aes256_gcm",   "cat": "2_crypto_cmp", "bench": "aes256_gcm",      "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_crypto aes256_gcm"},
        {"id": "crypto_sha256",       "cat": "2_crypto_cmp", "bench": "sha256",          "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_crypto sha256"},
        {"id": "crypto_crc32c",       "cat": "2_crypto_cmp", "bench": "crc32c",          "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_crypto crc32c"},
        {"id": "compress_zlib",       "cat": "2_crypto_cmp", "bench": "zlib",            "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_crypto zlib"},
        {"id": "compress_zstd",       "cat": "2_crypto_cmp", "bench": "zstd",            "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_crypto zstd"},
        # Category 3: Static C Compile (1c/2c/4c/8c -O0 SMP scaling + -O2 probe), High R8-R15/Branch, SQLite 3
        {"id": "compile_cc1_1c",      "cat": "3_compile_db", "bench": "cc1_o0_c1",       "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_compile /opt/pm/cc1 /opt/pm/lib /opt/pm/src /tmp/cc1out 1 16 -O0"},
        {"id": "compile_cc1_2c",      "cat": "3_compile_db", "bench": "cc1_o0_c2",       "cpus": 2, "ram": 512, "guest_cmd": "/opt/pm/pm_compile /opt/pm/cc1 /opt/pm/lib /opt/pm/src /tmp/cc1out 2 16 -O0"},
        {"id": "compile_cc1_4c",      "cat": "3_compile_db", "bench": "cc1_o0_c4",       "cpus": 4, "ram": 768, "guest_cmd": "/opt/pm/pm_compile /opt/pm/cc1 /opt/pm/lib /opt/pm/src /tmp/cc1out 4 16 -O0"},
        {"id": "compile_cc1_8c",      "cat": "3_compile_db", "bench": "cc1_o0_c8",       "cpus": 8, "ram": 1024,"guest_cmd": "/opt/pm/pm_compile /opt/pm/cc1 /opt/pm/lib /opt/pm/src /tmp/cc1out 8 16 -O0"},
        {"id": "compile_cc1_o2_1c",   "cat": "3_compile_db", "bench": "cc1_o2_c1",       "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_compile /opt/pm/cc1 /opt/pm/lib /opt/pm/src /tmp/cc1out 1 4 -O2"},
        {"id": "cpu_int_branch_r8_r15","cat": "3_compile_db","bench": "int_branch_r8_r15","cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_cpu_db int_branch_r8_r15"},
        {"id": "db_sqlite_mem",       "cat": "3_compile_db", "bench": "sqlite_mem",      "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_cpu_db sqlite_mem"},
        {"id": "db_sqlite_disk",      "cat": "3_compile_db", "bench": "sqlite_disk",     "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_cpu_db sqlite_disk /tmp/pm_sq.db"},
        # Category 4: Memory Copy/Fill & 9P Shared Directory (--share-rw)
        {"id": "mem_memcpy_64k",      "cat": "4_mem_9p",     "bench": "memcpy_64k",      "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_mem_io memcpy_64k"},
        {"id": "mem_memcpy_4m",       "cat": "4_mem_9p",     "bench": "memcpy_4m",       "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_mem_io memcpy_4m"},
        {"id": "mem_memset_64k",      "cat": "4_mem_9p",     "bench": "memset_64k",      "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_mem_io memset_64k"},
        {"id": "mem_memset_4m",       "cat": "4_mem_9p",     "bench": "memset_4m",       "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_mem_io memset_4m"},
        {"id": "mem_rep_movsb_4k",    "cat": "4_mem_9p",     "bench": "rep_movsb_4k",    "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_mem_io rep_movsb_4k"},
        {"id": "mem_rep_movsb_64k",   "cat": "4_mem_9p",     "bench": "rep_movsb_64k",   "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_mem_io rep_movsb_64k"},
        {"id": "mem_rep_stosb_4k",    "cat": "4_mem_9p",     "bench": "rep_stosb_4k",    "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_mem_io rep_stosb_4k"},
        {"id": "mem_rep_stosb_64k",   "cat": "4_mem_9p",     "bench": "rep_stosb_64k",   "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_mem_io rep_stosb_64k"},
        {"id": "io_ninep_seq_16m",    "cat": "4_mem_9p",     "bench": "ninep_seq_16m",   "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_mem_io ninep_seq_16m /mnt/host",  "share_rw": True},
        {"id": "io_ninep_tree_250",   "cat": "4_mem_9p",     "bench": "ninep_tree_250",  "cpus": 1, "ram": 512, "guest_cmd": "/opt/pm/pm_mem_io ninep_tree_250 /mnt/host", "share_rw": True},
    ]


def translate_wsl_command(command: str, spec: dict, artifacts: dict, share_dir: Path, use_drvfs: bool = False) -> str:
    w_bin = artifacts.get("wsl_native_opt") or "$HOME/.cache/chrix_p41_opt/pm"
    cmd = command.replace("/opt/pm", w_bin)
    if spec.get("share_rw"):
        target = win_to_wsl(share_dir) if use_drvfs else "$HOME/.cache/chrix_p41_io_ref"
        cmd = cmd.replace("/mnt/host", target)
        cmd = f'mkdir -p "{target}" && {cmd}'
    elif spec["bench"].startswith("cc1_"):
        cmd = cmd.replace("/tmp/cc1out", "$HOME/.cache/chrix_p41_cc1")
        cmd = f'mkdir -p "$HOME/.cache/chrix_p41_cc1" && {cmd}'
    return cmd


def wsl_sample(spec: dict, artifacts: dict, distro: str, share_dir: Path, use_drvfs: bool = False) -> dict:
    cmd = translate_wsl_command(spec["guest_cmd"], spec, artifacts, share_dir, use_drvfs)

    t0 = time.perf_counter()
    p = run_wsl(distro, cmd, timeout=180, check=False)
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    parsed = parse_pm_result(p.stdout, spec["bench"])
    if p.returncode or parsed is None:
        return {"ok": False, "rc": p.returncode, "wallMs": wall_ms,
                "stderr": p.stderr, "stdout": p.stdout}
    extra = {k: v for k, v in parsed.items() if k not in ("bench", "ms", "rate", "unit", "digest", "raw")}
    return {"ok": True, "rc": 0, "ms": parsed["ms"], "rate": parsed["rate"],
            "unit": parsed["unit"], "digest": parsed["digest"], "wallMs": wall_ms, "extra": extra}


def wait_private_daemon(directory: Path):
    # Detached CLI listeners hold a delete-on-close lease. Keep this outside
    # timing intervals and never remove a lease from an active daemon.
    lease = directory / 'home' / '.chrixd.lock'
    deadline = time.monotonic() + 12
    while lease.exists():
        if time.monotonic() >= deadline:
            raise TimeoutError(f'private matrix daemon did not release {lease}')
        time.sleep(0.1)


def run_chrix_single_boot(
    cli: Path,
    rt_worker: Path,
    assets_dir: Path,
    manifest: dict,
    overlay_src: Path,
    job_cpio: Path,
    job_sha: str,
    spec: dict,
    work_dir: Path,
    jitcache_mode: str,  # "cold" or "warm"
    jitcache_dir: Path | None,
    with_stats: bool,
    share_dir: Path | None,
    expected_digest: str | None,
    timeout: int = 240,
) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"pm-{spec['id']}-", dir=work_dir) as td_s:
        td = Path(td_s)
        rw_disk = td / "overlay.ext4"
        shutil.copyfile(overlay_src, rw_disk)
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("CHRIX_", "KW_", "UNKERNEL_", "DOTNET_"))}
        env["CHRIX_HOME"] = str(td / "home")
        env["CHRIX_PIPE"] = 'chrix-pm-' + os.urandom(12).hex()
        env["CHRIX_DAEMON_IDLE_SECONDS"] = '1'
        env["CHRIX_RUNTIME"] = str(rt_worker)
        # Standby is created before the per-boot cache grant and CPU topology
        # are known. Measure both cache states with identical fresh workers.
        env["CHRIX_NO_WARM_POOL"] = "1"
        if jitcache_mode == "cold":
            env["CHRIX_NO_JITCACHE"] = "1"
        else:
            assert jitcache_dir is not None
            jitcache_dir.mkdir(parents=True, exist_ok=True)
            env["CHRIX_JITCACHE_DIR"] = str(jitcache_dir)

        cmdline_parts = ["console=hvc0", "rdinit=/init"]
        if spec.get("share_rw"):
            cmdline_parts.append("chrix.share=rw:host")
        if with_stats:
            cmdline_parts.append("chrix.x64-stats=1")
        cmdline = " ".join(cmdline_parts)

        argv = [
            str(cli), "boot", str(job_cpio), job_sha, cmdline, str(spec["ram"]), "jit",
            "--arch", "amd64",
            "--cpus", str(spec["cpus"]),
            "--lower", str(assets_dir / manifest["Root"]), manifest["RootSha"],
            "--upper", str(rw_disk),
            "--offline",
            "--timeout", str(timeout),
        ]
        if spec.get("share_rw") and share_dir is not None:
            argv.extend(["--share-rw", str(share_dir)])
        if ADMIN_OPT_IN:
            argv.append("--admin-opt-in")

        t0 = time.perf_counter()
        try:
            p = subprocess.run(
                argv, cwd=td, env=env, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=timeout + 30,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            wall_ms = (time.perf_counter() - t0) * 1000.0
        except subprocess.TimeoutExpired as exc:
            return {
                "ok": False, "rc": -1, "error": f"timeout after {timeout + 30}s",
                "wallMs": round((time.perf_counter() - t0) * 1000.0, 1),
                "stdout": captured_text(exc.stdout), "stderr": captured_text(exc.stderr),
            }
        finally:
            wait_private_daemon(td)

        combined = p.stdout + "\n" + p.stderr
        parsed = parse_pm_result(combined, spec["bench"])
        m_job = re.search(r"CHRIX-AMD64-JOB-EXIT=(\d+)", combined)
        job_rc = int(m_job.group(1)) if m_job else None
        tel = parse_chrix_telemetry(combined)
        unhandled = "unhandled trap" in combined.lower() or "segfault" in combined.lower()

        ok = (
            p.returncode == 0
            and job_rc == 0
            and parsed is not None
            and not unhandled
            and (expected_digest is None or parsed.get("digest") == expected_digest)
        )
        res = {
            "ok": ok,
            "rc": p.returncode,
            "jobExit": job_rc,
            "wallMs": round(wall_ms, 1),
            "telemetry": tel,
        }
        if parsed is not None:
            extra = {k: v for k, v in parsed.items() if k not in ("bench", "ms", "rate", "unit", "digest", "raw")}
            res.update({
                "ms": parsed["ms"], "rate": parsed["rate"], "unit": parsed["unit"],
                "digest": parsed["digest"], "extra": extra,
            })
        if not ok:
            res["error"] = (
                f"rc={p.returncode} jobExit={job_rc} unhandled={unhandled} "
                f"digest={parsed.get('digest') if parsed else None} expected={expected_digest}"
            )
            res["logTail"] = combined.splitlines()[-25:]
            res.update(stdout=p.stdout, stderr=p.stderr)
        elif KEEP_LOG:
            res["logTail"] = [l for l in combined.splitlines() if l.startswith(("[devices]", "[broker]", "[jitcache]", "[jitcache-pic]", "[jitcache-worker]"))]
        return res


def telemetry_problem(telemetry) -> str | None:
    """Return a failure detail for a telemetry boot sample, or None when valid."""
    if not isinstance(telemetry, dict) or telemetry.get('ok') is not True:
        return 'telemetry boot failed or x64 stats missing'
    tel = telemetry.get('telemetry')
    if not isinstance(tel, dict) or not isinstance(tel.get('x64Stats'), dict):
        return 'telemetry boot failed or x64 stats missing'
    errors = validate_execution_telemetry(tel)
    if errors:
        return 'telemetry execution evidence invalid: ' + ','.join(errors[:4])
    return None


def jitcache_dir_info(jdir: Path) -> dict:
    if not jdir.is_dir():
        return {"files": 0, "totalBytes": 0}
    bins = sorted(jdir.glob("*.bin"))
    return {
        "files": len(bins),
        "totalBytes": sum(b.stat().st_size for b in bins),
        "names": [b.name for b in bins],
    }


def captured_text(value):
    return value.decode('utf-8', 'replace') if isinstance(value, bytes) else value or ''


def sample(call, expected=None):
    try:
        row = call()
    except subprocess.TimeoutExpired as exc:
        return {'ok': False, 'error': f'timeout after {exc.timeout}s', 'rc': -1,
                'stdout': captured_text(exc.stdout), 'stderr': captured_text(exc.stderr)}
    except (OSError, RuntimeError, ValueError) as exc:
        return {'ok': False, 'error': str(exc), 'rc': None}
    if row['ok'] and (not row.get('digest') or (expected is not None and row['digest'] != expected)):
        row.update(ok=False, error=f"digest={row.get('digest')} expected={expected}")
    return row


def collect_mode(state, rounds, reference, candidate, digest, checkpoint):
    """One independent reference per measured boot. Do not pool cold and warm."""
    state.update(status='running', pairs=[])
    for number in range(1, rounds + 1):
        order = ['wsl2', 'chrix'] if number % 2 else ['chrix', 'wsl2']
        pair = {'round': number, 'order': order}
        state['pairs'].append(pair)
        for backend in order:
            row = sample(reference if backend == 'wsl2' else candidate, digest)
            row['round'] = number
            pair[backend] = row
            checkpoint()
    state['statistics'] = paired_summary(state['pairs'])
    stats = state['statistics']
    invalid = stats['invalidRounds'] or (rounds >= 10 and not stats['eligible'])
    state['status'] = 'failed' if invalid else 'complete'
    return tuple(summarize_samples([p[name] for p in state['pairs']]) for name in ('wsl2', 'chrix'))


def expand_live_command(template: str, spec: dict) -> str:
    cmd = template or spec['guest_cmd']
    return (cmd.replace('{guest_cmd}', spec['guest_cmd'])
               .replace('{bench}', spec['bench'])
               .replace('{id}', spec['id']))


def share_slot(share_dir: Path) -> str:
    anchor = Path(share_dir).resolve().anchor
    if len(anchor) == 3 and anchor[1] == ':' and anchor[0].isalpha():
        return anchor[0].lower()
    return 'host'


def chrix_live_command(command: str, spec: dict, share_dir) -> str:
    if spec.get('share_rw') and share_dir is not None:
        return command.replace('/mnt/host', '/mnt/' + share_slot(Path(share_dir)))
    return command


def normalized_digest(text: str) -> str:
    normalized = (text or '').replace('\r\n', '\n').replace('\r', '\n').strip()
    return hashlib.sha256(normalized.encode('utf-8', 'replace')).hexdigest()


class WslLiveSession:
    """Long-lived WSL2 bash process: the persistent/steady-state reference."""

    def __init__(self, args, spec, artifacts, share, command, expected_digest=None):
        self.args = args
        self.spec = spec
        self.artifacts = artifacts
        self.share = share
        self.command = command
        self.expected_digest = expected_digest
        self.proc = None
        self.executions = 0
        self._seq = 0

    def start(self):
        self.proc = subprocess.Popen(
            ['wsl', '-d', self.args.distro, '--exec', 'bash', '--noprofile', '--norc'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding='utf-8', errors='replace',
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        # wsl.exe forwards stdin verbatim. Windows text-mode CRLF changes the last
        # argument and even the numeric exit status seen by the persistent bash.
        self.proc.stdin.reconfigure(newline='\n')
        ready = self._run('printf __PM_WSL_READY__')
        if not ready['ok'] or '__PM_WSL_READY__' not in ready.get('output', ''):
            raise RuntimeError('WSL2 persistent shell did not become ready: ' + ready.get('output', '')[-200:])
        return self

    def _run(self, command, timeout=180):
        self._seq += 1
        marker = f'__PM_END_{os.getpid()}_{self._seq}__'
        script = "{ " + command + "\n}; printf '\\n" + marker + "%d\\n' $?\n"
        t0 = time.perf_counter()
        self.proc.stdin.write(script)
        self.proc.stdin.flush()
        lines = []
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError('WSL2 persistent shell closed unexpectedly')
            if line.startswith(marker):
                raw_rc = line[len(marker):].strip()
                rc = int(raw_rc) if raw_rc.lstrip('-').isdigit() else 1
                break
            lines.append(line)
        ms = (time.perf_counter() - t0) * 1000.0
        output = ''.join(lines)
        if output.endswith('\n'):
            output = output[:-1]
        return {'ok': rc == 0, 'rc': rc, 'ms': round(max(ms, 0.001), 3),
                'hostMs': round(ms, 3), 'output': output}

    def exec(self, command, timeout=180):
        self.executions += 1
        return self._run(command, timeout)

    def evidence(self):
        return {'kind': 'wsl2-live-bash', 'boots': 0, 'executions': self.executions,
                'persistentShell': True}

    def close(self):
        if self.proc is None:
            return
        try:
            if self.proc.poll() is None:
                self.proc.stdin.write('exit\n')
                self.proc.stdin.flush()
                try:
                    self.proc.wait(10)
                except subprocess.TimeoutExpired:
                    self.proc.terminate()
                    self.proc.wait(10)
        except (OSError, subprocess.SubprocessError, ValueError):
            try:
                self.proc.kill()
            except OSError:
                pass
        finally:
            for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                try:
                    if stream is not None:
                        stream.close()
                except OSError:
                    pass
            self.proc = None


class ChrixLiveSession:
    """Product-runner live guest session: chrix create/start/session/stop."""

    def __init__(self, args, artifacts, manifest, spec, work, share, command, expected_digest=None):
        self.args = args
        self.artifacts = artifacts
        self.manifest = manifest
        self.spec = spec
        self.work = Path(work)
        self.share = share
        self.command = command
        self.expected_digest = expected_digest
        self.proc = None
        self.sess = None
        self.env = None
        self.dir = None
        self.name = None
        self.boots = 0
        self.executions = 0
        self.persistent_shell = False
        self._seq = 0
        self._log = None

    def _cli(self):
        return str(self.args.runtime / 'chrix.exe')

    def start(self):
        self.dir = Path(tempfile.mkdtemp(prefix=f"pm-live-{self.spec['id']}-", dir=str(self.work)))
        home = self.dir / 'home'
        home.mkdir()
        assets_dir = self.args.assets.parent
        blank = Path(self.artifacts['overlay']).resolve()
        manifest = dict(self.manifest)
        manifest.update(
            Version=manifest.get('Version', 1),
            Architecture=manifest.get('Architecture', 'amd64'),
            Initrd=str((assets_dir / self.manifest['Initrd']).resolve()),
            InitrdSha=self.manifest.get('InitrdSha', ''),
            Root=str((assets_dir / self.manifest['Root']).resolve()),
            RootSha=self.manifest['RootSha'],
            Blank=str(blank),
            BlankSha=sha256_file(blank),
        )
        live_manifest = self.dir / 'live-assets.json'
        live_manifest.write_text(json.dumps(manifest, indent=2), encoding='utf-8')
        env = {k: v for k, v in os.environ.items()
               if not k.upper().startswith(('CHRIX_', 'KW_', 'UNKERNEL_', 'DOTNET_'))}
        env['CHRIX_HOME'] = str(home)
        env['CHRIX_PIPE'] = 'chrix-pm-' + os.urandom(12).hex()
        env['CHRIX_DAEMON_IDLE_SECONDS'] = '1'
        env['CHRIX_RUNTIME'] = str(self.args.runtime / 'worker')
        env['CHRIX_ASSETS'] = str(live_manifest)
        self.env = env
        base = re.sub(r'[^a-z0-9-]', '-', self.spec['id'].lower()).strip('-') or 'bench'
        self.name = ('pm-' + base[:26] + '-' + os.urandom(2).hex())[:40]
        profile = 'trusted' if self.spec.get('share_rw') else 'restricted'
        create = [self._cli(), 'create', self.name, profile, '--arch', 'amd64', '--offline',
                  '--ram', str(self.spec['ram']), '--cpus', str(self.spec['cpus'])]
        if self.spec.get('share_rw') and self.share is not None:
            create += ['--share-rw', str(self.share)]
        p = subprocess.run(create, cwd=self.dir, env=env, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=180,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if p.returncode != 0:
            raise RuntimeError(f'chrix create failed rc={p.returncode}: {(p.stderr or p.stdout)[-400:]}')
        self._log = (self.dir / 'start.log').open('xb')
        self.proc = subprocess.Popen(
            [self._cli(), 'start', self.name, 'jit', '--ram', str(self.spec['ram']), '--cpus', str(self.spec['cpus'])],
            cwd=self.dir, env=env, stdin=subprocess.DEVNULL, stdout=self._log,
            stderr=subprocess.STDOUT, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        deadline = time.monotonic() + 180
        ready = False
        while time.monotonic() < deadline and self.proc.poll() is None:
            r = subprocess.run([self._cli(), 'exec', self.name, 'printf chrix-ready', '--timeout', '4'],
                               cwd=self.dir, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                               timeout=30, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            if r.returncode == 0 and r.stdout.strip() == b'chrix-ready':
                ready = True
                break
            time.sleep(0.3)
        if not ready:
            raise RuntimeError(f'live guest did not become ready (rc={self.proc.poll()})')
        self.boots = 1
        self.sess = subprocess.Popen(
            [self._cli(), 'session', self.name, '--shell'], cwd=self.dir, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding='utf-8', errors='replace',
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        ping = self._rpc({'op': 'ping'})
        if not ping.get('ok') or not ping.get('persistentShell'):
            raise RuntimeError('chrix session ping failed')
        self.persistent_shell = True
        return self

    def _rpc(self, obj):
        self._seq += 1
        payload = dict(obj)
        payload.setdefault('id', self._seq)
        line = json.dumps(payload, separators=(',', ':')) + '\n'
        t0 = time.perf_counter()
        self.sess.stdin.write(line)
        self.sess.stdin.flush()
        response = self.sess.stdout.readline()
        ms = (time.perf_counter() - t0) * 1000.0
        if not response:
            err = ''
            try:
                err = self.sess.stderr.read()[:400]
            except (OSError, ValueError):
                pass
            raise RuntimeError(f'chrix session closed unexpectedly: {err}')
        try:
            data = json.loads(response)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f'chrix session returned invalid JSON: {response[:200]}') from exc
        data['_hostMs'] = round(max(ms, 0.001), 3)
        return data

    def exec(self, command, timeout=120):
        self.executions += 1
        resp = self._rpc({'op': 'exec', 'command': command,
                          'timeout': int(min(max(timeout, 1), 120)), 'shell': True})
        host_ms = resp.pop('_hostMs', 0.0)
        if 'error' in resp:
            return {'ok': False, 'rc': None, 'ms': host_ms, 'hostMs': host_ms,
                    'error': str(resp['error']), 'output': ''}
        output = resp.get('output', '') or ''
        rc = resp.get('exit')
        res = {'ok': rc == 0, 'rc': rc, 'ms': host_ms, 'hostMs': host_ms,
               'elapsedMs': resp.get('elapsedMs'), 'output': output}
        if rc != 0:
            res['error'] = f'exit {rc}'
        return res

    def evidence(self):
        return {'kind': 'chrix-live-session', 'boots': self.boots, 'executions': self.executions,
                'persistentShell': self.persistent_shell, 'guestName': self.name, 'command': self.command}

    def close(self):
        try:
            if self.sess is not None:
                try:
                    if self.sess.poll() is None:
                        self._rpc({'op': 'close'})
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                    pass
                try:
                    self.sess.stdin.close()
                except (OSError, ValueError):
                    pass
                try:
                    self.sess.wait(10)
                except subprocess.TimeoutExpired:
                    self.sess.terminate()
                    self.sess.wait(10)
                self.sess = None
        finally:
            try:
                if self.proc is not None:
                    if self.proc.poll() is None and self.name:
                        try:
                            subprocess.run([self._cli(), 'stop', self.name], cwd=self.dir, env=self.env,
                                           stdin=subprocess.DEVNULL, capture_output=True, timeout=230,
                                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
                        except (OSError, subprocess.SubprocessError):
                            pass
                        try:
                            self.proc.wait(30)
                        except subprocess.TimeoutExpired:
                            self.proc.terminate()
                            self.proc.wait(10)
                    self.proc = None
            finally:
                if self._log is not None:
                    try:
                        self._log.close()
                    except OSError:
                        pass
                    self._log = None
                if self.dir is not None:
                    wait_private_daemon(self.dir)


def live_probe(session, command, spec, expected_digest, state_name):
    try:
        raw = session.exec(command)
    except subprocess.TimeoutExpired as exc:
        return {'ok': False, 'rc': -1, 'error': f'timeout after {exc.timeout}s',
                'stdout': captured_text(exc.stdout), 'stderr': captured_text(exc.stderr)}
    except (OSError, RuntimeError, ValueError) as exc:
        return {'ok': False, 'rc': None, 'error': str(exc)}
    if not isinstance(raw, dict):
        return {'ok': False, 'rc': None, 'error': 'session returned no sample'}
    if not raw.get('ok'):
        out = {'ok': False, 'rc': raw.get('rc'), 'error': raw.get('error', 'session sample failed')}
        if raw.get('ms') is not None:
            out['wallMs'] = raw.get('ms')
        if raw.get('output'):
            out['stdout'] = str(raw.get('output'))[-4000:]
        return out
    output = raw.get('output', '') or ''
    parsed = parse_pm_result(output, spec['bench'])
    if state_name == 'io-steady':
        if parsed is None:
            return {'ok': False, 'rc': raw.get('rc', 0), 'error': 'PM_RESULT missing in steady-state output',
                    'stdout': output[-4000:]}
        extra = {k: v for k, v in parsed.items() if k not in ('bench', 'ms', 'rate', 'unit', 'digest', 'raw')}
        if raw.get('elapsedMs') is not None:
            extra['sessionElapsedMs'] = raw['elapsedMs']
        row = {'ok': True, 'rc': raw.get('rc', 0), 'ms': parsed['ms'], 'rate': parsed['rate'],
               'unit': parsed['unit'], 'digest': parsed['digest'], 'wallMs': raw.get('ms', parsed['ms'])}
        if extra:
            row['extra'] = extra
        return row
    digest = parsed['digest'] if parsed is not None else normalized_digest(output)
    row = {'ok': True, 'rc': raw.get('rc', 0), 'ms': raw.get('ms', 0.001),
           'hostMs': raw.get('hostMs', raw.get('ms', 0.001)), 'digest': digest, 'unit': 'ms'}
    if parsed is not None:
        extra = {k: v for k, v in parsed.items() if k not in ('bench', 'ms', 'rate', 'unit', 'digest', 'raw')}
        extra['commandMs'] = parsed['ms']
        row['rate'] = parsed['rate']
        row['extra'] = extra
    return row


def collect_live_state(state, rounds, reference_session, guest_session, reference_cmd, guest_cmd,
                       digest, checkpoint, state_name, spec):
    for number in range(1, rounds + 1):
        order = ['wsl2', 'chrix'] if number % 2 else ['chrix', 'wsl2']
        pair = {'round': number, 'order': order}
        state['pairs'].append(pair)
        for backend in order:
            session = reference_session if backend == 'wsl2' else guest_session
            command = reference_cmd if backend == 'wsl2' else guest_cmd
            row = sample(lambda s=session, c=command: live_probe(s, c, spec, digest, state_name), digest)
            row['round'] = number
            pair[backend] = row
            checkpoint()
    state['statistics'] = paired_summary(state['pairs'])
    stats = state['statistics']
    invalid = bool(stats['invalidRounds']) or (rounds >= 10 and not stats['eligible'])
    evidence = guest_session.evidence()
    problems = []
    if evidence.get('executions', 0) < rounds:
        problems.append(f'executions={evidence.get("executions")} < rounds={rounds}')
    if evidence.get('boots') != 1:
        problems.append(f'single guest process required (boots={evidence.get("boots")})')
    if problems:
        invalid = True
        state['error'] = '; '.join(problems)
    state['status'] = 'failed' if invalid else 'complete'


def measure_live_state(entry, state, spec, args, artifacts, manifest, work, share, checkpoint, state_name, template):
    if args.rounds < 2:
        state.update(status='failed',
                     error=f'{state_name} requires at least 2 repeated samples in one guest process (got {args.rounds})')
        checkpoint()
        return
    command = expand_live_command(template, spec)
    reference_cmd = translate_wsl_command(command, spec, artifacts, share)
    guest_cmd = chrix_live_command(command, spec, share)
    state.update(status='running', pairs=[])
    reference = None
    guest = None
    try:
        reference = WslLiveSession(args, spec, artifacts, share, reference_cmd)
        reference.start()
        guest = ChrixLiveSession(args, artifacts, manifest, spec, work, share, guest_cmd)
        guest.start()
        warm_ref = sample(lambda: live_probe(reference, reference_cmd, spec, None, state_name))
        state['warmup'] = warm_ref
        warm_guest = sample(lambda: live_probe(guest, guest_cmd, spec, None, state_name))
        state['guestWarmup'] = warm_guest
        checkpoint()
        if not warm_ref['ok'] or not warm_guest['ok']:
            state.update(status='failed', error='live warmup failed')
            return
        if warm_ref.get('digest') != warm_guest.get('digest'):
            state.update(status='failed', error='live warmup digest mismatch')
            return
        digest = warm_ref['digest']
        state['session'] = {**guest.evidence(),
                            'referenceKind': reference.evidence().get('kind'),
                            'command': command}
        collect_live_state(state, args.rounds, reference, guest, reference_cmd, guest_cmd,
                           digest, checkpoint, state_name, spec)
        evidence = guest.evidence()
        state['session'].update(boots=evidence.get('boots'), executions=evidence.get('executions'),
                                persistentShell=evidence.get('persistentShell'))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        state.update(status='failed', error=f'{type(exc).__name__}: {exc}')
    finally:
        for session in (guest, reference):
            if session is not None:
                try:
                    session.close()
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                    pass
        checkpoint()


def state_completeness(state, rounds, profile, state_name):
    reasons = []
    if not isinstance(state, dict):
        return ['state_missing']
    if state.get('status') != 'complete':
        reasons.append(f'status={state.get("status")}')
    pairs = state.get('pairs')
    if not isinstance(pairs, list) or len(pairs) != rounds:
        reasons.append(f'pairs={len(pairs) if isinstance(pairs, list) else "missing"} expected={rounds}')
    stats = state.get('statistics')
    if not isinstance(stats, dict):
        reasons.append('statistics_missing')
    else:
        if stats.get('invalidRounds'):
            reasons.append(f'invalid_rounds={len(stats.get("invalidRounds"))}')
        if stats.get('validPairs') != rounds:
            reasons.append(f'validPairs={stats.get("validPairs")} expected={rounds}')
        if stats.get('totalRounds') != rounds:
            reasons.append(f'totalRounds={stats.get("totalRounds")} expected={rounds}')
        if profile != 'diagnostic' and stats.get('eligible') is not True:
            reasons.append('not_eligible')
        if rounds >= 10:
            if not isinstance(stats.get('ratioMedian'), (int, float)):
                reasons.append('ratioMedian_missing')
            if not isinstance(stats.get('ratioP95'), (int, float)):
                reasons.append('ratioP95_missing')
            ci = stats.get('ratioCI95')
            if not (isinstance(ci, list) and len(ci) == 2
                    and all(isinstance(x, (int, float)) for x in ci)):
                reasons.append('ratioCI95_missing')
    if state_name in ('persistent', 'io-steady'):
        if rounds < 2:
            reasons.append('single_sample_not_allowed')
        session = state.get('session')
        if not isinstance(session, dict):
            reasons.append('session_evidence_missing')
        else:
            if not (isinstance(session.get('kind'), str) and session['kind'].strip()):
                reasons.append('session_kind_missing')
            if not (isinstance(session.get('command'), str) and session['command'].strip()):
                reasons.append('session_command_missing')
            if session.get('boots') != 1:
                reasons.append(f'session_boots={session.get("boots")} expected=1')
            executions = session.get('executions')
            if not isinstance(executions, int) or executions < rounds:
                reasons.append(f'session_executions={executions} expected>={rounds}')
            if session.get('persistentShell') is not True:
                reasons.append('persistent_shell_not_confirmed')
    return reasons


def entry_completeness(entry, rounds, profile):
    result = {}
    for name in STATES:
        reasons = state_completeness(entry['states'][name], rounds, profile, name)
        result[name] = {'ok': not reasons, 'reasons': reasons}
    return result


def measure(entry, spec, args, artifacts, manifest, work, share, checkpoint):
    def reference():
        return wsl_sample(spec, artifacts, args.distro, share)

    first = entry['referenceWarmup'] = sample(reference)
    checkpoint()
    if not first['ok']:
        entry['error'] = 'reference warmup failed'
        return
    digest = entry['expectedDigest'] = first['digest']
    if args.reference_only or spec.get('share_rw'):
        filesystems = []
        if args.reference_only:
            filesystems.append(False)
        if spec.get('share_rw'):
            filesystems.append(True)
        for drvfs in filesystems:
            key = 'wsl2DrvFs9p' if drvfs else 'wsl2'
            rows = []
            if drvfs:
                entry['drvfsWarmup'] = sample(lambda: wsl_sample(spec, artifacts, args.distro, share, True), digest)
                if not entry['drvfsWarmup']['ok']:
                    entry['error'] = 'DrvFs warmup failed'
                    return
            for i in range(1, args.rounds + 1):
                row = sample(lambda: wsl_sample(spec, artifacts, args.distro, share, drvfs), digest)
                rows.append(dict(row, round=i))
                entry[key] = summarize_samples(rows)
                checkpoint()
            if entry[key]['failedCount']:
                entry['error'] = f'{key} failed or inconsistent oracle'
                return
    if args.reference_only:
        entry['referencePassed'] = True
        return

    remount = ''
    if spec.get('share_rw') and args.ninep_msize > 0:
        remount = (f'umount /mnt/host\nmount -t 9p -o rw,nosuid,nodev,noexec,trans=virtio,version=9p2000.L,cache=none,msize={args.ninep_msize} host /mnt/host\n'
                   "grep ' /mnt/host ' /proc/mounts\n")
    script = f"#!/bin/sh\nset -e\n{remount}{spec['guest_cmd']}\n"
    cpio, job_sha = build_job_cpio(args.assets.parent / manifest['Initrd'], script, work / 'job.cpio')
    entry['jobSha256'] = job_sha
    warm = work / 'jitcache'

    def boot(mode, telemetry=False):
        return run_chrix_single_boot(
            args.runtime / 'chrix.exe', args.runtime / 'worker', args.assets.parent, manifest,
            artifacts['overlay'], cpio, job_sha, spec, work, mode, warm if mode == 'warm' else None,
            telemetry, share if spec.get('share_rw') else None, digest)

    for mode in ('cold', 'warm'):
        state = entry['states'][mode]
        state['warmup'] = sample(lambda: boot(mode), digest)
        if mode == 'warm':
            info = entry['jitcacheDir'] = jitcache_dir_info(warm)
            if not info['totalBytes']:
                state['error'] = 'no cache materialized by fill boot'
        if not state['warmup']['ok'] or 'error' in state:
            state['status'] = 'failed'
            checkpoint()
            continue
        ref, guest = collect_mode(state, args.rounds, reference, lambda: boot(mode), digest, checkpoint)
        label = mode.title()
        entry['wsl2' if mode == 'cold' else 'wsl2Warm'] = ref
        entry[f'chrix{label}Jitcache'] = guest
        # Preserve the diagnostic ratio of medians separately from paired statistics.
        entry[f'ratio{label}VsWsl2'] = (round(guest['msMedian'] / ref['msMedian'], 2)
                                       if state['status'] == 'complete' else None)
        if mode == 'warm' and entry.get('wsl2DrvFs9p') and state['status'] == 'complete':
            entry['ratioWarmVsWsl2DrvFs9p'] = round(guest['msMedian'] / entry['wsl2DrvFs9p']['msMedian'], 2)
    for mode in ('cold', 'warm'):
        state = entry['states'][mode]
        if state['status'] != 'complete':
            continue
        telemetry = entry['telemetry' + mode.title()] = sample(lambda: boot(mode, True), digest)
        problem = telemetry_problem(telemetry)
        if problem:
            state.update(status='failed', error=problem)
    for state_name, template in (('persistent', getattr(args, 'persistent_cmd', '')),
                                  ('io-steady', getattr(args, 'io_steady_cmd', ''))):
        measure_live_state(entry, entry['states'][state_name], spec, args, artifacts, manifest,
                           work, share, checkpoint, state_name, template)
    entry['completeness'] = entry_completeness(entry, args.rounds, args.profile)
    entry['passed'] = all(item['ok'] for item in entry['completeness'].values())


def save_report(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(report, indent=2, allow_nan=False, ensure_ascii=False) + '\n'
    with tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False, encoding='utf-8') as f:
        f.write(payload)
    Path(f.name).replace(path)


def run_matrix(args, report, checkpoint):
    rt, assets = args.runtime, args.assets
    specs = define_benchmarks()
    if args.only:
        pats = [p.strip() for p in args.only.split(',') if p.strip()]
        specs = [s for s in specs if any(p in s['id'] or p in s['cat'] for p in pats)]
    if not specs:
        raise ValueError(f'--only {args.only!r} matched 0 benchmarks')
    for spec in specs:
        family = 'io' if spec.get('share_rw') or spec['bench'] == 'sqlite_disk' else 'cpu'
        report['workloads'][family].append(spec['id'])
        report['benchmarks'].append({
            'id': spec['id'], 'category': spec['cat'], 'family': family, 'bench': spec['bench'],
            'cpus': spec['cpus'], 'ramMiB': spec['ram'], 'passed': False,
            'states': {name: {'status': 'not-measured'} for name in STATES},
        })
    manifest = None
    if not args.reference_only:
        required = [rt / 'chrix.exe', rt / 'x64/chrix-aot.dll', assets]
        missing = [str(p) for p in required if not p.is_file()]
        if not (rt / 'worker').is_dir():
            missing.append(str(rt / 'worker'))
        if missing:
            report['missing'] = missing
            raise FileNotFoundError('missing runtime files or assets: ' + ', '.join(missing))
        manifest = json.loads(assets.read_text(encoding='utf-8-sig'))
        for key in ('Initrd', 'Root'):
            if not (assets.parent / manifest[key]).is_file():
                raise FileNotFoundError(assets.parent / manifest[key])
        worker_aot = rt / 'worker/chrix-aot.dll'
        if manifest.get('InitrdSha') and sha256_file(assets.parent / manifest['Initrd']) != manifest['InitrdSha']:
            raise ValueError('initrd SHA-256 mismatch')
        report.update(aotDllSha256=sha256_file(rt / 'x64/chrix-aot.dll'),
                      workerAotDllSha256=sha256_file(worker_aot) if worker_aot.is_file() else '',
                      rootSha256=manifest['RootSha'])
    report['status'] = 'building'
    checkpoint()
    work_dir = args.work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    if args.skip_build:
        overlay = work_dir / 'bench-overlay.ext4'
        bin_dir = work_dir / 'stage/upper/opt/pm'
        binaries = {n: sha256_file(bin_dir / n) for n in ('pm_vec', 'pm_crypto', 'pm_cpu_db', 'pm_mem_io', 'pm_compile', 'cc1')}
        if not overlay.is_file():
            raise FileNotFoundError(overlay)
        w_bin = win_to_wsl(bin_dir)
        sync = run_wsl(args.distro,
            f'WSL_OPT="$HOME/.cache/chrix_p41_opt/pm" && rm -rf "$WSL_OPT" && mkdir -p "$HOME/.cache/chrix_p41_opt" && cp -a "{w_bin}" "$WSL_OPT" && echo "WSL_OPT=$WSL_OPT"', timeout=60)
        artifacts = {'overlay': overlay, 'binaries': binaries, 'gcc_info': 'reused',
                     'wsl_native_opt': next(ln.split('=', 1)[1] for ln in sync.stdout.splitlines() if ln.startswith('WSL_OPT='))}
    else:
        artifacts = build_artifacts(work_dir, args.distro)
    report.update(status='running', binariesSha256=artifacts['binaries'], gcc=artifacts['gcc_info'],
                  overlaySha256=sha256_file(artifacts['overlay']),
                  hostCpu=run_wsl(args.distro, 'lscpu | grep -m1 "Model name" | cut -d: -f2', check=False).stdout.strip(),
                  wslKernel=run_wsl(args.distro, 'uname -mr', check=False).stdout.strip())
    for spec, entry in zip(specs, report['benchmarks']):
        print(f"[matrix] {spec['id']}", flush=True)
        with tempfile.TemporaryDirectory(dir=work_dir, prefix=spec['id'] + '-') as tmp:
            work = Path(tmp)
            share = work / 'share'
            share.mkdir()
            measure(entry, spec, args, artifacts, manifest, work, share, checkpoint)
        checkpoint()
    key = 'referencePassed' if args.reference_only else 'passed'
    ok = all(entry.get(key) for entry in report['benchmarks'])
    report['allPassed'] = ok and not args.reference_only
    report['status'] = ('reference-only' if args.reference_only else 'complete') if ok else 'failed'
    return 0 if ok else 1


PROFILE_ROUNDS = {'diagnostic': 3, 'candidate': 10, 'release': 20}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--runtime', type=Path, default=DEFAULT_RUNTIME)
    ap.add_argument('--assets', type=Path, default=DEFAULT_ASSETS)
    ap.add_argument('--work-dir', type=Path, default=DEFAULT_WORK)
    ap.add_argument('--distro', default=DEFAULT_DISTRO)
    ap.add_argument('--profile', choices=PROFILE_ROUNDS, default='diagnostic')
    ap.add_argument('--rounds', type=int, help='Measured pairs per cache state (defaults 3, 10, 20)')
    ap.add_argument('--reference-only', action='store_true', help='Check WSL2 oracle repeatability without a Chrix runtime')
    ap.add_argument('--only', default='', help='Comma-separated substring filter on benchmark ids')
    ap.add_argument('--skip-build', action='store_true', help='Reuse already-built binaries and bench-overlay.ext4')
    ap.add_argument('--out', type=Path)
    ap.add_argument('--admin-opt-in', action='store_true')
    ap.add_argument('--keep-log', action='store_true')
    ap.add_argument('--ninep-msize', type=int, default=0)
    ap.add_argument('--persistent-cmd', default='',
                    help='Real command executed repeatedly in one persistent guest session; placeholders {guest_cmd}/{bench}/{id} are expanded (default: benchmark guest command)')
    ap.add_argument('--io-steady-cmd', default='',
                    help='Real command executed repeatedly after device/9P/network connection is established; must print PM_RESULT (default: benchmark guest command)')
    args = ap.parse_args(argv)
    minimum = PROFILE_ROUNDS[args.profile]
    if args.rounds is None:
        args.rounds = minimum
    if args.rounds < (1 if args.profile == 'diagnostic' else minimum):
        ap.error('insufficient rounds for selected profile')
    if args.reference_only and args.profile != 'diagnostic':
        ap.error('--reference-only is diagnostic only')
    global ADMIN_OPT_IN, KEEP_LOG
    ADMIN_OPT_IN, KEEP_LOG = args.admin_opt_in, args.keep_log
    args.runtime, args.assets = args.runtime.resolve(), args.assets.resolve()
    target = args.out or args.work_dir / ('reference.json' if args.reference_only else 'report.json')
    report = {
        'schema': 2, 'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'status': 'preflight',
        'profile': args.profile, 'rounds': args.rounds, 'referenceOnly': args.reference_only,
        'runtime': str(args.runtime), 'assetsManifest': str(args.assets), 'wslDistro': args.distro,
        'environment': {}, 'workloads': {'cpu': [], 'io': [], 'npm': [], 'agent': []},
        'benchmarks': [], 'allPassed': False,
        'g5': {'status': 'unverified', 'targetRatio': G5_TARGET_RATIO,
               'ladder': dict(G5_LADDER)},
    }

    def checkpoint():
        save_report(target, report)

    try:
        report['environment'] = collect_environment(ROOT, args.runtime, args.assets)
        rc = run_matrix(args, report, checkpoint)
    except (OSError, ValueError, RuntimeError, KeyError, StopIteration, subprocess.SubprocessError) as exc:
        phase = report['status']
        rc = 2 if phase == 'preflight' else 1
        report.update(status='blocked' if rc == 2 else 'failed', failedPhase=phase,
                      error=f'{type(exc).__name__}: {exc}', allPassed=False)
        if isinstance(exc, subprocess.TimeoutExpired):
            report.update(stdout=captured_text(exc.stdout), stderr=captured_text(exc.stderr))
        print(report['error'], file=sys.stderr)
    checkpoint()
    print(f"[matrix] {report['status']} allPassed={report['allPassed']} G5=unverified {target}")
    return rc


if __name__ == '__main__':
    sys.exit(main())
