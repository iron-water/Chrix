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
                return out
    return None


def parse_chrix_telemetry(log_text: str) -> dict:
    tel = {}
    m_dev = re.search(r"\[devices\]\s+(\{.*\})", log_text)
    if m_dev:
        try:
            d = json.loads(m_dev.group(1))
            ret = int(d.get("retired", 0))
            comp = int(d.get("compiled", 0))
            aot = int(d.get("aotSteps", 0))
            tel["devices"] = {
                "rc": d.get("rc"),
                "cpus": d.get("cpus"),
                "retired": ret,
                "compiled": comp,
                "aotSteps": aot,
                "aotCoveragePct": round((aot * 100.0 / ret), 4) if ret > 0 else 0.0,
                "compiledCoveragePct": round((comp * 100.0 / ret), 4) if ret > 0 else 0.0,
                "mathSteps": int(d.get("mathSteps", 0)),
                "handoffs": int(d.get("handoffs", 0)),
                "mmio": int(d.get("mmio", 0)),
            }
        except Exception:
            pass
    m_ws = re.search(r"\[worker-stats\]\s+(.*)", log_text)
    if m_ws:
        ws = {}
        for k, v in re.findall(r"([a-zA-Z0-9_]+)=([0-9.]+)", m_ws.group(1)):
            ws[k] = float(v) if "." in v else int(v)
        tel["workerStats"] = ws
    m_x64 = re.search(r"\[x64-stats\]\s+(.*)", log_text)
    if m_x64:
        line = m_x64.group(1)
        xs = {}
        for k in (
            "steps", "block", "il", "aot", "aotEntries", "aotFb", "aotWalks",
            "aotMs", "aotCalls", "aotSkipNA", "aotSkipRej", "aotPosFb", "aotZeroFb",
            "aotYields", "dynJit", "dynComp", "dynSteps", "dynKB", "dynFlush",
            "math", "liveIl", "decodes", "oneMs", "hostMathMs", "sliceSetupMs",
            "walks", "writesToCode", "slices",
        ):
            m = re.search(rf"\b{k}=([0-9.]+)", line)
            if m:
                v = m.group(1)
                xs[k] = float(v) if "." in v else int(v)
        xs["totalFallbackExits"] = int(xs.get("aotPosFb", 0)) + int(xs.get("aotZeroFb", 0))
        m_top = re.search(r"topAotFb=\[([^\]]*)\]", line)
        if m_top:
            xs["topAotFb"] = m_top.group(1)
        m_top1 = re.search(r"topOne=\[([^\]]*)\]", line)
        if m_top1:
            xs["topOne"] = m_top1.group(1)
        tel["x64Stats"] = xs
    m_brk = re.search(r"\[broker\]\s+(.*)", log_text)
    if m_brk:
        tel["brokerLine"] = m_brk.group(1).strip()
    return tel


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


def run_wsl_reference(spec: dict, artifacts: dict, distro: str, rounds: int, share_dir: Path, use_drvfs: bool = False) -> dict:
    w_bin = artifacts.get("wsl_native_opt") or "$HOME/.cache/chrix_p41_opt/pm"
    cmd = spec["guest_cmd"].replace("/opt/pm", w_bin)
    if spec.get("share_rw"):
        target = win_to_wsl(share_dir) if use_drvfs else "$HOME/.cache/chrix_p41_io_ref"
        cmd = cmd.replace("/mnt/host", target)
        cmd = f'mkdir -p "{target}" && {cmd}'
    elif spec["bench"].startswith("cc1_"):
        cmd = f'mkdir -p "$HOME/.cache/chrix_p41_cc1" && {cmd.replace("/tmp/cc1out", "$HOME/.cache/chrix_p41_cc1")}'

    samples = []
    for rnd in range(rounds + 1):  # 0 = warmup, 1..rounds = measured
        t0 = time.perf_counter()
        p = run_wsl(distro, cmd, timeout=180, check=False)
        wall_ms = (time.perf_counter() - t0) * 1000.0
        parsed = parse_pm_result(p.stdout, spec["bench"])
        if rnd == 0:
            if p.returncode != 0 or parsed is None:
                samples.append({"round": 0, "warmup": True, "ok": False, "rc": p.returncode, "stderr": p.stderr[-400:], "stdout": p.stdout[-400:]})
            continue
        if p.returncode == 0 and parsed is not None:
            extra = {k: v for k, v in parsed.items() if k not in ("bench", "ms", "rate", "unit", "digest", "raw")}
            samples.append({
                "round": rnd, "ok": True, "rc": 0,
                "ms": parsed["ms"], "rate": parsed["rate"], "unit": parsed["unit"],
                "digest": parsed["digest"], "wallMs": round(wall_ms, 1), "extra": extra,
            })
        else:
            samples.append({
                "round": rnd, "ok": False, "rc": p.returncode,
                "wallMs": round(wall_ms, 1), "stderr": p.stderr[-400:], "stdout": p.stdout[-400:],
            })
    return summarize_samples(samples)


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
        env["CHRIX_RUNTIME"] = str(rt_worker)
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
                "stdout": (exc.stdout or "")[-500:] if isinstance(exc.stdout, str) else "",
                "stderr": (exc.stderr or "")[-500:] if isinstance(exc.stderr, str) else "",
            }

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
        elif KEEP_LOG:
            res["logTail"] = [l for l in combined.splitlines() if l.startswith(("[devices]", "[broker]"))]
        return res


def jitcache_dir_info(jdir: Path) -> dict:
    if not jdir.is_dir():
        return {"files": 0, "totalBytes": 0}
    bins = sorted(jdir.glob("*.bin"))
    return {
        "files": len(bins),
        "totalBytes": sum(b.stat().st_size for b in bins),
        "names": [b.name for b in bins],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, default=DEFAULT_RUNTIME, help="Chrix runtime dir (default .work/p32-rt)")
    ap.add_argument("--assets", type=Path, default=DEFAULT_ASSETS, help="amd64 assets manifest.json")
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_WORK, help="Scratch directory for compiled ELFs/overlay")
    ap.add_argument("--distro", default=DEFAULT_DISTRO, help="WSL2 reference distro")
    ap.add_argument("--rounds", type=int, default=3, help="Measured rounds per mode (in addition to 1 warmup)")
    ap.add_argument("--only", default="", help="Comma-separated substring filter on benchmark ids")
    ap.add_argument("--skip-build", action="store_true", help="Reuse already-built binaries and bench-overlay.ext4")
    ap.add_argument("--out", type=Path, default=None, help="JSON report output path")
    ap.add_argument("--admin-opt-in", action="store_true", help="Pass --admin-opt-in to chrix boot (required when this shell is elevated)")
    ap.add_argument("--keep-log", action="store_true", help="Keep the [devices]/[broker] log tail for successful boots too")
    ap.add_argument("--ninep-msize", type=int, default=0, help="A/B knob: remount /mnt/host with this 9P msize before share_rw benchmarks (0 = boot default)")
    args = ap.parse_args()
    global ADMIN_OPT_IN
    ADMIN_OPT_IN = args.admin_opt_in
    global KEEP_LOG
    KEEP_LOG = args.keep_log

    rt = args.runtime.resolve()
    cli = rt / "chrix.exe"
    rt_worker = rt / "worker"
    aot_dll = rt / "x64" / "chrix-aot.dll"
    if not cli.is_file() or not aot_dll.is_file():
        print(f"ERROR: missing runtime files under {rt}", file=sys.stderr)
        return 2
    aot_sha = sha256_file(aot_dll)
    worker_aot_sha = sha256_file(rt_worker / "chrix-aot.dll") if (rt_worker / "chrix-aot.dll").is_file() else ""
    print(f"[runtime] {rt}")
    print(f"[runtime] x64/chrix-aot.dll sha256={aot_sha} (expected p32={EXPECTED_P32_AOT_SHA}, match={aot_sha == EXPECTED_P32_AOT_SHA})")

    assets_manifest_path = args.assets.resolve()
    assets_dir = assets_manifest_path.parent
    manifest = json.loads(assets_manifest_path.read_text(encoding="utf-8"))
    base_cpio = assets_dir / manifest["Initrd"]

    work_dir = args.work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    if args.skip_build and (work_dir / "bench-overlay.ext4").is_file():
        bin_dir = work_dir / "stage" / "upper" / "opt" / "pm"
        w_bin = win_to_wsl(bin_dir)
        r_sync = run_wsl(
            args.distro,
            f'WSL_OPT="$HOME/.cache/chrix_p41_opt/pm" && rm -rf "$WSL_OPT" && mkdir -p "$HOME/.cache/chrix_p41_opt" && cp -a "{w_bin}" "$WSL_OPT" && echo "WSL_OPT=$WSL_OPT"',
            timeout=60,
            check=True,
        )
        wsl_opt = next((ln.split("=", 1)[1].strip() for ln in r_sync.stdout.splitlines() if ln.startswith("WSL_OPT=")), "$HOME/.cache/chrix_p41_opt/pm")
        artifacts = {
            "overlay": work_dir / "bench-overlay.ext4",
            "bin_dir": bin_dir,
            "lib_dir": bin_dir / "lib",
            "csrc_dir": bin_dir / "src",
            "wsl_native_opt": wsl_opt,
            "gcc_info": "reused",
            "binaries": {
                n: sha256_file(bin_dir / n)
                for n in ("pm_vec", "pm_crypto", "pm_cpu_db", "pm_mem_io", "pm_compile", "cc1")
                if (bin_dir / n).is_file()
            },
        }
    else:
        print("[build] Compiling C benchmarks, verifying emitted ISA, staging cc1 + 16 C units + ext4 ...", flush=True)
        artifacts = build_artifacts(work_dir, args.distro)
    print(f"[build] ready: {artifacts['gcc_info']}", flush=True)

    specs = define_benchmarks()
    if args.only:
        pats = [p.strip() for p in args.only.split(",") if p.strip()]
        specs = [s for s in specs if any(p in s["id"] or p in s["cat"] for p in pats)]
        if not specs:
            print(f"ERROR: --only {args.only!r} matched 0 benchmarks", file=sys.stderr)
            return 2

    # Warm WSL2 once and record host CPU model
    host_cpu = run_wsl(args.distro, 'lscpu | grep -m1 "Model name" | sed "s/.*:[[:space:]]*//"', check=False).stdout.strip()
    wsl_kernel = run_wsl(args.distro, "uname -mr", check=False).stdout.strip()

    report = {
        "schema": 1,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "runtime": str(rt),
        "aotDllSha256": aot_sha,
        "workerAotDllSha256": worker_aot_sha,
        "assetsManifest": str(assets_manifest_path),
        "rootSha256": manifest["RootSha"],
        "hostCpu": host_cpu,
        "wslDistro": args.distro,
        "wslKernel": wsl_kernel,
        "rounds": args.rounds,
        "binariesSha256": artifacts["binaries"],
        "benchmarks": [],
        "allPassed": True,
    }

    job_dir = work_dir / "jobs"
    job_dir.mkdir(exist_ok=True)
    share_root = work_dir / "share-rw"
    share_root.mkdir(exist_ok=True)
    jc_root = work_dir / "jitcache"
    if jc_root.exists():
        shutil.rmtree(jc_root, ignore_errors=True)
    jc_root.mkdir(exist_ok=True)

    for idx, spec in enumerate(specs, 1):
        bid = spec["id"]
        print(f"\n[{idx}/{len(specs)}] === {bid} (cat={spec['cat']}, cpus={spec['cpus']}, ram={spec['ram']}) ===", flush=True)
        b_share = share_root / bid
        if b_share.exists():
            shutil.rmtree(b_share, ignore_errors=True)
        b_share.mkdir(parents=True, exist_ok=True)

        # 1. WSL2 reference (native Linux FS; and also DrvFs /mnt/c 9P for 9P benchmarks)
        wsl_ref = run_wsl_reference(spec, artifacts, args.distro, args.rounds, b_share, use_drvfs=False)
        wsl_drvfs = None
        if spec.get("share_rw"):
            wsl_drvfs = run_wsl_reference(spec, artifacts, args.distro, args.rounds, b_share, use_drvfs=True)

        exp_digest = wsl_ref.get("digest") if wsl_ref.get("okCount", 0) > 0 else None
        print(
            f"  [WSL2]   ok={wsl_ref['okCount']}/{wsl_ref['count']} ms={wsl_ref.get('msMedian')} "
            f"[{wsl_ref.get('msMin')}..{wsl_ref.get('msMax')}] rate={wsl_ref.get('rateMedian')} {wsl_ref.get('unit','')} "
            f"digest={exp_digest}",
            flush=True,
        )
        if wsl_drvfs is not None:
            print(
                f"  [WSL9P]  ok={wsl_drvfs['okCount']}/{wsl_drvfs['count']} ms={wsl_drvfs.get('msMedian')} "
                f"rate={wsl_drvfs.get('rateMedian')} {wsl_drvfs.get('unit','')}",
                flush=True,
            )

        # Build job.cpio for this benchmark
        remount = ""
        if spec.get("share_rw") and args.ninep_msize > 0:
            remount = (f"umount /mnt/host\nmount -t 9p -o rw,nosuid,nodev,noexec,trans=virtio,version=9p2000.L,cache=none,msize={args.ninep_msize} host /mnt/host\n"
                       "grep ' /mnt/host ' /proc/mounts\n")
        job_script = f"#!/bin/sh\nset -e\n{remount}{spec['guest_cmd']}\n"
        job_cpio, job_sha = build_job_cpio(base_cpio, job_script, job_dir / f"{bid}.cpio")

        # 2. Chrix Cold jitcache: 1 warmup + N measured boots (CHRIX_NO_JITCACHE=1)
        cold_samples = []
        cold_warmup = run_chrix_single_boot(
            cli, rt_worker, assets_dir, manifest, artifacts["overlay"], job_cpio, job_sha,
            spec, work_dir, "cold", None, False, b_share if spec.get("share_rw") else None, exp_digest,
        )
        if not cold_warmup["ok"]:
            cold_warmup["round"] = 0
            cold_warmup["warmup"] = True
            cold_samples.append(cold_warmup)
        for r in range(1, args.rounds + 1):
            s = run_chrix_single_boot(
                cli, rt_worker, assets_dir, manifest, artifacts["overlay"], job_cpio, job_sha,
                spec, work_dir, "cold", None, False, b_share if spec.get("share_rw") else None, exp_digest,
            )
            s["round"] = r
            cold_samples.append(s)
        cold_sum = summarize_samples(cold_samples)
        print(
            f"  [Cold]   ok={cold_sum['okCount']}/{cold_sum['count']} ms={cold_sum.get('msMedian')} "
            f"[{cold_sum.get('msMin')}..{cold_sum.get('msMax')}] wall={cold_sum.get('wallMsMedian')}ms "
            f"rate={cold_sum.get('rateMedian')} {cold_sum.get('unit','')}",
            flush=True,
        )

        # 3. Chrix Warm jitcache: 1 cache-fill warmup into isolated CHRIX_JITCACHE_DIR + N measured boots
        b_jc = jc_root / bid
        warm_samples = []
        warm_fill = run_chrix_single_boot(
            cli, rt_worker, assets_dir, manifest, artifacts["overlay"], job_cpio, job_sha,
            spec, work_dir, "warm", b_jc, False, b_share if spec.get("share_rw") else None, exp_digest,
        )
        jc_info = jitcache_dir_info(b_jc)
        if not warm_fill["ok"]:
            warm_fill["round"] = 0
            warm_fill["warmup"] = True
            warm_samples.append(warm_fill)
        for r in range(1, args.rounds + 1):
            s = run_chrix_single_boot(
                cli, rt_worker, assets_dir, manifest, artifacts["overlay"], job_cpio, job_sha,
                spec, work_dir, "warm", b_jc, False, b_share if spec.get("share_rw") else None, exp_digest,
            )
            s["round"] = r
            warm_samples.append(s)
        warm_sum = summarize_samples(warm_samples)
        print(
            f"  [Warm]   ok={warm_sum['okCount']}/{warm_sum['count']} ms={warm_sum.get('msMedian')} "
            f"[{warm_sum.get('msMin')}..{warm_sum.get('msMax')}] wall={warm_sum.get('wallMsMedian')}ms "
            f"rate={warm_sum.get('rateMedian')} {warm_sum.get('unit','')} (jc={jc_info['files']} files, {jc_info['totalBytes']//1024} KiB)",
            flush=True,
        )

        # 4. Dedicated telemetry boots (chrix.x64-stats=1): cold + warm (to capture fallback counts & jitcache dynComp delta)
        tel_cold = run_chrix_single_boot(
            cli, rt_worker, assets_dir, manifest, artifacts["overlay"], job_cpio, job_sha,
            spec, work_dir, "cold", None, True, b_share if spec.get("share_rw") else None, exp_digest,
        )
        tel_warm = run_chrix_single_boot(
            cli, rt_worker, assets_dir, manifest, artifacts["overlay"], job_cpio, job_sha,
            spec, work_dir, "warm", b_jc, True, b_share if spec.get("share_rw") else None, exp_digest,
        )
        tc_x64 = tel_cold.get("telemetry", {}).get("x64Stats", {})
        tw_x64 = tel_warm.get("telemetry", {}).get("x64Stats", {})
        tc_dev = tel_cold.get("telemetry", {}).get("devices", {})
        print(
            f"  [Stats]  aotCov={tc_dev.get('aotCoveragePct')}% steps={tc_dev.get('retired')} "
            f"fbExits={tc_x64.get('totalFallbackExits')} (pos={tc_x64.get('aotPosFb')}, zero={tc_x64.get('aotZeroFb')}, skipRej={tc_x64.get('aotSkipRej')}) "
            f"dynComp={tc_x64.get('dynComp')}->{tw_x64.get('dynComp')} oneMs={tc_x64.get('oneMs')} topFb=[{tc_x64.get('topAotFb','')[:80]}]",
            flush=True,
        )

        bench_passed = (
            wsl_ref.get("okCount") == args.rounds
            and cold_sum.get("okCount") == args.rounds
            and cold_sum.get("failedCount", 0) == 0
            and warm_sum.get("okCount") == args.rounds
            and warm_sum.get("failedCount", 0) == 0
            and tel_cold["ok"]
            and tel_warm["ok"]
            and (wsl_drvfs is None or wsl_drvfs.get("okCount") == args.rounds)
        )
        if not bench_passed:
            report["allPassed"] = False

        ratio_cold = (
            round(cold_sum["msMedian"] / wsl_ref["msMedian"], 2)
            if cold_sum.get("msMedian") and wsl_ref.get("msMedian")
            else None
        )
        ratio_warm = (
            round(warm_sum["msMedian"] / wsl_ref["msMedian"], 2)
            if warm_sum.get("msMedian") and wsl_ref.get("msMedian")
            else None
        )
        ratio_vs_drvfs = (
            round(warm_sum["msMedian"] / wsl_drvfs["msMedian"], 2)
            if wsl_drvfs and warm_sum.get("msMedian") and wsl_drvfs.get("msMedian")
            else None
        )

        entry = {
            "id": bid,
            "category": spec["cat"],
            "bench": spec["bench"],
            "cpus": spec["cpus"],
            "ramMiB": spec["ram"],
            "passed": bench_passed,
            "expectedDigest": exp_digest,
            "wsl2": wsl_ref,
            "wsl2DrvFs9p": wsl_drvfs,
            "chrixColdJitcache": cold_sum,
            "chrixWarmJitcache": warm_sum,
            "jitcacheDir": jc_info,
            "ratioColdVsWsl2": ratio_cold,
            "ratioWarmVsWsl2": ratio_warm,
            "ratioWarmVsWsl2DrvFs9p": ratio_vs_drvfs,
            "telemetryCold": tel_cold,
            "telemetryWarm": tel_warm,
        }
        report["benchmarks"].append(entry)

        # Save incremental report after every benchmark so partial progress is never lost
        out_path = args.out if args.out else (work_dir / "report.json")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    # Clean up temp share dirs
    shutil.rmtree(share_root, ignore_errors=True)

    print("\n=== P4.1 NON-NPM PERFORMANCE MATRIX SUMMARY ===", flush=True)
    print(f"{'ID':22s} | {'WSL2 ms':>8s} | {'Cold ms':>8s} | {'Warm ms':>8s} | {'Warm/WSL':>8s} | {'Rate (Warm)':>15s} | {'AOT%':>7s} | {'FB Exits':>9s} | {'Pass'}")
    print("-" * 116)
    for b in report["benchmarks"]:
        w_ms = b["wsl2"].get("msMedian", -1)
        c_ms = b["chrixColdJitcache"].get("msMedian", -1)
        h_ms = b["chrixWarmJitcache"].get("msMedian", -1)
        rat = f"{b['ratioWarmVsWsl2']:.2f}x" if b["ratioWarmVsWsl2"] is not None else "ERR"
        rate_s = f"{b['chrixWarmJitcache'].get('rateMedian', 0):.2f} {b['chrixWarmJitcache'].get('unit', '')}"
        dev = b["telemetryCold"].get("telemetry", {}).get("devices", {})
        x64 = b["telemetryCold"].get("telemetry", {}).get("x64Stats", {})
        print(
            f"{b['id']:22s} | {w_ms:8.2f} | {c_ms:8.2f} | {h_ms:8.2f} | {rat:>8s} | {rate_s:>15s} | "
            f"{dev.get('aotCoveragePct', 0):6.2f}% | {x64.get('totalFallbackExits', -1):9d} | {'PASS' if b['passed'] else 'FAIL'}"
        )

    out_path = args.out if args.out else (work_dir / "report.json")
    print(f"\nReport written to: {out_path} (allPassed={report['allPassed']})", flush=True)
    return 0 if report["allPassed"] else 1


if __name__ == "__main__":
    sys.exit(main())
