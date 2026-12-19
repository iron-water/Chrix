# Chrix P4.1 Non-npm CPU & I/O Performance Matrix

Reproducible, bit-verified benchmark harness for measuring non-`npm` CPU, vector/FP, cryptography, compression, static C compilation (`1c/2c/4c/8c`), integer/branch/`R8–R15` register pressure, SQLite 3 transactions, memory copy/fill (`memcpy`/`memset`/`rep movsb`/`rep stosb`), and `9P` (`--share-rw`) throughput against native WSL2 using the exact same Linux x86-64 binaries.

## Benchmark Categories

1. **Vector / FP / FMA3 / F16C / x87** (`src/pm_vec.c`, compiled with `-O3 -march=x86-64-v3 -mfma -mf16c -mavx2`):
   - `vec_fma3_ps`: Packed 256-bit `vfmadd231ps` + `vfmsub231ps` (`GFLOP/s`)
   - `vec_fma3_pd`: Packed 128/256-bit `vfmadd231pd` + `vfmaddsub231pd` + `vfmsubadd231pd` (`GFLOP/s`)
   - `vec_avx2_perm_blend`: `vpermq` + `vperm2i128` + `vpblendd` + `vperm2f128` + `vmovmskps` + `vtestps` (`MOps/s`)
   - `vec_f16c_cvt`: `vcvtps2ph` + `vcvtph2ps` FP32↔FP16 conversions (`MConv/s`)
   - `vec_gemm_f32`: Blocked `192×192` AVX2+FMA3 SGEMM (`GFLOP/s`)
   - `vec_conv2d_f32`: `256×256` 3×3 2D AVX2+FMA3 image convolution (`MPix/s`)
   - `vec_x87_ldbl`: 80-bit `long double` x87 arithmetic (`MFlop/s`)
2. **Crypto, Hashing & Compression** (`src/pm_crypto.c`, using guest/WSL2 system `libcrypto.so.3`, `libz.so.1`, `libzstd.so.1` via `dlopen` + SSE4.2 `_mm_crc32_u64`):
   - `crypto_aes256_gcm`: OpenSSL 3 `EVP_aes_256_gcm` 8 MiB encrypt + 8 MiB decrypt + auth tag (16 MiB roundtrip, `MB/s`)
   - `crypto_sha256`: OpenSSL 3 `EVP_sha256` 32 MiB (`MB/s`)
   - `crypto_crc32c`: SSE4.2 hardware `_mm_crc32_u64` 64 MiB (`MB/s`)
   - `compress_zlib`: `libz.so.1` level-6 compress + decompress 8 MiB deterministic corpus (`MB/s`)
   - `compress_zstd`: `libzstd.so.1` level-3 compress + decompress 8 MiB deterministic corpus (`MB/s`)
3. **Static C Compilation (`1c/2c/4c/8c`), `R8–R15`/Branch Pressure, & SQLite 3** (`src/pm_compile.c` + `src/pm_cpu_db.c`):
   - `compile_cc1_{1c,2c,4c,8c}`: Real GCC 15 `cc1 -O0 -march=x86-64-v3` compiling 16 deterministic header-free C translation units in parallel across `1/2/4/8` vCPUs, verifying bit-identical `.s` assembly output digest (`TU/s`)
   - `compile_cc1_o2_1c`: Real GCC 15 `cc1 -O2 -march=x86-64-v3` 4-unit correctness/perf gate (on `.work/p32-rt`, exposes and retains the `SIGILL` failure in `libgmp.so.10:__gmpn_sub_n` caused by unimplemented `0xE3 JRCXZ`)
   - `cpu_int_branch_r8_r15`: 12-live-register (`R8–R15` pressure) branchy bytecode VM + 32K-node pointer-chasing BST (`MOps/s`)
   - `db_sqlite_mem`: Real `libsqlite3.so.0` `:memory:` bulk inserts + updates + indexed point selects + `GROUP BY` (`kOps/s`)
   - `db_sqlite_disk`: Real `libsqlite3.so.0` ext4 WAL bulk + 120 autocommit transactions + updates + selects + `GROUP BY` (`kOps/s`)
4. **Memory Copy/Fill & 9P Shared Directory (`--share-rw`)** (`src/pm_mem_io.c`):
   - `mem_memcpy_{64k,4m}`, `mem_memset_{64k,4m}`: glibc `memcpy` / `memset` (`MB/s`)
   - `mem_rep_movsb_{4k,64k}`, `mem_rep_stosb_{4k,64k}`: Explicit `rep movsb` / `rep stosb` (`MB/s`)
   - `io_ninep_seq_16m`: `--share-rw` `/mnt/host` 16 MiB sequential write (`fsync`) + uncached read (`MB/s`, compared vs WSL2 native `/tmp` and WSL2 `/mnt/c` DrvFs 9P)
   - `io_ninep_tree_250`: `--share-rw` `/mnt/host` 250 small files create + uncached walk/stat/read + cleanup (`files/s`)

## Usage

```powershell
# Full matrix against .work/p32-rt (default: 1 warmup + 3 rounds each for WSL2, Cold jitcache, Warm jitcache + telemetry)
python -B -u tests/perf-matrix/run.py --out .work/p41-matrix/report.json

# Run a single subset during P4.2-P4.6 iteration (e.g., only vector or 9P benchmarks)
python -B -u tests/perf-matrix/run.py --only vec_fma3,vec_f16c --skip-build
```

## Schema 2 reports, states and release gate

`run.py` writes `schema: 2` reports (`schema.v2.json`) with `profile` in
`diagnostic` (3 rounds) / `candidate` (10) / `release` (20), an `environment`
snapshot from `host_info.py` (commit, git dirtiness, Windows build, CPU, power
plan, clang/dotnet, asset manifest, initrd, kernel, AOT DLLs), the fixed
`workloads` id lists and, per benchmark, four independent states:

| State | Meaning |
| --- | --- |
| `cold` | New boot with `CHRIX_NO_JITCACHE=1` |
| `warm` | Restart using the same jitcache version |
| `persistent` | Repeated commands in one live guest session |
| `io-steady` | Repeated command after device/9P/network setup in one session |

Every state keeps all executed pairs in the order they ran (alternating
`wsl2`/`chrix`), retains failed samples verbatim and computes `pair_stats.py`
statistics (`validPairs`, `invalidRounds`, `eligible`, `ratioMedian`,
`ratioP95`, `ratioCI95`). Ratios are only emitted for an eligible sample
(>= 10 valid pairs, both orders, alternating, one digest). `g5.status` is
always `unverified`; the report never claims G5.

```powershell
# Diagnostic / candidate / release matrix runs
python -B -u tests/perf-matrix/run.py --profile diagnostic --out .work/p41-matrix/diagnostic.json
python -B -u tests/perf-matrix/run.py --profile candidate --out .work/p41-matrix/candidate.json
python -B -u tests/perf-matrix/run.py --profile release --out .work/p41-matrix/release.json

# Release gate: five gate classes (functional, proof, performance, security, cache identity).
# Proof input is the schema-2 manifest (ruleId chrix.dynjit.v2 + four ruleIds,
# runtimeVerified=false); --cache-identity is the cache identity evidence JSON.
python -B -u tests/perf-matrix/release_gate.py `
  --baseline .work/gate/baseline.json --candidate .work/gate/candidate.json `
  --agent .work/gate/agent/ --io .work/gate/io/ --npm .work/gate/npm/ `
  --functional .work/gate/functional.json --security .work/gate/security.json `
  --proof .work/gate/proof-result.json --cache-identity .work/gate/cache-identity.json `
  --targets vec_fma3_ps --agent-targets grep-tree --out .work/gate/result.json

# Unit tests (stdlib only, no guest/WSL/npm)
python -B -m unittest discover -s tests/perf-matrix -p "test_*.py" -v
```

Exit codes: `0` pass, `1` threshold failure, `2` rejected input/missing data
(including unverified G5 claims or non-release profiles).
