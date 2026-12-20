# What the frozen Ubuntu loader actually requires

This is one specific `ld-linux-x86-64.so.2` (`c0b20d6e1ced12abfe0b1ef2b5b68017950beaaea3df69eb6949d73e0ecf7b40`)
and `libc.so.6` (`9941dc28e68bc5fd788d9cd024c69e68c791d63799e7538a97b6040dd9f50fb6`).
The DSO has a GNU `x86-64-baseline` property. **The native Ubuntu glibc dynamic gate now passes** when running with the paired XFP3 kernel and checked same-ISA host arithmetic leaf helper (`native/x64/host-math.md`); the `chrix.x64-reference=1` fallback remains available for reference-only verification and legacy XFP2 CPUID probes.

In addition to the dynamic glibc gate and native Ubuntu 26.04.1 amd64 userland (tools, Go binaries, Linux x64 Node.js/npm, and systemd PID 1), the native worker continues to pass the stock Alpine 3.24.4 x86_64 musl suite (`awk`/`sort`/`gzip`/`apk`/`jq`), `#XM` SIMD signal-frame retry (`amd64-simd-fault.c`), and the bounded checked position-independent managed x86-64 BlockIL tier (`native/x64/Engine.BlockIL.cs`). XFP3 (`0x58465033`) delivers precise synchronous SIMD `#XM` (vector 19) independently of x87 `#MF` (vector 16). `chrix-x64-steps.py` schema 8 extends schema 7 (288 binary64 samples) with 484 real-hardware rotate/flag vectors (`rotate-oracle.c`: `RCL`/`RCR` across 8/16/32/64-bit, 32-bit zero-extension on count 0, `CLC`/`STC`/`CMC`/`SAHF`/`LAHF`) for 4,314 total hardware vectors plus `BlockCases` (decoded and IL, cross-ASLR PIC reuse, mid-block `PageFault` and self-modifying-code precision). Prior evidence schemas retain their original scope.

| Gate | Verified | Notes / Remaining G5 Scope |
|---|---|---|
| Feature discovery | With paired XFP3 (`0x58465033`) and `hostMath=true`, CPUID leaf 0 exposes the real physical host vendor, leaf 1 advertises the checked host baseline bits (`0x07808111`: FPU, TSC, CX8, CMOV, MMX, FXSR, SSE, SSE2) plus supported SSE3/SSSE3/SSE4.1/SSE4.2 without AVX/XSAVE claims, and leaf `0x40000000` identifies `ChrixVirtCPU`. | `chrix.x64-reference=1` disables host math and reverts to synthetic `ChrixVirtCPU` (`0x01808110` on XFP2/XFP3) for reference regression and legacy XFP2 probes (`mmx-mf`, `mmx-address`). |
| Candidate level 1 & arithmetic | Checked fixed-leaf native arithmetic (`g5_math_vec` / `g5_math_x87` generated from `native/x64/math-forms.tsv`) satisfies `x86-64-baseline` without directly executing raw guest bytes. `Arithmetic.exe --host-math` verifies XMM/MMX/SSE2i/x87env/FP64 and `HostMathCases`. | Performance (the npm ladder, agent ratios and non-npm regressions), clean non-virtualized Windows machine, independent security review, and redistribution/license review remain separate G5 gates. |
| User-visible result | `boot-xmm-guest.py dynamic` outputs `G5-DYNAMIC libc write`, `G5-DYNAMIC child_exit=37`, and `worker exit=0`. Native Ubuntu 26.04.1 amd64 boots `dpkg`/`awk`/`sort`, native x64 Node.js/npm (including the frozen 98-package Preact/Vite/TypeScript/ESLint/esbuild `npm install` + `verify.mjs` `CHRIX-REGISTRY-SMOKE=42`), named environments, 9P/IPv4 grants, and systemd PID 1. | No unmodified glibc/ELF patching or loader tunables; no QEMU Linux-user or WSL at runtime. |

## What changed in the CPU and kernel

* MM0–7 are the **physical** low 64 bits of the existing x87 payload, not separate
  state or XMM registers. A nonzero x87 TOP requires mapping/rotating the logical ST
  slots in FXSAVE order. MMX writes the all-ones sign/exponent and sets all valid tags;
  EMMS empties the tags without erasing the eight physical payloads. Integer flags and
  MXCSR are preserved. The original MMX moves, packs, unpacks, compares, shifts,
  saturated/wrapping arithmetic, multiply/high/multiply-add and logic forms are all
  exercised against assembled Linux reference instructions.
* MMX reads permit unaligned addresses with AC clear. The low-half unpack memory
  forms read **four bytes**, not eight. With AC set or a noncanonical address, the
  real Linux oracle distinguishes #AC, #GP and #SS, including the RBP/R13 difference.
  For faulting MMX stores the native machine produced both the incoming TOP and zero:
  compare the physical 80-bit payloads, FTW, flags, original RIP, and unchanged memory,
  allowing only this representation difference. The successful path checks the complete
  logical image. `mmx-oracle.c` captures *fault-time* FP state from the signal frame.
* Pending x87 exceptions fault before the MMX data access. The kernel stamps
  `kw_regs._pad` (offset 276) with `0x58465032` at the handoff; no change in packet
  size. The worker sets CPUID.MMX only on that packet. The existing synchronous trap
  channel uses tagged #MF/#AC/#SS events. The guest kernel translates them into
  Linux signals, addresses and trap numbers; signal handlers may edit the saved state
  and retry the same RIP. No MMX capability is advertised to the older kernel.
* The XMM forms share the lane arithmetic, **not** the MMX tag mutation or exception
  checks. Their independent `oracle.sse2i.tsv` includes SSE2 integer arithmetic,
  comparisons, saturation, products, averages, SAD, shifts and interleaves. The
  separate `oracle.x87env.tsv` covers FWAIT, FNINIT/FNCLEX, FLDCW/FNSTCW and
  both FNSTSW forms: this is environmental support, not an x87 arithmetic unit.

## Reproduction

From Windows in this worktree run `python tools/chrix-x64-steps.py run`, then
`python tests/x64/check-step-evidence.py EVIDENCE`, and
`Arithmetic.exe --host-math EVIDENCE/oracle.tsv` with `CHRIX_DEVICE_SHIM` pointing at the built `chrix-device-shim.dll`.
Schema 8 binds all ten independent oracle files (4,314 rows); historical schemas retain their
original scope. Only the native oracle fixtures, never the guest ELF or signed DSO,
execute on the Linux builder CPU.

If the frozen G5 cache is missing, `tests/x64/build-clean-kernel.sh OUT ROOTFS SRC
CONFIG` uses a locally available LLVM-22 toolchain root, the pinned unkernel checkout,
and the hash-checked G5 config. It builds in its own writable work area with the first
two inputs mounted read-only. Optional fifth argument `PREVIOUS_CLEAN_OUT` overlays
a **completed clean build from this worktree**, retaining its original objects. Use a
new `OUT`, no network, and avoid performance windows. Stage the returned x64 kernel
alongside a fresh worker as in [XMM.md](XMM.md).

```powershell
wsl -d Ubuntu-26.04 --cd "$PWD" --exec python3 tests/x64/build-mmx-probes.py .work/mmx-guests
foreach ($test in 'mmx-task','mmx-mf','mmx-address','x87-env') {
    python tests/x64/boot-xmm-guest.py $test .work/mmx-guests --runtime $env:CHRIX_RUNTIME
}
python tests/x64/boot-xmm-guest.py dynamic .work/amd64-pxor/guests-final --runtime $env:CHRIX_RUNTIME
```

Run `mmx-old` separately with the **same worker** and the old x64 kernel. It must
observe MMX clear; `mmx-mf` must refuse that pair, not claim an untested signal path.
