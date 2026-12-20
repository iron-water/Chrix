# AMD64 XMM boundary checks

Legacy `66 0F EF /r` (PXOR) reads two full 128-bit operands. `F3 0F 6F/7F /r`
(MOVDQU) lets a guest seed and observe that state. Neither writes RFLAGS. XMM0–15
use the first sixteen 16-byte slots of `kw_regs.v` (byte offset 288); they are part
of each task's existing handoff packet, not state on the worker, PID or page table.
The AMD64 kernel/worker pair transports MXCSR and a legacy FXSAVE image. The
`XFP2` pair implements original MMX and `#MF`/`#AC`/`#SS`; `XFP3` (`0x58465033`)
adds synchronous SIMD `#XM` (vector 19) and pairs with the checked same-ISA host
arithmetic leaf helper (`native/x64/host-math.md`); see [baseline feature gates](BASELINE.md).
AVX/XSAVE is not advertised by this XFP3 pair (with the paired XFP4 kernel ABI and an AVX2-capable
host, CPUID may advertise x86-64-v3 instead), and raw guest bytes are never executed on the host
CPU: only translator-emitted host code (offline AOT DLL or online DynJIT) is published
write-then-execute there, while the checked C# interpreter stays the semantic reference and the
fallback whenever that environment does not qualify. See
[ADR-0015](../../docs/adr/0015-native-execution-layers.md).

`python tools/chrix-x64-steps.py run` compares native Linux register and memory
results; `python tests/x64/check-step-evidence.py EVIDENCE` exercises the offline
verifier against missing, truncated and changed files. Only dedicated, statically
assembled reference instructions run natively. An aligned 16-byte operand cannot
straddle a 4 KiB page. Native unaligned PXOR faults with #GP even when the second
page is absent. Cross-page MOVDQU tests separately require a real page fault,
no partial register **or memory** update, and a successful retry.

For guest checks use a **new runtime directory** under this worktree's `.work`.
The new CPU and x64 kernel are a pair: the R1 kernel does not implement the new
signal frame, x86 #GP / #DE dispatch, openat flags or 144-byte x86 stat layout.
Keep the original stage, kernel and reports intact. With the read-only frozen G5
build cache, signed Ubuntu inputs and already staged broker/device shim (no network):

```powershell
$root = Join-Path $PWD '.work/x64-repro'
$env:CHRIX_RUNTIME = "$root/runtime/worker"
New-Item -ItemType Directory -Path $env:CHRIX_RUNTIME,"$root/runtime/x64" | Out-Null
Copy-Item .work/product/worker/chrix-device-shim.dll $env:CHRIX_RUNTIME
wsl -d Ubuntu-26.04 --cd "$PWD" --exec bash tests/x64/build-dynamic-kernel.sh .work/x64-repro/kernel
Copy-Item "$root/kernel/chrix-kernel.dll" "$root/runtime/x64/"
dotnet build native/g3/managed/Chrix.Worker.csproj -c Release --artifacts-path "$root/obj" -o $env:CHRIX_RUNTIME
wsl -d Ubuntu-26.04 --cd "$PWD" --exec python3 tests/x64/build-xmm-guests.py .work/xmm-guests
wsl -d Ubuntu-26.04 --cd "$PWD" --exec python3 tests/x64/build-abi-probe.py .work/x64-repro/abi
python tests/x64/boot-xmm-guest.py abi .work/x64-repro/abi --runtime $env:CHRIX_RUNTIME
python tests/x64/boot-xmm-guest.py context .work/xmm-guests --runtime $env:CHRIX_RUNTIME
```

Choose a **new** build directory each time. Replace `context` with `signal`,
`alignment` or `dynamic` to run independent gates. `context` requires a real
`CLONE_VM` child inheriting and changing XMM9/15, exit 37, and its waiting parent
retaining its own state. Each gate checks the actual worker exit, not just a marker:

- **Signal ABI:** the frozen integer-only frame leaves `fpstate` null. The new
  kernel emits a 64-byte-aligned legacy FP area and restores XMM and MXCSR; the
  ABI fixture also edits a saved XMM register and requires an invalid MXCSR on
  sigreturn to kill only the offending child. XSAVE extensions are not supported.
- **Alignment ABI:** the frozen kernel delivers `SIGBUS/BUS_ADRALN`; the new x64
  kernel delivers `SIGSEGV/SI_KERNEL`, null `si_addr`, original RIP. An aligned
  access to a protected page remains a page fault, not a #GP. Integer divide
  errors have a separate x64-only event tag and deliver `SIGFPE/FPE_INTDIV`.
- **Dynamic ELF:** the child has `PT_INTERP=/lib64/ld-linux-x86-64.so.2` and
  `DT_NEEDED=libc.so.6`, both from the same signed root archive. Success requires
  the exact guest line `G5-DYNAMIC libc write`, the supervisor's verified
  `G5-DYNAMIC child_exit=37`, and a clean worker exit. Retirement counts and an
  isolated worker launch are not substitutes for this gate. With the paired XFP3
  kernel and checked host arithmetic leaves (`hostMath=true`), this unmodified
  dynamic gate passes cleanly; guest CPUID.1:EDX exposes the checked host baseline
  bits (`0x07808111`) without AVX/XSAVE claims, and leaf `0x40000000` reports
  `ChrixVirtCPU`. Passing `chrix.x64-reference=1` selects the synthetic reference
  fallback (`0x01808110`), which preserves legacy XFP2 probe checks (`mmx-mf`,
  `mmx-address`) and still rejects the baseline glibc loader as expected.
  Do not patch libc, set a loader tunable, change the child, or fabricate CPUID/auxv.
