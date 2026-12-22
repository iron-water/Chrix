# Chrix

[简体中文](README.zh-CN.md) · [Getting Started](https://github.com/iron-water/Chrix/wiki/Getting-Started) · [Wiki](https://github.com/iron-water/Chrix/wiki/Home) · [FAQ](https://github.com/iron-water/Chrix/wiki/FAQ)

**Run real Linux programs, containers, and GUI apps on Windows x64 without hardware virtualization.** Chrix loads an adapted Linux kernel into an isolated Windows user-space Worker process, where the kernel handles real Linux system calls. A single per-user daemon (`chrixd`) owns machine state through [Machine API v1](api/machine-v1/README.md) (JSON-RPC 2.0 over a `CurrentUserOnly` named pipe). No WSL, Hyper-V, WHP, or ring-0 Chrix kernel driver is required.

> **Development build for trusted local workloads.** This documentation reflects baseline [`7ee3e8d`](https://github.com/iron-water/Chrix/commit/7ee3e8d434ef9e6a85d0c55ae6114a29608833ba) (product layer P0–P8, `rc14`/`rc14p`, December 2026). Full acceptance remains open for Docker Desktop live coexistence, the root cause of an initial `rc14p` whole-machine replay RAM mismatch, formal G5 performance qualification, clean-host testing without virtualization, independent security review, and redistribution review. See [What has been tested](#what-has-been-tested).

## Highlights

- **Single-owner control plane (`chrixd` + Machine API v1)** — [76 OpenRPC methods and 1 notification](api/machine-v1/openrpc.json) with capability negotiation, `instanceId`/`expectedId` optimistic concurrency, and single-use raw data pipes; shared by the CLI, MCP server, [.NET 11](sdk/dotnet/README.md), [Python](sdk/python/README.md), and [Node.js](sdk/js/README.md) SDKs, and the desktop app.
- **Live checkpoint, fork & restore on amd64 and ARM64** — Save running guest RAM, kernel `KW_PARK` state, and device state into DPAPI-sealed checkpoints; resume in a fresh Worker with authorized 9P shares, port publishing, and re-verified host grants. ARM64 live recovery has been exercised at 2 vCPUs and 4 GiB.
- **Two independent Docker modes** — [`chrix-engine`](api/docker-v1/contract.json) forwards to guest `dockerd` over private vsock `2:4045`; [`chrix`](api/docker-v1/contract.json) runs host-managed isolated containerd/EROFS/BuildKit workloads with Compose project DNS isolation, real Testcontainers + Ryuk, and pre-warmed container template reuse (PostgreSQL cold `183.688 s` → restored `26.444 s` / `25.523 s` in local runs).
- **Desktop UI, Linux GUI & audio** — Shared Avalonia 12.1.3 [`Chrix.Ui`](ui/Chrix.Ui/README.md) library and standalone tray app [`Chrix.Desktop`](ui/Chrix.Desktop/); Wayland relay (`2:4044`) supporting `foot`, GTK3, Firefox local pages, XWayland `xterm`, keyboard/mouse, and bidirectional UTF-8 clipboard; WASAPI audio bridge (`2:4046`) via PulseAudio/PipeWire-Pulse; and opt-in finite VirGL (`2:4047`).
- **Agent-oriented controls, telemetry & replay** — Optional kernel events ([`events-v1`](api/events-v1/README.md): `kernel.exec`, `kernel.connect`, `kernel.fileWrite`), cgroup v2 `EXE1`/`EXA1`/`EXA2` task accounting and budgets with `pause`/`terminate`/`resume`, single-vCPU offline deterministic whole-machine replay ([`tests/replay/real.py`](tests/replay/real.py)), secret-injecting egress proxy ([`SecretVault`](product/SecretVault.cs) / [`SecretEgressProxy`](product/SecretEgressProxy.cs)), local compute bridge (`2:4043`), CoW disk branching, and content-addressed HTTP Range capsules ([`Capsule.cs`](product/Capsule.cs)).
- **FuFuCode extension & Windows Terminal workflow** — Opt-in [`provider-v1`](api/provider-v1/README.md) integration loaded from FuFuCode `ext/chrix/` (with 21 lock keys defaulting to `Free`), workspace projection via NTFS ProjFS/CloudFiles, and [`tools/chrix-terminal.ps1`](tools/chrix-terminal.ps1) with ConPTY passthrough, Magpie sync, and incremental host-to-guest FUI updates.

## Run your first command

Open **PowerShell 7 as a standard user** in a prepared Ubuntu amd64 package directory containing `chrix.exe`, `worker/`, `x64/chrix-kernel.dll`, and `assets/amd64/manifest.json` (plus all referenced image files). Framework-dependent builds also need the Windows x64 .NET 11 runtime. Keep paired native DLLs together and use a fresh environment name.

```powershell
.\chrix.exe list
.\chrix.exe create demo restricted --arch amd64 --offline --cpus 2 --ram 512
.\chrix.exe live start demo --detach
.\chrix.exe live status demo
.\chrix.exe live exec demo --id hello -- /bin/sh -c 'printf "hello from Linux\n"'
$LASTEXITCODE
```

Expect `running: true` in `live status`, `hello from Linux`, and exit code `0`. `--detach` waits for the guest agent to respond before returning; omitting `--detach` keeps the terminal attached. `restricted` disables networking, writable host shares, and port publishing (bare `create` defaults to `trusted`, which enables networking). Stop with `.\chrix.exe stop demo`, or continue below to try live checkpointing and forking.

## Fork now or restore an earlier checkpoint

```powershell
.\chrix.exe live exec demo --id seed -- /bin/sh -c 'echo before > /dev/shm/chrix-note'
.\chrix.exe live checkpoint demo baseline
.\chrix.exe live checkpoints demo
.\chrix.exe live exec demo --id change -- /bin/sh -c 'echo after > /dev/shm/chrix-note'
.\chrix.exe live fork demo task-now
.\chrix.exe live exec task-now --id read-now -- /bin/cat /dev/shm/chrix-note
.\chrix.exe stop demo
.\chrix.exe live restore demo baseline task-then
.\chrix.exe live exec task-then --id read-then -- /bin/cat /dev/shm/chrix-note
```

Expect **`after` in `task-now`** and **`before` in `task-then`**, each running in a fresh Worker with an independent writable disk. When finished, delete the temporary children with `live drop` (the stopped parent and its `baseline` checkpoint remain):

```powershell
.\chrix.exe live drop task-now
.\chrix.exe live drop task-then
```

On both amd64 and ARM64, live checkpoints can record authorized 9P shares, published ports, and host grants. Restore re-verifies directory identity and reissues grants; forks do not inherit host listeners and require new ports. Established TCP streams reset and the boot ID rotates while tasks and listening sockets survive. See the [Live Machine guide](https://github.com/iron-water/Chrix/wiki/Live-Machine) and [live-v1 contract](api/live-v1/README.md).

## Choose a workflow

| Goal | Entry point | Guide |
| --- | --- | --- |
| Interactive terminal & Windows Terminal | `pwsh tools/chrix-terminal.ps1` or `start demo jit` + `shell demo` | [Getting Started](https://github.com/iron-water/Chrix/wiki/Getting-Started) |
| Daemon & Machine API v1 | `chrix daemon [--resident \| --idle-seconds N]` | [CLI, SDKs & MCP](https://github.com/iron-water/Chrix/wiki/CLI-and-SDK) |
| Embed via SDK or MCP | [.NET](sdk/dotnet/README.md) · [Python](sdk/python/README.md) · [Node.js](sdk/js/README.md) · [Browser Wasm](sdk/browser/README.md) · `chrix mcp` | [CLI, SDKs & MCP](https://github.com/iron-water/Chrix/wiki/CLI-and-SDK) |
| Live fork, restore & cold CoW branches | `live checkpoint/fork/restore` · `rollback` · `branch create/fanout/promote` | [Live Machine](https://github.com/iron-water/Chrix/wiki/Live-Machine) |
| Docker Engine & isolated containers | `chrix-engine` (`dockerd`) · `chrix` (isolated / BuildKit / Compose / templates) | [Docker & Containers](https://github.com/iron-water/Chrix/wiki/Docker-and-Containers) |
| Desktop UI, Linux GUI & audio | `Chrix.Desktop` · Wayland/XWayland · WASAPI audio · opt-in VirGL | [Desktop & Linux Apps](https://github.com/iron-water/Chrix/wiki/Desktop-and-Linux-Apps) |
| Kernel events, budgets & replay | `events.*` · `metrics.get` · `budget.*` · `replay.*` | [Telemetry & Replay](https://github.com/iron-water/Chrix/wiki/Telemetry-and-Replay) |
| Agent sandboxing & capsules | `chrix secret` · `--egress-policy` · `--compute-bridge` · `chrix capsule` | [CLI, SDKs & MCP](https://github.com/iron-water/Chrix/wiki/CLI-and-SDK) |
| FuFuCode workspace provider | `ext/chrix/` in FuFuCode host checkout ([`provider-v1`](api/provider-v1/README.md)) | [FuFuCode Integration](https://github.com/iron-water/Chrix/wiki/FuFuCode-Integration) |
| Install distros, services & cross-ABI | `distro` · `service` · `pkg install-local` · `--abi amd64\|i386` | [Software Guide](tests/software/README.md) |

## Architecture overview

```text
CLI / MCP / .NET, Python, Node SDKs / Chrix.Desktop & Chrix.Ui / FuFuCode ext/chrix / Docker clients
    └─ chrixd (single owner, Machine API v1 over chrix-<SID>; Docker pipes chrix-engine-<SID> / chrix-docker-<SID>)
        └─ Per-machine Broker (policy, leases, 9P, egress proxy, SecretVault, compute bridge, DPAPI checkpoints)
            └─ Zero-cap AppContainer Worker (native shim, Linux kernel, virtio, vsock 4040–4047, CPU engine)
```

| Execution path | Coverage at `7ee3e8d` | Notes |
| --- | --- | --- |
| **Linux amd64 on Windows x64** | Main path: Ubuntu (glibc), Alpine (musl), Node/npm, systemd, SMP, Docker, Wayland/XWayland, audio, VirGL (opt-in), telemetry, budgets, replay | 1–8 vCPUs, up to 8192 MiB subject to host admission. |
| **Linux ARM64 on Windows x64** | Feature-parity track: Ubuntu, Alpine, Debian, in-guest containers, both Docker endpoints, FuFuCode `provider-v1`, live fork/restore (tested at 2c / 4 GiB) | Requires ARM64 assets; no performance-parity target; guest GUI untested. Windows on Arm host is unsupported. |
| **Browser & portable Node (Wasm)** | Local ARM64 Wasm interpreter with OPFS / local storage and subset `initialize({major:1})` handshake | Separate snapshot and storage format; mobile browsers unqualified. |

The amd64 engine translates guest code into checked W^X host code via [DynJIT](tools/aot/aot_dynjit.h) with a software MMU, frame-generation SMC tracking, and an optional [broker translation cache](native/g3/jitcache-broker.hpp); C# interpreter, IL blocks, HostMath, and offline AOT remain available as fallbacks. The kernel enforces Landlock v11, BPF syscall verifier, fixed x86-64 seccomp ABI, gated `io_uring`, and cgroup v2 `CHRXACT1` task accounting. See [Architecture](https://github.com/iron-water/Chrix/wiki/Architecture).

## Build and test

On Windows x64 with [.NET SDK 11.0.100](global.json) (no guest assets needed):

```powershell
dotnet build product/Chrix.csproj -c Release
dotnet build native/g3/managed/Chrix.Worker.csproj -c Release
dotnet build sdk/dotnet/Chrix.Sdk.csproj -c Release
dotnet build ui/Chrix.Desktop/Chrix.Desktop.csproj -c Release
dotnet run --project tests/live/codec/HotSnapshotCodec.Tests.csproj -c Release
python -B tools/product-contracts.py
```

Full bootable assembly via [`tools/chrix-build.ps1`](tools/chrix-build.ps1) and offline bundles via [`tools/chrix-bundle.ps1`](tools/chrix-bundle.ps1) also require MSVC C17/C++20, Python 3.11+, Go 1.27.0 (for networking), a built PE guest kernel, and matching guest assets. See [Build and Test](https://github.com/iron-water/Chrix/wiki/Build-and-Test) for packaging, live recovery, Docker, provider, replay, and UI verification commands.

## What has been tested

On the `rc14`/`rc14p` local acceptance run (anchored to `3475f77` working tree, committed in [`7ee3e8d`](https://github.com/iron-water/Chrix/commit/7ee3e8d434ef9e6a85d0c55ae6114a29608833ba)):

- **Contracts & Machine API**: `tools/product-contracts.py` passes (76 OpenRPC methods, 216 schemas, 1 notification, 21 provider lock keys, 49 isolated Docker routes, 73 live vectors, 90 event vectors, fake server 100/100); real `chrixd` suite passed **87** cases (85 main + 2 conditional).
- **Live recovery & FuFuCode**: amd64 and ARM64 (2 vCPUs / 4096 MiB) passed live checkpoint/fork/restore, writable 9P shares, port republishing, and grant rebinding; both architectures passed `provider-v1` end-to-end inside `FumoHost` (140-file enumeration, locked CPU guard, unload fail-closed).
- **Docker, GUI, audio & telemetry**: Both Docker endpoints passed unmodified Testcontainers Postgres/Redis + Ryuk and Compose DNS isolation; Postgres template reuse dropped cold `183.688 s` to `26.444 s` / `25.523 s`. `Chrix.Ui` (9 Avalonia Headless pages + 33 real-service checks), Wayland (`foot`, GTK3, Firefox local page, XWayland `xterm`), PulseAudio/PipeWire WASAPI (9600 frames drained), opt-in VirGL (`Mesa 26.0.8` 16×16 readback), `kernel.exec`/`kernel.connect`, and cgroup v2 CPU/instruction budgets passed.
- **Open items**: Live coexistence with a running Docker Desktop instance is untested (no Desktop context on host); the first `rc14p` whole-machine replay run hit one final guest RAM mismatch (20 subsequent replays across 4 new recordings passed, root cause open); formal G5 performance qualification, clean-host testing without virtualization, independent security review, and redistribution review remain open.

See [Performance](https://github.com/iron-water/Chrix/wiki/Performance) (including `rc14` 10-pair `npm install` median ratio `8.6857` vs WSL2 and 88-pair `agent-ops` geometric mean `2.7573`) and [Security and Limitations](https://github.com/iron-water/Chrix/wiki/Security-and-Limitations).

## License

The root [LICENSE](LICENSE) is custom `APACHE2.0NC-1.0` (includes an Anthropic exclusion in section 10). Follow per-file SPDX identifiers, the [GPLv2 text](COPYING) where applicable, and third-party notices. Guest distribution images carry their own terms.
