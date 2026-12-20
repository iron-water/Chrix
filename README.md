# Chrix

[简体中文](README.zh-CN.md) · [Getting started](https://github.com/iron-water/Chrix/wiki/Getting-Started) · [Wiki](https://github.com/iron-water/Chrix/wiki/Home) · [FAQ](https://github.com/iron-water/Chrix/wiki/FAQ)

**Run Linux programs on Windows x64 without enabling hardware virtualization.** Chrix loads an adapted Linux kernel into a Windows worker process. The kernel handles Linux system calls. A broker manages the environment, its writable disk and the Windows resources you choose to share. Running the native backend requires no WSL, Hyper-V, WHP or Chrix kernel driver.

Use it to run a Linux tool from PowerShell, keep a project environment between sessions, or fork a running amd64 environment so two tasks can start from the same in-memory state.

> **Development build for trusted local workloads.** This repository contains source and build tools. Booting Linux requires a matching runtime package and guest assets. If you have a source checkout only, start with [Build and test](#build-and-test).

## Run your first command

Open **PowerShell 7 as a standard user** in a prepared Ubuntu amd64 package directory. A framework-dependent build also needs the Windows x64 .NET 11 runtime. Check for `chrix.exe`, `worker/`, `x64/chrix-kernel.dll` and `assets/amd64/manifest.json` with all its referenced files. Keep the paired native DLLs together. Use an unused environment name. The commands below use a single terminal.

```powershell
.\chrix.exe list
.\chrix.exe create demo restricted --arch amd64 --offline --cpus 2 --ram 512
.\chrix.exe live start demo --detach
.\chrix.exe live status demo
.\chrix.exe live exec demo --id hello -- /bin/sh -c 'printf "hello from Linux\n"'
$LASTEXITCODE
```

Look for `running: true` in the status response, then `hello from Linux` and exit code `0`. `--detach` waits for the guest agent to answer. Both `start demo jit` and `live start demo` without `--detach` keep the first terminal occupied. With a foreground start, open a second terminal for commands. Only a live start enables live checkpoints.

`restricted` disables the network adapter and disallows writable host shares and port publishing. A bare `create` defaults to `trusted`, which enables networking. The example grants no host directory. To finish here, run `./chrix.exe stop demo`. To try a checkpoint, leave it running.

## Fork now or restore an earlier checkpoint

This example writes `before` to a file in guest memory, takes a checkpoint, then writes `after`. `fork` captures the current state. `restore` reads the earlier label, even if the parent has since stopped. Use fresh names for both children and the label.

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

Expect **`after` in `task-now`** and **`before` in `task-then`**. Each child runs in a fresh restricted Worker with a separate writable disk. Copy out any work you need before running the following cleanup. **`live drop` stops and deletes a live child.** The stopped parent and its named checkpoint remain on disk.

```powershell
.\chrix.exe live drop task-now
.\chrix.exe live drop task-then
```

Live mode requires an amd64 guest without host shares, port forwards or extra host grants. Restore retains guest tasks and listening sockets, resets established TCP streams and rotates the boot ID. Checkpoints contain sensitive RAM and disk contents. Keep them on the original machine under the same Windows user with a matching runtime. [Live machine guide](https://github.com/iron-water/Chrix/wiki/Live-Machine)

## Choose a workflow

| Goal | Entry point | What to expect |
| --- | --- | --- |
| Use a normal environment | `start demo jit` then `shell demo` in another terminal | Guest PTY. Use `start demo jit --init systemd` for a compatible full amd64 Ubuntu image. |
| Automate a command | `run demo -- /usr/bin/id` | Literal arguments, separate output streams and guest exit status. `exec` accepts a shell command string. |
| Move files | `upload demo .\in.txt /tmp/in.txt` | `upload` and `download` stream to a new destination. Host directory sharing is a separate grant. |
| Copy a stopped disk | `snapshot demo clean` then `restore demo clean demo-copy` | New environment with disk contents. Running processes require the live workflow. |
| Install packages or run services | [Linux software guide](tests/software/README.md) | Check guest architecture, distribution and image prerequisites. |
| Embed Chrix | [Python](sdk/python/README.md) · [Node.js](sdk/js/README.md) · [Browser](sdk/browser/README.md) | The Windows SDKs use a local broker. Portable Node and browser execution use Wasm. |
| Integrate an agent | [CLI and SDK examples](https://github.com/iron-water/Chrix/wiki/CLI-and-SDK) · [FuFuCode](https://github.com/iron-water/Chrix/wiki/FuFuCode-Integration) | Opt-in adapters for guest execution, cancellation, workspace history and Git changes. |

## How it works

The [CLI and broker](product/) own host policy and disk handles. Each environment runs its kernel, devices and user execution engine in a separate [Worker](native/g3/). Guest Linux processes share that Worker. The optional network helper runs on the broker side.

| Execution path | Development coverage | Limits |
| --- | --- | --- |
| Linux amd64 on Windows x64 | Ubuntu with glibc, Alpine with musl, Node/npm, systemd and [SMP](tests/smp/README.md) | 1–8 vCPUs, up to 8192 MiB subject to host admission. Live and cold recovery. |
| Linux ARM64 on Windows x64 | Ubuntu, Alpine, Debian and selected [in-guest container tests](tests/oci/README.md) | Requires ARM64 assets. Up to 1536 MiB. Cold recovery only on Windows. |
| Browser and portable Node | Local Wasm CPU, separate storage and checkpoint format | No snapshot interchange with the Windows Worker. Mobile browsers remain unqualified. |

The [amd64 engine](native/x64/) translates guest instructions into checked host code using [DynJIT](tools/aot/aot_dynjit.h). Code pages are writable during emission and executable after publication. Guest memory accesses go through a software MMU. Kernel mapping hints and frame generations invalidate stale translations. A [broker cache](native/g3/jitcache-broker.hpp) can reuse translations across runs. The C# interpreter, IL blocks, HostMath and matching offline AOT remain available as fallbacks. [Architecture](https://github.com/iron-water/Chrix/wiki/Architecture)

## Build and test

From the source root on Windows x64, use the [.NET 11 SDK specified by this repository](global.json). These checks work without starting a guest.

```powershell
dotnet build product/Chrix.csproj -c Release
dotnet run --project product/Chrix.csproj -c Release --no-build -- --help
dotnet build native/g3/managed/Chrix.Worker.csproj -c Release
dotnet run --project tests/live/codec/HotSnapshotCodec.Tests.csproj -c Release
```

For a bootable directory, [the packaging script](tools/chrix-build.ps1) also needs the native toolchain, kernel and matching image inputs. The repository uses Python, MSVC C17/C++20 and optionally Go 1.27 for networking. The [build guide](https://github.com/iron-water/Chrix/wiki/Build-and-Test) covers input paths, `-RequireComplete` and package-level tests. The [codec suite](tests/live/codec/README.md) exercises the snapshot record in memory. [Lifecycle](tests/live/live_machine_test.py) and [busy fork](tests/live/busy_fork.py) tests run a real guest.

**FuFuCode** requires a host build with the [registration hooks](integrations/FuFuCode/Host/README.md), `FUFUCODE_CHRIX=1` and a [managed workspace](integrations/FuFuCode/Workspace/README.md) with `provider` set to `chrix`. Only sessions in the managed view use [guest commands](integrations/FuFuCode/Shell/README.md). A mapping error there fails the command without launching a Windows shell.

## What has been tested

The development baseline [568690b](https://github.com/iron-water/Chrix/commit/568690ba1217f946214b376301e71c1443dc9cec) passed local tests for guest process recovery, independent child writes, cancellation and damaged checkpoint rejection. Eight-vCPU compile workloads ran with 4 and 8 GiB. The [performance matrix](tests/perf-matrix/README.md) and [agent operations](tests/agent-ops/README.md) track separate workloads. Formal G5 performance qualification, clean-host testing with virtualization disabled, independent security review and redistribution review remain open. [Security and limitations](https://github.com/iron-water/Chrix/wiki/Security-and-Limitations)

[Local measurements](https://github.com/iron-water/Chrix/wiki/Performance) include the three npm timing pairs and a four-vCPU live fork. [Clean-host checks](tests/clean-host/checks.md) and [bundle inputs](tests/public-build/inputs.md) describe the remaining host and packaging requirements.

## License

The root [LICENSE](LICENSE) is the custom `APACHE2.0NC-1.0` with an Anthropic exclusion in section 10. Follow individual SPDX identifiers, the [GPLv2 text](COPYING) for applicable components and third-party notices. Guest images have their own terms.
