# Chrix

[简体中文](README.zh-CN.md)

Chrix runs a Linux kernel inside a regular Windows x64 process. The kernel is compiled to native x64 code; a separate C# engine executes Linux user programs. System calls go to the Linux kernel, not to a Windows compatibility layer. This execution path does not start WSL or a virtual machine.

Chrix focuses on full native Linux capability on Windows without Hyper-V or hardware virtualization. WSL2 is a separate Windows development and performance reference. Android-specific kernel and APK work comes **after** general Linux, execution, device and platform work, not ahead of them.

The native **ARM64** engine runs Ubuntu 26.04 with systemd and the pinned Alpine and Debian userlands. The native **x86-64** engine runs unmodified **Ubuntu 26.04.1 amd64 (glibc 2.43)**—including Ubuntu userland tools, native Linux x64 Node.js/npm, Go binaries (`esbuild`, `tsc`), persistent named environments (`--arch amd64`), 9P shares, trusted IPv4 loopback networking, and Ubuntu `systemd` PID 1—as well as Ubuntu klibc tools and stock Alpine 3.24.4 x86_64 musl (`awk`, `sort`, `gzip`, `apk`, `jq`). Native x86-64 runs guest code through the offline AOT native DLL and the checked online DynJIT by default: both translate guest instructions into host x86-64 code that is published write-then-execute (`W^X`, `PAGE_EXECUTE_READWRITE` is never requested). **Raw guest bytes are never executed directly**, every guest access still takes the checked soft-MMU path, and the checked C# interpreter, position-independent managed IL block tier and fixed host arithmetic leaves remain the semantic reference and the fallback whenever the environment does not qualify (no translator DLL, host below x86-64-v3, translator disabled, or incompatible DLL identity). No QEMU Linux-user and no WSL at runtime. An optional foreign-ABI kit also remains available for running amd64/i386 programs *inside the ARM64 guest*. Use trusted workloads only.

## Try it with a prepared runtime

This is a **source repository**, not a bootable download. The commands below assume you already have `chrix.exe` with its matching `worker/` and `assets/` directories. From that directory, in a **non-elevated** PowerShell:

```powershell
.\chrix.exe create demo restricted
.\chrix.exe start demo
```

Leave that terminal open. In a second PowerShell in the same directory:

```powershell
.\chrix.exe exec demo 'readlink /proc/1/exe'
.\chrix.exe stop demo
```

On the Ubuntu image the first command returns `/usr/lib/systemd/systemd`. The restricted profile starts without a network adapter or host-directory grant. `snapshot` remains the cold stopped-disk format. On amd64, `live checkpoint`, `live fork` and `live restore` additionally save RAM, Linux kernel state and device queues, then start a fresh Worker and rebind host resources. Existing TCP streams are reset during restore, while listening sockets are retained. Use `chrix.exe --help` for file transfers, port forwarding and the local MCP interface.

## What works in the development build

- [Run Linux applications](tests/linux-apps/): `chrix shell demo` opens a real guest PTY; `chrix run demo -- /usr/bin/sort ...` passes literal arguments, stdin, stdout, stderr and the exit status. `upload`/`download` move multi-frame files without replacing existing files. The optional local X11 viewer displays pixels from stock Linux X clients and delivers input without a host X server.

- [Distribution, package and service guide](tests/software/): create native ARM64 or `--arch amd64` Ubuntu 26.04 environments, register digest-pinned Alpine/Debian EROFS roots, install local signed packages, manage guest services, and optionally run amd64/i386 pipelines inside an ARM64 guest.
- The [Python](sdk/python/) and [Windows Node.js](sdk/js/) SDKs use the native broker. Separately, the [browser runtime](sdk/browser/) and [portable Node backend](sdk/js/portable.mjs) run Linux **locally** with Chrix's Wasm software CPU. Desktop browsers have run Alpine and Debian, including real four-vCPU work and restored live processes. The browser uses origin-private storage, not a remote shell. Physical mobile browsers are not qualified.
- [ARM64 container tests](tests/oci/) run the guest's own `runc`, `containerd` and Docker Engine 29.1.3. An offline image runs as PID 1 and exits 37 before and after a daemon restart. Separate guest runs confirmed `overlay2` and named-volume persistence; the optional container kernel enforced process, CPU and memory limits. An explicit Windows loopback port reached a container through Docker and stopped accepting connections after revocation. This is not a Docker Desktop, Internet NAT or VPN compatibility claim.
- The native Windows kernel is **not** UP-only. It boots 1 to 8 vCPUs (`--cpus`, `CONFIG_NR_CPUS=8`) with real secondary vCPU threads, quiesce and per-vCPU code caches, while 1 vCPU stays the backward-compatible create default. On amd64, live checkpoint, fork and restore preserve guest RAM, kernel state, device queues, active process state and the immutable disk baseline in a new Worker. Host handles and established TCP flows are rebound or reset according to the live protocol. The [native G5 dynamic glibc loader gate](tests/x64/XMM.md) passes with the paired XFP3 kernel and checked host arithmetic leaves, and native amd64 runs the frozen Preact/Vite/TypeScript/ESLint/esbuild `npm install` + smoke test. G5 qualification, clean non-virtualized machine qualification, independent security review and release-license review remain open.
- [Same-workload comparison](tests/parity/) runs identical Linux ELF workloads across reference environments (including AMD64 against WSL2) to validate functional coverage and performance. The current catalog is provisional: the two measured workflows do not establish an overall percentage. Android is a downstream target, not a dependency of the Windows runtime.

## Build from source

To compile and run the CLI help on Windows x64, install the .NET 11 SDK and run these commands from the repository root. No guest image is needed for this step:

```powershell
dotnet build product/Chrix.csproj -c Release
dotnet run --project product/Chrix.csproj -c Release --no-build -- --help
```

Building the CLI alone does **not** build a bootable Linux environment. The native build also needs the Visual Studio x64 C++ toolchain, Python, the matching upstream source and Linux build inputs; the optional network helper uses Go. Guest images, local build caches and archived test inputs are not included.

| Source | Role |
| --- | --- |
| [`product/`](product/) | Windows CLI, resource broker, environment lifecycle and MCP |
| [`native/g2/`](native/g2/) | Managed ARM64 interpreter, optional IL JIT and code generation |
| [`native/g3/`](native/g3/) | Kernel and worker build, isolation, virtio devices and guest agent |
| [`native/x64/`](native/x64/) | Native x86-64 guest execution (offline AOT DLL and online DynJIT by default; checked C# interpreter, PIC BlockIL and fixed host-math leaves as reference/fallback) and Linux user ABI |
| [`sdk/python/`](sdk/python/) | Instance-scoped Windows Python client |
| [`tools/`](tools/) and [`tests/`](tests/) | Build scripts, probes and test fixtures |

Chrix runs an adapted Linux kernel (`COPYING`) alongside Chrix's x86-64/ARM64 execution engines and Windows broker. Keep the per-file license identifiers and component notices; the [GPLv2 text](COPYING) applies to the components that identify it and does not replace the terms of third-party dependencies.

## License

[APACHE2.0NC-1.0](LICENSE) — Apache 2.0 terms with an Anthropic, PBC exclusion (https://github.com/tacticodotai/apache2.0nc). Components that identify themselves as GPL-2.0 (the adapted Linux kernel and related code) remain under the [GPLv2 text](COPYING); per-file SPDX identifiers and third-party notices stay as they are.
