# Chrix

[English](README.md)

Chrix 在普通 Windows x64 进程中运行 Linux 内核。内核编译为 x64 原生代码，Linux 用户程序则由独立的 C# 执行器运行。系统调用交给 Linux 内核处理，不翻译成 Windows 调用；运行时不启动 WSL 或虚拟机。

**核心目标是无需 Hyper-V 即可在 Windows 原生运行完整 Linux 内核与用户态能力。** WSL2 单独作为 Windows 开发体验与性能参照。Android 内核适配、系统镜像和 APK 运行放在通用 Linux、执行引擎、设备和平台能力之后，不抢占前面这些工作。

在 Windows x64 的原生后端，**ARM64** 可启动带 systemd 的 Ubuntu 26.04，以及 Alpine 和 Debian 用户空间；**x86-64** 可直接运行原版未修改的 **Ubuntu 26.04.1 amd64（glibc 2.43）**——包含常用用户态工具、原生 Linux x64 Node.js/npm、Go 二进制（`esbuild`、`tsc`）、具名持久环境（`--arch amd64`）、9P 目录共享、可信 IPv4 回环网络及 Ubuntu `systemd` PID 1——以及 Ubuntu klibc 工具和 Alpine 3.24.4 原版 musl（`awk`/`sort`/`gzip`/`apk`/`jq`）。原生 x86-64 默认经离线 AOT 原生 DLL 与受检在线 DynJIT 执行：两者把客体指令翻译成宿主 x86-64 代码，代码页按 W^X 先可写、编译完成后翻可执行发布（从不申请 `PAGE_EXECUTE_READWRITE`）。**原始客体字节永不直接执行**，每次客体访存仍走受检软 MMU；受检 C# 解释器、位置无关托管 IL 基本块层与固定同 ISA 算术叶函数保留为语义参考与环境不满足时的回退（无翻译 DLL、宿主不足 x86-64-v3、翻译器被禁用或DLL 身份不匹配）。运行时不使用 QEMU Linux-user 或 WSL。只运行可信代码，进程隔离不是安全认证。

## 已有运行包时如何启动

本仓库提供源码，不附带可启动的镜像。若已有与 `worker/`、`assets/` 匹配的 `chrix.exe`，在包目录中打开**非管理员** PowerShell：

```powershell
.\chrix.exe create demo restricted
.\chrix.exe start demo
```

保持该终端开启，在同一目录另开终端：

```powershell
.\chrix.exe exec demo 'readlink /proc/1/exe'
.\chrix.exe stop demo
```

Ubuntu 镜像会返回 `/usr/lib/systemd/systemd`。`restricted` 默认没有网卡，也不会共享宿主目录。`snapshot` 仍是已停机磁盘格式。amd64 另提供 `live checkpoint`、`live fork` 和 `live restore`，保存 RAM、Linux 内核状态与设备队列，在新 Worker 中重新绑定宿主资源。恢复时已有 TCP 流会重置，监听 socket 会保留。文件复制、端口转发和本地 MCP 的用法见 `chrix.exe --help`。

## 开发版已能做什么

- [直接运行 Linux 应用](tests/linux-apps/)：`chrix shell demo` 打开独立的客体终端；`chrix run demo -- /usr/bin/sort ...` 原样传递参数，区分标准输出、错误和退出码。`upload`/`download` 可分块复制文件且不覆盖已有目标。可选的本地 X11 查看器显示客体应用真实像素，并把键鼠输入送回应用，不依赖 Windows X server。

- [发行版、包管理和服务手册](tests/software/)：Windows 原生支持创建 ARM64 或 `--arch amd64` 的 Ubuntu 26.04 具名环境，也可注册固定 Alpine/Debian、离线装包、管理客体服务；可选的 ARM64 客体内兼容套件仍保留对照。
- [Python](sdk/python/) 和 [Windows Node SDK](sdk/js/) 走原生 broker。另有[浏览器本地运行时](sdk/browser/)和[便携 Node 后端](sdk/js/portable.mjs)：Chrix 的 Wasm 软件 CPU 已在桌面浏览器里运行 Alpine 和 Debian，验证了四个虚拟 CPU 和热恢复。浏览器用自己的私有存储，不连远程 Linux；手机浏览器实机未认证。
- [ARM64 容器测试](tests/oci/) 运行客体自己的 `runc`、`containerd` 和 Docker Engine 29.1.3。离线镜像中的进程确实是 PID 1，在 daemon 重启前后都返回 37。另已实测 `overlay2` 和命名卷持久化；可选容器内核能限制进程数、CPU 和内存。Windows 的显式回环端口经 Docker 抵达容器，撤权后拒绝新连接。此结果不涵盖 Docker Desktop、公网 NAT 或 VPN。
- Windows 原生内核**不是** UP-only：支持 1–8 个 vCPU（`--cpus`，`CONFIG_NR_CPUS=8`），带真实 secondary vCPU 线程、quiesce 与每 vCPU 代码缓存，创建环境仍保留 1 核默认值。amd64 已支持 `live checkpoint`、`live fork` 和 `live restore`，在新 Worker 中恢复客体 RAM、内核状态、设备队列与运行中进程，并重新绑定宿主资源。已有 TCP 流会在恢复时重置，监听 socket 保留。[Ubuntu 原生 amd64 glibc 动态加载门禁](tests/x64/XMM.md)已通过配对 XFP3 内核与受检同 ISA 算术叶函数，并完成空缓存冻结 Preact/Vite/TypeScript/ESLint/esbuild `npm install` 与 `verify.mjs` 实跑。G5 性能验收、干净无虚拟化机器验证、独立安全审查及分发许可审查仍未闭合。
- [双基线对照](tests/parity/)在 Chrix 与参照环境之间运行同一份 Linux ELF 工作负载（含 AMD64 对照 WSL2），持续验证功能覆盖与性能表现。目前清单还在补全，两项实测不能换算成整体百分比。Android 是后续方向，不是 Windows 运行时的依赖。

## 编译命令行工具

在 Windows x64 上安装 .NET 11 SDK 后，从源码根目录运行：

```powershell
dotnet build product/Chrix.csproj -c Release
dotnet run --project product/Chrix.csproj -c Release --no-build -- --help
```

这两条命令不需要客体镜像，也不会生成完整运行包。编译原生内核与工作进程还需要 Visual Studio x64 C++ 工具链、Python、匹配的上游源码和 Linux 构建输入；可选网络辅助程序使用 Go。命令行和 broker 在 [`product/`](product/)，执行器与设备在 [`native/`](native/)，构建与测试入口在 [`tools/`](tools/) 和 [`tests/`](tests/)。

Chrix 基于适配版 Linux 内核与自研执行/宿主桥接组件构建。各组件按自身许可标识使用，并保留各源码目录说明及适用的 [GPLv2 许可文本](COPYING)。

## 许可

[APACHE2.0NC-1.0](LICENSE) —— Apache 2.0 条款 + 排除 Anthropic, PBC 使用（https://github.com/tacticodotai/apache2.0nc）。以 GPL-2.0 标识的组件（适配版 Linux 内核及相关代码）仍适用 [GPLv2 许可文本](COPYING)；各文件 SPDX 标识与第三方声明保持不变。
