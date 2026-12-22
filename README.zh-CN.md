# Chrix

[English](README.md) · [快速上手](https://github.com/iron-water/Chrix/wiki/Getting-Started-zh-CN) · [中文 Wiki](https://github.com/iron-water/Chrix/wiki/Home-zh-CN) · [常见问题](https://github.com/iron-water/Chrix/wiki/FAQ-zh-CN)

**无需开启硬件虚拟化，在 Windows x64 上运行真 Linux 程序、容器与图形应用。** Chrix 将适配后的 Linux 内核加载到隔离的 Windows 用户态 Worker 进程中，由真内核处理 Linux 系统调用；每用户常驻服务 `chrixd` 通过 [Machine API v1](api/machine-v1/README.md)（`CurrentUserOnly` 命名管道上的 JSON-RPC 2.0）统一拥有全部机器状态。原生后端不依赖 WSL、Hyper-V、WHP 或 ring-0 内核驱动。

> **开发版仅供本机可信负载使用。** 本文对应基线 [`7ee3e8d`](https://github.com/iron-water/Chrix/commit/7ee3e8d434ef9e6a85d0c55ae6114a29608833ba)（产品层 P0–P8，`rc14`/`rc14p`，2026-12）。以下事项仍开放：与运行中 Docker Desktop 的实机共存、`rc14p` 首次整机回放终态 RAM 差异根因、G5 正式性能验收、禁用虚拟化的干净主机验收、独立安全审查及再分发审查。详见[验证现状](#验证现状)。

## 核心亮点

- **单一状态所有者（`chrixd` + Machine API v1）** — [76 个 OpenRPC 方法与 1 类通知](api/machine-v1/openrpc.json)，支持握手能力协商、`instanceId`/`expectedId` 乐观并发守卫及单次原始字节数据管道；CLI、MCP 服务、[.NET 11](sdk/dotnet/README.md)、[Python](sdk/python/README.md)、[Node.js](sdk/js/README.md) SDK 与桌面端共用同一边界。
- **双架构热检查点、分叉与恢复（amd64 / ARM64）** — 将运行中客体 RAM、内核 `KW_PARK` 状态与设备状态写入 DPAPI 封印检查点，在新 Worker 中恢复，并支持已授权的 9P 共享、端口重发布与宿主授权重绑定。ARM64 已实测 2 vCPU / 4 GiB 热恢复。
- **两个独立 Docker 模式** — [`chrix-engine`](api/docker-v1/contract.json) 经私有 vsock `2:4045` 转发至客体真 `dockerd`；[`chrix`](api/docker-v1/contract.json) 由宿主编排隔离的 containerd/EROFS/BuildKit 容器，支持 Compose 项目级 DNS 隔离、原版 Testcontainers + Ryuk 与预热模板秒开（本机实测 PostgreSQL 冷启 `183.688 s` → 恢复 `26.444 s` / `25.523 s`）。
- **桌面界面、Linux 图形与声音** — 共享 Avalonia 12.1.3 组件库 [`Chrix.Ui`](ui/Chrix.Ui/README.md) 与独立托盘应用 [`Chrix.Desktop`](ui/Chrix.Desktop/)；Wayland 中继（`2:4044`）跑通 `foot`、GTK3、Firefox 本地页、XWayland `xterm`、键鼠与双向 UTF-8 剪贴板；WASAPI 声音桥（`2:4046`）对接 PulseAudio/PipeWire-Pulse；另支持显式授权的有限 VirGL（`2:4047`）。
- **面向智能体的观测、预算与回放** — 可选内核事件流（[`events-v1`](api/events-v1/README.md)：`kernel.exec`、`kernel.connect`、`kernel.fileWrite`）、基于 cgroup v2 `EXE1`/`EXA1`/`EXA2` 的任务计量与预算（`pause`/`terminate`/`resume`）、单核离线确定性整机回放（[`tests/replay/real.py`](tests/replay/real.py)）、盲凭据注入代理（[`SecretVault`](product/SecretVault.cs) / [`SecretEgressProxy`](product/SecretEgressProxy.cs)）、本地算力桥接（`2:4043`）、冷盘 CoW 分支回滚与 HTTP Range 可复现胶囊（[`Capsule.cs`](product/Capsule.cs)）。
- **FuFuCode 扩展与 Windows Terminal 工作流** — 由 FuFuCode `ext/chrix/` 加载的可选 [`provider-v1`](api/provider-v1/README.md) 扩展（21 个默认 `Free` 锁键）与 NTFS ProjFS/CloudFiles 工作区投影；[`tools/chrix-terminal.ps1`](tools/chrix-terminal.ps1) 提供原生 VT ConPTY 透传、Magpie 脱敏同步及宿主机 FUI 自动增量追平。

## 运行第一条命令

在已准备好的 Ubuntu amd64 运行包目录中，以**普通用户身份打开 PowerShell 7**。确认包含 `chrix.exe`、`worker/`、`x64/chrix-kernel.dll`、`assets/amd64/manifest.json` 及清单引用的镜像文件。框架依赖型构建还需 Windows x64 .NET 11 运行时。请保留相互匹配的原生 DLL，并使用尚未占用的环境名。

```powershell
.\chrix.exe list
.\chrix.exe create demo restricted --arch amd64 --offline --cpus 2 --ram 512
.\chrix.exe live start demo --detach
.\chrix.exe live status demo
.\chrix.exe live exec demo --id hello -- /bin/sh -c 'printf "hello from Linux\n"'
$LASTEXITCODE
```

预期 `live status` 返回 `running: true`，终端输出 `hello from Linux`，退出码为 `0`。`--detach` 等待客体代理响应后返回；省略时会占用当前终端。`restricted` 禁用网卡、可写宿主共享与端口发布（省略配置名时默认 `trusted` 并开启网络）。结束可运行 `.\chrix.exe stop demo`，或继续体验热检查点与分叉。

## 从当前状态分叉，或恢复早先的检查点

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

预期 **`task-now` 输出 `after`、`task-then` 输出 `before`**，各子机运行在独立的新 Worker 与可写盘上。完成后用 `live drop` 清理临时子机（已停机父机与 `baseline` 检查点保留）：

```powershell
.\chrix.exe live drop task-now
.\chrix.exe live drop task-then
```

amd64 与 ARM64 的热检查点均可记录已授权的 9P 共享、已发布端口与宿主授权；恢复时核验目录身份并重新签发授权，分叉不继承宿主监听端口。已建立 TCP 连接会重置、启动 ID 轮换，进程与监听套接字保留。详见[活机器指南](https://github.com/iron-water/Chrix/wiki/Live-Machine-zh-CN)与 [live-v1 契约](api/live-v1/README.md)。

## 按任务选择入口

| 目标 | 入口 | 文档 |
| --- | --- | --- |
| 交互终端与 Windows Terminal | `pwsh tools/chrix-terminal.ps1` 或 `start demo jit` + `shell demo` | [快速上手](https://github.com/iron-water/Chrix/wiki/Getting-Started-zh-CN) |
| 常驻服务与 Machine API v1 | `chrix daemon [--resident \| --idle-seconds N]` | [CLI、SDK 与 MCP](https://github.com/iron-water/Chrix/wiki/CLI-and-SDK-zh-CN) |
| SDK 与 MCP 嵌入 | [.NET](sdk/dotnet/README.md) · [Python](sdk/python/README.md) · [Node.js](sdk/js/README.md) · [浏览器 Wasm](sdk/browser/README.md) · `chrix mcp` | [CLI、SDK 与 MCP](https://github.com/iron-water/Chrix/wiki/CLI-and-SDK-zh-CN) |
| 热分叉恢复与冷盘 CoW 分支 | `live checkpoint/fork/restore` · `rollback` · `branch create/fanout/promote` | [活机器](https://github.com/iron-water/Chrix/wiki/Live-Machine-zh-CN) |
| Docker 引擎与隔离容器模式 | `chrix-engine`（`dockerd`）· `chrix`（隔离 / BuildKit / Compose / 模板） | [Docker 与容器](https://github.com/iron-water/Chrix/wiki/Docker-and-Containers-zh-CN) |
| 桌面端、Linux 图形与声音 | `Chrix.Desktop` · Wayland/XWayland · WASAPI 声音 · 显式授权 VirGL | [桌面与 Linux 应用](https://github.com/iron-water/Chrix/wiki/Desktop-and-Linux-Apps-zh-CN) |
| 内核事件、预算与整机回放 | `events.*` · `metrics.get` · `budget.*` · `replay.*` | [观测与回放](https://github.com/iron-water/Chrix/wiki/Telemetry-and-Replay-zh-CN) |
| 智能体沙箱与可复现胶囊 | `chrix secret` · `--egress-policy` · `--compute-bridge` · `chrix capsule` | [CLI、SDK 与 MCP](https://github.com/iron-water/Chrix/wiki/CLI-and-SDK-zh-CN) |
| FuFuCode 工作区扩展 | FuFuCode 仓库 `ext/chrix/`（[`provider-v1`](api/provider-v1/README.md)） | [FuFuCode 接入](https://github.com/iron-water/Chrix/wiki/FuFuCode-Integration-zh-CN) |
| 发行版、服务与跨 ABI 软件 | `distro` · `service` · `pkg install-local` · `--abi amd64\|i386` | [Linux 软件手册](tests/software/README.md) |

## 架构概览

```text
CLI / MCP / .NET、Python、Node SDK / Chrix.Desktop 与 Chrix.Ui / FuFuCode ext/chrix / Docker 客户端
    └─ chrixd（单一所有者，chrix-<SID> Machine API v1；Docker 管道 chrix-engine-<SID> / chrix-docker-<SID>）
        └─ 每机 Broker（策略、租约、9P、盲凭据代理、SecretVault、算力桥、DPAPI 检查点）
            └─ 零能力 AppContainer Worker（原生 shim、Linux 内核、virtio、vsock 4040–4047、CPU 引擎）
```

| 执行路径 | `7ee3e8d` 覆盖范围 | 说明 |
| --- | --- | --- |
| **Windows x64 上的 Linux amd64** | 主线：Ubuntu glibc、Alpine musl、Node/npm、systemd、SMP、Docker、Wayland/XWayland、声音、显式授权 VirGL、观测、预算与回放 | 1–8 vCPU，最高 8192 MiB（受宿主资源准入限制）。 |
| **Windows x64 上的 Linux ARM64** | 功能对齐线：Ubuntu、Alpine、Debian、客体容器、双 Docker 端点、FuFuCode `provider-v1`、热分叉与恢复（已测 2c / 4 GiB） | 需 ARM64 资产；不设性能对齐目标；客体 GUI 未测。不支持 Windows on Arm 宿主。 |
| **浏览器与便携 Node（Wasm）** | 本地 ARM64 Wasm 解释器，OPFS / 本地存储，支持 `initialize({major:1})` 子集握手 | 独立快照与存储格式；移动浏览器尚未验收。 |

amd64 引擎通过 [DynJIT](tools/aot/aot_dynjit.h) 按严格 W^X 把客体指令翻译为受检宿主代码，配合软件 MMU、物理帧代际 SMC 追踪与可选 [Broker 缓存](native/g3/jitcache-broker.hpp)；C# 解释器、IL 块、HostMath 与离线 AOT 保留作回退。内核开启 Landlock v11、BPF syscall 验证器、修复后的 x86-64 seccomp ABI、受控 `io_uring` 与 cgroup v2 `CHRXACT1` 任务计量。详见[架构详解](https://github.com/iron-water/Chrix/wiki/Architecture-zh-CN)。

## 构建与测试

在 Windows x64 使用[仓库指定的 .NET SDK 11.0.100](global.json)（无需客体镜像）：

```powershell
dotnet build product/Chrix.csproj -c Release
dotnet build native/g3/managed/Chrix.Worker.csproj -c Release
dotnet build sdk/dotnet/Chrix.Sdk.csproj -c Release
dotnet build ui/Chrix.Desktop/Chrix.Desktop.csproj -c Release
dotnet run --project tests/live/codec/HotSnapshotCodec.Tests.csproj -c Release
python -B tools/product-contracts.py
```

通过 [`tools/chrix-build.ps1`](tools/chrix-build.ps1) 或 [`tools/chrix-bundle.ps1`](tools/chrix-bundle.ps1) 组装可启动运行包时，还需 MSVC C17/C++20、Python 3.11+、Go 1.27.0（可选网络组件）、匹配的 PE 客体内核与客体资产。详见[构建与测试](https://github.com/iron-water/Chrix/wiki/Build-and-Test-zh-CN)。

## 验证现状

基于 `rc14`/`rc14p` 本机验收记录（构建于 `3475f77` 工作树，已提交为 [`7ee3e8d`](https://github.com/iron-water/Chrix/commit/7ee3e8d434ef9e6a85d0c55ae6114a29608833ba)）：

- **契约与 Machine API**：`tools/product-contracts.py` 全过（76 方法、216 schema、1 类通知、21 个锁键、49 条隔离 Docker 路由、73 条 live 向量、90 条事件向量、假服务端 100/100）；真 `chrixd` 套件通过 **87** 项（主套件 85 + 条件 2）。
- **热恢复与 FuFuCode**：amd64 与 ARM64（2 vCPU / 4096 MiB）通过热检查点/分叉/恢复、可写 9P 共享、端口重发布与授权重绑；双架构在真实 `FumoHost` 中通过 `provider-v1`（140 文件枚举、CPU 锁拦截、卸载失败关闭）。
- **Docker、图形、声音与观测**：两端点均通过原版 Testcontainers Postgres/Redis + Ryuk 与 Compose DNS 隔离；Postgres 模板冷启 `183.688 s` 降至恢复 `26.444 s` / `25.523 s`。`Chrix.Ui`（9 页 Headless + 33 项真端检查）、Wayland（`foot`、GTK3、Firefox 本地页、XWayland `xterm`）、PulseAudio/PipeWire WASAPI（9600 帧排空）、有限 VirGL（`Mesa 26.0.8` 16×16 读回）、`kernel.exec`/`kernel.connect` 与 cgroup v2 CPU/指令预算均通过。
- **开放事项**：与运行中 Docker Desktop 共存尚未实测（本机无 Desktop context）；`rc14p` 首次整机回放出现一次终态 RAM 摘要差异（后续 4 份新录制 20 次回放全过，根因待定位）；G5 正式性能验收、禁用虚拟化干净主机验收、独立安全审查及再分发审查仍开放。

详见[性能数据](https://github.com/iron-water/Chrix/wiki/Performance-zh-CN)（含 `rc14` 10 对 `npm install` 相对 WSL2 中位比 `8.6857` 及 88 对 `agent-ops` 几何均值 `2.7573`）与[安全与限制](https://github.com/iron-water/Chrix/wiki/Security-and-Limitations-zh-CN)。

## 许可证

根目录 [LICENSE](LICENSE) 为自定义 `APACHE2.0NC-1.0`（第 10 条载有 Anthropic 排除条款）。各组件请核对逐文件 SPDX 标识、适用的 [GPLv2 文本](COPYING)与第三方声明。客体发行版镜像另有许可条款。
