# Chrix

[English](README.md) · [快速上手](https://github.com/iron-water/Chrix/wiki/Getting-Started-zh-CN) · [中文 Wiki](https://github.com/iron-water/Chrix/wiki/Home-zh-CN) · [常见问题](https://github.com/iron-water/Chrix/wiki/FAQ-zh-CN)

**在 Windows x64 上运行 Linux 程序，无需开启硬件虚拟化。** Chrix 把适配过的 Linux 内核加载到 Windows 工作进程中，由该内核处理 Linux 系统调用。Broker 管理环境、可写磁盘及获准共享的 Windows 资源。原生后端运行时不依赖 WSL、Hyper-V、WHP 或 Chrix 内核驱动。

你可以从 PowerShell 调用 Linux 工具，在多次启动间保留开发环境，或把运行中的 amd64 环境分出副本，让多个任务从同一份内存状态开始。

> **开发版仅供本机可信负载使用。** 仓库提供源码和构建工具。启动 Linux 还需要配套的运行包和客体镜像。只有源码时，请先看[构建与测试](#构建与测试)。

## 运行第一条命令

在已准备的 Ubuntu amd64 运行包目录中，以**普通用户身份打开 PowerShell 7**。使用框架依赖型构建时还需要 Windows x64 .NET 11 运行时。确认存在 `chrix.exe`、`worker/`、`x64/chrix-kernel.dll`、`assets/amd64/manifest.json` 及清单引用的文件。保留相互匹配的原生 DLL。示例用一个终端完成，请选尚未使用的环境名。

```powershell
.\chrix.exe list
.\chrix.exe create demo restricted --arch amd64 --offline --cpus 2 --ram 512
.\chrix.exe live start demo --detach
.\chrix.exe live status demo
.\chrix.exe live exec demo --id hello -- /bin/sh -c 'printf "hello from Linux\n"'
$LASTEXITCODE
```

`status` 返回的 `running` 应为 `true`，接着应看到 `hello from Linux` 和退出码 `0`。`--detach` 等到客体代理响应后才返回。普通的 `start demo jit` 和省略 `--detach` 的 `live start demo` 都会占用当前终端，后续命令需在第二个终端执行。只有以 live 模式启动的环境才能创建热检查点。

`restricted` 禁用网卡，禁止可写宿主共享和端口发布。省略配置名时，`create` 默认使用启用网络的 `trusted`。示例未授予任何宿主目录。要在这里结束，请运行 `./chrix.exe stop demo`。继续体验热检查点时，请让它保持运行。

## 从当前状态分叉，或恢复到早先的检查点

先在客体的内存文件系统写入 `before`，创建检查点，再改成 `after`。`fork` 捕获分叉时的状态。`restore` 读取之前的标签，父机停机后也能用。两个子机名和检查点标签都要用新名字。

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

预期 **`task-now` 输出 `after`，`task-then` 输出 `before`**。每台子机都有新的受限 Worker 和独立可写盘。执行下列清理命令前，请先复制要保留的成果。**`live drop` 会停止并删除指定的 live 子机。** 已停机的父环境与具名检查点仍留在磁盘上。

```powershell
.\chrix.exe live drop task-now
.\chrix.exe live drop task-then
```

amd64 和 ARM64 的 live 检查点可包含已授权的 9P 共享、端口转发和宿主权限。恢复会核验目录身份并重新签发授权。父子机使用同一宿主目录，子机需要另行发布端口。冲突处理见 [live 契约](api/live-v1/README.md)。恢复会保留客体任务与监听套接字，重置已建立的 TCP 流并更换启动 ID。检查点含敏感的内存与磁盘内容，请在原机、同一 Windows 用户、同一客体架构和匹配的运行包下使用。[活机器指南](https://github.com/iron-water/Chrix/wiki/Live-Machine-zh-CN)

## 按任务选择入口

| 目标 | 入口 | 行为 |
| --- | --- | --- |
| 普通环境交互 | `start demo jit`，另开终端运行 `shell demo` | 打开客体 PTY。配套的完整 amd64 Ubuntu 镜像可用 `start demo jit --init systemd`。 |
| 自动化执行 | `run demo -- /usr/bin/id` | 原样传递参数，分离输出流，返回客体退出码。`exec` 接受 shell 命令字符串。 |
| 传输文件 | `upload demo .\in.txt /tmp/in.txt` | `upload` 和 `download` 分块写入新目标。共享宿主目录需要单独授权。 |
| 复制停机盘 | `snapshot demo clean` 后执行 `restore demo clean demo-copy` | 创建保留磁盘内容的新环境。要保留运行中进程，请走 live 流程。 |
| 安装软件和运行服务 | [Linux 软件手册](tests/software/README.md) | 先确认客体架构、发行版与镜像前提。 |
| 嵌入应用 | [Python](sdk/python/README.md) · [Node.js](sdk/js/README.md) · [浏览器](sdk/browser/README.md) | Windows SDK 连接当前用户的 chrixd。便携 Node 和浏览器后端使用 Wasm。 |
| 接入智能体 | [CLI 与 SDK 示例](https://github.com/iron-water/Chrix/wiki/CLI-and-SDK-zh-CN) · [FuFuCode](https://github.com/iron-water/Chrix/wiki/FuFuCode-Integration-zh-CN) | 可选适配器支持客体执行、取消、工作区历史与 Git 变更。 |

## 运行原理

CLI、MCP 服务、[SDK](sdk/) 和[桌面应用](ui/Chrix.Desktop/) 通过 [Machine API v1](api/machine-v1/) 连接当前用户的 [chrixd](product/Daemon/)，由 chrixd 管理机器目录并连接各机 Broker。客户端按握手返回的能力选择功能。[两个 Docker 端点](api/docker-v1/) 分别维护状态。`chrix-engine` 使用客体 dockerd，`chrix` 由宿主分配隔离机。每个环境的内核、设备和用户态执行引擎位于独立的 [Worker](native/g3/) 进程内。该环境的 Linux 进程共享这个 Worker。可选网络辅助程序运行在 Broker 一侧。

| 执行路径 | 开发版覆盖 | 限制 |
| --- | --- | --- |
| Windows x64 上的 Linux amd64 | Ubuntu glibc、Alpine musl、Node/npm、systemd 和 [SMP](tests/smp/README.md) | 1–8 个 vCPU，最多 8192 MiB，受宿主资源准入限制。支持热恢复和冷盘恢复。 |
| Windows x64 上的 Linux ARM64 兼容层 | Ubuntu、Alpine、Debian 与部分[客体容器场景](tests/oci/README.md) | 需 ARM64 资产。双核 4 GiB 已验证热检查点、分叉、恢复和取消。两种 Docker 模式都需要匹配的容器介质。 |
| 浏览器与便携 Node | 本地 Wasm 软件 CPU，独立存储和快照格式 | 与 Windows Worker 的快照不互通。移动浏览器尚未验收。 |

ARM64 兼容层以功能对齐 amd64 为目标，不要求性能对齐。暂不支持 Windows on Arm 宿主；A64→x64 JIT 前端保留为备选，只有决定支持 Android 时才启动。

[amd64 引擎](native/x64/) 使用 [DynJIT](tools/aot/aot_dynjit.h) 把客体指令翻译成经过检查的宿主代码。生成代码时页面可写，发布后切换为可执行。访存经过软件 MMU。内核映射提示与物理帧代际用于淘汰失效的翻译结果。[Broker 缓存](native/g3/jitcache-broker.hpp) 可以跨次运行复用翻译产物。C# 解释器、IL 块、HostMath 与匹配的离线 AOT 保留为回退路径。[架构详解](https://github.com/iron-water/Chrix/wiki/Architecture-zh-CN)

## 构建与测试

在 Windows x64 的源码根目录使用[仓库指定的 .NET 11 SDK](global.json)。以下命令无需启动客体。

```powershell
dotnet build product/Chrix.csproj -c Release
dotnet run --project product/Chrix.csproj -c Release --no-build -- --help
dotnet build native/g3/managed/Chrix.Worker.csproj -c Release
dotnet run --project tests/live/codec/HotSnapshotCodec.Tests.csproj -c Release
```

要生成可启动目录，[打包脚本](tools/chrix-build.ps1) 还需要原生工具链、内核和匹配的镜像输入。项目使用 Python、MSVC C17/C++20，可选网络组件使用 Go 1.27。[构建指南](https://github.com/iron-water/Chrix/wiki/Build-and-Test-zh-CN) 说明输入路径、`-RequireComplete` 和整包测试。[编解码测试](tests/live/codec/README.md) 在内存中检查快照记录。[生命周期测试](tests/live/live_machine_test.py) 和[持续负载分叉测试](tests/live/busy_fork.py) 会启动真实客体。

验收 ARM64 热恢复与 4 GiB 启动时，将 `--cli` 指向带有配套 ARM64 客体资产的 P8 运行包：

```powershell
python -B tests/live/live_machine_test.py --cli .\package\chrix.exe --arch arm64 --cpus 2 --ram 4096
```

**FuFuCode** 从宿主仓库的 `ext/chrix/` 加载 Chrix 扩展。登记 NTFS 投影池后，可在托管工作区选择 `chrix`。绑定会话只在核验过的 Linux 实例中运行命令，绑定失效时拒绝执行。普通会话沿用原有命令执行器。详见[接口契约](api/provider-v1/README.md)和[端到端测试](tests/provider-v1/e2e/run.py)。

## 验证范围

amd64 开发基线 [568690b](https://github.com/iron-water/Chrix/commit/568690ba1217f946214b376301e71c1443dc9cec) 在本机通过了进程恢复、子机独立写入、命令取消与损坏检查点拒绝测试，也在 4 GiB、8 GiB 配置下跑通了八核编译负载。[性能矩阵](tests/perf-matrix/README.md) 与[智能体日常操作](tests/agent-ops/README.md) 分开衡量。G5 正式性能验收、禁用虚拟化的干净主机验收、独立安全审查与再分发审查仍未完成。[安全与限制](https://github.com/iron-water/Chrix/wiki/Security-and-Limitations-zh-CN)

[本机性能数据](https://github.com/iron-water/Chrix/wiki/Performance-zh-CN) 列出了三对 npm 计时与一次四核热分叉的原始结果。主机与打包要求见[干净主机验收清单](tests/clean-host/checks.md)和[离线包输入说明](tests/public-build/inputs.md)。

## 许可证

根目录 [LICENSE](LICENSE) 为自定义 `APACHE2.0NC-1.0`，第 10 条载有 Anthropic 排除条款。各组件请核对逐文件 SPDX 标识、适用的 [GPLv2 文本](COPYING) 和第三方声明。客体镜像另有许可条款。
