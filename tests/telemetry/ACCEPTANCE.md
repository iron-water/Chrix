# P7 · 双核内核事件与任务预算验收

status: current · 2026-12-22

使用同一套 amd64 Windows bundle、真实 Linux 与实际 guest agent 复跑。联合内核由最新 P8 基线、P3 containers 配置、PSI 和 P7 overlay 构建。任务归属、预算和退休见 [ACCOUNTING.md](ACCOUNTING.md)。

## 合入范围

| 路径 | 修改 |
| --- | --- |
| `native/g3/build-linux.sh`、`tools/chrix-kernel.sh`、`native/g3/event-kernel.*`、`event-wire.h`、`event-stamp.py` | 在当前 SMP/P8 overlay 后叠加执行、regular-file 写、主动 TCP 确立事件与 guest→host 4040 权限检查。在 `.chrix` 预留区写 `CHRXEVP1` 与 `CHRXACT1`，保留 P3 containers 与 PSI。 |
| `native/g3/build-worker.py`、`event-integrate.py`、`event-shim.inc` | 加入 native 事件队列、vCPU 边界 handoff、整机预算停车和快照互斥。P8 重映射时从已验证的实际映射读事件描述，快照恢复时重绑 hook。 |
| `native/g3/managed/{Program,Rpc,EventBudget,EventCounters,EventWorker,KernelEvents}.cs` | vCPU 真实线程 CPU 时间、op64–70、`limits[23]` bit 1、关停水位与 Worker 排空。P4 的 `limits[16]` isolated share 位与本链路共存。 |
| `product/{Broker,Control,GuestProcessChannel}.cs`、`product/Daemon/{Catalog,Execution,Features,Lifecycle,Router,Server,Snapshots,TaskAccounting,Telemetry}.cs` | 绑定已核实的 pipe owner、activation 与 guest agent。合并 task 和整机报告，接公开 Events v1、预算、EXE1 与 checkpoint。保留 Docker endpoint/isolated share 路由及 G3 的 owner PID、CAS、agent-ready。 |
| `native/g3/guest/{agent.c,process-stream.h,process-accounting.h}`、`native/g3/event-task.h` | 保留 EXE1 op22，加入专用 EXA1 session、真实 cgroup 归属、采样、组内停控与退休。 |
| `tests/telemetry/` | 组件验证、双核实机、分层溢出、静态任务探针与镜像重包。 |

公共 Machine、Events v1 和 Docker schema 沿用冻结版本。P4/G7 合入时继续使用主线的 endpoint、isolated 启动选项、镜像目录及 capability 接口。

## 构建工件

| Bundle 路径 | 输入 |
| --- | --- |
| `x64/chrix-kernel.dll` | 联合 P3/P7/P8/PSI amd64 PE。保存 `build-inputs.txt`、`kernel.config` 和 `psi-overlay.txt` 作为同一次编译的证据。 |
| `worker/chrix-device-shim.dll` | 用 `native/g3/build-worker.py` 生成当前 P8 shim，`native/x64/emit-math.py` 生成与 Worker 相同 catalog 的 `g5math.asm`，用 `ml64` 和 MSVC C17 `/W4 /WX` 编译链接。导出 `g5_math_version/vec/x87`。 |
| `worker/Chrix.Worker.exe`、`Chrix.Worker.dll`、`.deps.json`、`.runtimeconfig.json` | 同一源码基线的 Worker Release，amd64 测试。 |
| `chrix.exe`、`chrix.dll`、`.deps.json`、`.runtimeconfig.json` | Product Release，`CHRIX_RUNTIME` 指向 bundle 下 `worker/`。已有 x64 apphost 可与同名构建输出配对。 |
| 产品根和 `worker/` 的 `chrix-owner.exe`、`chrix-job.dll` | 同一次已有 G3 launcher/job 构建。 |
| `$assets` 和 `$legacy` | `$legacy` 为 G3 Ubuntu amd64 原 manifest，提供 `/usr/bin/python3` 和 `/usr/bin/curl`。`$assets` 是从同一 manifest 重包仅替换 agent 的版本。 |

在 WSL Ubuntu-26.04 中从现有只读构建缓存取固定 Linux tree、LLVM 22 与 G1 配置。以 G8 根的 WSL 绝对路径 `$g8` 运行下列命令。`CHRIX_G8_BUILD_CACHE` 默认指 WSL 用户的 `.cache`，可指向已有缓存。内核在私有 tmpfs 中构建，持久输出进入 G8 的 `.p7/kernel-accounting/`。containers profile 保留 `IO_URING`、cgroup/memcg、namespaces、overlay、bridge/netfilter、seccomp/Landlock，补充验收需要的 `IPV6`、`FHANDLE` 和 `PSI`。

```bash
cd "$g8"
CHRIX_KERNEL_PROFILE=containers CHRIX_G8_KERNEL_ARTIFACTS=kernel-recheck bash tests/telemetry/build-kernel.sh "$g8"
mkdir -p .p7/exe1-build/tmp
export TMPDIR="$PWD/.p7/exe1-build/tmp"
export ZIG_GLOBAL_CACHE_DIR="$PWD/.p7/exe1-build/global-cache"
export ZIG_LOCAL_CACHE_DIR="$PWD/.p7/exe1-build/local-cache"
# Point zig_tool at the existing Zig 0.16.0 executable.
"$zig_tool" cc -target x86_64-linux-musl -mcpu=baseline -std=c17 -static -Os -s -Wall -Wextra -Werror native/g3/guest/agent.c -o .p7/exe1-build/agent
"$zig_tool" cc -target x86_64-linux-musl -mcpu=baseline -std=c17 -static -Os -s -Wall -Wextra -Werror tests/telemetry/accounting-probe.c -o .p7/exe1-build/accounting-probe
```

Windows 上从 G8 根调用打包脚本。`$repackHelper` 是既有 `.work/product-v1/guest-repack/chrix-guest-agent-repack.py`，`$legacy` 是 `.work/product-v1/g3/process-bundle/assets/amd64/manifest.json`。重包校验固定 manifest、原三件镜像与其余 initrd 成员。选择新的 `--out` 以保留历史工件。

```powershell
python -B tests/telemetry/repack-exe1.py --helper $repackHelper --assets $legacy --asset-sha f9158baef7bfe4f13e702d9b7982fd528940ddd643562bceb72a6f3d15649738 --agent .p7/exe1-build/agent --out .p7/exe1-assets
$assets = (Resolve-Path .p7/exe1-assets/manifest.json).Path
$probe = (Resolve-Path .p7/exe1-build/accounting-probe).Path
```

## 验收命令

以新的私有 `--out` 运行。`$bundle` 指向匹配的 Windows bundle。`managed` 禁用 AOT。`--owner` 等到实际 1 Hz owner 报告填满队列，`--slow-reader` 额外起一个公开慢订阅连接。复跑仅用本机与客体 loopback。

```powershell
python -B -u api/events-v1/verify.py
pwsh -NoProfile -File tests/telemetry/check-managed.ps1
python -B -u tests/telemetry/real.py --bundle $bundle --assets $assets --out .p7/machine-check --cpus 2 --engine managed --live-fork --verify-exe1 --verify-cgroup-identity
python -B -u tests/telemetry/accounting.py --bundle $bundle --assets $assets --probe $probe --out .p7/task-check
python -B -u tests/telemetry/accounting.py --bundle $bundle --assets $legacy --expect-legacy-agent --out .p7/legacy-check
python -B -u tests/telemetry/overflow.py --bundle $bundle --assets $assets --out .p7/overflow-check --cpus 2 --engine managed --owner --slow-reader
```

- `real.py` 记录同一 guest curl PID 的真实 exec/connect、IPv4/IPv6、文件段过滤、热换、两核整机 CPU 暂停、显式恢复、daemon 重绑、live fork 捕获隔离及末尾排空。
- `accounting.py` 对比真实 `FILEID_KERNFS`、CPU、memcg、cgroup 成员和两个 vCPU 上的父子心跳。断言公开订阅收到同一越界事件，验证真实冻结、清除、恢复、终止及退休。另验证失败 exec 保留 127、PTY、断线和 daemon 重启后策略保留。旧 agent 模式实际验证普通 EXE1 与 task `-32003`。
- `overflow.py` 用实际内核批次区间、broker ACK 和公开缺口定位各级丢失。chrixd 离线时 CPU 暂停仍施加，慢订阅达到写期限后关闭，独立连接仍能验证实际停车和恢复。原始批次及 `result.json` 留在运行目录。

整机块写按实际成功完成的写请求计入，网卡按 TX 接纳与 RX 交付计入。任务退休指令需要 EXA2 能力，设备计数无法按任务归属时不提供。`provider-policies.py` 同时核对两核双预算和旧代理拒绝，`task-parking.py` 覆盖整机停车后续接原 EXE1 流，范围和时限见 [ACCOUNTING.md](ACCOUNTING.md)。独立录制回放使用 `tests/replay/real.py`。
