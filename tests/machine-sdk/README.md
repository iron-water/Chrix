# tests/machine-sdk · 三 SDK 统一对等验收（真实 / 假服务端）

> status: current · 2026-12-21 · 只写 `tests/machine-sdk/`，不改 SDK、不改既有测试断言、不派发

一套 seed、一套操作、一套断言，同时驱动三种 Machine API v1 客户端：

| SDK | 驱动 | 被测入口 |
| --- | --- | --- |
| .NET | `dotnet/`（`Chrix.MachineSdk.Driver.csproj` + `Program.cs`） | `sdk/dotnet`（`Chrix.Sdk.MachineClient`） |
| Python | `driver.py` | `sdk/python/chrix.py` |
| Node | `driver.mjs` | `sdk/js/chrix.mjs` |

`run.py` 负责选目标（独立 `--pipe` 的假服务端，或真实 chrixd 管道）、拉起三个驱动、逐项核对断言、
比较三份归一化观察是否一致，并执行「跨 SDK 同机观察」与清理残留检查。

## 文件

| 文件 | 作用 |
| --- | --- |
| `scenario.json` | 唯一共享真源：seed（确定性载荷算法 + sha256、echo 文本、路径、取消参数）、有序步骤表（含 `requires` 能力）、能力闸门表、逐步断言 |
| `driver.py` | Python SDK 驱动：`full`（本机步骤）/ `owner`（共享机主）/ `observer`（共享机观察 + 可选清理）；stdout 只输出一行归一化观察 JSON |
| `driver.mjs` | Node SDK 驱动，同角色同字段 |
| `dotnet/` | .NET 驱动（`net11.0` 控制台，引用 `sdk/dotnet/Chrix.Sdk.csproj`），同角色同字段；构建输出重定向到 `dotnet/artifacts/`（`--artifacts-path`），不写 `sdk/dotnet/bin|obj` |
| `run.py` | 编排器：假服务端（`fake:all` + `fake:none`）或 `--pipe` 真管道、断言校验、三方对等比较、共享机跨 SDK 阶段、残留与假端日志 VIOLATION 检查 |
| `.gitignore` | 忽略 `__pycache__/` 与 `dotnet/artifacts/`、`dotnet/bin|obj` |

## 运行

```powershell
# 假服务端模式（默认）：拉起 tests/machine-v1/fake_server.py 两次，独立管道 chrix-msdk-<tag>-<pid>-<hex>
python -B -u tests/machine-sdk/run.py

# 真服务端（G2 chrixd 就绪后）：同一批驱动/断言直接对准真实命名管道
python -B -u tests/machine-sdk/run.py --pipe chrix-test-1
python -B -u tests/machine-sdk/run.py --pipe default        # = chrix-<SID>（+ CHRIX_HOME 后缀规则）

# 机器可读结果 / 复用上次 .NET 构建
python -B -u tests/machine-sdk/run.py --json
python -B -u tests/machine-sdk/run.py --no-build

# 单驱动手动调试（先自行启动 fake_server.py 或真实 chrixd）
python -B -u tests/machine-sdk/driver.py  --pipe NAME --role full --label python --run-id abc123
node          tests/machine-sdk/driver.mjs --pipe NAME --role full --label node   --run-id abc123
dotnet tests/machine-sdk/dotnet/artifacts/bin/Chrix.MachineSdk.Driver/release/Chrix.MachineSdk.Driver.dll `
    --pipe NAME --role full --label dotnet --run-id abc123
```

退出码 0 = 全部检查通过；1 = 有失败（逐项打印 `[PASS]/[FAIL] target :: check — 详情`）。

## 共享操作（`scenario.json` → `steps`）

`full` 角色用一台自己的机器（`msdk-<label>-<run-id>`）和**两条控制连接**（A / B）按顺序执行：

1. `handshake`：握手 major=1、能力唯一/字符串、重复 `initialize` 同结果、管道名一致。
2. `create`：默认值形状（`instanceId` 32-hex 非零、`state=stopped`、`arch/cpus/ramMiB/image/live` 类型）。
3. `create_duplicate`：同名重复创建 → `-32005`。
4. `observe_second_client`：连接 B 观察到 A 建的同一台机器（`machine.get` 的 `instanceId` 一致、`machine.list` 含它）。
5. `expected_id_stale`：陈旧 `expectedId` → `-32005` 且 B 看到机器仍 `stopped`；匹配 `expectedId` 启动 → `running`。
6. `exec_echo_stream`：`/bin/echo` 经 download 原始流往返（server EOF）。
7. `exec_cat_stream`：64 KiB 确定性载荷 upload → `/bin/cat` → download 原样往返（sha256 断言）。
8. `exec_stderr_stream`：`/bin/sh -c 'printf out; printf err >&2'`，stdout/stderr 两条独立流。
9. `fs_roundtrip`（需 `guestFs`）：`fs.write`（`expectedBytes`）→ `fs.stat` → `fs.read` 流往返 + sha256。
10. `errors_surface`：未知方法 `-32601`、未知机器 `-32004`、缺必填 `-32602`、多余参数 `-32602`。
11. `events_observe`（需 `events`）：B 在自身连接收 `events.item`（`machine.stopped`，订阅 id 匹配，A 未订阅则 0 条通知）；退订返回 `{}`，重复退订 `-32004`。
12. `start_again`：重新启动（`running`）。
13. `cancel_cross`：A 跑 `/bin/sleep 30`（显式 `executionId`），B 跨连接轮询 `exec.cancel` 得 `{cancelled:true}`，A 得 128+signal 退出码；完成后 cancel=false、未知 id `-32004`、连接与机器仍可用。
14. `cancel_local`：各 SDK 原生本地取消（.NET `CancellationToken` / Python `cancel=Event` / Node `AbortSignal`）放弃等待，迟到应答被丢弃，同一连接随后 `machine.list` 成功。
15. `capability_gates`：对 7 个受能力/条件门控的方法（`exec.spawn`、`fs.stat`、`snapshot.list`、`events.subscribe`、`pty.open`、`machine.create {arch:arm64}`、`machine.create {live:true}`）：已声明 → 只记 `declared:true` 不探测；未声明 → 探针必须得 `-32003`。
16. `cleanup`：`machine.stop` → `machine.delete {expectedId}` → `machine.get` `-32004` → B 的 `machine.list` 不含它 → 关闭两条连接。

`requires` 能力缺失时该步记 `skip`（写 `missing`）；`fake:all` 不允许任何 `skip`，真服务端只在能力未声明时允许 skip。

## 跨 SDK 同机观察（`run.py` → `shared/`）

同一管道、同一台机器 `msdk-shared-<run-id>`：

* **python 驱动 `owner`**：创建 + 启动 + 经流 echo + 写 64 KiB seed 文件（有 `guestFs` 时），保持运行后断开连接；
* **node 驱动 `observer`**：`machine.get`/`machine.list` 看到 `running` 同一 `instanceId`，重读文件 sha256，重跑 echo 流；
* **.NET 驱动 `observer --cleanup`**：同样观察后停止并删除该机，验证 `-32004` 且列表不再含它；
* 编排器再用 Python 客户端查 `machine.list`，确认本 run-id 的机器零残留。

## 对等与防假通过

* 每个成功步骤都按 `scenario.json` 的 `assertions` 逐字段比对（缺字段即失败）；驱动记录的 `status:error` 直接失败。
* 三个驱动的 `capabilities`（排序后）与全部步骤观察必须逐字段完全一致（`parity/full`）；易变值（`instanceId`/`subscriptionId`/游标/时间）只以形状或匹配布尔记录，保持可比。
* 能力闸门与握手能力集交叉核对：`declared == requires in capabilities`；未声明必须 `-32003`，已声明不得探测。
* 残留检查：`full` 与 `shared` 阶段后 `machine.list` 不得含本 run-id 的机器；假端日志（`--log`）出现 `VIOLATION` 行即失败。
* `run.py` 启动时自检 seed 载荷算法与 `payloadSha256`、echo 断言与 seed 一致，防止场景漂移。

## 边界与现状（2026-12-21）

* 假服务端（`tests/machine-v1/fake_server.py`）只模拟契约与协议形状，不代表真实内核/镜像/执行能力；
  `fake:all` 的能力列表只是测试夹具，`fake:none` 用来验证能力降级与 `-32003` 门控。
* **已实跑**：`python -B -u tests/machine-sdk/run.py`（假服务端 `fake:all` + `fake:none`）→ 20 项检查全过
  （3 SDK × 2 目标 × full/parity/residue + shared owner/observer × 2 + fake-log × 2）。
  负向自检：篡改 sha256 / 取消结果 / 清理结果 / 闸门码 / 单 SDK 字段，断言与对等比较均能逐项报错。
* **未验证**：`--pipe` 真实 chrixd 模式（本会话无真实 G2 daemon 可连）；同一批驱动与断言在真实管道上直接复验，
  缺失能力对应的步骤会 `skip` 并写明缺失能力，不会静默通过。
* 本次三 SDK 在假端全部符合共享断言与三方对等，未发现需要上报的 SDK/契约偏差；未改任何 SDK、既有测试断言或 `api/`。
