# .NET SDK contract tests (Machine API v1)

> status: current · 2026-12-21 · G2 SDK 用例；假端已验证，真 chrixd（G2 服务端）合入后用同一套复验

`tests/sdk/dotnet` 是 `sdk/dotnet`（`Chrix.Sdk.MachineClient`）的契约用例：同一套用例既跑
`tests/machine-v1/fake_server.py`（默认，零依赖假端），也跑真实 chrixd 命名管道（`--pipe NAME`）。
零 NuGet 依赖，只引用 `sdk/dotnet/Chrix.Sdk.csproj` 与 BCL。

| 文件 | 作用 |
| --- | --- |
| `Chrix.Sdk.Tests.csproj` | 控制台 Exe，`net11.0`，`AssemblyName=Chrix.Sdk.Tests`（SDK 以 `InternalsVisibleTo` 暴露内部闸门表做漂移守卫） |
| `Runner.cs` / `Program.cs` | 用例调度、目标矩阵、`--filter` / `--json` / `--pipe`、60s 单例超时、退出码 |
| `Harness.cs` | 断言、`TestFailure`/`SkipException`、`TestContext`（唯一机器名、能力要求 → 真服务端缺失时 skip） |
| `OpenRpcSpec.cs` | 运行时读取 `api/machine-v1/openrpc.json`：方法、`x-chrix-requires`、条件能力、事件 kind 能力、能力词表与闭包、错误码、传输常量 |
| `FakeServer.cs` | 拉起 `tests/machine-v1/fake_server.py`（隔离管道名、`--capabilities`、就绪探针、日志尾部、schema 违规提示） |
| `ScriptedServer.cs` | 进程内裸管道脚本服务端（`CurrentUserOnly` + byte 模式）：拆帧/合帧/乱序/畸形帧 |
| `UnitTests.cs` | 管道名解析规则、公开 API 签名、闸门表/wire 常量与 openrpc 漂移守卫、缺失管道取消 |
| `FramingTests.cs` | 安全 framing 与协议违规用例（见下） |
| `ContractTests.cs` | 对假端 `fake:all` 与真服务端（`--pipe`）的契约用例 |
| `CapabilityTests.cs` | 能力降级矩阵（`fake:none` / `fake:events` / `fake:snapshots` / `fake:reduced`） |

## 运行

```powershell
# 假端模式（默认）：拉起 fake_server.py（all/none/events/snapshots/arch.arm64 五个目标）+ 脚本化 framing 用例
dotnet run --project tests/sdk/dotnet -c Release --

# 只跑匹配的用例 / 机器可读输出
dotnet run --project tests/sdk/dotnet -c Release -- --filter framing
dotnet run --project tests/sdk/dotnet -c Release -- --json

# 真服务端（G2 chrixd 就绪后）：显式隔离管道名，或 default = chrix-<SID>（含 CHRIX_HOME 后缀规则）
dotnet run --project tests/sdk/dotnet -c Release -- --pipe chrix-test-1
dotnet run --project tests/sdk/dotnet -c Release -- --pipe default

# 也可直接跑已构建的 DLL
dotnet tests/sdk/dotnet/bin/Release/net11.0/Chrix.Sdk.Tests.dll
```

退出码 0 = 全部执行用例通过；1 = 有失败。真模式下服务端未声明的能力所对应的用例 `skip` 并写明缺少的能力。
`--openrpc PATH` 可覆盖契约文件；`CHRIX_ROOT` 可覆盖仓库根定位；`--timeout-seconds N` 调整单用例超时上限（默认 180s，只用于卡死保护）。

真 daemon 的实测成本（2026-12-21，p1-bundle 私有副本）：`machine.create` 约 3.3–4.5 s/次（对整个 1 GiB
overlay 模板做 SHA-256 + 拷贝 + fsync），且 daemon 的全局注册表闩锁把并发变更串行化，所以 5 路并发
`machine.create` 约 17–25 s、`machine.list` 16 路并发约 20 ms/次。用例保留并发度与断言，只把超时放宽到卡死级别。

## 覆盖内容

* **unit**：管道名规则（显式 > `CHRIX_PIPE` 原样隔离 > `chrix-<SID>`；`CHRIX_HOME` 后缀只作用于默认管道，
  = 绝对规范根去尾斜杠大写 UTF-8 的 SHA-256 前 16 位小写 hex，大小写/斜杠/尾斜杠不敏感；空白 `CHRIX_PIPE`
  回退默认；非法裸名拒绝）；公开 API 签名与异常类型；**闸门表与 openrpc.json 逐项比对**
  （`x-chrix-requires`、`x-chrix-capability-conditions`、`x-chrix-event-kind-capabilities`、能力词表闭包）；
  wire 常量（major=1、1..262144、uint32 LE、UTF-8、batch=false、by-name、initialize）；连接不存在管道时取消生效。
* **framing**（进程内脚本服务端，不依赖外部服务端）：拆成 2/3/7/剩余字节的帧头与正文；两帧合并一次写；
  三路并发乱序应答 + 交错通知按 id 归属；零长度帧；262145 超长长度头；半截帧头/半截正文 EOF；
  非法 UTF-8；非法 JSON；batch 数组；标量 JSON；`jsonrpc` 非 `2.0`；`result` 与 `error` 同时/同时缺失；
  应答带 `method`；未知/字符串/null/小数 `id`；`result` 非对象；`error.code`/`error.message` 畸形；
  通知 `params` 非对象；握手 `major` 不符/重复或非法 `capabilities`/错 `jsonrpc`/id 不匹配/`-32002` 错误应答；
  `error` 的 `code`/`message`/`data` 原样保留且连接仍可用；帧边界 EOF → `ChrixConnectionClosedException`；
  超长请求本地 `ArgumentException` 且连接存活；`DisposeAsync` 幂等、挂起调用失败、服务端观察到关闭。
  每个违规用例都断言：挂起调用抛 `ChrixProtocolException`、**客户端关闭连接**（服务端读到 EOF）、后续调用继续失败。
* **contract（fake:all + real）**：握手与能力（唯一、闭包、重复 `initialize` 幂等、`Supports`/`RequireCapability`、
  不可变集合）；机器生命周期与 `instanceId`（只断言 v1 契约固定的默认值：省略 `arch`=amd64、省略 `live`=false、
  `state`=stopped；`cpus`/`ramMiB`/`image` 属服务端策略“以应答中的有效配置为准”，只查形状与下界，并验证显式
  `cpus`/`ramMiB` 被应答回显；configure/start/stop 稳定、delete 后 -32004、
  重建换新）；`expectedId`（匹配通过、陈旧 -32005、未知机器 -32004）；错误面（-32601/-32602/-32005、
  错误码属于该方法已声明集合、错误后连接健康）；参数序列化（匿名对象 camelCase、字典、`JsonElement`、
  `null` 省略 `params`、`default(JsonElement)`、空值可选成员省略、非对象拒绝、空方法名拒绝）；
  `exec.run` + download/upload 流（echo、退出码 0/1/7、cwd、stdout/stderr 独立流）；**1 MiB 二进制**
  upload → cat → download 原样往返；流语义（upload 只写 / download 只读、反向读写 `NotSupportedException`、
  方向错 -32602、同调用重复引用 -32005、认领后重用 -32004、`stream.close` 已认领/未知 -32004）；
  `fs.write/stat/read`（expectedBytes、offset/length 窗口、expectedBytes 不匹配 -32005 且不发布）；
  `exec.spawn/wait/signal`（wait 超时 -32005、signal 9 → 137、完成后 wait 可取回、cancel 完成后 false、
  未知 -32004）；16 路并发 `machine.list` + 5 路并发 `machine.create`；**本地取消**（取消等待后连接仍可用，
  迟到应答被丢弃，后续调用正常）；**跨连接并发取消**（第二条连接 `exec.cancel`，`exec.run` 得 128+signal）；
  **events**（subscribe 返回 32-hex id + head，`machine.start` 触发同连接 `events.item` 通知，
  `events.query` 形状，unsubscribe 返回 `{}` 且重复退订 -32004）；`CHRIX_PIPE` / `CHRIX_HOME` 端到端解析到假端管道。
* **capability 矩阵（仅假端）**：
  * `none`：`Capabilities` 为空；openrpc 里每个有 `x-chrix-requires` 的方法本地 `-32003` 且
    `error.data.missing` 非空（用空参数证明未发往服务端，否则会是 -32602）；条件能力
    （arm64 / live / docker mode）本地拒绝；无闸门方法（machine.create/list/start、exec.run、stream.open）照常工作。
  * `events`：`SupportsEventKind` 对 kernel/meter 为 false；`events.subscribe/query` 的 kernel/meter kind
    本地 -32003；`events.configure`、`metrics.get` 本地 -32003；普通 subscribe/unsubscribe 可用。
  * `snapshots`：冷检查点通过并到达假端；`kind:"live"` 检查点/fork、`machine.configure/create {live:true}`、
    `docker.containers {mode:engine|isolated}` 本地 -32003。
  * `reduced(arch.arm64)`：`machine.create {arch:"arm64"}` 通过闸门并成功；`live:true` 仍本地 -32003；
    `image.list`（需 `imageCatalog`）本地 -32003。

## 边界

- 假端只模拟协议与形状，不代表真实内核/镜像/执行能力；`fake:all` 的能力列表只是测试夹具。
- 真模式用例需 G2 chrixd 实际运行在指定管道上；本次只在假端（`fake_server.py` 与脚本服务端）验证，
  真 chrixd 复验待服务端合入。
- 不修改 `tests/machine-v1/`、`api/`、`product/` 或任何生成物；`sdk/dotnet/MachineTypes.g.cs` 属 codegen 组。
