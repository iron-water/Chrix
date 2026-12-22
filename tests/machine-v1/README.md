# Machine API v1 契约测试与零依赖假服务端（G1）

本目录属于 **fake** 所有权（`.work/product-v1/board.md`），只依赖 Windows + Python 3.10+ 标准库，
不引用任何产品代码、不启动任何真实机器、不写用户文件。

契约唯一真源是 `api/machine-v1/openrpc.json`（machine 所有权）。本目录的两个程序都在
**运行时读取**它：方法名、参数/结果 schema、错误码、能力表与依赖、条件能力、事件 kind→能力映射、
通知、传输约束（`x-chrix-transport`，含 `envelopes` / `requestChecks` / `streams.errorCodes`）都来自
该文件，不在这里硬编码第二份。

| 文件 | 作用 |
| --- | --- |
| `pipewin.py` | ctypes 命名管道传输层：server/client、byte 模式、CurrentUserOnly 等价 DACL、uint32 LE 帧（min/max 边界）、超时与取消、`GetSecurityInfo` 回读 ACL、`GetNamedPipeInfo` 回读传输模式 |
| `schema.py` | JSON Schema（draft-07/2020-12 子集）校验器，用于按 openrpc schema 校验每个响应/通知 |
| `machinespec.py` | openrpc.json 加载器：方法/参数/结果/错误/能力定义与闭包/条件能力/事件 kind 能力/通知/传输信封 |
| `fake_server.py` | 零依赖内存假服务端（命名管道 + JSON-RPC 2.0），模拟契约全部方法 |
| `contract_test.py` | 契约测试套件：同一脚本既跑假服务端，也跑真实 chrixd 命名管道 |

## 运行

```powershell
# 假服务端模式（默认）：自动拉起 fake_server.py（隔离管道名），跑全套 + 能力矩阵 + TTL + 闭包负测
python -B -u tests/machine-v1/contract_test.py

# 真实命名管道模式（G2 chrixd）：同名管道由客户端显式传入
python -B -u tests/machine-v1/contract_test.py --pipe default        # = chrix-<当前用户 SID>
python -B -u tests/machine-v1/contract_test.py --pipe chrix-test-1   # 显式管道名（测试隔离）

# 真实服务端若已知 stream 预留 TTL，可加 --stream-ttl-ms <毫秒> 让 TTL 过期用例也跑
python -B -u tests/machine-v1/contract_test.py --pipe default --stream-ttl-ms 30000

# 机器可读证据
python -B -u tests/machine-v1/contract_test.py --json

# 只跑匹配的用例（调试）
python -B -u tests/machine-v1/contract_test.py --filter stream_large
```

退出码 0 = 全部执行的用例通过；1 = 有失败。真实模式下，服务端未声明的能力所对应的
语义用例会 `skip` 并在输出里写明缺少的能力（不是静默通过）；假服务端模式的 `all` 配置
没有 skip。

假服务端可单独运行：

```powershell
python -B -u tests/machine-v1/fake_server.py --pipe chrix-demo --openrpc api/machine-v1/openrpc.json `
    --capabilities all --stream-ttl-ms 30000
```

`--capabilities`：`all`（默认，openrpc 提到的全部能力）、`none`、或逗号分隔能力名；
能力闭包不满足（例如只给 `dockerEngine` 不给它 `requires` 的 `liveFork,hostShares,portForward`）
会在启动时直接失败，契约测试也会验证这一点。
`--capabilities all` 是**测试夹具**：它让契约测试能跑「能力存在」的全部分支，不代表假服务端
实现了这些能力背后的真实内核采集/计量/回放/HTTP 转发/投影（假服务端只模拟协议与形状）。

## 覆盖范围（当前契约 76 方法 + 1 通知，sha256 见运行输出）

* **protocol**：未握手 -32001；initialize 形状/幂等/版本 -32002/参数边界 -32602；JSON 解析错误 -32700
  （坏 JSON、非法 UTF-8、截断 JSON）；非请求对象/批量请求/错 jsonrpc/缺 method/非法 id → -32600；
  未知方法 -32601；by-name 参数与封闭参数 schema；id 回显与响应形状；通知（无 id）不得有响应；
  流水线请求；`maxFrameBytes` 恰好 262144 可接受、262145 直接断开；`minFrameBytes`=1 时 0 长度帧被拒；
  截断帧后服务端存活；**管道 ACL 回读**（owner=当前用户、DACL protected、仅当前用户可连、
  无 Everyone/AuthenticatedUsers 等宽主体）；**byte 传输模式回读**。
* **lifecycle**：create 默认值/显式值/冲突/非法参数（名字模式、保留名、cpus/ram 边界、封闭参数）、
  get/list/configure（停机才可改、anyOf 字段约束、封闭参数、运行中冲突）、start/stop 幂等、
  delete（运行中冲突、删除后 -32004）、未知机器 -32004；**instanceId**（32-hex 非零、start/stop/
  configure 稳定、delete 后重建必换）；**expectedId 乐观并发**（遍历所有 `x-chrix-instance-bound`
  方法：陈旧 expectedId → -32005、匹配 → 通过、未知机器 → -32004、name 可选方法只给 expectedId → -32602）。
* **dual**：两条控制连接共享同一状态（创建/启动/停止/配置/删除互见）、流绑定当前控制连接
  （跨连接引用 → -32004 且不消耗原流）、并发请求互不串号。
* **stream**：upload/download 原始管道；`pipeName` 必须是裸管道名；先连后操作（未连 → -32005）；
  单次使用（复用 → -32004）；`stream.close` 未附着成功、已附着冲突；错方向 → -32602；
  同一次调用重复引用 → -32005；多流并存；**1 MiB 大二进制**经 upload → cat → download 原样往返
  （远超 262144 JSON 帧上限）；stderr 独立流；server EOF / client EOF；流管道同样
  CurrentUserOnly + byte 模式；TTL 过期（可配置）。
* **exec**：`/bin/echo` 输出走 download 流；退出码（true/false/sh exit N）；cwd；
  timeoutMs 到点 exit 124；`exec.cancel`（运行中 true、完成后 false、未知 executionId -32004、
  信号终止 exit 128+signal）；活动 executionId 不可复用（-32005）；参数负测；
  `exec.spawn`/`exec.wait`/`exec.signal`（spawn 返回 executionId、wait 超时 -32005、signal 9 → exit 137、
  完成后 wait 仍可取回退出码、未知 executionId -32004）。
* **pty**：`pty.open`（stdin upload + stdout download，返回 ptyId/executionId）、`pty.resize`、
  `pty.close`、`exec.wait` 取退出码、未知 ptyId -32004、几何越界 -32602。
* **fs**：`fs.stat`/`fs.list`（绝对客体路径、分页 cursor）、`fs.write`/`fs.read` 经 raw 流
  （offset/length 窗口、overwrite 冲突、expectedBytes 不匹配不落盘、**1 MiB 大文件**往返）、
  未知路径 -32004、相对路径 -32602；**fs.mount/fs.umount 工作区投影**（运行中才可挂、返回实际
  backend/hostPath/instanceId、相同挂载可调和、不同根冲突 -32005、umount 幂等 {mounted:false}）。
* **snapshot**：`snapshot.checkpoint`（停机默认 cold、重复 tag -32005）、`snapshot.list`、
  `snapshot.fork`（cold 子机 stopped、target 已存在 -32005、tag 关联、子机独立 instanceId）、
  `snapshot.restore`（独立 instanceId）、`snapshot.tree`（parent/tag 链接）、`snapshot.drop`、
  未知 tag/机器 -32004；`snapshot_live_checkpoint`：无 `liveFork` 时 live 请求 -32003（绝不静默降级），
  有 `liveFork` 时 live checkpoint/fork 正常、停机机 live 冲突 -32005、非 live 机 live 请求 -32003。
* **share / port / permissions**：share add/list/remove（默认 ro、重复 guest 路径 -32005、未知 -32004）；
  port publish（默认 127.0.0.1/tcp、hostPort 0 分配、固定端口占用 -32005、通配地址 -32602、
  unpublish 后端口可复用）；permissions get/configure（空集、非法 grantRef -32602、未知机器 -32004）。
* **image / docker / wayland**：`image.list`/`image.get`（arch 过滤、未知 image -32004）；
  `docker.endpoints` 只返回能力对应的 mode（engine→chrix-engine、isolated→chrix）、
  `docker.containers` 按 mode 能力门 → -32003/成功、`docker.template.markReady`（未知容器 →
  -32004/-32003、空 containerId → -32602）；`wayland.status`/`configure`（默认禁用、空 features、
  未知机器 -32004）。
* **session**：`session.open`（运行中才可开、默认 persistentShell=true、返回 sessionId/instanceId）、
  `session.status`、`session.run`（不经 shell，argv + raw 流）、`session.exec`（shell 文本）、
  `session.close`；租约绑定打开它的控制连接（另一连接用同一 sessionId → -32004）、关闭后失效。
* **shm**：`shm.list` 无授权时空列表；`shm.create/stat/close` 无 sharedMemory 授权 → -32004/-32003；
  非法 region 名与 size 越界 → -32602；假服务端模式额外走通授权后的 create/write/read/list/close
  （generation 递增、字节原样往返）。
* **hostCommands / cli / mcp / guest.fetch**：`hostCommands.list` 默认空；未授权的 `hostCommands.poll`
  → -32004/-32003，已授权无回调时 `{pending:false}` 且**完成**下载流（server EOF）；未知 callId 的
  `hostCommands.reply` → -32004/-32003；`cli.invoke` 只接受白名单选择器（`version` 成功或按不支持拒绝、
  argv/cwd 语法负测）；`mcp.open` 要求双 raw 流、返回退出码且 stdout 以 server EOF 结束；
  `guest.fetch` 只连客体回环（停机 -32005、端口/路径/GET+stdin 负测、未知机器 -32004，
  有响应时 `bodyBytes` 与 stdout 字节数一致）。
* **events**：`events.subscribe` 返回 32-hex subscriptionId + head cursor，**应答先于该订阅任何通知**
  （原始帧顺序校验：首帧必须是响应）；带 `after` 时按独占位置回补保留段（不重复、按序），随后实时；
  无 `after` 从 head 后仅实时；触发事件后在**同一控制连接**收到无 id 的 `events.item` 通知
  （params 按 openrpc 通知 schema 校验，item 带 name/runId/cursor），其他控制连接收不到；
  `events.query` 按游标顺序分页：`next` 是最后检查的位置（过滤掉的位置也推进）、`hasMore == next.seq < head.seq`、
  `limit=1` 逐页覆盖全部保留项且不重不漏；无匹配事件时 `next` 仍推进到 head；
  边界规则：同 epoch 且 `after.seq > head.seq` → -32602；旧 epoch → 首项 `stream.gap`/`epochChanged`
  （cursor 取当前 epoch 的 floor、无 name/runId、占一页、`limit=1` 时独占一页）；游标/kind/limit
  非法（`seq` 前导零/负数/超 u64、缺字段、未知 kind、limit 0/65）→ -32602；
  保留期：`events.configure` 收紧或到期即裁剪为连续后缀（floor 推进），旧游标查询先得
  `stream.gap`/`retention` 再消费保留段，无 `after` 时不合成历史 gap；
  订阅额度：每连接 4 个（第 5 个 → -32005），unsubscribe 释放后可再订；他人 subscriptionId
  不能退订（-32004）且原订阅继续收事件；关闭控制连接释放订阅；
  显式 kernel/meter 族 kind 需要 `kernelEvents`/`resourceBudgets`（否则 -32003，含「events 有而
  kernelEvents 无」的独立矩阵配置）；
  `events.configure` 缺省字段保持原值（不恢复默认）、空 writePrefixes、retention 边界 -32602、
  未知机器 -32004；G1b：`events.configure.expectedId?`（`x-chrix-instance-bound`）——陈旧 → -32005、
  匹配 → 成功、未知机器 → -32004、非法 expectedId → -32602、缺 enabled → -32602；
  未知 name 的 subscribe/query 不得返回未声明的 -32004（成功或 -32005）。
* **metrics / budget / replay**：`metrics.get`（machine/task scope、计数器为十进制字符串、
  runId 为 32-hex）；`budget.set/get/resume/clear`（machine/task scope、limits 闭包 minProperties、
  未知 -32004）；`replay.record/stop/list/start/drop`（recording→ready、active drop -32005、
  target 冲突 -32005、未知 tag -32004）。
* **surface**：遍历 openrpc 的**每个方法**：空参数（缺必填 → -32602，无必填 → 成功且结果过 schema，
  缺方法级能力 → -32003）、未知参数 → -32602；声明 NotFound 的资源方法用未知名字探测 →
  -32004（缺能力时按能力门 -32003）；校验 openrpc 传输声明（batch=false、by-name、
  initializeMethod、envelopes、requestChecks 顺序、uint32 LE、UTF-8、min/maxFrame、byte、
  currentUserOnly、streams 全约束与 errorCodes 钉死值、x-chrix-stream-params 自洽、能力词表闭包、
  x-chrix-event-kind-capabilities 引用已声明能力）；`build_openrpc.py --check` 生成物一致；
  通知声明形状（events.item 的 params/envelope schema）。
* **capability**：握手能力列表（唯一、长度、按 `x-chrix-capabilities.requires` 闭包）；
  按 `x-chrix-requires` 逐方法验证「有能力 → 不得 -32003/-32602 / 无能力 → -32003」；
  按 `x-chrix-capability-conditions` 数据驱动验证条件能力（arch.arm64、liveFork、dockerEngine、
  dockerIsolated）；假服务端模式额外跑 `all` / `reduced(arch.arm64)` / `none` 三套能力矩阵，
  并验证假服务端拒绝不满足闭包的能力配置。

## 假服务端模拟语义（明确是假，不伪装成真）

* 机器：内存登记表；`state` 只有 `stopped` / `running`；默认 `arch=amd64, cpus=2, ramMiB=1024,
  image=alpine, live=false`；`instanceId` 为 32-hex 随机值，start/stop/configure 不变，
  delete 后重建、fork/restore 子机均换新。`delete`/`configure`/`exec`/`fs`/`pty`/`session.open`/
  `fs.mount` 运行态冲突 → -32005。`expectedId` 不匹配 → -32005（能力门之后、资源校验之前）。
* exec：只模拟契约测试用到的命令子集：`/bin/echo`、`/bin/true`、`/bin/false`、`/bin/cat`、`/bin/pwd`、
  `/bin/sleep`，以及 `/bin/sh -c` 里的 `printf`/`echo`/`cat`/`pwd`/`true`/`false`/`exit`/`sleep`
  与 `>&2`；未知程序 → exit 127。`sleep` 会真等（可被 `exec.cancel`/`exec.signal`/`timeoutMs` 打断；
  SIGKILL → 137，SIGTERM/取消 → 143，SIGHUP(pty.close) → 129）。
* 流：`stream.open` 立即创建同名当前用户独占管道并等待连接；预留默认 TTL 30 s（`--stream-ttl-ms`）；
  流被操作认领后移出登记表（单次使用），完成时关闭管道（下载方向 server EOF）。
* fs / snapshot / share / port / permissions / image / docker / wayland / events / metrics /
  budget / replay / session / shm / hostCommands / guest.fetch / cli.invoke / mcp.open：
  全部是内存模拟；事件日志按 `api/events-v1/schema.json` 的 EventItem 形状生成，
  发通知前用 openrpc 里的通知 schema 自检（违规写日志，契约测试也会校验收到的每一帧）。
  事件日志保留为连续后缀：每机 `retentionSeconds` 到期/收紧或全局 4096 条 / 8 MiB 先到即淘汰，
  `floor` 记录已淘汰的最高序号；`subscribe` 带 `after` 时在响应写完之后再回补保留段，
  ready 之前到达的实时事件排队（不丢不重）；订阅每连接 4 个、全局 64 个。
* 没有真实采集/计量/回放/HTTP 转发/投影：只验证协议与形状，不把 fake 输出当真实能力证据。

## 口径与边界

契约已钉死的流错误码（`x-chrix-transport.streams.errorCodes`）由契约测试强制校验：
未知/过期/已消费/他人 `streamId` → -32004；未连接或重复引用 → -32005；`stream.close` 已连接未认领 → -32005；
方向错误 → -32602；`pipeNameForm: bareName`（PipeName schema 拒绝路径前缀与超 256 字符）。
请求检查顺序（`requestChecks`）也被校验：参数 schema → 能力 →
instance 前置 → 资源与操作检查。events 边界按 `api/events-v1/README.md` 的口径：
`after.seq > head.seq`（同 epoch）与非法 cursor/kind/limit → -32602；过期游标 → `stream.gap`/`retention`；
旧 epoch → `stream.gap`/`epochChanged`；订阅额度/并发冲突 → -32005；未知订阅/机器 → -32004。

契约仍未写明具体错误码的边界情况，契约测试按以下口径接受（都要求是**错误响应**且码已声明）：

| 场景 | 接受码 |
| --- | --- |
| 运行中 `machine.delete` | -32005（描述明确：非 stopped → -32005 且不删除） |
| 0 长度帧（`minFrameBytes: 1`） | -32700 或直接断开连接（两种都算拒绝） |
| 未知 name 的 `events.subscribe` / `events.query` | 成功（无匹配）或 -32005（未声明 -32004） |
| `fs.write` `expectedBytes` 不匹配 | -32005（且不得发布/替换文件） |
| `events.configure` 未提供 writePrefixes/retentionSeconds | 保持原值（不恢复默认） |
| 无授权时的 `shm.*` / `hostCommands.poll` / `hostCommands.reply` | -32004 或 -32003 |
| `cli.invoke` 未知选择器 / `guest.fetch` 无监听端口 / `docker.template.markReady` 未知容器 | 成功路径按契约校验；被拒时接受 -32004/-32005/-32003（均需已声明） |

## 防「硬编码假通过」的机制

1. 每个成功响应都按 openrpc 的 result schema 校验，并按 `x-chrix-transport.envelopes`
   校验成功/错误信封；失败直接报 schema 路径。
2. 每个错误码必须是该方法 `errors` 里声明的码（或 JSON-RPC 协议级 -32700/-32600/-32601）。
3. 每个方法都被 `surface_*` 探测（存在性、参数校验、NotFound/能力门语义）。
4. 能力分支完全由 openrpc 的 `x-chrix-requires` / `x-chrix-capability-conditions` /
   `x-chrix-event-kind-capabilities` 驱动，测试侧不写死「哪个方法要哪个能力」。
5. 每个收到的 `events.item` 通知都按 openrpc 通知 params/envelope schema 校验。
6. ACL 与 byte 模式不是「假服务端自己说」，而是用 `GetSecurityInfo` / `GetNamedPipeInfo`
   从内核回读管道安全描述符与模式。
7. 能力闭包不满足的假服务端配置必须启动失败；假服务端日志里的 schema 违规会打到 stderr。
