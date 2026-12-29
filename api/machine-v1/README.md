# Chrix Machine API v1

> status: current · 2026-12-21 · G1 契约，不代表 chrixd 或任一可选后端已交付。

[`openrpc.json`](openrpc.json) 是可单独消费的契约（OpenRPC 1.3.2，内嵌 JSON Schema Draft-07）。常驻服务拥有机器登记和运行状态；旧的每机 broker 管道不属于本 API。CLI、SDK、MCP、Fufucode 和桌面 UI 都通过这一条控制边界读写状态，不解析旧 CLI 文本、不自己维护另一份登记。

## 安装和连接

Windows 控制管道使用当前用户 SID：裸名 `chrix-<SID>`，Win32 路径 `\\.\pipe\chrix-<SID>`。客户端配置可以显式传入裸 `pipeName`，例如隔离测试实例；它不是任何 RPC 的参数。控制及数据管道均为本机 `CurrentUserOnly`、byte mode。API 不授权提权，不变化 worker 的 AppContainer 边界。能力声明不是访问授权。

每个控制帧由 **4 字节无符号 LE 长度** 和恰好该长度的 **UTF-8 JSON** 组成。长度只算正文，范围为 `1..262144` 字节；用 exact read 读取头和体，不能把一次 pipe read 当成一帧。帧长越界、半帧 EOF 等无法恢复同步的错误关闭连接；完整帧内坏 UTF-8/JSON 是 `-32700`，JSON 数组（包括 batch）是 `-32600`。正常 EOF 关闭连接。

正文是 JSON-RPC 2.0，`params` 必须是按名对象。只有在方法没有必填参数时才可省略 `params`。为每个挂起的调用使用不同的字符串或安全整数 `id`。通知没有 `id`，没有应答；客户端应总是带 `id` 调用 Machine API，尤其是握手和所有会修改状态的调用。服务端应答可与其他应答或通知交错，但同一帧的字节不能交错。读取端按 `id` 关联应答，按 `method` 分发通知，不按到达顺序猜测。断开后重新握手；不能推定未收到应答的写入一定未提交，先以 `machine.get` / `machine.list` 等查询对账。

```json
{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"major":1}}
{"jsonrpc":"2.0","id":"init","result":{"major":1,"capabilities":["guestFs","snapshots","liveFork"]}}
```

握手成功前，已知的非 `initialize` 调用不能执行。合法但不受支持的 `major` 返回 `-32002`；失败不建立会话。成功后的能力列表绑定到连接；重复握手 `major:1` 返回同样的结果。主版本内只做兼容扩展：旧参数和既有语义不能变更；不要把未知能力当成握手错误，也不要对未声明的能力乐观执行。应答客户端忽略未知字段；事件客户端遇到未来同主版本的未知事件类型仍可推进合法游标。当前契约的请求对象和事件写端白名单保持严格验证。

## 调用范围与错误

核心机器操作：`machine.create({name,arch?,cpus?,ramMiB?,image?,live?})` 创建停止态实例；`get`、`configure`、`start`、`stop` 返回同样的 `Machine` 对象（不再包 `machine`）。`configure` 只 patch 停止态实例的 `cpus`、`ramMiB`、`live`，至少指定一项设置；`delete` 只删停止态实例，成功返回 `{deleted:true}`。`list` 总是返回 `{machines:[...]}`。`arch` 是**客体** `amd64` / `arm64`，不是 Windows 宿主 ISA；省略用 `amd64`，省略 `live` 用 `false`。CPU、RAM 和镜像以应答中的有效配置为准；服务端仍按可用资源、镜像 ISA 和当前策略准入。

`name` / `tag` 是短小写标识，不是磁盘路径；`path` 是客体路径，分享和投影另用 `hostPath` 明示宿主路径。每个 `Machine` 必含 `instanceId`（非全零、32 位小写十六进制字符串）；它标识登记，不是授权，也不同于每次运行的事件 `runId`。同一实例 stop/start 不改变它，删除同名重建、fork、restore 则分配新 ID。持有实例绑定的调用方应在 `x-chrix-instance-bound` 方法上传 `expectedId`，且不得将该值交由模型选择。服务端必须在执行同一操作时原子校验，先于流认领和副作用：名称不存在 `-32004`，存在但不匹配 `-32005`。fork/restore 的 `expectedId` 守卫 **source `name`**；`target` 尚不存在。拿到子机后用返回的子机 ID 继续操作，不重用源 ID。

| 工作项 | Machine API 表面 / 边界 |
| :-- | :-- |
| P0 | `initialize`、`machine.*`、`stream.*`、`exec.*`、`pty.*`、`fs.*`、`snapshot.*`，以及下文的既有 SDK 兼容入口。`fs.read/write` 就是原始字节下载/上传，不另设 Base64 传输接口。 |
| P1 | `share.*`、`port.*`、`permissions.*`；检查点按 [`live-v1`](../live-v1/checkpoint.schema.json) 记录非秘密引用并重新校验。`snapshot.fork` 从当前状态派生，不继承宿主端口；`snapshot.restore` 用已有 `tag`，默认端口冲突失败，可显式选择重新分配。共享目录不会随 fork 复制。 |
| P2 | [`provider-v1`](../provider-v1/) 选择会话 provider 并执行调用侧锁。若没有 `liveFork`、有 `snapshots` 且允许冷分支，可在发起操作前对停止态源显式 `snapshot.fork {kind:"cold",…}`；子机停止且无运行进程状态。`fs.mount/umount` 在 `workspaceProjection` 能力下把客体工作区投影到已授权宿主目录，返回实际 `path`/`hostPath`/`instanceId`；投影不随分支继承，也不是 `share.*`。已绑定 provider 的路由失败必须拒绝，不能回退到宿主或另一机器；非 Windows 上仅未选择时可按调用方规则回退。 |
| P3/P4 | `docker.endpoints` 发现两个独立端点；`docker.containers` 是 UI 只读投影。`docker.template.markReady({containerId})` 只给 `dockerIsolated` 提交就绪信号，`accepted` 不代表模板已生成。Docker HTTP 版本、流和写操作见 [`docker-v1`](../docker-v1/contract.json)。 |
| P5 | `image.*`、机器状态、PTY、分支树、工作区投影、容器投影与可选的事件/计量支撑 UI；列表中出现一个名字不是独占租约。 |
| P6 | `wayland.status/configure` 只读写显示状态和偏好。像素、键鼠、剪贴板、显示租约走 [`wayland-v1`](../wayland-v1/wire.json) 及受信宿主呈现端，不走公开 raw pipe 或 JSON。私有 vsock `2:4044` 为 Wayland、`2:4045` 为 Docker；仅可导出获准的只读显示缓冲区，不得映射整个客体 RAM 给普通客户端。 |
| P7 | `events.*`、`metrics.get`、`budget.*`、`replay.*`。`events.item` 是同控制连接的 `{subscriptionId,item}` 通知；重连用上次处理的游标，遇到 `stream.gap` 用资源查询对账。`events.configure {name,enabled,writePrefixes?,retentionSeconds?,expectedId?}` 默认不采集内核事件；已绑定调用方须用 `expectedId` 守卫本次写入，回执仍只有 `name,enabled,writePrefixes,retentionSeconds`。回放数据不是事件日志；`replay` 独立声明、第一版单 vCPU、单独验收。 |
| P8 | 在 `machine.create` 等选取 `arch:"arm64"` 前检查 `arch.arm64`。创建成功不代表该机器支持任意组合（例如 ARM64 的 live 或 Docker）；不能支持组合时返回 `-32003`，不换 ISA 或静默降级。 |

`x-chrix-work-items` 是工程先后关系（例 P8→P1→P3→P4），不是运行期权限。`x-chrix-capabilities` 中的 `requires` 是握手能力依赖，服务端只声明该实现提供且先决能力齐全的条目；两种 Docker endpoint 互不要求对方已启用。具体调用看方法的 `x-chrix-requires`、`x-chrix-capability-conditions`；具体对象、策略、架构组合仍要按应答处理。分页列表调用保留原作用域、过滤条件，只回传对应结果的游标；`events.query` 使用 `next` / `hasMore`，不使用其他列表的 `cursor` 字段作分页。

| code | 客户端如何区分 |
| ---: | :-- |
| `-32700`, `-32600` | 分别为正文解析失败、请求封套/批处理不合法。 |
| `-32601` | 未知方法名；已知但后端没有实现的方法返回 `-32003`。 |
| `-32602` | 参数对象、值或关联无效（例如把下载流当成 stdin 上传流）。 |
| `-32603` | 服务端意外失败；不要假定没有副作用。 |
| `-32001` | 该连接尚未握手。 |
| `-32002` | 协议主版本不受支持。 |
| `-32003` | 方法、明确请求的能力、架构组合或计量口径不可用。 |
| `-32004` | 资源不存在或不属于当前会话，例如另一控制连接的 stream / subscription ID。 |
| `-32005` | 状态、准入或资源冲突，例如重名、`expectedId` 不匹配、机器没运行、端口占用、流未连接或同请求重复引用。 |

服务端只返回 `result` 或 `error` 其中之一；用 `error.code` 分支，`message` 用于显示，`data` 可选（不要求 `hint`）且不应嵌入凭据或原始客体输出。已知方法在参数校验后先查能力，再查实例和资源；缺少所需能力，即使机器或流不存在也返回 `-32003`。`exec.run` 的非零客体退出（包括执行限时的约定码 `124`）是成功应答 `{exit:int}`，不是 RPC 错误；若执行结果未知，不应编造退出码。为并发取消应手动给该次执行一个新 `executionId`，让控制读写循环能在等待 `exec.run` 时发 `exec.cancel`。

**并发取消与交付边界**：`exec.cancel` 确认的是对这次执行的撤销，不保证产生过客体进程。若在发送启动请求前已阻止派发，原 `exec.run` / `exec.wait` 报 `-32603`，不会编造客体信号退出或 `exec.started`。已确认启动的进程仍以最终客体回执为准；调用方若需要验证信号退出，应先观察对应 `executionId` 的 `exec.started`。若启动或取消交付的结果未知，不应自动重放命令或将本地超时当作客体退出。

## 单次 raw pipe

1. 用已经握手的连接发 `stream.open({direction:"upload"})` 或 `stream.open({direction:"download"})`；收到 `{streamId,pipeName}`。`pipeName` 只用于本次数据连接，不是控制 RPC 地址；不要持久化流标识或在另一控制连接复用。
2. **先连接返回的裸管道名**：上传客户端只写，下载客户端只读。再在原控制连接发使用它的操作（方法的 `x-chrix-stream-params` 给出方向）。`exec` / `pty` 的 `stdin`、`stdout`、`stderr` 和文件操作的 `streamId` 都直接填返回的字符串 ID，不包对象。多条流各用不同 reservation；所有引用验证成功才可认领。
3. 发送操作后并行泵送和读取 raw 字节，不要等 RPC 完成才消费输出，也不要在操作建立前把整个输入写进管道。上传由 **client EOF** 结束（空输入也要关闭写端），下载由 **server EOF** 结束。原始流没有长度头、JSON、Base64 或字符转换。需要核验上传长度时给 `fs.write` 传 `expectedBytes`。
4. 流完成与 RPC 结果都需核对：读到 EOF 不等于操作成功；若 RPC 失败或本地传输失败，丢弃部分结果。每个 reservation 只可认领一次并有有限的连接/使用期限（服务端设定，v1 不约定固定 TTL）。操作引用未知、过期、已认领或跨连接的流返回 `-32004`；未连接或同调用重复为 `-32005`；方向错为 `-32602`。`stream.close` 只提前释放还未连接的预留；已连接但未认领时返回 `-32005`，应关闭数据端等待回收，或关闭控制连接。控制连接断开释放其预留和订阅。重连或重试需要重新申请流。`pipeName` 是服务端选择的裸名，不能从 `streamId` 推算。

例如，拿到一个已连接的下载流 `out-id` 后可以发送：

```json
{"jsonrpc":"2.0","id":"run-1","method":"exec.run","params":{"name":"demo","expectedId":"10000000000000000000000000000001","argv":["/bin/echo","hello"],"cwd":"/","stdout":"out-id"}}
{"jsonrpc":"2.0","id":"run-1","result":{"exit":0}}
```

## 既有 SDK 与受控兼容入口

- `guest.fetch`（`guestFetch`）只访问该客体的 `127.0.0.1:<port>`，不接受外部 URL、不跟随跳转、不从宿主发起请求。`stdin` 上传请求体、`stdout` 下载响应体，JSON 中只有 HTTP 状态、头和字节数。
- `shm.*`（`shm`）操作 broker 创建并授权的有界 region，不接收主机地址或句柄。`shm.read/write` 的 `streamId` 分别为 download/upload；写入过短或过长不提交。`hostCommands.*`（`hostCommands`）只列现有授权的 alias 或领取/回复已绑定的回调；用 `permissions.configure` 绑定现有非秘密引用，不用回调请求注册宿主代码。`hostCommands.reply` 的 `stdout` 和 `stderr` 都是 **upload**，始终按方法的流方向元数据处理。
- `session.*`（`execSessions`）支持控制连接、登记实例和运行代绑定的 guest session。`session.exec` 明确是 **客体** shell 文本；`session.run` 保留不解释 shell 的 `argv`。关闭会话不是停止机器。
- `cli.invoke {argv,cwd,stdin?,stdout,stderr}`（`cliCompat`）只派发固定 Chrix 应用的受控操作。`argv[0]` 选受审查的操作，`cwd` 是已授权工作区的虚拟路径；不启动传入的 Windows 程序、不使用宿主 shell、PATH 或插件，也不跳过准入和授权。`mcp.open {name?,stdin,stdout}`（`mcpCompat`）只连接固定、按权限过滤的 Chrix MCP 入口；无 `name` 仅提供只读元信息。两者均只通过 raw 流传输 I/O，最终返回 `{exit}`，未实现不得宣告能力。

## 从定义生成类型（本目录不含 SDK）

1. 读 `methods[]`，保留 `name` 原样作为线上的 method；`params[]` 是 OpenRPC content descriptor。参数对象优先以 `x-chrix-params-schema` 指向的完整定义生成/校验（它保留 `machine.configure` 的至少一项修改等对象级约束）；结果从 `result.schema` 生成，不要按 `result.name` 添加多余 JSON 包装。`components.schemas` 下的 `$ref` 都相对于 **整个** `openrpc.json`。导出独立 Draft-07 子 schema 时将引用可达的定义一并搬入并重写指针，不能只复制片段后丢失引用根。
2. `required` 之外的字段是可省略，不等于允许 `null`。.NET 可给可选成员使用 nullable 类型配合「缺省不发送」序列化，同时固定 JSON 字段名；Python 可用 `TypedDict`/`NotRequired`，TypeScript 可用 `?`。文档中的默认值由服务端解析，不在客户端填入猜测的资源大小。`EventU64` 和正值变体在线上是十进制 **字符串**；用 `ulong`/`int`/`bigint` 处理内部数值，再按 schema 序列化为字符串，绝不能转成 JS `number`。
3. 保留独立的 transport、RPC envelope、按方法参数/结果类型三层。生成器将通知从 `x-chrix-notifications` 单独生成（`events.item` 不生成可调用方法），用 `x-chrix-stream-params` 串接数据传输，按 `x-chrix-requires` 做能力判断。类型生成不能代替路径、状态、流归属和授权的运行期校验。

## 再生成与校验

```powershell
python -B api/machine-v1/build_openrpc.py
python -B api/machine-v1/build_openrpc.py --check
```

先改 `build_openrpc.py`；P7 公开事件对象改动以 [`events-v1/schema.json`](../events-v1/schema.json) 为源，构建器内联需要的定义并检查与 Machine API 的标识符一致，不手工改生成物。`--check` 检查生成一致性、引用、依赖和参数对象；线上的 framing/流/会话行为由 [`tests/machine-v1`](../../tests/machine-v1/) 的契约测试覆盖，先使用假端，后用同一套测试跑真 chrixd。
