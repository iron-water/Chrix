# P7 Events v1 — G1 契约

status: current · 2026-12-21

本目录只冻结协议，不代表现有 Chrix 已实现。`schema.json` 是 Draft-07 公共对象及私有控制/计量记录，`kernel-wire.json` 是小端二进制内核批次布局。此处的历史补读不是整机录制/确定性回放；后者在 G8 单独验收，事件流不可用作回放输入或无损审计日志。

## 源码基线与边界

| 已在 3475f77 看到 | 对本契约的含义 |
| --- | --- |
| `native/g3/smp-kernel.py:842–919,937–959` 生成真正 Linux 内核的可执行映射提示；`native/g2/bridge/adapter.c:20–55,64–65` 按 vCPU 固定 8 条、有计数、无阻塞追加。 | 借鉴有界 handoff，**不复用** W2 提示的记录、magic、偏移或语义；映射提示不是 exec 事件。 |
| `native/g2/bridge/shim-extra.c:5–14,20–64` 是 thread-local `g2_packet`，含宿主地址；快路径也可复制提示。`native/g3/shim-device.c:1110–1120,1181–1195` 在原生 AOT 路径绑定它。 | 新批次独立于 CPU/快照结构；只有 native-safe handoff 复制。慢 C# 循环抓包会漏原生快路径。 |
| `native/g3/managed/Program.cs:184–227,479–573` 汇总 `retired`，退出时打印设备信息；`293–307` 的 `Observe` 仅是节流的 handoff/syscall/fault 计数；`508–535` 和 `223` 使用 Stopwatch 计时，诊断条件通常只覆盖 vCPU 0。 | 复用经过校准的增量计数；不能把 stderr、Stopwatch 墙钟、slice `Kind.Budget` 或 `Observe` 当在线预算依据。 |
| `native/g3/managed/Rpc.cs:8–17,115–126,259–266,284–291` 的私有请求/回复和块写入字节；`native/g3/managed/Net.cs:14–20,37–55,118–143` 已见 frame 长度但 `Sent`/`Received` 是帧数；`product/Admission.cs:80–109` 保留宿主内存槽。 | 真实字节须在正确边界计，任务归属需新增可信归属；现有 admission 不是任务预算。 |
| `product/Control.cs:8–23,44–49` 是当前内部每机请求/回复；`native/g3/managed/Program.cs:408–438` live 恢复会还原部分设备计数。 | 不解析旧协议或文本作为公开事件；计量按本次运行基线，不把快照内旧计数充给 fork/restore。 |

## 生命周期与所有权

- `chrixd` 是注册名称 `name`、公共事件日志及序号的唯一所有者。启用成功的每次 worker 激活有新的 `runId`（包括重新启动、fork、restore）；值由宿主绑定，不能接受客体自报名称/运行身份。在机同名复建和恢复都不复用旧 `runId`；`runId` 不随 chrixd 单独重启而改变。`runId`、`epoch`、`subscriptionId` 和任务的 `accountingId` 为 **32 个小写十六进制字符**（128 位）的 opaque ID，不是授权。
- `machine.*` 和 `snapshot.*` 只由所有者在状态变更提交后追加；无操作、拒绝、幂等重试不补造状态事件。`machine.started` 意味着可用，`machine.failed` 记录失败的已分配运行尝试。`snapshot.forked` 和 `snapshot.restored` 用源机器 `name`、`data.target` 表示目标；旧有/显式命名快照用 `data.tag`，仅无 tag 的 fork 省略。冷分支无运行身份；目标新运行由其 `machine.started` 标识。`machine.started` 在依赖该运行身份的正常运行事件之前。`name` 是地址，不是登记身份，事件的 `runId` 也不是 Machine 回执的 `instanceId`。UI 发现缺口后用 Machine API 对账；对既有实例采取动作时使用已绑定的 Machine `instanceId` 及服务端 `expectedId`，不能从事件名直接变更同名实例。
- `exec.started` 是 Machine API 执行被运行端确认启动，不是任意 Linux exec；`exec.exited` 对应已知终态 `exit`（与 Machine API 相同），失联而未知则 `exec.lost`，不伪造退出码。`taskId` 仅在所有者已绑定时出现。客体 PID（初始 PID 名字空间中的 TGID，可复用）不是 `executionId`，不按 argv、PID 或时间猜任务。
- 事件中会回显的 `name`、`tag`、`executionId`、`taskId` 必须是非秘密标识。接入 P7 的操作必须在产生副作用前验证 [schema](schema.json) 的标识符格式；外部输入不可被拼入异常文本或伪装为标签。省略的 `executionId` 由所有者生成。所有事件严格按 `EventItem` 白名单构造，不使用对象透传。

## 捕获、过滤与脱敏

`events.configure` 按机显式选择 `enabled`。初始 `false`、`writePrefixes:[]`、`retentionSeconds:3600`。后两个字段缺省保持原值（不恢复默认）；传 `[]` 禁止文件写入捕获，传 `['/']` 才覆盖所有可解析的绝对路径。禁用仅停采，不清空已脱敏的历史，不影响生命周期或预算执行。变更启用状态或有序前缀表才递增 `captureRevision`，不改变前缀序列的重复设置不换代。revision 只在私有策略/记录与事件中，用于区分捕获时期；公开 configure 结果仅回显 `name`、`enabled`、`writePrefixes`、`retentionSeconds`。运行中须把 `EventCapturePolicy` 绑定当前运行并在已确认的安全切换点完成后才返回成功；不能热配置则明确不支持。未启用的间隔不是丢包；切换前需排空/确认旧源，不能确认的尾部用未知 `sourceLoss` 标记。快照不继承日志、序号、捕获开关或前缀授权；新运行以 chrixd 的配置为准。

- 请求可带 `expectedId`，值为 Machine 回执中的 `instanceId`（非全零的 32 字符小写十六进制字符串），不是事件 `runId`。服务端须在同一登记操作内原子解析 `name` 并在修改捕获或保留策略之前校验：非法格式 `-32602`，名称不存在 `-32004`，实例 ID 不匹配 `-32005`；拒绝时不改变配置。省略则不作实例比较；响应不回显 `expectedId`。
- 前缀最多 8 个，每个最多 256 **UTF-8 字节**。输入是区分大小写、严格 UTF-8 的 Linux 客体绝对路径；拒绝 NUL、C0/DEL、非标量字符、反斜线、重复斜杠、非根尾斜杠、`.` / `..` 段、重复前缀，不进行百分号解码、Unicode 折叠或按 Windows 解析。匹配比较原字节：`p == path` 或 `path` 以 `p + '/'` 起始，`/` 特例；多项匹配取最长（原序，0 基）。例 `/work/out` 匹配 `/work/out/a`，不匹配 `/work/output`。
- 文件写入在真实 Linux 的 fd 写入成功完成时（普通 regular file 的 `write`/`pwrite`/`writev`/`pwritev` 系列，实际写入 > 0）计一次，不以 open、mmap dirty、异步 writeback、元数据、splice 或 io_uring 覆盖冒充此事件。取内核已解析对象在初始客体挂载名字空间中的路径，不匹配用户原始字符串或宿主路径；跨名字空间不能可靠解析、未命名/已删除、过长（>4096 字节）或无法在安全点判定时，记录源缺口（前缀为空则无捕获）。源不输出路径，即使匹配成功也只输出 `prefixIndex`、`captureRevision`、实际 `bytesWritten`。历史索引不能套用另一版前缀表；不含该版配置时索引仍可作匿名分类。
- `kernel.exec` 只在成功提交新 Linux 程序映像时发出，不含失败调用、文件名或命令文字。`kernel.connect` 是客体主动 TCP IPv4/IPv6 **确立**（包括真正成功的非阻塞连接），每连接一次；不含 `EINPROGRESS`、失败连接、监听、accept、UDP 或 vsock。用发起方的可信客体 TGID；归属不明则记缺口。IPv4-mapped IPv6 归为 IPv4。端点仅透露地址族和类别：`loopback` = `127/8` 或 `::1`，`linkLocal` = `169.254/16` 或 `fe80::/10`，`private` = RFC 1918 或 `fc00::/7`，其余 `other`（不意指公网可达）。
- 生产者在复制/入队**之前**移除 argv、env、CWD、可执行文件名、路径、主机/IP/端口、URL/DNS、网络/文件内容、stdout/stderr、密钥/权限引用、快照数据、寄存器/内存地址以及诊断原文。仅控制请求及其应答带调用者设置的前缀，不写事件、诊断输出或用其作通知内容。协议不保证任何数值或调用者标签能防隐蔽信道；客体可影响自己的流量。订阅不是 guest/host 授权，也不是安全拦截或远程证明。

## 内核 → native shim → worker/broker → chrixd

1. `CHRXEVT1` 是 `48 + count * 32` 字节，最大 304；只在所属 vCPU 的安全 handoff 封口，最多 8 条。native 复制固定缓冲，托管只在正常进入 P/Invoke 的同线程同栈返回后读取有界副本；native 快循环也必须 drain 或计为丢弃。内核不直接回调 C#，不把客体指针/字符串带出，不在 vCPU 上阻塞等待消费者；不修改现有 `g2_packet`、FIFO hints 或热镜像 ABI。
2. worker、broker 到 chrixd 的私有传送保留相同批次字节，绑定已经验证的 worker/broker 会话、`runId`、当前 `captureRevision`、获准 vCPU 范围和前缀数量。不得仅凭报文内 ID 授权。端到端保留每源顺序；每运行的待传内核批次最多 64 个，满则丢新批次，下一批次保留源 watermark 用以识别缺口。具体私有 op 编号/管道映射由实现阶段选，公共 `events.item` 不承载二进制。
3. 每 `(runId,captureRevision,vcpuId)` 源的 eligible attempt 从 1 起：通过逻辑过滤后才消耗序号，无法判定且可能匹配的尝试也消耗。`[first,through]` 是本批次覆盖的非空尝试区间、按批次递增，包含被有意丢弃的记录（例如空间不足）；`count=0` 可携带纯缺口。记录 `sourceSeq` 严格递增且位于该区间。初始 `seen=0`，验证后若 `through <= seen` 则作为过期/重复忽略，不另外维护历史区间集合；`first <= seen < through` 拒绝。对新批次报告 `lost = through - seen - count`（仅正数、一次），置 `seen=through` 后按源序追加有效条目。缺口在本批第一条已保留记录前追加，不暗示 SMP 全球先后或确切遗失位置；不能按数值逐条展开缺口。
4. 拒绝错误 magic/version/长度、未知 kind、越界计数/vCPU/前缀、缺少已归属 PID、无效字段/非零保留位、非单调区间、错运行或错 revision，整批拒绝，不更新 watermark。`kernel.fileWrite.bytesWritten` 为 1..2147483647；其他按 `kernel-wire.json` 的零值规则。拒绝时不回显原始输入；不能靠下一可信 watermark 算清的损失用 `sourceLoss`（省略 `lost`），同一来源连续不可用只记一次。正常关停须传最终 watermark 并确认 drain；突然死亡或无法确认的尾部也记未知缺口。计数耗尽不得回卷，同源停止并开启新 capture revision（捕获不可继续时显式不支持/不可用）。

## 公共 Machine API

连接规则沿用 Machine v1：`chrix-<SID>`、`CurrentUserOnly`、byte、uint32 LE 长度 + 严格 UTF-8 JSON-RPC 2.0，正文 ≤262144 字节、无 batch，先 `initialize {major:1}`。事件在当前控制连接上以**无 `id`** 的 `events.item`、`params:{subscriptionId,item}` 推送，不能向原始数据流或其他控制连接路由；不需要客户端确认通知。`events` 表示生命周期/订阅与历史，`kernelEvents` 和 `resourceBudgets` 分别允许内核捕获与计量/预算事件；两者依赖 `events`。不按订阅打开捕获。显式请求未声明族或当前机器不支持的捕获设置，返回 `-32003`，而不是静默得到空流；`kinds` 省略时只看已支持族。未知 kind、非法 cursor/路径/范围参数均 `-32602`。未握手 `-32001`，错误主版本 `-32002`，配置目标或本连接订阅不存在 `-32004`，超过订阅额度或并发设置冲突 `-32005`。不能用另一个连接的 `subscriptionId` 关闭或接收原订阅。

- `item.cursor:{epoch,seq}` 是每 chrixd 进程的日志位置。真实记录 `seq` 由 1 次序分配，0 是边界；重新启动或序号耗尽换 epoch。`seq` 和 U64 计量用规范十进制字符串，禁止 JS number 近似、领先零、负数和回卷。`timeUnixMs` 来自 chrixd 追加记录时的 UTC 墙钟、非排序键；SMP 排序仅保证追加次序，无隐含时间精度/Causal 全序。`name` 精确匹配，`kinds` 只用固定枚举（不含 `stream.gap`），两者 AND，`kinds` 内 OR。可以观察合法的未创建/已删除名称；不会自动启用捕获。
- `events.subscribe` 返回原子的 `head` 截面与 `subscriptionId`，**应答先于该订阅任何通知**。无 `after` 从该 head 后仅跟实时；带 `after` 按独占位置回补，然后实时，续传不能跨队列复制出重复条目。`events.unsubscribe` 成功返回 `{}`，后面不再发此订阅通知，关闭控制连接同时释放所有订阅。重连用最后已处理 cursor（含 gap），不是用订阅响应的 head 当已消费；同一运行老连接的订阅 ID 不可续用。
- `events.query` 无 `after` 从当前保留段开始（不报告此前未知历史）；有 `after` 的边界规则与订阅相同。每次选定调用时的 `head`，按序扫描至 head 或返回 `limit` 条（缺口占一条），`next` 为最后检查的位置，`hasMore` 即 `next.seq < head.seq`；后者不保证还有匹配项。页间 head 可变，不是事务快照。没有匹配事件时 `next` 仍推进；分页始终用 `next` 而不是 last item。默认 32、上限 64，单个序列化 item ≤2048 UTF-8 字节。
- 只保留内存中的连续后缀；`floor` 是已淘汰的最高序号（初始 0）。每机有效保留为 1..86400 秒（单调时钟计龄），还受全局 4096 条/8 MiB 序列化字节先到即淘汰。任何位置记录到期或因保留期限收紧须清理时，将该记录及以前均剔除，以维持连续后缀；所以保留时长只是上界，可能因其他机器提早淘汰。不将记录写盘、装入快照或当审计档；daemon 空闲退出也清空。
- 同 epoch 且 `after.seq > head.seq` 无效；小于 floor 时先发 `stream.gap`/`retention`，游标取当前 floor，然后消费保留段。epoch 不同先发 `stream.gap`/`epochChanged`，同样取新 epoch 的 floor（可为 0）；两类为合成项，不分配新序号、不写日志、不带 name/runId/count，`timeUnixMs` 是生成时间。值不连续可能只是过滤，不能自行猜成丢失。任何筛选都不能掩盖合成缺口；它不保证遗失项匹配。真实 `sourceLoss` 只对匹配 name 且可能观察 `kernel.*` 的订阅/查询可见，真实 `ownerLoss` 同理只对计量/预算族可见。真实缺口也占一个正常日志序号；`lost` 仅在数量已知时有，不能从公共序号算出。
- 慢客户端每订阅只保留读取位置，不保留历史副本；每连接最多 4 个、全 daemon 64 个订阅，每连接最多一个 event 帧在途。统一写入器确保普通应答与事件帧不交织，普通应答优先；单次写逾 5 秒关闭该连接，不反压事件源、计量或动作。慢客户端再次扫描时若越过保留窗口照常报 gap。客户端不得以当前没看到事件或没看到 gap 证明没有发生。

`schema.json` 的闭合对象是 v1 当前写端/测试白名单。读端只解读理解的字段，遇到未来同主版本的未知 `kind` 用合法游标推进，不把未知值当已知类型。未来扩展不得借额外字段泄漏本版禁止的信息；原生批次布局不变更含义，不认识的 major 拒绝。

## 计量、预算与执行确认

计量/决策从拥有相应资源的受信 owner（不是客体事件批次）传给 chrixd。私有 `EventOwnerReport` 逐运行带 `reportSeq`（从 1 起）和已绑定 `runId`，用与公共事件相同的 typed `data`，正文 ≤2048 UTF-8 字节、一运行最多 64 条待发。分配序号后发生的队列丢弃/传送缺口产生 `stream.gap`/`ownerLoss`；重复/过期丢弃，旧 run 或未知 scope 不接收；突然断开且报告尾不明时用无 `lost` 的缺口。不为推送报告等待/撤回实际预算动作。生命周期所有者直接构造白名单对象，不从此通道接受伪造的状态变更。

| 计量键 | 语义；未满足口径则省略且不能执行该项预算 |
| --- | --- |
| `cpuTimeNs` | CPU 时间（ns）；整机为本次运行所有 vCPU 线程经系统计费的 CPU 时间总和，包括同线程 kernel/engine 工作、不含墙钟等待和独立 broker 线程。任务取受信任务组的独立 CPU 归属（含子代并排除其他任务）；不是宿主 vCPU 时长按比例猜算。 |
| `retiredInstructions` | 已退休的客体**用户态**架构指令数，跨解释/IL/AOT/native fast path 同口径并按 vCPU 聚合；故障重试、多级计数不重复计，真内核原生代码不计。 |
| `memoryBytes` | 当前客体已计费内存（含已计费页缓存；任务以可信组归属），是 gauge，不是 RAM 配置、宿主 RSS、历史峰值或字节积分。 |
| `diskWriteBytes` | 成功写入 writable 虚拟块设备的逻辑字节，含成功的合并写，逻辑请求只计一次；不是文件写入返回值、物理磁盘放大或宿主 9P 共享写。任务无法按同口径可信归属时不提供。 |
| `networkRxBytes` / `networkTxBytes` | 虚拟以太网设备交付 RX / 接受 TX 的 frame 字节，含 Ethernet 头，不含 virtio/批传输头、不含 FCS；不计 vsock、loopback 和被拒绝的帧。任务无法按同口径可信归属时不提供。 |

- `meter.sample` 以 `scope:"machine"`（整机）或 `scope:"task"`（必带 `taskId`、任务 admission 的 `accountingId`）上报累计值，`elapsedMs` 从该 accounting 作用域建立起取单调时钟。除内存 gauge 外，已出现的计数同作用域内不可回退；脱钩、不支持、溢出均不能填 `"0"` 或从 stderr 猜。`runId` 隔离重启，任务 admission ID 隔离同名任务复用；不从 checkpoint 继承 baseline。公开样本按 scope 最多每秒一条，并不限制控制侧取样/check 的频率；每运行同时最多 64 个计量任务。共享资源的机器与任务统计不是相加分量。
- 预算值由授权的 Machine API/准入策略设置，Fufucode 锁仍在 P2 侧执行；订阅、查询、配置捕获从不修改预算。`budgetRevision` 是同一 scope 的预算生效代号。授权调整预算或恢复已暂停任务均须重新准入，生成新的 revision，不清零计量；清除预算不隐式恢复。要求限制未能可信计量或动作不支持，执行前返回 `-32003`；不能宣传硬预算而默默运行。预算在执行前绑定实际作用域，任务含受控子代；`pause` 暂停该 scope，`terminate` 终止，不得用仅通知、断开管道或暂停全部宿主代替。检查可能有安全点/采样窗口超调，不承诺零超调。
- 实测 `observed > limit`（恰等于不触发）时，同一作用域/修订只提交一次动作；同一采样时先处理可确认的越界，否则处理已配置但不可计量的项；同类多项取 [schema](schema.json) 中 `EventBudgetMetric` 枚举次序第一项。`budget.exceeded` 报触发度量、阈值、观察值、动作及结果；确认生效才 `outcome:"applied"`，失败明确 `"failed"`。可信计量中途丢失时触发同样停控并发 `budget.unavailable`，不宣称已超过阈值；失败不能静默清预算、重置累计量或用空样本继续接受预算任务。chrixd 断线、无订阅、日志满时 owner 仍须维持决策；重新启动 chrixd 时重建观察而不是重置额度。带仍在运行的预算任务的 checkpoint 不允许从 fork/restore 绕过预算；不能在新运行前重新准入、重建任务归属和有效策略则拒绝激活。

## G1 / G8 验证

- `python -B -u api/events-v1/verify.py`：离线验证 [vectors.json](vectors.json)（需 Python `jsonschema`；不启动/写入服务，不把通过解释为实现已通过）；`kernel-wire.json` 的偏移、范围、前缀判定、游标、缺口、预算边界都有码可验。
- G1：Machine fake 使用同一 schema 的 `Event*` 类型和这些形状；需测应答先于通知、不同控制连接隔离、关闭连接/取消、未知能力及旧 epoch；对同名复建机器，用旧 `expectedId` 配置应返回 `-32005` 且不修改新实例，用新 ID 仍可配置。不将 fake 输出当真实采集。
- G8：对已声明能力的真正后端，本机启动客体 loopback 服务，在客体内运行 `curl`，验证 `kernel.exec` 与 `kernel.connect`，无 argv/目标地址/端口；写 `/work/out/a` 和 `/work/output` 验证段过滤且不泄漏任一路径。分别用慢客户端和溢出 native 槽验证缺口、恢复顺序、预算动作独立；超 CPU 预算后证明同任务确实暂停（其他任务仍运行）且有通知。另测快速原生 handoff 和 SMP 不漏报未标记损失、恢复/fork 不搬运宿主信息、ARM64 未实现不宣称能力。录制/回放独立验证，不作为本契约通过条件。
