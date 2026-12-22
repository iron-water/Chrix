---
status: current
date: 2026-12-21
---

# Live checkpoint v1 · G1 磁盘契约

[checkpoint.schema.json](checkpoint.schema.json) 是 **broker/chrixd 私有的检查点元数据**，不是 Machine API 的请求/响应，也不是授权书或可导入的镜像格式。amd64 和 arm64 共用 JSON 结构；只允许同 ISA、同源实例、同 Windows 用户、原宿主、匹配运行包恢复。新 `target` 是同一宿主上另一个机器实例，不是新架构或新宿主。G1 不修改任何产品读取器，也不据此宣告 `liveFork`、`hostShares`、`portForward` 或 ARM64 live 可用。

## 编码、状态与身份

- `version: 1` 是此新契约的版本，**不是**现行 PascalCase `HotMachineStore.Version=3`，也不是 `runtime.stateFormatVersion`。现行 `CHRXHOT` 二进制为 v2；除已验证的本 ISA 适配器外不解码。旧 v3 继续走既有封印校验与 amd64 路线；不能改写版本号、凭默认值补授权，或把丢失字段的 v1 当作旧格式读取。
- `name / instanceId / tag / arch` 绑定源登记与源标签，`cpus / ramMiB` 绑定拓扑。`runtime` 对应现有 `RootSha / InitrdSha / KernelSha / ShimSha`；chrixd 必须跟已验证的本机运行包和选定的本 ISA 解码器核对，匹配二进制 machine（amd64=62，arm64=183）、版本、设备、CPU/RAM 与暂停态不变量。v1 是 48–8192 MiB、1–8 vCPU 的元数据上限，不替代 `Admission` 的实际架构额度或包能力。
- `banks.disk / ram / native / state` 只描述固定文件 `overlay.ext4 / ram.bin / kernel.bin / state.bin` 的字节数和 SHA-256。文件名不能来自 JSON。RAM 是有效 bank 大小，不是 `ramMiB << 20`；`native/state` 的 v1 上限沿用现行 64 MiB / 192 KiB，各解码器进一步验证确切布局与长度。`diskBackend` 只作取证，不能选择运行时。`createdUtc` 是 UTC 时间，不是生成次序或授权依据。
- 读写使用 UTF-8 JSON（无 BOM、重复键、浮点/指数数字、非有限数字或单独代理项）；对象闭合。元数据单文件上限 16 MiB，以容纳 FID/QID 表，超限停止捕获而非截断。它仅在磁盘上流转，不扩展 Machine API 的帧长；现行 v3 的 16 KiB 限制不变。`volumeSerial`/`qid`/`nextQid` 为无符号 64 位值，固定 16 个小写十六进制字符；`fileId` 是 `FILE_ID_128.Identifier` 的 16 个字节按顺序输出为 32 个小写十六进制字符（现 `DirectoryId.Low`、`High` 各按 little-endian 写出，非 GUID 字节重排）。
- 只从 chrixd 选定的本机受管路径读取，不受理调用方给的检查点路径/JSON。先拒绝重解析点并固定打开的文件，验证现行同用户 DPAPI `machine.seal` 绑定的**原始元数据字节**，再解析；用独立的宿主绑定及本地所有者/源实例登记验证范围，不用 JSON 声称的 SID、主机标记或校验成功标志，也不把 DPAPI 当作独立宿主身份。所有 bank 继续按打开的文件句柄验证大小和散列，校验通过才能用于映射/恢复。

## 9P：绑定目录而不是路径字符串

- `shares[]` 记录实际 virtio-9P `slot`、`mountTag`、`guestPath`（客体）、授权上限 `mode`、`rootIdentity` 及该 9P2000.L 会话的 `msize`、`fids`、`qids`、`nextQid`。每个 slot/tag/guestPath 唯一并与解码的设备和受管挂载绑定一致。`grantRef` 仅定位 chrixd 中已批准、绑定源实例的不可变目录登记；host 路径从该登记取得，不从元数据取得。
- 按 `NinePShare` 的受检根打开方式重查目录及祖先，拒绝重解析、非目录及删除待定；比对**同一个将用于服务的锚定句柄**上的卷序列号与完整 128 位文件 ID。根路径不存在、更换、不能安全打开、授权缺失或身份不匹配，均拒绝整次恢复/fork。父子句柄绑定同一宿主目录，各有独立 9P 会话；**宿主目录不做 CoW**。
- `relativePath` 是从锚定根开始的规范分量数组，空数组是根。拒绝穿越、驱动/设备名、替代流、非法分量和祖先重解析；沿句柄逐级重开，仅最终未打开的符号链接可沿用现有安全相对 symlink 规则。活动 FID 绑定 `fid / relativePath / identity / kind / access`，应从实际规范句柄状态采集；验证实际卷、ID、名称、类型、安全链接规则和当前 ACL 后，以**同等或更少**权限重开，不重放创建/截断/写入。找不到或身份不符的活动 FID 不得绑定新对象，恢复失败。已失效 FID 只保留编号，继续返回 stale 等待 clunk，永不重开。`rw` 收紧为 `ro` 时，原写/读写打开的 FID 同样变成 stale（不转成新的读权限）。
- QID 是客体已经观察过的编号，不是文件授权。保存已提交的路径→QID 缓存及 `nextQid` 高水位；同会话内路径、编号唯一，活动 FID 有对应路径项，编号小于 `nextQid`，新分配不能绕回。按实际 volume-relative 名称转成规范相对分量；缓存只用于编号，不用来打开路径。不能保存一致的已提交状态就拒绝快照；不序列化句柄、处理中 9P 请求或待提交的 QID。每 share 上限按现行为 1024 FID、65536 QID，`msize` 为 256–1048576。

## 端口与宿主授权

- `ports[]` 记录实际已发布的 `{protocol,hostAddress,hostPort,guestPort}`，归属源机器实例，监听键为 `(protocol,hostAddress,hostPort)`。[Machine API](../machine-v1/build_openrpc.py#L361-L375) 的 `port.publish` 与 `port.list` 在线上使用 `hostIp`，检查点用 `ports[].hostAddress`。捕获时写入实际绑定的 IPv4 地址；恢复后 `port.list` 从实际重绑结果返回 `hostIp`，不得回显未验证的元数据。`hostPort: 0` 只是分配请求，不入盘。沿现有 `AdminNetworkScope`/`chrix-net` 只存规范 IPv4、TCP/UDP 和非零端口；拒绝通配、广播、多播，不为不支持的转发后端宣告成功。
- `snapshot.fork` 的 `target` 不继承任何宿主监听；改用 `port.publish` 授权并发布。`snapshot.restore` 默认 `onPortConflict: fail`，真实冲突返回 `-32005`。只有显式 `allocate` 且原监听确实占用，才由 chrixd 选择并实际绑定另一个获准的宿主端口（`port.list` 显示结果）。保持协议、绑定地址、客体端口；不能把普通端口改成特权端口。旧、新发布均检查当前策略（非回环显式准许、特权端口实际权限/opt-in、网络授权未撤）；不在元数据记录选择策略、绑定令牌、防火墙状态、活动 socket/连接或代理会话。实际绑定成功才算成功，不使用探空后释放的端口假装预留。
- `grants[]` 对 `hostCommands / egress / sharedMemory / compute` 只保存 `{kind,grantRef}`。引用是非 bearer 的不透明、带类型的不可变授权记录 ID；改变记录含义时必须换 ID，不得用同一 ID 指向放宽、替换后的配置。缺失、撤销、过期、无法核实的引用不重发。有效授权 **⊆ 已封印快照的权限上限 ∩ 源实例当前未撤销授权 ∩ 目标当前策略/锁 ∩ 调用方显式收紧**。子机按新实例生成独立授权，不复用旧句柄、不影响父机。任何放宽都不能通过 restore/fork，必须走独立的现行授权流程。共享采用同样交集，必须仍有匹配目录的授权；已记录的端口也必须由当前策略明确批准。
- 不写入密钥/令牌、凭据来源或槽名、SecretVault 内容、证书私钥、策略文件/命令/端点配置、SHM 内容或映射 ID，也不写这些秘密的派生摘要。生产者只能从受管 broker 状态制作记录，不能把 RPC、客体或磁盘提供的描述当作授权；固定诊断不回显元数据。不把代理缺失降级成直接出站，不因启动 compute 隐式补发已撤销的 SHM；不能维持约束时拒绝恢复。此限制针对新元数据；现有 RAM/盘 bank 仍可能含客体自己的敏感数据，整套快照留在本机受管存储，不导出或记录内容。

## 对接顺序与源码证据

| 边界 | 已核对的现状 | G1 后的接点（未实现） |
| --- | --- | --- |
| P8 / HotStore | [`HotMachineStore.cs:14–69`](../../product/HotMachineStore.cs#L14-L69) 封印与 v3 绑定；[`:145–160`](../../product/HotMachineStore.cs#L145-L160) 比对包与 banks；[`HotState.cs:53–80`](../../native/g3/managed/HotState.cs#L53-L80) 含 machine 号但现用固定布局；[`Program.cs:175–184`](../../native/g3/managed/Program.cs#L175-L184) worker 仍只接受 machine 62 | 先落按 ISA 的 state codec/运行包准入，保留 v3 兼容读取，再接新的 `Capture.Publish` / `Load` / `Prepare`，未知 ISA 或布局失败。 |
| P1 / 9P | [`Workspace.cs:110–115`](../../product/Workspace.cs#L110-L115) 当前禁止 live share；[`NineP.cs:29–65`](../../native/g3/managed/NineP.cs#L29-L65) broker FID/QID/身份；[`:132–191`](../../native/g3/managed/NineP.cs#L132-L191) 根锚定；[`:350–406`](../../native/g3/managed/NineP.cs#L350-L406) FID 校验/打开；[`Program.cs:393–418`](../../native/g3/managed/Program.cs#L393-L418) 当前仅状态/队列，不含 broker FID 表 | 暂停并排空 DMA 与 broker 9P 操作后，在同一 capture epoch 保存已提交的会话状态；恢复时在 worker 能处理请求前固定授权和句柄。[Machine API](../machine-v1/build_openrpc.py#L342-L355) 的 `share.add.hostPath` 是宿主目录：授权通过后由登记保存，检查点只通过 `grantRef` 查回它，不写 `hostPath`。`share.add.path` 是客体挂载点，实际挂载值写为 `shares[].guestPath`。两处 `mode` 都用 `ro/rw`；盘上值是权限上限。 |
| P1 / 网络 | [`AdminNetwork.cs:34–52`](../../product/AdminNetwork.cs#L34-L52) 验证 IPv4/端口、[`:92–107`](../../product/AdminNetwork.cs#L92-L107) 检查特权；[`main.go:75–85`](../../native/g3/net/main.go#L75-L85)、[`:118–124`](../../native/g3/net/main.go#L118-L124) 启动时配置；[`wintun_windows.go:225–235`](../../native/g3/net/wintun_windows.go#L225-L235) 现路径跳过 UDP 及失败的 TCP bind | chrixd 管实际绑定的 socket 与更新代次；为可用的 `chrix-net` 后端实现 bind 成功/错误确认及回滚，缺失则不给可用能力。 |
| P1 / 授权 | [`Broker.cs:338–377`](../../product/Broker.cs#L338-L377) 创建服务及撤销；[`HostCommands.cs:42–82`](../../product/HostCommands.cs#L42-L82)、[`SecretEgressProxy.cs:319–370`](../../product/SecretEgressProxy.cs#L319-L370)、[`ShmStore.cs:12–55`](../../product/ShmStore.cs#L12-L55)、[`HostComputeBridge.cs:21–39`](../../product/HostComputeBridge.cs#L21-L39) 接收宿主配置或持有活状态 | chrixd 依据当前授权重新构建 broker 服务并持久化撤销，旧检查点不能恢复授权；FufuCode 锁的当前裁决由受信入口提供，不从元数据读锁。 |
| P0 / 发布 | [`Branching.cs:1092–1121`](../../product/Branching.cs#L1092-L1121) 当前复制 overlay、起子机及失败清理；[`LiveCli.cs:52–77`](../../product/LiveCli.cs#L52-L77) 等待新客体 agent 实际响应 | `snapshot.*` 以 `name,tag,target` 操作；只投影公开描述（如 `createdUtc` → `createdAt`）。在同一授权/资源代次检查 seal、banks、设备，重绑并重签发，客体 ready 后才公开登记；任一步失败关闭临时 listener/句柄、撤销新授权并清理本次 stage。封印与 banks 仍一起原子发布；源机器不变。 |

## 秒级验证

```powershell
python -B api/live-v1/check.py
# 可选：仅对候选元数据做形状/关系检查，不验证真实性
python -B api/live-v1/check.py --metadata <file>
```

检查器用 `jsonschema` 的 Draft 2020-12 校验器加跨字段约束（开发期依赖，产品无该依赖）。[vectors.json](vectors.json) 的 `facts` 与端口分配选择是纯模型输入，**不是**生产接口，也不证明 DPAPI、bank、真实 9P/ACL、端口或授权通过。G3 需用实机分别验 amd64/arm64 带可写 9P 和监听的 checkpoint/restore、根目录替换拒绝、冲突与重新发布、撤销不可复活，以及现有 live 回归。
