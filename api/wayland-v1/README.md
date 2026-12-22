# Chrix P6：Wayland 中继 vsock v1

> status: current · 2026-12-21 · G1 契约；未实现、未过 G7。

[wire.json](wire.json) 是线形、常量与能力的机读真源。本页规定队列、对象和权限语义；底层 Wayland 请求/事件的参数、对象和版本规则仍以对应的 Wayland XML 为准。[vectors.json](vectors.json) 与 `python -B api/wayland-v1/check.py` 是不启动客体的互操作夹具。

## 1. 边界与基线

```text
Linux 应用 → 私有 AF_UNIX + SCM_RIGHTS → 客体中继 ── AF_VSOCK (2,4044) ── worker 设备
                                                                            │ 私有资源通道
                        P5 Avalonia 窗口/标签页 ← P6 合成器 ← 本机 broker（chrixd 管理机器）
```

- 按 G1a，CID 2 的 **virtio-vsock** 4044 固定用于 Wayland；4045 留给 Docker，不由 P6 使用。4044 不是 IP/Windows 监听端口，不占转发端口或控制通道。CID 3/2 是设备角色，不是机器或用户的身份。每台启用的机器只用一条中继连接；其中可多路复用应用。每个应用连接有独立 Wayland 对象表、池和传输；顶层窗口归各自的 P5 窗口/标签页。
- `3475f77` 的 `VsockDevice` 只注册 4040–4043（[`Vsock.cs:10–28`](../../native/g3/managed/Vsock.cs#L10)）；它按流解析 `u32 LE` 长度、每请求同步生成一条响应，按 RX 链容量/信用分片（[`Vsock.cs:48–61,65–92`](../../native/g3/managed/Vsock.cs#L48)）。本协议不增加 host-initiated vsock、长轮询或无请求的回包。应用所见异步事件由中继短 `poll` 捞取。
- 现有 [`Program.cs:89–98`](../../native/g3/managed/Program.cs#L89) / [`Rpc.cs:328–345`](../../native/g3/managed/Rpc.cs#L328) 是私有资源派发接点，并没有 4044。P6 实现须给该端口传递由设备创建的**流实例**及关闭通知（打开/帧/关闭、reset/half-close/worker teardown），而非仅以无来源的 `byte[]` 调用 broker。broker 再绑定当前 worker 私有资源会话与宿主授权；`epoch` 和客户机数值绝非认证凭据。其他端口的半关闭、分片与错误语义不改。
- 这是客体内部二进制 ABI，不是 Machine API。P0 `initialize` 按实现声明 `wayland`；它说明后端支持，不授予任何机器、UI 或应用显示权限。chrixd 管机器/授权；P5 UI 不另建机器状态、vsock 监听或公共 RPC，不从 P0 大数据管道搬运这条协议。P6 在 P5 之后集成。

## 2. 编码、握手与调度

### 长度与字段

- 流上每帧只有一个 `u32 LE` 长度前缀（**不含自身**，含 24 字节协议头与正文，24…262140）。一帧可跨任意数量的读写或 virtio 包，一次读取也可包含多帧。先检查长度，再有界地读正文；EOF 在半帧即断线。不得从对端长度分配任意大小的缓冲。
- 24 字节头：偏移 0 `CWLD`（ASCII）、4 `major:u16`、6 `kind:u16`、8 `seq:u32`、12 `clientId:u32`、16 `epoch:u64`。无隐式对齐、填充或本机结构体。线形 JSON 的 `records` 字段按数组顺序连接；`bytes.length` 与记录数组的 `count` 是常量或同记录前置整数字段；`min/max` 可以引用 `limits`。按精确长度消费每层，所有 `reserved=0`，不容许未定义尾字节。
- guest 一次只发一个请求，完整读回响应后才发下个。`reply` 总是 `kind=32768`，头回显 `seq/clientId`，正文先 `status:u16, eventCount:u16, features:u32`，然后串联 `eventCount` 个事件。事件头 `kind:u16, reserved:u16, clientId:u32, payloadBytes:u32` 后跟该事件正文；单个事件不得拆到两次回复。普通成功响应不带事件也不带 feature bits，只有成功 `hello` 带 features、成功 `poll` 可带事件。不成功的响应两项均为零。
- 连接第一帧必须是 `hello(major=1, seq=1, clientId=0, epoch=0, features)`。成功选择请求/后端实现/当前授权的交集，且必须含 `softwareShm`；未知**请求** feature bits 不回显、不生效。支持的 major 必须为 1；第一个结构合法的非 1 `hello` 以服务端 major 1 回 `versionMismatch` 后关闭。授权不符时端口不注册或以 `denied` 关闭；已有中继则新连接以 `busy` 关闭；缺少必需 feature 用 `unsupported` 关闭。所有握手失败都用 `epoch=0`。成功 `hello` 分配非零 `epoch`，在同一 worker 私有会话内不得重用。此后请求与响应都带该 epoch，`seq` 严格加一（包括合法的错误响应），不重传、不回绕；用完 `u32` 序号先断线，再握手。增量同 major 扩展须由双方明确协商 feature；未协商的消息不能仅凭跳过长度来接受。
- `hello`/`poll` 是 `clientId=0` 的会话操作。`openClient` 只有非零 ID，无正文；中继按 epoch 从 1 递增分配，打开失败也不复用。host 检查新 ID 严格大于先前见过的合法打开请求 ID。成功后，`wayland`/`pixelData`/`clipboardData` 只作用于该 client；`closeClient` 无正文，释放全部资源。中继本地 EOF 后停止处理该应用的事件，并等待 `closeClient` 的 `ok`/`noClient`，或先收到 `clientClosed`；三者都结束该 ID。未知/已关闭 client 返回 `noClient`，绝不隐式打开。所有事件都指定非零 ID，必须属于已经打开且未被终止的客户，`clientClosed` 是其最后一个事件。

### 调度、配额与错误

- `poll` 无正文，不等待 UI。立即按入队顺序返回当前可塞进 `eventsPerReply` 和总帧限额的事件；没事件就返回空成功，不越过放不下的队首。中继在有本地 I/O、已投送的读和满批回复时立即继续交换；与其他客户请求公平交替。连接活跃但空闲时至少每 `pollIdleMaxMs` 拉取一次。所有计时取本端单调时钟，`helloTimeoutMs`/`replyTimeoutMs` 到期断线，不能带原 epoch 续发。
- broker 资源派发只做受限校验、入队、取事件和快速状态回包；磁盘/管道、剪贴板、Avalonia、帧转换等在派发锁和 vCPU 外执行，消费时再核对 epoch、客户和授权。broker/UI 不能阻塞其他 vsock 端口。`ok`（除握手、开关客户与 `poll`）表示入队/收妥，不代表渲染、粘贴或提交完成。
- 会话的待处理请求字节与事件项/字节分别受 JSON 限额约束（各计协议记录实际字节，包含头与正文；不把已经计入队列的字节算两次）。中继本地读写队列也受这些限额；不读无法受理的 Unix 数据，保留回压。拒绝接纳超限请求：`openClient` 返回 `limit`，其他应用请求若无法入队则返回 `limit` 并终止该 client。不可悄悄丢键、释放、FD 或配置消息。异步事件排不进、或非空队列无法前进达 `eventStallTimeoutMs`，关闭本中继连接并清理；不让旧输入在重连后补送。像素读/剪贴板另有各自期限与字节上限。
- 无法解码的包（含错误 magic/长度/保留位、未知 kind、错误作用域、握手次序、错 epoch/seq）不执行、不回包，reset 此流。能解码但 ID 非法：重复打开回 `badState`、未知 client 回 `noClient`。已打开客户端的语义错误（非法对象/状态、超限、未协商功能、坏缓冲）分别返回 `badState`/`limit`/`unsupported`/`badBuffer`，关闭该客户而保留同机其他 client。异步检测错误或 P5 关闭显示会话时可发 `clientClosed(reason)`（`denied`, `limit`, `unsupported`, `badState`, `badBuffer`, `closed`），清除该客户队列/读请求并关闭本地 Wayland socket；同步终止错误无需再发同一客户的 `clientClosed`。已经在路上的客户请求可以收到 `noClient`。`closeClient`、终止型响应以及 `noClient` 回包前原子清掉该 client 的所有未发送事件（含已排队的 `clientClosed`），避免中继先得到终止响应、后得到同一 ID 的事件。Wayland `xdg_toplevel.close` 是窗口关闭请求，不是 `clientClosed`；可先送标准事件给应用自行处理。
- 整机显示撤权优先于事件/渲染提交：不再接受新工作，立即撤租并清队列，reset 流。若可以原子地回一条 `revoked`，无事件和特性，之后仍必须关闭；不要求靠客体轮询才能生效。坏的 host 响应由中继视为断线（不把坏的 Wayland 数据或 fd 转交给应用）。

## 3. Wayland 与 FD 边带

- 一条 `wayland` 请求/事件恰含一条原生 Wayland 消息：`objectId:u32` 后接 `((sizeIncluding8 << 16) | opcode):u32`；`objectId != 0`、大小 8…65532 且 4 字节对齐，`sizeIncluding8 == waylandBytes`。Wayland 参数按 XML 验证（包括 `new_id`、字符串/数组长度、对象接口/已绑定版本与生命周期），应用连接初始 `wl_display` ID 为 1。不得把原生 fd 整数加到参数里。宿主用 `wire.json` 中的 globals 与版本上限；不能实现/未授权的不宣告。每客户端最多 `objectsPerClient` 个存活协议对象（包括子表面、池、缓冲区等）。
- 在 Linux 中继上用 `recvmsg`，按完整 Wayland 消息、该对象的接口/opcode 及 FD 参数**顺序**归属 `SCM_RIGHTS`；Unix 流分片和 ancillary 到达边界不等于消息边界。收到的 fd 设 `CLOEXEC`，缓存有界；截断的 ancillary、缺失/多余或不受支持的 fd 关闭该客户并关 fd。同理中继 `sendmsg` 只在该消息第一次成功发送字节时附 fd，部分写入只重试余下字节。vsock 线上只有 `fd` 记录，没有 `SCM_RIGHTS`、Windows HANDLE、指针、路径或 GPA。

| FD kind | 规则（每条该消息恰 1 个 FD，其他消息为 0） |
| --- | --- |
| `shmPool` G→H | `wl_shm.create_pool`，非零池 ID、无 inline。中继接管可读且可按偏移读的 shm/memfd 文件描述符；`fstat` 验证文件与声明尺寸。不用用户传路径，不接设备、目录或非定位数据源。池 ID 单独按 client 从 1 递增、不复用，不是 Wayland 对象 ID。 |
| `keymap` H→G | `wl_keyboard.keymap` 的 `XKB_V1` 格式 1，`id=0`，`inlineBytes` 等于 Wayland `size`，内容为有终止 NUL 的 UTF-8 XKB 键图，无内嵌 NUL。中继生成本地只读语义的 memfd（写完封写/缩小/扩大，rewind），为该消息交付 fd 后关闭自有副本；不读取宿主路径。 |
| `clipboardSink` G→H | `wl_data_offer.receive`，非零 transfer ID、无 inline；中继保留应用交来的可写管道端并在收完整合规文本后写入/关闭。 |
| `clipboardSource` H→G | `wl_data_source.send`，非零 transfer ID、无 inline；中继创建本地管道，交写端给应用、读端向宿主传数据，关闭自有写端。 |

## 4. 像素池、寿命、复制与零拷贝

1. `wl_shm.create_pool` 声明正的 `size`，不超过 `poolBytes`；活池（包括已 destroy 但仍被引用）受每客体 `poolBytesPerSession` 和每 client `poolsPerClient` 限制。`wl_shm_pool.resize` 只允许增长，并复查实际文件大小和配额。池内像素采用 `ARGB8888`（预乘）和 `XRGB8888`（忽略 X/alpha 视为 255）；小端字节顺序 B,G,R,A/X。拒绝未协商的 DMA-BUF、未知格式、负数 `offset/width/height/stride`、非正尺寸等。
2. `wl_shm_pool.create_buffer` 在任何读取或分配前用 checked/u64 验证：宽高 ≤ `bufferDimension`，`offset` 与 `stride` 均 4 字节对齐，`4*width <= stride <= bufferStrideBytes`，`n = stride*height <= bufferBytes`，且 `offset <= poolSize && n <= poolSize-offset`。bounds 与格式再次覆盖 attach/commit 后实际读取，不能通过 resize 或 FD 变化使既有的检查失效。复制 staging、仍被保留的可重绘 CPU buffer 与渲染中 CPU 副本合计限 `stagingBytesPerSession`；无配额则拒绝而非分配巨型贴图。
3. host 合成器负责 Wayland attach/damage/commit 和子表面的同步提交、`xdg_surface.configure`/`ack_configure`，未提交缓冲不读。复制后可以仅保留自己的帧或贴图；零拷贝期间必须持读租约直到最后一次呈现/读完成。只有不再读取该次应用提交的存储时才发送 `wl_buffer.release`（由宿主按 Wayland 使用次数维护，不能在排入渲染队列时提前发）。`wl_surface.frame.done` 的时间为本地单调毫秒低 32 位，在可准备后续帧时返回；不是复制 ACK。应用遵守 release 前不复用内容，合成器不把恶意并发修改的像素当作元数据或同步原语。
4. 备用路径（`softwareShm` 必需）：host 用 `readPixels(readId,poolId,offset,byteCount)` event 从已提交的缓冲区请求有界片段（可覆盖 stride padding，不展示 padding）。`offset` 是**池文件内偏移**，不是 RAM PA。检查范围属于该缓冲、池和 client；中继只在有效池内做 `pread`，复查 FD 范围，短读/失效不触发映射故障也不补零。回复为独立 `pixelData` 请求，`readId` 对应同 epoch/client 的一项未决读。read ID 由 host 按 client 从 1 递增且不复用；每 client 和每 session 未决读、`pixelChunkBytes` 及从事件发出起 `pixelReadTimeoutMs` 都受限。允许不同 read ID 乱序完成；成功 `status=ok` 必须给原长度，失败 `status=badBuffer` 且无数据。过期或未知/重复 read ID、数据长度错误或 `badBuffer` 都丢整次未完成呈现并按客户错误关闭。无论哪端先断开，都不把以前收到的片段拼给后续画面。此路径没有宿主全 RAM 映射，可与目前设备请求/响应机制接合，不冒充零拷贝。
5. Wayland pool 对象 `destroy` 不等于释放 FD：已创建 buffer、待 attach/commit、待读和正在呈现的引用可仍存活。host 在池对象已销毁且引用/租约全部归零后发 `forgetPool(poolId)`；中继才关闭复制 FD 并删除 ID，不能再收到针对它的读。释放、连接断开、机器停止或撤权须同步撤销授权、取消新访问；等待已在访问的读安全完成后释放底层页/FD（先取消并丢弃迟到完成，不要 unmap 后继续读）。回收不依赖对端发送 destroy。

### 只读 RAM 路径的实现门槛（没有新增 wire 地址）

- 当前冷启一般走 [`shim-device.c:193–218`](../../native/g3/shim-device.c#L193) `VirtualAlloc`。只有可选 broker 大页 section（[`Broker.cs:120–142,193–203,404–420`](../../product/Broker.cs#L120)）才会传给 worker，且 broker 启动后就关闭本地副本；不能提升主机权限来满足 P6。新 live 由 worker 自建 section，`live_map` 映射后关闭 handle；恢复由 [`HotMachineStore.cs:139–160`](../../product/HotMachineStore.cs#L139) 打开快照 COW section，再以 [`live-machine.h:29–48`](../../native/g3/live-machine.h#L29) `PAGE_WRITECOPY` 映射，外部映射不能读取恢复后 worker 的私页。[`ShmStore.cs:12–26`](../../product/ShmStore.cs#L12) 是独立受控 `byte[]` 存储，不是 Wayland 池页。
- 实现 P6 零拷贝需要新增受信任的图形页导出：在 worker 当前执行视图中据**已登记的实际 shm 池/页**导出只读 lease，绑定当前 worker、epoch、client、pool、已提交缓冲的范围，验证并固定实际 backing 页直到结束；不能凭中继直接声称的 PFN、虚拟地址、长度或句柄读 RAM。若对内需要把核准的 PA 映射到当前 RAM section 偏移，应使用可信 metadata 的 `[ramFirst, ramEnd)`（[`build-worker.py:17–18`](../../native/g3/build-worker.py#L17)、[`g3_hot_ram_meta`](../../native/g3/shim-device.c#L1534)），先做减法式范围验证，`sectionOffset = PA - ramFirst`，不能用客户机 PA 当 section 偏移或暴露宿主 base。还要验证真实 backing/已提交页、权限、页级视图的舍入与相邻页隔离；不得为绘图读取内核页/未导出页，也不得用 `unsafe` 指针绕过托管访存红线。
- broker 仅导出经过授权的缓冲区范围的受检只读视图。严禁向任何 P6 消费者（含合成器）导出整个客体 RAM、可映射整段 RAM 的 section 句柄或 worker 进程句柄。后端无法证明当前页可共享（普通私有 RAM、COW 私页、缩小、未固定页等）就用上面的 `readPixels`，不能映射旧快照冒充当前帧。共享路径读到的内容与复制路径一致，走哪条路径是后端内部决策，不改变协议对象或 feature bits。零拷贝指标与正确性在 G7 分开测，统计本路径是否真的无 CPU 中间搬运，不能以 `softwareShm` 或复制成功当作已有零拷贝证据。

## 5. 输入、输出及可选通道

- 键鼠/滚动是普通 Wayland `wl_seat`/`wl_keyboard`/`wl_pointer` 事件，只返回给当前 P5 授权并聚焦的该机器和该 surface；键码是 Linux evdev（线上不加 XKB 的 8），modifier 来自键图状态，坐标是转换过 P5 DPI/缩放的 surface 本地 `wl_fixed` 24.8。触控板点击/滚动折算成指针/axis，遵循绑定版本的 `frame` 等事件；不定义原始触控板/手势或全局键盘抓取。事件 serial 按 Wayland seat/display 语义生成，事件时间使用单调毫秒低 32 位。失焦发正常离开事件、清按键/按键重复状态，未聚焦和断线不得积压后转发。
- 输出尺寸、scale、refresh、surface configure、窗口关闭、frame 回调和 buffer release 都是标准 `wl_output`/`xdg_shell`/Wayland 事件；不另建输入或像素句柄的公共 RPC。协商 `textInputV3` 时走 `zwp_text_input_v3` 的 enter/leave、preedit、commit、done，焦点/启用/serial/token 来源由标准协议约束；在一次 IME 提交同时不要重复注入可打印键文本。未协商则仍有键鼠，不声称 IME 可用。
- `clipboardText` 默认为无授权；仅面向用户明确允许、当前聚焦机器的文本复制/粘贴。不因客体宣告 selection 就在后台读宿主剪贴板或向其他机器广播。只传 JSON 列出的 UTF-8 MIME；拒绝内嵌 NUL、非文本、拖文件、路径或其他格式。`clipboardSource` 由 guest→host `clipboardData` 请求传输，`clipboardSink` 由 host→guest 同名事件传输。每 ID 与 client、方向、请求时的焦点/权限绑定；transfer ID 由发起 FD 描述符一方在其 client+方向内从 1 逐一递增，不复用（与 pool/read ID 分离）。`offset` 从 0 连续累计；`data(0)` 非空且不超 `clipboardChunkBytes`，`end(1)` 或 `cancel(2)` 长度 0 且 offset 等于已收长度。校验长度/UTF-8 完整后才替换 Windows 剪贴板或写应用管道；取消/超限/失焦/`clipboardTimeoutMs` 超时都丢整次数据并收 fd，不送部分内容。超时从该 FD 消息在本端发送/接收起计；接收端取消后按方向记录 ID 高水位，对已结束 ID 的结构合法迟到分片丢弃（请求可空 `ok`），从未分配的 ID 是语义错误，二者都不访问剪贴板。v1 无 DnD 目标，对 `start_drag` 走取消，不转文件。
- XWayland 用同一软件 Wayland 通道；需要的 X11 socket/XWM 配对 FD 留在客体，可先由客体监督 rootful XWayland（一个窗口）验证 xterm，绝不把 Xauthority 或 X11 socket 转给 host。音频/WASAPI、拖放文件（P1 授权共享）、virgl/GPU 和透明 X11 窗口治理**不占 v1 kind/FD 编号**；需另立协商/合同，未完成不声称支持。

## 6. 生命周期与权限

- 默认无显示授权。chrixd/broker 对当前用户持有的**机器实例和运行代**显式授权会话，只允许可信本机 P5 呈现端挂接；UI 关闭/切换或授权撤销使焦点路由立即失效。不要把 guest 提交的机器名、UID、CID、clientId、epoch 或 FD ref 当作宿主权限来源。客体 relay 监听目标登录用户的 `XDG_RUNTIME_DIR` 内 `0600` socket（目录 `0700`，核对 `SO_PEERCRED`，不覆写他人的 socket），不暴露给 TCP 或其他 UID。该 ACL 仅隔离本地 Unix 客户端，不能认证直接连接 4044 的客体进程；宿主授权范围是**整台客体**，不是 Linux UID、进程或客体 root 隔离。不得为不受信任的多用户客体开启需要单 UID 隔离的图形/剪贴板权限；如需该语义，先有独立可验证的客体访问控制。即使来流任意伪造，宿主权限也仅限这台机器已批准的图形资源。显示授权不自动赋予剪贴板、宿主路径、命令或网络权限。
- 未授权则不接受 `hello`；链路 EOF、任意半关闭、reset、删除/restart 机器、renderer 退场等都视为**此条显示链路**终止。关闭所有 UNIX 客户连接（并丢弃未发送数据、read/transfer IDs、显示资源、临时 FD 和焦点）。机器、control port 与其他客户 VM 仍可运行。同一 worker 的新流必须用新 epoch；跨 worker 的校验必须比较绑定的实例/运行代/流身份，不能只比较 epoch 数字。连接重试退避（100ms 起，倍增至 5s，成功清零），只在服务仍为本登录启用时尝试，不能凭旧 epoch 重投数据。
- 只保留上层的用户配置/授权引用，不序列化活连接、Windows 视图、FD ref、合成器对象表、焦点、输入或剪贴板。checkpoint 不主动关闭继续运行的父机；broker 在可信的 worker 停驻期间暂停本端超时判定，不为停驻窗口堆积新输入，故障仍按断线处理。恢复/子 fork 的新 worker 目前经 [`Program.cs:429–437`](../../native/g3/managed/Program.cs#L429) / [`Vsock.cs:33–41,65–69`](../../native/g3/managed/Vsock.cs#L33) 丢流并置 transport-reset。子机不接管父窗口，默认不开显示；恢复按现行宿主政策重新授权（不得从快照里取旧授权能力），由中继重握手、应用创建全新 Wayland 对象并重新绘制。如果没有当前授权，保持无窗口，不使用旧画面代替。
- 自动回窗的可实现路径是支持重连的应用自己重新打开本地 socket；对不会重连的应用，只可在当前允许下由客体监督器重启**用户预先选定且标明可重启**的显示任务，复用上层窗口位置/标签偏好但不复用线 ID、不重放命令流。G7 需对代表应用验证这一条。重新出现窗口不等于透明保持 GTK/Firefox 的 Wayland socket 和进程内 UI 状态；原样进程/显示会话续接需额外机制，不以 P6 v1 的重连验收冒充。若没有可安全重启的启动定义则明确记录需应用重开。

## 7. 检查分界

- G1 运行 `python -B api/wayland-v1/check.py`：验证机器布局、手写固定字节向量、任意分片/合帧、错方向及坏长度/epoch、像素范围与上限。不测试 Linux、P5 UI 或真实 broker。参考 codec 不是安全审查、也不是 Wayland XML 对象实现。
- 后续用同一批线向量分别测试 guest relay / host compositor，实现侧追加：真 `SCM_RIGHTS` 分片、多个应用单 vsock 与其他端口共存、无法消费时回压、断线计数清零无 FD/租约泄漏、撤权期间阻断读/输入、COW 修改不能从旧 section 假读、跨机器/epoch 拒绝。
- G7 分别跑 foot、GTK3、Firefox 软件绘制与 xterm；检查尺度与输入、双向 UTF-8 剪贴板、捕获恢复前后重新建窗、父/子窗口隔离。另测真实只读共享 lease 对提交/释放的像素一致性与 CPU 复制统计，标明使用共享还是复制。尚未执行这些验收。
