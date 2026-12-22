# Chrix P6：声音中继 vsock v1（audio-v1）

> status: current · 2026-12-21 · P6 独立声音桥契约；尚未并入 G7 验收。

[wire.json](wire.json) 是线形、常量与限额的机读真源；[vectors.json](vectors.json) 与 `python -B api/audio-v1/check.py` 是不启动客体、不需要 PulseAudio 或 WASAPI 的互操作夹具。本文规定队列、租约与权限语义。宿主侧实现见 `src/Chrix.Audio/`，客体侧中继见 `guest/chrix-audio.c`，接入点见 `wiring/WIRING.md`。

## 1. 边界与基线

```text
Linux 应用 → PulseAudio / PipeWire(pulse) → 客体中继 ── AF_VSOCK (2,4046) ── worker 设备
                                                                                 │ CHRX 私有资源 op 28
                          Windows WASAPI（用户态）← 音频宿主 ← 本机 broker 租约
```

- CID 2 的 **virtio-vsock 4046** 固定用于声音。4040 控制、4041 宿主命令、4042 kwshm、4043 compute、4044 Wayland、4045 Docker 均不改动；4046 不是 IP 或 Windows 监听端口，不占端口转发，不新增主机服务。
- worker 侧新分配 **CHRX op 28** 与 **availability 字节 25**（现有 op 18–24 live、25 Wayland、26 Docker、27 遥测均不动）。op 28 的 `off=stream`（设备分配的非复用流号）、`size=command`：`Open=1 / Frame=2 / Close=3 / IsOpen=4 / ReadReply=5`；回包首字节 `action`：`Keep=0 / Reset=1 / ReplyThenReset=2`，另有 `Deferred=3`（仅 ReadReply）。设备只在 availability[25]=1 时注册 4046。
- 本协议是客体内部二进制 ABI，不是 Machine API。和 Wayland 一样，它不授予任何机器、用户或进程权限：宿主授权范围是**整台客体**，客体 root 与任意 UID 都能连接 4046，故不要把它暴露给不受信任的多用户客体。
- 音频是**独立协议**：不复用 CWLD 的 kind、FD 边带或 epoch 空间；一条音流独占一条 4046 连接。必需特性为空（`requiredFeatures=[]`），双方按 `features` 逐位协商，未协商的位不生效、不回显。

## 2. 编码、握手与调度

### 长度与字段

- 流上每帧只有一个 `u32 LE` 长度前缀（不含自身，含 24 字节头与正文；24…262140）。一帧可跨任意数量的 virtio 包或读写；先检查长度，再有界地读正文；EOF 在半帧即断线。不得按对端长度分配任意大小的缓冲。
- 24 字节头：`AUD1`（4）、`major:u16=1`、`kind:u16`、`seq:u32`、`reserved:u32=0`、`epoch:u64`。全部小端，无隐式对齐；任何保留字段或尾随字节都按坏帧处理。
- 请求 `kind`：`hello=1`、`play=2`、`poll=3`、`bye=4`；回复 `kind=32768`。事件 `kind`：`captureData=1`、`stopped=2`。
- 回复体固定 8 字节：`status:u16`、`eventCount:u16`、`value:u32`，随后是 `eventCount` 个事件；每个事件 8 字节头 `kind:u16`、`reserved:u16=0`、`bytes:u32` 加正文。单个事件不得拆到两次回复。
- `value` 的含义随请求：成功 `hello` = 协商后的 features；`play` 与 `poll` = 宿主当前剩余可接纳帧数（free frames）；其余为 0。除 `limit` 外，失败的回复 `eventCount` 与 `value` 都为 0。`poll` 也带 free frames，这样窗口降到 0 的中继不靠 `play` 也能知道窗口何时恢复。

### 请求与字段

| 请求 | 正文 |
| --- | --- |
| `hello` | `rate:u32`（8000…96000）、`channels:u16`（1…2）、`format:u16`（1 = 交错 s16le）、`features:u32`（1…3）、`chunkFrames:u32`（256…8192，仅建议值）共 16 字节 |
| `play` | 纯 PCM：`frames × channels × 2` 字节，1…65536 字节，2 字节对齐；未协商 `playback` 时为错 |
| `poll` | 空，立即返回当前事件（宿主采集数据与停止通知），不等待音频 |
| `bye` | 空：礼貌关闭，宿主回 `ok` 后按 `ReplyThenReset` 结束流 |

成功 `hello` 回复体 28 字节：固定 8 字节后追加 `rate:u32`、`channels:u16`、`format:u16`、`chunkFrames:u32`、`renderFrames:u32`、`captureFrames:u32`（宿主实际接受的参数与环形缓冲容量；`channels`/`rate` 回显请求值，宿主在内部转换到设备混音格式）。失败 `hello` 回复体只有 8 字节，`epoch=0`，`status` 为下列之一：

| status | 值 | 含义 |
| --- | --- | --- |
| `ok` | 0 | 成功 |
| `versionMismatch` | 1 | 非 1 的 major；回此状态后关流 |
| `denied` | 2 | 本运行代未授权（无租约、租约暂停或已撤销） |
| `busy` | 3 | 同一租约已有活动音流 |
| `limit` | 4 | 超出队列/窗口；`play` 的 `limit` 携带当前 free frames，本块不排队 |
| `unsupported` | 5 | 格式/特性无法满足（设备存在但方向不可用） |
| `badState` | 6 | 请求顺序或状态不对（如重复 hello） |
| `badBuffer` | 7 | 帧内语义损坏（保留位非零、事件体不合法等） |
| `revoked` | 8 | 宿主撤销了租约 |
| `closed` | 9 | 流已关闭 |
| `unavailable` | 10 | **宿主没有任何可用音频端点**（明确不可用，见 §5） |
| `stopped` | 11 | 宿主流被设备中断（设备丢失/停止） |

### 顺序、epoch 与错误

- 连接第一帧必须是 `hello(major=1, seq=1, epoch=0)`。结构合法但 `major != 1` 的 `hello` 回 `versionMismatch`（epoch=0）后关流。
- 成功 `hello` 分配非零 `epoch`（在同一 worker 私有会话内按 `leaseGeneration<<32 | 序号` 递增，不重用）。此后每个请求与回复都带该 epoch，`seq` 严格加一（包括错误回复），不重传、不回绕；用完 `u32` 序号先断线再握手。
- 未通过 `hello` 的连接只允许 `hello`；未协商的 `play`/采集事件是语义错误。重复 `hello` 回 `badState` 后关流。
- 无法解码的包（坏 magic/长度/保留位、未知 kind、错误 epoch/seq、尾随字节）不执行、不回包，**reset 此流**。
- 崩溃和坏 host 响应由中继视作断线：不把坏 PCM 写进应用侧音频；重连退避 100ms 起、倍增至 5s、成功清零，且不凭旧 epoch 重投数据。
- 计时取本端单调时钟。`helloTimeoutMs=5000`：`Open` 之后迟迟没有成功 `hello` 的流被宿主关掉（设备 tick 上的 `IsOpen` 复查）。宿主侧 `poll` 无事件时不等待任何设备 I/O；`poll` 携带的事件受 `eventsPerReply=4` 与整帧 `maxBytes` 限制。

## 3. 流控与音频数据

- **播放（guest→host，feature `playback=1`）**：`play` 块进入宿主渲染环（容量 `renderFrames`，≤ `renderFramesMax=96000` 帧）。`free frames` 就是环里还能再接纳的帧数，由每个成功 `play` 的 `value` 与每个 `limit` 的 `value` 告知。中继只在 `queued < free` 时发块，块不大于 `chunkFrames`；超过 free 的 `play` 整块不排队并回 `limit(value=free)`，中继丢弃该块后按新的窗口继续（实时音频允许丢块，不允许无限堆积）。
- **采集（host→guest，feature `capture=2`）**：宿主把设备采集 PCM 推入有界队列（`captureQueueFramesMax=48000` 帧，满了丢最旧），`poll` 的回复里以 `captureData` 事件交给中继；每个事件 ≤ `captureBytesMax=32768` 字节、2 字节对齐，实际长度是 `channels×2` 的整数倍。没有采集数据时 `poll` 回空成功。
- PCM 一律**交错 s16le**（`format=1`）。宿主负责到 WASAPI 混音格式的转换（共享模式 `AUTOCONVERTPCM`，或自实现的 s16↔float32 / 速率转换）。默认协商 48000 Hz、2 声道；1 声道按单声道转换。
- `chunkFrames` 由宿主在回复里给出（以 50ms 为目标，钳在 `chunkFramesMin…chunkFramesMax`）；中继的 `hello` 值是建议，不生效的请求不会回显。
- 宿主若无法开启某方向（如无采集端点），该特性位不协商：请求位与设备能力、租约授权三者取交集；交集为空时 `hello` 回 `unsupported`；设备整体不存在时回 `unavailable`。

## 4. 租约与撤销

- 租约属于**当前用户持有的机器实例与运行代**：broker 为每次运行创建 `AudioRuntime`（与 `WaylandRuntime` 同构），只允许可信本机呈现端（音频宿主）通过本机命名管道 `chrix-audio-<instanceId>-<runId>-<lease>`（`CurrentUserOnly`，每条租约一个）挂接。`attach` 返回 `{instanceId, runId, resourceSession, lease, leaseGeneration}`。
- `AudioEndpoint`（宿主进程内）用 `resourceSession + leaseGeneration` 构造并与 `AudioLease` 绑定：同一 worker 资源会话、同一运行代。`Open` 只接受该 `resourceSession` 且严格递增的 stream；`epoch` 与 stream 是设备/宿主发的，不是授权凭据。
- 撤销（`revoked`）优先于数据和事件：租约结束/撤销/隐藏时不再接受新工作，立即清队列，已开的流在下一次交换（`poll`/`play`）得到 `revoked`（或 `ReplyThenReset` 携带 `stopped(revoked)` 事件），随后设备关流 reset；不依赖客体轮询才能生效。宿主侧 WASAPI 循环在租约失效时立刻停止并释放设备。
- 链路 EOF、任意半关闭、reset、机器停止/重启、设备丢失都终止**此条音流**并清空本端队列与缓冲；控制端口与其他客户 VM 不受影响。同一 worker 的新流必须用新 epoch；跨 worker 只比较绑定的实例/运行代/流身份。
- 只保留上层配置（是否启用），不序列化活连接、租约、队列或设备句柄。checkpoint/恢复/子 fork 的 worker 会虚机重置 vsock（与 Wayland 一样丢流并 transport-reset）；子机默认不开声音，按现行宿主政策重新挂接新的租约与 epoch。
- 中继本地状态（PulseAudio/PipeWire 连接、PCM 缓冲）随链路断开全部丢弃，不跨 epoch 复用。

## 5. 无音频设备与不可用

- 宿主音频宿主在 `attach` 前探测 WASAPI（默认渲染/采集端点）。**一个端点都打不开**时：租约能力为 0，`hello` 必须回 `status=unavailable(10)` 并关流；中继必须打印明确的 unavailable 并退出该会话（不重试成死循环、不假装成功）。
- 只有播放端点、没有采集端点时：`playback` 可协商，`capture` 不协商；只请求 `capture` 的 `hello` 回 `unsupported`。
- 租约未挂接（没有音频宿主）时：`Open` 直接拒绝（设备 reset 流），没有 `hello` 可发；这等价于 `denied` 的不可用路径。
- 宿主设备运行中丢失：已开的流得到一个 `stopped(status=stopped)` 事件或 `revoked`，随后关流；租约失效，重连得到新的探测结果。

## 6. 检查分界

- `python -B api/audio-v1/check.py`：只验证线形（24 帧）、坏帧拒绝（26 例）、编码往返与两条会话脚本（seq/epoch、特性交集、render 窗口、limit、采集事件、revoked 停止）。
- 实现侧追加（见 `evidence/`）：C# 端点/运行时对同一批线向量的解码、租约 attach/detach/revoke 状态机、命名管道转发与 `Deferred`、真实 WASAPI 探测与 200ms 渲染/采集、无设备时的 `unavailable`；Linux 中继用 socketpair 假宿主验证 hello/play/poll/stopped/退避重连，并用真实 PulseAudio（null sink + monitor）验证 dlopen 绑定与 `parec`/`pacat` 回退。
- 尚未验证（明确留待主控集成后）：真实客体 4046 与 worker 的 CHRX op 28 端到端、跨架构 arm64 中继、PipeWire 原生（pw-cat）路径、Windows 默认设备切换时的设备丢失恢复、真实主机扬声器/麦克风的听感验收。
