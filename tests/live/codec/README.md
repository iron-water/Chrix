# 热快照编码回归（HotSnapshot codec）

`native/g3/managed/HotState.cs` 的 `HotSnapshot.Serialize/TryParse` 单独回归：把它作为源码链接进本测试程序集，
不需要 NuGet 包、不需要 worker / broker / 原生 shim / 客体，也不启动任何真实机器。整个套件只对内存里的
字节记录做往返与拒绝判定，跑完不到 1 秒。

```powershell
dotnet run --project tests/live/codec/HotSnapshotCodec.Tests.csproj -c Release --artifacts-path .work/live-codec
```

## 覆盖范围

| 组 | 用例前缀 | 内容 |
|---|---|---|
| 布局自检 | `layout.*` | 用真实序列化字节核对每个字段偏移，避免拓扑用例改错字节 |
| 往返 | `roundtrip.*` | 1 / 2 / 8 vCPU；48–8192 MiB；x86-64（62）与 ARM64（183）；fork 标志与 `ForkTag`；u64 计数器 / 8 项 metrics 上半字；`status` 掩码边界 |
| 8192 MiB 高地址 | `roundtrip.8192mib.*`、`rings.high-address` | `RamEnd = 8 GiB`、`HeapOrigin`（宿主 VA）、`DmaEpoch`、队列表地址全部 > 4 GiB 且逐字段原样返回；`RamFirst + RamBytes == RamEnd == ramMib<<20` |
| 设备环往返 | `rings.*` | 未配置队列（`Ready=0` 全零）、已配置几何（`Desc%16`、`Avail%2`、`Done%4`、`N` 为 ≤128 的 2 的幂）、8 环上限、驱动未完成 setup（`status=3`）|
| 非法长度 | `length.*` | 空 / 227 字节（`short`）、228 字节（越过短包门后报 `magic`）、超上限、`size` 字段偏大偏小归零（`length`）、砍尾 / 追加（`length`）|
| 摘要 | `digest.*` | 尾部 32 字节必须等于载荷的 SHA-256（测试侧独立计算）、改载荷 / 改尾部 / 清零尾部 → `checksum`、逐字节翻转全扫（[0,48) 头字段、[56,64) 保留字、其余全部 `checksum`）、重签后放行非结构字段作为对照 |
| 重复槽 | `slot.*`、`vcpu.*`、`ring.*` | 设备槽重复 / 越界、vCPU id 重复、就绪环 index 重复：`Serialize` 抛 `InvalidDataException`，重签后的字节仍被 `TryParse` 拒绝 |
| 重签后的错误拓扑 | `topology.*` | 每个用例两次判定：**摘要未修复**时由 `checksum` 拦下，**重签后**必须由对应的拓扑规则拦下（头字段、RAM 元数据、vCPU、设备、环、截断 / 拖尾共 60 例）|
| 序列化守卫 | `serialize.*` | `Serialize` 不得写出 `TryParse` 会拒绝的记录：形状、vCPU、设备槽 / id、环几何、RAM 形状 / 范围 / 零页 |
| 性质 | `property.*` | 尺寸上限（最大形状 28324 字节 < 192 KiB）、600 例定种子随机敌意输入（截断 / 翻转 / 重签 / 拖尾）：`TryParse` 只回错误码不抛异常，未修复的改动一律被拒，被接受的记录必须逐字节规范化 |

## 有意不做

- 不跑真实 worker / broker / 原生 shim：捕获与恢复路径（`Capture`、`RestoreDevices`、`ImportHotQueueState`）
  不在本套件内；这里只测记录本身的编解码与形状校验。
- 不验证设备环表在客体 RAM 里的内容（`VQueue.Tables()` 重叠、`Done+2` / `Avail+2` 索引一致性）——
  那是恢复路径在 DMA 窗口上做的检查，需要真实共享内存。
- 不锁定 `Cols` / `Rows` 超过 0xFFFF 的行为、也不锁定 `machine=183` 配 8192 MiB 的行为：两者都是当前实现
  的宽松处，记录在交付说明里而不是写成期望值。

## 已知的实现边界（测试里以注释标明）

- `TryParse` 的 `vcpu-missing` 与 `Serialize` 的同一掩码判断不可达：循环恰好读 `cpus` 条记录，且越界 / 重复 id
  都先报 `vcpu-shape`，读完时掩码必然完整。
- `Serialize` 的 `hot snapshot too large` 在当前常量下不可达（最大 28324 字节），由 `property.size-ceiling` 断言。
- `CheckRing` 在 `Ready != 1` 时提前返回，因此未配置队列可以带重复 `Index`（`rings.index-duplicate-virgin`）。
- 编解码不检查 `Next == Used`：已认领未完成的 DMA 由恢复路径报 `pending DMA`（`rings.claimed-dma-passes-codec`）。
- `error="short"` 同时用于过短与超过上限的输入（`length.oversize`）。
- vCPU 记录的先后顺序不参与校验，覆盖性按 id 掩码判定（`roundtrip.vcpu-file-order`）。
