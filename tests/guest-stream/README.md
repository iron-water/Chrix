# GuestStream 定向回归（Flash）

针对 `product/GuestStream.cs` 的 `ReadRange` / `ReadFile`，把该真实产品源文件直接编译进测试工程，
并用最小 `Control.Request` 夹具（`Fixture.cs`）把请求路由到进程内的假客体代理（`GuestAgent.cs`），
后者按 `native/g3/guest/file-stream.h` 的状态机实现。

## 运行

```
dotnet run --project tests/guest-stream/GuestStream.Tests.csproj -c Release
dotnet run --project tests/guest-stream/GuestStream.Tests.csproj -c Release -- --filter readfile_
```

退出码 0 表示全过；`FAIL` 行给出一手日志/断言差异。仅本目录新建文件，不改产品与其它测试。

## 夹具口径（对应 file-stream.h）

- 槽位 `XFER_SLOTS=4`，块 `XFER_BLOCK=49152`，上限 `XFER_MAX=1 GiB`，空闲 60s 过期（每个请求开头 `xfer_expire`）。
- `file-read`(9)：路径须 `/` 开头、payload 长度 0；报 `id(16B)+size(8B LE)`。
- `file-data`(11)：token 须 32 位小写 hex；payload 恰 8B（偏移须等于 transfer 偏移），读时长度须恰为 8B；
  返回 `min(block, size-offset)` 字节；任何 EINVAL/EIO 都关闭该 transfer（`quit → xfer_close`）。
- `file-seal`(12)：payload 长度 0 且 `offset == size`；读路径比较打开时的 inode `size` 与 `ctime`，
  变化 → `ESTALE(116)`；成功或失败都关闭 transfer。
- `file-abort`(13)：payload 长度 0 才关闭；非 0 返回 EINVAL 且不关闭。
- 打开中的 transfer 持有打开时的 inode（fd 语义）：路径被 unlink/替换不影响已打开句柄。
- 仅测试用故障旋钮：`ChunkDelta`（回错长仍 exit 0）、`ForcedSize`（虚报 total）、`AfterData`（在读中追加/覆写/touch/撤销/拨时钟）。

未纳入：写路径（`file-write` 返回 ENOSYS，夹具只做读）、真实命名管道/broker、`GuestProgram.Run`（读路径不调用）。

## 覆盖

- 状态机自检：块序/偏移/长度、封口/中止、非法 token、4 槽 EBUSY、过期、ESTALE 关闭。
- `ReadRange`：非零偏移、跨块、跨多块到 EOF、超 EOF（空结果 + abort）、部分尾块（seal）、空文件、零长度、`long.MaxValue`、参数校验、缺文件。
- `ReadFile`：多块/整块倍数、空文件、`maxBytes` 边界、虚报超大/负 total、读中暴涨（ESTALE）、读中等长改写/仅 ctime 变化（ESTALE）、
  路径替换不影响打开 inode、错长回复（短/长/后续块）、撤销/过期/封口前撤销、缺文件。
- 重复读回收槽位：12 次混合成功/中止/错长读后槽位全空且无 EBUSY。
