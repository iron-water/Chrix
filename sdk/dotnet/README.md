# Chrix .NET SDK

> status: current · 2026-12-21 · G2 SDK 交付（对 api/machine-v1/openrpc.json 冻结版 82b03f29…）

`Chrix.Sdk` 是 Machine API v1 的 .NET 11 零依赖客户端：只连本机 `CurrentUserOnly`、byte 模式的
命名管道（JSON-RPC 2.0，4 字节无符号 LE 长度 + UTF-8 JSON，1..262144 字节/帧，无 batch）。
不引用任何 NuGet 包，不启动 `chrix.exe`，不读写用户文件，不解析旧 CLI 文本。

- 项目：`sdk/dotnet/Chrix.Sdk.csproj`（`net11.0`，类库，`AllowUnsafeBlocks=false`）
- 命名空间：`Chrix.Sdk`
- 公开入口：`public sealed class MachineClient : IAsyncDisposable`
- `sdk/dotnet/MachineTypes.g.cs` 由 `tools/machine-codegen.py`（codegen 组）生成，本 SDK 不写生成物；
  生成物出现后由默认编译通配自动纳入，本 SDK 不依赖它。

## 公开接口（与 `.work/product-v1/board.md` 一致）

```csharp
namespace Chrix.Sdk;

public sealed class MachineClient : IAsyncDisposable
{
    public static Task<MachineClient> ConnectAsync(string? pipeName = null, CancellationToken cancellationToken = default);
    public Task<JsonElement> CallAsync(string method, object? parameters = null, CancellationToken cancellationToken = default);
    public Task<(string StreamId, Stream Stream)> OpenStreamAsync(string direction, CancellationToken cancellationToken = default);
    public IReadOnlySet<string> Capabilities { get; }
    public event Action<string, JsonElement>? Notification;
    public ValueTask DisposeAsync();

    // 额外便捷成员（非必需面）
    public string PipeName { get; }
    public static string ResolvePipeName(string? pipeName = null);
    public bool Supports(string capability);
    public void RequireCapability(string capability);
    public bool SupportsEventKind(string kind);
}
```

异常：`ChrixRpcException`（`Code` / `Message` / `ErrorData`，来自服务端 `error` 对象）、
`ChrixProtocolException`（对端或本地违反线协议）、`ChrixConnectionClosedException : IOException`
（连接关闭/已释放）。调用方取消得到 `OperationCanceledException`；参数不合法得到 `ArgumentException`。

## 管道名解析（CLI/SDK 必须一致）

`MachineClient.ResolvePipeName(string? pipeName = null)`（`ConnectAsync` 使用同一函数），与
`product/Daemon/Client.cs` 的 `DefaultPipeName()` 逐条一致：

1. 显式 `pipeName`（CLI `--pipe`）非空 → 原样使用，不叠加环境变量或后缀；
2. 否则 `CHRIX_PIPE` 非空白 → 原样使用（显式隔离，**不**追加 `CHRIX_HOME` 后缀）；
3. 否则 `chrix-<当前 Windows 用户 SID>`，且当 `CHRIX_HOME` 非空白时追加 `-<16 位小写 hex>`：
   对「绝对规范根路径 → 去掉尾部 `\`/`/` → `ToUpperInvariant()` → UTF-8 字节 → SHA-256 → 前 16 位
   小写十六进制」求值。

显式名与解析后的名字都必须是裸名（1..256 字符，不含 `/`、`\` 或控制字符），否则 `ArgumentException`。
非 Windows 且没有显式名/`CHRIX_PIPE` 时抛 `PlatformNotSupportedException`。
控制管道与数据管道都用 `PipeOptions.CurrentUserOnly` + `TokenImpersonationLevel.Identification` 连接
（只连当前用户拥有的管道，与服务端客户端的做法一致）。

## 握手与能力降级

`ConnectAsync` 连接后立刻发 `initialize {major:1}`，校验 `major==1` 与 `capabilities`（字符串、去重、
1..128 字符）后固定为本连接的 `Capabilities`（不可变集合，不是可变 `HashSet`）。

SDK 内置与 openrpc.json 同步的能力闸门表（`x-chrix-requires`、`x-chrix-capability-conditions`、
`x-chrix-event-kind-capabilities`），`CallAsync` 在发送前本地检查：

- 方法级能力缺失（如 `exec.spawn` 需要 `execAsync`）→ 本地抛 `ChrixRpcException(-32003)`，
  `ErrorData` 为 `{"missing":[...]}`，不占用一次往返；
- 条件能力（`machine.create {arch:"arm64"}` 需 `arch.arm64`、`{live:true}` 需 `liveFork`；
  `machine.configure {live:true}`；`snapshot.checkpoint/fork {kind:"live"}`；
  `image.list/get {arch:"arm64"}`；`docker.containers {mode:"engine"|"isolated"}`）同样本地拒绝；
- 事件族能力：`events.subscribe` / `events.query` 的 `kinds` 中出现 `kernel.*` 需要 `kernelEvents`、
  `meter.sample` / `budget.*` 需要 `resourceBudgets`，否则本地 `-32003`；`SupportsEventKind(kind)`
  可供调用方提前分支（未知 kind 返回 true，由服务端裁决）。

注意：SDK 不做参数 schema 校验，所以本地能力闸门先于服务端参数校验触发（服务端顺序是参数→能力）。
`tests/sdk/dotnet` 在运行时读取 openrpc.json 校验闸门表零漂移。

## 安全 framing

- 写：`id` 为递增安全整数（`long`），每帧 `{"jsonrpc":"2.0","id":N,"method":...,"params":{...}}`；
  `params` 为 `null` 时整项省略；编码后超过 262144 字节的请求在本地抛 `ArgumentException`，不写任何字节。
- 读：后台循环用 exact read 读 4 字节头与恰好长度正文（绝不把一次 pipe read 当一帧）；长度
  0 或 >262144、半帧 EOF、非 UTF-8/非 JSON、非对象（batch/数组/标量）、`jsonrpc` 非 `"2.0"`、
  `result`/`error` 同时或同时缺失、`id` 非整数/未匹配、`error.code` 非 32 位整数、`error.message`
  非非空字符串、`result` 非对象 → `ChrixProtocolException` 并**关闭连接**（全部挂起调用失败，
  后续调用继续抛该终态异常）。
- 应答按 `id` 关联（可与通知交错、可乱序到达），通知按 `method` 分发到 `Notification` 事件
  （独立有序分发循环；订阅者抛异常被吞掉，不影响读循环）。`params` 为对象，缺省时给空对象；
  未知通知方法照样分发（向前兼容）。RPC 错误只影响对应调用，连接保持可用。

## 双工并发与取消

- 单一读循环 + 写锁：任意并发 `CallAsync` 各自拿到唯一 `id`，请求帧不交错，应答乱序也能正确归属。
- `CallAsync(..., cancellationToken)` 取消只放弃本次调用：`id` 移入有界 abandoned 集合，
  该调用抛 `OperationCanceledException`，**连接继续可用**；迟到的应答被丢弃。
- 若取消恰好落在请求帧写入过程中（已可能写出半帧），连接无法再同步 → 关闭连接（
  `ChrixConnectionClosedException`），这是唯一会因取消而关闭连接的路径。
- 契约推荐的并发取消：给 `exec.run` 传新 `executionId`，在等待期间用同一或另一连接发
  `exec.cancel`（同一连接在真服务端是并发的；Python 假端每连接串行，所以假端用例用第二条连接）。
- 断开/被释放后不自动重握手：调用方需重新 `ConnectAsync` 并用 `machine.get` / `machine.list` 对账。

## raw stream

`OpenStreamAsync("upload"|"download")`：

1. 发 `stream.open {direction}`，校验 `streamId`（1..128 字符）与裸 `pipeName`（1..256 字符，无 `/`、`\`、控制字符）；
2. **先连接**返回的数据管道（连接超时 30s，受 `cancellationToken` 约束）再返回 `(streamId, stream)`；
3. 返回的 `Stream` 是原始字节：`upload` 只可写（`Dispose`/`DisposeAsync` 关闭写端 → 服务端见 EOF，
   空输入也要释放）；`download` 只可读（读到 0 字节即服务端 EOF）；反向读写抛 `NotSupportedException`；
   `Flush` 为空操作（避免 `FlushFileBuffers` 等待服务端排空而阻塞）。
4. 把 `streamId` 填进操作的流参数（`stdin` / `stdout` / `stderr` / `streamId`），与 `CallAsync` 并行泵送。
   流是单次使用、绑定当前控制连接的；失败/取消后需重新申请。
5. `stream.open` 之后连接失败会尽力 `stream.close` 释放未连接预留（忽略错误）。

## 示例

```csharp
using System.Text;
using Chrix.Sdk;

await using var client = await MachineClient.ConnectAsync();           // chrix-<SID>（+CHRIX_HOME 后缀）
await client.CallAsync("machine.create", new { name = "demo" });
await client.CallAsync("machine.start", new { name = "demo" });

var (stdoutId, stdout) = await client.OpenStreamAsync("download");
var readTask = Task.Run(async () =>
{
    using var buffer = new MemoryStream();
    await stdout.CopyToAsync(buffer);
    return buffer.ToArray();
});
var result = await client.CallAsync("exec.run", new { name = "demo", argv = new[] { "/bin/echo", "hi" }, stdout = stdoutId });
await stdout.DisposeAsync();
Console.WriteLine($"{Encoding.UTF8.GetString(await readTask).Trim()} exit={result.GetProperty("exit").GetInt32()}");

if (client.Capabilities.Contains("events"))
{
    client.Notification += (method, p) => Console.WriteLine($"{method}: {p}");
    await client.CallAsync("events.subscribe", new { name = "demo" });
}
```

## 校验

契约用例在 [`tests/sdk/dotnet`](../../tests/sdk/dotnet/README.md)：假端默认全绿，`--pipe` 对真 chrixd 跑同一套。
