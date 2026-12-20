# Chrix → FuFuCode 客机命令执行（`ISandboxExecutionService`）

在 Chrix 客体里执行 FuFuCode `run_command` 的 C# 集成源码。只依赖 FuFuCode 现有
`ISandboxExecutionService` / `ICommandProcess`（`C:\Projects\FuFuCode\src\FuFuCode.Fumo\Shell\CommandProcess.cs`）
与 Chrix 宿主 CLI，不改动 FuFuCode，也不链接 Chrix 内部程序集。

对应《Chrix 核心升级提案：统一原生执行核心》W5「命令执行」：

> 实现 `ISandboxExecutionService`，让 `run_command` 在客体里执行。`ICommandProcess` 对应客体进程，
> 标准输出和标准错误分开，取消时杀掉整个进程组。

## 文件

| 文件 | 作用 |
| --- | --- |
| `ChrixGuestExecutionOptions.cs` | 配置：目标环境名、chrix 可执行文件、宿主→客体路径映射、取消超时 |
| `ChrixGuestPathMapper.cs` | `WorkingDirectory` / `FileName` 的宿主路径 → 客体绝对路径映射（未命中即 fail closed） |
| `ChrixLiveCli.cs` | 定位 chrix CLI（支持 `chrix.exe` 或 `chrix.dll` + dotnet 宿主），构造 `live exec` / `live cancel` 进程 |
| `ChrixSandboxExecutionService.cs` | `ISandboxExecutionService` 实现：校验输入、生成 `--id`、启动 `chrix live exec` |
| `ChrixCommandProcess.cs` | `ICommandProcess` 实现：独立 stdout/stderr、退出码、`Kill()` → `chrix live cancel` |
| `tests/` | 独立测试工程（自带假 chrix CLI，无需真实客体） |

命名空间与 FuFuCode 现有 `Shell` 文件一致（`FuFuCode.Core.Backend`），可直接作为
`src/FuFuCode.Fumo/Shell/` 的 drop-in 源码；`tests/FuFuCodeContracts.cs` 只是仓库内独立编译用的接口镜像，
合入 FuFuCode 时不要复制。

## 依赖的 Chrix CLI 契约（`chrix live exec` / `chrix live cancel`）

与 `product/LiveCommand.cs` 的实现对齐；集成只走进程边界：

1. **启动**
   ```
   chrix live exec <ENV> --cwd <GUEST_PATH> --id <EXEC_ID> -- <PROGRAM> [ARGS...]
   ```
   - `<ENV>`：`chrix create NAME` 同规则的环境名（`^[a-z][a-z0-9-]{0,39}$`，非 Windows 保留设备名）。
   - `--cwd`：客体绝对 Linux 路径（`/` 开头，≤4095 UTF-8 字节）；集成按 `PathMappings` 把宿主工作区
     路径翻译成客体路径，或原样透传调用方给出的客体路径。
   - `--id`：调用方生成的不透明执行标识（集成用 32 位小写十六进制 GUID；CLI 允许 1..64 位
     `[A-Za-z0-9._-]` 且首字符为字母/数字）。exec 用它在派发客体进程之前登记，供并发 `live cancel` 找到。
   - `-- PROGRAM [ARGS...]`：`PROGRAM` 是客体绝对路径；`ARGS` 原样作为 argv，不经 shell 重新解释。
   - **stdin**：集成不传 `--stdin`，并在启动 CLI 后立即关闭 stdin 管道（EOF）；客体 stdin 为空。
   - **输出分离**：客体 stdout → CLI 的 stdout；客体 stderr → CLI 的 stderr；CLI 自己的诊断也写 stderr。
     不做多路复用、不混流（集成用两条独立管道读取）。
   - **退出码**：客体程序退出码（被信号杀死按 Chrix 约定 `128+signal`）；CLI 自身失败用 `1` 并在
     stderr 写 `chrix: ...`；用法错误用 `2`；被 `live cancel` 取消时 CLI 写 `chrix live: cancelled` 到 stderr
     并返回 `130`。
   - 当前 `LiveCommand` 单次 exec 上限 120 秒（`GuestProgram` 的 `--timeout` 1..120）；超时由 CLI 报错退出，
     集成不伪造成功。

2. **取消**
   ```
   chrix live cancel <ENV> --id <EXEC_ID>
   ```
   - 把取消送达客体：连接到该次 exec 的当前用户专属取消管道，使 exec 的 `Workspace.Call` 取消；
     broker 丢弃活动项后客体 agent 杀掉该次执行的**整个进程组**。
   - 退出码 `0` 表示取消信号已被 exec 接受；找不到对应 id 或管道拒绝时返回 `2` 并在 stderr 说明。
   - 与 `live exec` 是两个独立进程，可在 exec 客户端仍在运行时调用。

## FuFuCode `ProcessStartInfo` → 客体执行的映射

| `ProcessStartInfo` | 处理 |
| --- | --- |
| `FileName` | 必须是客体绝对路径（`/bin/bash` 等），或位于 `PathMappings` 内的宿主路径（映射为客体路径）。裸名、宿主 shell（`pwsh.exe`/`cmd.exe`）等无法映射的输入 **fail closed**。 |
| `ArgumentList` | 原样作为客体 argv。 |
| `Arguments`（仅当 `ArgumentList` 为空） | 按 Windows CRT / `CommandLineToArgvW` 规则拆成 argv；未闭合引号 fail closed。两者同时设置 fail closed。 |
| `WorkingDirectory` | 客体绝对路径原样使用；宿主路径经 `PathMappings` 映射（最长 `HostRoot` 前缀优先）。为空、相对路径或不在映射内 **fail closed**（不回退到宿主或客体默认目录）。 |
| `Environment` | **不转发**。CLI 进程继承 FuFuCode 宿主进程环境（`CHRIX_HOME`/`PATH` 等），命令环境由客体决定——宿主会话环境不会泄漏进客体。 |
| `UseShellExecute` | 必须为 `false`。 |
| `RedirectStandardOutput` / `RedirectStandardError` | 必须为 `true`（输出必须分开）。 |
| `StandardOutputEncoding` / `StandardErrorEncoding` | 用于解码 CLI 管道（缺省 UTF-8 无 BOM）。 |

`PathMappings` 的典型配置：宿主仓库目录 → 客体里的共享挂载点（Chrix 9P 共享按盘符挂在
`/mnt/<slot>`，例如宿主 `C:\Projects\Foo` 共享后是客体 `/mnt/c`，则映射
`new ChrixGuestPathMapping(@"C:\Projects\Foo", "/mnt/c")`）；`GuestRoot` 若用 Cloud Files / 工作区挂载根
（默认 `/root/workspace`）同理。

接入示例（由上层在启用 chrix provider 时构造，一个环境一个实例）：

```csharp
var service = new ChrixSandboxExecutionService(new ChrixGuestExecutionOptions
{
    Environment = "fumo-v-0123456789",                       // ChrixWorkspaceBinding.Environment
    ChrixExecutable = options.Executable,                    // ChrixWorkspaceOptions.Executable / CHRIX_EXE
    PathMappings = [new ChrixGuestPathMapping(repoRoot, "/mnt/c")], // 宿主仓库 → 客体共享挂载点
});
// 之后把这个 service 交给 FuFuCode 的 ISandboxExecutionService 消费方（如 CommandServices / 扩展接线）。
```

## 环境隔离与 fail closed

- 一个 `ChrixSandboxExecutionService` 实例只绑定一个 `Environment`，不能按调用切换环境。
- 配置非法（环境名、映射、超时）在构造时抛 `ArgumentException`；chrix CLI 找不到时在 `StartAsync` 抛
  `FileNotFoundException`（`IOException`）；任何输入校验失败都不会启动 CLI 进程，更不会回退到宿主本地执行。
- 客体未运行 / 环境名错误：`live exec` 非零退出并把 `chrix: ...` 写到 stderr，由调用方看到失败，
  不伪造成功。
- `Kill()`（取消）必须送达客体：`chrix live cancel` 非零退出或超时会抛 `IOException` / `TimeoutException`
  （「客体进程组终止未确认」），不假装杀成功；取消失败后可以重试。若 exec 客户端已自然退出，`Kill()` 视为已完成。
- `Kill()` 幂等：取消成功后再调用不会重复下发；已退出的进程调用 `Kill()` 不会调用 `live cancel`。
- `Dispose()` 对仍在运行的客体进程尽力投递取消（不抛异常覆盖原始错误），再结束本机 exec 客户端进程。
- `Id` 是 exec 客户端进程的宿主 PID；`ExitCode`/`HasExited`/`WaitForExitAsync` 对应 exec 客户端进程；
  `ExecutionId` 暴露本次 `--id`，`EnvironmentName` 暴露目标环境名。
- `ChrixCommandProcess` 不实现 FuFuCode 内部接口 `IJobProcess`：`WorkspacePowerShellBatch` 这类要求
  Windows Job 的批处理在 chrix 提供者下会直接抛错（fail closed），不会伪装成受控 Job。

## 测试

```powershell
python -B -u integrations/FuFuCode/Shell/tests/run_tests.py
# 或
dotnet build integrations/FuFuCode/Shell/tests/ChrixFuFuCodeShell.Tests.csproj -c Release --nologo
integrations/FuFuCode/Shell/tests/bin/Release/net11.0/ChrixFuFuCodeShell.Tests.exe
```

测试工程把上一层实现源码直接编进来，并让测试程序集自身充当假 `chrix` CLI（`argv[0] == "live"` 时走假 CLI），
覆盖：argv 构造与 `--id`、stdout/stderr 分离、退出码、stdin EOF、`Environment` 不泄漏、取消送达与进程组
语义、取消失败/超时 fail closed 与重试、`WaitForExitAsync` 取消、`Dispose` 取消、路径映射、
非法输入拒绝、缺失 chrix 可执行文件、`Arguments` 拆分规则。
