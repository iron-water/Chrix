# Chrix → FuFuCode 宿主接入（`integrations/FuFuCode/Host/`）

> 位置：`C:\Projects\Chrix\integrations\FuFuCode\Host\`（本目录独占）。
> 目标：把 [`../Shell`](../Shell/README.md)（`ISandboxExecutionService`）与 [`../Workspace`](../Workspace/README.md)
> （`IWorkspaceForkProvider`）以 **opt-in** 方式接到 FuFuCode 现有 Fumo 上；**默认关闭**，不改 FuFuCode 任何默认行为。

## 1. 交付物

| 路径 | 作用 |
| --- | --- |
| `Chrix.FuFuCode.Host/ChrixHostIntegration.cs` | 宿主接线入口：`RegisterWorkspaceProviderAsync`（workspace fork provider 注册）、`CommandProvider`（per-call 命令 provider 解析） |
| `Chrix.FuFuCode.Host/ChrixGuestCommandProvider.cs` | 一个 chrix 视图会话的客体命令 provider：`/bin/sh -c <command>` 走 `ChrixSandboxExecutionService`（`chrix live exec` / `live cancel`） |
| `Chrix.FuFuCode.Host/Chrix.FuFuCode.Host.csproj` | 只在 Chrix 仓库里独立编译/校验用；`apply_fufucode.py` **不复制**它（合入时三组 `.cs` 都编进 `FuFuCode.Fumo`） |
| `templates/*.cs` | 5 段短模板：插入 FuFuCode 三个注册点（见 §3） |
| `apply_fufucode.py` | 把 Shell + Workspace + Host 源码与 5 段模板应用到任意 FuFuCode 工作树；`status` / `apply --dry-run` / `revert` |
| `tests/` | 5 个定向测试（自带假 chrix CLI，不碰真实 chrix、不联网） |

## 2. 两条注册路径与 FuFuCode 实际契约

### 2.1 workspace fork provider（`provider = "chrix"`）

- `WorkspaceService.Driver(name)` 只在 `services.All<IWorkspaceForkProvider>()`（注入的 `KernelServices`）与内置
  `Builtins`（refs / git / devdrive）里按 `Name` 找 provider（`src/FuFuCode.Fumo/Workspace/WorkspaceService.cs:41`）。
- 宿主进程里这份 `KernelServices` 是 `ExtensionRuntime.Services`：
  `HostRuntime.StartAsync` 先建 `extensions`，再 `new HostResourcePool(layout.Root, extensions.Services, …)` →
  `WorkspaceService(dataRoot, services)`（`src/FuFuCode.Daemon/HostRuntime.cs:125-132`、`HostResourcePool.cs:37`）。
- 模板 ⑤ 在 `HostRuntime.StartAsync` 里调用
  `ChrixHostIntegration.RegisterWorkspaceProviderAsync(extensions.Services, layout.Root, cancellationToken)`：
  - `FUFUCODE_CHRIX` 未开启 → 返回 null，**不注册**（默认行为逐字节不变）；
  - 开启 → 以 `ServiceCardinality.Collection` 注册模块 `workspace:chrix`（与内置 `workspace:<name>` 同构），
    不替换任何既有 provider，重复调用幂等；
  - 撤销注册 = dispose 返回的句柄（`extensions.DisposeAsync()` 也会清）。
- 选择权仍在项目 `.fumo/workspace.json` 的 `"provider": "chrix"`（`WorkspaceService.ForkAsync` 原逻辑）；不写 `provider` 的项目照旧走 refs / git。

### 2.2 命令 provider（`run_command` 走客体 shell）

FuFuCode 的 `run_command` 路径（`src/FuFuCode.Fumo/Primitives/RunCommand.cs`）：
`ExecuteRunCommandAsync` 解析 `command` / `cwd`（授权）/ `timeout_seconds` / `shell` → `CommandShells.Resolve` →
`CommandShells.CreateStartInfo`（宿主 shell 的 psi）→ `RunShellProcessAsync`（`WriteIsolation` → `CommandServices` → 本地进程）。
`NativeSessionFactory.CreateBound` 用 `new ProductionToolDispatcher(workspaceRoot) { CommandServices = host.ApplicationServices, … }`
为每个会话构造 dispatcher（`src/FuFuCode.Core/Backend/NativeSessionFactory.cs:209`）。

**为什么不把 chrix 的 `ISandboxExecutionService` 注册进 `CommandServices`：**
`CommandServices` 是应用级共享表，放进去对所有工作区生效，做不到「只有 Chrix 工作区走 chrix shell」；
而且宿主 shell 解析发生在 `WriteIsolation` / `CommandServices` 之前——在 Windows 宿主上模型于 chrix 工作区里写
`shell: "bash"` 会先被宿主 shell 目录（pwsh / powershell / cmd / git-bash）拒绝，根本到不了沙箱服务；
走 `WriteIsolation` 还会给输出加 `[此命令在写入隔离下执行]` 前缀，语义不对。

**做法：给 `ProductionToolDispatcher` 加一个 per-call 钩子**（模板 ①②③）：

```csharp
public Func<PureToolCall, string, string?, ISandboxExecutionService?>? CommandProvider { get; init; }
```

`ExecuteRunCommandAsync` 在 `shell` 参数解析之后、`CommandShells.Resolve` 之前：

```csharp
if (CommandProvider is { } resolveCommandProvider && resolveCommandProvider(call, cmd, requestedShell) is { } providedProvider)
    return await RunProvidedCommandAsync(call, providedProvider, cmd, workingDirectory, timeoutSeconds,
        description, escalate, justification, ct).ConfigureAwait(false);
```

- 钩子返回 **null** → 原逻辑完全不变（`WriteIsolation` / `CommandServices` / 本地进程）。
- 钩子返回非 null → `RunProvidedCommandAsync` 只构造一个「带已授权 `WorkingDirectory` + UTF-8 无 BOM 编码约定」的 psi
  交给 provider 的 `StartAsync`（不再解析宿主 shell、不再走写入隔离、不回退本地执行）。
- 模板 ④ 在 `NativeSessionFactory` 里接上：
  `CommandProvider = ChrixHostIntegration.CommandProvider(settings.DataRoot, workspaces, workspaceRoot)`。

`ChrixHostIntegration.CommandProvider` 的判定：
- `FUFUCODE_CHRIX` 未开启 → null；
- 会话工作区（视图根或其子目录，沿祖先查找 `WorkspaceService.Lookup`）**不是** `Provider == "chrix"` 的托管视图 → null
  （普通目录、refs / git / devdrive 视图都走原路径）；
- 是 chrix 视图 → `ChrixGuestCommandProvider.ForView(dataRoot, record).ForCall`，**绝不返回 null**（不会悄悄回退宿主执行）。

## 3. 模板（`templates/`）

| # | 模板 | 目标文件 | 锚点（唯一命中） | 位置 |
| --- | --- | --- | --- | --- |
| ① | `run-command.provider-property.cs` | `src/FuFuCode.Fumo/Primitives/RunCommand.cs` | `CommandServices` / `WriteIsolation` 两个属性行 | 之后 |
| ② | `run-command.provider-hook.cs` | 同上 | `TryGetOptionalString(doc.RootElement, "shell", …)` 两行 | 之后 |
| ③ | `run-command.provider-runner.cs` | 同上 | `private async Task<PureToolResult> RunProcessAsync(` | 之前 |
| ④ | `native-session-factory.command-provider.cs` | `src/FuFuCode.Core/Backend/NativeSessionFactory.cs` | `var builtin = new ProductionToolDispatcher(workspaceRoot) { … CommandServices = host.ApplicationServices,` | 之后 |
| ⑤ | `host-runtime.register-provider.cs` | `src/FuFuCode.Daemon/HostRuntime.cs` | `resources = new HostResourcePool(layout.Root, extensions.Services, …);` | 之前 |

每段模板包在 `// [chrix-host:begin <id>]` … `// [chrix-host:end <id>]` 标记里，`revert` 精确移除；
锚点必须**恰好出现 1 次**，否则脚本报漂移并停下（不猜）。保留目标文件的 BOM 与行尾（当前三文件均为 CRLF、无 BOM）。

## 4. 应用 / 回退

```powershell
# 只读检查（不写任何文件）：锚点是否唯一命中、当前是 applied 还是 clean
python -B -u integrations/FuFuCode/Host/apply_fufucode.py status --fufucode <FuFuCode 工作树>
python -B -u integrations/FuFuCode/Host/apply_fufucode.py apply --dry-run --fufucode <FuFuCode 工作树>

# 应用：复制 18 个 .cs 到 src/FuFuCode.Fumo/Chrix/{Shell,Workspace,Host}/ + 插入 5 段模板
python -B -u integrations/FuFuCode/Host/apply_fufucode.py apply --fufucode <FuFuCode 工作树>
# 回退：移除 5 段标记块 + 删除复制的文件（回到 git 干净状态）
python -B -u integrations/FuFuCode/Host/apply_fufucode.py revert --fufucode <FuFuCode 工作树>
```

应用后由主代理统一构建：`dotnet build <FuFuCode>/src/FuFuCode.Daemon/FuFuCode.Daemon.csproj -c Release`
（Daemon → Core → Fumo 依赖链，已包含全部三组集成源码与模板改动）。

运行时开关（**默认关闭**）：

| 变量 | 作用 |
| --- | --- |
| `FUFUCODE_CHRIX=1` | 总开关（`1/true/on/yes`）。未设置时：不注册 provider、`CommandProvider` 恒为 null |
| `CHRIX_EXE` | chrix 可执行文件（缺省 PATH 上的 `chrix`；也接受 `chrix.dll`） |
| `CHRIX_HOME` | 透传给 chrix 子进程（Workspace/Shell 集成自己解析） |
| `FUFUCODE_CHRIX_GUEST_ROOT` | 建基线/视图时的客体工作区根缺省（默认 `/root/workspace`；产品 JSON 给了 `root` 时以产品为准） |
| `FUFUCODE_CHRIX_GUEST_SHELL` | **Host 新增**：客体默认 shell（客体绝对路径，缺省 `/bin/sh`）；非法值 fail closed |

## 5. 语义

### 只有 Chrix 工作区走 chrix shell

- 判定 = 「`FUFUCODE_CHRIX=1`」且「会话工作区是 `WorkspaceRecord.Provider == "chrix"` 的托管视图（视图根或其子目录）」。
- 其余会话（普通项目目录、refs / git / devdrive 视图）`CommandProvider` 返回 null → FuFuCode 原路径（宿主 shell、
  写入隔离、`CommandServices`、本地进程）完全不变。
- 项目 `.fumo/workspace.json` 写了 `"provider": "chrix"` 但会话不在 chrix 视图里（例如直接开项目目录）→ 仍是宿主执行。

### 命令 → 客体 shell

| `run_command.shell` | 客体程序 | 说明 |
| --- | --- | --- |
| 省略 | `FUFUCODE_CHRIX_GUEST_SHELL` 或 `/bin/sh` | 不沿用宿主 `fumo.Shell` 设置（那是宿主解释器） |
| `sh` | `/bin/sh` | |
| `bash` | `/bin/bash` | 客体里没有 bash 时由 `chrix live exec` 报 127，不伪造成功 |
| `pwsh` / `powershell` / `cmd` / `git-bash` | `NotSupportedException` | 宿主 shell 不在客体里执行，不静默替换；错误文本提示改用 sh / bash 或省略 |

命令文本按**客体 POSIX shell** 解释（`/bin/sh -c <command>` / `/bin/bash -c <command>`）；argv 逐项传给
`chrix live exec ENV --cwd <guest> --id <guid> -- <shell> -c <command>`，不拼 shell 字符串。

### 挂载访问路径映射

- 唯一映射：宿主视图挂载根（`WorkspaceRecord.Identity.ViewRoot`）→ 客体工作区根（`ChrixWorkspaceBinding.GuestRoot`，
  即 `chrix mount ENV --guest-root <GuestRoot> --root <ViewRoot>` 的对应关系）。
- 视图内子目录按前缀映射：`<ViewRoot>\src\sub` → `<GuestRoot>/src/sub`。
- 映射之外的宿主 cwd（例如被 `CommandDirectoryGrants` 授权过的外部目录）→ `ChrixGuestPathMapper` 抛
  `InvalidOperationException` → `run_command` 返回「进程启动失败：…」，**不回退宿主执行**。
- 绑定缺失 / 绑定与视图不一致 / 环境名或映射非法 → 会话照常打开，但该会话每次 `run_command` 都 fail closed 并带原因。

### 命令取消

- FuFuCode `RunProcessAsync` 超时/取消：`process.Kill()` → `ChrixCommandProcess.Kill()` → `chrix live cancel ENV --id ID`
  （独立进程送达客体，由客体杀掉整个进程组）；取消确认失败/超时 → 抛 `IOException` / `TimeoutException`，被 FuFuCode
  包成 `MANAGED_PROCESS_TERMINATION_UNKNOWN`（不假装杀成功）。
- `Kill()` 幂等；exec 客户端已自然退出时不调用 `live cancel`；`Dispose()` 对仍在运行的客体进程尽力投递取消。
- 退出码 = `chrix live exec` 客户端进程退出码（= 客体程序退出码；信号 128+N；被取消 130）；stdout / stderr 走两条独立管道。

## 6. 已知限制 / 未验证项

- **120 秒单次上限**：`chrix live exec` 的 `--timeout` 缺省 120 s（`GuestProgram` 上限 1..120），而 FuFuCode
  `run_command` 默认超时 300 s。超过 120 s 的客体命令会被 CLI 终止并报错（不伪造成功）；Shell 集成不传 `--timeout`。
- **客体 argv 限制**：`GuestProgram.Pack` 限制单参数 ≤ 4095 UTF-8 字节、argv 元数据 ≤ 12288 字节、≤ 64 参数；
  超长命令由 CLI 报错退出（可见失败）。
- **命令语义切换**：chrix 工作区里的 `run_command` 是客体 POSIX shell，不是宿主 pwsh/cmd；模型需要写 POSIX 命令。
- **未接线（留给后续）**：`ChrixWorkspaceView.PublishAsync`（客体里生成 `GitCandidate`）与 `ChrixWorkspaceHistory`
  （检查点/回滚）没有宿主模板钩子——FuFuCode `WorkspaceService.ForkAsync` 返回具体 `WorkspaceView` 类型，
  `PublishAsync` 也不在 `IWorkspaceView` 接口上，接它们需要更大的 FuFuCode 改动，不属于本轮「注册 workspace fork 与命令 provider」。
- **未验证**：真实 chrix 客体上的端到端 `run_command`（需要真实 chrix 环境与已创建的 chrix 视图）；
  `FUFUCODE_CHRIX_GUEST_SHELL` 指向的客体 shell 是否存在（由客体决定）。
- `apply_fufucode.py` 只按锚点插入；FuFuCode 上游漂移导致锚点缺失/重复时脚本停下并报出锚点，不会猜位置。

## 7. 本机已做的定向校验

- `Chrix.FuFuCode.Host.csproj` Release 构建：**0 警告 0 错误**（对照 `C:\Projects\FuFuCode` 公开契约）。
- `tests/` 5 个测试全绿（假 chrix CLI）：开关默认关闭 + 幂等 + 与既有 Collection provider 共存；`CommandProvider`
  只对 chrix 视图生效（普通目录 / refs 视图 / 未开启均为 null）；`live exec` argv / 环境 / `--cwd` 映射（根与子目录）/
  stdout-stderr 分离；`shell` 选择与宿主 shell / 未映射 cwd / 缺绑定 / 非法 `GUEST_SHELL` 的 fail closed；
  `Kill()` → `live cancel`（`--id` 与 exec 一致，退出码 137）。
- `apply_fufucode.py`：对 `C:\Projects\FuFuCode` 只读 `status` / `apply --dry-run` 5 个锚点唯一命中；在临时副本上
  apply → 重复 apply（幂等）→ revert，`RunCommand.cs` 逐字节回到原样（CRLF 保留）。
- 在 `git clone --shared` 的临时 FuFuCode 工作树 apply 后：`FuFuCode.Core` 与 `FuFuCode.Daemon` Release 构建
  **0 警告 0 错误**；revert 后 `git status --porcelain` 为空。

```powershell
# Host 测试（秒级）
python -B -u integrations/FuFuCode/Host/tests/run_tests.py
```

## 8. 与 `../Workspace/chrix-fufucode-workspace.candidate.patch` 的关系

`apply_fufucode.py` 直接复制当前 `../Shell/*.cs` 与 `../Workspace/Chrix.FuFuCode/*.cs` 的**最新**源码，
不依赖 candidate.patch；candidate.patch 只覆盖 `integrations/FuFuCode/Workspace/**`（16 个新文件，不含 Shell / Host），
由 Workspace 侧维护，本轮未改动它。
