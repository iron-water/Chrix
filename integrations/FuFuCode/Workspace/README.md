# Chrix → FuFuCode 工作区集成（`provider = "chrix"`）

> 位置：`C:\Projects\Chrix\integrations\FuFuCode\Workspace\`（本目录独占；FuFuCode 源码一行未改，集成由主代理负责）。
> 目标框架 `net11.0`，只引用 FuFuCode 的**公开**契约（`FuFuCode.Fumo` 的 `IWorkspaceForkProvider` /
> `IWorkspaceHistory` / `IWorkspaceView` / `WorkspaceService` / `WorkspacePool` / `WorkspaceRecord` / `GitCandidate`）。
> `WorkspaceFiles` / `WorkspaceGit` / `WorkspaceDependencies` 是 FuFuCode 的 `internal`，这里没有用、也没有复制它们。

## 工程

| 路径 | 内容 |
| --- | --- |
| `Chrix.FuFuCode/Chrix.FuFuCode.csproj` | 类库；`FuFuCodeRoot` 默认 `..\..\..\..\..\FuFuCode`，可用 `-p:FuFuCodeRoot=<路径>` 覆盖 |
| `Chrix.FuFuCode/ChrixWorkspaceForkProvider.cs` | `IWorkspaceForkProvider`，`Name => "chrix"` |
| `Chrix.FuFuCode/ChrixWorkspaceHistory.cs` | `IWorkspaceHistory`（检查点 = `chrix live checkpoint`，回滚 = `chrix live restore`） |
| `Chrix.FuFuCode/ChrixWorkspaceView.cs` | `IWorkspaceView` + 客体里生成 `GitCandidate` 的 `PublishAsync` |
| `Chrix.FuFuCode/ChrixLiveContracts.cs` | `IChrixLive` 活机器控制面接缝与记录类型 |
| `Chrix.FuFuCode/ChrixLiveCli.cs` | 产品实现：`chrix live …` JSON 命令 + 既有 chrix CLI |
| `Chrix.FuFuCode/ChrixBaselines.cs` | 预热基线（建键、create、live start、git bundle + upload、检出、安装、live checkpoint） |
| `Chrix.FuFuCode/ChrixBundle.cs` | 宿主侧 git bundle（临时 ref 打完即删）+ 宿主 git 调用 |
| `Chrix.FuFuCode/ChrixWorkspaceRegistry.cs` | 本机记账：视图绑定 / 基线 / 检查点（写在 FuFuCode 数据根 `<dataRoot>/chrix/`） |
| `Chrix.FuFuCode/ChrixNames.cs`、`ChrixGuestGit.cs` | 环境名/标签/客体路径规则；客体 git 调用 |
| `Chrix.FuFuCode.Tests/` | 22 个测试（内存版 `FakeChrixLive` + 真实宿主 git 仓库打 bundle，不碰真实 chrix、不联网） |

构建与测试（秒级）：

```powershell
dotnet build C:\Projects\Chrix\integrations\FuFuCode\Workspace\Chrix.FuFuCode.Tests\Chrix.FuFuCode.Tests.csproj -c Release
dotnet run --project C:\Projects\Chrix\integrations\FuFuCode\Workspace\Chrix.FuFuCode.Tests -c Release --no-build
```

## 开关：默认关闭，不改原 provider

- 进程开关：`FUFUCODE_CHRIX=1`（`true/on/yes` 亦可）。未设置时 `ChrixWorkspaceForkProvider.CreateAsync`、
  `ChrixWorkspaceHistory` 的检查点/回滚、`ChrixWorkspaceView.PublishAsync` 一律抛 `NotSupportedException`，
  消息里写明怎么开启。**不会**静默回退到 `refs` / `git`。
- 项目选择：`.fumo/workspace.json` 写 `"provider": "chrix"`。`WorkspaceService.ForkAsync` 仍按原逻辑
  `cfg.Provider ?? (Pool.Support.Supported ? "refs" : "git")` 选 provider，所以不写 `provider` 的项目行为完全不变。
- 其它环境变量：`CHRIX_EXE`（chrix 可执行文件，默认 PATH 上的 `chrix`）、`CHRIX_HOME`（透传给 chrix 子进程）、
  `FUFUCODE_CHRIX_GUEST_ROOT`（客体工作区根，默认 `/root/workspace`；产品 JSON 给了 `root` 时以产品为准）。

## 集成方式（FuFuCode 侧，主代理执行）

1. **注册 provider**：把 `new ChrixWorkspaceForkProvider()` 作为 `IWorkspaceForkProvider` 放进传给
   `WorkspaceService` 的 `KernelServices`（`WorkspaceService.Driver(name)` 会从 `services.All<IWorkspaceForkProvider>()`
   里找 `Name == "chrix"`）。
2. **视图**：`WorkspaceService.ForkAsync` 现在返回 FuFuCode 自己的 `WorkspaceView`（`PublishAsync` 走宿主 git）。
   chrix 视图请用 `new ChrixWorkspaceView(service, record)` 包一层，它的 `PublishAsync` 在**客体里**生成补丁；
   `DisposeAsync` 仍委托给 FuFuCode 的 `WorkspaceView`（→ `WorkspaceService.Remove` → 本 provider 的 `RemoveAsync`）。
3. **检查点**：`new ChrixWorkspaceHistory(viewRoot, dataRoot)`（或 `TryCreate`，不可用时给原因）。
   把它当 `IWorkspaceHistory` 传给 `WorkspaceTimeline` 即可；`Caps` 见下。
4. **文件工具**：`view.Root` 是客体工作区在宿主的挂载点（`chrix mount <env> --guest-root <root> --root <viewRoot>`），
   `read_file` / `edit_file` 直接对 `view.Root` 操作即可；挂载性能/语义按提案在 M6 实测。

## 对接的 `chrix live` CLI（操作者确定的契约）

| `IChrixLive` | 产品命令 |
| --- | --- |
| `ExecAsync` | `chrix live exec ENV --id ID --cwd PATH [--stdin] -- PROGRAM ARGS…` |
| `UploadAsync` | `chrix upload ENV HOSTFILE GUESTPATH`（≤1 GiB；基线 git bundle 走这里） |
| `StartAsync` | `chrix live start ENV --detach`（产品侧自动等就绪） |
| `CheckpointAsync` / `CheckpointsAsync` | `chrix live checkpoint ENV LABEL` / `chrix live checkpoints ENV`（复用缓存前确认标签） |
| `RestoreAsync` | `chrix live restore ENV LABEL CHILD`（源无论开着还是关着都支持；产品自动启动 CHILD 并等客体就绪） |
| `ForkAsync` | `chrix live fork ENV CHILD`（本集成的视图与回滚都走 `restore`，不从运行机再产生 checkpoint） |
| `DropAsync` | `chrix live drop CHILD` |
| `StatusAsync` | `chrix live status ENV`（非零退出 → 视为没有活机器，返回 null） |
| `CreateAsync` | `chrix create ENV restricted --arch amd64 [--ram] [--cpus]` + `chrix live start ENV --detach` |
| `MountAsync` / `UnmountAsync` / `StopAsync` | `chrix mount ENV --guest-root … --root … --backend auto` / `chrix unmount ENV` / `chrix stop ENV` |

`live start` 不继承 9P 共享、端口转发与其他宿主授权，所以本集成**不给任何共享**：仓库靠宿主侧
`git bundle` + `chrix upload` 送进客体独立检出；打包过程用临时共享克隆承载 ref，**不给宿主仓库写入任何 ref**。
工作区根尊重用户配置：`FUFUCODE_CHRIX_GUEST_ROOT`（显式设置时）> 产品 JSON 的 `root` > 默认 `/root/workspace`。

JSON 只读操作者列出的字段：`environment`、`root`（客体工作区根，**只有确实提供时才用**，否则退回
`FUFUCODE_CHRIX_GUEST_ROOT`）、`processState`、`checkpoint`、`backend`。CLI 回答未知动作（`unknown live action` /
`usage: chrix live`）时抛 `NotSupportedException` 并带产品原话。

## 语义

### 预热基线（`ChrixBaselines`）

- 建键：`SHA256({ version, repository, commit, dependencies(WorkspaceDependencyKey 哈希), install 命令, share 路径, guestRoot })`
  → 64 位十六进制；环境名 `fumo-base-<建键前 10 位>`。
- 未命中：`chrix create … restricted --arch amd64` → `chrix live start --detach` →
  宿主侧把目标提交打成 `git bundle`（临时共享克隆承载 `refs/heads/fumo-baseline`，**不写宿主 refs**）→
  `chrix upload <env> <bundle> /tmp/fumo-baseline.bundle` → 客体里 `git init` + `git fetch <bundle> <ref>` +
  `checkout --detach <commit>`（回读校验 HEAD，然后删掉客体里的 bundle 临时文件）→
  逐条执行 `.fumo/workspace.json` 声明的 `install` 命令 → `chrix live checkpoint fumo-base-… baseline` →
  **停机**（checkpoint 是不可变标签，命中时直接 `live restore`，不需要源在运行，也不占常驻内存）。
- 命中：`chrix live checkpoints <env>` 确认标签仍在 → 直接复用；标签不在（机器没了/被清）才重建。
- 环境存在性：目标机器已存在且被其他记账引用时**不重建、直接报错**；未被引用才清理残留。
- 取消/并发：只有确凿由本轮创建、且不是取消、且未被引用的环境才会被 `live drop`——不对别人的环境动手。

### 视图（`ChrixWorkspaceForkProvider`）

- `CreateAsync`：基线 → **`chrix live restore <基线> <baseline 标签> fumo-v-<视图 ID>`**
  （从不可变标签直接恢复，产品侧自动启动子机并等就绪；不为每个任务再从运行机产生一遍 checkpoint）→
  `chrix mount` 到 `build.ViewRoot`（`--guest-root` 按用户配置 > JSON `root` > 默认值）→ 写绑定（含
  `Owned` 机器列表与 `processState`）→ 返回 `WorkspaceMaterialization(Path.Combine(viewRoot, ".git"), 基线建键)`。
- `RemoveAsync`：摘挂载 → 停 → `live drop` 绑定机器和本视图创建过的全部机器（`Owned` + 检查点载体）→ 删检查点与绑定（幂等，不抛）。
- 失败清理：`CreateAsync` 中途失败会 unmount/stop/drop 该视图机器并删绑定；**取消时不 drop** 环境（可能属于并发方），
  目标机器被其他记账引用时直接报错而不是覆盖。

### 检查点 / 回滚（`ChrixWorkspaceHistory`）

- `Caps`：恒为 `Checkpoint | Restore`；**`ProcessState` 只在产品 fork/restore 的 JSON 给出 `processState: true` 时才声明**
  （记在绑定里）。不声称 `Fork`（未实现 `ICheckpointForkHistory`）。
- `CheckpointAsync` → `chrix live checkpoint <当前绑定机器> <标签>`，返回标签（`cp-<yyyyMMdd-HHmmss>-<4hex>`）作为检查点 ID；
  机器保持运行，工作区继续可用。记录「标签 → 载体机器」。
- `RestoreAsync(id)` → **直接 `chrix live restore <载体> <标签> <fumo-v-<视图 ID>-r<6hex>>`**
  （源无论开着还是关着都支持，**不再对载体做多余的 `live start`**）→ 摘旧挂载 → 子机器挂回同一视图根 →
  改绑定（`Owned` 追加子机器、`processState` 取子机器的 JSON）→ 旧机器：还是某个检查点的载体就 `chrix stop` 保留，否则 `live drop`。
  切挂载失败时把旧机器挂回去、drop 子机器并原样抛出。
- `DiffAsync` → **明确不支持**（`NotSupportedException`）：检查点是整机状态，不是文件树，不返回空串假装无差异。

### GitCandidate（`ChrixWorkspaceView.PublishAsync`）

在客体里跑与 FuFuCode `WorkspaceGit.Candidate` 逐项一致的 git 命令（`/usr/bin/env git …`，argv 直传，不经 shell）：

```
git -C <guestRoot> add --all -- . :(top,exclude,literal)<每个共享依赖目录>
git -C <guestRoot> diff --cached --binary --full-index --no-renames --src-prefix=a/ --dst-prefix=b/ --no-ext-diff --no-textconv <base> -- <同一 pathspec>
git -C <guestRoot> diff --cached --no-renames --name-only -z <base> -- <同一 pathspec>
```

返回 `GitCandidate(BaseCommit = record.Identity.BaseCommit, Patch = diff 字节, ChangedFiles = name-only 列表)`。
补丁是 blob 级差异，能直接进 FuFuCode 的 `WorkspaceCandidate.CreateAsync`（它会 `git apply --cached` 后回读校验
补丁与候选提交逐字节一致）。失败即抛出，不返回空补丁。

## 已验证 / 未验证

**已验证（本机）**

- 两个工程 `Release` 构建通过（0 警告 0 错误），23 个测试全绿（`FakeChrixLive` 内存实现 + 真实宿主 git 仓库打 bundle）：
  开关默认关闭、命名规则、基线建键、`git bundle` 只含目标提交且**宿主仓库不留下任何 ref**、临时克隆删除、
  基线（create --arch amd64 + live start --detach + bundle upload + 检出 + 安装 + checkpoint + **停机**）、
  停机基线仍命中且不重启/机器没了才重建/取消时不删环境、
  视图 = 从基线 LABEL 直接 `live restore` 且全程无 `live fork`、
  工作区根优先级（用户配置 > 产品 root > 默认）、restore 失败与挂载失败清理、
  回收（含 restore 出来的子机器）、`live checkpoint` 记账且机器保持 live、
  `live restore` 出子机器并重挂重绑、**回滚不对载体做多余 live start**、
  挂载失败回滚旧挂载并 drop 子机器、restore 失败保持绑定与旧挂载、未知检查点与 Diff 如实拒绝、
  `processState` 决定是否声明 `ProcessState`、客体补丁 → `GitCandidate`、记账往返。
- 引用面只用到 FuFuCode 公开 API（编译通过即证明）。

**未验证（需要真实 chrix 与主代理集成后实测）**

- 真实 `chrix live …` / `chrix upload` 的 JSON 细节（字段缺失/类型差异由 `Str/Bool` 容错，但未对真实输出跑过）。
- 客体里 `git` 是否存在（检出脚本会尝试 `apt-get install git` / `apk add git`，需要基线机器有网络）。
- `chrix upload` 的 1 GiB 上限：超大仓库的 bundle 会超限（当前直接让 upload 失败，未做分片）。
- 客体里 `git init` + `git fetch <bundle>` 的性能、`.gitattributes` 行尾转换对补丁的影响。
- 挂载（ProjFS / Cloud Files）作为 `view.Root` 时文件工具与 `WorkspaceService.Publish` 的兼容性（提案要求 M6 实测）。
- 基线创建在 `WorkspaceService.ForkAsync` 的池租约内执行，首次建基线（打包 + 上传 + 检出 + 安装）期间会占住池锁。
- 基线机器做完即停机（省常驻内存），命中路径不会再启动它；视图/检查点载体机器只在挂载与检查点期间运行。
- 交付不再包含 `chrix-fufucode-workspace.candidate.patch`（由宿主应用脚本代替）。
