# P7 · EXE1 任务计量与预算

status: current · 2026-12-22

amd64 的 `exec.run`、`exec.spawn` 和 `pty.open` 可用 `taskId` 请求一个真实 cgroup v2 执行作用域。该作用域提供 `cpuTimeNs`，叶组有 memcg 时也提供 `memoryBytes`。可配置 `pause` 或 `terminate`。`budget.resume` 复核组状态与当前限额。整机继续使用 worker 的 vCPU CPU 计量与暂停。

## 任务准入与对象身份

| 字段 | 来源与寿命 |
| --- | --- |
| `instanceId`, `runId` | Catalog 确认实例与已连接的 broker 进程。一次 worker activation 内固定，单独重启 chrixd 时沿用。 |
| `executionId`, `taskId` | EXE1 的执行身份与调用者逻辑标签。同一运行里一个 `taskId` 只允许一个活动 admission。 |
| `accountingId` | broker 分配的 32 个小写十六进制字符的 ID。同名任务再次准入时分配新值。 |
| EXE1 handle 与 agent ID | op22 创建 socketpair 后返回 opaque handle。Control 将 handle 绑定到同一 tagged agent session。 |
| `cgroupId` | agent 在自己持有的叶组目录 FD 上读取 `FILEID_KERNFS` 的完整 8 字节 ID。仅使用于 EXA1 校验。 |

`TaskAccounting.Open` 在 broker 预留身份，guest agent 以 root 创建 `/sys/fs/cgroup/chrix-exe1/<accountingId>`，持有 parent/dir FD，校验 cgroup2、domain、`cgroup.freeze`、`cgroup.kill` 和初值。收到 Prepare 确认后，`TaskAccounting.Step` 在发送 launch 之前检查实际指标、当前预算和机级 admission。relay 用 `clone3(CLONE_INTO_CGROUP)` 在该叶组内创建子进程，独立会话子代继承归属。relay 留在目标组外。任务 workload 使用 guest `nobody`、空补充组和 capabilities、`PR_SET_NO_NEW_PRIVS`，控制 FD 在 exec 前关闭。共享 UID 适用于本地可信任务，用量和停控按组隔离。

固定 Linux tree `d358427bea2270855259bd68ee02fd40c11fd702` 的 `include/linux/cgroup.h` 定义 `cgroup_id(cgrp) == cgrp->kn->id`。`fs/kernfs/mount.c` 的 `kernfs_encode_fh()` 将此 ID 编码为 `FILEID_KERNFS`（`0xfe`）。`native/g3/event-task.h` 以 `name_to_handle_at(dirfd, "", …, AT_EMPTY_PATH)` 读取并同时保留真实 FD，`clone3` 也使用此 FD。将来若内核事件需要记录归属，在任务上下文的 RCU 保护区读 `cgroup_id(task_dfl_cgroup(current))`，TCP 连接归属在发起时捕获。事件 ABI 仍为 `CHRXEVT1` 的机级标量。公共事件仅提供原有 PID、事件字段、`runId` 以及计量事件的 `taskId/accountingId`。

## 私有传输

- worker→broker 仍用 op64–70 与 `limits[23]` bit 1。worker 上传 machine scope。broker 将其水位与本地 EXE1 任务报告合并到同一运行的 owner 序列，chrixd 验证并发布。
- guest-agent 的专用 tagged poll 使用 `[1][agentId:8][1]`，负责 op22 `process-open` 及其 op20/21 stream I/O。两个普通 agent session 保留既有 poll、EXE1、ARG1 和端口协议。专用 session 让长命令无法占住采样通道。任务 handle 在宿主使用专用 transfer kind 3。
- op22 以 `Path=EXE1`、payload `EXA1` 探测实际 `clone3` 和叶组计量能力。32 字节小写 hex payload 预建真实叶组并返回 16 字节 handle 与 8 字节 `EXA1` 标记。已准备的组接收以 `EXA1` 标记的 launch。普通无 payload 的 op22 保留 `EXE1`。
- EXA1 控制请求 56 字节，依次为 `EXA1`、动作 byte、三字节零、单调 U64 序号、32 字节 `accountingId` 与 U64 `cgroupId`。Prepare 的组 ID 置零，后续请求带同一真实 ID。80 字节回复回显请求字段，组 ID 使用真实值，再附 U32 状态、U32 标志、U64 CPU ns 与 U64 memory bytes。标志区分 CPU、memory、frozen、populated、retired。整数用小端编码。
- `CHRXACT1` 在 amd64 PE `.chrix` 偏移 `+208`，只有包含 4040 控制端口权限检查的内核才获标记。`event-kernel.py` 将 guest→宿主 4040 的 AF_VSOCK connect 限定到初始命名空间 CAP_SYS_ADMIN。broker 同时要求真实专用 poll 与能力确认。缺后端或不支持的指标拒绝 `-32003`，已无作用域返回 `-32004`，当前准入冲突或失联返回 `-32005`。旧 agent 可继续运行普通 EXE1。

## 读值、动作与退休

- 从 `cpu.stat` 的 `usage_usec` 检查换算为 ns，减该 admission 初值，纳入同组所有子代。`memory.current` 是实际 memcg gauge，直接报告读数。计量失败触发 `budget.unavailable`。内存下降合法，CPU 读数回退视为不可用。
- `pause`、`resume` 写 `cgroup.freeze` 后读取 `cgroup.events frozen=1/0` 确认。`terminate` 写 `cgroup.kill` 并等待 `populated=0`。只在确认后向 chrixd 报 applied。clear 保持当前冻结状态。当前预算仍越界时显式恢复返回 `-32005`。
- 自然退出、失败 exec、取消、超时及执行连接断开均沿固定 lease 收回组。root relay 在 `populated=0` 后读取尾样并删除组，缓存实际最终样本供 `metrics.get(taskId)` 查询。broker 保留确定的退出码和最终计量，报告按 admission 最多每秒一条。agent 持有独立目录 FD，负责异常 relay 回收。尾部无法确认时发布 `ownerLoss`，该 `taskId` 在本次运行保持拒绝重新准入。
- 活动 admission 或已配置 task 预算使 live checkpoint 返回冲突。整机暂停时拒绝新任务和需要来宾确认的显式任务恢复。`budget.get` 读取已提交策略，避免在正在等待来宾的操作后排队。
- 对已成功启动的任务，只有新鲜的 worker 暂停记录可以抵扣活动时间。分片和整帧的活动期限分别为 4.5 秒和 5 秒，墙钟均限 12 秒，含管道等待的外层步骤限 19 秒。仅在 owner 确认尚未发出时允许重新排队。已经开始传输的帧沿用原操作和游标，取消、错误与身份变化仍会中断操作。
- broker 的逻辑作用域上限为 64。当前专用 guest session 的 stream 槽进一步限制同时活动的 admission。内存 controller 依赖实际内核配置与可启用的叶层级。EXA2 协商后，88 字节回复以标志位 32 和末尾的 U64 提供任务退休指令数。旧来宾保持原有能力。任务无法按设备口径准确归属的块写入与网卡流量保持不可用，对这些指标设置任务预算会被拒绝。

## 实机验收

`tests/telemetry/task-parking.py --bundle <运行包> --out <新目录> --seconds 5.5 8 9.5` 逐轮核对暂停时策略可读、新请求拒绝且未产生文件、原进程正常退出及计量身份不变。`provider-policies.py` 另验双核双限额和旧代理。12 秒墙钟上限、取消和过期证据由 `check-managed.ps1` 的 `ParkingChecks.cs` 覆盖。

`tests/telemetry/accounting.py` 上传并运行同目录的静态 `accounting-probe.c`。两组各有父进程和独立会话子代，分别固定到 vCPU 0/1。探针核对真实 FD 文件句柄、`/proc/<pid>/cgroup`、`cgroup.procs`、`cpu.stat`、`memory.current` 和冻结时的心跳。Python 驱动通过公开 SDK 订阅预算结果，复核冻结、clear、显式恢复、CPU 和内存两类 terminate、最终 `meter.sample`、退组及同名重用。还覆盖真实 curl、失败 exec、PTY、断线清理和旧 agent 能力边界。构建与命令见 [ACCEPTANCE.md](ACCEPTANCE.md)。
