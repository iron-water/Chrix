<!-- status: current; 2026-12-21 -->
# session-real · 真实客体会话定向回归

`session.*`（`execSessions`）的真实 daemon 回归。它自己拉起隔离 daemon（独立 `CHRIX_PIPE`、
`CHRIX_HOME`、临时目录），用一个 `trusted` amd64 客体机器跑完所有检查，不碰默认管道、用户
`CHRIX_HOME` 或宿主设置。

```powershell
python -B -u tests/session-real/session_real.py --bundle <bundle>
```

## 覆盖（每条失败即非零退出）

1. **生命周期与流**：停机机器 `session.open` 为 -32005、未知机器 -32004；持久 shell 默认开启；
   `session.exec` 文本输出与退出码；持久 shell 跨调用保留 cwd 与环境变量；一次性
   `session.exec`（`persistentShell=false`）支持 stdin 与独立 stderr；`session.run` 是字面
   argv（不经 shell）并支持 stdin/stdout/stderr；持久 PTY 只有一个合并文本通道，声明
   `stderr` 流为 -32003；会话租约绑定开立它的控制连接（其它连接 -32004）；`session.close`
   幂等边界（二次关闭/未知 id 为 -32004）。
2. **取消（`:exec.cancel` 契约：等待中的调用仍收到最终退出，而非 RPC 错误）**：
   - 持久 `session.exec`：等待调用落到 `{exit, elapsedMs}`（exit 为客体 shell 报告的
     128+signal 真实状态），`exec.cancel` 先 `{cancelled:true}`、完成后 `{cancelled:false}`，
     **shell 仍存活且保留 cwd / 环境变量**（取消只终止前台作业组，不回收 PTY）。
   - `session.run` 与一次性 `session.exec`：取消撤销 broker 请求，客体代理按自身约定杀掉
     进程组并报告 130；同一会话随后仍可用。
   - SDK 取消事件路径抛出 `Cancelled` 后同一会话仍可用。
3. **并发**：同一持久 shell 上的并发操作返回 -32005 冲突且不挂起，先到者正常完成；
   `session.close` 在命令运行中会立即中止该命令并回收租约；每运行 8 个会话上限在占用连接
   断开后被释放（第 9 个 -32005，断开后重新可开）。
4. **超时**：`timeoutMs` 到期的命令返回 124，且因 shell 状态未知而退休整个会话（后续为
   -32004）。

## 设计约束（实现侧，`product/Daemon/Extras.cs`）

- 取消 ≠ 断开：连接关闭 / 会话退休 / 超时才取消后端请求；`exec.cancel`（`SessionExecution`
  的直接取消）只把信号转达给客体前台作业组，等待调用继续等到真实退出码。
- 持久 PTY 由会话自己持有（`pty-open`/`pty-io`/`pty-close` 经 `GuestExecSession.Call` 走同一
  租约校验与持久管道）：shell PID 来自握手的 `$$`，取消时读 `/proc/<pid>/stat` 的 `tpgid`
  只向该进程组发 SIGTERM（交互式 bash 会把 SIGINT 当成整行中断，丢掉帧尾标记），500ms
  后仍未退出升级为 SIGKILL。绝不向 shell 自身进程组发信号，因此 cwd/环境不丢、也不静默
  重开一个空 shell。
- 一次性执行（`session.run` / `persistentShell=false`）无法在撤销后取回 broker 回复：客体
  `agent.c` 的取消约定本身就是 130（`reason=130`），与 `chrix live exec` 一致。
