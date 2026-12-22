# Windows VirGL vtest 0

> status: current · 2026-12-22

Chrix 的可选本机渲染子进程为 `chrix-virgl-vtest.exe --stdio`。Windows x64、virglrenderer 1.3.0 和现有 WGL 硬件驱动负责渲染。当前实现只接受受限的 2D BGRA8 命令。每个进程处理一个可信会话，Chrix 的软件显示通路照常使用。

## 构建和验收

在仓库根目录运行。需要 PowerShell 7、Python 3、Windows `tar.exe` 和 Visual Studio 自带或预装的 Ninja。初次获取归档时省略 `-Offline`。构建从 [`sources.json`](sources.json) 固定的归档校验 SHA-256，使用便携式 LLVM-MinGW，把全部产物写到 `.work/product-v1/merge-v326/virgl-native/`。

```powershell
pwsh -NoProfile -File native/g3/virgl/build.ps1 -Offline -BuildName vtest
pwsh -NoProfile -File tests/g7/virgl/test.ps1 -BuildName vtest -Deadline
```

`-BuildName` 须选新的构建名，测试时使用同名。如果 Ninja 不在 PATH 或 Visual Studio 安装目录，可用 `-Ninja` 指定路径。`-Deadline` 增加约 15 秒的空闲取消检查。测试验证 DLL 的 PE 架构和导出、原生 WGL 像素以及子进程管道的实际渲染和拒绝行为。WGL 依赖可用显示桌面和支持 OpenGL 3.0 及 `ARB_uniform_buffer_object` 的现有驱动。

## 子进程接线

从可信目录按绝对路径启动 `.work/product-v1/merge-v326/virgl-native/out/vtest/bin/chrix-virgl-vtest.exe --stdio`。同一目录放置 `chrix-virgl-wgl.dll`、`libvirglrenderer-1.dll`、`libepoxy-0.dll` 和 `libwinpthread-1.dll`。创建进程时关闭 shell 执行，并分别重定向 stdin、stdout 和 stderr。用二进制流双向转发 stdin/stdout，独立排读 stderr。调用方提供私有 Unix socket 中继和 Chrix vsock 授权。子进程只接收继承的管道，不监听宿主端口。请求里的进程标签不参与诊断、文件访问或命令执行。

流采用上游 vtest 小端格式，帧头为 `uint32 length, uint32 opcode`。普通请求的长度单位是 32 位字，`CREATE_RENDERER` 的长度单位是字节，含末尾 NUL。支持 Mesa 的 `CREATE_RENDERER → PING → BUSY_WAIT(0,0) → PROTOCOL_VERSION` 握手，版本回复恒为 `0`。`GET_CAPS` 和 `GET_CAPS2` 使用历史回复格式 `capset 字节数 + 1, capset ID`，随后是二进制 capset。`TRANSFER_GET` 直接回复像素原始字节。对协议流无需重新封包。

会话结束时关闭 stdin 并继续排读两个输出管道。退出码如下，任意非零退出都应关闭对应的客体连接。

| 退出码 | 含义 |
| --- | --- |
| `0` | 帧边界正常 EOF，已回收会话 |
| `64` | 缺少 `--stdio` 或未提供独立的 stdin/stdout 管道 |
| `65` | 畸形、越界或超出已实现子集的请求 |
| `70` | WGL、virglrenderer 或本地运行失败 |
| `74` | 管道 I/O 失败 |
| `75` | fence、帧或会话超时 |

`chrix-virgl-wgl.h` 也保留底层本地 C 接口 `chrix_virgl_wgl_open/poll/close`。直接调用 DLL 时由同一个普通宿主线程持有会话。上面的请求校验仅在 stdio 入口执行。子进程的 WGL 回调、命令提交和回收均发生在专用原生线程上。

## 协议范围

- 支持 `GET_CAPS`、`GET_CAPS2`、`RESOURCE_CREATE`、`RESOURCE_UNREF`、`TRANSFER_GET/PUT`、`SUBMIT_CMD` 和 `RESOURCE_BUSY_WAIT`。capset 按本机能力收窄到一个 BGRA8 色彩附件。传输支持有效子矩形和有行距的 BGRA8 像素。新资源在可读取前写入零，读回的行尾填充也清零。
- VirGL 指令限 `NOP`、创建和销毁颜色表面、绑定和解绑帧缓冲、清除颜色、在不同资源间复制矩形。允许 Mesa 在会话开头创建并选择单个编号为 1 的子上下文。提交前完整校验每条指令和引用的资源。禁止提交 shader、draw、compute、深度、mipmap、多采样、blob、文件描述符或共享 GPU 句柄。
- 仅在宿主具备 BGRA8 采样能力时允许颜色附件附带 `VIRGL_BIND_SAMPLER_VIEW`。Mesa 的 `virgl_is_format_supported` 对可渲染表面也检查 sampler 格式位。Mesa vtest 的 8 字节 `VIRGL_BIND_CUSTOM` 描述符只表示一次真实提交的 fence，计入资源个数，禁止把它用作表面、复制目标或传输缓冲区。
- 每会话最多 1,024 个请求和一个 VirGL 上下文。每次提交最多 4,096 个字和 128 条指令。每个标签最多 64 字节，最多 16 个同时存活的纹理和 32 个颜色表面。纹理限制在 `1024×1024` 及本机能力以内，存活纹理像素总量不超过 16 MiB。单次传输最多 4 MiB，输入和输出各最多 64 MiB，初始化、清屏、复制和像素传输合计按像素或传输字节计最多 128 MiB。
- 同时最多一个未退休的 GPU fence。等待 fence 最多 2 秒，每帧（含空闲等待）最多 15 秒，整个子进程会话最多 5 分钟。超时后取消阻塞管道 I/O，给 WGL 线程 3 秒回收。若驱动调用始终无法返回，子进程退出并由系统回收。

协议字段依据锁定 virglrenderer 1.3.0 的 `vtest/vtest_protocol.h` 和 `vtest/vtest_renderer.c`。握手、capset 和复制传输顺序已对照 Mesa 26.0.8 的 `src/gallium/winsys/virgl/vtest/virgl_vtest_socket.c`。

## Mesa 26.0.8 的 EGL 验证范围

WSL 里的原版 [`egl-gles2-demo`](../../../tests/g7/virgl-guest/egl-gles2-demo.c) 通过私有 Unix socket 和 Windows 子进程管道完成了 `glClear`、`glReadPixels` 与 EGL 退出。两端退出码均为 0。客户端选择 `GALLIUM_DRIVER=virpipe`，`GL_RENDERER` 返回 `virgl`，探针应传 `--expect-renderer virgl`。该探针的分类函数会把 `virgl` 标为 `other`。本机验证对照了原始 BGRA8 回复、Windows WGL 硬件标识和 256 个 RGBA 像素。该次测试未经过 Chrix 客体或 vsock，也未覆盖通用 Mesa 绘制。

这个 Mesa 版本在读回后会传送两份马上销毁、从未绑定的内置对象。[收尾校验](mesa-retire.h) 要求单个已读取的颜色表面、已退休 fence 和完整的销毁顺序。两份对象的阶段、声明、内容和填充分别固定 SHA-256，对象 ID 必须与随后销毁的 ID 一致。收尾数据不会进入 GPU 命令提交。只有 EOF 能正常结束该阶段。其它内容、未完成的序列或继续工作都以 `65` 拒绝。使用新 Mesa 版本时需要重新验证这段收尾行为。

可对本机试验中保留的已核对请求流执行额外回归。脚本检查实际读回像素，再测试十种变异。输入必须匹配已审核的演示请求摘要。

```powershell
$root = '.work/product-v1/merge-v326/virgl-mesa'
python -I -B tests/g7/virgl/mesa_retire.py "$root/bin/chrix-virgl-vtest.exe" "$root/final/requests.bin"
```
