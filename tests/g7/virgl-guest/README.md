---
status: current
date: 2026-12-22
---

# G7 virgl guest：Mesa virpipe vtest 0 → AF_VSOCK 4047 原始字节中继

本目录是 GPU 任务（P6 之后的 virgl 客体侧）的交付件。客体侧的用户态 Mesa `virpipe`
（vtest 协议版本 0）通过 `VTEST_SOCKET_NAME` 指向的 **私有 UNIX socket** 连接；中继把字节流
**原样透明**转发到 virtio-vsock `CID 2, port 4047`（Mesa 自带默认值 `/tmp/.virgl_test` 从不使用）。
中继不解析、不分帧、不重排 vtest。

| 文件 | 作用 |
| --- | --- |
| `../../native/g3/guest/chrix-virgl-relay.c` | 客体中继（唯一新增的生产源文件，~380 行 C，只依赖 libc） |
| `chrix-virgl-relay-tests.c` | 纯本机回归：`socketpair()` 驱动泵 + 本机 `AF_UNIX` 假宿主驱动监听路径（`-DCHRIX_VIRGL_TEST_ENDPOINT` 钩子） |
| `egl-gles2-demo.c` | Linux 客体 EGL/GLES2 演示（dlopen `libEGL.so.1`+`libGLESv2.so.2`；EGL surfaceless + 16×16 RGBA8 FBO → `glClear` + `glReadPixels` 逐像素校验；打印并分类 `GL_RENDERER`） |
| `verify-software.sh` | WSL 一键软件验证（构建 glibc/musl/测试版中继、跑回归、从现有 `gui-assets` deb 解出 Mesa 私有树、跑软件 renderer 演示、跑 virpipe 私有 socket 检查） |
| `extract-mesa-tree.sh` | 从 `gui-assets/debs/amd64` 解出 9 个既有 Mesa/glvnd/EGL/GLES 包到 `.work/.../virgl-guest/mesa-tree`（不下载） |
| `verify-mesa-demo.sh` | 只用 Mesa 私有树 + EGL surfaceless + `LIBGL_ALWAYS_SOFTWARE=1` 运行演示（`--require-software`） |
| `virpipe-socket-check.py` | 证明 Mesa virpipe 真的连到私有 `VTEST_SOCKET_NAME`，且中继把首包字节原样转给宿主对端（无真 vtest 服务端时演示按预期失败） |

## 中继行为（`chrix-virgl-relay.c`）

- **仅显式启用**：没有 `--enable` 直接退出码 2（不自动启动、不看环境变量默认开）。
- **单客户端**：`listen(backlog=1)`；一个会话结束后才 `accept` 下一个；会话期间新连接只在 backlog 排队。
- **私有目录**：socket 所在目录必须是调用者所有、且 `0700`（`(mode & 077)==0`）；否则退出码 3、不建 socket。
  socket 文件 `chmod 0600`；遇到 `EADDRINUSE` 只在探测不到活监听者时清理旧 socket；目录不存在时以 0700 创建。
- **透明字节泵**：`poll()` + 非阻塞；每方向 64 KiB 缓冲；一个方向 EOF → `shutdown(dst, SHUT_WR)` 半关闭，
  另一方向继续排空；双向 EOF → 会话结束；`POLLERR/POLLNVAL` 或写失败 → 终止会话。
- **宿主连接**（同 Wayland/audio 中继）：`AF_VSOCK`（CID 2, 4047），非阻塞 `connect` + `poll(POLLOUT, 5000ms)` +
  `SO_ERROR` 检查；musl 无内核头时用内嵌 `struct sockaddr_vm`/`AF_VSOCK=40` 回退（`__has_include`）。
- **无网络回退**：宿主端不可达时只关闭客户端连接（打印一行），没有任何 TCP/IP 或其它回退；
  测试构建（`-DCHRIX_VIRGL_TEST_ENDPOINT`）可用 `CHRIX_VIRGL_ENDPOINT=unix:/path` 把宿主端换成本机 AF_UNIX。
- **受控退出/断开清理**：`SIGTERM`/`SIGINT` 置标志（`sigaction` 无 `SA_RESTART`，打断 `accept`/`poll`）；
  退出与每次会话结束都关闭两端 fd；进程退出前 `unlink(socket)`；`--once` 服务一个客户端后正常退出（0）。
- 参数：`--enable [--socket PATH] [--once] [--quiet]`；默认 socket `/run/chrix-virgl/vtest.sock`。

## Linux / WSL 内测命令

在仓库根的 WSL（Ubuntu-26.04）中：

```sh
# 一键：构建 + 中继回归 + Mesa 树 + 软件 renderer 演示 + virpipe socket 检查（全部本机，无下载/安装）
sh tests/g7/virgl-guest/verify-software.sh
```

分步：

```sh
gcc -O2 -Wall -Wextra -Werror -o .work/product-v1/merge-v326/virgl-guest/build/chrix-virgl-relay native/g3/guest/chrix-virgl-relay.c
musl-gcc -static -Os -s -Wall -Wextra -Werror -o .work/product-v1/merge-v326/virgl-guest/build/chrix-virgl-relay.musl native/g3/guest/chrix-virgl-relay.c
gcc -O2 -Wall -Wextra -Werror -pthread -DCHRIX_VIRGL_TEST_ENDPOINT \
    -o .work/product-v1/merge-v326/virgl-guest/build/chrix-virgl-relay-tests tests/g7/virgl-guest/chrix-virgl-relay-tests.c
.work/product-v1/merge-v326/virgl-guest/build/chrix-virgl-relay-tests          # -> ALL PASS

sh tests/g7/virgl-guest/extract-mesa-tree.sh                                    # 解出 gui-assets 的 Mesa 26.0.8
bash tests/g7/virgl-guest/verify-mesa-demo.sh --require-software               # llvmpipe glClear+glReadPixels
python3 -B tests/g7/virgl-guest/virpipe-socket-check.py .work/product-v1/merge-v326/virgl-guest
```

手工跑 virpipe（需要 vsock 4047 上真有宿主 vtest 服务端时才有画面；WSL 里可换成上面的 check 脚本）：

```sh
# 客体侧
/usr/local/lib/chrix/chrix-virgl-relay --enable --socket /run/chrix-virgl/vtest.sock &
GALLIUM_DRIVER=virpipe VTEST_SOCKET_NAME=/run/chrix-virgl/vtest.sock /usr/local/lib/chrix/egl-gles2-demo --expect-renderer virpipe
```

软件 renderer（不经过 virpipe，验证演示与 Mesa 包本身）：

```sh
LIBGL_ALWAYS_SOFTWARE=1 EGL_PLATFORM=surfaceless .work/product-v1/merge-v326/virgl-guest/build/egl-gles2-demo --require-software
```

## Chrix 客体内测命令（合并进镜像后）

主控把 musl 静态产物 `build/chrix-virgl-relay.musl` 放到客体 `/usr/local/lib/chrix/chrix-virgl-relay`（0755），
并用 `chrix.virgl=1` 显式启用（示例 unit，正式接法由主控定）：

```ini
[Unit]
Description=Chrix guest virgl relay (Mesa virpipe vtest)
After=local-fs.target
ConditionKernelCommandLine=chrix.virgl=1

[Service]
ExecStart=/usr/local/lib/chrix/chrix-virgl-relay --enable --socket /run/chrix-virgl/vtest.sock
Restart=on-failure
RestartSec=1s

[Install]
WantedBy=multi-user.target
```

（socket 目录 `/run/chrix-virgl` 由中继自己以 0700 创建；若用 `User=1000`，用 `/run/user/1000/chrix-virgl/vtest.sock`。
宿主侧必须在 vsock 4047 上提供 vtest/virgl 服务端，这属于另一个任务。）

客体内验证：

```sh
VTEST_SOCKET_NAME=/run/chrix-virgl/vtest.sock GALLIUM_DRIVER=virpipe /usr/local/lib/chrix/egl-gles2-demo --expect-renderer virpipe
# 期待：GL_RENDERER 含 virpipe，RENDERER_CLASS: vtest:virpipe，并打印 PASS egl-gles2-demo
# 无 vtest 服务端时会看到 Mesa 的 "lost connection to rendering server"，属预期
```

可用产物位置：`.work/product-v1/merge-v326/virgl-guest/build/`（`chrix-virgl-relay`、`chrix-virgl-relay.musl`、
`chrix-virgl-relay.test`、`chrix-virgl-relay-tests`、`egl-gles2-demo`）与 `.work/product-v1/merge-v326/virgl-guest/mesa-tree/`
（从 `gui-assets` 解出的 Mesa 26.0.8/glvnd 树）；运行记录在 `.work/product-v1/merge-v326/virgl-guest/evidence/`。

## 本轮验证结论（`verify-software.sh` 实跑）

- 构建：glibc、`musl-gcc -static`（42 KB 静态 ELF）、测试端点版中继、测试与演示全部 `-Wall -Wextra -Werror` 0 警告。
- 中继回归 `ALL PASS`（7 项）：socketpair 双向 2 MiB 逐字节一致 + EOF 半关闭 + 计数；宿主先断客户端见 EOF；
  无 `--enable` 退出 2；共享 0755 目录被拒（退出 3、不建 socket）；宿主不可达 → 客户端被关且无回退、SIGTERM 清 socket；
  监听 `--once`（私有 socket 原样回显、退出 unlink、排队二客户端不被服务）；监听顺序服务两会话后 SIGTERM 清理。
- Mesa 核验：`gui-assets` 的 `mesa-libgallium_26.0.8-1ubuntu0.3` 内含 `virpipe`、`GALLIUM_DRIVER`、`VTEST_SOCKET_NAME`、
  `/tmp/.virgl_test` 字符串；dri 目录无独立的 `virpipe_dri.so`，virpipe 由 `GALLIUM_DRIVER=virpipe` 从 libgallium 选择。
- 软件 renderer 演示：EGL 1.5（Mesa Project），`GL_RENDERER: llvmpipe (LLVM 21.1.8, 256 bits)`，
  `GL_VERSION: OpenGL ES 3.2 Mesa 26.0.8-1ubuntu0.3`，`RENDERER_CLASS: software:llvmpipe`，
  `READBACK: 16x16 rgba8 = (64,128,191,255) mismatches=0`。
- virpipe 私有 socket：`virpipe_used_private_socket: true`，中继向宿主对端转出 47 字节，首字节
  `0f000000 08000000 "egl-gles2-demo" …`（vtest 0 首包，载荷可见进程名）；无真 vtest 服务端时演示以
  Mesa `lost connection to rendering server on 8 read 0 2` 中止（信号 6），检查仍判 PASS。

## 未验证 / 边界

- 没有真宿主 vtest/virgl 服务端，因此**没有**看到 virpipe 真正出图（`glClear`/`glReadPixels` 的通过是在 llvmpipe
  软件 renderer 上取得的）；virpipe 侧只验证到"连上私有 socket + 首包字节经中继到达宿主对端"。
- 未在真 Chrix 客体里跑（需要主控合并 + 实机）；`AF_VSOCK 4047` 的真实往返只做了等价的本机 AF_UNIX 替身。
- 未用 zig 实编（本机未装 zig，未下载）；musl 静态用 `musl-gcc` 验证。
- 没有为 `chrix.virgl=1` 加 systemd unit / 内核参数解析 / 资产脚本（超出本轮允许写入范围），上面给了示例。
- 未改任何系统设置、未碰其它成员文件、未做全仓构建。
