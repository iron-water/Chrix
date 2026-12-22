# tests/g7/inputs — G7 amd64 GUI 验收输入（固定依赖）

> status: current · 2026-12-21 · G7 真实 guest GUI（foot / GTK3 `gtk3-demo` / Firefox 软件渲染 / XWayland+xterm）

本目录只放**文本**：固定依赖锁 + 本机准备/复验脚本。不含二进制、不含 .deb、不含缓存、不含任何宿主绝对路径。
真正的大文件（.deb、ext4、initrd、squashfs）在仓库外由 `--debs` / `--bundle` / `--out` 参数指向。

## 文件

| 文件 | 作用 |
| --- | --- |
| `gui-amd64.lock.json` | 固定依赖：4 个签名源的 InRelease/索引摘要与签名者指纹、可信 root/status 摘要、142 个 .deb 的 `filename/sha256/size/version/arch/source`、中继重打包的编译输入（源文件相对仓库根）、overlay 要求（大小、loaders.cache 路径、必备客体文件清单） |
| `prepare-gui-amd64.py` | 本机准备：校验 bundle manifest → 暂存并逐个 SHA-256 核对 .deb（缺才从锁定源下载）→ zig 编译 3 个客体程序 → **调用既有 `tests/g7/repack-guest.py`** 生成 Wayland 中继 initrd → 解包 142 包为 overlay `upper/`（root:root，生成 gdk-pixbuf `loaders.cache`）→ `mke2fs`/`e2fsck`/`debugfs` 校验 → 写 `manifest.json` / `packages.json` |
| `verify-gui-amd64.py` | 最短复验：离线核对锁→.deb→overlay（manifest 资产哈希、`OverlayDebs`、initrd 成员、ext4 与必备文件）；加 `--fetch-index` 再从锁定源重取 InRelease/索引并（给了 keyring 时）`gpgv` 验签 |

## 依赖

- **Linux 用户态**（如已有 Ubuntu 26.04 WSL）：`python3`、`dpkg-deb`、`mke2fs`、`e2fsck`、`debugfs`；`gpgv`/`gpg` 仅 `--fetch-index` 验签时用。
  生成 `loaders.cache` 时用解包树里的 `gdk-pixbuf-query-loaders`，宿主需有 `libgdk-pixbuf-2.0-0t64` + `librsvg2-2`（脚本失败时会用解包树库重试）。
- **Zig 0.16.0**（`--zig` 指向可执行文件；版本不符会直接拒绝）。
- **Chrix amd64 bundle 目录**（`--bundle`）：含 `assets/amd64/manifest.json` 及其 `Root`/`Initrd`/`Blank` 资产；
  其 `RootSha`/`InitrdSha`/`BlankSha` 必须等于锁里的 `base.*Sha256`。
- **签名复验用 keyring**（可选）：Ubuntu archive keyring（`/usr/share/keyrings/ubuntu-archive-keyring.gpg`，摘要须等于锁内 `keyringSha256`）；
  Mozilla 签名 key（`https://packages.mozilla.org/apt/repo-signing-key.gpg` 存为 `.asc`，摘要须等于锁内 `keyringSha256`）。
- 网络只在 `.deb` 缺失（从锁定的 snapshot/Mozilla 源取）或 `--fetch-index` 时使用；不安装任何包。

## 用法（在 Linux 用户态；路径按本机传入）

```sh
python3 -B tests/g7/inputs/prepare-gui-amd64.py \
  --debs <DEBS_DIR> --bundle <BUNDLE_DIR> --zig <ZIG_0.16.0> --out <NEW_OUT_DIR>
# 可选：--work <DIR>（默认新建临时目录）、--lock <FILE>（默认本目录锁）、--repo <REPO_ROOT>（默认由脚本位置推得）

# 最短复验（离线：锁 → .deb → overlay）
python3 -B tests/g7/inputs/verify-gui-amd64.py --debs <DEBS_DIR> --out <OUT_DIR>

# 再加源与签名复验（snapshot 源逐字节固定；Mozilla 源为活动仓库，按“钉住的 key 验签 + 索引行 + 锁定 .deb 仍在索引中”核）
python3 -B tests/g7/inputs/verify-gui-amd64.py --fetch-index --cache <CACHE_DIR> \
  --ubuntu-keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg --mozilla-key <mozilla.asc>
```

产出（`<NEW_OUT_DIR>`）：`manifest.json`（`Version 1 / Architecture amd64 / CatalogId ubuntu-gui / WaylandRelay true`，
`Initrd=native.cpio`、`Root=<相对 bundle root 的相对路径>`、`Blank=blank-gui.ext4`、`OverlayDebs` 142 项）、
`native.cpio`（repack-guest.py 产物）、`blank-gui.ext4`（`upper/`+`work/`，root:root）、`packages.json`。
把它作为 `CHRIX_ASSETS` 指向新建的机器即可（既有磁盘不改指新资产）。

## 锁里固定了什么

- **Ubuntu**：`https://snapshot.ubuntu.com/ubuntu/20261124T000000Z` 的 `resolute`（main+universe）、`resolute-updates`、`resolute-security`
  三个 InRelease（摘要 = 项目既有 pin；签名者指纹见锁内 `sources[].signer`），索引逐字节固定。
- **Mozilla APT**（`https://packages.mozilla.org/apt`）：`firefox 162.0.2~build1`（amd64）的 .deb `sha256/size` 固定；
  InRelease 会轮换，所以只固定签名者指纹（锁内 `sources[].signer`）与 key 摘要（锁内 `keyringSha256`），复验时要求当前 InRelease 由该 key 验签、
  其 SHA256 表覆盖索引、且锁定的 .deb 行（sha256/size/version）仍在索引里。
- **闭包**：由可信 root 的 dpkg status 做 APT 离线求解得到 142 包；含 5 个 base 修复包
  （`perl`/`libperl5.40`/`perl-modules-5.40` 升到 `5.40.1-7ubuntu0.4` 以对齐 root 的 `perl-base`，加 `libgdbm6t64`/`libgdbm-compat4t64`），
  以及 G7 apps 实跑缺的 `libasound2t64`/`libasound2-data`（Firefox）、`librsvg2-common`（GTK3 SVG 图标）与
  `xdg-utils`、`xfonts-base`、`libegl1`/`libgles2`/`libegl-mesa0` 等。
- **initrd**：不固定重打包后的摘要（随 `native/x64/ubuntu-boot.c`、`native/g3/guest/*` 变化）；由
  `tests/g7/repack-guest.py` 用当前源码生成，脚本校验其含 `chrix-wayland-relay`/`chrix-wayland.service`/`wayland-xterm`。
- **overlay 镜像摘要**：不固定（`mke2fs` 会写入新的 UUID/时间）；`manifest.json` 里记录本次实际摘要。

## 不做什么

- 不安装/修改宿主软件、不改 APT 源、不上传本地数据。
- 不内嵌宿主路径、二进制或缓存；不在仓库里存 .deb / .ext4 / .cpio / keyring。
