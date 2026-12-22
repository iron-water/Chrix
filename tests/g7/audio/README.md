---
status: current
date: 2026-12-22
---

# G7 P6 播放验证

本夹具在 amd64 Chrix 实机中执行 `pacat`，经私有 Pulse 兼容服务器、软件 monitor、原 4046 audio relay 和 `Chrix.Audio.dll` 的 presentation pipe 到达可计数的测试 sink。运行时来自 `merge-v326/g7-final/prepared/bundle`。`g7-audio-final/fixture-assets/manifest.json` 复用原 verified Ubuntu squashfs 与空白副盘模板，保留 EXA1 agent 和 Wayland/audio relay，initrd 仅追加等待私有图就绪的 audio bootstrap。两个音频后端分别运行在新建的离线客体中。

## 主控运行

从仓库根目录用 PowerShell 7 依次运行。

```powershell
pwsh -NoProfile -File tests/g7/audio/run-real.ps1 -Backend pulseaudio -Sink test -Run
pwsh -NoProfile -File tests/g7/audio/run-real.ps1 -Backend pipewire-pulse -Sink test -Run
```

省略 `-Run` 可只验 runtime、root、空白盘、initrd 和载荷的摘要，并编译夹具、跑 Windows presentation pipe 自测。正式运行记录在 `.work/product-v1/merge-v326/g7-audio-final/run-*/` 的 `test.log`、`test.exit`、`evidence/guest.log` 和 `evidence/playback.json`。成功日志应包括 `PASS guest … playback through real AF_VSOCK 4046/op28`。测试 sink 检查播放前全零 PCM 和应用播放后两种极性的反相立体声样本。应用输入为 9,600 帧、48 kHz、16-bit、200 ms，非零样本只进内存测试 sink。

`-Sink auto` 在 eRender 预检不可用时使用测试 sink。`-Sink wasapi` 要求默认播放端点。两种模式都先完成测试 sink 验证，再让客体应用播放 200 ms 全零 PCM。夹具采集并核验 9,600 帧全零客体数据，随后用设备混音格式提交并排空约 200 ms 的静音包。夹具只打开播放方向，guest 音频图仅有 `chrix_out` 与随之创建的 `chrix_out.monitor`，全程保持系统音量。正式运行结束后由脚本停止并删除验证客体。

## 重建载荷

在仓库对应的 WSL 目录中执行以下命令。包选择由现有 Ubuntu archive key、原 GUI 资产的 `resolute`、`resolute-updates` 和 `resolute-security` 签名索引、以及 verified root 的固定 dpkg 状态共同约束。APT 仅用私有状态模拟求解。

```sh
python3 -B -u tests/g7/audio/prepare-packages.py verify
python3 -B -u tests/g7/audio/prepare-payload.py --verify-only
python3 -B -u tests/g7/audio/prepare-initrd.py
```

从空的私有输出目录制备时，用 `prepare-packages.py stage` 在原 GUI 缓存及本机 APT 缓存中找摘要匹配的文件。缺包时才追加 `--download`，其镜像和 Ubuntu `20261124T000000Z` 快照回退均按同一份签名锁校验。随后运行 `prepare-payload.py` 生成两套载荷，或在已有载荷时用 `--backend pulseaudio`、`--backend pipewire-pulse` 依次重建。包和输出仅落在 `g7-audio-final`，仅提取 DEB 数据成员，保留文件权限、内容和库链接。

```sh
sh tests/g7/audio/verify-private-wsl.sh pulseaudio
sh tests/g7/audio/verify-private-wsl.sh pipewire-pulse
```

WSL 软件验证使用私有 Unix socket，播放和回读均指向该 fixture 自己的 null sink。临时挂载在私有用户和挂载命名空间退出时回收。该验证覆盖应用和音频服务器，Windows `--selftest` 覆盖 presentation pipe 与播放队列。Chrix 客体和 WASAPI 验收由主控用上面的 `-Run` 命令完成。
