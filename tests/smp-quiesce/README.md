# F1.1 Multi-vCPU + Concurrent Virtio DMA Quiesce & Cold Consistency Suite

Automated regression for **F1.1** (`docs/design/three-track-roadmaps.md`, `docs/design/hot-restore.md`, `docs/risks.md`).

## What it verifies

1. **Worker transport & quiesce selftest**: runs `Chrix.Worker.exe --selftest` (`DeviceChecks`), verifying VirtIO queue validation, zero-page DMA bounds, and multi-device quiesce/fence behavior.
2. **Multi-vCPU (`2c` and `4c`) concurrent 4-subsystem DMA stress**:
   - Simultaneously executes across 16 synchronized guest threads:
     - `virtio-blk` multi-file read/overwrite + `fsync` + digest verification on overlayfs;
     - `9P` multi-file write + `fsync` + atomic rename + read-back verification on a host RW share;
     - `virtio-net` (`--net-fast`) concurrent TCP echo streams to a host loopback server (`192.168.127.254`) with full SHA-256 verification;
     - frequent `fork`/`exec` + guest executable verification under concurrent DMA.
   - Verifies live `chrix snapshot` refusal while the VM holds its exclusive lease.
   - Verifies clean `chrix stop` quiescence (`rc=0`, zero device `Rejects`, zero `[chrix-smp]` secondary errors, `diskCache=durable`, post-stop `overlay.ext4` byte stability, and 100% bit-exact host 9P manifest match).
   - Verifies cold-restart consistency of all overlayfs files against the pre-stop SHA-256 manifest.
   - Launches an active background 4-subsystem DMA storm + overwrites the executable witness (`VER-1` → `VER-2`), issues `chrix stop` mid-storm (3 consecutive rounds on `4c`), and verifies clean quiescence (`secJoined=true`, `pending=0`, `flushOk=true`), disk stability, intact committed files, and fresh `VER-2` execution on cold restart.
3. **Cold snapshot / export / restore / import & cache/grant discard**:
   - Snapshots and exports the 4c-stressed `trusted` environment (`--share-rw` + `--net-fast`), restores and imports into fresh environments, and verifies distinct IDs, `restricted` profile, zero host grants, and bit-exact disk digests.
   - Plants corrupted/truncated `jitcache-v1` blobs in an isolated `CHRIX_JITCACHE_DIR` and verifies clean discard + boot across different vCPU counts (`4c` restored, `2c` imported) with zero `eth0` or 9P mounts.
4. **Corrupted snapshot, template & import rejection matrix (`amd64`)**:
   - Rejects wrong `Kind` (`hot-memory` / `hot-ram`), wrong `Version`, wrong `Architecture`, wrong `RootSha`, bit-flipped `overlay.ext4`, truncated `overlay.ext4`, forged non-Chrix superblock with matching recomputed SHA-256, extra ZIP entries, path-traversal ZIP entries, truncated ZIP containers, corrupted local snapshots on both `restore` and `export`, and corrupted local templates on `template fork`—asserting exact rejection diagnostics, zero partial/staging directories, and bit-identical original environment and valid snapshot.

## Usage

```powershell
python -B -u tests/smp-quiesce/run.py `
  --runtime .work/f11-quiesce/rt `
  --assets .work/p12-bench/systemd-bundle/assets/amd64/manifest.json `
  --json-out .work/f11-quiesce/report.json
```

Uses a fresh temporary `CHRIX_HOME` and `CHRIX_JITCACHE_DIR` with `CHRIX_NO_WARM_POOL=1` and never touches any live user `CHRIX_HOME`.
