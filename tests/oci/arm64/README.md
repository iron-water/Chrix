# Native ARM64 Docker fixtures for P8

status: current  
2026-12-21

The two Windows Docker endpoints keep amd64 as the default. An ARM64 fixture selects `architecture: arm64` explicitly. Each daemon binds one pinned architecture per endpoint. The native ARM64 build record, kernel ABI and initramfs must agree with the fixture. Use a rebuilt Windows product that includes the ARM64 containers launch changes in `Workspace.cs` and the ARM64 containers kernel build in `native/g3/build-linux.sh`.

## Approved local inputs

- The RC3 media use the native ARM64 base at `.work/product-v1/merge-v326/rc3/assets` with manifest SHA-256 `f02359bfeae37ffb6ac52ecd0cf83f66e60a331ba7cca8146ec391fb51a8e13d`. Use the containers build at `.work/product-v1/merge-v326/kernel-arm-docker`. The `51f7752a71a8` build record SHA-256 is `fc3ed3c5ee815adfbc92097af5367fc86e7d44e4dd84207ecdc92d37905818d8`. Use a single-link copy of the kernel.
- Start from a local Ubuntu Resolute ARM64 mirror, with `InRelease` and matching `main` / `universe` indexes from the `20261124T000000Z` snapshot under the paths supplied to the planner. The keyring, three Release files and DKR core packages are pinned in [snapshot-pins.json](snapshot-pins.json). Put the reviewed matching `.deb` files under `debs/` in that mirror. Record the exact versions for iptables and each supplemental library. For isolated mode add `dnsmasq-base`, `erofs-utils`, `containernetworking-plugins`, `libdeflate0`, `libxml2-16` and a verified native `nerdctl` release archive. The base provides `usr/bin/python3.14` and the glibc / Python runtime. The planner reports missing selections by package name.
- A runtime-only isolated fixture needs no BuildKit disk. To qualify the optional builder, supply the approved ARM64 BuildKit archive and a pinned tar with a regular `chrix-buildkit-bridge` member. Build the bridge from `product/Docker/Isolated/guest/buildkit-bridge` with Go 1.27, `GOOS=linux`, `GOARCH=arm64`, `CGO_ENABLED=0`, and the established offline module cache. Verify and record the bridge archive digest before adding it. A runtime-only result does not cover the optional builder.
- The local Zig 0.16.0 executable has SHA-256 `2317bbb91798556d9d0f38aabdac23db83f0979b25f767259ae474546724087c`. The preparation scripts use a regular Linux user and local `gpgv`, `dpkg-deb`, `unsquashfs`, and `mke2fs` with tar input support for `-d`. This path was verified with e2fsprogs 1.47.2. No package maintainer scripts or guest binaries run during preparation.

## Prepare and verify

From the repository root in WSL, use output directories visible on Windows such as directories under `.work`. In the example, `indices` contains the local signed index arguments for the selected snapshot, and `versions` contains the reviewed supplemental package versions. Supply an index as `--index 'resolute=dists/resolute/InRelease=main/binary-arm64/Packages.xz=dists/resolute/main/binary-arm64/Packages.xz'`. Supply each version as `--version 'iptables=EXACT_VERSION'` and repeat for the libraries and guest tools. Keep the plans and locks separate across modes.

```bash
python3 -B tests/oci/arm64/plan.py --mode "$mode" --out "$plan" "${indices[@]}" "${versions[@]}" "${archives[@]}"
python3 -B tests/oci/arm64/lock.py --mirror "$mirror" --keyring "$keyring" \
  --plan "$plan" --plan-sha256 "$reviewed_plan_sha" --output "$lock"
python3 -B tests/oci/arm64/prepare.py --mode "$mode" --mirror "$mirror" --keyring "$keyring" \
  --lock "$lock" --lock-sha256 "$reviewed_lock_sha" --base-assets "$base" --base-manifest-sha256 "$base_sha" \
  --kernel "$kernel/chrix-kernel.dll" --build-inputs "$kernel/build-inputs.txt" --build-inputs-sha256 "$build_record_sha" \
  --kernel-config "$kernel/kernel.config" --zig "$zig" --zig-sha256 "$zig_sha" --output "$output" "${profile[@]}"
```

Use `mode=engine` with an empty `profile` array. For the first isolated run use `mode=isolated` with `profile=(--runtime-only)` and `archives=(--archive "nerdctl=archives/nerdctl-2.4.4-linux-arm64.tar.gz=$nerdctl_sha")`. For the optional builder omit `--runtime-only` and add `--archive buildkit=...` and `--archive bridge=...`, each with its approved SHA-256. `prepare.py --preflight` verifies the proposed input set before building any disk. The lock records the exact regular archive members and their approved destinations. Shared-library aliases are materialized as separate files. Core runtime `.deb` evidence goes from the pinned keyring and signed Release through Packages and the package digest/control headers to ARM64 ELF checks. The isolated overlay preparer also rejects foreign ELF elsewhere in the curated payload.

The SHA-256 for the approved local `nerdctl-2.4.4-linux-arm64.tar.gz` input is `b3c01d664a07052c3feec6a770c36f5e3fc86ba5dcf74963d5de11f04430c349`. The archive pin is checked separately from the Ubuntu Release signatures and package index pins.

On Windows-backed WSL paths, the scratch file for `libxt_MARK.so` uses a distinct name. The ext4 stage writes a tar with the original names, modes and root ownership. Both xtables modules are read back under their original filenames. Run `python3 -B tests/oci/arm64/test_ext4_tree.py` on Linux for a small real ext4 regression.

The output contains `fixture.json`, the architecture-specific manifest and ext4 disk, provenance, and `witness.tar` with its pins. Separately record the emitted fixture, provenance and witness pin digests. The RC3 Engine and isolated runtime-only disks have both passed offline validation. The Engine fixture also passed the Windows native ARM64 witness.

## Windows verification

Run once per mode, serially, with a rebuilt private bundle and an existing private scratch root. Use the emitted pins for that mode and the known stock Docker CLI pin.

```powershell
python -B tests/docker/arm64/run.py --mode $mode --bundle $bundle --fixture "$media/fixture.json" `
  --fixture-sha256 $fixturePin --witness-pins-sha256 $witnessPin --docker $docker --docker-sha256 $dockerPin --scratch $scratch
```

The runner provisions the Engine or probes the isolated runtime using an independent `CHRIX_HOME` and suffixed named pipes. It checks Linux/ARM64 API 1.48 and the expected snapshotter, loads a pinned scratch image, rejects explicit Windows and `linux/amd64` platforms, and calls create, start, wait, logs and remove. Success requires the actual `aarch64` PID 1 witness with exit status 37. Receipts include endpoint identity, command outputs and teardown state. Compose, 9P, publication and snapshot/BuildKit capabilities need their separate guest acceptance once the two basic gates pass.
