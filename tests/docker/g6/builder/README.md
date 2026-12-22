# G6 isolated BuildKit build smoke

SPDX-License-Identifier: GPL-2.0-or-later

This directory adds a focused Windows-host smoke for the isolated BuildKit
builder path. It drives stock Docker CLI/Buildx and the legacy local tar upload
against an explicitly selected per-run `chrix-docker-<SID>-<suffix>` isolated
endpoint. It never selects or modifies the system Docker context or default
pipe.

## Inputs

- `--bundle`: a built Chrix runtime bundle containing `chrix.dll`,
  `chrix.runtimeconfig.json`, `chrix.deps.json`, `chrix-owner.exe`,
  `chrix-job.dll`, and `worker/` (`Chrix.Worker.exe`, `Chrix.Worker.dll`,
  runtime config/deps, `chrix-device-shim.dll`, `chrix-net.exe`).
- `--fixture`: an isolated fixture JSON that includes a pinned
  `builderManifest`/`builderManifestSha256` plus the runtime/kernel pins. The
  harness only derives a fresh `pipeSuffix` (and optional `--cpus`) in its own
  work directory; it does not rewrite the source fixture or pin values.
- `--cli-dir`: directory containing the stock `docker.exe` and
  `docker-buildx.exe`; both are hashed into `receipt.json`.
- `--work`: an empty/fresh directory. If omitted, a unique temporary directory
  is created. Every run uses separate `CHRIX_HOME`, `DOCKER_CONFIG`, guest
  temp/stage/cache/mount roots, and a unique pipe suffix.

## Run

```powershell
python -B -u tests/docker/g6/builder/smoke.py `
  --bundle <bundle> `
  --fixture <builder-fixture.json> `
  --cli-dir <stock-cli-dir> `
  --work <fresh-work-dir> `
  --seconds 510

python -B tests/docker/g6/builder/verify.py --work <fresh-work-dir>
```

Optional flags: `--negative` also requires a missing-`COPY` build to fail and
leave no tag; `--cpus 1|2` overrides the fixture's CPU count; `--keep-disks`
retains stopped guest disks for debugging (the default stops and reclaims them).

## What is checked

- `isolated verify` succeeds and the dedicated endpoint reports API 1.48.
- `/_ping` advertises `Builder-Version: 2`; the builder probe records the
  BuildKit version/revision and worker ID.
- Default `docker build` (Buildx `/grpc` + `/session`) and
  `DOCKER_BUILDKIT=0 docker build` (local tar) both build a deterministic
  `FROM scratch` image with `COPY marker /payload`.
- Both routes resolve two tags to one image and support lookup by RepoDigest.
- Each `docker image save` archive is checked in full: every
  `blobs/sha256/*` file matches its digest, the OCI layout/index manifest is
  consistent, the config and layer sizes match, and the layer tar contains the
  exact original `payload` bytes.
- Buildx and legacy must produce the same config digest and manifest digest.
- Owned isolated guests are stopped by exact placement name; `cleanup.log`
  records `exit=0`, `cleanup-state.json` records `backend=stopped`, and the
  default run reclaims disposable `home`, `stage`, `mount`, `cache`, and
  `temp` subdirectories while retaining logs, archives, and small machine
  receipts for `verify.py`.

`verify.py` performs the archive/OCI/layer checks again from the retained
`--work` directory without starting a guest or daemon. If `--bundle` and/or
`--cli-dir` are supplied it also re-hashes those assets against
`receipt.json`. It returns 0 only for a complete Buildx + legacy PASS receipt
with stopped owned machines.

## Validation record

The merged v326 runtime package and its separate builder fixture (buildId
`1bc9c0dbb363`, kernel
`bbd5965deb8a1c38e7ac7ec74a347597259923e64b943f24d5296ff13a57845a`) were run
with stock Docker CLI 29.10.2 and Buildx 0.39.1. Both routes passed with
config `sha256:6448a9448d8c5ae249e848876392e7543021b72de22b2c2bb59720adc66a01a5`
and AMD64 manifest
`sha256:84daa5cefdfc46c36bf3a1176df502b12fb98bd5d8f73a39702f721cdf944d02`;
the ISO builder carried bridge
`6359bacc29cf4798211be04ea799e1835272aa19caf113d7524e1f2a04fdbc0a` and the
EROFS differ enabled in `isolated-containerd.toml`. No generated disks or
binaries belong in this directory.
