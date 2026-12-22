# G6 official Testcontainers and Compose isolation tests

SPDX-License-Identifier: GPL-2.0-or-later

This directory is additive under `tests/docker/g6/`. It runs the unchanged
official Testcontainers Go modules (Postgres and Redis), a real Ryuk reaper
session and stock Docker Compose isolation checks against an explicitly
selected `chrix-docker-<SID>-<suffix>` isolated endpoint. It never uses or
changes the system Docker context or a host Docker daemon.

## Pinned inputs (`inputs.json`)

- Testcontainers Go `v0.39.0`, revision `da47f5d8e652a9a76d7adada8e37240044ce7424`
  (Go checksum database `h1:` sums for the root module and the `postgres` and
  `redis` submodules are recorded in `inputs.json`).
- Stock module tests selected unchanged:
  - `modules/postgres`: `-test.run=TestPostgres/Postgres`
  - `modules/redis`: `-test.run=TestIntegrationSetGet`
- Images (linux/amd64, Docker Hub official repositories, verified index ->
  platform manifest -> config -> every layer):
  - `library/postgres:15.2-alpine` manifest `sha256:07ec36ad2d5ab9250f38c8ef749239b662cf15d03c9ddb7167422edbbdf71156`
  - `library/redis:7` manifest `sha256:f8dada23a30c9fb17a076b41caffd5e0fa2f9cb8e8d4fbd6a433fff301b7a102`
  - `testcontainers/ryuk:0.13.0` manifest `sha256:9f74979cb9d95b5dd3f695e567cd5cd1806a006895d80fa9002a9e68f607f495`
  - `library/busybox:1.38.0` manifest `sha256:60b3536cdae28c42a469bc8291dbedbf721fee7507b4ddb0f6e1b8a79e88e339`
- Stock Windows clients reused from the existing `docker-assets/cli` cache
  after SHA-256 verification: Docker CLI `29.10.2`, Compose `5.8.1`.

## Prepared asset root (`--assets`)

`prepare.py` builds this layout in any fresh directory:

```
<assets>/clients/docker.exe, docker-compose.exe   stock clients
<assets>/images/{busybox,postgres,redis,ryuk}-amd64.oci.tar
<assets>/bin/postgres.test.exe, redis.test.exe, witness.exe
<assets>/go-tests.json, prepared-images.json, prepared-clients.json
<assets>/cache/                                   optional offline Go cache
```

Commands used to prepare the current tree (isolated cache, no host changes):

```
python -B -u tests/docker/g6/prepare.py --out <assets> --part all --direct \
  --assets-cache .work/product-v1/docker-assets \
  --go-proxy-cache <assets>/cache/proxy
# verify without network:
python -B -u tests/docker/g6/prepare.py --out <assets> --part all --offline \
  --assets-cache .work/product-v1/docker-assets
```

`prepare.py` verifies every downloaded descriptor, the OCI archive content
(manifest, config, layer DiffIDs), the Go module sums/revision and writes
receipts. `witness/` is a small separate Go module pinned to the same upstream
`v0.39.0` dependency set (see `witness/go.mod`/`go.sum`); it starts one stock
Testcontainers BusyBox container and one session-labelled volume, prints their
IDs, then exits without cleanup so the real Ryuk must retire them.

## Running

```
python -B -u tests/docker/g6/run.py \
  --assets <assets> \
  --bundle <built G6 bundle with chrix.dll and worker/> \
  --fixture <base isolated fixture.json with pinned absolute paths> \
  --work <fresh empty run directory> \
  --parts handshake,images,testcontainers,ryuk,compose \
  --modules postgres,redis \
  --ready-timeout 420 --test-timeout 900 --ryuk-timeout 90
```

`run.py` creates a fresh `CHRIX_HOME`, `DOCKER_CONFIG`, user home, temp
directory and unique pipe suffix. It derives `<work>/fixture.json` from
`--fixture`, overriding `pipeSuffix`, `ryukImages` (Ryuk manifest digest),
`templateImages` (Postgres manifest digest), `registries: []` and
`registryRedirectHosts: []`, and ensures a dynamic TCP port entry. It then
starts `dotnet <bundle>/chrix.dll daemon --pipe chrix-g6-<suffix>
--docker-isolated <derived fixture>` and waits for
`npipe:////./pipe/chrix-docker-<SID>-<suffix>`.

Parts:

- `handshake`: negotiated `/version` (no `DOCKER_API_VERSION`), explicit 1.48
  `info` (`Chrix isolated Linux`, driver `erofs`), raw pipe `/version`,
  `/containers/json?all=1`, `/networks`.
- `images`: `docker load` of all four OCI archives and `image inspect` by
  manifest digest (config digest/platform/RepoDigests verified).
- `smoke`: `--network none` BusyBox create/start/wait/logs canary (no CNI);
  isolates container runtime health from network/CNI failures.
- `testcontainers`: runs the unchanged compiled module tests with
  `DOCKER_HOST=<isolated pipe>`, `TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE=/var/run/docker.sock`
  (required so Ryuk's `/var/run/docker.sock` bind is recognized),
  `TESTCONTAINERS_HOST_OVERRIDE=127.0.0.1` and a fresh `USERPROFILE`/`HOME`.
  A background poller records Testcontainers containers, the real Ryuk reaper
  (`reaper_<sessionId>`, pinned image digest), the reported random host port
  and its reachability on `127.0.0.1`; after the process exits it waits for the
  reaper to prune and exit.
- `ryuk`: creates unrelated labelled container/network/volume, runs
  `witness.exe`, confirms the abandoned session container is running after
  exit, then requires the real Ryuk to retire the session container and volume
  while the unrelated resources survive.
- `compose`: stock `docker-compose.exe -p <project> -f compose.yaml`:
  `server` and `client` on the project default network, service-name DNS HTTP
  proof (`G6-COMPOSE-OK`), `private` service with `chrix.placement=container`
  and `network_mode: none` verified as per-container placement, and a second
  project that must not resolve or reach the first project. Both projects are
  torn down in `finally`.

`--parts` also accepts `smoke`. `--cpus N` overrides the derived fixture's
`cpus` (for example `--cpus 1` for low-load runs); `--keep-going` records a
part failure in `receipt.json` (`failures[]`) and continues with later parts.

All observations are written to `<work>/receipt.json` plus per-test logs; the
script keeps the run directory for evidence. Failures also record
`daemonStderrTail` for guest/runtime diagnostics.

`postgres_template.py` (separate template-reuse check) imports the helper API
from `run.py` (`DockerCli`, `derive_fixture`, `stop_daemon`,
`stop_owned_machines`, `wait_endpoint`, `write_json`, ...); keep those names
stable.

## G5 Docker Engine control driver (`g5_control.py`)

`g5_control.py` runs the same unchanged Testcontainers Postgres/Redis module
binaries against a disposable **G5 Docker Engine** machine as a control for the
G6 isolated result. It reads the G5 bundle/fixture and pins from
`g5/fixed-options.json`, verifies the manifest/provenance/kernel digests, and
keeps all state inside a fresh `--work` directory (no system Docker context or
default pipe is used):

```
python -B -u tests/docker/g6/g5_control.py --assets <assets> \
  --options .work/product-v1/g5/fixed-options.json --work <fresh dir> \
  --modules postgres,redis
```

It provisions the engine machine with the G5 profile (dynamic tcp/udp port
policy), starts a private `chrix-engine-probe-*` daemon (`--pipe
chrix-engine-probe-rpc-<token> --docker-engine <name>`), starts the machine,
creates `/var/run/docker.sock -> /run/chrix-docker/docker.sock` inside the
disposable guest (G5 dockerd only listens on `/run/chrix-docker/docker.sock`
and `EnginePolicy` reserves `/run/chrix-docker` against client binds), converts
the OCI archives to classic Docker archives (append `manifest.json`, fallback
uncompressed), loads the four pinned images, and runs the stock module tests
with the same Testcontainers env (`TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE=/var/run/docker.sock`,
`TESTCONTAINERS_HOST_OVERRIDE=127.0.0.1`). A poller captures workload container
state/logs during the test; on failure the machine is stopped and disks are
removed while logs and `receipt.json` are kept. `--kernel` can point at an
alternative kernel only when its SHA-256 matches the fixture provenance pin.

Verification status against `g5/fixed-options.json` (2026-12-22):

- provisioning, private engine endpoint, OCI->Docker archive conversion/load
  and image pin checks: pass (`runs/g5-control1..5`);
- stock **Redis** module: **PASS** on G5 engine, 40.8s (`runs/g5-control4`);
- stock **Postgres** module: workload exits 1 during wait; captured initdb log
  shows `FATAL: could not create shared memory segment: Function not
  implemented ... Failed system call was shmget(...)` (`runs/g5-control5`).
  The G5 fixed kernel (`a14ec4e...`) has `CONFIG_SYSVIPC=y` but lacks the
  shmget implementation that the newer `merge-v326/kernel` build added.
- Trial with the newer kernel (`bbd596...`) via an independent derived fixture
  failed to boot the G5 engine machine: `[start] phase=broker-exited`,
  `ConflictError: Guest did not become ready` (`runs/g5-control6`), so the G5
  release/kernel pairing needs an update from the main controller before the
  Postgres control run can pass.

## Real verification status (2026-12-22, g6-exec + iso-exec/fixture-single)

With `merge-v326/g6-exec` and `merge-v326/iso-exec/fixture-single.json`
(manifest `8a4105f1...`, provenance `1d1fc3c5...`, `--cpus 1`):

- **stock Postgres module: PASS** (`runs/exec-pg2`): exit 0 in 250s,
  mapped random port `65284` reported and reachable on localhost, real Ryuk
  `reaper_29f8357f...` observed (image config `b75bc7ce...`) and exited in
  50.4s, placement cleanup clean, daemon exit 0.
- Required harness detail: the stock `postgres_test.go:123` asserts the
  connection string contains `localhost`; `TESTCONTAINERS_HOST_OVERRIDE`
  must be `localhost` (or unset), not `127.0.0.1`. With `127.0.0.1` the
  container and wait pass but the assertion fails (`runs/exec-pg1`).
  `run.py` now sets `TESTCONTAINERS_HOST_OVERRIDE='localhost'`.
- `run.py` also keeps the main-tree poller/Ryuk timeout updates and the
  `startup failed:` fast-fail in `wait_endpoint`.
- Re-run command:
  `python -B -u tests/docker/g6/run.py --assets <assets> --bundle
  merge-v326/g6-exec --fixture merge-v326/iso-exec/fixture-single.json
  --work <fresh> --parts images,testcontainers --modules postgres --cpus 1
  --ready-timeout 480 --test-timeout 600 --ryuk-timeout 150`.

## Real verification status (2026-12-22, v326 bundle + iso-net / g6-net)

With `merge-v326/g6-net` and `merge-v326/iso-net/fixture.json`
(manifest `0931b23c...`, provenance `41d76e12...`, runtime script `ecb7...`):

- `runs/net-redis1` (19:32Z) / `runs/net-redis2` (19:46Z): stock Redis reaches
  reaper creation, then fails with `isolated Docker operation failed`
  (daemon stderr only `[docker-isolated] request failed: IOException`);
- `runs/net-diag1` (19:41Z, independent build of current main source with
  request exception logging): container create and reaper start succeed; the
  Testcontainers wait then fails with
  `internal check: container exec inspect: ... no such exec instance, host
  port waiting failed` after ~130s. Chain: Ryuk has no `/bin/sh`; `ctr tasks
  exec` exits 1 instead of 126/127; the wait loops; the reaper connection
  closes, Ryuk prunes/exits after 10s, AutoRemove removes the container and
  its exec records, so `execInspect` returns 404. This is the exec exit-code
  gap the main controller took over;
- from 19:48Z onward the probe endpoint no longer starts:
  `[live] phase=early-exit arch=amd64 restored=False` twice then
  `[docker-isolated] startup failed: IOException` (`runs/net-diag2`,
  `net-postgres1`, `net-postgres2`, `probe-net1`; the last fails in 18s).
  A control probe with the older bundle + prepared fixture succeeds
  (`runs/probe-old1`, 20:10Z) and `isolated verify` still passes for iso-net,
  so Postgres/Ryuk could not be exercised in this window (possibly concurrent
  isolated tests on the host).
- `run.py` `wait_endpoint` now fails fast when daemon stderr contains
  `startup failed:` instead of waiting the whole ready timeout.

## Real verification status (2026-12-22, v326 bundle + iso-ipc)

With `merge-v326/g6-ipc` and `merge-v326/iso-ipc/fixture.json`
(`--cpus 1`):

- `runs/ipc-redis1`: EROFS and guest IPC fixes confirmed (Redis and Ryuk
  multi-layer images import and create containers); start of the Ryuk reaper
  fails at guest CNI bridge setup:
  `iptables -t nat -C CNI-... ! -d 224.0.0.0/4 -j MASQUERADE -m comment ...`
  -> `iptables v1.8.11 (nf_tables): Chain 'MASQUERADE' does not exist`.
  The kernel has `CONFIG_NETFILTER_XT_TARGET_MASQUERADE=y`, `CONFIG_NFT_MASQ=y`
  and `CONFIG_NETFILTER_XT_MATCH_COMMENT=y`, but the guest overlay
  `/usr/lib/x86_64-linux-gnu/xtables/` contains only 7 libraries and lacks
  `libxt_MASQUERADE.so` (and `libxt_DNAT.so`/`libxt_NAT.so`/`libxt_SNAT.so`),
  so iptables-nft treats `MASQUERADE` as a chain name. The four missing files
  are present in `.work/product-v1/shadow/G6/.g6-fixture/inputs/.../xtables/`
  and need to be added to the builder `fixture-inputs` lock before rebuilding
  the iso fixture.
- Independent overlay patch (temporary copy, removed after the test): adding
  the four NAT libraries lets CNI bridge pass and reaches CNI `portmap`, which
  then needs `libxt_MARK.so`, `libxt_multiport.so` and `libxt_REDIRECT.so`
  (available in Ubuntu `iptables 1.8.11` under WSL, matching the guest).
  After adding those, bridge + portmap CNI succeed and the Ryuk container
  starts (`runs/xt-redis1`, `runs/xt-redis2`); its readiness wait then fails
  with `internal check: get state: ... no such container`.
- Root cause of that wait failure: the old iso-ipc guest script uses
  `nerdctl exec`, which maps any non-zero exit to 1 and prints a fatal log
  line; Ryuk (distroless, no `/bin/sh`) yields exit 1 instead of 126/127, so
  Testcontainers keeps retrying while Ryuk prunes/shuts down and auto-removes
  its container. Main tree `isolated-runtime.py` now has `exec_command` using
  `ctr tasks exec` (true exit codes) plus `network-config` / `network-link` /
  `publication` guest operations; the iso-ipc fixture still contains the older
  `afd462...` script, so the fixture must be rebuilt from the current source.
  Note the new `bridge_policy`/`publication` code still calls iptables
  `-j MASQUERADE` and `-j DNAT` (plus `-m conntrack`, already present), so the
  NAT libraries remain required.

## Earlier verification status (v326 bundle + iso-erofs)

With `merge-v326/g6-bundle` and `merge-v326/iso-erofs/fixture.json`
(`--cpus 1`), the multi-layer EROFS import fix was confirmed:

- `runs/erofs-a`: unchanged Redis module test and the real Ryuk reaper image
  are now imported and created successfully; start of the reaper container
  fails at guest CNI bridge setup (`iptables ... -m comment` ->
  `Extension comment revision 0 not supported, missing kernel module?`,
  daemon: `containerd rejected workload start`).
- `runs/erofs-b`: stock Compose 5.8.1 sends `GET /images/{ref}/json?manifests=1`
  (API 1.48) and the isolated route rejects the unknown query key with
  `501 unsupported query option`. See `compat/README.md` and
  `../product-compat-image-inspect-manifests.patch` for the one-line
  compatibility patch (independent copy only; not applied to mainline).
- `runs/compat-a`: with the independent compat bundle, Compose gets past image
  inspect, creates the project network and both `server` and `private`
  containers, then fails only at the same CNI iptables comment gap.
- `runs/v326-c`: `smoke` (`--network none` BusyBox create/start/wait/logs)
  passes, so container runtime, logs and wait work when CNI is bypassed.
- `runs/erofs-c`: `smoke` exec sub-check finds a product gap: non-zero
  `docker exec` returns exit code `1` instead of the command's `7` and
  appends nerdctl's fatal line to stderr (nerdctl 2.4.4 maps any non-zero
  command status to its own error); exit 0 paths are unaffected. Details in
  `compat/README.md`.
- Postgres: main controller reports `shmget ENOSYS` after the EROFS fix
  (guest kernel rebuild pending); earlier `runs/v326-e` showed the EROFS
  layer-2 `no such device` before that fix.

The remaining Ryuk/Compose blocker is guest kernel
`CONFIG_NETFILTER_XT_MATCH_COMMENT` (also `CONFIG_IP_NF_IPTABLES` /
`CONFIG_NF_TABLES_BRIDGE` are unset in the g5 kernel config); failed runs
still clean up their placement machines (`ownedMachineCleanup` exit 0).
Ryuk retirement and Compose DNS/cross-project/placement checks remain
unverified until those guest issues are fixed.

Earlier status with `shadow/G6/.g6-run/bundle` and
`.g6-fixture/prepared-psi/fixture.json` (manifest `378064bc...`):
`handshake`/`images`/`smoke` passed, multi-layer modules failed in guest
containerd EROFS snapshotter (`runs/v326-b`, `v326-e`), and bridge containers
failed with the same CNI `xt_comment` gap (`runs/v326-d`).

## Merge patch

`.work/product-v1/g6-tests/tests-docker-g6.patch` adds these files under
`tests/docker/g6/` (no existing upstream test file is modified).
