# P3: AMD64 Docker Engine fixture and acceptance

status: current · 2026-12-22

## Preparing pinned inputs offline

Use a disposable Linux builder and an operator-approved, read-only local Ubuntu
Resolute mirror (genuine `InRelease`, signed AMD64 indexes, `.deb` files). Do not
reuse ARM64 artifacts or pins from `../`. `resolute-20260423.json` records the
three exact core revisions, package digests/sizes, and the archive fingerprints
observed by `gpgv` and the AMD64 index checker from the existing local cache.
It is **signed metadata evidence**, not a verified set of package bytes and not
an approved installation recommendation. This checkout contains no engine
package archives or completed fixture. For an updated approved suite/snapshot,
repeat signature verification and independently select/pin those exact versions.

Use the uncompressed index signed paths below (or the corresponding compressed
signed names). Put the matched core packages and complete userspace dependencies
not supplied by the pinned base in `DEBS`. Include `iptables` and its nft runtime
libraries, libnftables, libseccomp, and any other required dependencies not
already present in the base. Do not run package scripts or install packages on
the builder. The builder extracts only matching archives; it does not resolve
or prove dependency closure. Guest startup is the separate runtime check.

```sh
python3 -B inputs.py --mirror "$MIRROR" --keyring "$KEYRING" --scratch "$SCRATCH" lock \
  --keyring-sha256 "$ARCHIVE_KEYRING_PIN" \
  --index "resolute=$RELEASE=main/binary-amd64/Packages=$MAIN" \
  --index "resolute=$RELEASE=universe/binary-amd64/Packages=$UNIVERSE" \
  --deb-dir "$DEBS" --version docker.io=29.1.3-0ubuntu4 \
  --version containerd=2.2.2-0ubuntu1 --version runc=1.4.0-0ubuntu1 \
  --output "$SCRATCH/engine-input-lock.json"
python3 -B inputs.py --mirror "$MIRROR" --keyring "$KEYRING" --scratch "$SCRATCH" verify \
  --lock "$SCRATCH/engine-input-lock.json" --lock-sha256 "$INPUT_LOCK_PIN"
python3 -B prepare.py --mirror "$MIRROR" --keyring "$KEYRING" \
  --lock "$SCRATCH/engine-input-lock.json" --lock-sha256 "$INPUT_LOCK_PIN" \
  --bundle "$BUNDLE" --inventory-sha256 "$BUNDLE_PIN" --assets-sha256 "$BASE_ASSETS_PIN" \
  --zig "$ZIG" --zig-sha256 "$ZIG_PIN" --out "$NEW_FIXTURE"
```

`SCRATCH` already exists; `NEW_FIXTURE` must not. Record reviewed input-lock,
trusted Zig 0.16.0 SDK, bundle inventory, and native AMD64 base manifest digests
independently before building. Require a matching `containers`-profile AMD64
kernel plus the bundle's corresponding base root and initrd. The output includes
an ext4 overlay/disk template, `manifest.json`, a static AMD64 workload, and
`engine-provenance.json`. Record the resulting manifest/provenance digests
independently before runtime use. mke2fs creates new filesystem metadata; the
procedure verifies identities and the input chain, not bit-for-bit identity
across independent filesystem creation. Keep the original fixture immutable;
start each machine with its own writable copy. No upstream service, package,
registry, Docker config, or host block device is modified by preparation.

## Integration handoff (owned by the daemon/worker maintainers)

1. **Daemon**: verify independent pins with `EngineAssetIdentity.Verify`, then
   select only the authorized amd64 engine instance/verified kernel/fixture.
   Boot it with the normal systemd/network profile plus `chrix.docker=1`.
   `docker-engine.sh` verifies cgroup2 and the guest address, binds `/docker-data`
   from ext4 `/dev/vdb` at `/var/lib/chrix-engine-data`, and starts its private
   containerd, dockerd and relay. No host Docker or TCP Docker API listener is
   started. The upstream guest API must include 1.48; P3 does not clamp it.
2. **Broker + worker**: `new EngineRelayBroker(instanceId, runId, daemonPid)`
   once per run, before the trusted guest bootstrap. Under the same generation's
   resource channel, advertise op **26** only for the bound worker, register
   guest vsock port **2:4045** only with that delegate, and invoke `Exchange`.
   Use the existing 4-byte little-endian request/reply size; body is 17 bytes
   plus at most 16 KiB data (`op:u8, session:u64le, flow:u32le, value:u32le`).
   Do not add a public RPC or an arbitrary socket/path input. Before making the
   binding current, run the fixed guest program `/usr/local/lib/chrix-docker/relay`
   with argv `--bootstrap-key-stdin`, feeding `CopyBootstrapKey()`'s 32 bytes and
   EOF (existing structured guest stdin can carry them); zero the temporary host
   copy. The guest writes `relay.key` in root-only tmpfs, not the persistent disk.
   Retire old brokers on stop/reset and never checkpoint their host streams.
   For a live fork reset vsock flows and install a new key in the child before
   its specific relay is usable; never change the parent's engine selection.
3. **P1**: wire `EngineBindingHost(EngineHostServices)` into
   `EngineEndpoint.Configure` and start `EngineEndpoint.RunAsync`. A binding
   supplies the exact authorized instance/run/broker PID and a private,
   per-instance plan directory. `OpenShare` must authorize current policy and
   mount the checked directory through 9P in the admitted mode before create;
   `CheckShare` and `RemoveShares` revalidate/revoke the same retained referent
   (never a path guessed from client input). The `/run/chrix-docker/shares/<tag>`
   names are guest aliases, not permission grants. `ReservePorts` holds real
   bound but unpublished sockets, authorizes fixed/selected concrete tuples and
   rolls back the batch; `Commit` publishes them only for the still-current
   generation. List/remove only the container's retained port ownership IDs.
   Do not substitute immediate `port.publish` or match a listener by an IP/port
   alone. Retire ports on broker exit, permissions change and failed restore.
   A fork must not inherit Windows sockets or auto-restore the parent's plans;
   use `AllowAutomaticRebind=false`, freshly authorize any explicit child
   publication, and reissue allowed share references instead of copying old ones.
4. **Discovery**: publish `dockerEngine` only when `EngineEndpoint.Available`;
   route engine `docker.containers` to `Handle`, merge `docker.endpoints` without
   merging P4 resource stores, and leave `docker.template.markReady` with P4.
   The user-scoped pipe rejects remote clients. The Windows server reads
   messages as byte fragments at the HTTP layer; true Win32 server byte-read
   silently lost the zero-length client write in the targeted probe. Use message
   read mode to preserve write EOF; the Docker client may read bytes as usual.

The staged P1 grant store currently allows prebound slot 4/tag `host` only, and
its RPC does not hot-attach. Its current port RPC immediately commits publication;
its Go helper already has reserve/commit, but the broker's owner-aware reservation
API still needs wiring. These are integration blockers, not permission to create
fallback bindings, silently downgrade the mount mode, or announce capabilities.

## Verification levels

* **Seconds, source-only:** build and run `EngineProbe/EngineProbe.csproj` with
  .NET 11 Release using an explicit scratch artifacts directory. Pass an existing
  scratch root as its sole runtime argument. It exercises actual local Windows
  public and broker named pipes, negotiation, HTTP/1.48, chunked build, h2c +
  native write EOF, create/start/stop/remove ordering, event rebind and no-rebind
  logic. Its guest/P1 owners are scripted; no actual `dockerd`, vsock transport,
  forwarded listener, 9P bind, checkpoint or CLI acceptance is implied. Check the
  guest C sources and shell separately with the approved Linux toolchain.
* **Actual, disposable engine:** authorize separate existing Windows `rw` and
  `ro` directories under a new scratch root; keep its `denied` directory
  ungranted. With independent fixture pins and verified provisioning, run
  `python -B smoke.py --docker <stock-docker.exe> --scratch <root> --fixture
  <pinned-fixture> --kernel <pinned-chrix-kernel.dll> --manifest-sha256 <pin>
  --provenance-sha256 <pin> --disposable-engine-confirmed`. Use stock Compose and
  Buildx. This builds a deterministic `scratch`-based workload offline, tests
  normal and forced 1.48, verifies actual loopback/stop/collision and rw/ro/denied
  binds and two-service DNS, then cleans up its project/container/image IDs.
  It retains redacted result/cleanup evidence in a fresh isolated Docker config.
  `client-smoke-pass-not-g5` is not a full G5 claim.
* **Full G5** (see `api/docker-v1/acceptance.json:21–38`): add the independently
  verified running build/asset identity, a pinned non-scratch base workload if
  required, guest relay 4045 evidence and cross-generation rejection; verify
  containers/volumes persist across real dockerd restart. The stock client
  smoke checks that registration and workloads preserve an existing selection
  in the private configuration. For live coexistence, add `--require-desktop`
  to `integration.py --smoke --runtime` on a machine running Docker Desktop
  with the local `desktop-linux` context. It reads the current selection,
  the local pipe and the Desktop engine identity before provisioning, while
  Chrix runs and after shutdown. It fails if the context is missing, the
  pipe is remote or any of these values changes. Checkpoint the live engine, fork an
  independently authorized child, verify in-guest services continue and writes
  are isolated, confirm the parent context is unchanged and the child has no
  inherited Windows listeners, then tear down. Keep the per-run build and hashes,
  versions/responses and cleanup outcomes; redact paths, grants and secrets.

`tools/docker/context.py` prints a plan by default. Registration explicitly
requires stock `docker.exe` and a **new** isolated config in disposable scratch;
it probes only named Chrix pipes before writing. Desktop present/unknown never
switches the selection. Absent switches only that scratch config to
`chrix-engine`. Existing Docker contexts and the default `docker_engine` pipe
are never changed by these tools.
