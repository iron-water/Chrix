# Live host roundtrip: RW 9P + ports through real chrix.dll grants

status: current · 2026-12-22

Integration test for the live (snapshot / fork / restore) path with a real host 9P share and a
published port. It drives the real `chrixd` (`chrix daemon`) and the real `chrix.dll` internal
`LiveGrants.ApproveShare`/`BindShare` (by reflection, test trust boundary only) and touches only
one temporary root that it creates and removes itself.

## Run

```
python -B -u tests/live/host_roundtrip/run.py --cli <abs chrix.exe> --bundle <abs bundle> \
    [--arch amd64|arm64] [--ram 512] [--idle-seconds 15] [--prepare-only] [--keep] [--json]
```

* Build the two Linux probe binaries with `python -B tests/live/host_roundtrip/build_probe.py` after changing `guest_probe.c`. The launcher waits until the listener leaves the foreground process group. The driver verifies the default route and guest listener before requiring the Windows loopback response.
* When the host inherits a temporary directory under Windows, the fixture creates a private directory under the current user’s local app data. The product refuses shares under Windows.
* `--prepare-only` validates `--cli`/`--bundle`, builds the reflection helper and removes the temp
  root without starting a daemon (static check).
* `--keep` keeps the temp root (logs, helper build, private home) for debugging.
* Exit code 0 only if every step and the cleanup succeeded.

## Prerequisites

* Windows x64, non-elevated user session (the daemon refuses elevated sessions).
* `dotnet` 11 on `PATH` (builds `grant_share/`, ~5 s, empty NuGet feed, no packages).
* `--cli`: absolute path to `chrix.exe`.
* `--bundle`: absolute path to the read-only trusted package with `chrix.exe`, `chrix.dll`,
  `assets/amd64/manifest.json` (amd64) or `assets/manifest.json` (+ its `Initrd`/`Root`/`Blank` assets), `worker/`.
  **The `chrix.dll` must be the build that contains `Chrix.Product.LiveGrants`** — the frozen
  `.work/core-m1/final-package` reference does not; use the P1/G3 bundle (e.g.
  `.work/product-v1/g3/p1-bundle`).
* The daemon must declare `snapshots`, `liveFork`, `portForward` (and `arch.arm64` for
  `--arch arm64`); the test fails early with the missing capability list otherwise.
* No network beyond loopback: the only connections are to `127.0.0.1` ports the daemon published
  for the test's own machines, which a listener inside the guest opened.

## Minimal path

1. Temp root `%TEMP%\chrix-hostrt-<pid>-<rand>` (refused inside `%LOCALAPPDATA%\Chrix` or a
   caller `CHRIX_HOME`) with `home` (`CHRIX_HOME`), `share` (the host directory to grant),
   `tmp`, `mnt`, `stage`, `cache`, `logs`, `helper`.
2. Build `grant_share/GrantShare.csproj` (net11.0, reflection only, no compile-time chrix ref).
3. `chrix daemon --pipe chrix-hostrt-<pid>-<rand> --idle-seconds 15` with `CHRIX_HOME`,
   `CHRIX_PIPE`, `CHRIX_ASSETS=<bundle>/assets/amd64/manifest.json` (amd64) or `assets/manifest.json`, `CHRIX_RUNTIME=<bundle>/worker`,
   `CHRIX_MOUNT_ROOT`, `CHRIX_STAGE_ROOT`, `CHRIX_SHARED_CACHE`, `CHRIX_CACHE_PIPE`; a kill-on-close
   job object owns the daemon tree. Connect the Python SDK (`sdk/python/chrix.py`) to the private pipe.
4. `chrix create hostrt-parent trusted --arch A --ram R` through the CLI (daemon `cli.invoke`).
   The trusted profile is online by default (`--offline` is the opt-out); no `--share-*`,
   `--cache` or `--forward` is passed, so the machine gets a network device and **no custom grant**.
   (`--online` is not a CLI flag in this tree; `create trusted` without `--offline` is the online path.)
5. `machine.configure {name, live: true, expectedId}`.
6. `GrantShare --action grant`: loads the bundle's `chrix.dll`, calls `Workspace.Get(name)` then
   `LiveGrants.ApproveShare(instance, <temp share>, "/mnt/host", "rw")` and
   `LiveGrants.BindShare(...)` by reflection, and prints the grant reference plus
   `ListShares`/`ListPermissions`/`OpenForLaunch`. All authorization logic (path pinning, owner/ACL
   checks, volume+file identity, DPAPI-sealed registry) is the real product code; the helper only
   supplies the machine and directory this test created. It is not a product entrypoint.
7. `machine.start` → guest checks `/mnt/host` is a `9p` `rw` mount, writes guest→host and reads
   host→guest; a detached `sleep 900` (new session) is the live-process witness; a python listener
   on guest port 19091 is started; `port.publish {hostPort: 0, guestPort: 19091}` → probe
   `127.0.0.1:<port>` for `PONG:PING`; `port.list` shows exactly that publication.
8. `snapshot.checkpoint {tag, kind: "live"}` → `hot/<tag>/machine.json` must carry
   `shares == [{mode: "rw", guestPath: "/mnt/host", slot: 4, mountTag: "host", grantRef: <parent>}]`,
   `ports == [{tcp, 127.0.0.1, <parent port>, 19091}]`, `grants == []`; the parent stays running.
9. `snapshot.fork {name, target}` → live child: new `instanceId`, different boot id, tmpfs marker
   and the same `sleep` pid alive; `ListShares(child)` is a **fresh** `rw` grant for the same root;
   child `/mnt/host` writes land in the same host directory; `port.list(child) == []` (fork never
   inherits host listeners) and `port.publish` on the child yields a new host port ≠ parent's that
   answers `PONG:PING`; the parent is unaffected; `snapshot.list` still shows only the named tag.
10. `snapshot.restore {tag, target, onPortConflict: "allocate"}` while the parent still holds the
    port → restored child keeps guest port 19091 on an independent new host port ≠ parent's,
    answers `PONG:PING`, has its own fresh `rw` grant, writes `/mnt/host`, and still runs the
    checkpoint's `sleep` process.
11. Host replacement: rename `share` → `share-orig`, create a fresh empty `share` at the same path.
    `snapshot.checkpoint` (new tag), `snapshot.fork` and `snapshot.restore` must fail with
    `ConflictError` (-32005) and leave no directory/child/checkpoint; the parent's already-open
    9P anchor rejects creation with `ESTALE`; neither directory receives the file and the port still answers.
    Removing the replacement and renaming `share-orig` back makes `snapshot.fork` succeed again
    with a working `rw` 9P share.
12. Cleanup: stop + delete every child, `snapshot.drop`, delete the parent, verify
    `machine.list`/`snapshot.list` are empty, close the SDK, let the daemon idle out (else the
    job is terminated), check the daemon lease lock (`%LOCALAPPDATA%\Chrix\leases\<homeKey>.lock`)
    is released and remove the temp root (`--keep` keeps it).

## Files

* `run.py` — the test driver (isolated daemon, CLI, SDK calls, guest probes, cleanup).
* `grant_share/` — .NET 11 reflection helper (`ApproveShare`/`BindShare`/`ListShares`/`OpenForLaunch`).

## Limits

* Fork children intentionally receive no inherited host listeners (product rule); the test proves
  the child publishes its own independent port instead.
* Only the single `rw` `/mnt/host` share is granted; no egress, host commands, SHM or compute
  permissions are requested (the checkpoint must show `grants == []`).
* `--arch arm64` needs an arm64 bundle (`assets/manifest.json`) and a daemon declaring
  `arch.arm64`; `--ram` must be at least 48 MiB.
