# Real hostCommands callback test

`tests/host-callbacks/run.py` drives the real `chrixd` and the real `chrix.dll`
`LiveGrants.ApproveCallbacks(Instance, string[] commands, int pid)` (via a
reflection helper, test trust boundary only) to verify the Machine API
`hostCommands.*` callback path end to end.

## Usage

```powershell
# static preparation only: builds the helper, validates the fixture manifest
# and initrd (/chrix-host present), and probes chrix.dll for the reflected
# ApproveCallbacks signature and HostCallbacks type. No daemon is started.
python -B -u tests/host-callbacks/run.py --prepare-only `
    --cli  <private-copy>\chrix.exe --bundle <private-copy>

# real run against a private copy of the bundle (never the production bundle in place)
python -B -u tests/host-callbacks/run.py `
    --cli  <private-copy>\chrix.exe --bundle <private-copy> --json
```

All temporary files (private `CHRIX_HOME`, daemon logs, helper build, derived
fixture manifest) live under `.work/product-v1/host-callbacks/run-<id>/` and
are removed unless `--keep`. The bundle is read-only.

## What is exercised

1. `machine.create` in a private root, then reflection
   `LiveGrants.ApproveCallbacks(instance, ["ping=callback"], <this Python PID>)`.
2. `permissions.configure` binds the returned `hostCommands` grant reference;
   `hostCommands.list` reports `["ping"]`; `machine.start`.
3. Guest `/usr/local/bin/chrix-host ping <argv...>` (static guest helper over
   vsock 4041) with binary stdin. The host polls with the approved Python PID,
   checks `command/argv/cwd/stdinBytes` and the exact stdin byte stream, and
   replies with binary stdout/stderr and exit code; the guest helper must exit
   with that code and emit the exact bytes.
4. Authorization checks:
   - an unapproved host process (child Python with a different PID) cannot
     poll with the same `grantRef` (`-32004`) and cannot reply;
   - a second control connection from the same approved PID (same process)
     cannot reply to the first connection's claimed `callId` (`-32004`);
   - an unbound `grantRef` cannot poll (`-32004`);
   - the guest alias outside the grant (`other`) is denied with exit 126;
   - the claim is one-shot: a second reply and a fresh poll are rejected or
     empty, and all rejected attempts leave the original claim intact.
5. Shutdown release: while a callback is claimed (not replied), `machine.stop`
   makes reply and poll fail (`-32004`); after restart the old `callId` is
   still invalid and no stale callback is visible, while a fresh callback
   succeeds on the new run.

## Files

- `run.py` — driver (isolated daemon, SDK calls, assertions, cleanup).
- `approve_callbacks/` — .NET 11 reflection helper (`ApproveCallbacks`).
- `unapproved_client.py` — child-process probe for unapproved PID tests.
- `README.md` — this file.
