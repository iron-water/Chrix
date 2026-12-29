# Local Python SDK (Machine API v1)

`chrix.py` is a zero-dependency Python 3.11+ SDK for the local Chrix daemon.
It speaks the **Machine API v1** JSON-RPC 2.0 contract
(`api/machine-v1/openrpc.json`) over a Windows named pipe and needs only the
Python standard library. It never launches `chrix.exe`, never speaks the
retired per-machine broker/MCP protocol, performs no networking and requires no
admin privilege or package installation.

The daemon (`chrix daemon`, owned by the product layer) is the single owner of
machine state. Start it separately with the CLI or GUI; the SDK only connects
to it.

## Connecting

The control pipe is a local, current-user-only, byte-mode named pipe:

- explicit `pipeName` argument wins (`MachineClient.connect("chrix-test-1")`);
- otherwise a non-blank `CHRIX_PIPE` is used verbatim (explicit isolation, no
  suffix), else `chrix-<current user SID>`;
- when `CHRIX_HOME` is non-empty, the default `chrix-<SID>` name gets
  `-<sha256 prefix>` appended exactly like the CLI and the other SDKs: the
  absolute canonical root is stripped of trailing slashes, uppercased, UTF-8
  encoded and hashed with SHA-256; the first 16 lowercase hex digits are used.
  `CHRIX_PIPE` and explicit pipe names are not suffixed.

Every connection starts with `initialize {major: 1}` and binds the returned
capabilities to that connection. `MachineClient` is thread-safe: calls may run
concurrently, responses are matched by id, and `events.item` notifications are
dispatched by subscription id.

```python
from chrix import MachineClient

with MachineClient.connect() as client:            # pipe_name=None -> default pipe
    print(client.major, sorted(client.capabilities))
    machine = client.machine_create("demo", cpus=2, ram_mib=512)
    client.machine_start("demo", expected_id=machine["instanceId"])
    code, out, err = client.exec_run(
        "demo", ["/bin/sh", "-c", "printf hello"], capture_stdout=True
    )
    assert (code, out, err) == (0, b"hello", b"")
    client.machine_stop("demo", expected_id=machine["instanceId"])
    client.machine_delete("demo", expected_id=machine["instanceId"])
```

Low-level `client.call(method, params)` reaches every Machine API method and
returns its `result` value. Typed helpers cover the P0 surface: `machine_*`,
`exec_run/exec_spawn/exec_wait/exec_signal/exec_cancel`, `pty_open/pty_resize/
pty_close`, `fs_stat/fs_list/fs_read/fs_write`, `snapshot_*`, `session_*`,
`shm_*`, `host_commands_*`, `guest_fetch`, `cli_invoke`, `mcp_open`,
`subscribe_events/events_query/events_configure`, `image_*`, `share_*`,
`port_*`, `permissions_*`, `fs_mount/fs_umount`, `wayland_*`, `metrics_get`,
`budget_*`, `replay_*`, `docker_*`.

### Repeated commands and incremental output

For an already running machine, `agent_exec.py` binds one `MachineClient`
connection to the instance from `machine.get`. Each `run` has its own argv,
working directory, execution ID, raw streams and optional cancellation event.
No shell process, environment changes or working directory carry over. The
adapter never spawns a CLI or a second daemon, and never retries a command.

```python
import sys
from agent_exec import AgentClient

with AgentClient.connect("demo") as agent:
    for path in ("/etc/os-release", "/proc/version"):
        code = agent.run(["/bin/cat", path], timeout_ms=10_000,
                         on_stdout=sys.stdout.buffer.write,
                         on_stderr=sys.stderr.buffer.write)
        if code:
            break
```

If you already own a connected `client`, `AgentClient(client, name,
expected_id=instance_id)` borrows it without taking ownership. Pass the
known child instance ID when binding after a fork. The binding is never
silently moved to a replacement with the same name. A broken transport or
unconfirmed cancellation can retire the binding; check `agent.closed` and
reconcile side effects before explicitly binding again. Cancelling via a
fresh `threading.Event` per command raises `Cancelled` only before dispatch
or after acknowledgement. If completion wins the race, the exit is real,
not an assumed cancellation. Always leave the context or call `close()`.

`MachineClient.exec_run` also accepts `on_stdout` and `on_stderr` directly.
Callbacks receive **bytes**, not lines, on separate reader threads. They can
run concurrently and must return promptly. A failed callback stops further
delivery on that stream, but the SDK drains it before reporting the error.
Use capture **or** a callback per output. A streamed output returns `b""` in
the normal result tuple; omitted outputs are not collected. These are
supervised foreground commands, not a way to leave background jobs running.

### Errors and cancellation

JSON-RPC error codes map to `RpcError` subclasses, all deriving from
`ChrixError`: `NotInitializedError` (-32001), `VersionMismatchError` (-32002),
`UnsupportedError` (-32003), `NotFoundError` (-32004), `ConflictError`
(-32005), `InvalidParamsError` (-32602), `InvalidRequestError` (-32600),
`MethodNotFoundError` (-32601), `ParseError` (-32700), `InternalError`
(-32603). Each exposes `.code`, `.message` and `.data`. Transport/framing
failures raise `ConnectionClosedError`, `ProtocolError`, `ChrixTimeout` or
`Cancelled`.

Client-side capability checks mirror `x-chrix-requires` and
`x-chrix-capability-conditions`: calling a method whose capability is not in
the handshake result raises `UnsupportedError(-32003)` before any side effect.
The daemon remains authoritative.

`exec_run(..., cancel=event)` / `Environment.execute(..., cancel=event)`
generate a fresh `executionId` and send `exec.cancel` on a secondary control
connection when the event is set (the contract fake serializes requests per
connection; `exec.cancel` is instance-bound, not connection-bound). The
operation settles with the daemon reply, streams are drained, and `Cancelled`
is raised when the cancel was acknowledged; the control connection stays
usable.

### Streams

```python
stream_id, stream = client.open_stream("download")   # connects the raw pipe
reader = threading.Thread(target=lambda: box.extend(stream.read()))
reader.start()
result = client.call("exec.run", {
    "name": "demo", "argv": ["/bin/echo", "hi"], "stdout": stream_id,
})
reader.join()
assert result == {"exit": 0} and bytes(box) == b"hi\n"
```

`open_stream(direction)` reserves the stream with `stream.open`, connects the
returned bare `pipeName` **before** returning, and yields `(streamId, RawStream)`.
Uploads end with client EOF (`stream.close()`); downloads end with server EOF
(`read_some()` returns `b""`). Streams are single-use and bound to the
connection that reserved them. `RawStream.write/read/read_some/close` are raw
bytes — no length header, JSON, Base64 or character conversion. A stream that
was never connected can be released with `client.stream_close(stream_id)`; a
connected reservation rejects `stream.close` with `-32005` (close the data end
instead).

### Notifications and events

```python
def on_notification(method, params):
    print(method, params)

client.add_notification_handler(on_notification)
with client.subscribe_events(name="demo") as sub:     # 32-hex subscriptionId + head cursor
    item = sub.get(timeout=5.0)                        # ordered events.item item
```

`subscribe_events(name=?, kinds=?, after=?)` registers the subscription and
buffers notifications that race ahead of the response, so no event is lost
between the response and registration. `EventSubscription.get(timeout)` /
iteration yield event items; `unsubscribe()`/`close()` call
`events.unsubscribe` and close the local queue. Notifications for other
connections are never delivered here.

## Runtime / Environment compatibility layer

`Runtime`, `Environment`, `ExecSession`, `Terminal`, `open_vm`, `ChrixError`
and `Cancelled` keep the old Python SDK shape but are backed by the Machine API
and the daemon pipe:

```python
from chrix import Runtime

with Runtime(pipe_name=None) as runtime:       # or Runtime.discover()
    env = runtime.create("example")
    with env.start():
        assert env.execute("printf hello; exit 7") == (7, "hello")
        env.create_file("/tmp/message", b"hello\x00")
        assert env.read_file("/tmp/message") == b"hello\x00"
    with env.start():
        assert env.read_file("/tmp/message") == b"hello\x00"
```

Mapping notes:

- `Runtime(bundle, home, expected_inventory_sha256, verify=..., arch=...)`
  accepts the legacy arguments for source compatibility, but **no bundle is
  read or verified** and **`chrix.exe` is never started**; machine state lives
  in the daemon. `pipe_name` selects an explicit pipe.
- `Runtime.create(name, ...)`: `ram` → `ramMiB`, `cpus`/`arch`/`image`/`live`
  are passed through; a non-default `distro` is used as the image when `image`
  is omitted. `profile`, `lightweight`, `offline` and `cache` have no Machine
  API v1 equivalent and are ignored.
- `Environment` binds its machine's `instanceId` and sends `expectedId` on
  every instance-bound call; a deleted/recreated machine with the same name is
  rejected with `ConflictError(-32005)` instead of being silently replaced.
- `env.start(...)` returns `self`; leaving a `with env.start()` context stops
  the machine (a handle from `Runtime.connect` never stops it on close).
  `ram`/`cpus` patch the stopped configuration before starting. Legacy broker
  options (`log_path`, `mode`, `safe_mode`, `shm`, `cpu_affinity`, `priority`,
  `cpu_cap_pct`, `large_pages`, `net_fast`, `admin_opt_in`, `shared_aot`) are
  accepted and ignored. `host_commands` callbacks are not representable on
  Machine API v1 and raise `NotSupportedError` (use `permissions.configure` and
  `hostCommands.*`).
- `env.execute(command, timeout=1..120)` runs `/bin/sh -c command` and returns
  `(exit, stdout_text)`; `env.run(path, args, cwd, stdin, timeout=1..120)`
  returns `(exit, stdout_bytes, stderr_bytes)` with the legacy limits (absolute
  paths, ≤64 args, ≤48 KiB stdin). Non-native `abi` raises `NotSupportedError`.
- `env.create_file(path, data)` refuses to overwrite (≤64 KiB, legacy limit);
  `env.read_file(path)` uses raw `fs.read` streams. `env.fs_*` expose the
  windowed/paginated forms.
- `env.terminal(columns, rows, argv=?)` opens `pty.open`; `exchange(data)` keeps
  the legacy `(accepted, output, exit_or_None)` shape (optional `wait=` polls),
  `close_stdin()` sends client EOF without closing the PTY, `resize()` updates
  the geometry and `close()` calls `pty.close`.
- `env.open_session()` uses `session.open/status/exec/run/close`; sessions are
  connection-bound leases. `executionId` is only sent when `cancel=` is used,
  because a daemon may reject cancellation by `executionId` for session
  operations with `-32003`; normal session calls work without it.
- `env.fetch(...)` uses `guest.fetch` with raw stdin/stdout streams and returns
  `{status, statusText, headers, body, text}`; bodies require POST/PUT/DELETE.
- `env.shm` maps to `shm.list/create/stat/read/write/close` (requires the `shm`
  capability and an authorized grant); `env.snapshot_*` and
  `env.checkpoint()/list_checkpoints()` map to `snapshot.*`.
- Legacy bundle/CLI surfaces (`Runtime.cli/popen/kernel_*/audit_*/template_*/
  branch_*/range_*`, `Environment.host_capabilities/revoke/slot_*/overlay_*/
  rollback/branch_*`) raise `NotSupportedError` instead of spawning
  `chrix.exe`. `open_vm(...)` creates and starts a machine through the daemon
  and owns its `Runtime` connection.

## Tests

`tests/sdk/python_machine.py` runs the same suite against the fake server
(default) and a real daemon pipe:

```powershell
python -B -u tests/sdk/python_machine.py                  # fake:all + reduced-capability fakes
python -B -u tests/sdk/python_machine.py --pipe default   # real daemon (chrix-<SID> + CHRIX_HOME suffix)
python -B -u tests/sdk/python_machine.py --pipe chrix-test-1 --filter exec
python -B -u tests/sdk/python_machine.py --json
```

Fake targets must not skip; tests whose capability is not declared by a real
daemon are reported as `skip` with the missing capability name. The suite
covers handshake/framing/error mapping, machine lifecycle and `expectedId`
guards, dual connections and concurrent calls, raw stream rules (unconnected,
attached, wrong direction, duplicate reference, single use, 1 MiB binaries),
exec streams/exit codes/timeouts/spawn/wait/signal/cancel, PTY, guest
filesystem, snapshots, events/notifications/backfill/pagination/retention
gaps, sessions, guest fetch, `cli.invoke`/`mcp.open`, shm/hostCommands, the
`Runtime`/`Environment` compatibility layer and client-side capability gating.

## Limitations

- The transport is Windows named pipes; other platforms fail at connect time.
- `sdk/python/machine_types.py` is generated by the shared codegen owner and is
  not required by this SDK; values are plain dicts/lists from `json`.
- Machine API v1 does not expose the legacy bundle/CLI-only features listed
  above; they raise `NotSupportedError` rather than silently succeeding.
- `host_commands` Python callbacks from the old SDK are not emulated.
- `Environment.create_file` keeps the legacy 64 KiB limit; use
  `client.fs_write` / `env.fs_write` for larger raw transfers.
