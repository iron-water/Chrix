# Local JavaScript SDK

Zero-dependency Node (22+, Windows x64) SDK for Chrix. `chrix.mjs` uses built-in Node modules only: no
`npm install`, no network grant, no WSL and no external daemon. The **Windows Node path speaks Machine API
v1 to chrixd over its named pipe** and never launches `chrix.exe`; `Runtime` / `Session` are the legacy
facade migrated onto the same client. [`PortableMachine`](portable.mjs) is the separate Wasm backend
(tested with Node 26.14.0) and is never a fallback for the native path.

The daemon must already be running (a CLI or GUI may start it on demand). The SDK does not start it.

## Machine API v1 client

```js
import { MachineClient } from './sdk/js/chrix.mjs';

const client = await MachineClient.connect();          // chrix-<SID>; explicit pipeName or CHRIX_PIPE overrides
console.log(client.major, client.capabilities);        // handshake: {major:1, capabilities:[...]}

await client.machine.create({ name: 'demo' });         // stopped machine, server-resolved defaults
await client.machine.start('demo');
try {
  const { exit, stdout, stderr } = await client.exec.run('demo', ['/usr/bin/sort'], {
    cwd: '/tmp', stdin: Buffer.from('beta\nalpha\n'), timeoutMs: 30000,
  });
  if (exit !== 0) throw new Error(stderr.toString());
  await client.fs.write('demo', '/root/sorted', stdout, { expectedBytes: stdout.length });
  const copy = await client.fs.read('demo', '/root/sorted');
  const health = await client.guest.fetch('demo', { port: 8080, path: '/health' }); // guest loopback only
} finally {
  await client.machine.stop('demo');
  await client.machine.delete('demo');
  await client.close();
}
```

### Pipe name

`MachineClient.connect({ pipeName?, env?, home? })` resolves the bare pipe name in this order, matching
the daemon/CLI ruling:

1. explicit `pipeName` option (a full `\\.\pipe\...` prefix is stripped);
2. non-blank `CHRIX_PIPE` environment variable;
3. `chrix-<SID>` for the current user, plus `-<suffix>` when `CHRIX_HOME` (or the `home` option) is
   non-blank. The suffix is the first 16 lowercase hex characters of
   `SHA-256(UTF8(upper(absolute root with trailing slashes removed)))` — for example `C:\chrix\home\`
   hashes the UTF-8 bytes of `C:\CHRIX\HOME`. `homePipeSuffix(home)` exports the same derivation.
   This matches `chrix daemon` (`Client.DefaultPipeName`): `CHRIX_PIPE` is used as-is, the home suffix
   is only appended to the `chrix-<SID>` default.

### Handshake, version and capabilities

The first frame on a connection must be `initialize {major:1}` -> `{major:1, capabilities:[...]}`
(`MachineClient.connect` does this unless `initialize:false` is passed). Any other call before it is
`-32001`; an unsupported major is `-32002`; a method, requested capability or architecture combination
that the server does not provide is `-32003`. `client.capabilities`, `client.supports(name)` and
`client.require(name)` expose the negotiated list, and the high-level helpers below refuse undeclared
capabilities locally with `-32003` (for example `arch.arm64` for `machine.create({arch:'arm64'})`,
`liveFork` for `live:true`, `execAsync` for `exec.spawn/wait/signal`, `guestFs`, `snapshots`, `pty`,
`guestFetch`, `shm`, `execSessions`, `events`, `kernelEvents`, `hostPermissions`). `client.call()` is the
raw JSON-RPC path and leaves capability checks to the server.

`client.call(method, params, {signal, timeout, id})` returns the method result or rejects with
`MachineError` (`code`, `message`, `data`, `method`). Params are by-name objects; batch is not accepted.
Control frames are a 4-byte little-endian length plus UTF-8 JSON, 1..262144 bytes.

### Namespaces

| namespace | methods |
| --- | --- |
| `machine` | `create`, `list`, `get(name,{expectedId})`, `configure`, `start`, `stop`, `delete` |
| `stream` | `open(direction)` (also top-level `openStream`), `close(streamId)` |
| `exec` | `run(name, argv, {stdin,cwd,timeoutMs,executionId,expectedId,signal})`, `shell(name, command, ...)`, `spawn`, `wait`, `cancel`, `signal` |
| `fs` | `stat`, `list(name, path, {cursor,limit})`, `read(name, path, {offsetBytes,lengthBytes})`, `write(name, path, data, {overwrite,expectedBytes})` |
| `guest` | `fetch(name, {port, path, method, body, timeoutMs})` |
| `snapshot` | `checkpoint`, `list`, `fork`, `restore`, `drop`, `tree` |
| `shm` | `list`, `create(name, region, sizeBytes, {writable})`, `stat`, `read`, `write`, `close` |
| `session` | `open`, `status`, `exec(name, sessionId, command)`, `run(name, sessionId, argv)`, `close` |
| `pty` | `open(name, {argv,cwd,cols,rows,timeoutMs})`, `resize`, `close` |
| `events` | `subscribe`, `unsubscribe`, `query`, `configure`; `client.onEvent((subscriptionId, item) => ...)` |
| `permissions` | `get`, `configure` |

Instance-bound calls accept `expectedId` (the `Machine.instanceId`); a stale value is `-32005` and
mutates nothing. `fs.read/write`, `shm.read/write`, `exec.run/shell`, `session.exec/run`, `pty.open` and
`guest.fetch` carry their payloads over raw single-use pipes — no Base64 in JSON frames, so multi-MiB
binaries round-trip byte-for-byte. The client connects the returned bare `pipeName` before sending the
operation, closes uploads with client EOF and reads downloads to server EOF, then checks the RPC result
against the byte count (`bytesRead` / `bytesWritten` / `bodyBytes`).

### Cancellation

Pass an `AbortSignal` to `exec.run`, `exec.shell`, `session.exec/run` or `spawn`. The helper uses the
given `executionId` (or generates one), sends `exec.cancel {name, executionId}` on the control connection
and, if the run has not settled ~300 ms later (a single-threaded control loop cannot read the cancel while
blocked in the run), opens a second control connection to send the same cancel — `executionId` is scoped
to the machine instance, not the connection. The aborted call rejects with `AbortError` (carrying
`exitCode` from the cancelled run, normally 143); the machine stays usable. A raw `call(method, params,
{signal})` only abandons the local wait and does not cancel server work. `exec.spawn` returns a handle
with `wait({timeoutMs, signal})`, `signal(signum)`, `cancel()`, `output()` and `close()`.

## Legacy Runtime / Session migration

`Runtime` and `Session` keep the documented call shapes but are implemented on `MachineClient`; they no
longer spawn `chrix.exe` or `chrix mcp` (the only child process in the module is `whoami` for the SID).

```js
import { Runtime } from './sdk/js/chrix.mjs';

const runtime = await Runtime.open({ pipeName, home, bundle, inventorySha256 }); // bundle+pin optional
await runtime.create('sdk-demo', { arch: 'amd64', cpus: 2, ramMiB: 512 });      // machine.create
const vm = await runtime.start('sdk-demo');                                     // machine.start; vm.close() stops it
try {
  const { code, stdout, stderr } = await vm.session.run('/usr/bin/sort', [], { stdin: Buffer.from('b\na\n') });
  await vm.session.createFile('/root/out', stdout);                             // refuses overwrite
  const attached = await runtime.connect('sdk-demo');                           // closing leaves it running
  await attached.close();
} finally { await vm.close(); }
```

- `runtime.connect(name)` / `vm.session`: `exec(command)` -> `{code, output}`, `run(path, args, {stdin,
  cwd, timeout, signal, abi})` -> `{code, stdout, stderr}`, `read`, `createFile` (64 KiB, no overwrite),
  `fetch(port, path, opts)`, `shm.{list,create,stat,read,write,close}`, `openExecSession`.
- `Runtime.open({bundle, inventorySha256})` still verifies the bundle inventory when both are given;
  `home` selects the `CHRIX_HOME` pipe suffix. `createVm()` creates and starts a machine in one call.
- **Removed (no Machine API v1 equivalent):** the bundle-CLI wrappers (`cli`, `hostInfo`,
  `recommendResources`, `flowControl`, `kernel*`, `audit*`, `template*`, `branch*`, `distro*`,
  `adminCacheStatus`, `checkpoint`, `rollback`) and the legacy MCP passthroughs (`Session.call/rpc/
  hostCapabilities/branch`, which reject with `MachineError -32003`). `hostCommands` callbacks are refused
  rather than faked: bind an existing `hostCommands` grant through `permissions.configure` and use
  `client.call('hostCommands.*')`.
- Legacy-only options (`profile`, `lightweight`, `offline`, `cache`, `mode`, `logPath`, `shm`, ...) have
  no Machine API v1 field and are ignored; the effective machine configuration is the `Machine` object
  returned by the server.

## Portable Wasm backend (Node)

[`PortableMachine`](portable.mjs) explicitly boots the local Chrix Wasm kernel in Node. It can cold boot
Alpine/Debian, use 1/2/4 vCPUs, run programs, open a bounded guest-loopback HTTP endpoint and
checkpoint/resume in a new **OS process**. See the [static-asset builder](../browser/README.md), then use
`node tools/chrix-portable.mjs run work --assets DIR --pin HASH --home NEW_HOME --cpus 4 --distro debian -- /usr/bin/dpkg-query -W dpkg`.
No local Windows daemon, installed Linux or remote server is needed on that execution path. The backends
do not share disk or checkpoint formats.

`PortableMachine` (and `BrowserMachine`) answer the same `initialize({major:1})` handshake with the
available subset: `capabilities` / `supports(name)` / `initialize()` declare `arch.arm64`, `wasm.run`,
`wasm.files`, `wasm.snapshot`, `wasm.guestHttp` and `wasm.portable` (or `wasm.browser`, plus
`wasm.console` in the browser). No named-pipe daemon capability (`guestFs`, `snapshots`, `pty`, `liveFork`,
...) is claimed; a wrong major is rejected with code `-32002`. The existing backend methods are unchanged.

Exchange ordinary files between the backends instead: `chrix-portable.mjs upload NAME [same options] -- HOST_FILE /root/new-file` or `download NAME [same options] -- /root/file NEW_HOST_FILE`. A transfer refuses existing destinations and is followed by guest shutdown. Host download publication uses a hard link within the chosen directory; a filesystem that cannot safely publish without replacement is refused, not overwritten. Uploads do not implicitly grant execution permission: use guest `chmod +x` only for an executable you trust.

## Contract script

`tests/sdk/machine.mjs` runs the same SDK suite against both targets (fake and real share one script):

```powershell
node tests/sdk/machine.mjs                      # fake: spawns tests/machine-v1/fake_server.py (all + zero capabilities)
node tests/sdk/machine.mjs --pipe chrix-test-1  # real chrixd pipe; capability-dependent cases skip when undeclared
node tests/sdk/machine.mjs --pipe default       # chrix-<SID>
node tests/sdk/machine.mjs --filter exec --json
```

It covers the handshake and error codes, pipe-name derivation, machine lifecycle and `expectedId`,
raw-pipe 1 MiB round-trips, `fs`, `exec` (streams, timeout 124, cancellation), `exec.spawn/wait/signal`,
`pty`, `session`, `snapshot`, `guest.fetch`, `shm`, `events` notifications, capability gating (including a
zero-capability fake), the legacy `Runtime`/`Session` facade and the Wasm subset handshake. The fake
fixture itself is documented in [`tests/machine-v1`](../../tests/machine-v1/README.md).
