# Chrix browser runtime (software only)

This is **not** the Windows Node SDK in a web page. A dedicated Worker runs a real Linux kernel with Chrix's own wasm ARM64 interpreter, checked Sv48 MMU and per-CPU state. The browser boot checks a Chrix-specific export; tests require its instruction counter to advance. No Windows `chrix.exe`, WSL, remote daemon or physical peripheral is used. The development server can only serve the pinned files with static GET/HEAD requests on loopback.

**Reuse is explicit.** The kernel is relinked from the project's pinned linux-wasm kernel objects with `native/web/cpu.zig` instead of `libkwemu.a`. Instruction descriptions come from the same pinned A64 source as Chrix G2, not a complete competing VM. Local-asset assembly uses the JSPI/WASI host glue and compatible device/snapshot protocol from the pinned upstream `web.mjs`; it copies only JS modules, **never** the upstream kernel/CPU wasm. This backend currently interprets guest instructions; it does not claim upstream JIT throughput or reuse the Windows C# executable in a browser. See [attribution](../../native/web/NOTICE.md).

## Build and use

1. In the existing Linux build environment, prepare the G0.1 source/UP kernel objects, patched wasm-ld, Binaryen 133, Zig 0.16.0, and the pinned G1 cpio. Use new output directories. Building the optional SMP kernel uses the existing private LLVM-22 toolchain root (must contain empty `/src` and `/work` mountpoints), with no writes to the host toolchain or reference checkout.

   ```sh
   export ZIG=/absolute/path/to/zig
   bash tools/chrix-web-kernel.sh "$PINNED_SRC" "$NEW_UP_OUTPUT"
   # Optional, true two-vCPU Linux on shared wasm memory:
   bash tools/chrix-web-linux-smp.sh "$PINNED_SRC" "$PRIVATE_TOOLCHAIN_ROOTFS" "$NEW_LINUX_BUILD"
   CHRIX_WEB_LINUX_OBJECTS="$NEW_LINUX_BUILD/objects" \
     bash tools/chrix-web-kernel.sh "$PINNED_SRC" "$NEW_SMP_OUTPUT"
   ```

2. Prepare a **local-only** static runtime. Supply the kernel digests printed above, the fixed `alpine.erofs`, and `unkernel.tgz` from [the reference release](https://github.com/pithings/unkernel/releases/tag/v0.3.0-261202-b033dc7). No third-party binary, disk or snapshot is in this repo. `--smp` and `--smp-pin` are optional; a request for two CPUs without the matching kernel is refused, not silently downgraded.

   ```sh
   python3 tools/chrix-browser.py prepare --out "$NEW_STATIC_DIR" \
     --kernel "$NEW_UP_OUTPUT/chrix-web.wasm" --kernel-pin "$UP_PIN" \
     --smp "$NEW_SMP_OUTPUT/chrix-web.wasm" --smp-pin "$SMP_PIN" \
     --root "$ALPINE" --base "$G1_INITRD" --archive "$PINNED_TGZ" --zig "$ZIG"
   ```

3. To include the optional pinned Debian 13 ARM64 image, also pass `--debian /path/to/debian.erofs` to `prepare`. Each machine binds its disk and checkpoints to its distribution; use a new name to switch. From a machine with that prepared directory, `python tools/chrix-browser.py serve STATIC_DIR --pin INVENTORY_SHA256`. Open the printed loopback URL in a browser that supports JSPI and OPFS. **One, two or four** Linux vCPUs are selectable. Two/four require the SMP kernel and a cross-origin-isolated page; the server sets COOP/COEP. UP uses 128 MiB guest RAM, SMP uses 256 MiB. These are guest budgets, not host memory benchmarks. No protection overrides are needed. Touch layout is not a physical-mobile qualification.

The page provides a local shell with terminal input, Ctrl+C, explicit sync, cold boot and **Save running machine / Restore**. The data disk is saved in the origin-private file system for this browser profile and origin/port, not a host-shared filesystem. Keep the port and profile when reopening. Checkpoint commits use a bounded payload, SHA-256 and atomic manifest publication; a failure must not replace a previous checkpoint. Restore also checks the kernel/initrd/base identity, CPU count and disk generation. An old in-memory state cannot be restored over a modified disk. Clearing browser site data loses local machines. Snapshots can contain guest secrets: keep them local. This does **not** implement Windows-native PE/Fiber hot restore.

## Embed in a browser page

Serve `chrix.mjs` beside the prepared assets. Listen to `output` before boot to receive console data. `stop()` asks the shell for a normal shutdown (listen for `exit`); `close()` immediately releases the worker and is not a substitute for `sync()` or a committed snapshot.

```js
import {BrowserMachine} from './chrix.mjs';
const vm = new BrowserMachine();
vm.addEventListener('output', e => appendConsoleText(e.detail));
await vm.boot('project', {cpus: 1});
const r = await vm.run('/bin/sh', ['-c', 'cat; printf note >&2; exit 7'], {
  cwd: '/tmp', stdin: new Uint8Array([0, 255, 10]), timeout: 30
}); // code: 7; stdout and stderr are Uint8Arrays
await vm.createFile('/root/input', r.stdout); // never overwrite
const bytes = await vm.readFile('/root/input');
await vm.sync();
```

Guest RPC uses an ephemeral, worker-local AF_VSOCK connection; it is not bridged to the host. A fresh worker after restore must establish a fresh connection. Host input and output are bounded, with separate result streams, real program exit status, explicit cancellation, and no shell interpolation. `run()` accepts an `AbortSignal`. Persistent disk state is flushed by the guest; *running* memory state is saved only via `snapshot()` and resumed with `boot(name,{restore:true,cpus})`. These trusted-workload interfaces are not a security certification.

### Machine API subset handshake

`BrowserMachine` (and the Node `PortableMachine`) answer the Machine API v1 handshake with the subset
this Wasm backend actually provides; the direct methods above are unchanged:

```js
const vm = new BrowserMachine();
const { major, capabilities } = await vm.initialize({ major: 1 }); // {major:1, capabilities:[...]}
vm.supports('wasm.console');                                        // true in the browser, false in Node
```

`initialize({major})` rejects any major other than 1 with code `-32002`; `capabilities` and
`supports(name)` expose the same frozen list without constructing a Worker. The subset is
`arch.arm64`, `wasm.run`, `wasm.files`, `wasm.snapshot`, `wasm.guestHttp`, plus `wasm.browser` and
`wasm.console` (browser) or `wasm.portable` (Node). No named-pipe daemon capability (`guestFs`,
`snapshots`, `pty`, `liveFork`, `events`, ...) is claimed, so clients can tell from the handshake that
these machines do not implement the daemon method groups and must use the backend methods instead.

For larger files, `await vm.uploadFile('/root/new.dat', blob, {signal})` streams fixed-size frames and atomically publishes without replacing an existing guest file. `await vm.downloadFile('/root/new.dat', {writable, signal})` writes to a `WritableStream`; a failure aborts instead of committing it. Without `writable` it returns a Blob, limited to 64 MiB. Per-file protocol limit 1 GiB, subject to guest disk space; the default browser data disk is **16 MiB**, not 1 GiB. A live transfer prevents a checkpoint. The portable Node SDK uses the same methods. An in-place sink that cannot roll back earlier chunks is not an atomic destination.

The [real desktop-browser acceptance test](../../tests/browser/run.py) uses fresh headless profiles, page reloads, the installed browser executable and isolated local-only fixtures. Test-only receipt routes are not present on the product server.

## Guest HTTP, graphics and audio

- `vm.openHttp(8080).fetch('/index.html')` reads a **server running on that guest's loopback** over the guest agent. No host TCP port is opened. A handle supports `GET`, `HEAD` and binary `POST` (32 KiB request body, 60 KiB wire response, finite deadline), exposes status/content, rejects external URLs and does not follow redirects. `endpoint.revoke()` also cancels pending requests on that handle. `localHttp` in `boot()` is the *opposite* direction: an explicit table of bytes a Linux client can fetch from in-worker `.chrix.test` endpoints. Neither means public Internet access. The `--routes` regression requires a separately obtained [Alpine darkhttpd package](https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/darkhttpd-1.17-r0.apk) via `--httpd-apk`; guest `apk` verifies it offline.
- Select **Software display** for the guest framebuffer and evdev input; choose **Record guest PCM** to export guest-generated samples to WAV. Neither option requires microphone or camera permissions. GPU, physical output/capture and mobile device qualification are separate.
