# Distributions, packages, services, and cross-ABI software

These commands run trusted Linux programs **inside Chrix**. Importing an image or starting a service does not enable networking or share a host directory. Never install a .deb/.apk you would not execute: its guest maintainer scripts are executable code, and the package manager is not a sandbox.

## Choose a real distribution

Ubuntu is still the default and still boots systemd. The optional reference images are the immutable ARM64 `alpine.erofs` and `debian.erofs` from [the fixed upstream release](https://github.com/pithings/unkernel/releases/tag/v0.3.0-261202-b033dc7). Obtain the images separately; the CLI performs no download. In the same non-elevated environment home:

```powershell
.\chrix.exe distro list
.\chrix.exe distro add alpine .\alpine.erofs
.\chrix.exe distro add debian .\debian.erofs
.\chrix.exe create work restricted --distro debian --offline
.\chrix.exe start work jit
# From another terminal:
.\chrix.exe run work -- /usr/bin/dpkg-query -W dpkg
.\chrix.exe shell work
.\chrix.exe stop work
```

Registration validates the fixed size and SHA-256 and copies bytes to the current user's registry. Every boot hashes its opened read-only base. Changing distributions **requires a new instance**; `configure` only changes grants. `fork`/`snapshot`/`restore`/`export`/`import` retain the base digest; register the same root at the destination first. Alpine and Debian use their original programs and package databases with the Chrix compatibility PID 1, not Ubuntu's systemd or the reference runtime's mount/TTY agent. Shell selects guest Bash, or `/bin/sh` on minimal Alpine. Current executable and initramfs must be a matched build.

## Manage a guest service

```powershell
.\chrix.exe service work define demo --autostart --cwd /tmp -- /bin/sh -c 'echo booted; exec sleep 900'
.\chrix.exe service work start demo
.\chrix.exe service work status demo
.\chrix.exe service work logs demo
.\chrix.exe service work restart demo
.\chrix.exe service work stop demo
.\chrix.exe service work remove demo
```

The supervisor is guest code with a guest-only root-owned Unix socket. It keeps literal argv/cwd, owns and reaps the actual foreground child and its process group, reports the program's status (including nonzero exits), refuses duplicate or invalid definitions and active removal, and keeps the last 8 KiB of merged output per service. Limit: 32 definitions per instance, 12 KiB per definition. `define` never starts a process; `--autostart` applies on the next guest/supervisor start. A previously stopped autostart service will start again then. There is no success marker based only on launching a binary and no undocumented `--restart-always` policy. This is not a replacement for systemd's full unit language.

## Install an explicitly supplied local package

`chrix pkg work install-local .\trusted.deb` uploads the file without overwriting any existing file, checks its SHA-256 in the guest, and invokes guest `dpkg --install`. A signed `.apk` uses guest `apk --no-network add`; an untrusted signing key is not automatically enrolled. Supply dependency packages first. No host package database or host binfmt setting is modified. The guest stage is removed after the operation if still reachable. CLI `upload`/`download` retain their existing limits.

## Optional amd64 and i386 programs inside the ARM64 guest

The opt-in `--abi amd64|i386` route uses a **real static ARM64 QEMU Linux-user binary executed by Chrix**, and unmodified target executables, dynamic loader and libraries. The Windows native amd64 G5 runner is a separate backend; kit success is **not** native x64 glibc completion. There is no WSL or host-QEMU fallback.

The Linux builder needs the frozen Ubuntu signed indexes (see `tests/oci/builder-inputs.sh`), Ubuntu 26.04 amd64 cloud root with its signed `SHA256SUMS`, Zig 0.16.0 and `fakeroot`/`e2fsprogs`. The builder checks both Ubuntu keyrings, archive digests and guest ELF identities; it does not install target packages on or execute target programs in the builder. Generate a new local-only kit:

```sh
python3 tools/chrix-compat-kit.py --bundle "$BUNDLE" --bundle-pin "$PIN" \
  --apt-cache "$G01_WORK/work/devkit-20261124" --cloud "$SIGNED_AMD64_INPUTS" \
  --cache "$DEB_CACHE" --out "$NEW_KIT" --zig "$ZIG" --download --deb
```

Drop `--download` after filling the cache for an offline rebuild. Either install the generated `chrix-linux-user-kit.deb` **inside** an existing compatible guest or point `CHRIX_ASSETS` at the generated, independently pinned `manifest.json` **when creating a fresh environment**. Do not overwrite an existing guest disk. Example after the kit is available:

```powershell
.\chrix.exe run work --abi amd64 -- /bin/dash -c 'printf "%s\n" "$1"' sh 'hello 64-bit'
.\chrix.exe run work --abi i386 -- /usr/bin/mawk 'BEGIN {print 6*7}'
```

`path` and `--cwd` for `--abi` are absolute **inside the target ABI root**. `/root/app` there is `/opt/chrix/abi/amd64/root/app` in the outer ARM64 guest. Each invocation creates a private guest mount namespace and uses a guest-only `binfmt_misc` handler; nested exec preserves argv[0] for multicall tools. The optional kit also registers a transparent guest handler on boot. For long jobs use `service define` with `/usr/local/lib/chrix/compat-run ISA /CWD /PROGRAM ...`. No host binfmt settings are changed. No arbitrary vendor JIT or threaded program support is implied. Use `--node /path/to/node-v26.14.0-linux-x64.tar.xz` when building the optional kit to include the upstream Node executable, its DSO dependencies from the signed Ubuntu cloud root, and npm scripts. [`amd64-node.py`](amd64-node.py) runs a real offline npm install and imports the installed package. This is not the native G5 Node or performance gate.

## Run a stock x86_64 musl root directly (no QEMU)

On the Linux builder, use the original [Alpine 3.24.4 x86_64 minirootfs](https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-minirootfs-3.24.4-x86_64.tar.gz), SHA-256 `cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012`. Chrix adds a small PID 1; no distribution executable or CPU feature is patched. Omit `--script` to boot its shell instead. This raw root is **volatile**, not a new persistent Windows distro profile.

```sh
python3 tools/chrix-amd64-alpine.py alpine-minirootfs-3.24.4-x86_64.tar.gz new.cpio --script tests/software/amd64-musl.sh
```

On Windows, supply the digest printed by the builder (not a digest supplied by an untrusted sender):

```powershell
.\chrix.exe boot .\new.cpio $imagePin 'console=hvc0 rdinit=/init' 256 interp --arch amd64 --offline
```

`musl.py` checks the actual aggregated lines, gzip round trip, child status `037`, machine `62`, and a clean zero-capability worker shutdown. Unknown x86 instructions still trap. For trusted bring-up only, adding `chrix.x64-decode=1` to the explicit boot cmdline logs the first unsupported instruction's RIP and the bytes consumed by its decoder, **not** a full memory dump. Leave it off by default.

Images, generated packages and running machines remain local. This source repository does not distribute the third-party executables or attest to release-license compliance.

### Install a real native-amd64 package from an offline repository

The helper can stage an explicitly supplied, hash-pinned Alpine index and packages **as input**, not preinstall them. Build with the same minirootfs and the following archived [Alpine v3.24/main/x86_64](https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/) bytes. Rolling `APKINDEX.tar.gz` may change; a different digest is not this reproduction.

```sh
python3 tools/chrix-amd64-alpine.py "$ROOT_TAR" jq.cpio --script tests/software/amd64-jq.sh \
  --apk-index 03a7180262a9b106df1a310fd74ebe204018a9da2a276d7ec29e0b6a7c6ea567 "$APKINDEX" \
  --apk 63bc58e20566fcf6215b9d2160a76af18def4f73c354dc8ea6d6004e0d0331ac jq-1.8.2-r0.apk \
  --apk 5860ef9fd15b8e675278483d1b05d0efd043450b9f1b618647cb1b4f43d53a06 oniguruma-6.9.10-r0.apk
```

Boot it with `--arch amd64 --offline` as above. The guest resolves the dependency, validates signatures with its own keyring, locks its database and runs the stock BusyBox trigger. `jq` must select names by regex, sum the data to 14, then reject invalid JSON before PID 1 reports the expected child status. No `--allow-untrusted`, `--no-scripts`, host package manager or QEMU is used here.

## Run native Ubuntu 26.04 amd64 environments directly (no QEMU, no WSL)

Dual-arch packages assembled with `--amd64-assets` include signed Ubuntu 26.04.1 amd64 assets alongside ARM64 (`assets/amd64/manifest.json`) and boot unmodified Ubuntu amd64 glibc 2.43 userland directly on the native x86-64 kernel and checked C# + fixed-leaf host-math engine:

```powershell
.\chrix.exe create work64 restricted --arch amd64 --offline
.\chrix.exe start work64 jit
# From another terminal:
.\chrix.exe run work64 -- /usr/bin/uname -m
.\chrix.exe run work64 -- /usr/bin/ldd --version
.\chrix.exe service work64 define demo --autostart -- /bin/sh -c 'echo ok; exec sleep 600'
.\chrix.exe stop work64
.\chrix.exe snapshot work64 clean
```

- Pass `--init systemd` to `start` to boot unmodified Ubuntu `/usr/lib/systemd/systemd` as PID 1 (default named amd64 environments use the lightweight Chrix supervisor PID 1 for faster startup; `--init systemd` starts full Ubuntu cloud-image systemd).
- `trusted` profile enables IPv4 networking (`192.168.127.1` gateway, `/etc/resolv.conf` auto-managed when not user-replaced, `host.chrix.internal` loopback alias), explicit `--share-ro`/`--share-rw` 9P host directory mounts, `--forward` loopback port publishing, and live `revoke share|network`.
- Rebuild native amd64 Ubuntu assets offline/verified on the Linux builder via `tools/chrix-ubuntu-amd64.py` and the frozen Preact/Vite/TypeScript/ESLint/esbuild workbench via `tools/chrix-native-workbench.py`. Verification harnesses: `tests/software/native-ubuntu.py`, `tests/software/native-lifecycle.py`, `tests/software/native-grants.py`, and `tests/software/native-systemd.py`. Note: native amd64 supports 1–8 vCPUs, is not cleared for untrusted workloads without an independent security review, and does not yet meet the complete G5 performance criteria.
