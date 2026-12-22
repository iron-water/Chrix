#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Trusted guest asset. Run only via the authenticated Chrix guest agent.

The loopback listener is one-shot, bounded and not a Docker endpoint. It consumes a
secret from inherited stdin (not argv). Untrusted container code never runs here;
container commands are argv values for the fixed namespace's actual Linux runtime.
"""
import os
import sys


def on_isolated_guest():
    if os.geteuid() != 0:
        return False
    with open('/proc/cmdline', 'rb') as cmdline:
        return b'chrix.isolated=1' in cmdline.read().split()


def launch():
    import socket

    nonce = sys.stdin.buffer.read(65).decode('ascii')
    if len(nonce) != 64 or any(ch not in '0123456789abcdef' for ch in nonce):
        raise ValueError('invalid private launch nonce')
    os.umask(0o077)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        if os.fork():
            print(listener.getsockname()[1], flush=True)
            os._exit(0)
        os.setsid()
        with open('/dev/null', 'r+b', buffering=0) as devnull:
            for fd in range(3):
                os.dup2(devnull.fileno(), fd)
        listener.settimeout(15)
        peer, _ = listener.accept()
        return peer, nonce


def authenticate(peer, nonce):
    import hmac
    import json
    import struct

    peer.settimeout(180)
    size = struct.unpack('!I', exact(peer, 4))[0]
    if not 1 <= size <= 262144:
        raise ValueError('invalid private request size')
    request = json.loads(exact(peer, size))
    if not isinstance(request, dict) or not isinstance(request.get('nonce'), str) or not hmac.compare_digest(request['nonce'], nonce):
        raise ValueError('invalid private request nonce')
    return request


def exact(stream, n):
    result = bytearray()
    while len(result) < n:
        block = stream.recv(n - len(result))
        if not block:
            raise EOFError('short private frame')
        result.extend(block)
    return bytes(result)


# Load operation modules in the worker after the launcher and probe handshake.
# Cold imports on ARM64 can outlast the transport handshake.
launch_session = None
launch_request = None
if __name__ == '__main__':
    if not on_isolated_guest():
        sys.exit(2)
    if sys.argv[1:] == ['launch']:
        try:
            launch_session, nonce = launch()
            launch_request = authenticate(launch_session, nonce)
            if launch_request.get('op') == 'probe':
                launch_session.sendall(b'\x04\0\0\0\0')  # Ready frame for the authenticated transport.
        except (EOFError, OSError, ValueError):
            os._exit(2)

import fcntl
import json
import pathlib
import re
import selectors
import socket
import stat
import struct
import subprocess

ROOT = pathlib.Path('/var/lib/chrix-isolated')
RUN = pathlib.Path('/run/chrix-isolated')
CTR = ['/usr/bin/ctr', '--address', '/run/containerd/containerd.sock', '--namespace', 'chrix-isolated']
CNI_CONFIG = pathlib.Path('/etc/cni/net.d')
NERD = ['/usr/bin/nerdctl', '--address', '/run/containerd/containerd.sock', '--namespace', 'chrix-isolated',
        '--data-root', str(ROOT / 'nerd'), '--cni-netconfpath', str(CNI_CONFIG), '--snapshotter', 'erofs']
BUILDKIT = '/run/buildkit/buildkitd.sock'
BUILD_BRIDGE = '/usr/bin/chrix-buildkit-bridge'
TOOLS = {'nerd': NERD}
NERD_VERBS = {'create', 'start', 'stop', 'kill', 'rm', 'logs', 'attach', 'exec', 'network', 'load', 'inspect'}
LIMIT = 4 << 30
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/root', 'LANG': 'C.UTF-8', 'GODEBUG': 'cpu.all=off'}


def guest_arch():
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(os.uname().machine)
    if arch is None:
        raise ValueError('unsupported isolated guest architecture')
    return arch


def import_command(args, archive):
    arch = guest_arch()
    if args != ([arch] if arch == 'arm64' else []):
        raise ValueError('image load architecture does not match the isolated guest')
    return CTR + ['images', 'import', '--local', '--snapshotter', 'erofs', '--platform', 'linux/' + arch, str(archive)]


def frame(stream, kind, data=b''):
    stream.sendall(struct.pack('!BI', kind, len(data)) + data)


def ident(value):
    if not re.fullmatch(r'[0-9a-f]{64}', value):
        raise ValueError('invalid resource identity')
    return value


def owned(path):
    directory = pathlib.Path(path)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError('invalid runtime state directory')
    st = directory.stat(follow_symlinks=False)
    if st.st_uid != 0 or st.st_mode & 0o022:
        raise ValueError('untrusted runtime state directory')
    return directory


def run(argv, **kwargs):
    return subprocess.run(argv, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          env=ENV, close_fds=True, timeout=30, **kwargs)


def atomic(path, contents, mode=0o600):
    import tempfile

    fd, stage = tempfile.mkstemp(dir=path.parent, prefix='.new-')
    try:
        with os.fdopen(fd, 'wb') as output:
            os.fchmod(output.fileno(), mode)
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        os.replace(stage, path)
    finally:
        if os.path.exists(stage):
            os.unlink(stage)


def result(stream, code, data=b'', *, ready=True):
    if stream is None:
        sys.stdout.buffer.write(data)
        return code
    if ready:
        frame(stream, 4)
    for at in range(0, len(data), 32768):
        frame(stream, 1, data[at:at+32768])
    frame(stream, 3, struct.pack('!i', code))


def inspect(stream, args):
    [target] = args
    name = 'cxi-' + ident(target)
    proc = run(NERD + ['inspect', name], stdout=subprocess.PIPE)
    if proc.returncode:
        # A failed inspect is NOT proof of absence (it could be a broken runtime).
        listing = run(NERD + ['ps', '--all', '--no-trunc', '--format', '{{.Names}}'], stdout=subprocess.PIPE)
        if listing.returncode:
            return result(stream, 1)
        names = {name.removeprefix('/') for name in listing.stdout.decode('utf-8', 'strict').splitlines()}
        return result(stream, 44 if name not in names else 1)
    docs = json.loads(proc.stdout)
    if not isinstance(docs, list) or len(docs) != 1 or docs[0].get('Name', '').lstrip('/') != name or \
            (docs[0].get('Config', {}).get('Labels') or {}).get('chrix-isolated.owner') != target:
        return result(stream, 1)
    item = docs[0]
    return result(stream, 0, json.dumps({'State': item['State'], 'NetworkSettings': item.get('NetworkSettings', {})}).encode())


def native_header(program):
    header = program.read(64)
    if len(header) != 64 or header[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<H', header, 18)[0] != 183:
        raise ValueError('isolated runtime component is not a native ARM64 executable')
    program.seek(0)


def probe(stream, args, *, transport_ready=False):
    arch = guest_arch()
    expected = ['/usr/local/lib/chrix/isolated-runtime.py', '/usr/bin/containerd', '/usr/bin/runc', '/usr/bin/nerdctl',
                '/usr/bin/buildctl', '/usr/bin/buildkitd', BUILD_BRIDGE]
    if len(args) not in (6, 7) or not all(args[:4]) or bool(args[4]) != bool(args[5]) or (len(args) == 7 and not all(args)):
        raise ValueError('insufficient pinned runtime inputs')
    for digest in filter(None, args):
        ident(digest)
    if stream is not None and not transport_ready:
        # A client must still wait for the hash and live server verdict.
        frame(stream, 4)
    try:
        code, data = probe_runtime(arch, expected, args)
    except ValueError:
        code, data = 2, b''
    except (OSError, subprocess.SubprocessError):
        code, data = 1, b''
    return result(stream, code, data, ready=False)


def probe_runtime(arch, expected, args):
    import hashlib

    sessions = len(args) == 7
    kit = ''
    if arch == 'arm64':
        with open('/usr/bin/ctr', 'rb') as program:
            native_header(program)
    for path, digest in zip(expected, args):
        if not digest:
            continue
        with open(path, 'rb') as data:
            if arch == 'arm64' and path != expected[0]:
                native_header(data)
            if hashlib.file_digest(data, 'sha256').hexdigest() != digest:
                raise ValueError('runtime asset digest mismatch')
    plugin = run(CTR + ['plugins', 'list'], stdout=subprocess.PIPE)
    erofs = any(row.split()[0:2] == [b'io.containerd.snapshotter.v1', b'erofs'] and row.split()[-1:] == [b'ok']
                for row in plugin.stdout.splitlines())
    executed = run(CTR + ['version'], stdout=subprocess.PIPE)
    if executed.returncode or plugin.returncode or not erofs:
        return 1, b''
    # The running server, not just the installed client binary, is part of the probe.
    _, sep, server = executed.stdout.partition(b'Server:')
    m = re.search(rb'^\s*Version:\s*(\S+)', server, re.MULTILINE)
    if not sep or m is None:
        return 1, b''
    runtime = m[1].decode('ascii')
    if sessions:
        # A successful gRPC query checks the server and its worker, as well as
        # exercising the pinned bridge on this guest before advertising h2c.
        report = subprocess.run([BUILD_BRIDGE, 'probe'], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, env=ENV, timeout=90)
        if report.returncode:
            return 1, b''
        identity = json.loads(report.stdout)
        kit = identity['version'] + ' ' + identity['revision']
    elif args[4]:
        v = run(['/usr/bin/buildctl', '--version'], stdout=subprocess.PIPE)
        workers = run(['/usr/bin/buildctl', '--addr', 'unix://' + BUILDKIT, 'debug', 'workers'], stdout=subprocess.PIPE)
        if v.returncode or workers.returncode or len(workers.stdout.splitlines()) < 2:
            return 1, b''
        kit = v.stdout.decode('utf-8').strip()
    return 0, json.dumps({'arch': arch, 'containerd': runtime, 'erofs': erofs, 'buildkit': kit,
                          'buildkitSessions': sessions}).encode()


def image_check(stream, args):
    [name, digest] = args
    if not re.fullmatch(r'chrix\.local/isolated/[0-9a-f]{64}:verified', name) or not re.fullmatch(r'sha256:[0-9a-f]{64}', digest):
        raise ValueError('invalid image identity')
    p = run(CTR + ['images', 'list'], stdout=subprocess.PIPE)
    if p.returncode:
        return result(stream, 1)
    rows = [row.split() for row in p.stdout.splitlines() if row.split()[:1] == [name.encode()]]
    if not rows:
        return result(stream, 44)
    return result(stream, 0 if len(rows) == 1 and rows[0][2:3] == [digest.encode()] else 1)


def health(stream, args):
    target, seconds, *command = args
    budget = int(seconds)
    if not command or not 1 <= budget <= 600:
        raise ValueError('invalid health command')
    # Exit 42 shows the in-container wrapper ran; OCI/setup failures are not health failures.
    argv = NERD + ['exec', '--', 'cxi-' + ident(target), '/bin/sh', '-c', '"$@"; test "$?" -eq 0 || exit 42', 'health', *command]
    try:
        code = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV, timeout=budget).returncode
    except subprocess.TimeoutExpired:
        code = 42
    return result(stream, 0 if code == 0 else 1 if code == 42 else 2)


def start_resize(identity, master, stopped):
    import termios
    import threading

    path = RUN / 'exec' / (ident(identity) + '.sock')
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        listener.bind(str(path)); listener.listen(2); listener.settimeout(0.2)
    except OSError:
        listener.close()
        return None  # Only the owner of the existing terminal may resize it.

    def serve_resize():
        try:
            while not stopped.is_set():
                try:
                    peer, _ = listener.accept()
                except TimeoutError:
                    continue
                with peer:
                    peer.settimeout(0.2)
                    try:
                        rows, cols = struct.unpack('!HH', exact(peer, 4))
                        if rows and cols:
                            fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0))
                            peer.sendall(b'\x01')
                    except (OSError, EOFError):
                        pass
        finally:
            listener.close()
            path.unlink(missing_ok=True)
    worker = threading.Thread(target=serve_resize, daemon=True)
    worker.start()
    return worker


def resize(stream, args):
    target, height, width = args
    path = RUN / 'exec' / (ident(target) + '.sock')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
        peer.settimeout(1)
        try:
            peer.connect(str(path))
            peer.sendall(struct.pack('!HH', int(height), int(width)))
            return result(stream, 0 if peer.recv(1) == b'\x01' else 1)
        except (FileNotFoundError, ConnectionRefusedError):
            return result(stream, 44)


def container_path(value):
    parts = value.split('/')[1:]
    if value != '/' and (not value.startswith('/') or any(p in ('', '.', '..') or any(ord(x) < 32 for x in p) for p in parts)):
        raise ValueError('invalid container path')
    return value


def archive_get(stream, args):
    from datetime import datetime, timezone

    target, path, mode = args
    command = NERD + ['exec', '--user', '0', '--', 'cxi-' + ident(target)]
    path = container_path(path)
    frame(stream, 4)
    p = run(command + ['/bin/sh', '-c', 'stat -c "%s %f %Y" -- "$1"', 'archive', path], stdout=subprocess.PIPE)
    if p.returncode:
        return frame(stream, 3, struct.pack('!i', 44))
    size, flags, modified = p.stdout.decode('ascii').strip().split()
    flags = int(flags, 16)
    filemode = flags & 0o777
    if stat.S_ISDIR(flags):
        filemode |= 1 << 31
    if stat.S_ISLNK(flags):
        filemode |= 1 << 27
    name = pathlib.PurePosixPath(path).name or '/'
    link = ''
    if stat.S_ISLNK(flags):
        linkout = run(command + ['/bin/sh', '-c', 'readlink -- "$1"', 'archive', path], stdout=subprocess.PIPE)
        if linkout.returncode:
            return frame(stream, 3, struct.pack('!i', 44))
        link = linkout.stdout.decode().removesuffix('\n')
    header = {'name': name, 'size': int(size), 'mode': filemode,
              'mtime': datetime.fromtimestamp(int(modified), timezone.utc).isoformat().replace('+00:00', 'Z'), 'linkTarget': link}
    frame(stream, 5, json.dumps(header, separators=(',', ':')).encode())
    if mode == 'stat':
        return frame(stream, 3, struct.pack('!i', 0))
    if mode != 'tar':
        raise ValueError('invalid archive mode')
    parent, base = (pathlib.PurePosixPath(path).parent.as_posix(), name) if path != '/' else ('/', '.')
    argv = command + ['/bin/sh', '-c', 'exec tar -cf - -C "$1" -- "$2"', 'archive', parent, base]
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV) as tar:
        try:
            while data := tar.stdout.read(32768):
                frame(stream, 1, data)
        finally:
            if tar.poll() is None:
                tar.stdout.close()
        return frame(stream, 3, struct.pack('!i', tar.wait(timeout=30)))


def archive_put(stream, args):
    import tarfile
    import tempfile

    target, path = args
    command = NERD + ['exec', '--user', '0', '--interactive', '--', 'cxi-' + ident(target)]
    path = container_path(path)
    frame(stream, 4)
    with tempfile.TemporaryDirectory(prefix='copy-', dir=ROOT) as tmp:
        payload = pathlib.Path(tmp) / 'payload.tar'
        read_input(stream, payload)
        # Pass a rewritten, bounded regular-file/directory archive rather than untrusted tar headers.
        normalized = pathlib.Path(tmp) / 'validated.tar'
        with tarfile.open(payload, 'r:*') as source, tarfile.open(normalized, 'w|') as output:
            count, total = 0, 0
            for item in source:
                count += 1
                total += item.size
                name = item.name.removeprefix('./').rstrip('/')
                if any(p in ('', '.', '..') for p in name.split('/')) or count > 100000 or total > LIMIT or not (item.isreg() or item.isdir()):
                    return frame(stream, 3, struct.pack('!i', 1))
                safe = tarfile.TarInfo(name)
                safe.type = tarfile.DIRTYPE if item.isdir() else tarfile.REGTYPE
                safe.size, safe.mode, safe.mtime = item.size, item.mode & 0o777, item.mtime
                output.addfile(safe, source.extractfile(item) if item.isreg() else None)
        with normalized.open('rb') as f:
            code = subprocess.run(command + ['/bin/sh', '-c', 'exec tar -xf - -C "$1"', 'archive', path],
                                  stdin=f, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV, timeout=120).returncode
        return frame(stream, 3, struct.pack('!i', code))


def absent_executable(root, command):
    # A failed OCI start has no process Wait status. Only report ENOENT when
    # it can be proved under the container's live root. Symlinks, PATH lookup
    # and ambiguous cases are left to the OCI runtime.
    parts = command.split('/')
    if not command.startswith('/') or any(p in ('', '.', '..') for p in parts[1:]):
        return False
    try:
        parent = os.open(root, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        for part in parts[1:-1]:
            child = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            os.close(parent)
            parent = child
        os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
        return False
    except FileNotFoundError:
        return True
    except OSError:
        return False
    finally:
        os.close(parent)


def exec_command(identity, args):
    # nerdctl wraps a non-zero exit in its own fatal diagnostic. ctr returns
    # containerd's Wait status directly. Never parse the workload's stderr.
    flags = ['--exec-id', ident(identity)]
    override_env = False
    i = 1
    while i < len(args) and args[i] != '--':
        option = args[i]
        if option == '-t':
            flags.append('--tty')
        elif option in ('--user', '--workdir') and i + 1 < len(args):
            i += 1
            flags.extend(['--cwd' if option == '--workdir' else '--user', args[i]])
        elif option == '--env' and i + 1 < len(args):
            override_env = True
            i += 1
        elif option != '-i':
            raise ValueError('invalid exec option')
        i += 1
    if i + 2 >= len(args) or not args[i+1].startswith('cxi-'):
        raise ValueError('missing private exec target')
    target = ident(args[i+1][4:])
    lookup = run(NERD + ['inspect', args[i+1]], stdout=subprocess.PIPE)
    docs = json.loads(lookup.stdout) if lookup.returncode == 0 else []
    if not isinstance(docs, list) or len(docs) != 1 or docs[0].get('Name', '').lstrip('/') != args[i+1] or \
            (docs[0].get('Config', {}).get('Labels') or {}).get('chrix-isolated.owner') != target:
        raise ValueError('exec target identity mismatch')
    state = docs[0]['State']
    pid = state.get('Pid', 0)
    if state.get('Running') and type(pid) is int and pid > 0 and absent_executable(f'/proc/{pid}/root', args[i+2]):
        return None
    # ctr v2.2 lacks an option to supply an OCI environment override.
    if override_env:
        return NERD + args
    return CTR + ['tasks', 'exec', *flags, '--', ident(docs[0]['Id']), *args[i+2:]]


def relay_program(stream, argv, with_tty=False, exec_id=None, receive=True, terminal_id=None):
    import pty
    import termios
    import threading
    import tty

    # A disconnected host reader must not signal a container/exec process. Close stdin, drain output, store the true exit.
    terminal = None
    resize_stop = threading.Event()
    resizer = None
    if with_tty:
        master, slave = pty.openpty()
        tty.setraw(slave)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 80, 0, 0))
        try:
            proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave,
                                    env=ENV, close_fds=True, start_new_session=True)
        finally:
            os.close(slave)
        terminal = os.fdopen(master, 'r+b', buffering=0)
        source = [(terminal, 1)]
        if terminal_id is not None:
            resizer = start_resize(terminal_id, master, resize_stop)
    else:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE if receive else subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=ENV, close_fds=True, start_new_session=True, bufsize=0)
        source = [(proc.stdout, 1), (proc.stderr, 2)]
    connected = True
    try:
        frame(stream, 4)
    except (TimeoutError, BrokenPipeError, ConnectionResetError):
        connected = False
    abandoned = threading.Event()

    def input_loop():
        output = terminal if with_tty else proc.stdin
        try:
            if connected and receive and output:
                while not resize_stop.is_set():
                    try:
                        data = stream.recv(32768)
                    except TimeoutError:
                        continue
                    if not data:
                        break
                    view = memoryview(data)
                    while view:
                        n = output.write(view)
                        if n is None or n <= 0:
                            raise BrokenPipeError('guest stdin closed')
                        view = view[n:]
            # A pty has no independent write half-close. An EOT is delivered to the terminal rather than closing its master.
            if output and with_tty and receive:
                output.write(b'\x04')
        except (OSError, ValueError):
            abandoned.set()
        finally:
            if output and not with_tty:
                output.close()

    t = threading.Thread(target=input_loop, daemon=True)
    t.start()
    try:
        with selectors.DefaultSelector() as selector:
            for file, kind in source:
                selector.register(file, selectors.EVENT_READ, kind)
            while selector.get_map():
                for key, _ in selector.select(0.5):
                    try:
                        data = os.read(key.fd, 32768)
                    except OSError:
                        data = b''
                    if not data:
                        selector.unregister(key.fileobj)
                    elif connected:
                        try:
                            frame(stream, key.data, data)
                        except OSError:
                            connected = False
                # A detached attach/log *client* may be retired without signaling the workload.
                if (not connected or abandoned.is_set()) and not exec_id and ('attach' in argv or 'logs' in argv):
                    proc.kill()
                    break
        code = proc.wait()
        code = 128 - code if code < 0 else code
        if exec_id:
            atomic(ROOT / 'exec' / exec_id, str(code).encode())
        if connected:
            frame(stream, 3, struct.pack('!i', code))
    finally:
        resize_stop.set()
        if resizer:
            resizer.join(1.5)
        if terminal:
            terminal.close()


def read_input(stream, output, max_bytes=LIMIT):
    total = 0
    with open(output, 'xb') as f:
        while data := stream.recv(32768):
            total += len(data)
            if total > max_bytes:
                raise ValueError('upload exceeds guest limit')
            f.write(data)


def builder(stream, args):
    import tarfile
    import tempfile

    # Options are already checked in chrixd; only a local tar is accepted by this entrypoint.
    if len(args) == 0 or args[0].startswith('/') or '..' in pathlib.PurePosixPath(args[0]).parts:
        raise ValueError('invalid build file')
    if [arg for arg in args[1:] if arg.startswith('platform=')] != ['platform=linux/' + guest_arch()]:
        raise ValueError('build platform does not match the isolated guest')
    frame(stream, 4)
    with tempfile.TemporaryDirectory(prefix='build-', dir=ROOT) as tmp:
        work = pathlib.Path(tmp)
        read_input(stream, work / 'context.tar')
        (work / 'context').mkdir()
        with tarfile.open(work / 'context.tar', 'r:*') as tar:
            total, count = 0, 0
            def filtered(member, dest):
                nonlocal total, count
                count += 1
                total += member.size
                if count > 200000 or total > LIMIT or member.name.startswith('/'):
                    raise ValueError('unsafe build context')
                return tarfile.data_filter(member, dest)
            tar.extractall(work / 'context', filter=filtered)
        dockerfile = work / 'context' / args[0]
        if not dockerfile.is_file() or not dockerfile.resolve().is_relative_to(work / 'context'):
            raise ValueError('build file outside context')
        artifact = work / 'image.tar'
        command = ['/usr/bin/buildctl', '--addr', 'unix://' + BUILDKIT, 'build', '--frontend', 'dockerfile.v0',
                   '--local', f'context={work}/context', '--local', f'dockerfile={dockerfile.parent}',
                   '--opt', 'filename=' + dockerfile.name, '--output', f'type=oci,dest={artifact}']
        for opt in args[1:]:
            if not opt.startswith(('build-arg:', 'label:', 'platform=', 'target=', 'no-cache=', 'image-resolve-mode=')):
                raise ValueError('unsupported build option')
            command.extend(['--opt', opt])
        code = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, env=ENV, timeout=900).returncode
        if code == 0 and artifact.is_file():
            with artifact.open('rb') as f:
                while data := f.read(32768):
                    frame(stream, 1, data)
        else:
            code = code or 1
        frame(stream, 3, struct.pack('!i', code))


def buildkit_bridge(stream, op, args):
    import tempfile

    session = op == 'buildkit-session'
    if len(args) != int(session) or not stat.S_ISSOCK(os.stat(BUILDKIT).st_mode):
        raise ValueError('private BuildKit worker unavailable')
    if session:
        metadata = args[0].encode('utf-8')
        if len(metadata) > 65536:
            raise ValueError('oversize BuildKit session metadata')
        # Keep metadata in an unnamed file until the helper reads it from stdin.
        with tempfile.TemporaryFile(dir=RUN) as file:
            file.write(metadata)
            file.seek(0)
            os.dup2(file.fileno(), 0)
    stream.setblocking(True)
    os.dup2(stream.fileno(), 3)
    os.set_inheritable(3, True)
    mode = 'session' if session else 'control'
    os.execve(BUILD_BRIDGE, [BUILD_BRIDGE, mode], ENV)


def ryuk(stream, args):
    [container] = args
    directory = owned(RUN / 'ryuk' / ident(container))
    path = directory / 'docker.sock'
    with (directory / 'relay.lock').open('a+b') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if path.exists():
            if not stat.S_ISSOCK(path.lstat().st_mode):
                raise ValueError('unexpected socket object')
            path.unlink()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            try:
                listener.bind(str(path)); listener.listen(8); listener.settimeout(0.5)
                os.chmod(path, 0o666)  # its parent directory only enters this pinned Ryuk's mount namespace
                frame(stream, 4)
                ryuk_connections(stream, listener)
            finally:
                path.unlink(missing_ok=True)


def ryuk_connections(host, listener):
    import threading

    host.settimeout(None)
    peers = {}
    gate, writes = threading.Lock(), threading.Lock()
    done = threading.Event()

    def send(kind, conn, data=b''):
        with writes:
            frame(host, 5, struct.pack('!BI', kind, conn) + data)

    def release(key):
        with gate:
            peer = peers.pop(key, None)
        if peer is not None:
            try:
                peer.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            peer.close()

    def from_host():
        try:
            while not done.is_set():
                kind, conn, n = struct.unpack('!BII', exact(host, 9))
                if conn == 0 or kind not in (1, 2) or n > 32768 or (kind == 2 and n):
                    return
                data = exact(host, n)
                with gate:
                    peer = peers.get(conn)
                if peer is None:
                    continue
                if kind == 2:
                    release(conn)
                else:
                    try:
                        peer.sendall(data)
                    except OSError:
                        release(conn)
        except (OSError, EOFError):
            pass
        finally:
            done.set()

    def from_local(peer, key):
        try:
            while not done.is_set():
                try:
                    data = peer.recv(32768)
                except TimeoutError:
                    continue
                if not data:
                    break
                send(2, key, data)
        except OSError:
            pass
        finally:
            try:
                send(3, key)
            except OSError:
                done.set()
            release(key)

    remote = threading.Thread(target=from_host, daemon=True)
    remote.start()
    counter = 0
    try:
        while not done.is_set():
            try:
                peer, _ = listener.accept()
            except TimeoutError:
                continue
            with gate:
                if len(peers) >= 8:
                    peer.close()
                    continue
                counter += 1
                if counter > 0xffffffff:
                    peer.close()
                    break
                key = counter
                peers[key] = peer
            peer.settimeout(2)
            send(1, key)
            threading.Thread(target=from_local, args=(peer, key), daemon=True).start()
    finally:
        done.set()
        with gate:
            remaining = list(peers)
        for key in remaining:
            release(key)
        try:
            host.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        remote.join(1)


def bridge_name(net):
    import hashlib

    if not re.fullmatch(r'cx-[0-9a-f]{20}', net):
        raise ValueError('invalid network identity')
    # nerdctl's bridge driver derives this interface from the fixed CNI network name.
    return 'br-' + hashlib.sha256(net.encode('ascii')).hexdigest()[:12]


def network_config(stream, args):
    [net] = args
    bridge = bridge_name(net)
    path = CNI_CONFIG / 'chrix-isolated' / ('nerdctl-' + net + '.conflist')
    config = json.loads(path.read_bytes())
    plugin, *rest = config['plugins']
    if config['name'] != net or plugin.get('type') != 'bridge' or plugin.get('bridge') != bridge:
        raise ValueError('unexpected generated CNI config')
    # The pinned kernel supplies IPv4 NAT and conntrack. Keep policy tied to
    # this bridge and each admitted publication rather than CNI's generic rules.
    if plugin.get('ipMasq') or any(p.get('type') in ('portmap', 'firewall') for p in rest):
        plugin['ipMasq'] = False
        config['plugins'] = [plugin, *(p for p in rest if p.get('type') not in ('portmap', 'firewall'))]
        atomic(path, json.dumps(config, indent=2).encode())
    return result(stream, 0)


def bridge_setup(net):
    bridge = bridge_name(net)
    gate = RUN / ('bridge-' + net + '.lock')
    with gate.open('a+b') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        probe = pathlib.Path('/sys/class/net') / bridge
        if not probe.exists():
            run(['/usr/sbin/ip', 'link', 'add', bridge, 'type', 'bridge'], check=True)
        if not (probe / 'bridge').is_dir():
            raise ValueError('unexpected CNI interface type')
        run(['/usr/sbin/ip', 'link', 'set', 'dev', bridge, 'up'], check=True)
        return bridge


def uplink():
    data = run(['/usr/sbin/ip', '-j', '-4', 'address', 'show', 'to', '192.168.127.2/32'],
               stdout=subprocess.PIPE, check=True)
    candidates = json.loads(data.stdout)
    if len(candidates) != 1:
        raise ValueError('private guest IPv4 uplink is unavailable')
    name = candidates[0]['ifname']
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', name):
        raise ValueError('invalid private network interface')
    return name


def firewall(table, *args):
    return subprocess.run(['/usr/sbin/iptables', '--wait', '5', '-t', table, *args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV, close_fds=True, timeout=12)


def firewall_rule(table, chain, args):
    if firewall(table, '-C', chain, *args).returncode:
        added = firewall(table, '-A', chain, *args)
        if added.returncode:
            raise OSError('guest kernel rejected a private forwarding rule: ' + added.stderr.decode('utf-8', 'replace').strip())


def bridge_policy(bridge, net, internal):
    chain = 'CXB-' + bridge[3:]
    outside = uplink()
    if firewall('filter', '-N', chain).returncode and firewall('filter', '-S', chain).returncode:
        raise OSError('guest kernel rejected a private bridge policy')
    firewall_rule('filter', chain, ['-i', bridge, '-o', bridge, '-j', 'ACCEPT'])
    if not internal:
        firewall_rule('filter', chain, ['-i', bridge, '-o', outside, '-s', str(net), '-j', 'ACCEPT'])
        firewall_rule('nat', 'POSTROUTING', ['-s', str(net), '-o', outside, '-j', 'MASQUERADE'])
    states = 'DNAT' if internal else 'ESTABLISHED,RELATED,DNAT'
    firewall_rule('filter', chain, ['-i', outside, '-o', bridge, '-d', str(net), '-m', 'conntrack', '--ctstate', states, '-j', 'ACCEPT'])
    firewall_rule('filter', chain, ['-i', bridge, '-j', 'DROP'])
    firewall_rule('filter', chain, ['-o', bridge, '-j', 'DROP'])
    firewall_rule('filter', 'FORWARD', ['-j', chain])
    pathlib.Path('/proc/sys/net/ipv4/ip_forward').write_text('1\n')


def publication(stream, args):
    import ipaddress

    action, owner, *specs = args
    chain = 'CXP-' + ident(owner)[:20]
    if action == 'remove':
        if specs:
            raise ValueError('invalid publication release')
        firewall('nat', '-D', 'PREROUTING', '-j', chain)
        if firewall('nat', '-S', chain).returncode == 0:
            if firewall('nat', '-F', chain).returncode or firewall('nat', '-X', chain).returncode:
                raise OSError('guest publication could not be revoked')
        return result(stream, 0)
    if action != 'install' or not 2 <= len(specs) <= 65:
        raise ValueError('invalid publication plan')
    endpoint, *ports = specs
    address = ipaddress.IPv4Address(endpoint)
    if address not in ipaddress.IPv4Network('10.0.0.0/8') or not ports:
        raise ValueError('invalid private publication target')
    entries = []
    for spec in ports:
        protocol, guest, container = spec.split(':')
        if protocol not in ('tcp', 'udp') or not (1024 <= int(guest) <= 65535 and 1 <= int(container) <= 65535):
            raise ValueError('invalid private publication port')
        entries.append((protocol, int(guest), int(container)))
    outside = uplink()
    if firewall('nat', '-N', chain).returncode and firewall('nat', '-S', chain).returncode:
        raise OSError('guest kernel rejected a private publication')
    for protocol, guest, container in entries:
        firewall_rule('nat', chain, ['-i', outside, '-d', '192.168.127.2', '-p', protocol, '--dport', str(guest),
                                     '-j', 'DNAT', '--to-destination', f'{address}:{container}'])
    firewall_rule('nat', 'PREROUTING', ['-j', chain])
    return result(stream, 0)


def network_link(stream, args):
    [net] = args
    bridge = bridge_setup(net)
    # The nonpersistent TAP is destroyed when its only descriptor closes. This
    # guest process owns it for exactly the lifetime of the private broker stream.
    device = os.open('/dev/net/tun', os.O_RDWR | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        name = 'tx-' + bridge[3:]
        fcntl.ioctl(device, 0x400454ca, struct.pack('16sH22x', name.encode('ascii'), 0x1002))  # TUNSETIFF, IFF_TAP | IFF_NO_PI
        run(['/usr/sbin/ip', 'link', 'set', 'dev', name, 'master', bridge, 'up'], check=True)
        stream.settimeout(8)
        frame(stream, 4)
        with selectors.DefaultSelector() as selector:
            selector.register(device, selectors.EVENT_READ)
            selector.register(stream, selectors.EVENT_READ)
            while True:
                for key, _ in selector.select():
                    if key.fileobj is stream:
                        length = struct.unpack('!H', exact(stream, 2))[0]
                        if not 34 <= length <= 1514:
                            raise ValueError('invalid peer Ethernet frame length')
                        packet = exact(stream, length)
                        try:
                            os.write(device, packet)
                        except BlockingIOError:
                            pass
                    else:
                        try:
                            packet = os.read(device, 1515)
                        except BlockingIOError:
                            continue
                        if 34 <= len(packet) <= 1514:
                            frame(stream, 5, packet)
    finally:
        os.close(device)


def dns(stream, args):
    import ipaddress

    net, gateway, prefix, internal, *records = args
    if prefix not in ('16', '24') or internal not in ('true', 'false'):
        raise ValueError('invalid private DNS network')
    segment = ipaddress.IPv4Interface(gateway + '/' + prefix)
    bridge = bridge_setup(net)
    # Internal networks deliberately have no CNI gateway route; the on-link
    # DNS address must still exist. It also lets the first process resolve peers.
    run(['/usr/sbin/ip', 'addr', 'replace', str(segment), 'dev', bridge], check=True)
    bridge_policy(bridge, segment.network, internal == 'true')
    lines = []
    for record in records:
        ip, alias = record.split('=', 1)
        if ipaddress.IPv4Address(ip) not in segment.network:
            raise ValueError('DNS record is outside its network')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', alias):
            raise ValueError('invalid alias')
        lines.append(ip + ' ' + alias)
    dns_root = pathlib.Path('/run/chrix-isolated-dns')
    dns_root.mkdir(mode=0o755, exist_ok=True)
    owned(dns_root)
    dns_root.chmod(0o755)
    hosts = dns_root / ('dns-' + net + '.hosts')
    config = RUN / ('dns-' + net + '.conf')
    pid = RUN / ('dns-' + net + '.pid')
    with (RUN / ('dns-' + net + '.lock')).open('a+b') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        atomic(hosts, ('\n'.join(sorted(set(lines))) + '\n').encode(), mode=0o644)
        # A guest may participate in several networks, each with its own DNS records.
        text = f'bind-dynamic\nlisten-address={gateway}\nexcept-interface=lo\nno-hosts\ndomain-needed\naddn-hosts={hosts}\npid-file={pid}\ncache-size=0\n'
        if internal == 'true':
            text += 'no-resolv\n'
        atomic(config, text.encode())
        if pid.exists():
            process = int(pid.read_text())
            exe = pathlib.Path(f'/proc/{process}/exe')
            argv = pathlib.Path(f'/proc/{process}/cmdline')
            if exe.exists() and exe.resolve().name == 'dnsmasq' and f'--conf-file={config}'.encode() in argv.read_bytes().split(b'\0'):
                os.kill(process, 1)
                return result(stream, 0)
            pid.unlink(missing_ok=True)
        return result(stream, run(['/usr/sbin/dnsmasq', f'--conf-file={config}']).returncode)


def dispatch(stream, request, *, transport_ready=False):
    op, args = request['op'], request['args']
    if not isinstance(args, list) or len(args) > 2048 or not all(isinstance(v, str) and '\0' not in v for v in args):
        raise ValueError('invalid guest arguments')
    if op in TOOLS:
        if not args or args[0] not in NERD_VERBS or args[0] == 'load':
            raise ValueError('unsupported runtime command')
        return relay_program(stream, [*TOOLS[op], *args], False, receive=False)
    if op == 'inspect':
        return inspect(stream, args)
    if op == 'probe':
        return probe(stream, args, transport_ready=transport_ready)
    if op == 'image-check':
        return image_check(stream, args)
    if op == 'health':
        return health(stream, args)
    if op == 'archive-get':
        return archive_get(stream, args)
    if op == 'archive-put':
        return archive_put(stream, args)
    if op in ('stdio', 'exec'):
        mode, identity, *rest = args
        ident(identity)
        verb = 'exec' if op == 'exec' else 'attach'
        if not rest or rest[0] != verb or mode not in ('tty', 'mux'):
            raise ValueError('invalid guest stdio request')
        argv = exec_command(identity, rest) if op == 'exec' else NERD + rest
        if argv is None:
            atomic(ROOT / 'exec' / identity, b'127')
            frame(stream, 4)
            frame(stream, 2, b'OCI exec: executable not found\n')
            return frame(stream, 3, struct.pack('!i', 127))
        return relay_program(stream, argv, mode == 'tty', identity if op == 'exec' else None,
                             receive=True, terminal_id=identity)
    if op == 'exec-status':
        [target] = args
        path = ROOT / 'exec' / ident(target)
        return result(stream, 0 if path.is_file() else 44, path.read_bytes() if path.is_file() else b'')
    if op == 'exec-resize':
        return resize(stream, args)
    if op == 'volume':
        action, value = args
        if not value.startswith(str(ROOT / 'volumes') + '/') or len(value.rsplit('/', 1)[-1]) != 64:
            raise ValueError('invalid volume')
        key = ident(value.rsplit('/', 1)[-1]); path = ROOT / 'volumes' / key
        if action == 'create':
            path.mkdir(mode=0o755, exist_ok=True)
        elif action == 'remove':
            if path.exists():
                import shutil

                shutil.rmtree(path)
        elif action == 'empty':
            return result(stream, 0, (b'false' if path.exists() and next(path.iterdir(), None) else b'true'))
        else:
            raise ValueError('invalid volume operation')
        return result(stream, 0)
    if op == 'ryuk-dir':
        [target] = args
        directory = RUN / 'ryuk' / ident(target)
        directory.mkdir(mode=0o700, exist_ok=True); owned(directory)
        return result(stream, 0)
    if op == 'ryuk':
        return ryuk(stream, args)
    if op == 'dns':
        return dns(stream, args)
    if op == 'network-link':
        return network_link(stream, args)
    if op == 'network-config':
        return network_config(stream, args)
    if op == 'publication':
        return publication(stream, args)
    if op == 'load':
        import tempfile

        with tempfile.TemporaryDirectory(prefix='image-', dir=ROOT) as tmp:
            file = pathlib.Path(tmp) / 'image.tar'
            command = import_command(args, file)
            frame(stream, 4)
            read_input(stream, file)
            p = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                               env=ENV, close_fds=True, timeout=180)
            if p.returncode and p.stderr:
                frame(stream, 2, p.stderr[:4096])
        return frame(stream, 3, struct.pack('!i', p.returncode))
    if op == 'build':
        return builder(stream, args)
    if op in ('buildkit-control', 'buildkit-session'):
        return buildkit_bridge(stream, op, args)
    if op == 'refresh-entropy':
        [entropy] = args
        data = bytes.fromhex(entropy)
        if len(data) != 32:
            raise ValueError('invalid entropy seed')
        with open('/dev/urandom', 'wb', buffering=0) as f:
            f.write(data)
        # Mix fresh input into the pool before any restored access; this does not replace surviving workload PRNGs.
        os.getrandom(32)
        return result(stream, 0)
    raise ValueError('unsupported isolated guest operation')


def serve(peer, request):
    with peer:
        for path in (ROOT, RUN, ROOT / 'exec', ROOT / 'volumes', RUN / 'exec', RUN / 'ryuk'):
            path.mkdir(mode=0o700, exist_ok=True)
            owned(path)
        dispatch(peer, request, transport_ready=request.get('op') == 'probe')


def host_share(args):
    action, alias, *mode = args
    if not re.fullmatch(r'[a-f0-9]{32}', alias):
        return 2
    parent = RUN / 'shares'
    parent.mkdir(mode=0o700, exist_ok=True)
    target = owned(parent) / alias
    check = run(['findmnt', '-rn', '--mountpoint', str(target), '-o', 'FSTYPE,SOURCE'], stdout=subprocess.PIPE)
    mounted = check.stdout.split() == [b'9p', b'host']
    if action == 'mount' and mode in (['ro'], ['rw']):
        target.mkdir(mode=0o700)
        opts = f'trans=virtio,version=9p2000.L,access=client,cache=none,msize=65536,aname={alias},nosuid,nodev,{mode[0]}'
        mounted_process = subprocess.run(['mount', '-t', '9p', '-o', opts, 'host', str(target)],
                                         stdin=subprocess.DEVNULL, capture_output=True, env=ENV, timeout=20)
        outcome = mounted_process.returncode
        if outcome:
            print(mounted_process.stderr.decode('utf-8', 'replace'), file=sys.stderr)
            target.rmdir()
        return outcome
    if action == 'check' and not mode:
        return 0 if mounted else 1
    if action == 'unmount' and not mode:
        if mounted and run(['umount', '-l', str(target)]).returncode:
            return 1
        if target.exists():
            target.rmdir()
        return 0
    return 2


def buildkit_net():
    # Keep CNI's bridge and IPAM, using the G5 kernel's native nftables NAT.
    # The complete rule is installed atomically and only touches this table.
    import ctypes
    multiarch = {'amd64': 'x86_64-linux-gnu', 'arm64': 'aarch64-linux-gnu'}[guest_arch()]
    nft = ctypes.CDLL(f'/usr/lib/{multiarch}/libnftables.so.1')
    nft.nft_ctx_new.argtypes = (ctypes.c_uint,)
    nft.nft_ctx_new.restype = ctypes.c_void_p
    nft.nft_ctx_free.argtypes = (ctypes.c_void_p,)
    nft.nft_ctx_free.restype = None
    nft.nft_run_cmd_from_buffer.argtypes = (ctypes.c_void_p, ctypes.c_char_p)
    nft.nft_run_cmd_from_buffer.restype = ctypes.c_int
    context = nft.nft_ctx_new(0)
    if not context:
        return 1
    try:
        return int(nft.nft_run_cmd_from_buffer(context, b'''
add table ip chrix_buildkit
flush table ip chrix_buildkit
add chain ip chrix_buildkit postrouting { type nat hook postrouting priority srcnat; policy accept; }
add rule ip chrix_buildkit postrouting ip saddr 10.232.20.0/24 oifname != "cxbuild0" masquerade
''') != 0)
    finally:
        nft.nft_ctx_free(context)


def main():
    if sys.argv[1:] == ['buildkit-net']:
        return buildkit_net()
    if sys.argv[1:2] == ['share']:
        return host_share(sys.argv[2:])
    if sys.argv[1:2] == ['nerd']:
        args = sys.argv[2:]
        if not args or args[0] not in NERD_VERBS or args[0] == 'load':
            return 2
        os.execve(NERD[0], [*NERD, *args], ENV)
    if sys.argv[1:2] == ['control'] and len(sys.argv) > 2:
        handlers = {'dns': dns, 'network-config': network_config, 'publication': publication, 'inspect': inspect}
        handler = handlers.get(sys.argv[2])
        if handler is None:
            return 2
        os.umask(0o077)
        RUN.mkdir(mode=0o700, exist_ok=True)
        owned(RUN)
        try:
            return handler(None, sys.argv[3:])
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(str(error), file=sys.stderr)
            return 1
    return 2


if __name__ == '__main__':
    if launch_session is None:
        sys.exit(main())
    try:
        serve(launch_session, launch_request)
    except (EOFError, OSError, ValueError, subprocess.SubprocessError):
        pass
    os._exit(0)
