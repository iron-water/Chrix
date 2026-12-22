#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build a real ARM64 guest fixture for the Chrix bundle: Canonical Ubuntu root + Alpine-busybox initramfs.

Runs on the Linux builder (WSL Ubuntu-26.04).  Nothing is installed, no host
configuration is changed and no target ELF is executed on the builder.  Only the
pinned official public packages/signature are downloaded, into the private work
directory:

  * Ubuntu minimal 26.04 (resolute) ARM64 root from release-20261215:
    SHA256SUMS.gpg is checked with gpgv against the Ubuntu cloud image keyring,
    SHA256SUMS must carry `69883e32... *ubuntu-26.04-minimal-cloudimg-arm64-root.tar.xz`
    and the downloaded root tar.xz must hash to that pinned digest.
    The root tree gets the same inside configuration as
    native/g1/guest/ubuntu-image.sh (accept binary/units, cloud-init disabled,
    fstab note, masked networkd-wait-online and serial-getty@hvc0, systemd test)
    and becomes a gzip squashfs (block size 131072, timestamps zeroed).

  * Alpine 3.22.8 aarch64 minirootfs (sha256 36091efa...): only bin/busybox and
    lib/ld-musl-aarch64.so.1 (+ lib/libc.musl-aarch64.so.1 symlink) become the
    busybox used by /init in the initramfs.

  * Guest programs from native/g3/guest (agent, probe, netprobe, distro-init,
    service, erofs-init script) are cross-compiled with the pinned zig 0.16.0
    (`-target aarch64-linux-musl -static`).

The initramfs assembles the same items and bytes as tools/chrix-initramfs.py
(which stays untouched on its frozen G1 cpio path): the patched ubuntu-init,
device-probe/net-probe, chrix-agent, chrix-tty.service and the optional
distro-init/erofs-init/service/binfmt units, on an independent base carrying the
Alpine busybox + musl loader, dev nodes and boot directories.  newc entries,
timestamps (0) and the ext4 blank (fixed label/UUID/hash seed, fake time) are
deterministic.

Output directory (default .work/product-v1/arm-assets):
  manifest.json            Version 1, Architecture arm64, Initrd/Root/Blank + Sha
  native.cpio              Ubuntu 26.04 ARM64 initramfs
  ubuntu-arm64.squashfs    Canonical signed ARM64 root, G1 inside configuration
  blank-overlay.ext4       empty 128 MiB ext4 overlay (label chrix-g1-rw)
  inputs.json              pinned inputs, signature result and digests
Copy manifest.json next to the three files as assets/manifest.json (e.g. in
.work/product-v1/g3/p1-bundle/assets/) for an ARM64 environment.
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

UBUNTU_RELEASE = 'release-20261215'
UBUNTU_BASE = f'https://cloud-images.ubuntu.com/minimal/releases/resolute/{UBUNTU_RELEASE}'
UBUNTU_ROOT = 'ubuntu-26.04-minimal-cloudimg-arm64-root.tar.xz'
UBUNTU_ROOT_SHA = '69883e323e0bac20c0eddf9070f0f4d2de188c45b071cb9be5d1c5f0971b4798'
UBUNTU_KEYRING = '/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg'

ALPINE_BASE = 'https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/aarch64'
ALPINE_TARBALL = 'alpine-minirootfs-3.22.8-aarch64.tar.gz'
ALPINE_SHA = '36091efacd083c1cf5a8c837272530bff4fc72db1fbfdef559f52de0d890bca4'

ZIG_VERSION = '0.16.0'
ZIG_DEFAULT = Path.home() / '.cache/chrix-core-m1/zig-x86_64-linux-0.16.0/zig'

EM_AARCH64 = 183
CHRIX_LABEL = 'chrix-g1-rw'
CHRIX_UUID = '851e8f9b-24ce-4ed6-a050-5a1c0b3b77ca'
HASH_SEED = '11111111-2222-3333-4444-555555555555'
BLANK_BYTES = 128 << 20

GUEST_PROGRAMS = (
    ('agent', 'native/g3/guest/agent.c'),
    ('probe', 'native/g3/guest/probe.c'),
    ('netprobe', 'native/g3/guest/netprobe.c'),
    ('distro-init', 'native/g3/guest/distro-init.c'),
    ('service', 'native/g3/guest/service.c'),
    ('chrix-wayland-relay', 'native/g3/guest/wayland-relay.c'),
    ('chrix-audio', 'native/g3/guest/chrix-audio.c'),
    ('chrix-virgl-relay', 'native/g3/guest/chrix-virgl-relay.c'),
)

# Same texts as tools/chrix-initramfs.py (kept independent so the frozen G1
# cpio/sha path of that tool is never touched).
UBUNTU_INIT = 'native/g1/guest/ubuntu-init'
EROFS_INIT = 'native/g3/guest/erofs-init'
SETUP = b'''$BB mkdir -p /newroot/usr/local/lib/chrix /newroot/etc/systemd/system/multi-user.target.wants
$BB cp /chrix-agent /newroot/usr/local/lib/chrix/agent
$BB cp /chrix-agent.service /newroot/etc/systemd/system/chrix-agent.service
$BB ln -snf ../chrix-agent.service /newroot/etc/systemd/system/multi-user.target.wants/chrix-agent.service
$BB cp /chrix-tty.service /newroot/etc/systemd/system/chrix-tty.service
$BB ln -snf ../chrix-tty.service /newroot/etc/systemd/system/multi-user.target.wants/chrix-tty.service
'''
MANAGER_SETUP = b'''$BB cp /chrix-service /newroot/usr/local/lib/chrix/service
$BB cp /chrix-services.service /newroot/etc/systemd/system/chrix-services.service
$BB ln -snf ../chrix-services.service /newroot/etc/systemd/system/multi-user.target.wants/chrix-services.service
case " $($BB cat /proc/cmdline) " in
    *' chrix.abi=local '*)
        if [ ! -x /newroot/usr/local/lib/chrix/compat-run ];then echo 'chrix: selected ABI kit is absent' >&2;exit 2;fi
        $BB cp /chrix-binfmt.service /newroot/etc/systemd/system/chrix-binfmt.service
        $BB ln -snf ../chrix-binfmt.service /newroot/etc/systemd/system/multi-user.target.wants/chrix-binfmt.service
        ;; esac
'''
WAYLAND_FILES = b'''case " $($BB cat /proc/cmdline) " in
    *' chrix.wayland=1 '*)
        $BB cp /chrix-wayland-relay /newroot/usr/local/lib/chrix/chrix-wayland-relay
        $BB cp /wayland-xterm /newroot/usr/local/lib/chrix/wayland-xterm
        case " $($BB cat /proc/cmdline) " in
            *' chrix.virgl=1 '*) $BB cp /chrix-virgl-relay /newroot/usr/local/lib/chrix/chrix-virgl-relay ;;
        esac
        ;;
esac
'''
WAYLAND_SERVICE = b'''case " $($BB cat /proc/cmdline) " in
    *' chrix.wayland=1 '*)
        $BB cp /chrix-wayland.service /newroot/etc/systemd/system/chrix-wayland.service
        $BB ln -snf ../chrix-wayland.service /newroot/etc/systemd/system/multi-user.target.wants/chrix-wayland.service
        ;;
esac
'''
AUDIO_FILES = b'''case " $($BB cat /proc/cmdline) " in
    *' chrix.audio=1 '*)
        $BB cp /chrix-audio /newroot/usr/local/lib/chrix/chrix-audio
        $BB cp /chrix-audio-init.sh /newroot/usr/local/lib/chrix/chrix-audio-init.sh
        ;;
esac
'''
AUDIO_SERVICE = b'''case " $($BB cat /proc/cmdline) " in
    *' chrix.audio=1 '*)
        $BB cp /chrix-audio.service /newroot/etc/systemd/system/chrix-audio.service
        $BB ln -snf ../chrix-audio.service /newroot/etc/systemd/system/multi-user.target.wants/chrix-audio.service
        ;;
esac
'''
GRANTS = b'''# This boot's grants only; never persist a 9p entry in fstab.
for arg in $($BB cat /proc/cmdline); do
    case "$arg" in
      chrix.share=*) spec=${arg#chrix.share=}; mode=${spec%%:*}; drive=${spec#*:};
        case "$mode:$drive" in ro:[a-z]|rw:[a-z]|ro:host|rw:host) ;; *) exit 2;; esac
        $BB mkdir -p /newroot/mnt/"$drive"
        $BB mount -t 9p -o "$mode,trans=virtio,version=9p2000.L,cache=none,nosuid,nodev,noexec" host /newroot/mnt/"$drive";;
      chrix.net=ipv4)
        $BB ip link set eth0 up; $BB ip addr add 192.168.127.2/24 dev eth0
        $BB ip route add default via 192.168.127.1 dev eth0
        ;; esac
done
# Preserve user-managed regular resolver files; never follow a distro symlink when writing.
dns=/newroot/etc/resolv.conf
if [ -L "$dns" ] || [ ! -e "$dns" ] || $BB grep -qx '# Chrix resolver' "$dns"; then
    $BB rm -f "$dns"; echo '# Chrix resolver' > "$dns"
    case " $($BB cat /proc/cmdline) " in *' chrix.net=ipv4 '*) echo 'nameserver 192.168.127.1' >> "$dns";; esac
fi
'''
AGENT_UNIT = b'[Unit]\nDescription=Local Chrix vsock guest agent\nAfter=local-fs.target\n[Service]\nExecStart=/usr/local/lib/chrix/agent\nRestart=on-failure\nTimeoutStopSec=5s\n[Install]\nWantedBy=multi-user.target\n'
TTY_UNIT = b'[Unit]\nDescription=Chrix local owner console\nAfter=local-fs.target\nConditionKernelCommandLine=chrix.tty=1\nConflicts=serial-getty@hvc0.service\n[Service]\nExecStart=-/bin/bash -l\nEnvironment=TERM=xterm-256color\nStandardInput=tty-force\nStandardOutput=tty\nStandardError=tty\nTTYPath=/dev/hvc0\nTTYReset=yes\nSendSIGHUP=yes\nTimeoutStopSec=3s\nRestart=on-failure\nRestartSec=2\n[Install]\nWantedBy=multi-user.target\n'
SERVICES_UNIT = b'[Unit]\nDescription=Local Chrix guest services\nAfter=local-fs.target\n[Service]\nExecStart=/usr/local/lib/chrix/service --daemon\nRestart=on-failure\nKillMode=mixed\nTimeoutStopSec=15s\n[Install]\nWantedBy=multi-user.target\n'
BINFMT_UNIT = b'[Unit]\nDescription=Chrix optional in-guest Linux-user dispatch\nAfter=systemd-binfmt.service\nBefore=chrix-agent.service\nConditionKernelCommandLine=chrix.abi=local\n[Service]\nType=oneshot\nExecStart=/usr/local/lib/chrix/compat-run --register\nRemainAfterExit=yes\n[Install]\nWantedBy=multi-user.target\n'

ROOT_SCRIPT = r'''set -eu
archive=$1
root=$2
out=$3
accept=$4
accept_service=$5
accept_target=$6
rm -rf "$root"
mkdir -p "$root"
tar --numeric-owner -xJpf "$archive" -C "$root"
cd "$root"
chown 0:0 . 2>/dev/null || true
mkdir -p etc/cloud etc/systemd/system usr/local/lib/chrix
install -m755 "$accept" usr/local/lib/chrix/accept
install -m644 "$accept_service" etc/systemd/system/chrix-g1-accept.service
install -m644 "$accept_target" etc/systemd/system/chrix-g1-accept.target
touch etc/cloud/cloud-init.disabled
printf '# G1 mounts its overlay root in initramfs.\n' >etc/fstab
for unit in systemd-networkd-wait-online.service serial-getty@hvc0.service; do ln -sfn /dev/null "etc/systemd/system/$unit"; done
test -x usr/lib/systemd/systemd && test -x usr/bin/systemctl
mksquashfs . "$out" -noappend -comp gzip -b 131072 -processors 4 -no-progress -mkfs-time 0 -all-time 0
'''

INITRD_FILES = 'native.cpio'
ROOT_FILE = 'ubuntu-arm64.squashfs'
BLANK_FILE = 'blank-overlay.ext4'


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def run(cmd, **kw):
    kw.setdefault('capture_output', True)
    kw.setdefault('text', True)
    proc = subprocess.run(cmd, **kw)
    if proc.returncode != 0:
        raise RuntimeError(f'command failed ({proc.returncode}): {" ".join(map(str, cmd))}\n{proc.stderr or proc.stdout}')
    return proc


def download(url, dest_dir, name):
    dest = dest_dir / name
    dest_dir.mkdir(parents=True, exist_ok=True)
    if dest.is_file():
        return dest
    part = dest_dir / (name + '.part')
    if part.exists():
        part.unlink()
    curl = shutil.which('curl')
    need(curl, 'curl is required to download the pinned official inputs')
    run([curl, '-fsSL', '--retry', '2', '--max-time', '900', '-o', str(part), f'{url}/{name}'])
    os.replace(part, dest)
    return dest


def fetch_pinned(url, dest_dir, name, pin):
    dest = download(url, dest_dir, name)
    got = sha256_file(dest)
    need(got == pin, f'{name}: sha256 {got} != pinned {pin}')
    return dest


def elf_machine(data, what):
    need(len(data) >= 0x40 and data[:4] == b'\x7fELF', f'{what}: not an ELF')
    need(data[4] == 2 and data[5] == 1, f'{what}: not little-endian ELF64')
    e_type, e_machine = struct.unpack_from('<HH', data, 16)
    return e_type, e_machine


def elf_interp(data, what):
    e_phoff = struct.unpack_from('<Q', data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from('<HH', data, 54)
    for index in range(e_phnum):
        off = e_phoff + index * e_phentsize
        p_type = struct.unpack_from('<I', data, off)[0]
        if p_type == 3:  # PT_INTERP
            p_offset, _, _, p_filesz = struct.unpack_from('<QQQQ', data, off + 8)
            return data[p_offset:p_offset + p_filesz].rstrip(b'\0')
    return None


def verify_ubuntu(work):
    dest = work / 'downloads' / 'ubuntu'
    sums = download(UBUNTU_BASE, dest, 'SHA256SUMS')
    sig = download(UBUNTU_BASE, dest, 'SHA256SUMS.gpg')
    proc = subprocess.run(
        ['gpgv', '--keyring', UBUNTU_KEYRING, '--status-fd', '1', str(sig), str(sums)],
        capture_output=True, text=True)
    status = proc.stdout
    need(proc.returncode == 0, f'gpgv rejected SHA256SUMS.gpg for {UBUNTU_RELEASE}: {proc.stderr.strip()}')
    need('[GNUPG:] GOODSIG ' in status and '[GNUPG:] VALIDSIG ' in status,
         'SHA256SUMS.gpg has no GOODSIG/VALIDSIG status')
    good = next(line for line in status.splitlines() if line.startswith('[GNUPG:] GOODSIG ')).split(' ', 3)
    valid = next(line for line in status.splitlines() if line.startswith('[GNUPG:] VALIDSIG ')).split()
    lines = sums.read_text(encoding='utf-8').splitlines()
    need(f'{UBUNTU_ROOT_SHA} *{UBUNTU_ROOT}' in lines,
         f'SHA256SUMS has no pinned {UBUNTU_ROOT} entry')
    root_tar = fetch_pinned(UBUNTU_BASE, dest, UBUNTU_ROOT, UBUNTU_ROOT_SHA)
    info = {
        'release': UBUNTU_RELEASE,
        'baseUrl': UBUNTU_BASE,
        'root': UBUNTU_ROOT,
        'rootSha256': UBUNTU_ROOT_SHA,
        'sha256sumsSha256': sha256_file(sums),
        'sha256sumsGpgSha256': sha256_file(sig),
        'keyFingerprint': valid[2],
        'signer': ' '.join(good[3:]),
        'keyring': UBUNTU_KEYRING,
    }
    return root_tar, info


def read_alpine(work):
    dest = work / 'downloads' / 'alpine'
    tarball = fetch_pinned(ALPINE_BASE, dest, ALPINE_TARBALL, ALPINE_SHA)
    busybox = loader = None
    libc_link = None
    with tarfile.open(tarball, 'r:gz') as tf:
        for member in tf:
            name = member.name
            while name.startswith('./'):
                name = name[2:]
            if name == 'bin/busybox':
                need(member.isfile(), 'Alpine bin/busybox is not a regular file')
                busybox = tf.extractfile(member).read()
            elif name == 'lib/ld-musl-aarch64.so.1':
                need(member.isfile(), 'Alpine lib/ld-musl-aarch64.so.1 is not a regular file')
                loader = tf.extractfile(member).read()
            elif name == 'lib/libc.musl-aarch64.so.1':
                need(member.issym() and member.linkname == 'ld-musl-aarch64.so.1',
                     f'unexpected Alpine libc link {member.linkname!r}')
                libc_link = member.linkname
    need(busybox and loader and libc_link, 'Alpine minirootfs lacks busybox or musl loader')
    b_type, b_machine = elf_machine(busybox, 'Alpine bin/busybox')
    l_type, l_machine = elf_machine(loader, 'Alpine musl loader')
    need(b_machine == EM_AARCH64 and l_machine == EM_AARCH64,
         f'Alpine busybox/loader not AArch64: {b_machine}/{l_machine}')
    need(b_type == 3 and l_type == 3, f'Alpine busybox/loader not ET_DYN: {b_type}/{l_type}')
    interp = elf_interp(busybox, 'Alpine bin/busybox')
    need(interp == b'/lib/ld-musl-aarch64.so.1', f'Alpine busybox interpreter is {interp!r}')
    info = {
        'tarball': ALPINE_TARBALL,
        'url': f'{ALPINE_BASE}/{ALPINE_TARBALL}',
        'sha256': ALPINE_SHA,
        'busybox': {'member': 'bin/busybox', 'bytes': len(busybox), 'sha256': sha256_bytes(busybox),
                    'interpreter': interp.decode('ascii')},
        'loader': {'member': 'lib/ld-musl-aarch64.so.1', 'bytes': len(loader), 'sha256': sha256_bytes(loader)},
        'libcLink': {'member': 'lib/libc.musl-aarch64.so.1', 'target': libc_link},
    }
    return busybox, loader, libc_link, info


def build_guest_programs(work, zig):
    exe_dir = work / 'guest'
    exe_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env['ZIG_GLOBAL_CACHE_DIR'] = str(work / 'zig-global-cache')
    env['ZIG_LOCAL_CACHE_DIR'] = str(work / 'zig-local-cache')
    version = run([str(zig), 'version'], env=env).stdout.strip()
    need(version == ZIG_VERSION, f'zig version {version} != pinned {ZIG_VERSION}: {zig}')
    programs = {}
    info = {'zig': str(zig), 'zigVersion': version, 'target': 'aarch64-linux-musl', 'programs': {}}
    for name, rel in GUEST_PROGRAMS:
        source = ROOT / rel
        need(source.is_file(), f'missing guest source: {source}')
        out = exe_dir / name
        run([str(zig), 'cc', '-target', 'aarch64-linux-musl', '-mcpu=generic', '-static', '-O2', '-s',
             '-Wall', '-Wextra', '-Werror', str(source), '-o', str(out)], env=env)
        data = out.read_bytes()
        e_type, e_machine = elf_machine(data, f'guest {name}')
        need(e_type == 2 and e_machine == EM_AARCH64, f'guest {name}: not static AArch64 EXEC')
        need(elf_interp(data, f'guest {name}') is None, f'guest {name}: dynamic interpreter present')
        programs[name] = data
        info['programs'][name] = {'source': rel, 'bytes': len(data), 'sha256': sha256_bytes(data)}
    erofs = (ROOT / EROFS_INIT).read_bytes()
    need(b'# CHRIX_BOOT_GRANTS' in erofs, f'{EROFS_INIT}: missing CHRIX_BOOT_GRANTS marker')
    programs['erofs-init'] = erofs
    info['programs']['erofs-init'] = {'source': EROFS_INIT, 'bytes': len(erofs), 'sha256': sha256_bytes(erofs)}
    return programs, info


def build_init(programs):
    base = (ROOT / UBUNTU_INIT).read_bytes()
    need(base.count(b'for fs in dev proc sys;') == 1, 'ubuntu-init layout changed')
    need(b'/dev/wda' in base and b'/dev/wdb' in base, 'ubuntu-init disk names changed')
    init = base.replace(b'/dev/wda', b'/dev/vda').replace(b'/dev/wdb', b'/dev/vdb')
    setup = SETUP + MANAGER_SETUP + WAYLAND_FILES + WAYLAND_SERVICE + AUDIO_FILES + AUDIO_SERVICE
    init = init.replace(b'for fs in dev proc sys;', setup + GRANTS + b'for fs in dev proc sys;')
    erofs = programs['erofs-init'].replace(b'# CHRIX_BOOT_GRANTS', WAYLAND_FILES + AUDIO_FILES + GRANTS)
    return init, erofs


def newc(items):
    """SVR4 newc archive with the same field layout as tools/chrix-initramfs.py append."""
    data = bytearray()
    ino = 0
    entries = [*items, ('TRAILER!!!', 0, b'', (0, 0))]
    for name, mode, payload, rdev in entries:
        ino += 1
        n = name.encode('ascii') + b'\0'
        fields = (ino, mode, 0, 0, 1, 0, len(payload), 0, 0, rdev[0], rdev[1], len(n), 0)
        data += b'070701' + b''.join(f'{v:08x}'.encode() for v in fields) + n
        data += bytes(-len(data) % 4) + payload
        data += bytes(-len(data) % 4)
    data += bytes(-len(data) % 512)
    return bytes(data)


def parse_newc(data):
    pos = 0
    items = []
    while True:
        need(data[pos:pos + 6] == b'070701', f'cpio magic at {pos}')
        fields = [int(data[pos + 6 + i * 8:pos + 6 + (i + 1) * 8], 16) for i in range(13)]
        ino, mode, uid, gid, nlink, mtime, size, dmaj, dmin, rmaj, rmin, namesize, _ = fields
        need(namesize > 0 and pos + 110 + namesize <= len(data), 'cpio name bounds')
        name = data[pos + 110:pos + 110 + namesize - 1].decode('ascii')
        need(data[pos + 110 + namesize - 1] == 0, f'cpio name terminator: {name}')
        data_off = (pos + 110 + namesize + 3) & ~3
        payload = data[data_off:data_off + size]
        items.append({'name': name, 'mode': mode, 'uid': uid, 'gid': gid, 'mtime': mtime,
                      'size': size, 'rdev': (rmaj, rmin), 'payload': payload})
        pos = (data_off + size + 3) & ~3
        if name == 'TRAILER!!!':
            break
    need(pos <= len(data) and not any(data[pos:]), 'cpio trailing padding')
    return items


def build_initramfs(work, busybox, loader, libc_link, programs):
    init, erofs = build_init(programs)
    items = [
        ('bin', 0o40755, b'', (0, 0)),
        ('dev', 0o40755, b'', (0, 0)),
        ('proc', 0o40755, b'', (0, 0)),
        ('sys', 0o40755, b'', (0, 0)),
        ('lower', 0o40755, b'', (0, 0)),
        ('persist', 0o40755, b'', (0, 0)),
        ('newroot', 0o40755, b'', (0, 0)),
        ('lib', 0o40755, b'', (0, 0)),
        ('dev/console', 0o20600, b'', (5, 1)),
        ('dev/null', 0o20666, b'', (1, 3)),
        ('bin/busybox', 0o100755, busybox, (0, 0)),
        ('lib/ld-musl-aarch64.so.1', 0o100755, loader, (0, 0)),
        ('lib/libc.musl-aarch64.so.1', 0o120777, libc_link.encode('ascii'), (0, 0)),
        ('init', 0o100755, init, (0, 0)),
        ('device-probe', 0o100755, programs['probe'], (0, 0)),
        ('net-probe', 0o100755, programs['netprobe'], (0, 0)),
        ('chrix-agent', 0o100755, programs['agent'], (0, 0)),
        ('chrix-agent.service', 0o100644, AGENT_UNIT, (0, 0)),
        ('chrix-tty.service', 0o100644, TTY_UNIT, (0, 0)),
        ('chrix-erofs-init', 0o100755, erofs, (0, 0)),
        ('chrix-distro-init', 0o100755, programs['distro-init'], (0, 0)),
        ('chrix-service', 0o100755, programs['service'], (0, 0)),
        ('chrix-wayland-relay', 0o100755, programs['chrix-wayland-relay'], (0, 0)),
        ('chrix-wayland.service', 0o100644, (ROOT / 'native/g3/guest/chrix-wayland.service').read_bytes(), (0, 0)),
        ('chrix-audio', 0o100755, programs['chrix-audio'], (0, 0)),
        ('chrix-virgl-relay', 0o100755, programs['chrix-virgl-relay'], (0, 0)),
        ('chrix-audio.service', 0o100644, (ROOT / 'native/g3/guest/chrix-audio.service').read_bytes(), (0, 0)),
        ('chrix-audio-init.sh', 0o100755, (ROOT / 'native/g3/guest/chrix-audio-init.sh').read_bytes(), (0, 0)),
        ('wayland-xterm', 0o100755, (ROOT / 'native/g3/guest/wayland-xterm.sh').read_bytes(), (0, 0)),
        ('chrix-services.service', 0o100644, SERVICES_UNIT, (0, 0)),
        ('chrix-binfmt.service', 0o100644, BINFMT_UNIT, (0, 0)),
    ]
    data = newc(items)
    parsed = parse_newc(data)
    names = [item['name'] for item in parsed]
    need(len(names) == len(set(names)) == len(items) + 1, 'cpio member names')
    need(all(item['uid'] == 0 and item['gid'] == 0 and item['mtime'] == 0 for item in parsed),
         'cpio owner/time not zero')
    by_name = {item['name']: item for item in parsed}
    need(by_name['bin/busybox']['payload'] == busybox, 'cpio busybox bytes')
    need(by_name['init']['payload'] == init, 'cpio init bytes')
    out = work / 'out'
    out.mkdir(parents=True, exist_ok=True)
    (out / INITRD_FILES).write_bytes(data)
    members = [{'name': item['name'], 'mode': f'{item["mode"]:o}', 'size': item['size']} for item in parsed]
    return data, members


def build_root(work, ubuntu_tar):
    out = work / 'out'
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    run(['fakeroot', 'bash', '-c', ROOT_SCRIPT, 'bash', str(ubuntu_tar), str(work / 'root'),
         str(out / ROOT_FILE), str(ROOT / 'native/g1/guest/ubuntu-accept'),
         str(ROOT / 'native/g1/guest/accept.service'), str(ROOT / 'native/g1/guest/accept.target')], env=env)
    squash = out / ROOT_FILE
    stat = run(['unsquashfs', '-stat', str(squash)]).stdout
    need('Compression gzip' in stat and 'Block size 131072' in stat, f'squashfs flags: {stat}')
    listing = run(['unsquashfs', '-ll', str(squash)]).stdout
    entries = {}
    for line in listing.splitlines():
        if ' squashfs-root' not in line:
            continue
        head, tail = line.split(' squashfs-root', 1)
        link = ''
        if ' -> ' in tail:
            tail, link = tail.split(' -> ', 1)
        entries[tail.lstrip('/')] = (head.split(), link)
    for path, mode in (
        ('usr/local/lib/chrix/accept', '-rwxr-xr-x'),
        ('etc/systemd/system/chrix-g1-accept.service', '-rw-r--r--'),
        ('etc/systemd/system/chrix-g1-accept.target', '-rw-r--r--'),
        ('etc/cloud/cloud-init.disabled', '-rw-r--r--'),
        ('etc/fstab', '-rw-r--r--'),
        ('usr/lib/systemd/systemd', '-rwxr-xr-x'),
        ('usr/bin/systemctl', '-rwxr-xr-x'),
    ):
        need(path in entries, f'squashfs missing {path}')
        need(entries[path][0][0] == mode, f'squashfs {path} mode {entries[path][0][0]} != {mode}')
        need(entries[path][0][1] == 'root/root', f'squashfs {path} owner {entries[path][0][1]}')
    for unit in ('systemd-networkd-wait-online.service', 'serial-getty@hvc0.service'):
        path = f'etc/systemd/system/{unit}'
        need(path in entries and entries[path][1] == '/dev/null', f'squashfs {unit} not masked')
    fstab = run(['unsquashfs', '-cat', str(squash), 'etc/fstab'], text=False).stdout
    need(fstab == b'# G1 mounts its overlay root in initramfs.\n', f'squashfs fstab: {fstab!r}')
    osrelease = run(['unsquashfs', '-cat', str(squash), 'usr/lib/os-release']).stdout
    need('VERSION_ID="26.04"' in osrelease and 'ID=ubuntu' in osrelease, 'root is not Ubuntu 26.04')
    return squash, entries


def build_blank(work):
    out = work / 'out'
    out.mkdir(parents=True, exist_ok=True)
    blank = out / BLANK_FILE
    with blank.open('wb') as f:
        f.truncate(BLANK_BYTES)
    env = dict(os.environ, E2FSPROGS_FAKE_TIME='0', SOURCE_DATE_EPOCH='0')
    run(['mke2fs', '-q', '-F', '-t', 'ext4', '-L', CHRIX_LABEL, '-U', CHRIX_UUID, '-m', '0',
         '-E', f'lazy_itable_init=0,nodiscard,hash_seed={HASH_SEED}', str(blank)], env=env)
    info = run(['dumpe2fs', '-h', str(blank)]).stdout
    need(f'Filesystem volume name:   {CHRIX_LABEL}' in info, 'blank label mismatch')
    need(f'Filesystem UUID:          {CHRIX_UUID}' in info, 'blank UUID mismatch')
    need('Filesystem state:         clean' in info, 'blank not clean')
    run(['e2fsck', '-fn', str(blank)])
    return info


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2) + '\n', encoding='utf-8')


def publish(work, out_dir):
    out_dir = out_dir.resolve()
    if out_dir.exists():
        need(out_dir.is_dir() and not any(out_dir.iterdir()),
             f'output directory must be new or empty: {out_dir}')
    else:
        out_dir.mkdir(parents=True)
    files = {}
    for name in (INITRD_FILES, ROOT_FILE, BLANK_FILE, 'manifest.json', 'inputs.json'):
        src = work / 'out' / name
        shutil.copyfile(src, out_dir / name)
        files[name] = {'bytes': src.stat().st_size, 'sha256': sha256_file(out_dir / name)}
    manifest = json.loads((out_dir / 'manifest.json').read_text(encoding='utf-8'))
    need(manifest['Version'] == 1 and manifest['Architecture'] == 'arm64', 'manifest header')
    for key in ('Initrd', 'Root', 'Blank'):
        name = manifest[key]
        need(isinstance(name, str) and Path(name).name == name, f'manifest {key} not a plain file name')
        need((out_dir / name).is_file(), f'manifest {key} file missing: {name}')
        need(sha256_file(out_dir / name) == manifest[key + 'Sha'], f'manifest {key}Sha mismatch')
        need(files[name]['sha256'] == manifest[key + 'Sha'], f'published {key}Sha mismatch')
    return files, manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--out', type=Path, default=ROOT / '.work/product-v1/arm-assets',
                        help='new/empty output directory for manifest and asset files')
    parser.add_argument('--work', type=Path, help='private work directory (downloads/build); default a fresh temp dir')
    parser.add_argument('--zig', default=os.environ.get('ZIG') or str(ZIG_DEFAULT),
                        help='pinned zig 0.16.0 binary (default ~/.cache/chrix-core-m1/zig-x86_64-linux-0.16.0/zig)')
    parser.add_argument('--keep-work', action='store_true', help='keep the temporary work directory')
    args = parser.parse_args(argv)
    need(sys.platform.startswith('linux'), 'run this builder inside the Linux WSL Ubuntu-26.04 environment')
    for tool in ('gpgv', 'fakeroot', 'tar', 'mksquashfs', 'unsquashfs', 'mke2fs', 'e2fsck', 'dumpe2fs'):
        need(shutil.which(tool), f'required Linux builder tool missing: {tool}')
    need(Path(UBUNTU_KEYRING).is_file(), f'missing Ubuntu cloud image keyring: {UBUNTU_KEYRING}')
    zig = Path(args.zig)
    need(zig.is_file() and os.access(zig, os.X_OK), f'zig binary not found/executable: {zig}')

    auto_work = args.work is None
    if auto_work:
        work = Path(tempfile.mkdtemp(prefix='chrix-arm64-assets-', dir=os.environ.get('TMPDIR') or '/tmp'))
    else:
        work = args.work.resolve()
        work.mkdir(parents=True, exist_ok=True)
    started = time.time()
    try:
        print(f'[arm64-assets] work: {work}', flush=True)
        ubuntu_tar, ubuntu_info = verify_ubuntu(work)
        print(f'[arm64-assets] ubuntu {UBUNTU_RELEASE} root verified: {UBUNTU_ROOT_SHA}', flush=True)
        busybox, loader, libc_link, alpine_info = read_alpine(work)
        print(f'[arm64-assets] alpine busybox {sha256_bytes(busybox)[:16]} loader {sha256_bytes(loader)[:16]}', flush=True)
        programs, guest_info = build_guest_programs(work, zig)
        print('[arm64-assets] guest programs built for aarch64-linux-musl', flush=True)
        cpio, members = build_initramfs(work, busybox, loader, libc_link, programs)
        print(f'[arm64-assets] initramfs: {len(members) - 1} members, {len(cpio)} bytes', flush=True)
        squash, _ = build_root(work, ubuntu_tar)
        print(f'[arm64-assets] root squashfs: {squash.stat().st_size} bytes', flush=True)
        build_blank(work)
        print('[arm64-assets] blank overlay built', flush=True)
        out = work / 'out'
        manifest = {
            'Version': 1,
            'Architecture': 'arm64',
            'Initrd': INITRD_FILES,
            'Root': ROOT_FILE,
            'Blank': BLANK_FILE,
            'RootSha': sha256_file(squash),
            'InitrdSha': sha256_bytes(cpio),
            'WaylandRelay': True,
            'AudioRelay': True,
            'VirglRelay': True,
            'BlankSha': sha256_file(out / BLANK_FILE),
        }
        write_json(out / 'manifest.json', manifest)
        inputs = {
            'Version': 1,
            'tool': 'tools/chrix-arm64-assets.py',
            'ubuntu': ubuntu_info,
            'alpine': alpine_info,
            'guest': guest_info,
            'rootConfiguration': 'native/g1/guest/ubuntu-image.sh inside semantics (accept/units/cloud-init/fstab/masks/systemd check)',
            'initramfs': {
                'file': INITRD_FILES, 'bytes': len(cpio), 'sha256': sha256_bytes(cpio),
                'base': 'Alpine 3.22.8 aarch64 busybox + musl loader',
                'semantics': 'tools/chrix-initramfs.py items (init, probes, agent, units, distro-init/erofs-init/service)',
                'members': members,
            },
            'root': {'file': ROOT_FILE, 'bytes': squash.stat().st_size, 'sha256': manifest['RootSha']},
            'blank': {'file': BLANK_FILE, 'bytes': (out / BLANK_FILE).stat().st_size, 'sha256': manifest['BlankSha'],
                      'label': CHRIX_LABEL, 'uuid': CHRIX_UUID},
            'manifest': {'file': 'manifest.json', 'sha256': sha256_file(out / 'manifest.json')},
        }
        write_json(out / 'inputs.json', inputs)
        files, manifest = publish(work, args.out)
        elapsed = time.time() - started
        print(f'[arm64-assets] manifest: {args.out.resolve() / "manifest.json"}')
        print(f'[arm64-assets] manifest sha256: {files["manifest.json"]["sha256"]}')
        print(f'[arm64-assets] {INITRD_FILES}: {files[INITRD_FILES]["sha256"]} ({files[INITRD_FILES]["bytes"]} bytes)')
        print(f'[arm64-assets] {ROOT_FILE}: {files[ROOT_FILE]["sha256"]} ({files[ROOT_FILE]["bytes"]} bytes)')
        print(f'[arm64-assets] {BLANK_FILE}: {files[BLANK_FILE]["sha256"]} ({files[BLANK_FILE]["bytes"]} bytes)')
        print(f'[arm64-assets] done in {elapsed:.1f}s', flush=True)
        return 0
    finally:
        if auto_work and not args.keep_work:
            shutil.rmtree(work, ignore_errors=True)
        elif auto_work:
            print(f'[arm64-assets] work kept: {work}')


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, tarfile.TarError, subprocess.SubprocessError) as err:
        sys.exit(f'chrix-arm64-assets: {err}')
