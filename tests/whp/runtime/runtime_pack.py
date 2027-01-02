#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Reusable runtime staging and initramfs packing for Chrix WHP guest images.

Runs on the WSL Ubuntu 26.04 build host (python3 stdlib + gcc + a local .NET
SDK for the optional C# helper).  It turns the build host's *real* Linux
runtimes into a rootfs overlay and packs it as a deterministic newc cpio
(optionally gzip-compressed).  Nothing is downloaded and no host state is
modified.

Main pieces
-----------
``Stage``
    writes files into a staging rootfs and records per-file hashes.
``find_dotnet_root()``
    discovers a real Linux .NET installation: explicit path, ``$DOTNET_ROOT``,
    ``$HOME/.dotnet``, ``/usr/share/dotnet``, ``/usr/lib/dotnet``, ``/opt/*``,
    extra dirs and existing roots under ``<repo>/.work``.  When nothing is
    found it raises ``PackError`` listing every path it searched -- it never
    fabricates a runtime.
``stage_dotnet() / stage_node() / stage_python() / stage_shells()``
    stage one runtime each and their ldd shared-library closure.  Large
    runtimes can be inline (files in the cpio) or stored as gzip ``RTP1``
    payload archives that the guest streams in with ``rt/unpack.py``.
``stage_runtimes()``
    one call for the standard set (dotnet + node + python + bash + dash).
``stage_task_init()``
    ``/init`` (guest/task task-init) + ``/task/argv`` + ``/task/timeout``.
``pack_rootfs()``
    packs a stage as deterministic newc cpio (``.gz`` suffix -> gzip mtime=0),
    packs twice and compares, checks required paths, returns hashes.

Example -- build an exec-style image (inline runtimes, plain cpio):

    import sys
    from pathlib import Path

    REPO = Path.cwd()
    sys.path.insert(0, str(REPO / "tests/whp/runtime"))
    import runtime_pack as rp

    stage = rp.Stage(REPO / ".work/my-image/stage")
    rp.stage_task_init(stage, agent=REPO / ".work/guest-task/task-init",
                       argv=["/task/exec"], timeout=30)
    stage.write("task/exec", exec_binary, 0o755)
    stage.write("task/exec-argv", rp.encode_argv(["/bin/sh", "-c", "node --version"]), 0o644)
    rp.stage_minimal_etc(stage)
    meta = rp.stage_runtimes(stage, payload=False)          # inline, stdlib python
    info = rp.pack_rootfs(stage, REPO / ".work/my-image/exec.cpio")
    print(info["sha256"], info["bytes"], info["entries"])
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PAYLOAD = HERE / "payload"
MIB = 1024 * 1024

# Import closure used for the minimal python profile (what the runtime test's
# probes need).  Run with -I -S -B so only the standard library is consulted.
PY_IMPORT_PROBE = r'''
import json, os, sys
import json, socket, time, argparse, traceback, linecache, locale, gettext, shutil, gzip, zlib
import encodings.idna, encodings.punycode, stringprep
files = set()
for name, mod in list(sys.modules.items()):
    f = getattr(mod, "__file__", None)
    if f and os.path.exists(f):
        files.add(os.path.realpath(f))
print(json.dumps(sorted(files)))
'''

# Top-level stdlib entries left out of the "stdlib" python profile.
PY_STDLIB_EXCLUDE = {
    "test", "__pycache__", "idlelib", "tkinter", "turtledemo", "ensurepip",
    "pydoc_data", "venv", "lib2to3", "site-packages",
}

DEFAULT_DIRS = {
    "dev": 0o040755,
    "dev/shm": 0o041777,
    "proc": 0o040555,
    "sys": 0o040555,
    "tmp": 0o041777,
}

DEFAULT_DEVICES = {
    "dev/console": (0o020600, (5, 1)),
    "dev/null": (0o020666, (1, 3)),
    "dev/ttyS0": (0o020600, (4, 64)),
    "dev/port": (0o020600, (1, 4)),
    "dev/urandom": (0o020666, (1, 9)),
    "dev/random": (0o020666, (1, 8)),
    "dev/zero": (0o020666, (1, 5)),
}


class PackError(RuntimeError):
    """Raised for every staging / packing problem (missing runtime, bad input)."""


def fail(message: str) -> "NoReturn":
    raise PackError(message)


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------
def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def run(cmd, **kwargs) -> str:
    argv = [str(c) for c in cmd]
    result = subprocess.run(argv, capture_output=True, text=True, **kwargs)
    if result.returncode != 0:
        fail("command failed (%d): %s\n%s\n%s" % (
            result.returncode, " ".join(argv), result.stdout[-1500:], result.stderr[-1500:]))
    return result.stdout


def require_static_elf(data: bytes, what: str) -> None:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        fail("%s: not an ELF file" % what)
    if data[4] != 2 or data[5] != 1:
        fail("%s: not a 64-bit little-endian ELF" % what)
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_type not in (2, 3) or e_machine != 62:
        fail("%s: not an x86-64 executable ELF" % what)
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    if e_phentsize < 56 or e_phnum == 0 or e_phoff + e_phentsize * e_phnum > len(data):
        fail("%s: malformed ELF program headers" % what)
    for i in range(e_phnum):
        p_type = struct.unpack_from("<I", data, e_phoff + i * e_phentsize)[0]
        if p_type == 3:
            fail("%s: dynamic ELF (PT_INTERP); must be a static executable" % what)


def ldd_libraries(path: Path, allow_missing: bool = False) -> list[str]:
    result = subprocess.run(["ldd", str(path)], capture_output=True, text=True)
    text = result.stdout + result.stderr
    if result.returncode != 0 and "not a dynamic executable" in text:
        return []
    libs: list[str] = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("linux-vdso"):
            continue
        if "=>" in line:
            rhs = line.split("=>", 1)[1].strip()
            if rhs.startswith("not found"):
                if allow_missing:
                    continue
                fail("ldd %s: unresolved library: %s" % (path, line))
            item = rhs.split(" (", 1)[0].strip()
            if item.startswith("/"):
                libs.append(item)
        elif line.startswith("/"):
            libs.append(line.split(" (", 1)[0].strip())
    return libs


def lib_guest_path(path: str) -> str:
    base = os.path.basename(path)
    if base.startswith("ld-linux"):
        return "usr/lib64/" + base
    return "usr/lib/x86_64-linux-gnu/" + base


def is_elf(path: Path) -> bool:
    try:
        with open(path, "rb") as handle:
            return handle.read(4) == b"\x7fELF"
    except OSError:
        return False


def version_key(text: str) -> tuple:
    return tuple(int(part) if part.isdigit() else 0
                 for part in re.split(r"[^0-9]+", text) if part)


def encode_argv(argv) -> bytes:
    """Encode a task argv as NUL separated bytes with a trailing NUL."""
    if not argv:
        fail("argv is empty")
    items = [item if isinstance(item, bytes) else str(item).encode("utf-8") for item in argv]
    if len(items) > 4096:
        fail("argv has %d entries (limit 4096)" % len(items))
    for item in items:
        if b"\0" in item:
            fail("argv item must not contain NUL")
    data = b"\0".join(items) + b"\0"
    if len(data) > (1 << 20):
        fail("task argv is %d bytes (limit 1 MiB)" % len(data))
    return data


# ---------------------------------------------------------------------------
# Stage
# ---------------------------------------------------------------------------
class Stage:
    """Writes files into a staged rootfs directory and records their hashes."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.files: dict[str, dict] = {}

    def write(self, guest: str, data: bytes, mode: int = 0o644) -> None:
        if guest in self.files:
            fail("duplicate staged path: %s" % guest)
        target = self.root / guest
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        os.chmod(target, mode)
        self.files[guest] = {"path": guest, "bytes": len(data), "sha256": sha256_bytes(data)}

    def copy(self, guest: str, host: Path, mode: int = 0o644) -> None:
        self.write(guest, Path(host).read_bytes(), mode)

    def total_bytes(self) -> int:
        return sum(item["bytes"] for item in self.files.values())


# ---------------------------------------------------------------------------
# .NET discovery
# ---------------------------------------------------------------------------
def dotnet_candidates(explicit=None, extra_dirs=(), repo=None) -> list[Path]:
    """Every place searched for a Linux .NET installation, in priority order."""
    seen: list[Path] = []

    def add(path) -> None:
        if path is None:
            return
        candidate = Path(path)
        if candidate not in seen:
            seen.append(candidate)

    add(explicit)
    add(os.environ.get("DOTNET_ROOT"))
    add(Path(os.path.expanduser("~")) / ".dotnet")
    for fixed in ("/usr/share/dotnet", "/usr/lib/dotnet", "/usr/local/share/dotnet"):
        add(fixed)
    opt = Path("/opt")
    if opt.is_dir():
        for child in sorted(opt.iterdir()):
            if not child.is_dir():
                continue
            add(child)
            add(child / "dotnet")
            try:
                grandchildren = sorted(child.iterdir())
            except OSError:
                grandchildren = []
            for grand in grandchildren:
                if grand.is_dir():
                    add(grand)
                    add(grand / "dotnet")
    for extra in extra_dirs or ():
        add(extra)
    if repo is not None:
        work = Path(repo) / ".work"
        if work.is_dir():
            for pattern in ("dotnet", "*dotnet*", "*/dotnet", "*/*/dotnet",
                            "*/usr/share/dotnet", "*/*/usr/share/dotnet"):
                for found in sorted(work.glob(pattern)):
                    add(found)
    return seen


def _has_dotnet_runtime(root: Path) -> bool:
    shared = root / "shared" / "Microsoft.NETCore.App"
    if not shared.is_dir():
        return False
    try:
        return any(p.is_dir() for p in shared.iterdir())
    except OSError:
        return False


def find_dotnet_root(explicit=None, extra_dirs=(), repo=None) -> Path:
    """Locate a real Linux .NET installation; raises PackError (缺测) if absent."""
    candidates = dotnet_candidates(explicit, extra_dirs, repo)
    for candidate in candidates:
        if _has_dotnet_runtime(candidate):
            return candidate.resolve()
    raise PackError(
        "no Linux .NET runtime found (缺测): none of the searched paths contain "
        "shared/Microsoft.NETCore.App: %s -- pass dotnet_root=... or set DOTNET_ROOT"
        % ", ".join(str(c) for c in candidates))


def pick_dotnet_version(root: Path, wanted: str | None = None, major: str = "11") -> str:
    shared = Path(root) / "shared" / "Microsoft.NETCore.App"
    if not shared.is_dir():
        fail("no shared/Microsoft.NETCore.App under %s" % root)
    versions = sorted((p.name for p in shared.iterdir() if p.is_dir()), key=version_key)
    if wanted:
        if wanted not in versions:
            fail("Microsoft.NETCore.App %s not found under %s (have: %s)" % (
                wanted, shared, ", ".join(versions)))
        return wanted
    wanted_major = [v for v in versions if v.split(".")[0] == str(major)]
    if not wanted_major:
        fail("no Microsoft.NETCore.App %s.x runtime under %s (have: %s)" % (
            major, shared, ", ".join(versions)))
    return wanted_major[-1]


def pick_csc(root: Path) -> Path:
    found = sorted(Path(root).glob("sdk/*/Roslyn/bincore/csc.dll"),
                   key=lambda p: version_key(p.parts[-4]))
    if not found:
        fail("no Roslyn csc.dll under %s/sdk" % root)
    return found[-1]


def pick_ref_pack(root: Path, runtime_version: str) -> Path:
    major = runtime_version.split(".")[0]
    packs = Path(root) / "packs" / "Microsoft.NETCore.App.Ref"
    found = sorted((p for p in packs.glob("%s.*/ref/net%s.0" % (major, major)) if p.is_dir()),
                   key=lambda p: version_key(p.parts[-3]))
    if not found:
        fail("no Microsoft.NETCore.App.Ref %s.x ref pack under %s" % (major, packs))
    return found[-1]


# ---------------------------------------------------------------------------
# Compile helpers (deterministic: compile twice into separate dirs, compare)
# ---------------------------------------------------------------------------
def compile_static_c(source: Path, *, out_dir: Path, name: str | None = None,
                     cppflags=(), std: str = "c17", opt: str = "-O2",
                     cc: str = "gcc") -> bytes:
    """Compile a C source into a static x86-64 ELF twice and compare bytes."""
    source = Path(source)
    name = name or source.stem
    outs = []
    for index in (0, 1):
        target = Path(out_dir) / ("%s.%d" % (name, index)) / name
        target.parent.mkdir(parents=True, exist_ok=True)
        run([cc, "-std=" + std, opt, "-static", "-fno-pie", "-no-pie",
             "-Wl,--build-id=none", "-Wall", "-Wextra", "-Werror", *cppflags,
             "-o", target, source])
        outs.append(target.read_bytes())
    if outs[0] != outs[1]:
        fail("%s compiled twice produced different bytes" % name)
    return outs[0]


def compile_dotnet_exe(dotnet_root: Path, *, source: Path, out_dir: Path,
                       name: str = "probe.dll", ref_dir: Path | None = None,
                       runtime_version: str | None = None, extra_refs=(),
                       extra_csc_args=()) -> bytes:
    """Compile a C# source with the SDK's csc against the local ref pack."""
    dotnet_root = Path(dotnet_root)
    source = Path(source)
    version = runtime_version or pick_dotnet_version(dotnet_root)
    refs = sorted(Path(ref_dir or pick_ref_pack(dotnet_root, version)).glob("*.dll"))
    if not refs:
        fail("no reference assemblies found for %s" % version)
    csc = pick_csc(dotnet_root)
    outs = []
    for index in (0, 1):
        target = Path(out_dir) / ("%s.%d" % (name, index)) / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            target.unlink()
        cmd = [dotnet_root / "dotnet", csc, "-nologo", "-target:exe", "-optimize+",
               "-deterministic", "-warnaserror", "-nullable:enable",
               *extra_csc_args, "-out:%s" % target]
        cmd += ["-r:%s" % ref for ref in refs]
        cmd += ["-r:%s" % ref for ref in extra_refs]
        cmd.append(source)
        run(cmd)
        outs.append(target.read_bytes())
    if outs[0] != outs[1]:
        fail("%s compiled twice produced different bytes" % name)
    return outs[0]


def runtimeconfig_bytes(runtime_version: str, *, invariant: bool = True,
                        sockets_http: bool = True, tfm: str | None = None) -> bytes:
    """Framework-dependent runtimeconfig.json pinned to the real runtime version."""
    major = runtime_version.split(".")[0]
    properties = {}
    if invariant:
        properties["System.Globalization.Invariant"] = True
    if sockets_http:
        properties["System.Net.Http.UseSocketsHttpHandler"] = True
    doc = {
        "runtimeOptions": {
            "tfm": tfm or ("net%s.0" % major),
            "framework": {"name": "Microsoft.NETCore.App", "version": runtime_version},
            "rollForward": "Disable",
            "configProperties": properties,
        }
    }
    return (json.dumps(doc, separators=(",", ":")) + "\n").encode("utf-8")


# ---------------------------------------------------------------------------
# Shared library closure
# ---------------------------------------------------------------------------
def stage_ldd_closure(stage: Stage, required_elfs=(), optional_elfs=()) -> dict:
    """Stage the ldd shared-library closure of the given host ELF files."""
    libs: dict[str, str] = {}
    for path in required_elfs:
        for lib in ldd_libraries(Path(path)):
            libs.setdefault(lib_guest_path(lib), os.path.realpath(lib))
    for path in optional_elfs:
        for lib in ldd_libraries(Path(path), allow_missing=True):
            libs.setdefault(lib_guest_path(lib), os.path.realpath(lib))
    if required_elfs and "usr/lib64/ld-linux-x86-64.so.2" not in libs:
        fail("ldd did not report the ELF interpreter ld-linux-x86-64.so.2")
    added = []
    for guest, real in sorted(libs.items()):
        if guest in stage.files:
            continue
        stage.write(guest, Path(real).read_bytes(), 0o755)
        added.append(guest)
    return {"libs": sorted(libs), "added": added}


# ---------------------------------------------------------------------------
# python closure
# ---------------------------------------------------------------------------
def python_closure(python: Path = Path("/usr/bin/python3")) -> dict:
    """Resolve a host python3: real binary, version, stdlib dirs, import closure."""
    python = Path(python)
    if not python.exists():
        fail("python not found: %s" % python)
    real = Path(os.path.realpath(python))
    info = run([real, "-I", "-S", "-B", "-c",
                "import sysconfig, sys; p = sysconfig.get_paths(); "
                "print(p['stdlib']); print(p['platstdlib']); "
                "print(sys.version.split()[0]); print(sys.executable)"]).splitlines()
    closure = json.loads(run([real, "-I", "-S", "-B", "-c", PY_IMPORT_PROBE]))
    files = [Path(item) for item in closure]
    return {
        "real": real,
        "name": real.name,
        "version": info[2],
        "stdlib": Path(info[0]),
        "platstdlib": Path(info[1]),
        "files": files,
        "so": [p for p in files if p.suffix == ".so" or ".so." in p.name],
    }


def _python_stdlib_files(stdlib: Path, platstdlib: Path) -> list[Path]:
    roots: list[Path] = []
    for root in (stdlib, platstdlib):
        if root and root.is_dir() and root not in roots:
            roots.append(root)
    files: list[Path] = []
    seen: set[str] = set()
    for root in roots:
        for dirpath, dirs, names in os.walk(root):
            rel_parts = Path(dirpath).relative_to(root).parts
            if not rel_parts:
                dirs[:] = [d for d in dirs
                           if d not in PY_STDLIB_EXCLUDE and not d.startswith("config-")]
            else:
                dirs[:] = [d for d in dirs if d != "__pycache__"]
            for name in sorted(names):
                path = Path(dirpath) / name
                if path.is_symlink() or not path.is_file() or path.suffix == ".pyc":
                    continue
                real = os.path.realpath(path)
                if real in seen:
                    continue
                seen.add(real)
                files.append(path)
    return sorted(files)


PY_CHECK_MINIMAL = ["json", "socket", "time", "argparse", "traceback", "linecache",
                    "locale", "gettext", "shutil", "gzip", "zlib", "encodings.idna"]
PY_CHECK_STDLIB = PY_CHECK_MINIMAL + [
    "hashlib", "decimal", "sqlite3", "ssl", "ctypes", "email.parser", "http.server",
    "urllib.request", "asyncio", "xml.etree.ElementTree", "unittest", "csv",
    "base64", "uuid", "zipfile", "logging", "subprocess", "multiprocessing",
]


def _check_staged_python(stage_dir: Path, binary_name: str, modules) -> None:
    env = dict(os.environ)
    env["PYTHONHOME"] = str(stage_dir / "usr")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    staged = stage_dir / "usr" / "bin" / binary_name
    code = "import %s; print('PY_STAGE_OK')" % ", ".join(modules)
    result = subprocess.run([str(staged), "-S", "-B", "-c", code],
                            capture_output=True, text=True, env=env)
    if result.returncode != 0 or "PY_STAGE_OK" not in result.stdout:
        fail("staged python import check failed (PYTHONHOME=%s):\n%s\n%s" % (
            env["PYTHONHOME"], result.stdout[-800:], result.stderr[-800:]))


# ---------------------------------------------------------------------------
# Payload archive (RTP1) + unpacker
# ---------------------------------------------------------------------------
def build_rtp(files) -> bytes:
    """Serialize (guest path, mode, data) entries as a gzip-compressed RTP1 payload.

    Layout (inside the gzip stream): b"RTP1\\n" then repeated
    kind(1) | name_len(u32 LE) | mode(u32 LE) | size(u64 LE) | name | data,
    terminated by b"Z".  payload/unpack.py streams it into the rootfs.
    """
    raw = bytearray(b"RTP1\n")
    for name, mode, data in sorted(files):
        encoded = name.encode("ascii")
        raw += b"F"
        raw += len(encoded).to_bytes(4, "little")
        raw += int(mode).to_bytes(4, "little")
        raw += len(data).to_bytes(8, "little")
        raw += encoded
        raw += data
    raw += b"Z"
    return gzip.compress(bytes(raw), compresslevel=9, mtime=0)


def stage_unpacker(stage: Stage, guest: str = "rt/unpack.py") -> dict:
    """Stage payload/unpack.py, the guest-side RTP1 streamer."""
    if guest in stage.files:
        return {"guest": guest, "skipped": True}
    data = (PAYLOAD / "unpack.py").read_bytes()
    stage.write(guest, data, 0o644)
    return {"guest": guest, "bytes": len(data), "sha256": sha256_bytes(data)}


def stage_mount_tool(stage: Stage, *, out_dir: Path, guest: str = "rt/rt-mount") -> dict:
    """Compile payload/rt-mount.c (static) and stage it as a tmpfs mount helper."""
    source = PAYLOAD / "rt-mount.c"
    data = compile_static_c(source, out_dir=out_dir, name="rt-mount")
    stage.write(guest, data, 0o755)
    return {"guest": guest, "bytes": len(data), "sha256": sha256_bytes(data),
            "sourceSha256": sha256_file(source)}


# ---------------------------------------------------------------------------
# Runtime staging blocks
# ---------------------------------------------------------------------------
def stage_minimal_etc(stage: Stage) -> None:
    """Minimal /etc for the guest (passwd/group/hosts/nsswitch)."""
    stage.write("etc/passwd",
                b"root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/tmp:/bin/sh\n", 0o644)
    stage.write("etc/group", b"root:x:0:\nnogroup:x:65534:\n", 0o644)
    stage.write("etc/hosts", b"127.0.0.1 localhost\n", 0o644)
    stage.write("etc/nsswitch.conf", b"passwd: files\ngroup: files\nhosts: files\n", 0o644)


def stage_task_init(stage: Stage, *, agent: Path, argv, timeout: int | None = 60) -> dict:
    """Stage guest/task task-init: /init, /task/argv (NUL separated) and /task/timeout."""
    agent = Path(agent)
    if not agent.is_file():
        fail("task-init not found: %s" % agent)
    data = agent.read_bytes()
    require_static_elf(data, "task-init")
    stage.write("init", data, 0o755)
    encoded = encode_argv(argv)
    stage.write("task/argv", encoded, 0o644)
    if timeout is not None:
        if not 0 <= int(timeout) <= 2592000:
            fail("timeout must be 0..2592000 seconds")
        stage.write("task/timeout", str(int(timeout)).encode("ascii"), 0o644)
    return {"agent": str(agent), "agentSha256": sha256_bytes(data),
            "argv": [item if isinstance(item, str) else item.decode("utf-8", "replace")
                     for item in argv],
            "timeout": timeout}


def stage_dotnet(stage: Stage, *, root=None, version: str | None = None,
                 payload: bool = True, archive: str = "rt/payload/dotnet.rtp.gz",
                 repo=None, extra_dirs=(), major: str = "11") -> dict:
    """Stage the real .NET runtime (host + host/fxr + shared framework) + ldd closure.

    payload=True stores everything as a gzip RTP1 archive (streamed by
    rt/unpack.py in the guest); payload=False writes the files inline.
    """
    if root is None:
        root = find_dotnet_root(None, extra_dirs, repo)
    root = Path(root)
    if not _has_dotnet_runtime(root):
        fail("no shared/Microsoft.NETCore.App under %s" % root)
    version = pick_dotnet_version(root, version, major)
    runtime_dir = root / "shared" / "Microsoft.NETCore.App" / version
    host = root / "dotnet"
    if not host.is_file():
        fail("dotnet host binary not found: %s" % host)

    files: list[tuple[str, int, bytes]] = [("usr/share/dotnet/dotnet", 0o755, host.read_bytes())]
    fxr_root = root / "host" / "fxr"
    if fxr_root.is_dir():
        for fxr_dir in sorted(fxr_root.glob("%s.*" % major),
                              key=lambda p: version_key(p.name)):
            for path in sorted(fxr_dir.rglob("*")):
                if not path.is_file():
                    continue
                rel = path.relative_to(fxr_dir).as_posix()
                files.append(("usr/share/dotnet/host/fxr/%s/%s" % (fxr_dir.name, rel),
                              0o755 if os.access(path, os.X_OK) else 0o644,
                              path.read_bytes()))
    runtime_files = 0
    runtime_bytes = 0
    native_libs: list[Path] = []
    for path in sorted(runtime_dir.rglob("*")):
        if path.is_dir():
            continue
        rel = path.relative_to(runtime_dir).as_posix()
        data = path.read_bytes()
        mode = 0o755 if os.access(path, os.X_OK) else 0o644
        files.append(("usr/share/dotnet/shared/Microsoft.NETCore.App/%s/%s" % (version, rel),
                      mode, data))
        runtime_files += 1
        runtime_bytes += len(data)
        if is_elf(path) and (rel.endswith(".so") or ".so." in rel):
            native_libs.append(path)

    payload_meta = None
    if payload:
        blob = build_rtp(files)
        stage.write(archive, blob, 0o644)
        payload_meta = {"archive": archive, "files": len(files),
                        "rawBytes": sum(len(data) for _, _, data in files),
                        "bytes": len(blob), "sha256": sha256_bytes(blob)}
    else:
        for guest, mode, data in files:
            stage.write(guest, data, mode)

    closure = stage_ldd_closure(stage, [host], optional_elfs=native_libs)
    return {
        "root": str(root),
        "runtimeVersion": version,
        "hostSha256": sha256_file(host),
        "runtimeFiles": runtime_files,
        "runtimeBytes": runtime_bytes,
        "payload": payload_meta,
        "libs": closure["libs"],
        "nativeLibs": [str(p) for p in native_libs],
    }


def stage_node(stage: Stage, *, path: Path = Path("/usr/bin/node"), payload: bool = True,
               strip: bool = True, archive: str = "rt/payload/node.rtp.gz",
               build_dir: Path | None = None) -> dict:
    """Stage the real host node binary (+ ldd closure), optionally payload/destripped."""
    path = Path(path)
    if not path.is_file():
        fail("node not found: %s" % path)
    original = path.read_bytes()
    version = run([path, "--version"]).strip()
    if strip:
        temp_dir = Path(tempfile.mkdtemp(prefix="rp-node-", dir=str(build_dir) if build_dir else None))
        try:
            stripped = temp_dir / "node"
            stripped.write_bytes(original)
            os.chmod(stripped, 0o755)
            run(["strip", stripped])
            node_bytes = stripped.read_bytes()
            stripped_version = run([stripped, "--version"]).strip()
            if stripped_version != version:
                fail("stripped node reports %r instead of %r" % (stripped_version, version))
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)
    else:
        node_bytes = original

    payload_meta = None
    if payload:
        blob = build_rtp([("usr/bin/node", 0o755, node_bytes)])
        stage.write(archive, blob, 0o644)
        payload_meta = {"archive": archive, "files": 1, "rawBytes": len(node_bytes),
                        "bytes": len(blob), "sha256": sha256_bytes(blob)}
    else:
        stage.write("usr/bin/node", node_bytes, 0o755)

    closure = stage_ldd_closure(stage, [path])
    return {
        "source": str(path),
        "version": version,
        "originalSha256": sha256_bytes(original),
        "originalBytes": len(original),
        "sha256": sha256_bytes(node_bytes),
        "bytes": len(node_bytes),
        "stripped": bool(strip),
        "payload": payload_meta,
        "libs": closure["libs"],
    }


def stage_python(stage: Stage, *, path: Path = Path("/usr/bin/python3"),
                 profile: str = "stdlib") -> dict:
    """Stage the real host python3 + standard library.

    profile="minimal": only the module closure the runtime-test probes need
    (~1.7 MiB, 73 files).  profile="stdlib": the full standard library except
    test/idlelib/tkinter/turtledemo/ensurepip/pydoc_data/venv/lib2to3 and
    __pycache__ (~19 MiB, ~1000 files), suitable for arbitrary guest scripts.
    """
    info = python_closure(path)
    real, name = info["real"], info["name"]
    if not str(real).startswith("/usr/"):
        fail("python must live under /usr for a self-contained initramfs: %s" % real)
    if profile not in ("minimal", "stdlib"):
        fail("unknown python profile: %s" % profile)
    if profile == "minimal":
        files = info["files"]
        check_modules = PY_CHECK_MINIMAL
    else:
        files = _python_stdlib_files(info["stdlib"], info["platstdlib"])
        check_modules = PY_CHECK_STDLIB

    stage.write("usr/bin/" + name, real.read_bytes(), 0o755)
    so_paths: list[Path] = []
    py_bytes = 0
    for src in files:
        if not (src.is_relative_to(info["stdlib"]) or src.is_relative_to(info["platstdlib"])):
            fail("python stdlib file escaped the stdlib: %s" % src)
        guest = str(src).lstrip("/")
        if guest in stage.files:
            continue
        data = src.read_bytes()
        stage.write(guest, data, 0o644)
        py_bytes += len(data)
        if src.suffix == ".so" or ".so." in src.name:
            so_paths.append(src)

    _check_staged_python(stage.root, name, check_modules)
    closure = stage_ldd_closure(stage, [real] + so_paths)
    return {
        "source": str(real),
        "name": name,
        "version": info["version"],
        "profile": profile,
        "sha256": sha256_file(real),
        "stdlibFiles": len(files),
        "stdlibBytes": py_bytes,
        "binaryName": name,
        "libs": closure["libs"],
    }


def stage_shells(stage: Stage, *, bash: Path = Path("/usr/bin/bash"),
                 dash: Path = Path("/usr/bin/dash")) -> dict:
    """Stage real bash + dash (+ ldd closure)."""
    bash, dash = Path(bash), Path(dash)
    for label, path in (("bash", bash), ("dash", dash)):
        if not path.is_file():
            fail("%s not found: %s" % (label, path))
    bash_bytes = bash.read_bytes()
    stage.write("usr/bin/bash", bash_bytes, 0o755)
    first = run([bash, "--version"]).splitlines()[0]
    match = re.search(r"version (\S+)", first)
    if not match:
        fail("cannot parse bash version from %r" % first)
    dash_bytes = dash.read_bytes()
    stage.write("usr/bin/dash", dash_bytes, 0o755)
    closure = stage_ldd_closure(stage, [bash, dash])
    return {
        "bash": {"source": str(bash), "version": match.group(1), "sha256": sha256_bytes(bash_bytes)},
        "dash": {"source": str(dash), "sha256": sha256_bytes(dash_bytes)},
        "libs": closure["libs"],
    }


def stage_runtimes(stage: Stage, *, dotnet: bool = True, node: bool = True,
                   python: bool = True, shells: bool = True, payload: bool = True,
                   python_profile: str = "stdlib", dotnet_root=None,
                   dotnet_version: str | None = None, node_path=Path("/usr/bin/node"),
                   python_path=Path("/usr/bin/python3"), bash_path=Path("/usr/bin/bash"),
                   dash_path=Path("/usr/bin/dash"), repo=None, extra_dirs=(),
                   build_dir: Path | None = None) -> dict:
    """Stage the standard runtime set (dotnet + node + python + bash + dash).

    payload=True keeps dotnet/node as gzip RTP1 archives under rt/payload and
    stages rt/unpack.py (the guest must stream them in before use);
    payload=False writes every runtime inline.  Inline images need the guest
    rootfs (tmpfs, default 50% of guest RAM) to hold the uncompressed content.
    """
    meta: dict = {"payload": bool(payload)}
    if dotnet:
        meta["dotnet"] = stage_dotnet(stage, root=dotnet_root, version=dotnet_version,
                                      payload=payload, repo=repo, extra_dirs=extra_dirs)
    if node:
        meta["node"] = stage_node(stage, path=node_path, payload=payload, build_dir=build_dir)
    if python:
        meta["python"] = stage_python(stage, path=python_path, profile=python_profile)
    if shells:
        meta["shells"] = stage_shells(stage, bash=bash_path, dash=dash_path)
    if payload:
        meta["unpacker"] = stage_unpacker(stage)
    return meta


# ---------------------------------------------------------------------------
# Rootfs entries / deterministic newc cpio / gzip pack
# ---------------------------------------------------------------------------
def detect_python_name(stage_dir: Path) -> str:
    usr_bin = stage_dir / "usr" / "bin"
    if usr_bin.is_dir():
        candidates = sorted((p.name for p in usr_bin.glob("python3.*") if p.is_file()))
        if candidates:
            return candidates[-1]
    return "python3.14"


def auto_symlinks(stage_dir: Path, python_bin_name: str | None = None) -> dict[str, str]:
    links = {"bin": "usr/bin", "lib": "usr/lib", "lib64": "usr/lib64"}
    name = python_bin_name or detect_python_name(stage_dir)
    if (stage_dir / "usr" / "bin" / "dash").is_file():
        links["usr/bin/sh"] = "dash"
    if (stage_dir / "usr" / "bin" / name).is_file():
        links["usr/bin/python3"] = name
    real_dotnet = (stage_dir / "usr" / "share" / "dotnet" / "dotnet").is_file()
    payload_dotnet = (stage_dir / "rt" / "payload" / "dotnet.rtp.gz").is_file()
    if real_dotnet or payload_dotnet:
        links["usr/bin/dotnet"] = "../share/dotnet/dotnet"
    if payload_dotnet and not real_dotnet:
        links["usr/share/dotnet"] = "/rt/work/usr/share/dotnet"
    return links


def collect_entries(stage_dir: Path, python_bin_name: str | None = None, *,
                    symlinks: dict | None = None, devices: dict | None = None,
                    dirs: dict | None = None) -> dict[str, tuple[int, bytes, tuple[int, int]]]:
    """Build the complete newc entry map (name -> mode, data, rdev)."""
    stage_dir = Path(stage_dir)
    name_for_python = python_bin_name or detect_python_name(stage_dir)
    entries: dict[str, tuple[int, bytes, tuple[int, int]]] = {}

    def ensure_parents(name: str) -> None:
        parts = name.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            parent = "/".join(parts[:i])
            entries.setdefault(parent, (0o040755, b"", (0, 0)))

    for root, dirnames, filenames in os.walk(stage_dir):
        dirnames.sort()
        filenames.sort()
        rel = Path(root).relative_to(stage_dir).as_posix()
        if rel != ".":
            entries[rel] = (0o040755, b"", (0, 0))
        for filename in filenames:
            path = Path(root) / filename
            guest = (rel + "/" + filename) if rel != "." else filename
            mode = 0o100755 if (path.stat().st_mode & 0o111) else 0o100644
            entries[guest] = (mode, path.read_bytes(), (0, 0))

    special_dirs = dict(DEFAULT_DIRS)
    special_dirs.update(dirs or {})
    for name, mode in special_dirs.items():
        ensure_parents(name)
        entries[name] = (mode, b"", (0, 0))

    device_map = dict(DEFAULT_DEVICES)
    device_map.update(devices or {})
    for name, (mode, rdev) in device_map.items():
        ensure_parents(name)
        entries[name] = (mode, b"", rdev)

    link_map = auto_symlinks(stage_dir, name_for_python)
    link_map.update(symlinks or {})
    for name, target in link_map.items():
        ensure_parents(name)
        entries[name] = (0o120777, target.encode("ascii"), (0, 0))
    return entries


def newc_image(entries: dict[str, tuple[int, bytes, tuple[int, int]]],
               owners: dict[str, tuple[int, int]] | None = None) -> bytes:
    """Serialize the entry map as a deterministic newc cpio archive.

    owners maps an entry name to (uid, gid); entries not listed are uid=gid=0.
    """
    owners = owners or {}
    out = bytearray()
    ino = 0
    for name in sorted(entries):
        mode, data, rdev = entries[name]
        uid, gid = owners.get(name, (0, 0))
        ino += 1
        raw = name.encode("ascii") + b"\0"
        fields = (ino, mode, uid, gid, 1, 0, len(data), 0, 0, rdev[0], rdev[1], len(raw), 0)
        out += b"070701"
        out += b"".join(b"%08x" % value for value in fields)
        out += raw
        out += b"\0" * (-len(out) % 4)
        out += data
        out += b"\0" * (-len(out) % 4)
    ino += 1
    raw = b"TRAILER!!!\0"
    fields = (ino, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(raw), 0)
    out += b"070701"
    out += b"".join(b"%08x" % value for value in fields)
    out += raw
    out += b"\0" * (-len(out) % 512)
    return bytes(out)


def verify_cpio(cpio: bytes, required=None) -> list[str]:
    """Parse the newc archive back, check ordering and required paths."""
    names: list[str] = []
    off = 0
    while True:
        if off + 110 > len(cpio) or cpio[off:off + 6] != b"070701":
            fail("cpio parse failed at offset %d" % off)
        fields = [int(cpio[off + 6 + i * 8: off + 14 + i * 8], 16) for i in range(13)]
        size = fields[6]
        name_len = fields[11]
        name = cpio[off + 110: off + 110 + name_len - 1].decode("ascii")
        off += 110 + name_len
        off += -off % 4
        if name == "TRAILER!!!":
            break
        off += size
        off += -off % 4
        names.append(name)
        if len(names) > 100000:
            fail("cpio parse ran away")
    if names != sorted(names):
        fail("cpio entries are not sorted")
    missing = sorted(set(required or ()) - set(names))
    if missing:
        fail("cpio is missing required paths: %s" % ", ".join(missing))
    return names


def pack_rootfs(stage, out_path, *, python_bin_name: str | None = None, required=None,
                symlinks: dict | None = None, devices: dict | None = None,
                dirs: dict | None = None, owners: dict | None = None,
                compress: str = "auto", verify_reproducible: bool = True) -> dict:
    """Pack a stage (Stage or stage dir) as a deterministic newc cpio.

    compress: "auto" (gzip when out_path ends with .gz, else plain cpio),
    "gzip" or "none".  The archive is packed twice and compared; required
    paths (if given) must exist.  Returns path/bytes/sha256/cpio hashes.
    """
    stage_dir = stage.root if isinstance(stage, Stage) else Path(stage)
    out_path = Path(out_path)
    if compress == "auto":
        compress = "gzip" if out_path.name.endswith(".gz") else "none"
    if compress not in ("gzip", "none"):
        fail("unknown compress mode: %s" % compress)

    def pack_once():
        entries = collect_entries(stage_dir, python_bin_name, symlinks=symlinks,
                                  devices=devices, dirs=dirs)
        cpio = newc_image(entries, owners)
        names = verify_cpio(cpio, required)
        if compress == "gzip":
            blob = gzip.compress(cpio, compresslevel=9, mtime=0)
        else:
            blob = cpio
        return {
            "entries": len(names),
            "cpioBytes": len(cpio),
            "cpioSha256": sha256_bytes(cpio),
            "bytes": len(blob),
            "sha256": sha256_bytes(blob),
        }, blob

    info_a, blob_a = pack_once()
    if verify_reproducible:
        info_b, blob_b = pack_once()
        if info_a != info_b or blob_a != blob_b:
            fail("packing twice produced different archives: %r vs %r" % (info_a, info_b))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_name(out_path.name + ".tmp")
    tmp_path.write_bytes(blob_a)
    os.replace(tmp_path, out_path)
    info = dict(info_a)
    info.update({"path": str(out_path), "compression": compress})
    return info


def write_manifest(path: Path, manifest: dict) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return path
