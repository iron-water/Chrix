#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage the minimal PostgreSQL 18 + Python guest workload tree for initramfs packaging.

Copies only what the WHP P1-03/P1-08 HTTP + real PostgreSQL order case needs:

* the PostgreSQL 18 server binaries and the few share/lib files that initdb,
  the server and the default plpgsql extension require;
* the Python 3 interpreter plus the transitive stdlib closure of the three
  workload scripts (computed with a clean isolated import probe);
* the shared-library closure reported by ldd (loader included, soname paths
  kept, real content copied);
* the workload scripts themselves under /opt/chrix-workloads.

The output directory is a rootfs overlay using the same absolute paths as
Ubuntu 26.04. Nothing on the host is modified. Sources are limited to explicit
/usr paths, the repository workload directory and ldd-resolved libraries;
host credentials, /etc, /home, /root, the host PostgreSQL cluster and its data
directory are never read or copied.

After staging, the tree is verified through its own loader
(``--inhibit-cache`` + staged library path): every ELF dependency must resolve
inside the stage, the staged postgres must initdb/start/answer/stop in a
temporary directory, and the staged Python must import the workload modules
from the staged stdlib.

Run on the WSL Ubuntu 26.04 build host:

    python3 -B tests/whp/workloads/stage_initramfs.py --out /tmp/chrix-stage
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
DEFAULT_WORKLOADS = REPO_ROOT / "guest/workloads"
DEFAULT_TESTER = REPO_ROOT / "tests/whp/workloads/pg_order_case.py"
DEFAULT_PYTHON = pathlib.Path("/usr/bin/python3")

PG_BINARIES = ("postgres", "initdb", "pg_ctl", "psql", "pg_isready", "pg_controldata")
PG_SHARE_FILES = (
    "postgres.bki",
    "postgresql.conf.sample",
    "pg_hba.conf.sample",
    "pg_ident.conf.sample",
    "system_constraints.sql",
    "system_functions.sql",
    "system_views.sql",
    "information_schema.sql",
    "snowball_create.sql",
    "errcodes.txt",
    "sql_features.txt",
    "catalog_version",
)
PG_SHARE_DIRS = ("timezonesets", "tsearch_data")
PG_EXTENSION_FILES = ("plpgsql.control", "plpgsql--1.0.sql")
PG_LIB_FILES = ("plpgsql.so", "dict_snowball.so")
ALLOWED_READ_PREFIXES = (
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/share/postgresql/",
    "/usr/bin/",
)
FORBIDDEN_NAME_PARTS = ("shadow", "gshadow", ".pgpass", "pgpass", "id_rsa", "id_ed25519")
PROBE_NAMES = ("privdrop", "order_http", "order_query", "pg_order_case")
# Modules imported lazily at run time: traceback on error paths and the IDNA
# codec that socket.getaddrinfo() consults even for numeric addresses.
LAZY_MODULES = ("traceback", "encodings.idna", "encodings.punycode", "stringprep")


class StageError(RuntimeError):
    pass


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def is_elf(path):
    try:
        with open(path, "rb") as handle:
            return handle.read(4) == b"\x7fELF"
    except OSError:
        return False


def source_allowed(real, extra_dirs):
    text = str(real)
    if any(part in real.parts for part in (".ssh", "root")) and not text.startswith("/usr/"):
        return False
    if any(name in text for name in FORBIDDEN_NAME_PARTS):
        return False
    if text.startswith(ALLOWED_READ_PREFIXES):
        return True
    for directory in extra_dirs:
        prefix = str(directory).rstrip("/") + "/"
        if text.startswith(prefix):
            return True
    return False


class Stage:
    def __init__(self, args):
        self.args = args
        self.out = pathlib.Path(args.out).resolve()
        self.pg_bin = pathlib.Path(args.pg_bin)
        self.pg_share = pathlib.Path(args.pg_share)
        self.pg_lib = pathlib.Path(args.pg_lib)
        self.workloads = pathlib.Path(args.workloads).resolve()
        self.tester = pathlib.Path(args.tester).resolve()
        py = pathlib.Path(args.python)
        if not py.exists():
            raise StageError(f"python interpreter not found: {py}")
        self.python_real = py.resolve(strict=True)
        self.ldd = shutil.which("ldd") or "/usr/bin/ldd"
        self.extra_dirs = [self.workloads, self.tester.parent]
        self.files = {}
        self.symlinks = {}
        self.elf_sources = []
        self.missing_ldd = []

    # ------------------------------------------------------------------ copying
    def _dest(self, relative):
        return self.out / relative

    def copy_file(self, source, relative, mode=0o644):
        real = pathlib.Path(source).resolve(strict=True)
        if not source_allowed(real, self.extra_dirs):
            raise StageError(f"refusing to copy a source outside the allowed roots: {real}")
        dest = self._dest(relative)
        if dest.exists():
            raise StageError(f"duplicate staged path: {relative}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(real, dest)
        os.chmod(dest, mode)
        self.files[relative] = {"sha256": sha256_file(dest), "bytes": dest.stat().st_size,
                                "mode": f"{mode:04o}"}
        return dest

    def symlink(self, relative, target):
        dest = self._dest(relative)
        if dest.exists() or dest.is_symlink():
            raise StageError(f"duplicate staged path: {relative}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, dest)
        self.symlinks[relative] = target

    def ldd_dependencies(self, path):
        env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
        try:
            done = subprocess.run([self.ldd, str(path)], env=env, capture_output=True,
                                  text=True, timeout=60, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise StageError(f"ldd {path}: {exc}") from exc
        deps = []
        for line in done.stdout.splitlines():
            line = line.strip()
            if "=>" in line:
                left, right = line.split("=>", 1)
                right = right.strip()
                if right.startswith("not found"):
                    self.missing_ldd.append(f"{path}: {left.strip()}")
                elif right.startswith("/"):
                    deps.append(right.split(" (", 1)[0].strip())
            elif line.startswith("/") and (".so" in line):
                deps.append(line.split(" (", 1)[0].strip())
        return deps

    @staticmethod
    def lib_dest_rel(dep):
        if dep.startswith("/lib/"):
            return "usr/lib/" + dep[len("/lib/"):]
        if dep.startswith("/lib64/"):
            return "usr/lib64/" + dep[len("/lib64/"):]
        return dep.lstrip("/")

    def copy_library_closure(self):
        deps = set()
        for source in self.elf_sources:
            for dep in self.ldd_dependencies(source):
                deps.add(dep)
        optional = ("/usr/lib/x86_64-linux-gnu/libnss_files.so.2",)
        for extra in optional:
            if os.path.exists(extra):
                deps.add(extra)
                for dep in self.ldd_dependencies(extra):
                    deps.add(dep)
        if self.missing_ldd:
            raise StageError("unresolved shared libraries: " + "; ".join(self.missing_ldd[:5]))
        loader_names = set()
        for dep in sorted(deps):
            base = os.path.basename(dep)
            if base.startswith("ld-linux") or base.startswith("ld-musl"):
                real = pathlib.Path(dep).resolve(strict=True)
                target_rel = "usr/lib/x86_64-linux-gnu/" + real.name
                if target_rel not in self.files:
                    self.copy_file(real, target_rel, 0o755)
                loader_names.add(real.name)
                continue
            relative = self.lib_dest_rel(dep)
            if relative in self.files:
                continue
            real = pathlib.Path(dep).resolve(strict=True)
            self.copy_file(real, relative, 0o644)
        for name in sorted(loader_names):
            self.symlink(f"usr/lib64/{name}", f"../lib/x86_64-linux-gnu/{name}")

    def stage_postgres(self):
        for name in PG_BINARIES:
            source = self.pg_bin / name
            if not source.is_file():
                raise StageError(f"missing PostgreSQL binary: {source}")
            self.copy_file(source, f"usr/lib/postgresql/18/bin/{name}", 0o755)
            self.elf_sources.append(source)
        for name in PG_SHARE_FILES:
            source = self.pg_share / name
            if not source.is_file():
                raise StageError(f"missing PostgreSQL share file: {source}")
            self.copy_file(source, f"usr/share/postgresql/18/{name}", 0o644)
        for directory in PG_SHARE_DIRS:
            folder = self.pg_share / directory
            if not folder.is_dir():
                raise StageError(f"missing PostgreSQL share directory: {folder}")
            for source in sorted(folder.iterdir()):
                if source.is_file():
                    self.copy_file(source, f"usr/share/postgresql/18/{directory}/{source.name}", 0o644)
        for name in PG_EXTENSION_FILES:
            source = self.pg_share / "extension" / name
            if not source.is_file():
                raise StageError(f"missing plpgsql extension file: {source}")
            self.copy_file(source, f"usr/share/postgresql/18/extension/{name}", 0o644)
        for name in PG_LIB_FILES:
            source = self.pg_lib / name
            if not source.is_file():
                raise StageError(f"missing PostgreSQL library: {source}")
            self.copy_file(source, f"usr/lib/postgresql/18/lib/{name}", 0o755)
            self.elf_sources.append(source)

    def stdlib_closure(self):
        probe = (
            "import importlib, json, os, sys\n"
            "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
            "for name in %r:\n"
            "    importlib.import_module(name)\n"
            "stdlib = os.path.dirname(os.__file__)\n"
            "files = set()\n"
            "for m in list(sys.modules.values()):\n"
            "    f = getattr(m, '__file__', None)\n"
            "    if f:\n"
            "        rf = os.path.realpath(f)\n"
            "        if rf.startswith(stdlib + os.sep):\n"
            "            files.add(rf)\n"
            "print(json.dumps({'stdlib': stdlib, 'files': sorted(files)}))\n"
        ) % (PROBE_NAMES + LAZY_MODULES,)
        env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
               "PYTHONDONTWRITEBYTECODE": "1", "HOME": "/nonexistent"}
        done = subprocess.run([str(self.python_real), "-B", "-I", "-c", probe,
                               str(self.workloads), str(self.tester.parent)],
                              env=env, capture_output=True, text=True, timeout=120, check=False)
        if done.returncode != 0:
            raise StageError(f"python import probe failed: {done.stderr.strip()[-600:]}")
        payload = json.loads(done.stdout)
        stdlib = pathlib.Path(payload["stdlib"])
        if not str(stdlib).startswith("/usr/lib/"):
            raise StageError(f"unexpected python stdlib location: {stdlib}")
        relative_root = stdlib.relative_to("/")
        copied = 0
        for name in payload["files"]:
            source = pathlib.Path(name)
            if not str(source).startswith(str(stdlib) + os.sep):
                raise StageError(f"module outside the stdlib: {source}")
            relative = (relative_root / source.relative_to(stdlib)).as_posix()
            if relative in self.files:
                continue
            self.copy_file(source, relative, 0o644)
            copied += 1
            if source.suffix == ".so":
                self.elf_sources.append(source)
        encodings = stdlib / "encodings"
        for source in sorted(encodings.glob("*.py")):
            relative = (relative_root / "encodings" / source.name).as_posix()
            if relative not in self.files:
                self.copy_file(source, relative, 0o644)
        return {"stdlibModules": copied, "encodings": len(list(encodings.glob("*.py")))}

    def stage_python(self):
        relative = "usr/bin/" + self.python_real.name
        self.copy_file(self.python_real, relative, 0o755)
        self.elf_sources.append(self.python_real)
        self.symlink("usr/bin/python3", self.python_real.name)
        closure = self.stdlib_closure()
        return closure

    def stage_workloads(self):
        required = []
        for source in sorted(self.workloads.glob("*.py")):
            self.copy_file(source, f"opt/chrix-workloads/{source.name}", 0o644)
            required.append(source.name)
        for name in ("privdrop.py", "order_http.py"):
            if name not in required:
                raise StageError(f"missing workload script: {self.workloads / name}")
        if not self.tester.is_file():
            raise StageError(f"missing tester: {self.tester}")
        self.copy_file(self.tester, "opt/chrix-workloads/pg_order_case.py", 0o644)

    def stage_root_symlinks(self):
        self.symlink("lib", "usr/lib")
        self.symlink("lib64", "usr/lib64")
        self.symlink("bin", "usr/bin")

    # -------------------------------------------------------------- verification
    def _stage_env(self, tmp):
        libpath = f"{self.out}/usr/lib/x86_64-linux-gnu:{self.out}/usr/lib/postgresql/18/lib"
        return {
            "PATH": f"{self.out}/usr/lib/postgresql/18/bin:/usr/bin:/bin",
            "HOME": tmp,
            "LANG": "C",
            "LC_ALL": "C",
            "TZ": "UTC",
            "LD_LIBRARY_PATH": libpath,
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    def verify(self):
        checks = {}
        libpath = f"{self.out}/usr/lib/x86_64-linux-gnu:{self.out}/usr/lib/postgresql/18/lib"
        stage_loader = self.out / "lib64/ld-linux-x86-64.so.2"
        if not stage_loader.exists() or not stage_loader.resolve().is_relative_to(self.out):
            raise StageError("staged loader is missing or escapes the stage")
        checks["loaderPath"] = str(stage_loader.resolve().relative_to(self.out))

        # 1. every staged ELF must resolve all of its libraries inside the stage
        elf_files = []
        for path in sorted(self.out.rglob("*")):
            if path.is_file() and not path.is_symlink() and is_elf(path):
                elf_files.append(path)
        unresolved = []
        for path in elf_files:
            env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "LD_LIBRARY_PATH": libpath}
            done = subprocess.run([self.ldd, str(path)], env=env, capture_output=True,
                                  text=True, timeout=60, check=False)
            for line in done.stdout.splitlines():
                line = line.strip()
                if "=>" in line:
                    right = line.split("=>", 1)[1].strip()
                    if right.startswith("not found"):
                        unresolved.append(f"{path.relative_to(self.out)}: {line}")
                        continue
                    if right.startswith("/"):
                        resolved = right.split(" (", 1)[0].strip()
                        if not pathlib.Path(resolved).resolve().is_relative_to(self.out):
                            unresolved.append(f"{path.relative_to(self.out)} resolves outside stage: {line}")
                elif line.startswith("/lib") and "ld-linux" in line:
                    if not stage_loader.exists():
                        unresolved.append(f"{path.relative_to(self.out)}: missing loader")
        if unresolved:
            raise StageError("staged ELF closure is incomplete:\n  " + "\n  ".join(unresolved[:10]))
        checks["elfFilesChecked"] = len(elf_files)

        # 2. staged loader + staged postgres
        def run_staged(argv, timeout=120, env=None, cwd=None):
            return subprocess.run(argv, env=env, capture_output=True, text=True,
                                  timeout=timeout, check=False, cwd=cwd)

        postgres = self.out / "usr/lib/postgresql/18/bin/postgres"
        done = run_staged([str(stage_loader), "--inhibit-cache", "--library-path", libpath,
                           str(postgres), "--version"], timeout=60,
                          env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})
        if done.returncode != 0 or "PostgreSQL) 18" not in done.stdout:
            raise StageError(f"staged loader + postgres --version failed: {done.stdout}{done.stderr}")
        checks["loaderPostgresVersion"] = done.stdout.strip()

        # 3. staged loader + staged python importing the workload modules from the staged stdlib
        python_name = self.python_real.name
        code = (
            "import socket, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import privdrop, order_http, order_query, pg_order_case\n"
            "assert sys.prefix == sys.argv[2], (sys.prefix, sys.argv[2])\n"
            "socket.getaddrinfo('127.0.0.1', 1, 0, socket.SOCK_STREAM)\n"
            "assert order_http.VARIANTS['a'] == 'SELECT subtotal - COALESCE(discount,0) FROM orders ORDER BY id'\n"
            "print('STAGED_PY_OK', sys.version.split()[0])\n"
        )
        done = run_staged([str(stage_loader), "--inhibit-cache", "--library-path", libpath,
                           str(self.out / "usr/bin" / python_name), "-B", "-E", "-c", code,
                           str(self.out / "opt/chrix-workloads"), str(self.out / "usr")],
                          timeout=60, env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})
        if done.returncode != 0 or "STAGED_PY_OK" not in done.stdout:
            raise StageError(f"staged python import failed: {done.stdout}{done.stderr}")
        checks["stagedPython"] = done.stdout.strip()

        # 4. staged postgres full smoke in a temporary directory (never port 5432)
        smoke = pathlib.Path(tempfile.mkdtemp(prefix="chrix-stage-verify-"))
        started = False
        try:
            env = self._stage_env(str(smoke))
            pgbin = self.out / "usr/lib/postgresql/18/bin"
            (smoke / "run").mkdir()
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
                while port == 5432:
                    sock.bind(("127.0.0.1", 0))
                    port = sock.getsockname()[1]
            done = run_staged([str(pgbin / "initdb"), "-D", str(smoke / "pgdata"),
                               "-U", "pgprobe", "--auth=trust", "--encoding=UTF8",
                               "--locale=C", "--no-instructions", "--no-sync"],
                              timeout=120, env=env)
            if done.returncode != 0:
                raise StageError("staged initdb failed: " + (done.stdout + done.stderr)[-600:])
            with open(smoke / "pgdata/postgresql.conf", "a", encoding="utf-8") as handle:
                handle.write(f"\nlisten_addresses = '127.0.0.1'\nport = {port}\n"
                             f"unix_socket_directories = '{smoke / 'run'}'\n"
                             "fsync = off\nsynchronous_commit = off\nfull_page_writes = off\n"
                             "shared_buffers = '16MB'\ndynamic_shared_memory_type = 'sysv'\n"
                             "timezone = 'UTC'\n")
            done = run_staged([str(pgbin / "pg_ctl"), "-D", str(smoke / "pgdata"),
                               "-l", str(smoke / "pg.log"), "-w", "-t", "60", "start"],
                              timeout=90, env=env)
            if done.returncode != 0:
                raise StageError("staged pg_ctl start failed: "
                                 + (done.stdout + done.stderr + (smoke / "pg.log").read_text("utf-8", "replace"))[-600:])
            started = True
            done = run_staged([str(pgbin / "psql"), "-X", "-w", "-q", "-A", "-t",
                               "-h", "127.0.0.1", "-p", str(port), "-U", "pgprobe",
                               "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", "SELECT 6*7"],
                              timeout=30, env=env)
            if done.returncode != 0 or done.stdout.strip() != "42":
                raise StageError(f"staged psql smoke failed: {done.stdout!r} {done.stderr[-300:]}")
            checks["stagedPostgresSmoke"] = {"initdb": True, "start": True, "select": 42}
        finally:
            if started:
                try:
                    run_staged([str(self.out / "usr/lib/postgresql/18/bin/pg_ctl"),
                                "-D", str(smoke / "pgdata"), "-m", "immediate", "-w", "-t", "30", "stop"],
                               timeout=45, env=self._stage_env(str(smoke)))
                except Exception:
                    pass
            shutil.rmtree(smoke, ignore_errors=True)
        return checks

    # --------------------------------------------------------------------- run
    def run(self):
        if os.name != "posix":
            raise StageError("stage_initramfs.py must run on Linux (the WSL Ubuntu 26.04 build host)")
        if self.out.exists():
            raise StageError(f"--out must be a new directory: {self.out}")
        if self.out.is_relative_to(self.workloads) or self.out.is_relative_to(self.tester.parent):
            raise StageError("--out must not be inside the source workload directories")
        self.out.mkdir(parents=True)
        closure = {}
        self.stage_root_symlinks()
        self.stage_postgres()
        closure["python"] = self.stage_python()
        self.copy_library_closure()
        self.stage_workloads()
        manifest = {
            "schema": 1,
            "case": "whp-p1-03-p1-08-pg-order-http",
            "layout": {
                "postgresBin": "/usr/lib/postgresql/18/bin",
                "postgresShare": "/usr/share/postgresql/18",
                "python": "/usr/bin/" + self.python_real.name,
                "workloads": "/opt/chrix-workloads",
                "entry": "/opt/chrix-workloads/pg_order_case.py",
                "service": "/opt/chrix-workloads/order_http.py",
            },
            "files": [{"path": path, **self.files[path]} for path in sorted(self.files)],
            "symlinks": [{"path": path, "target": self.symlinks[path]} for path in sorted(self.symlinks)],
            "totalBytes": sum(item["bytes"] for item in self.files.values()),
        }
        manifest_path = self.out / "manifest.json"
        verification = None
        if not self.args.skip_verify:
            verification = self.verify()
            manifest["verification"] = verification
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        print(f"staged {len(manifest['files'])} files, {len(manifest['symlinks'])} symlinks, "
              f"{manifest['totalBytes']} bytes into {self.out}")
        if verification:
            print(f"verified: elfFiles={verification['elfFilesChecked']} "
                  f"loader={verification['loaderPostgresVersion']} "
                  f"python={verification['stagedPython']} postgresSmoke=ok")
        print(f"manifest: {manifest_path}")
        print("guest command: python3 /opt/chrix-workloads/pg_order_case.py "
              "--service /opt/chrix-workloads/order_http.py "
              "--pg-bin /usr/lib/postgresql/18/bin --out /tmp/pg-order-report.json")
        return 0


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", required=True, type=pathlib.Path,
                        help="new output directory for the rootfs overlay")
    parser.add_argument("--workloads", default=str(DEFAULT_WORKLOADS),
                        help="guest/workloads directory (default: %(default)s)")
    parser.add_argument("--tester", default=str(DEFAULT_TESTER),
                        help="host-side pg_order_case.py to stage (default: %(default)s)")
    parser.add_argument("--pg-bin", default="/usr/lib/postgresql/18/bin")
    parser.add_argument("--pg-share", default="/usr/share/postgresql/18")
    parser.add_argument("--pg-lib", default="/usr/lib/postgresql/18/lib")
    parser.add_argument("--python", default=str(DEFAULT_PYTHON),
                        help="python3 interpreter to stage (default: %(default)s)")
    parser.add_argument("--skip-verify", action="store_true",
                        help="skip loader/python/postgres verification of the staged tree")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        return Stage(args).run()
    except StageError as exc:
        print(f"stage_initramfs: FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
