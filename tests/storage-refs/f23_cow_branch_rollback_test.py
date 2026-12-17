#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""F2.3 End-to-End Regression Suite: Agent CoW Branching & Whole-Disk Snapshot Rollback.

Covers:
1. Whole-disk baseline seeding (/tmp, SQLite DB, source file, simulated installed package, /etc)
   + F1.1 multi-vCPU DMA quiesce cold-disk checkpoint.
2. Live-lease safety refusals (checkpoint, rollback, branch create/promote/discard refused while running).
3. Parallel N-branch CoW fan-out + concurrent VM boots writing divergent state to identical guest paths,
   verifying mutual isolation and zero parent/snapshot pollution.
4. Destructive guest operations (`rm -rf /tmp/*`, deleting DB/binaries, planting rogue files) followed
   by second-level cold-disk `rollback`, verifying bit-exact disk restoration and preserved grants/Id.
5. Winning-branch `promote` (--backup-label + --discard-siblings), handle-leak-free sibling removal,
   and rollback to pre-promote backup.
6. Negative & crash-residue safety checks: non-branch discard refusal, tampered snapshot refusal,
   --force-stop live branch discard, and `branch prune` sweeping `.creating-*`, `.deleting-*`,
   tombstoned half-deleted branches, and `.overlay-*.part`.
7. Multi-round (3x) cold-disk consistency loop (branch -> boot -> mutate -> stop -> promote -> verify).
8. MCP `guest_branch` (including unbound 1-tool compatibility & cross-env refusal), Python SDK, and
   Node/JS SDK end-to-end verification.
9. Both NTFS (sparse allocated-range copy) and optional ReFS (`--refs-dir`, `block-clone`) verification.
"""
import argparse
import concurrent.futures
import ctypes
import hashlib
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sdk" / "python"))


def filesystem(path: Path) -> str:
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    root = ctypes.create_unicode_buffer(32768)
    fs = ctypes.create_unicode_buffer(64)
    if not kernel.GetVolumePathNameW(str(path), root, len(root)) or not kernel.GetVolumeInformationW(
        root.value, None, 0, None, None, None, fs, len(fs)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    return fs.value


def compressed_file_size(path: Path) -> int:
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCompressedFileSizeW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
    kernel.GetCompressedFileSizeW.restype = ctypes.c_uint32
    hi = ctypes.c_uint32(0)
    lo = kernel.GetCompressedFileSizeW(str(path), ctypes.byref(hi))
    if lo == 0xFFFFFFFF and ctypes.get_last_error() != 0:
        raise ctypes.WinError(ctypes.get_last_error())
    return (hi.value << 32) | lo


def sha256(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def run_cli(cli: Path, env: dict, *args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    r = subprocess.run(
        [str(cli), *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"chrix {' '.join(args)} failed rc={r.returncode}:\nSTDOUT: {r.stdout.strip()}\nSTDERR: {r.stderr.strip()}")
    return r


def cli_json(cli: Path, env: dict, *args: str, timeout: int = 120):
    return json.loads(run_cli(cli, env, *args, timeout=timeout).stdout)


class GuestSession:
    def __init__(self, cli: Path, env: dict, name: str, mode: str = "jit", init: str = "chrix", ram: int | None = None, cpus: int | None = None):
        self.cli = cli
        self.env = env
        self.name = name
        self.mode = mode
        self.init = init
        self.ram = ram
        self.cpus = cpus
        self.proc = None
        self.boot_ms = None
        self.ready_ms = None
        self.lines: list[str] = []

    def __enter__(self):
        t0 = time.perf_counter()
        cmd = [str(self.cli), "start", self.name, self.mode, "--init", self.init]
        if self.ram is not None:
            cmd.extend(["--ram", str(self.ram)])
        if self.cpus is not None:
            cmd.extend(["--cpus", str(self.cpus)])
        if ctypes.windll.shell32.IsUserAnAdmin():
            cmd.append("--admin-opt-in")
        self.proc = subprocess.Popen(
            cmd,
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        assert self.proc.stdout is not None
        ready = False
        while time.perf_counter() - t0 < 60:
            ln = self.proc.stdout.readline()
            if not ln:
                break
            self.lines.append(ln.rstrip())
            if "starting distribution userspace" in ln:
                ready = True
                self.boot_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                break
        if not ready:
            self._abort()
            raise RuntimeError(f"guest {self.name} did not reach userspace:\n" + "\n".join(self.lines[-25:]))
        deadline = time.perf_counter() + 30
        while time.perf_counter() < deadline:
            r = run_cli(self.cli, self.env, "exec", self.name, "true", "--timeout", "10", check=False, timeout=20)
            if r.returncode == 0:
                self.ready_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return self
            time.sleep(0.15)
        self._abort()
        raise RuntimeError(f"guest {self.name} control pipe did not become ready")

    def exec(self, cmd: str, timeout: int = 60, check: bool = True) -> subprocess.CompletedProcess:
        return run_cli(self.cli, self.env, "exec", self.name, cmd, "--timeout", str(timeout), check=check, timeout=timeout + 20)

    def _abort(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=10)
            except Exception:
                self.proc.kill()
        if self.proc and self.proc.stdout:
            self.proc.stdout.close()

    def __exit__(self, exc_type, exc, tb):
        if self.proc is None:
            return
        try:
            if self.proc.poll() is None:
                run_cli(self.cli, self.env, "stop", self.name, check=False, timeout=180)
                try:
                    self.proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    self.proc.terminate()
                    self.proc.wait(timeout=10)
            if self.proc.returncode not in (0, None) and exc_type is None:
                tail = self.proc.stdout.read() if self.proc.stdout else ""
                raise RuntimeError(f"guest {self.name} abnormal exit {self.proc.returncode}:\n{tail[-1200:]}")
        finally:
            if self.proc.stdout:
                self.proc.stdout.close()


def mcp_roundtrip(cli: Path, env: dict, target_env: str | None, requests: list[dict]) -> list[dict]:
    args = [str(cli), "mcp"] + ([target_env] if target_env else [])
    p = subprocess.Popen(
        args,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    assert p.stdin is not None and p.stdout is not None
    responses = []
    try:
        for req in requests:
            p.stdin.write(json.dumps({"jsonrpc": "2.0", **req}) + "\n")
            p.stdin.flush()
            if "id" in req:
                line = p.stdout.readline()
                if not line:
                    err = p.stderr.read() if p.stderr else ""
                    raise RuntimeError(f"MCP ended early on {req}: {err}")
                responses.append(json.loads(line))
        p.stdin.close()
        rc = p.wait(timeout=15)
        if rc != 0:
            err = p.stderr.read() if p.stderr else ""
            raise RuntimeError(f"MCP exited {rc}: {err}")
    finally:
        if p.poll() is None:
            p.kill()
            p.wait(timeout=5)
    return responses


def seed_script() -> str:
    return (
        "set -e\n"
        "mkdir -p /opt/app /var/lib/f23-pkg /usr/local/bin\n"
        "printf 'v0-tmp-state\\n' > /tmp/agent-scratch.txt\n"
        "printf 'VERSION = \"v0\"\\n' > /opt/app/service.py\n"
        "printf 'pkg-core=1.0.0\\n' > /var/lib/f23-pkg/installed.list\n"
        "printf 'mode=baseline\\n' > /etc/f23-config.conf\n"
        "cat > /usr/local/bin/f23-tool << 'EOF'\n"
        "#!/bin/sh\n"
        "echo F23-TOOL-V0\n"
        "EOF\n"
        "chmod +x /usr/local/bin/f23-tool\n"
        "if command -v python3 >/dev/null 2>&1; then\n"
        "  python3 - << 'PY'\n"
        "import sqlite3\n"
        "c = sqlite3.connect('/opt/app/state.db')\n"
        "c.execute('CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT)')\n"
        "c.execute('INSERT INTO kv VALUES (?, ?)', ('rev', 'v0'))\n"
        "c.execute('INSERT INTO kv VALUES (?, ?)', ('owner', 'base'))\n"
        "c.commit()\n"
        "c.close()\n"
        "PY\n"
        "  echo SQLITE=YES\n"
        "else\n"
        "  printf 'rev=v0;owner=base\\n' > /opt/app/state.db\n"
        "  echo SQLITE=FALLBACK\n"
        "fi\n"
        "sync\n"
    )


def verify_state_script(expected_rev: str, expected_owner: str, expected_tool: str, rogue_absent: bool = True) -> str:
    rogue_check = "test ! -e /usr/local/lib/rogue-pkg" if rogue_absent else "true"
    return (
        "set -e\n"
        f"{rogue_check}\n"
        f"test \"$(cat /tmp/agent-scratch.txt)\" = \"{expected_rev}-tmp-state\"\n"
        f"test \"$(cat /opt/app/service.py)\" = 'VERSION = \"{expected_rev}\"'\n"
        f"test \"$(/usr/local/bin/f23-tool)\" = \"{expected_tool}\"\n"
        "if command -v python3 >/dev/null 2>&1; then\n"
        "  python3 - << 'PY'\n"
        "import sqlite3\n"
        "c = sqlite3.connect('/opt/app/state.db')\n"
        "rows = dict(c.execute('SELECT k, v FROM kv').fetchall())\n"
        f"assert rows.get('rev') == '{expected_rev}' and rows.get('owner') == '{expected_owner}', rows\n"
        "c.close()\n"
        "PY\n"
        "else\n"
        f"  grep -qx 'rev={expected_rev};owner={expected_owner}' /opt/app/state.db\n"
        "fi\n"
        "echo STATE-OK\n"
    )


def mutate_branch_script(branch_tag: str) -> str:
    return (
        "set -e\n"
        f"printf '{branch_tag}-tmp-state\\n' > /tmp/agent-scratch.txt\n"
        f"printf 'VERSION = \"{branch_tag}\"\\n' > /opt/app/service.py\n"
        f"printf 'pkg-core=1.0.0\\npkg-{branch_tag}=2.0.0\\n' > /var/lib/f23-pkg/installed.list\n"
        f"printf '#!/bin/sh\\necho F23-TOOL-{branch_tag.upper()}\\n' > /usr/local/bin/f23-tool\n"
        "chmod +x /usr/local/bin/f23-tool\n"
        "if command -v python3 >/dev/null 2>&1; then\n"
        "  python3 - << 'PY'\n"
        "import sqlite3\n"
        "c = sqlite3.connect('/opt/app/state.db')\n"
        f"c.execute('UPDATE kv SET v=? WHERE k=?', ('{branch_tag}', 'rev'))\n"
        f"c.execute('UPDATE kv SET v=? WHERE k=?', ('{branch_tag}', 'owner'))\n"
        f"c.execute('INSERT OR REPLACE INTO kv VALUES (?, ?)', ('winner', '{branch_tag}'))\n"
        "c.commit()\n"
        "c.close()\n"
        "PY\n"
        "else\n"
        f"  printf 'rev={branch_tag};owner={branch_tag}\\n' > /opt/app/state.db\n"
        "fi\n"
        "sync\n"
        f"echo MUTATED-{branch_tag}\n"
    )


def run_full_suite(runtime_dir: Path, assets_manifest: Path, home_root: Path, run_sdk_checks: bool = True) -> dict:
    cli = runtime_dir / "chrix.exe"
    worker = runtime_dir / "worker"
    home = home_root / "home"
    home.mkdir(parents=True, exist_ok=True)
    fs = filesystem(home)
    expected_backend = "block-clone" if fs.upper() == "REFS" else "copy"
    env = {
        **os.environ,
        "CHRIX_HOME": str(home),
        "CHRIX_RUNTIME": str(worker),
        "CHRIX_ASSETS": str(assets_manifest),
    }

    report: dict = {"filesystem": fs, "expectedBackend": expected_backend}

    # 1. Create base environment & seed realistic whole-disk state (with 2 vCPUs to exercise F1.1 quiesce)
    created = cli_json(cli, env, "create", "base", "trusted", "--arch", "amd64", "--offline", "--cpus", "2", "--ram", "512")
    base_meta_path = home / "base" / "environment.json"
    base_id = json.loads(base_meta_path.read_text(encoding="utf-8"))["Id"]
    assert created["architecture"] == "amd64" and created["defaultCpus"] == 2

    with GuestSession(cli, env, "base", mode="jit", cpus=2, ram=512) as g:
        r = g.exec(seed_script())
        report["sqliteMode"] = "sqlite3" if "SQLITE=YES" in r.stdout else "fallback"
        r_chk = g.exec(verify_state_script("v0", "base", "F23-TOOL-V0"))
        assert "STATE-OK" in r_chk.stdout

        # 2a. Live-lease refusals while base is running!
        for bad_args in [
            ("branch", "checkpoint", "base", "live-denied"),
            ("branch", "create", "base", "live-child"),
            ("branch", "fanout", "base", "2"),
        ]:
            denied = run_cli(cli, env, *bad_args, check=False)
            assert denied.returncode != 0, f"expected live refusal for {bad_args}"

    base_disk = home / "base" / "overlay.ext4"
    base_sha_v0 = sha256(base_disk)
    base_logical = base_disk.stat().st_size
    base_phys = compressed_file_size(base_disk)

    ckpt0 = cli_json(cli, env, "branch", "checkpoint", "base", "ckpt-v0")
    assert ckpt0["backend"] == expected_backend, f"expected {expected_backend}, got {ckpt0}"
    assert ckpt0["upperSha"] == base_sha_v0
    ckpt_disk = home / "base" / "snapshots" / "ckpt-v0" / "overlay.ext4"
    assert sha256(ckpt_disk) == base_sha_v0

    ckpts = cli_json(cli, env, "branch", "checkpoints", "base")
    assert len(ckpts) == 1 and ckpts[0]["label"] == "ckpt-v0" and ckpts[0]["valid"] is True
    report["checkpointV0"] = {
        "backend": ckpt0["backend"],
        "checkpointMs": ckpt0["checkpointMs"],
        "logicalBytes": base_logical,
        "physicalBytes": base_phys,
    }

    # 2b. Verify live rollback refusal once ckpt-v0 exists
    with GuestSession(cli, env, "base", mode="jit", cpus=2, ram=512):
        rb_denied = run_cli(cli, env, "rollback", "base", "ckpt-v0", check=False)
        assert rb_denied.returncode != 0, "expected live rollback refusal"
    # Booting & cleanly unmounting ext4 updates mount metadata; refresh pre-fanout base SHA while ckpt-v0 stays base_sha_v0.
    base_sha_pre_fanout = sha256(base_disk)
    assert sha256(ckpt_disk) == base_sha_v0

    # 3. Parallel 3-branch CoW fan-out + concurrent boots mutating identical paths!
    fan = cli_json(
        cli, env, "branch", "fanout", "base", "3",
        "--group", "trial-par", "--ram", "256", "--cpus", "2", "--verify-hash",
    )
    assert fan["count"] == 3 and fan["group"] == "trial-par"
    assert fan["backends"] == [expected_backend], f"unexpected fanout backends: {fan}"
    branch_names = [b["Name"] for b in fan["branches"]]
    assert branch_names == ["base-b1", "base-b2", "base-b3"]
    for b in fan["branches"]:
        assert b["Network"] is False and b["GrantsRebound"] is False and b["BaseUpperSha"] == base_sha_pre_fanout

    listed = cli_json(cli, env, "branch", "list", "base", "--group", "trial-par")
    assert [x["name"] for x in listed] == branch_names
    assert all(x["parentMatches"] and x["state"] == "stopped" for x in listed)

    def run_branch_trial(bname: str) -> dict:
        with GuestSession(cli, env, bname, mode="jit", cpus=2, ram=256) as bg:
            r0 = bg.exec(verify_state_script("v0", "base", "F23-TOOL-V0"))
            assert "STATE-OK" in r0.stdout
            rm = bg.exec(mutate_branch_script(bname))
            assert f"MUTATED-{bname}" in rm.stdout
            rv = bg.exec(verify_state_script(bname, bname, f"F23-TOOL-{bname.upper()}"))
            assert "STATE-OK" in rv.stdout
            return {"branch": bname, "bootMs": bg.boot_ms, "readyMs": bg.ready_ms}

    t_par0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        futs = [pool.submit(run_branch_trial, bn) for bn in branch_names]
        par_results = [f.result() for f in futs]
    par_wall_ms = round((time.perf_counter() - t_par0) * 1000.0, 2)

    # Verify zero parent/snapshot pollution and distinct branch states
    assert sha256(base_disk) == base_sha_pre_fanout, "base disk polluted during parallel branch execution!"
    assert sha256(ckpt_disk) == base_sha_v0, "ckpt-v0 polluted during parallel branch execution!"
    branch_shas = {bn: sha256(home / bn / "overlay.ext4") for bn in branch_names}
    assert len(set(branch_shas.values())) == 3, f"branch disks failed to diverge: {branch_shas}"
    assert base_sha_pre_fanout not in branch_shas.values()
    report["parallelFanout"] = {
        "count": 3,
        "backend": fan["backends"][0],
        "medianForkMs": fan["medianForkMs"],
        "fanoutTotalMs": fan["totalMs"],
        "concurrentRunWallMs": par_wall_ms,
        "branches": par_results,
    }
    print(f"PASS [{fs}] parallel 3-branch fanout ({fan['backends'][0]}, median={fan['medianForkMs']} ms, total={fan['totalMs']} ms) + concurrent isolated mutation ({par_wall_ms} ms)")

    # 4. Destructive mutation inside base (`rm -rf /tmp/*`, deleting DB & binary, planting rogue pkg) + second-level rollback!
    with GuestSession(cli, env, "base", mode="jit", cpus=2, ram=512) as g:
        g.exec(
            "set -e\n"
            "rm -rf /tmp/* /opt/app/state.db /usr/local/bin/f23-tool /var/lib/f23-pkg/installed.list\n"
            "mkdir -p /usr/local/lib/rogue-pkg\n"
            "echo ROGUE_PAYLOAD > /usr/local/lib/rogue-pkg/evil.so\n"
            "echo DESTROYED > /opt/app/service.py\n"
            "sync\n"
        )
    assert sha256(base_disk) != base_sha_v0, "expected base disk to change after destructive commands"

    rb = cli_json(cli, env, "rollback", "base", "ckpt-v0")
    assert rb["rolledBack"] is True and rb["backend"] == expected_backend
    assert rb["upperSha"] == base_sha_v0 and rb["grantsPreserved"] is True
    assert sha256(base_disk) == base_sha_v0, "rollback did not restore bit-exact base disk!"
    assert json.loads(base_meta_path.read_text(encoding="utf-8"))["Id"] == base_id

    with GuestSession(cli, env, "base", mode="jit", cpus=2, ram=512) as g:
        r_restored = g.exec(verify_state_script("v0", "base", "F23-TOOL-V0", rogue_absent=True))
        assert "STATE-OK" in r_restored.stdout
    base_sha_pre_promote = sha256(base_disk)
    report["rollback"] = {"backend": rb["backend"], "rollbackMs": rb["rollbackMs"]}
    print(f"PASS [{fs}] destructive rm -rf /tmp + DB/pkg corruption -> second-level rollback ({rb['backend']}, {rb['rollbackMs']} ms) restored bit-exact v0")

    # 5. Winning branch promotion (`base-b2` -> `base`) with --backup-label & --discard-siblings
    b2_sha = branch_shas["base-b2"]
    promo = cli_json(cli, env, "branch", "promote", "base-b2", "--backup-label", "pre-promote", "--discard-siblings")
    assert promo["promoted"] is True and promo["target"] == "base" and promo["backend"] == expected_backend
    assert promo["upperSha"] == b2_sha and promo["branchDeleted"] is True and promo["grantsPreserved"] is True
    assert set(promo["discardedSiblings"]) == {"base-b1", "base-b3"} and promo["skippedBusySiblings"] == []
    assert sha256(base_disk) == b2_sha
    assert sha256(home / "base" / "snapshots" / "pre-promote" / "overlay.ext4") == base_sha_pre_promote
    assert json.loads(base_meta_path.read_text(encoding="utf-8"))["Id"] == base_id
    for bn in branch_names:
        assert not (home / bn).exists(), f"branch directory leaked: {bn}"
    assert cli_json(cli, env, "branch", "list", "base") == []

    with GuestSession(cli, env, "base", mode="jit", cpus=2, ram=512) as g:
        r_win = g.exec(verify_state_script("base-b2", "base-b2", "F23-TOOL-BASE-B2"))
        assert "STATE-OK" in r_win.stdout

    # Verify rollback to pre-promote backup returns cleanly to pre-promote state!
    rb_pre = cli_json(cli, env, "branch", "rollback", "base", "pre-promote")
    assert rb_pre["rolledBack"] is True and sha256(base_disk) == base_sha_pre_promote
    report["promote"] = {
        "backend": promo["backend"],
        "promoteMs": promo["promoteMs"],
        "discardedSiblings": promo["discardedSiblings"],
        "rollbackToPrePromoteMs": rb_pre["rollbackMs"],
    }
    print(f"PASS [{fs}] promote winning branch base-b2 ({promo['backend']}, {promo['promoteMs']} ms) + sibling cleanup + pre-promote rollback ({rb_pre['rollbackMs']} ms)")

    # 6. Safety guards & crash-residue cleanup
    # 6a. Non-branch discard MUST be refused
    r_nonb = run_cli(cli, env, "branch", "discard", "base", check=False)
    assert r_nonb.returncode != 0 and "not a trial branch" in r_nonb.stderr

    # 6b. Tampered snapshot MUST be refused without modifying base/overlay.ext4
    tamper_dir = home / "base" / "snapshots" / "ckpt-tampered"
    shutil.copytree(home / "base" / "snapshots" / "ckpt-v0", tamper_dir)
    t_disk = tamper_dir / "overlay.ext4"
    with t_disk.open("r+b") as f:
        f.seek(4096 * 4)
        b0 = f.read(1)
        f.seek(4096 * 4)
        f.write(bytes([b0[0] ^ 0xFF]))
    r_tamp = run_cli(cli, env, "rollback", "base", "ckpt-tampered", check=False)
    assert r_tamp.returncode != 0 and "digest mismatch" in r_tamp.stderr
    assert sha256(base_disk) == base_sha_pre_promote
    shutil.rmtree(tamper_dir)

    # 6c. Live branch discard refused without --force-stop, succeeds cleanly WITH --force-stop
    live_b = cli_json(cli, env, "branch", "create", "base", "live-drop", "--ram", "256")
    assert live_b["Name"] == "live-drop"
    with GuestSession(cli, env, "live-drop", mode="jit", ram=256) as lg:
        r_busy = run_cli(cli, env, "branch", "discard", "live-drop", check=False)
        assert r_busy.returncode != 0, "expected live branch discard refusal without --force-stop"
        disc_force = cli_json(cli, env, "branch", "discard", "live-drop", "--force-stop", timeout=180)
        assert disc_force["discarded"] is True and not (home / "live-drop").exists()
        # Wait for broker process to exit cleanly so __exit__ sees returncode 0
        assert lg.proc is not None
        lg.proc.wait(timeout=30)

    # 6d. Crash-residue simulation + `branch prune base`
    b_snap = cli_json(cli, env, "branch", "create", "base", "snap-orphan", "--from-snapshot", "ckpt-v0", "--group", "crash-grp", "--verify-hash")
    assert b_snap["BaseKind"] == "snapshot" and b_snap["BaseLabel"] == "ckpt-v0"
    residue_paths = [
        home / ".creating-simulated-crash",
        home / ".deleting-simulated-trash",
        home / "base" / "snapshots" / ".creating-snap-crash",
        home / "base" / ".overlay-promote-simulated.part",
    ]
    (home / ".creating-simulated-crash").mkdir()
    (home / ".creating-simulated-crash" / "dummy.bin").write_bytes(b"1234")
    (home / ".deleting-simulated-trash").mkdir()
    (home / ".deleting-simulated-trash" / "dummy.bin").write_bytes(b"5678")
    (home / "base" / "snapshots" / ".creating-snap-crash").mkdir()
    (home / "base" / ".overlay-promote-simulated.part").write_bytes(b"part")

    # Tombstoned half-deleted branch
    ghost = home / "ghost-branch"
    ghost.mkdir()
    (ghost / ".deleting-123456.json").write_text("{}", encoding="utf-8")
    (ghost / "branch.json").write_text(json.dumps({
        "Version": 1, "Name": "ghost-branch", "Parent": "base", "ParentId": base_id,
        "BaseKind": "env", "BaseLabel": None, "Group": "crash-grp",
        "Architecture": "amd64", "RootSha": created["rootSha"] if "rootSha" in created else "0" * 64,
        "BaseBytes": base_logical, "BaseUpperSha": base_sha_v0, "Backend": expected_backend,
        "CreatedUtc": "2026-12-17T00:00:00Z",
    }), encoding="utf-8")

    pruned = cli_json(cli, env, "branch", "prune", "base")
    assert "snap-orphan" in pruned["prunedBranches"]
    assert not (home / "snap-orphan").exists() and not ghost.exists()
    for rp in residue_paths:
        assert not rp.exists(), f"crash residue not cleaned: {rp}"
    assert sha256(base_disk) == base_sha_pre_promote
    report["crashPrune"] = {"prunedBranches": pruned["prunedBranches"], "cleanedResidue": pruned["cleanedResidue"], "pruneMs": pruned["pruneMs"]}
    print(f"PASS [{fs}] negative guards + crash-residue prune ({len(pruned['cleanedResidue'])} residue items swept in {pruned['pruneMs']} ms)")

    # 7. Multi-round (3x) cold-disk consistency cycle (branch -> boot -> mutate -> stop -> promote -> verify)
    round_ms = []
    for rnd in range(1, 4):
        tag = f"round{rnd}"
        bname = f"base-r{rnd}"
        t_r0 = time.perf_counter()
        bc = cli_json(cli, env, "branch", "create", "base", bname, "--group", "consistency", "--ram", "256", "--cpus", "2")
        assert bc["Backend"] == expected_backend
        with GuestSession(cli, env, bname, mode="jit", cpus=2, ram=256) as bg:
            bg.exec(mutate_branch_script(tag))
        b_sha = sha256(home / bname / "overlay.ext4")
        pr = cli_json(cli, env, "branch", "promote", bname, "--backup-label", f"pre-{tag}")
        assert pr["upperSha"] == b_sha and sha256(base_disk) == b_sha
        with GuestSession(cli, env, "base", mode="jit", cpus=2, ram=256) as g:
            rv = g.exec(verify_state_script(tag, tag, f"F23-TOOL-{tag.upper()}"))
            assert "STATE-OK" in rv.stdout
        round_ms.append(round((time.perf_counter() - t_r0) * 1000.0, 2))
    # Roll back to ckpt-v0 after 3 rounds and confirm clean return!
    cli_json(cli, env, "rollback", "base", "ckpt-v0")
    assert sha256(base_disk) == base_sha_v0
    report["multiRoundConsistency"] = {"rounds": 3, "roundElapsedMs": round_ms}
    print(f"PASS [{fs}] 3-round cold-disk consistency cycles passed (round ms={round_ms})")

    # 8. MCP (`guest_branch`) + Python SDK + Node/JS SDK verification (run on primary NTFS run)
    if run_sdk_checks:
        # 8a. Unbound MCP tools/list must remain length 1 (backward compatibility!)
        unbound = mcp_roundtrip(cli, env, None, [
            {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "f23-test", "version": "1"}}},
            {"id": 2, "method": "tools/list", "params": {}},
        ])
        u_tools = unbound[1]["result"]["tools"]
        assert len(u_tools) == 1 and u_tools[0]["name"] == "environments_list", f"unbound MCP tools changed: {u_tools}"

        # 8b. Scoped MCP `chrix mcp base`
        bound = mcp_roundtrip(cli, env, "base", [
            {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "f23-test", "version": "1"}}},
            {"id": 2, "method": "tools/list", "params": {}},
            {"id": 3, "method": "tools/call", "params": {"name": "guest_branch", "arguments": {"environment": "base", "action": "checkpoints"}}},
            {"id": 4, "method": "tools/call", "params": {"name": "guest_branch", "arguments": {"environment": "other", "action": "list"}}},
            {"id": 5, "method": "tools/call", "params": {"name": "guest_branch", "arguments": {"environment": "base", "action": "fanout", "names": ["mcp-b1", "mcp-b2"], "group": "mcp-grp"}}},
            {"id": 6, "method": "tools/call", "params": {"name": "guest_branch", "arguments": {"environment": "base", "action": "list", "group": "mcp-grp"}}},
            {"id": 7, "method": "tools/call", "params": {"name": "guest_branch", "arguments": {"environment": "base", "action": "promote", "branch": "mcp-b1", "discardSiblings": True}}},
            {"id": 8, "method": "tools/call", "params": {"name": "guest_branch", "arguments": {"environment": "base", "action": "rollback", "label": "ckpt-v0"}}},
        ])
        b_tool_names = [t["name"] for t in bound[1]["result"]["tools"]]
        assert "guest_branch" in b_tool_names and b_tool_names[0] == "environments_list"
        ckpts_mcp = json.loads(bound[2]["result"]["content"][0]["text"])
        assert any(c["label"] == "ckpt-v0" for c in ckpts_mcp)
        assert "error" in bound[3] and "not granted" in bound[3]["error"]["message"]
        fan_mcp = json.loads(bound[4]["result"]["content"][0]["text"])
        assert fan_mcp["count"] == 2
        list_mcp = json.loads(bound[5]["result"]["content"][0]["text"])
        assert len(list_mcp) == 2
        promo_mcp = json.loads(bound[6]["result"]["content"][0]["text"])
        assert promo_mcp["promoted"] is True and promo_mcp["discardedSiblings"] == ["mcp-b2"]
        rb_mcp = json.loads(bound[7]["result"]["content"][0]["text"])
        assert rb_mcp["rolledBack"] is True
        print("PASS MCP guest_branch (unbound=1 tool preserved, cross-env refused, fanout/list/promote/rollback passed)")

        # 8c. Python SDK (`sdk/python/chrix.py`)
        import chrix as py_chrix
        old_assets = os.environ.get("CHRIX_ASSETS")
        os.environ["CHRIX_ASSETS"] = str(assets_manifest)
        try:
            rt = py_chrix.Runtime(runtime_dir, home, verify=False, arch="amd64")
            py_env = rt.environment("base")
            assert any(c["label"] == "ckpt-v0" for c in py_env.list_checkpoints())
            py_fan = py_env.branch_fanout(2, prefix="pyb", group="py-grp", ram=256)
            assert py_fan["count"] == 2
            assert len(py_env.branch_list(group="py-grp")) == 2
            with rt.environment("pyb1").start(mode="jit", ram=256, timeout=60, admin_opt_in=bool(ctypes.windll.shell32.IsUserAnAdmin())) as bvm:
                ec, out = bvm.execute("printf py-sdk-win > /tmp/py-sdk.txt && sync && cat /tmp/py-sdk.txt")
                assert ec == 0 and out.strip() == "py-sdk-win"
            py_promo = py_env.branch_promote("pyb1", backup_label="py-pre", discard_siblings=True)
            assert py_promo["promoted"] is True and py_promo["discardedSiblings"] == ["pyb2"]
            py_rb = py_env.rollback("py-pre")
            assert py_rb["rolledBack"] is True and sha256(base_disk) == base_sha_v0
            py_env.branch_prune(group="py-grp")
        finally:
            if old_assets is None:
                os.environ.pop("CHRIX_ASSETS", None)
            else:
                os.environ["CHRIX_ASSETS"] = old_assets
        print("PASS Python SDK branching/promote/rollback end-to-end")

        # 8d. Node/JS SDK (`sdk/js/chrix.mjs`)
        js_mod = (ROOT / "sdk" / "js" / "chrix.mjs").as_uri()
        js_code = f"""
import assert from 'node:assert/strict';
import {{ Runtime }} from {json.dumps(js_mod)};
const rt = await Runtime.discover({{ bundle: {json.dumps(str(runtime_dir))}, home: {json.dumps(str(home))}, verifyBundle: false, arch: 'amd64' }});
const ckpts = await rt.listCheckpoints('base');
assert(ckpts.some(c => c.label === 'ckpt-v0'));
const fan = await rt.branchFanout('base', 2, {{ prefix: 'jsb', group: 'js-grp', ram: 256 }});
assert.equal(fan.count, 2);
const listed = await rt.branchList({{ parent: 'base', group: 'js-grp' }});
assert.equal(listed.length, 2);
const disc = await rt.branchDiscard('jsb2');
assert.equal(disc.discarded, true);
const promo = await rt.branchPromote('jsb1', {{ backupLabel: 'js-pre', discardSiblings: true }});
assert.equal(promo.promoted, true);
const rb = await rt.rollback('base', 'js-pre');
assert.equal(rb.rolledBack, true);
const pr = await rt.branchPrune({{ parent: 'base', group: 'js-grp' }});
assert.deepEqual(pr.skippedBusy, []);
const sess = await rt.connect('base');
try {{
  const mcpCkpts = await sess.branch('checkpoints');
  assert(mcpCkpts.some(c => c.label === 'ckpt-v0'));
}} finally {{
  await sess.close();
}}
console.log('JS-SDK-PASS');
"""
        js_res = subprocess.run(
            ["node", "--input-type=module", "-e", js_code],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=90,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        assert js_res.returncode == 0 and "JS-SDK-PASS" in js_res.stdout, f"JS SDK failed:\nSTDOUT:{js_res.stdout}\nSTDERR:{js_res.stderr}"
        print("PASS Node/JS SDK branching/promote/rollback + MCP Session.branch end-to-end")
        report["sdkAndMcp"] = {"unboundMcpTools": 1, "mcpGuestBranch": "PASS", "pythonSdk": "PASS", "jsSdk": "PASS"}

    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, required=True, help="Directory containing chrix.exe and worker/")
    ap.add_argument("--assets", type=Path, required=True, help="Path to amd64 assets/manifest.json")
    ap.add_argument("--refs-dir", type=Path, default=None, help="Optional disposable directory on a ReFS volume for block-clone verification")
    ap.add_argument("--json-out", type=Path, default=None, help="Optional path to write JSON benchmark/test report")
    args = ap.parse_args()

    runtime_dir = args.runtime.resolve()
    assets_manifest = args.assets.resolve()
    if not (runtime_dir / "chrix.exe").is_file():
        raise FileNotFoundError(f"missing chrix.exe in {runtime_dir}")
    if not assets_manifest.is_file():
        raise FileNotFoundError(f"missing assets manifest: {assets_manifest}")

    summary = {"runs": []}
    with tempfile.TemporaryDirectory(prefix="chrix-f23-ntfs-") as td:
        summary["runs"].append(run_full_suite(runtime_dir, assets_manifest, Path(td), run_sdk_checks=True))

    if args.refs_dir is not None:
        refs_parent = args.refs_dir.resolve()
        refs_parent.mkdir(parents=True, exist_ok=True)
        run_dir = Path(tempfile.mkdtemp(prefix="f23-refs-", dir=str(refs_parent)))
        try:
            summary["runs"].append(run_full_suite(runtime_dir, assets_manifest, run_dir, run_sdk_checks=False))
        finally:
            shutil.rmtree(run_dir, ignore_errors=True)
            try:
                if refs_parent.exists() and not any(refs_parent.iterdir()):
                    refs_parent.rmdir()
            except OSError:
                pass

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    print("PASS F2.3 CoW branching & whole-disk snapshot rollback suite")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
