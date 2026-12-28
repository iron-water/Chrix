#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Scheme 0 regression: ReFS/SetFileValidData and ProjFS default priority, lossless fallback,
full-range overwrite safety, and plan fallback.

Uses `--internal-app` for every CLI call so each invocation runs with its own environment instead
of a previously started daemon whose pipe name/CHRIX_* environment may be reused.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]


def run_cli(cli: Path, env: dict, *args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    r = subprocess.run(
        [str(cli), "--internal-app", *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"chrix {' '.join(args)} failed rc={r.returncode}\nSTDOUT:{r.stdout}\nSTDERR:{r.stderr}")
    return r


def norm(p) -> str:
    return os.path.normcase(os.path.normpath(str(p)))


def sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def resolve_runtime(explicit: Path | None) -> Path:
    if explicit is not None:
        return explicit.resolve()
    for c in (ROOT / ".work/w25-runtime", ROOT / ".work/dec28/rt0"):
        if (c / "chrix.exe").is_file():
            return c.resolve()
    return (ROOT / ".work/w25-runtime").resolve()


def resolve_assets(explicit: Path | None, runtime: Path) -> Path:
    if explicit is not None:
        return explicit.resolve()
    for c in (runtime / "assets/amd64/manifest.json", runtime / "assets/manifest.json"):
        if c.is_file():
            return c.resolve()
    return (runtime / "assets/amd64/manifest.json").resolve()


def base_env(runtime: Path, assets: Path) -> dict:
    env = dict(os.environ)
    if (runtime / "worker").is_dir():
        env["CHRIX_RUNTIME"] = str(runtime / "worker")
    if assets.is_file():
        env["CHRIX_ASSETS"] = str(assets)
    for key in ("CHRIX_HOME", "CHRIX_NO_AUTO_DEVDRIVE", "CHRIX_MOUNT_ROOT", "CHRIX_PROJFS_BRIDGE", "CHRIX_CLOUDFILES_BRIDGE", "CHRIX_PIPE"):
        env.pop(key, None)
    return env


def host_info(cli: Path, env: dict, *extra: str) -> dict:
    return json.loads(run_cli(cli, env, "host-info", *extra).stdout)


def test_host_defaults(cli: Path, env: dict, work_dir: Path, report: dict) -> dict:
    info = host_info(cli, env)
    preferred = info["PreferredExplorerBackend"]
    if info["IsProjFsRunning"]:
        assert preferred == "projfs", preferred
    elif info["IsCloudFilesAvailable"]:
        assert preferred == "cloudfiles", preferred
    else:
        assert preferred == "none", preferred
    assert info["HasReFsVolume"] == (info["HasReFsHome"] or len(info["ReFsVolumes"]) > 0)
    for vol in info["ReFsVolumes"]:
        assert vol["SupportsBlockClone"] is True, vol

    local = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData/Local"))
    legacy_home = local / "Chrix" / "environments"
    legacy_mnt = local / "Chrix" / "mnt"
    dev = info.get("DevDriveAutoRoot")
    if dev:
        assert Path(dev).is_dir() and info["HomeSource"] == "devdrive-auto", info
        assert norm(info["HomePath"]) == norm(Path(dev) / "chrix-home"), info
        assert info["HasReFsHome"] is True and info["HomeSupportsBlockClone"] is True
    else:
        assert info["HomeSource"] == "ntfs-fallback", info
        assert norm(info["HomePath"]) == norm(legacy_home), info
    expected_mnt = Path(dev) / "chrix-mnt" / "<env>" if (preferred == "projfs" and dev) else legacy_mnt / "<env>"
    assert norm(info["PreferredMountRoot"]) == norm(expected_mnt), (info["PreferredMountRoot"], expected_mnt)
    print(f"[PASS] defaults: homeSource={info['HomeSource']} devDrive={dev!r} backend={preferred} mount={info['PreferredMountRoot']}")

    no_dd = host_info(cli, {**env, "CHRIX_NO_AUTO_DEVDRIVE": "1"})
    assert no_dd.get("DevDriveAutoRoot") is None, no_dd
    assert no_dd["HomeSource"] == "ntfs-fallback" and norm(no_dd["HomePath"]) == norm(legacy_home), no_dd
    assert norm(no_dd["PreferredMountRoot"]) == norm(legacy_mnt / "<env>"), no_dd
    print("[PASS] CHRIX_NO_AUTO_DEVDRIVE=1 -> NTFS home/mount fallback")

    env_home = host_info(cli, {**env, "CHRIX_HOME": str(work_dir / "env-home")})
    assert env_home["HomeSource"] == "env" and norm(env_home["HomePath"]) == norm(work_dir / "env-home"), env_home
    override = host_info(cli, {**env, "CHRIX_HOME": str(work_dir / "env-home")}, "--home", str(work_dir / "override-home"))
    assert override["HomeSource"] == "explicit" and norm(override["HomePath"]) == norm(work_dir / "override-home"), override
    custom = host_info(cli, {**env, "CHRIX_MOUNT_ROOT": str(work_dir / "custom-mnt")})
    assert norm(custom["PreferredMountRoot"]) == norm(work_dir / "custom-mnt" / "<env>"), custom
    print("[PASS] CHRIX_HOME / --home / CHRIX_MOUNT_ROOT overrides")
    return info


def make_payload(size: int, magic: bool = True) -> bytes:
    buf = bytearray(size)
    if magic:
        buf[1024 + 56] = 0x53
        buf[1024 + 57] = 0xEF
        buf[1024 + 120:1024 + 132] = b"chrix-g1-rw\0"
    buf[4096:4096 + 16] = b"CHRIX-SCHEME0-01"
    buf[size // 2:size // 2 + 16] = b"CHRIX-SCHEME0-MD"
    buf[size - 16:size] = b"CHRIX-SCHEME0-EN"
    return bytes(buf)


def make_archive(path: Path, payload: bytes, arch: str, root_sha: str, upper_sha: str | None = None,
                 bytes_override: int | None = None) -> None:
    snap = {
        "Version": 1,
        "Kind": "cold-disk",
        "Architecture": arch,
        "RootSha": root_sha,
        "UpperSha": upper_sha if upper_sha is not None else hashlib.sha256(payload).hexdigest(),
        "Bytes": bytes_override if bytes_override is not None else len(payload),
    }
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("snapshot.json", json.dumps(snap))
        z.writestr("overlay.ext4", payload)


def corrupt_overlay_stream(src: Path, dst: Path) -> None:
    raw = bytearray(src.read_bytes())
    pos = 0
    while (pos := raw.find(b"PK\x03\x04", pos)) >= 0:
        name_len = struct.unpack_from("<H", raw, pos + 26)[0]
        extra_len = struct.unpack_from("<H", raw, pos + 28)[0]
        comp_size = struct.unpack_from("<I", raw, pos + 18)[0]
        name = bytes(raw[pos + 30:pos + 30 + name_len]).decode("utf-8", "replace")
        start = pos + 30 + name_len + extra_len
        if name == "overlay.ext4" and comp_size > 8:
            raw[start + comp_size // 2] ^= 0xFF
            dst.write_bytes(bytes(raw))
            return
        pos = start + comp_size
    raise AssertionError("overlay compressed stream not found")


def test_import_valid_data(cli: Path, env: dict, assets: Path, work_dir: Path, host: dict, report: dict) -> None:
    manifest = json.loads(assets.read_text(encoding="utf-8"))
    arch, root_sha = manifest.get("Architecture", "amd64"), manifest.get("RootSha", "0" * 64)
    home = work_dir / "import-home"
    ienv = {**env, "CHRIX_HOME": str(home), "CHRIX_ASSETS": str(assets)}
    if shutil.disk_usage(work_dir).free < 96 * 1024 * 1024:
        report["importValidData"] = {"skipped": "low-disk-space"}
        print("[SKIP] import regression: low free disk space")
        return

    big_size = 16 * 1024 * 1024
    payload = make_payload(big_size)
    digest = hashlib.sha256(payload).hexdigest()
    good = work_dir / "good-16m.zip"
    make_archive(good, payload, arch, root_sha)
    res = json.loads(run_cli(cli, ienv, "import", str(good), "goodenv", timeout=180).stdout)
    assert res["imported"] is True and res["name"] == "goodenv", res
    disk = home / "goodenv" / "overlay.ext4"
    assert disk.stat().st_size == big_size and sha256_file(disk) == digest
    with disk.open("rb") as f:
        for offset, marker in ((4096, b"CHRIX-SCHEME0-01"), (big_size // 2, b"CHRIX-SCHEME0-MD"), (big_size - 16, b"CHRIX-SCHEME0-EN")):
            f.seek(offset)
            assert f.read(16) == marker, f"range marker missing at {offset}"
    print(f"[PASS] 16 MiB full-overwrite import exact SHA-256 + boundary markers (HasManageVolumePrivilege={host.get('HasManageVolumePrivilege')})")

    small_payload = make_payload(8 * 1024 * 1024)
    small = work_dir / "good-8m.zip"
    make_archive(small, small_payload, arch, root_sha)
    assert json.loads(run_cli(cli, ienv, "import", str(small), "smallenv").stdout)["imported"] is True
    assert sha256_file(home / "smallenv" / "overlay.ext4") == hashlib.sha256(small_payload).hexdigest()

    bad_sha = work_dir / "bad-sha.zip"
    make_archive(bad_sha, payload, arch, root_sha, "0" * 64)
    bad_magic_payload = make_payload(big_size, magic=False)
    bad_magic = work_dir / "bad-magic.zip"
    make_archive(bad_magic, bad_magic_payload, arch, root_sha)
    bad_stream = work_dir / "bad-stream.zip"
    corrupt_overlay_stream(good, bad_stream)
    bad_len = work_dir / "bad-len.zip"
    make_archive(bad_len, payload, arch, root_sha, digest, bytes_override=big_size + 512)

    for archive, name, expect in (
        (bad_sha, "badsha", "digest mismatch"),
        (bad_magic, "badmagic", "not a Chrix ext4 upper"),
        (bad_stream, "badstream", None),
        (bad_len, "badlen", "length mismatch"),
    ):
        r = run_cli(cli, ienv, "import", str(archive), name, check=False)
        combined = r.stdout + "\n" + r.stderr
        assert r.returncode != 0, f"{name} unexpectedly succeeded"
        if expect:
            assert expect in combined, combined
        assert not (home / name).exists(), f"{name} published an environment"
        assert not list(home.rglob(".creating-*")), f"{name} left staging residue"
    print("[PASS] failed imports (digest/magic/stream/length) leave no published env or staging residue")

    report["importValidData"] = {
        "bigBytes": big_size,
        "sha256": digest,
        "isElevated": host.get("IsElevated"),
        "hasManageVolumePrivilege": host.get("HasManageVolumePrivilege"),
        "failedCleanCases": ["badsha", "badmagic", "badstream", "badlen"],
        "ok": True,
    }


def make_instance(home: Path, name: str, arch: str, root_sha: str) -> None:
    d = home / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "environment.json").write_text(json.dumps({
        "Version": 1, "Name": name, "Id": uuid.uuid4().hex, "Architecture": arch, "RootSha": root_sha,
        "Profile": "restricted", "Share": None, "ShareWrite": False, "Network": False, "Forwards": [],
        "Lightweight": False, "DefaultRam": 0, "DefaultCpus": 1, "EgressPolicy": None, "Live": False,
        "ConfigRevision": None, "DockerEngine": None, "DockerIsolated": None,
        "Wayland": False, "WaylandClipboard": False, "Audio": False, "AudioCapture": False,
    }), encoding="utf-8")


def test_plan_resolution(cli: Path, env: dict, assets: Path, work_dir: Path, host: dict, refs_dir: Path | None, report: dict) -> None:
    manifest = json.loads(assets.read_text(encoding="utf-8")) if assets.is_file() else {}
    home = work_dir / "plan-home"
    make_instance(home, "probeenv", manifest.get("Architecture", "amd64"), manifest.get("RootSha", "0" * 64))
    penv = {**env, "CHRIX_HOME": str(home)}
    if assets.is_file():
        penv["CHRIX_ASSETS"] = str(assets)
    dummy_bridge = work_dir / "dummy-cfbridge.dll"
    dummy_bridge.write_bytes(b"")
    penv = {**penv, "CHRIX_CLOUDFILES_BRIDGE": str(dummy_bridge)}
    checks = ["unknown-backend"]

    r = run_cli(cli, penv, "projfs-mount", "probeenv", "--backend", "bogus", check=False)
    assert r.returncode != 0 and "unknown mount backend" in (r.stdout + r.stderr), r.stderr

    if not host["IsProjFsRunning"]:
        r = run_cli(cli, penv, "projfs-mount", "probeenv", "--backend", "projfs", check=False)
        assert r.returncode != 0 and "Client-ProjFS (PrjFlt) is not running" in (r.stdout + r.stderr) and "--backend auto" in (r.stdout + r.stderr), r.stderr
        r = run_cli(cli, penv, "mount", "probeenv", "--backend", "projfs", check=False)
        assert r.returncode != 0 and "Client-ProjFS (PrjFlt) is not running" in (r.stdout + r.stderr), r.stderr
        checks.append("explicit-projfs-refusal")
        print("[PASS] explicit projfs refused while PrjFlt stopped")
    if not host["IsCloudFilesAvailable"]:
        r = run_cli(cli, penv, "projfs-mount", "probeenv", "--backend", "cloudfiles", check=False)
        assert r.returncode != 0 and "Cloud Files API (cldflt) is not available" in (r.stdout + r.stderr), r.stderr
        checks.append("explicit-cloudfiles-refusal")

    if refs_dir is not None and host["IsCloudFilesAvailable"]:
        refs_root = refs_dir / f"scheme0-plan-{os.getpid()}-{int(time.time())}"
        refs_root.mkdir(parents=True, exist_ok=True)
        try:
            r = run_cli(cli, penv, "projfs-mount", "probeenv", "--backend", "cloudfiles", "--mount-dir", str(refs_root), check=False)
            assert r.returncode != 0 and "only supports NTFS volumes" in (r.stdout + r.stderr), r.stderr
            checks.append("cloudfiles-refs-refusal")
            if not host["IsProjFsRunning"]:
                r = run_cli(cli, penv, "projfs-mount", "probeenv", "--backend", "auto", "--mount-dir", str(refs_root), check=False)
                combined = r.stdout + r.stderr
                assert r.returncode != 0 and "only supports NTFS volumes" in combined and "Cloud Files" in combined, combined
                checks.append("auto-fallback-selects-cloudfiles")
        finally:
            shutil.rmtree(refs_root, ignore_errors=True)
    print(f"[PASS] plan resolution/fallback checks: {checks}")
    report["planResolution"] = {
        "isProjFsRunning": host["IsProjFsRunning"],
        "isCloudFilesAvailable": host["IsCloudFilesAvailable"],
        "preferredBackend": host["PreferredExplorerBackend"],
        "checks": checks,
        "ok": True,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, default=None)
    ap.add_argument("--assets", type=Path, default=None)
    ap.add_argument("--refs-dir", type=Path, default=None)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()

    runtime = resolve_runtime(args.runtime)
    cli = runtime / "chrix.exe"
    if not cli.is_file():
        print(f"[SKIP] missing runtime cli: {cli}", file=sys.stderr)
        return 2
    assets = resolve_assets(args.assets, runtime)
    env = base_env(runtime, assets)
    report: dict = {"ok": False, "runtime": str(runtime), "assets": str(assets)}
    work_dir = Path(tempfile.mkdtemp(prefix="scheme0-refs-"))
    try:
        host = test_host_defaults(cli, env, work_dir, report)
        refs_dir = args.refs_dir
        if refs_dir is None:
            refs_dir = next((Path(v["MountPath"]) for v in host["ReFsVolumes"] if v.get("MountPath") and Path(v["MountPath"]).is_dir()), None)
        if refs_dir is not None:
            refs_dir = refs_dir.resolve()
        if not assets.is_file():
            print(f"[SKIP] assets manifest missing: {assets}")
            report["skipped"] = "missing-assets-manifest"
        else:
            test_import_valid_data(cli, env, assets, work_dir, host, report)
        test_plan_resolution(cli, env, assets, work_dir, host, refs_dir, report)
        report["ok"] = True
        print("[PASS] Scheme 0 ReFS/SetFileValidData/ProjFS regression passed")
        return 0
    finally:
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
