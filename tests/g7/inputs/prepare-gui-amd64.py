#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Prepare the G7 amd64 GUI acceptance assets from the pinned input lock.

Linux/WSL only (dpkg-deb, mke2fs, e2fsck, debugfs, zig).  It never installs packages
and never touches the network unless a pinned .deb is missing from --debs.

Steps: verify the bundle manifest, stage and SHA-256-check the locked .deb payloads,
compile the G7 guest relay sources with zig, call the existing tests/g7/repack-guest.py
for the Wayland relay initrd, unpack the packages into the overlay upper tree
(plus the gdk-pixbuf loader cache the librsvg2-common postinst would create), and write
manifest.json / packages.json / blank-gui.ext4 / native.cpio to a new --out directory.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
REPO_DEFAULT = HERE.parents[2]
LOCK_DEFAULT = HERE / "gui-amd64.lock.json"
INITRD_MEMBERS = ("init", "supervise", "chrix-wayland-relay", "chrix-wayland.service", "wayland-xterm", "chrix-audio", "chrix-audio-init.sh", "chrix-audio.service")
TOOLS = ("dpkg-deb", "mke2fs", "e2fsck", "debugfs")


def die(message):
    print(f"prepare-gui-amd64: {message}", file=sys.stderr)
    raise SystemExit(2)


def sha256_file(path):
    with Path(path).open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def matches(path, digest, size):
    path = Path(path)
    return path.is_file() and not path.is_symlink() and path.stat().st_size == size and sha256_file(path) == digest


def fetch(urls, dest, digest, size):
    dest.parent.mkdir(parents=True, exist_ok=True)
    partial = dest.with_name(dest.name + ".part")
    failures = []
    for url in urls:
        try:
            with urllib.request.urlopen(url, timeout=120) as response, partial.open("wb") as out:
                shutil.copyfileobj(response, out, 1 << 20)
            if matches(partial, digest, size):
                partial.replace(dest)
                return url
            failures.append(f"{url}: size or SHA-256 mismatch")
        except OSError as error:
            failures.append(f"{url}: {error}")
        finally:
            partial.unlink(missing_ok=True)
    die("download failed: " + "; ".join(failures))


def newc_names(data):
    names, pos = set(), 0
    while pos < len(data):
        if data[pos:pos + 6] != b"070701":
            die(f"bad newc magic at offset {pos}")
        while True:
            if pos + 110 > len(data):
                die("initrd archive has no TRAILER!!!")
            size = int(data[pos + 54:pos + 62], 16)
            namesize = int(data[pos + 94:pos + 102], 16)
            name = data[pos + 110:pos + 110 + namesize - 1].decode("ascii")
            names.add(name)
            pos = (pos + 110 + namesize + 3) & ~3
            pos = (pos + size + 3) & ~3
            if name == "TRAILER!!!":
                break
        while pos < len(data) and data[pos] == 0:
            pos += 1
    return names


def guest_path(raw):
    path = PurePosixPath(raw)
    if path.is_absolute() or ".." in path.parts or (path.parts and path.parts[0] in {"bin", "sbin", "lib", "lib64"}):
        die(f"unexpected path in GUI package: {raw}")
    return path


def as_root(member):
    member.uid = member.gid = 0
    member.uname = member.gname = "root"
    return member


def load_lock(path):
    lock = json.loads(Path(path).read_bytes())
    if lock.get("schema") != 1 or lock.get("kind") != "g7-gui-amd64-inputs" or lock.get("arch") != "amd64":
        die(f"unexpected lock: {path}")
    names = [PurePosixPath(p["filename"]).name for p in lock["packages"]]
    if not names or len(set(names)) != len(names):
        die("lock package filenames must be nonempty and unique")
    for row in lock["packages"]:
        if (not re.fullmatch(r"[a-f0-9]{64}", row["sha256"]) or row["size"] <= 0
                or row["arch"] not in ("amd64", "all") or ".." in PurePosixPath(row["filename"]).parts):
            die(f"invalid locked package row: {row.get('package')}")
    return lock


def check_bundle(lock, bundle):
    manifest_path = Path(bundle) / lock["base"]["bundleManifest"]
    if not manifest_path.is_file():
        die(f"bundle manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("Version") != 1 or manifest.get("Architecture") != "amd64":
        die("unexpected bundle manifest")
    for key in ("Root", "Initrd", "Blank"):
        asset = (manifest_path.parent / manifest[key]).resolve(strict=True)
        if manifest.get(key + "Sha") != lock["base"][key.lower() + "Sha256"] or sha256_file(asset) != manifest[key + "Sha"]:
            die(f"bundle {key} does not match the locked digest")
    return manifest_path


def stage_debs(lock, debs):
    sources = {s["id"]: s for s in lock["sources"]}
    for row in lock["packages"]:
        dest = Path(debs) / PurePosixPath(row["filename"]).name
        if dest.exists() and matches(dest, row["sha256"], row["size"]):
            continue
        source = sources[row["source"]]
        urls = [f"{base.rstrip('/')}/{row['filename']}" for base in
                [source["baseUrl"], *source.get("fallbackBaseUrls", [])]]
        fetch(urls, dest, row["sha256"], row["size"])
        print(f"fetched {dest.name}", flush=True)


def compile_guest(lock, zig, work, repo):
    version = subprocess.run([zig, "version"], check=True, capture_output=True, text=True).stdout.strip()
    if version != lock["repack"]["zigVersion"]:
        die(f"zig {version} != locked {lock['repack']['zigVersion']}")
    out = work / "compiled"
    out.mkdir(parents=True)
    for name in ("zig-global", "zig-local"):
        (work / name).mkdir()
    env = {**os.environ, "ZIG_GLOBAL_CACHE_DIR": str(work / "zig-global"),
           "ZIG_LOCAL_CACHE_DIR": str(work / "zig-local")}
    for name, source in lock["repack"]["programs"].items():
        subprocess.run([zig, "cc", "-target", "x86_64-linux-musl", "-mcpu=baseline", "-static", "-Os", "-s",
                        "-Wall", "-Wextra", "-Werror", str(repo / source), "-o", str(out / name)],
                       check=True, env=env)
    return out


def repack_initrd(lock, manifest_path, compiled, work, repo):
    repack = repo / "tests/g7/repack-guest.py"
    if not repack.is_file():
        die(f"missing G7 relay packaging script: {repack}")
    out = work / "repacked"
    out.mkdir(parents=True)
    subprocess.run([sys.executable, "-B", str(repack), str(manifest_path), str(manifest_path),
                    str(out), str(compiled)], check=True)
    repacked = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    initrd = out / "native.cpio"
    if not repacked.get("WaylandRelay") or repacked.get("Architecture") != "amd64":
        die("repack-guest.py did not produce a Wayland amd64 manifest")
    if repacked["InitrdSha"] != sha256_file(initrd):
        die("repacked initrd digest mismatch")
    missing = set(INITRD_MEMBERS) - newc_names(initrd.read_bytes())
    if missing:
        die(f"Wayland initrd lacks members: {sorted(missing)}")
    return initrd, repacked


def loader_cache(upper, cache_rel):
    loaders_dir = upper / "usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/2.10.0/loaders"
    loaders = sorted(loaders_dir.glob("*.so"))
    if not loaders:
        die("no gdk-pixbuf loader modules were unpacked")
    query = upper / "usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/gdk-pixbuf-query-loaders"
    attempts = [{}, {"LD_LIBRARY_PATH": str(upper / "usr/lib/x86_64-linux-gnu")}]
    for extra in attempts:
        result = subprocess.run([str(query), *map(str, loaders)], capture_output=True, text=True,
                                env={**os.environ, **extra})
        if result.returncode == 0:
            break
    else:
        die("gdk-pixbuf-query-loaders failed (host needs libgdk-pixbuf/librsvg or run under WSL Ubuntu 26.04)")
    cache = result.stdout.replace(str(upper) + "/", "/")
    if '"image/svg+xml"' not in cache or "/usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/2.10.0/loaders/" not in cache:
        die("gdk-pixbuf loader cache lacks the SVG loader entry")
    target = upper / cache_rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(cache, encoding="utf-8")


def build_overlay(lock, debs, work):
    upper = work / "upper"
    upper.mkdir()
    for row in lock["packages"]:
        deb = Path(debs) / PurePosixPath(row["filename"]).name
        fields = dict(line.split(": ", 1) for line in subprocess.check_output(
            ["dpkg-deb", "-f", str(deb), "Package", "Version", "Architecture"], text=True).splitlines())
        if (fields["Package"], fields["Version"], fields["Architecture"]) != (row["package"], row["version"], row["arch"]):
            die(f"control metadata differs from the lock: {deb.name}")
        subprocess.run(["dpkg-deb", "-x", str(deb), str(upper)], check=True)
    loader_cache(upper, lock["overlay"]["loadersCache"])
    # dpkg-deb extracts files without running shared-mime-info's package trigger.
    # Build the cache once in the private image tree, before starting the guest.
    subprocess.run([str(upper / 'usr/bin/update-mime-database'), str(upper / 'usr/share/mime')],
                   env={**os.environ, 'XDG_DATA_DIRS': str(upper / 'usr/share')}, check=True)
    for top in ("bin", "sbin", "lib", "lib64"):
        if (upper / top).exists():
            die(f"usr-merge collision directory present after unpack: {top}")
    for required in lock["overlay"]["requiredFiles"]:
        if not (upper / guest_path(required)).exists():
            die(f"required guest file missing after unpack: {required}")
    tar_path = work / "upper.tar"
    with tarfile.open(tar_path, "w", format=tarfile.GNU_FORMAT) as archive:
        work_entry = tarfile.TarInfo("work")
        work_entry.type = tarfile.DIRTYPE
        work_entry.mode = 0o755
        archive.addfile(work_entry)
        archive.add(str(upper), arcname="upper", recursive=True, filter=as_root)
    image = work / "blank-gui.ext4"
    with image.open("xb") as handle:
        handle.truncate(lock["overlay"]["sizeMiB"] << 20)
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-L", "chrix-g1-rw", "-E", "lazy_itable_init=0,nodiscard",
                    "-d", str(tar_path), str(image)], check=True)
    subprocess.run(["e2fsck", "-fn", str(image)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for required in ("/upper", *("/upper/" + r for r in lock["overlay"]["requiredFiles"])):
        probe = subprocess.run(["debugfs", "-R", f"stat {required}", str(image)],
                               capture_output=True, text=True, check=True).stdout
        if "Inode:" not in probe:
            die(f"guest file not present in the overlay: {required}")
        if required == "/upper" and not (re.search(r"User:\s+0\b", probe) and re.search(r"Group:\s+0\b", probe)):
            die("overlay /upper is not root-owned")
    return image


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lock", type=Path, default=LOCK_DEFAULT)
    parser.add_argument("--debs", type=Path, required=True, help="local .deb store (filled from the pinned sources when missing)")
    parser.add_argument("--bundle", type=Path, required=True, help="amd64 bundle directory containing assets/amd64/manifest.json")
    parser.add_argument("--zig", required=True, help="zig 0.16.0 executable")
    parser.add_argument("--out", type=Path, required=True, help="new output directory for the GUI assets")
    parser.add_argument("--repo", type=Path, default=REPO_DEFAULT, help="Chrix repository root (default: derived from this file)")
    parser.add_argument("--work", type=Path, default=None, help="optional work directory (default: fresh temporary)")
    args = parser.parse_args(argv)

    for tool in TOOLS:
        if shutil.which(tool) is None:
            die(f"{tool} is required in the Linux userland (run this under WSL)")
    lock = load_lock(args.lock)
    out = args.out.resolve()
    if out.exists():
        die("a new output directory is required")
    args.debs.mkdir(parents=True, exist_ok=True)
    manifest_path = check_bundle(lock, args.bundle)
    stage_debs(lock, args.debs)

    with tempfile.TemporaryDirectory(prefix="chrix-gui-prepare-") as tmp:
        work = Path(args.work).resolve() if args.work else Path(tmp)
        work.mkdir(parents=True, exist_ok=True)
        compiled = compile_guest(lock, args.zig, work, args.repo)
        initrd, repacked = repack_initrd(lock, manifest_path, compiled, work, args.repo)
        image = build_overlay(lock, args.debs, work)
        out.mkdir(parents=True)
        shutil.copyfile(initrd, out / "native.cpio")
        shutil.move(str(image), str(out / "blank-gui.ext4"))
        bundle_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        root = (manifest_path.parent / bundle_manifest["Root"]).resolve()
        manifest = {
            "Version": 1, "Architecture": "amd64", "CatalogId": lock["catalogId"], "WaylandRelay": True, "AudioRelay": True,
            "VirglRelay": "chrix-virgl-relay" in newc_names((out / "native.cpio").read_bytes()),
            "Initrd": "native.cpio", "InitrdSha": sha256_file(out / "native.cpio"),
            "Root": os.path.relpath(root, out), "RootSha": lock["base"]["rootSha256"],
            "Blank": "blank-gui.ext4", "BlankSha": sha256_file(out / "blank-gui.ext4"),
            "OverlayDebs": {PurePosixPath(r["filename"]).name: r["sha256"] for r in lock["packages"]},
        }
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
        provenance = [{"file": PurePosixPath(r["filename"]).name, "package": r["package"], "version": r["version"],
                       "arch": r["arch"], "sha256": r["sha256"], "size": r["size"]} for r in lock["packages"]]
        (out / "packages.json").write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8", newline="\n")
        print("GUI overlay manifest SHA-256:", sha256_file(out / "manifest.json"))
        print("blank-gui.ext4 SHA-256:", manifest["BlankSha"])
        print("native.cpio SHA-256:", manifest["InitrdSha"], "(repacked", repacked["InitrdSha"], ")")
        print("packages:", len(provenance))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
