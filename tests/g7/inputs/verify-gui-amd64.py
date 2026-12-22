#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Shortest re-verification of the G7 amd64 GUI inputs and a prepared overlay.

Offline checks by default (lock -> staged .deb SHA-256, prepared manifest/initrd/ext4).
Add --fetch-index to re-download the pinned InRelease and Packages indices from the
locked sources and check them against the lock (plus gpgv when a keyring is supplied).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
LOCK_DEFAULT = HERE / "gui-amd64.lock.json"
INITRD_MEMBERS = ("init", "supervise", "chrix-wayland-relay", "chrix-wayland.service", "wayland-xterm", "chrix-audio", "chrix-audio-init.sh", "chrix-audio.service")


def die(message):
    print(f"verify-gui-amd64: {message}", file=sys.stderr)
    raise SystemExit(2)


def sha256_file(path):
    with Path(path).open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def fetch(urls, dest, digest, size):
    dest = Path(dest)
    if dest.is_file() and dest.stat().st_size == size and sha256_file(dest) == digest:
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    partial = dest.with_name(dest.name + ".part")
    errors = []
    for url in urls:
        try:
            with urllib.request.urlopen(url, timeout=120) as response, partial.open("wb") as out:
                shutil.copyfileobj(response, out, 1 << 20)
            if partial.stat().st_size == size and sha256_file(partial) == digest:
                partial.replace(dest)
                return
            errors.append(f"{url}: size or SHA-256 mismatch")
        except OSError as error:
            errors.append(f"{url}: {error}")
        finally:
            partial.unlink(missing_ok=True)
    die("download failed: " + "; ".join(errors))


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


def download_any(bases, relative, dest, digest):
    """Fetch relative path from the first base that serves bytes matching digest (no size pin)."""
    dest = Path(dest)
    if dest.is_file() and sha256_file(dest) == digest:
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    partial = dest.with_name(dest.name + ".part")
    errors = []
    for base in bases:
        try:
            with urllib.request.urlopen(f"{base.rstrip('/')}/{relative}", timeout=120) as response:
                partial.write_bytes(response.read())
        except OSError as error:
            errors.append(f"{base}: {error}")
            continue
        if sha256_file(partial) == digest:
            partial.replace(dest)
            return
        errors.append(f"{base}: digest mismatch")
    partial.unlink(missing_ok=True)
    die(f"{relative} does not match the locked digest: " + "; ".join(errors))


def release_sha256_table(text):
    table = {}
    for line in text.split("\nSHA256:\n", 1)[1].splitlines():
        if not line.startswith(" "):
            break
        digest, size, name = line.split()
        table[name] = (digest, int(size))
    return table


def stanza_field(text, name):
    """Return (sha256, size, version) of the package stanza whose Filename basename is name."""
    for block in text.replace("\r\n", "\n").split("\n\n"):
        fields = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line and not line[0].isspace())
        if Path(fields.get("Filename", "")).name == name:
            return fields.get("SHA256"), int(fields.get("Size", "0")), fields.get("Version")
    return None


def check_mutable_source(lock, source, cache, key):
    """Live repositories rotate InRelease: require the pinned key's signature, the signed
    Packages row and that the locked .deb is still listed with the locked digest."""
    if not key:
        die(f"{source['id']}: --mozilla-key is required for the live repository")
    key = Path(key)
    if sha256_file(key) != source["keyringSha256"]:
        die(f"{source['id']}: keyring digest mismatch")
    if key.suffix == ".asc":
        plain = Path(cache) / source["id"] / "keyring.gpg"
        plain.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["gpg", "--batch", "--yes", "--dearmor", "--output", str(plain), str(key)], check=True)
        key = plain
    bases = [source["baseUrl"], *source.get("fallbackBaseUrls", [])]
    inrelease = Path(cache) / source["id"] / "InRelease.live"
    inrelease.parent.mkdir(parents=True, exist_ok=True)
    errors = []
    for base in bases:
        try:
            with urllib.request.urlopen(f"{base.rstrip('/')}/{source['inRelease']}", timeout=120) as response:
                inrelease.write_bytes(response.read())
            break
        except OSError as error:
            errors.append(f"{base}: {error}")
    else:
        die(f"{source['id']}: cannot fetch InRelease: " + "; ".join(errors))
    subprocess.run(["gpgv", "--keyring", str(key), str(inrelease)], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    table = release_sha256_table(inrelease.read_text(encoding="utf-8", errors="replace"))
    locked = {PurePosixPath(r["filename"]).name: r for r in lock["packages"] if r["source"] == source["id"]}
    for index in source["indices"]:
        data = None
        for base in bases:
            try:
                with urllib.request.urlopen(f"{base.rstrip('/')}/dists/{source['suite']}/{index['name']}", timeout=120) as response:
                    data = response.read()
                break
            except OSError:
                continue
        if data is None:
            die(f"{source['id']}: cannot fetch index {index['name']}")
        if table.get(index["name"]) != (hashlib.sha256(data).hexdigest(), len(data)):
            die(f"{source['id']}: index {index['name']} is not covered by the signed InRelease")
        text = data.decode("utf-8", "replace")
        for name, row in locked.items():
            found = stanza_field(text, name)
            if found != (row["sha256"], row["size"], row["version"]):
                die(f"{source['id']}: locked package {name} is not listed with the locked digest")
    return 1


def check_sources(lock, cache, ubuntu_keyring, mozilla_key):
    for source in lock["sources"]:
        bases = [source["baseUrl"], *source.get("fallbackBaseUrls", [])]
        if source.get("mutable"):
            check_mutable_source(lock, source, cache, mozilla_key)
            continue
        inrelease = Path(cache) / source["id"] / "InRelease"
        download_any(bases, source["inRelease"], inrelease, source["inReleaseSha256"])
        key = ubuntu_keyring if source["id"].startswith("ubuntu") else mozilla_key
        if key:
            key = Path(key)
            if sha256_file(key) != source["keyringSha256"]:
                die(f"{source['id']}: keyring digest mismatch")
            if key.suffix == ".asc":
                plain = Path(cache) / source["id"] / "keyring.gpg"
                plain.parent.mkdir(parents=True, exist_ok=True)
                subprocess.run(["gpg", "--batch", "--yes", "--dearmor", "--output", str(plain), str(key)], check=True)
                key = plain
            subprocess.run(["gpgv", "--keyring", str(key), str(inrelease)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for index in source["indices"]:
            fetch([f"{b.rstrip('/')}/dists/{source['suite']}/{index['name']}" for b in bases],
                  Path(cache) / source["id"] / Path(index["name"]).name, index["sha256"], index["size"])
    return len(lock["sources"])


def check_debs(lock, debs):
    for row in lock["packages"]:
        path = Path(debs) / PurePosixPath(row["filename"]).name
        if not path.is_file() or path.is_symlink() or path.stat().st_size != row["size"] \
                or sha256_file(path) != row["sha256"]:
            die(f".deb does not match the lock: {path}")
    return len(lock["packages"])


def check_out(lock, out):
    out = Path(out)
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    if (manifest.get("Version"), manifest.get("Architecture"), manifest.get("CatalogId"), manifest.get("WaylandRelay")) \
            != (1, "amd64", lock["catalogId"], True):
        die("unexpected overlay manifest header")
    for key in ("Initrd", "Blank"):
        asset = (out / manifest[key]).resolve(strict=True)
        if asset.parent != out.resolve() or sha256_file(asset) != manifest[key + "Sha"]:
            die(f"overlay {key} digest mismatch")
    if manifest["RootSha"] != lock["base"]["rootSha256"]:
        die("overlay RootSha differs from the locked bundle root")
    root = (out / manifest["Root"]).resolve()
    if root.is_file() and sha256_file(root) != manifest["RootSha"]:
        die("bundle root digest mismatch")
    pins = {PurePosixPath(r["filename"]).name: r["sha256"] for r in lock["packages"]}
    if manifest.get("OverlayDebs") != pins:
        die("overlay OverlayDebs differs from the lock")
    missing = set(INITRD_MEMBERS) - newc_names((out / manifest["Initrd"]).read_bytes())
    if missing:
        die(f"initrd lacks members: {sorted(missing)}")
    image = out / manifest["Blank"]
    if shutil.which("e2fsck"):
        subprocess.run(["e2fsck", "-fn", str(image)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if shutil.which("debugfs"):
        for rel in ("upper", *("upper/" + r for r in lock["overlay"]["requiredFiles"])):
            probe = subprocess.run(["debugfs", "-R", f"stat /{rel}", str(image)],
                                   capture_output=True, text=True, check=True).stdout
            if "Inode:" not in probe:
                die(f"overlay lacks /{rel}")
        probe = subprocess.run(["debugfs", "-R", "stat /upper", str(image)],
                               capture_output=True, text=True, check=True).stdout
        if not (re.search(r"User:\s+0\b", probe) and re.search(r"Group:\s+0\b", probe)):
            die("overlay /upper is not root-owned")
    return len(pins)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lock", type=Path, default=LOCK_DEFAULT)
    parser.add_argument("--debs", type=Path, help="verify every locked .deb in this directory")
    parser.add_argument("--out", type=Path, help="verify a prepared overlay directory (manifest + ext4 + initrd)")
    parser.add_argument("--fetch-index", action="store_true", help="re-fetch and check the pinned InRelease/Packages")
    parser.add_argument("--cache", type=Path, default=None, help="cache directory for --fetch-index (default: temporary)")
    parser.add_argument("--ubuntu-keyring", type=Path, help="Ubuntu archive keyring for gpgv")
    parser.add_argument("--mozilla-key", type=Path, help="Mozilla APT signing key (.asc or binary) for gpgv")
    args = parser.parse_args(argv)

    lock = json.loads(args.lock.read_bytes())
    if lock.get("schema") != 1 or lock.get("kind") != "g7-gui-amd64-inputs" or lock.get("arch") != "amd64":
        die("unexpected lock")
    checks = 0
    if args.fetch_index:
        with tempfile.TemporaryDirectory(prefix="chrix-gui-verify-") as tmp:
            cache = args.cache or Path(tmp)
            checks += check_sources(lock, cache, args.ubuntu_keyring, args.mozilla_key)
    if args.debs:
        checks += check_debs(lock, args.debs)
    if args.out:
        checks += check_out(lock, args.out)
    if not (args.fetch_index or args.debs or args.out):
        die("nothing selected: pass --debs, --out and/or --fetch-index")
    print(f"verify-gui-amd64: OK ({checks} checks; packages={len(lock['packages'])})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
