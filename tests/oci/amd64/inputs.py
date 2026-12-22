# SPDX-License-Identifier: GPL-2.0-or-later
"""Make/recheck an AMD64 engine lock from signed indexes and local .deb files only.

`lock` proposes pins for separately signed-off input; `verify` requires the
operator's independently recorded lock SHA. No APT installation or downloads.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile

CORE = {"docker.io", "containerd", "runc"}
D = re.compile(r"[0-9a-f]{64}\Z")
SUITES = {"resolute", "resolute-updates", "resolute-security"}
INDEX = re.compile(r"(main|universe)/binary-amd64/Packages(?:\.(?:xz|gz))?\Z")


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(p):
    with Path(p).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def pin(p, expected, name):
    need(isinstance(expected, str) and D.fullmatch(expected) and digest(p) == expected, f"{name} digest mismatch")


def local(base, relative):
    p = PurePosixPath(relative)
    need(relative == p.as_posix() and not p.is_absolute() and p.parts and ".." not in p.parts and "\\" not in relative and ":" not in relative,
         f"invalid local input path: {relative}")
    full = base.joinpath(*p.parts)
    result = full.resolve(strict=True)
    need(result.is_relative_to(base) and result.is_file(), f"input outside mirror: {relative}")
    return result


def relpath(base, p):
    return p.resolve(strict=True).relative_to(base).as_posix()


def signed_release(path, keyring, work):
    # gpgv emits only verified cleartext. An isolated homedir ensures that
    # ambient user keyrings and configuration are never consulted or modified.
    check = subprocess.run(["gpgv", "--homedir", str(work), "--keyring", str(keyring), "--output", "-", str(path)],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    text = check.stdout.decode("utf-8")
    m = re.search(r"^SHA256:\n((?:[ \t]+[^\r\n]+\n)+)", text, re.M)
    need(m, "signed Release has no SHA256 block")
    records = {}
    for line in m[1].splitlines():
        sha, size, filename = line.split()
        need(D.fullmatch(sha) and size.isdecimal() and filename not in records, "invalid SHA256 Release record")
        records[filename] = (sha, int(size))
    return fields(text.splitlines()), records


def fields(lines):
    data = {}
    for line in lines:
        if not line or line[0].isspace() or ":" not in line:
            continue
        key, value = line.split(":", 1)
        need(key not in data, f"duplicate package metadata key: {key}")
        data[key] = value.strip()
    return data


def packages(path, recorded_name):
    if recorded_name.endswith(".xz"):
        import lzma
        return lzma.open(path, "rt", encoding="utf-8")
    if recorded_name.endswith(".gz"):
        import gzip
        return gzip.open(path, "rt", encoding="utf-8")
    return path.open(encoding="utf-8")


def indices(base, keyring, inventory, scratch):
    found, result = {}, []
    need(0 < len(inventory) <= 12, "expected limited signed amd64 index inventory")
    released = {}
    seen = set()
    # Temporary verifier state lives only in the caller's authorized scratch.
    with tempfile.TemporaryDirectory(prefix="gpgv-", dir=scratch) as work:
        for row in inventory:
            suite, inrelease, name, index = (row[k] for k in ("suite", "inRelease", "signedName", "index"))
            need(suite in SUITES and INDEX.fullmatch(name) and (suite, name) not in seen, "not a Resolute amd64 index")
            seen.add((suite, name))
            release = local(base, inrelease)
            f = local(base, index)
            if (suite, release) not in released:
                head, signed = signed_release(release, keyring, work)
                need(head.get("Suite") == suite and head.get("Codename") == "resolute" and "amd64" in head.get("Architectures", "").split(),
                     "signed release is not the requested Ubuntu suite")
                released[suite, release] = signed
            expected, size = released[suite, release][name]
            need(f.stat().st_size == size, "signed amd64 index size mismatch")
            pin(f, expected, name)
            result.append({**row, "releaseSha256": digest(release), "indexSha256": expected})
            with packages(f, name) as inp:
                stanza = []
                def observe():
                    if not stanza:
                        return
                    r = fields(stanza)
                    if r.get("Architecture") not in {"amd64", "all"}:
                        return
                    key = tuple(r[k] for k in ("Package", "Version", "Architecture", "SHA256"))
                    need(D.fullmatch(key[3]) and r.get("Size", "").isdecimal(), "invalid package digest/size")
                    found.setdefault(key, set()).add((suite, name, r["Filename"], int(r["Size"])))
                for line in inp:
                    if line.strip():
                        stanza.append(line)
                    else:
                        observe()
                        stanza.clear()
                observe()
    return found, result


def package_set(base, dirs, index, requested):
    records = []
    actual = set()
    need(set(requested) == CORE and all(requested.values()), "specify independent exact versions of all three core packages")
    known_digests = {(k[3], row[3]) for k, rows in index.items() for row in rows}
    for relative in sorted(dirs):
        path = local(base, relative)
        need(path.suffix == ".deb", "expected a Debian archive")
        sha, size = digest(path), path.stat().st_size
        # Do not parse package payload headers before matching signed metadata.
        need((sha, size) in known_digests, "package digest/size not present in a signed amd64 index")
        raw = subprocess.check_output(["dpkg-deb", "-f", path, "Package", "Version", "Architecture"], text=True)
        fields_ = fields(raw.splitlines())
        package, version, arch = (fields_[k] for k in ("Package", "Version", "Architecture"))
        need(package not in actual and arch in ("all", "amd64"), "duplicate or non-amd64 dependency")
        examples = [(suite, name, url) for suite, name, url, count in index.get((package, version, arch, sha), ()) if count == size]
        need(examples, f"{package} did not match signed amd64 package metadata")
        if package in CORE:
            need(arch == "amd64" and requested[package] == version, f"{package}: wrong core version or architecture")
        actual.add(package)
        suite, name, url = min(examples)
        records.append(dict(package=package, version=version, arch=arch, sha256=sha, relative=relative, suite=suite, signedIndex=name, filename=url))
    need(CORE <= actual, "one or more signed amd64 engine packages are missing")
    return sorted(records, key=lambda row: row["package"])


def inventory_arg(base, item):
    suite, release, name, path = item.split("=", 3)
    return {"suite": suite, "inRelease": relpath(base, Path(release)), "signedName": name, "index": relpath(base, Path(path))}


def verify(base, keyring, lockfile, lockpin, scratch):
    pin(lockfile, lockpin, "engine input lock")
    data = json.loads(lockfile.read_bytes())
    need(data.get("schema") == 1 and data.get("arch") == "amd64" and data.get("kernelProfile") == "containers", "wrong engine input lock")
    pin(keyring, data["keyringSha256"], "Ubuntu archive keyring")
    inv = [{k: row[k] for k in ("suite", "inRelease", "signedName", "index")} for row in data["indices"]]
    found, checked = indices(base, keyring, inv, scratch)
    pkgs = package_set(base, [r["relative"] for r in data["packages"]], found, data["versions"])
    need(checked == data["indices"] and pkgs == data["packages"], "signed engine asset set differs from lock")
    return data


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--mirror", type=Path, required=True)
    cli.add_argument("--keyring", type=Path, required=True)
    cli.add_argument("--scratch", type=Path, required=True)
    subs = cli.add_subparsers(dest="cmd", required=True)
    lock = subs.add_parser("lock")
    lock.add_argument("--index", action="append", required=True, metavar="SUITE=INRELEASE=SIGNED_NAME=LOCAL_INDEX")
    lock.add_argument("--deb-dir", type=Path, required=True)
    lock.add_argument("--version", action="append", required=True, metavar="PACKAGE=VERSION")
    lock.add_argument("--keyring-sha256", required=True)
    lock.add_argument("--output", type=Path, required=True)
    check = subs.add_parser("verify")
    check.add_argument("--lock", type=Path, required=True)
    check.add_argument("--lock-sha256", required=True)
    args = cli.parse_args()
    base, key, scratch = (p.resolve(strict=True) for p in (args.mirror, args.keyring, args.scratch))
    if args.cmd == "verify":
        data = verify(base, key, args.lock, args.lock_sha256, scratch)
        print(f"Verified {len(data['packages'])} AMD64/all engine inputs against signed indexes and lock")
        return
    pin(key, args.keyring_sha256, "Ubuntu archive keyring")
    requested = dict(v.split("=", 1) for v in args.version)
    need(len(requested) == len(args.version), "duplicate package version selection")
    checked, inv = indices(base, key, [inventory_arg(base, item) for item in args.index], scratch)
    pkgs = package_set(base, [relpath(base, p) for p in args.deb_dir.glob("*.deb")], checked, requested)
    data = dict(schema=1, arch="amd64", kernelProfile="containers", keyringSha256=digest(key), indices=inv, versions=requested, packages=pkgs)
    with args.output.open("x", encoding="utf-8", newline="\n") as file:
        json.dump(data, file, indent=2, sort_keys=True)
        file.write("\n")
    print("Proposed lock SHA256 (record independently before build):", digest(args.output))


if __name__ == "__main__":
    main()
