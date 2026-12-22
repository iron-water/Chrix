# SPDX-License-Identifier: GPL-2.0-or-later
"""Verified OCI archives for the G6 linux/amd64 fixtures."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request

LOCK = Path(__file__).with_name('inputs.json')
PIN = json.loads(LOCK.read_text(encoding='utf-8'))
REGISTRY = 'https://registry-1.docker.io'
OCI_INDEX = 'application/vnd.oci.image.index.v1+json'
OCI_MANIFEST = 'application/vnd.oci.image.manifest.v1+json'
ACCEPT = ', '.join((OCI_INDEX, OCI_MANIFEST, 'application/vnd.docker.distribution.manifest.list.v2+json',
                    'application/vnd.docker.distribution.manifest.v2+json'))
PLATFORM = {'os': 'linux', 'architecture': 'amd64'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def blob_name(digest):
    require(re.fullmatch(r'sha256:[0-9a-f]{64}', digest), 'invalid OCI digest')
    return f'blobs/sha256/{digest[7:]}'


def tag(pin):
    return f'docker.io/{pin["repository"]}:{pin["tag"]}'


def archive_for(root, name):
    return root / 'images' / f'{name}-amd64.oci.tar'


class HttpsRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        require(target.scheme == 'https' and '@' not in target.netloc, 'expected an HTTPS download redirect')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def opener(direct):
    proxy = urllib.request.ProxyHandler({}) if direct else urllib.request.ProxyHandler()
    return urllib.request.build_opener(proxy, HttpsRedirect())


def request(url, token=None, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    if token:
        req.add_unredirected_header('Authorization', f'Bearer {token}')
    return req


def verified_bytes(client, url, expected, token):
    with client.open(request(url, token, {'Accept': ACCEPT}), timeout=30) as response:
        data = response.read((4 << 20) + 1)
        require(len(data) <= 4 << 20, 'oversized image metadata')
        require('sha256:' + hashlib.sha256(data).hexdigest() == expected, 'registry metadata digest mismatch')
        require(response.headers.get('Docker-Content-Digest', expected) == expected, 'registry digest header mismatch')
        return data


def download(client, url, output, digest, *, token=None, size=None):
    if output.is_file() and (size is None or output.stat().st_size == size) and sha256(output) == digest:
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    partial = output.with_suffix(output.suffix + '.part')
    for attempt in range(3):
        offset = partial.stat().st_size if partial.exists() else 0
        if offset and size is not None and offset >= size:
            if offset == size and sha256(partial) == digest:
                partial.replace(output)
                return
            partial.unlink()
            offset = 0
        headers = {'Range': f'bytes={offset}-'} if offset else {}
        try:
            with client.open(request(url, token, headers), timeout=40) as response:
                append = response.status == 206
                if append:
                    content_range = response.headers.get('Content-Range', '')
                    match = re.fullmatch(r'bytes (\d+)-(\d+)/(\d+)', content_range)
                    require(match and int(match[1]) == offset and int(match[2]) + 1 == int(match[3])
                            and (size is None or int(match[3]) == size), 'invalid download resume range')
                else:
                    require(response.status == 200, 'unexpected download response')
                with partial.open('ab' if append else 'wb') as stream:
                    shutil.copyfileobj(response, stream, length=1 << 16)
        except (OSError, EOFError) as error:
            if isinstance(error, urllib.error.HTTPError) and error.code == 416 and offset:
                partial.unlink(missing_ok=True)
            if attempt == 2:
                raise
            continue
        if size is None or partial.stat().st_size == size:
            if sha256(partial) != digest:
                partial.unlink()
                raise ValueError(f'download digest mismatch for {output.name}')
            partial.replace(output)
            return
    raise ValueError(f'incomplete download for {output.name}')


def verify_archive(path, name):
    pin = PIN['images'][name]
    with tarfile.open(path, mode='r:') as archive:
        files = archive.getmembers()
        members = {member.name: member for member in files}
        require(len(members) == len(files) and all(m.isfile() for m in files), 'unexpected OCI archive entry')

        def read_json(member):
            require(members[member].size <= 4 << 20, 'oversized OCI metadata')
            with archive.extractfile(members[member]) as value:
                return json.load(value)

        def verify(desc):
            member = members[blob_name(desc['digest'])]
            with archive.extractfile(member) as data:
                require(member.size == desc['size'] and hashlib.file_digest(data, 'sha256').hexdigest() == desc['digest'][7:],
                        f'OCI descriptor mismatch for {name} {desc["digest"]}')
            return member

        require(read_json('oci-layout') == {'imageLayoutVersion': '1.0.0'}, 'unexpected OCI layout')
        desc, = read_json('index.json')['manifests']
        annotation = desc['annotations']['org.opencontainers.image.ref.name']
        require(desc['digest'] == pin['manifestDigest'] and desc['platform'] == PLATFORM and annotation == tag(pin),
                f'OCI platform, manifest or tag mismatch for {name}')
        manifest_member = verify(desc)
        manifest = read_json(manifest_member.name)
        config_desc = manifest['config']
        require(config_desc['digest'] == pin['configDigest'], f'OCI config differs from pin for {name}')
        config_member = verify(config_desc)
        config = read_json(config_member.name)
        require(all(config.get(key) == value for key, value in PLATFORM.items()), 'unexpected OCI config platform')
        layers = manifest['layers']
        expected = {'oci-layout', 'index.json', config_member.name, manifest_member.name}
        for layer, diff_id in zip(layers, config['rootfs']['diff_ids'], strict=True):
            member = verify(layer)
            expected.add(member.name)
            with archive.extractfile(member) as data:
                if layer['mediaType'].endswith(('+gzip', '.gzip')):
                    with gzip.GzipFile(fileobj=data) as expanded:
                        raw_digest = hashlib.file_digest(expanded, 'sha256').hexdigest()
                else:
                    require(layer['mediaType'].endswith('.tar'), 'unsupported OCI layer type')
                    raw_digest = hashlib.file_digest(data, 'sha256').hexdigest()
            require('sha256:' + raw_digest == diff_id, f'OCI layer DiffID mismatch for {name}')
        require(set(members) == expected, f'unexpected files in {name} archive')
    return {'reference': tag(pin), 'manifestDigest': pin['manifestDigest'], 'configDigest': pin['configDigest'],
            'registryIndexDigest': pin['indexDigest'], 'archiveSha256': sha256(path), 'archiveBytes': path.stat().st_size,
            'layers': [layer['digest'] for layer in layers]}


def fetch_image(root, name, client):
    pin = PIN['images'][name]
    repo = pin['repository']
    base = f'{REGISTRY}/v2/{repo}'
    auth_query = urllib.parse.urlencode({'service': 'registry.docker.io', 'scope': f'repository:{repo}:pull'})
    with client.open('https://auth.docker.io/token?' + auth_query, timeout=30) as response:
        token = json.load(io.BytesIO(response.read(65536)))['token']
    raw_index = verified_bytes(client, f'{base}/manifests/{pin["indexDigest"]}', pin['indexDigest'], token)
    index = json.loads(raw_index)
    if 'manifests' in index:
        desc, = [desc for desc in index['manifests'] if all(desc.get('platform', {}).get(k) == v for k, v in PLATFORM.items())]
        require(desc['digest'] == pin['manifestDigest'], f'{name} manifest not in pinned registry index')
        raw_manifest = verified_bytes(client, f'{base}/manifests/{desc["digest"]}', desc['digest'], token)
        require(len(raw_manifest) == desc['size'], f'incorrect manifest size for {name}')
    else:
        require(pin['indexDigest'] == pin['manifestDigest'], 'single-platform registry pin mismatch')
        raw_manifest = raw_index
        desc = {'digest': pin['manifestDigest'], 'size': len(raw_manifest), 'mediaType': index['mediaType']}
    manifest = json.loads(raw_manifest)
    require(manifest['config']['digest'] == pin['configDigest'], f'{name} config not in pinned manifest')
    blobs = {}
    for blob in [manifest['config'], *manifest['layers']]:
        relative = blob_name(blob['digest'])
        path = root / 'cache' / relative
        download(client, f'{base}/blobs/{blob["digest"]}', path, blob['digest'][7:], token=token, size=blob['size'])
        blobs[relative] = path
        print(f'{name} verified {blob["digest"]} ({blob["size"]} bytes)', flush=True)
    annotated = {**desc, 'platform': PLATFORM, 'annotations': {'org.opencontainers.image.ref.name': tag(pin),
                                                              'io.containerd.image.name': tag(pin)}}
    metadata = {'oci-layout': b'{"imageLayoutVersion":"1.0.0"}\n',
                'index.json': json.dumps({'schemaVersion': 2, 'mediaType': OCI_INDEX, 'manifests': [annotated]},
                                         sort_keys=True).encode() + b'\n',
                blob_name(pin['manifestDigest']): raw_manifest}
    path = archive_for(root, name)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, suffix='.part', delete=False) as stream:
        part = Path(stream.name)
        try:
            with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
                for member, data in metadata.items():
                    entry = tarfile.TarInfo(member)
                    entry.size = len(data)
                    archive.addfile(entry, io.BytesIO(data))
                for member, blob in sorted(blobs.items()):
                    entry = tarfile.TarInfo(member)
                    entry.size = blob.stat().st_size
                    with blob.open('rb') as source:
                        archive.addfile(entry, source)
            stream.close()
            receipt = verify_archive(part, name)
            part.replace(path)
            return receipt
        finally:
            stream.close()
            part.unlink(missing_ok=True)


def prepare_image(root, name, cache, client, offline):
    output = archive_for(root, name)
    if output.is_file():
        return verify_archive(output, name)
    if name == 'busybox' and cache:
        source = cache / 'images' / 'busybox' / PIN['images'][name]['tag'] / 'busybox-1.38.0-amd64.oci.tar'
        if source.is_file():
            verify_archive(source, name)
            output.parent.mkdir(parents=True, exist_ok=True)
            partial = output.with_suffix('.part')
            try:
                shutil.copyfile(source, partial)
                receipt = verify_archive(partial, name)
                partial.replace(output)
                return receipt
            finally:
                partial.unlink(missing_ok=True)
    require(not offline, f'missing verified offline image archive for {name}')
    return fetch_image(root, name, client)
