# SPDX-License-Identifier: GPL-2.0-or-later
"""Build an offline witness archive understood by classic Docker and OCI tools."""
from hashlib import sha256
import io
import json
import tarfile

TAG = 'chrix-p8-witness:arm64'


def encode(value):
    return json.dumps(value, separators=(',', ':')).encode('utf-8')


def item(archive, name, data, mode=0o644):
    entry = tarfile.TarInfo(name)
    entry.mode = mode
    entry.size = len(data)
    archive.addfile(entry, io.BytesIO(data))


def package(binary, destination):
    directory = io.BytesIO()
    with tarfile.open(fileobj=directory, mode='w', format=tarfile.USTAR_FORMAT) as layer:
        item(layer, 'witness', binary.read_bytes(), 0o755)
    payload = directory.getvalue()

    def descriptor(data, type_):
        return {'mediaType': 'application/vnd.oci.image.' + type_, 'digest': 'sha256:' + sha256(data).hexdigest(), 'size': len(data)}

    layer = descriptor(payload, 'layer.v1.tar')
    config = encode({'architecture': 'arm64', 'os': 'linux', 'variant': 'v8',
                     'config': {'Entrypoint': ['/witness']}, 'rootfs': {'type': 'layers', 'diff_ids': [layer['digest']]}})
    configuration = descriptor(config, 'config.v1+json')
    manifest = encode({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                       'config': configuration, 'layers': [layer]})
    image = descriptor(manifest, 'manifest.v1+json')
    index = encode({'schemaVersion': 2, 'manifests': [{**image, 'platform': {'os': 'linux', 'architecture': 'arm64', 'variant': 'v8'},
                   'annotations': {'org.opencontainers.image.ref.name': TAG}}]})

    def blob(d):
        return 'blobs/sha256/' + d['digest'][7:]

    with destination.open('xb') as stream, tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for d, data in ((layer, payload), (configuration, config), (image, manifest)):
            item(archive, blob(d), data)
        item(archive, 'oci-layout', encode({'imageLayoutVersion': '1.0.0'}))
        item(archive, 'index.json', index)
        item(archive, 'manifest.json', encode([{'Config': blob(configuration), 'RepoTags': [TAG], 'Layers': [blob(layer)]}]))
    return {'tag': TAG, 'manifestDigest': image['digest'], 'configDigest': configuration['digest']}
