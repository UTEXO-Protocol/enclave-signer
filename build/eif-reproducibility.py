#!/usr/bin/env python3
"""Record an EIF image's layers, and compare the PCRs of two builds of one EIF."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

PCRS = ('PCR0', 'PCR1', 'PCR2')
CONFIG = ('Entrypoint', 'Cmd', 'Env', 'WorkingDir', 'User')
SHOWN = 20  # differing files printed for each layer


def sha256(stream):
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1 << 20), b''):
        digest.update(chunk)
    return digest.hexdigest()


def entries(layer):
    with tarfile.open(fileobj=layer, mode='r:*') as tar:
        for member in tar:
            entry = {'type': member.type.decode(), 'mode': oct(member.mode), 'uid': member.uid,
                     'gid': member.gid, 'mtime': member.mtime, 'size': member.size,
                     'link': member.linkname}
            if member.isfile():
                entry['sha256'] = sha256(tar.extractfile(member))
            yield member.name, entry


def layers(image, destination):
    with tempfile.TemporaryDirectory() as temp:
        archive = Path(temp) / 'image.tar'
        subprocess.run(['docker', 'image', 'save', '-o', str(archive), image], check=True)
        with tarfile.open(archive) as saved:
            manifest = json.load(saved.extractfile('manifest.json'))[0]
            config = json.load(saved.extractfile(manifest['Config']))
            steps = [h.get('created_by', '') for h in config.get('history', []) if not h.get('empty_layer')]
            if len(steps) != len(manifest['Layers']):
                steps = [''] * len(manifest['Layers'])
            record = {
                'config': {key: config['config'].get(key) for key in CONFIG},
                'layers': [{'diff_id': diff_id, 'step': step, 'files': dict(entries(saved.extractfile(path)))}
                           for path, diff_id, step in zip(manifest['Layers'], config['rootfs']['diff_ids'], steps)],
            }
    Path(destination).write_text(json.dumps(record, indent=1) + '\n')


def pcrs(build):
    values = json.loads((Path(build) / 'PCR.json').read_text())
    for key in PCRS:
        if not re.fullmatch(r'[0-9a-f]{96}', str(values.get(key))):
            raise ValueError(f'{build}: {key} is not a SHA-384 measurement')
    return values


def explain(first, second):
    one, two = (json.loads((Path(b) / 'layers.json').read_text()) for b in (first, second))
    if one['config'] != two['config']:
        print('Image configuration differs')
    if len(one['layers']) != len(two['layers']):
        print(f"Layer count differs: {len(one['layers'])} and {len(two['layers'])}")
    for index, (a, b) in enumerate(zip(one['layers'], two['layers'])):
        if a['diff_id'] == b['diff_id']:
            continue
        print(f"Layer {index} differs: {a['step'] or b['step']}")
        changed = [p for p in sorted(set(a['files']) | set(b['files'])) if a['files'].get(p) != b['files'].get(p)]
        for path in changed[:SHOWN]:
            x, y = a['files'].get(path), b['files'].get(path)
            if x is None or y is None:
                print(f'  {path}: only in {first if y is None else second}')
            else:
                print(f'  {path}: ' + ', '.join(f'{k} {x.get(k)} != {y.get(k)}'
                                                 for k in sorted(set(x) | set(y)) if x.get(k) != y.get(k)))
        if len(changed) > SHOWN:
            print(f'  and {len(changed) - SHOWN} more files')


def compare(first, second):
    one, two = pcrs(first), pcrs(second)
    differ = [key for key in PCRS if one[key] != two[key]]
    for key in PCRS:
        print(f'{key} differs: {one[key]} != {two[key]}' if key in differ else f'{key} matches: {one[key]}')
    if differ:
        explain(first, second)
    return not differ


if __name__ == '__main__':
    try:
        if len(sys.argv) == 4 and sys.argv[1] == 'layers':
            layers(sys.argv[2], sys.argv[3])
        elif len(sys.argv) == 4 and sys.argv[1] == 'compare':
            sys.exit(0 if compare(sys.argv[2], sys.argv[3]) else 1)
        else:
            raise ValueError('Usage: eif-reproducibility.py layers IMAGE OUTPUT | compare BUILD BUILD')
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f'Reproducibility check failed: {error}')
