"""PCR comparison of two EIF builds, without Docker on the test host."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('repro', ROOT / 'build/eif-reproducibility.py')
repro = importlib.util.module_from_spec(spec)
spec.loader.exec_module(repro)
PCRS = {'HashAlgorithm': 'Sha384 { ... }', 'PCR0': 'a' * 96, 'PCR1': 'b' * 96, 'PCR2': 'c' * 96}


def layer(mode):
    data = b'#!/bin/sh\n'
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w') as tar:
        member = tarfile.TarInfo('app/entrypoint.sh')
        member.size, member.mode = len(data), mode
        tar.addfile(member, io.BytesIO(data))
    stream.seek(0)
    return stream


def build(root, name, pcrs, mode):
    path = Path(root) / name
    path.mkdir()
    (path / 'PCR.json').write_text(json.dumps(pcrs))
    files = dict(repro.entries(layer(mode)))
    (path / 'layers.json').write_text(json.dumps({'config': {}, 'layers': [
        {'diff_id': 'sha256:' + oct(mode), 'step': 'COPY build/entrypoint.sh /app/entrypoint.sh', 'files': files}]}))
    return str(path)


class ReproducibilityTests(unittest.TestCase):
    def compare(self, first_pcrs, second_pcrs, first_mode=0o755, second_mode=0o755):
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stdout(io.StringIO()) as out:
            result = repro.compare(build(temp, 'a', first_pcrs, first_mode), build(temp, 'b', second_pcrs, second_mode))
        return result, out.getvalue()

    def test_equal_measurements_pass(self):
        self.assertEqual(self.compare(PCRS, dict(PCRS)), (True, ''.join(
            f'{key} matches: {PCRS[key]}\n' for key in repro.PCRS)))

    def test_differing_measurement_fails_and_names_the_changed_file(self):
        result, out = self.compare(PCRS, dict(PCRS, PCR0='d' * 96), second_mode=0o775)
        self.assertFalse(result)
        self.assertIn('PCR0 differs', out)
        self.assertIn('Layer 0 differs: COPY build/entrypoint.sh', out)
        self.assertIn('app/entrypoint.sh: mode 0o755 != 0o775', out)

    def test_missing_or_malformed_measurement_refused(self):
        for pcrs in ({k: v for k, v in PCRS.items() if k != 'PCR2'}, dict(PCRS, PCR1='B' * 96)):
            with self.subTest(pcrs=pcrs), self.assertRaisesRegex(ValueError, 'SHA-384'):
                self.compare(PCRS, pcrs)

    def test_layer_entries_carry_mode_and_content_hash(self):
        entry = dict(repro.entries(layer(0o775)))['app/entrypoint.sh']
        self.assertEqual(entry['mode'], '0o775')
        self.assertEqual(entry['sha256'], repro.sha256(io.BytesIO(b'#!/bin/sh\n')))


if __name__ == '__main__':
    unittest.main()
