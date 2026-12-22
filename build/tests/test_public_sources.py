"""Every build source is public, so no build takes a credential; no network needed."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]


class PublicSourcesTests(unittest.TestCase):
    def test_every_git_dependency_uses_plain_https(self):
        for lock in ('Cargo.lock', 'parent/Cargo.lock'):
            for source in re.findall(r'^source = "git\+(.+)"$', (ROOT / lock).read_text(), re.M):
                with self.subTest(lock=lock, source=source):
                    self.assertTrue(source.startswith('https://github.com/'))

    def test_no_image_build_mounts_a_credential(self):
        for path in (ROOT / 'build').glob('Dockerfile*'):
            with self.subTest(dockerfile=path.name):
                data = path.read_text()
                self.assertIn('RUN cargo build', data)
                self.assertNotRegex(data, r'--mount=type=(secret|ssh)')


if __name__ == '__main__':
    unittest.main()
