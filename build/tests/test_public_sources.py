"""Every build source is public, so no build takes a credential; no network needed."""
from pathlib import Path
import re
import shlex
import unittest

ROOT = Path(__file__).resolve().parents[2]


def credential_mounts(text):
    """BuildKit accepts the type field anywhere in a RUN mount's options."""
    mounts = []
    for run in re.findall(r'^[ \t]*RUN[ \t]+(.*)$', text.replace('\\\n', ''), re.I | re.M):
        for flag in shlex.split(run):
            if not flag.startswith('--'):
                break
            name, _, options = flag.lower().partition('=')
            if name == '--mount' and {'type=secret', 'type=ssh'}.intersection(options.split(',')):
                mounts.append(flag)
    return mounts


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
                # Dockerfile.reproduce only installs tools; the script compiles later.
                if path.name != 'Dockerfile.reproduce':
                    self.assertIn('RUN cargo build', data)
                self.assertEqual(credential_mounts(data), [])

    def test_credential_mounts_in_any_option_order(self):
        for kind in ('secret', 'ssh'):
            for options in (f'type={kind},id=fixture', f'id=fixture,type={kind}'):
                with self.subTest(options=options):
                    mount = f'--mount={options}'
                    self.assertEqual(credential_mounts(f'RUN {mount} true'), [mount])

    def test_each_mount_of_a_multiline_run_is_checked(self):
        bind = 'RUN --mount=type=bind,source=build,target=/src'
        self.assertEqual(credential_mounts(f'{bind} true'), [])
        mount = '--mount=id=fixture,TYPE=SSH'
        self.assertEqual(credential_mounts(f'{bind} \\\n    {mount} true'), [mount])


if __name__ == '__main__':
    unittest.main()
