"""Every GitHub action is pinned to a commit; no network needed."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
USES = re.compile(r'^\s*(?:-\s+)?uses:\s*["\']?([^\s"\'#]+)', re.M)
PINNED = re.compile(r'[\w.-]+/[\w./-]+@[0-9a-f]{40}|docker://\S+@sha256:[0-9a-f]{64}')


def unpinned(text):
    """The `uses:` values that name no commit. Local paths are in this repo."""
    return [ref for ref in USES.findall(text)
            if not ref.startswith('./') and not PINNED.fullmatch(ref)]


class ActionPinTests(unittest.TestCase):
    def test_every_action_is_pinned_to_a_commit(self):
        files = sorted(f for f in (ROOT / '.github').rglob('*') if f.suffix in ('.yml', '.yaml'))
        self.assertTrue(any(USES.search(f.read_text()) for f in files))
        for f in files:
            with self.subTest(file=str(f.relative_to(ROOT))):
                self.assertEqual(unpinned(f.read_text()), [])

    def test_a_tag_a_branch_or_a_short_commit_is_refused(self):
        for ref in ('actions/checkout@v4', 'o/r@master', 'o/r/sub@v1.2.3', 'o/r@11d5960',
                    'o/r', 'docker://alpine:3'):
            for line in (f'- uses: {ref}', f'  uses: "{ref}" # note'):
                with self.subTest(line=line):
                    self.assertEqual(unpinned(line), [ref])

    def test_a_commit_a_digest_or_a_local_path_is_accepted(self):
        for ref in ('o/r@' + 'a' * 40, 'o/r/sub@' + 'a' * 40, './.github/actions/setup',
                    'docker://alpine@sha256:' + 'a' * 64):
            with self.subTest(ref=ref):
                self.assertEqual(unpinned(f'- uses: {ref} # v1'), [])


if __name__ == '__main__':
    unittest.main()
