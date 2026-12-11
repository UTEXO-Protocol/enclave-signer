"""The image recipes refuse the `test-utils` feature.

Each recipe has one `RUN case ... esac` step that names `test-utils`. The test
runs that step with `sh`, as `docker build` does, with the build argument in
the environment.

`build/Dockerfile.parent` passes `CARGO_ARGS` to `cargo build` as arguments, so
its step also refuses `--all-features`, which turns `test-utils` on without
naming it. The enclave recipes pass `ENCLAVE_FEATURES` as the value of
`--features`, which cannot hold a flag.
"""
import pathlib
import re
import subprocess
import unittest

BUILD = pathlib.Path(__file__).resolve().parents[1]

# The recipe, its build argument, a value it accepts and one it refuses.
RECIPES = [
    ('Dockerfile.enclave.mint', 'ENCLAVE_FEATURES',
     'vsock,kms-recipient,mint-signer', 'vsock,kms-recipient,mint-signer,test-utils'),
    ('Dockerfile.enclave.burn', 'ENCLAVE_FEATURES',
     'vsock,nsm-attestation,burn-signer', 'vsock,nsm-attestation,burn-signer,test-utils'),
    ('Dockerfile.parent', 'CARGO_ARGS', '--release', '--release --features test-utils'),
    ('Dockerfile.parent', 'CARGO_ARGS', '--features insecure-dev',
     '--features insecure-dev,test-utils'),
    ('Dockerfile.parent', 'CARGO_ARGS', '--features vsock', '--all-features'),
    ('Dockerfile.parent', 'CARGO_ARGS', '--release', '--release --all-features'),
]


def guard(recipe):
    """The shell text of the one step of `recipe` that names `test-utils`."""
    text = (BUILD / recipe).read_text().replace('\\\n', ' ')
    steps = [line[len('RUN '):] for line in text.splitlines()
             if line.startswith('RUN case ') and 'test-utils' in line]
    if len(steps) != 1:
        raise AssertionError(f'{recipe} has {len(steps)} test-utils guards, expected one')
    return steps[0]


class ImageFeatureGuardTests(unittest.TestCase):
    def run_guard(self, recipe, argument, value):
        return subprocess.run(['sh', '-c', guard(recipe)], env={argument: value},
                              capture_output=True, text=True)

    def test_a_recipe_accepts_its_own_features(self):
        for recipe, argument, accepted, _ in RECIPES:
            with self.subTest(recipe=recipe, value=accepted):
                result = self.run_guard(recipe, argument, accepted)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_recipe_refuses_test_utils(self):
        for recipe, argument, _, refused in RECIPES:
            with self.subTest(recipe=recipe, value=refused):
                result = self.run_guard(recipe, argument, refused)
                self.assertEqual(result.returncode, 1)
                self.assertRegex(result.stderr, re.escape(argument) + ' must not include test-utils')

    def test_the_guard_runs_before_the_build(self):
        for recipe in sorted({r[0] for r in RECIPES}):
            with self.subTest(recipe=recipe):
                text = (BUILD / recipe).read_text()
                self.assertLess(text.index('must not include test-utils'), text.index('cargo build'))


if __name__ == '__main__':
    unittest.main()
