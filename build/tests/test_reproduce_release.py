"""Release checks, measured inputs and PCR comparison of reproduce-release.py, without Docker."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('reproduce', ROOT / 'build/reproduce-release.py')
reproduce = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reproduce)

TAG = 'stage-mainnet-v9.9.9'
GIT_SHA = 'ab' * 20
ACCOUNTS = '123456789012'
PCRS = {'mint': {'PCR0': '1' * 96, 'PCR1': '2' * 96, 'PCR2': '3' * 96},
        'burn': {'PCR0': '4' * 96, 'PCR1': '2' * 96, 'PCR2': '5' * 96}}
BLOBS = {'bzImage': b'kernel', 'init': b'init', 'nsm.ko': b'nsm', 'cmdline': b'console=ttyS0',
         'linuxkit': b'linuxkit'}
COMMON_ENV = [
    'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
    'EVM_CHAIN_ID=42161',
    'EVM_PROXY_CONTRACT_ADDRESS=0x' + '44' * 20,
    'RGB_ASSET_ID=rgb:test-bfa-asset',
    'BITCOIN_NETWORK=bitcoin',
    'BTC_RELAY_MODE=required',
    'EVM_FINALITY_TAG=finalized',
    'SPV_MIN_CONFIRMATIONS=3',
    'FUNDS_IN_CONTRACT=0x' + '55' * 20,
    'TOKEN_CONTRACT=0x' + '66' * 20,
    'RUST_LOG=debug,alloy_transport_http=off',
]
IMAGE_ENV = {
    'mint': [f'KMS_ALLOWED_ACCOUNT_IDS={ACCOUNTS}', *COMMON_ENV],
    'burn': [*COMMON_ENV, 'GAS_TX_ALLOWED_TO=0x' + '44' * 20, 'GAS_TX_ALLOWED_SELECTORS=0xd8220faf,0x8f6b3031'],
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_release(path, tag=TAG, mutate_role=None):
    """A release directory as fetch_release leaves it. mutate_role(role, files) edits a role archive."""
    path.mkdir(parents=True)
    toolchain = json.dumps({'nitro_version': '1.4.5', 'nitro_commit': 'cd' * 20,
                            'buildkit_image': 'moby/buildkit@sha256:' + 'ef' * 32}).encode()
    (path / 'toolchain.json').write_bytes(toolchain)
    roles = {}
    for role in ('mint', 'burn'):
        files = {
            'metadata.json': json.dumps({'git_sha': GIT_SHA, 'build_profile': 'stage-mainnet',
                                         'dockerfile': f'Dockerfile.enclave.{role}',
                                         'eif_name': f'utexo-bridge-enclave-{role}.eif'}).encode(),
            'IMAGE-ENV.json': json.dumps(IMAGE_ENV[role]).encode(),
            'PCR.json': json.dumps(dict(PCRS[role], HashAlgorithm='Sha384 { ... }')).encode(),
            'builder-info.json': json.dumps({'hashes': {
                'nitro-cli': '00' * 32, **{f'blobs/{k}': digest(v) for k, v in BLOBS.items()}}}).encode(),
            'toolchain.json': toolchain,
            f'utexo-bridge-enclave-{role}.eif': b'eif',
        }
        roles[role] = {'pcrs': dict(PCRS[role], HashAlgorithm='Sha384 { ... }'),
                       'files': {name: digest(data) for name, data in files.items()}}
        if mutate_role:
            mutate_role(role, files)
        with tarfile.open(path / f'{tag}-{role}.tar.gz', 'w:gz') as archive:
            for name, data in files.items():
                member = tarfile.TarInfo(name if name.startswith(('/', '.')) else f'{role}/{name}')
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
    manifest = {'release_tag': TAG, 'git_sha': GIT_SHA, 'build_profile': 'stage-mainnet',
                'toolchain_sha256': digest(toolchain), 'roles': roles}
    (path / 'release-manifest.json').write_text(json.dumps(manifest))
    (path / 'SHA256SUMS').write_text(''.join(
        f'{digest((path / name).read_bytes())}  {name}\n' for name in reproduce.asset_names(tag, ('burn', 'mint'))))
    return manifest


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='reproduce-release-')
        self.addCleanup(self.tmp.cleanup)
        self.release = Path(self.tmp.name) / 'release'

    def test_valid_release_is_accepted(self):
        write_release(self.release)
        manifest, git_sha, profile, roles, metadata = reproduce.verify_release(TAG, self.release)
        self.assertEqual((git_sha, profile, roles), (GIT_SHA, 'stage-mainnet', ['burn', 'mint']))
        self.assertEqual(metadata['mint']['dockerfile'], 'Dockerfile.enclave.mint')
        self.assertEqual(reproduce.image_env(self.release / 'burn/IMAGE-ENV.json')['RGB_ASSET_ID'],
                         'rgb:test-bfa-asset')

    def test_release_of_another_tag_is_refused(self):
        write_release(self.release)
        with self.assertRaisesRegex(reproduce.Refused, 'names release'):
            reproduce.verify_release('stage-mainnet-v9.9.8', self.release)

    def test_asset_that_differs_from_sha256sums_is_refused(self):
        write_release(self.release)
        with open(self.release / f'{TAG}-mint.tar.gz', 'ab') as archive:
            archive.write(b'\0')
        with self.assertRaisesRegex(reproduce.Refused, f'{TAG}-mint.tar.gz does not match SHA256SUMS'):
            reproduce.verify_release(TAG, self.release)

    def test_archive_file_that_differs_from_the_manifest_is_refused(self):
        # The archive and SHA256SUMS agree; only the manifest hash of IMAGE-ENV.json disagrees.
        def mutate(role, files):
            if role == 'burn':
                files['IMAGE-ENV.json'] = json.dumps([*IMAGE_ENV['burn'], 'EXTRA=1']).encode()
        write_release(self.release, mutate_role=mutate)
        with self.assertRaisesRegex(reproduce.Refused, 'burn/IMAGE-ENV.json does not match the manifest'):
            reproduce.verify_release(TAG, self.release)

    def test_archive_path_outside_the_role_directory_is_refused(self):
        def mutate(role, files):
            if role == 'mint':
                files['../escape'] = b'x'
        write_release(self.release, mutate_role=mutate)
        with self.assertRaisesRegex(reproduce.Refused, 'outside mint/'):
            reproduce.verify_release(TAG, self.release)
        self.assertFalse((self.release.parent / 'escape').exists())

    def test_unsupported_profile_and_malformed_pcr_are_refused(self):
        manifest = write_release(self.release)
        for change, message in ((dict(build_profile='default'), 'unsupported build profile'),
                                (dict(roles={'mint': {'pcrs': dict(PCRS['mint'], PCR2='X' * 96)}}), 'SHA-384'),
                                (dict(roles={'other': {}}), 'unexpected roles'),
                                (dict(git_sha='ab' * 19), 'no commit SHA')):
            with self.subTest(change=change), self.assertRaisesRegex(reproduce.Refused, message):
                reproduce.check_manifest(dict(manifest, **change), TAG)


class InputTests(unittest.TestCase):
    def test_profile_table_names_the_inputs_of_each_profile_script(self):
        for profile, roles in reproduce.PROFILE_INPUTS.items():
            with self.subTest(profile=profile):
                script = (ROOT / f'build/profiles/{profile}.sh').read_text()
                read = set(re.findall(r'\$\{?!?((?:STAGE|PROD)_[A-Z_]+)', script))
                for name in re.findall(r'for name in ([A-Z_ ]+);', script):
                    read |= set(name.split())
                table = {name for inputs in roles.values() for name in inputs if name != 'KMS_ALLOWED_ACCOUNT_IDS'}
                self.assertEqual(table, read)

    def test_inputs_come_from_the_image_environment(self):
        values = {role: dict(entry.split('=', 1) for entry in IMAGE_ENV[role]) for role in IMAGE_ENV}
        self.assertEqual(reproduce.build_inputs('stage-mainnet', 'burn', values['burn']), {
            'STAGE_MAINNET_RGB_ASSET_ID': 'rgb:test-bfa-asset',
            'STAGE_MAINNET_TOKEN_CONTRACT': '0x' + '66' * 20,
            'STAGE_MAINNET_GAS_TX_ALLOWED_SELECTORS': '0xd8220faf,0x8f6b3031'})
        self.assertEqual(reproduce.build_inputs('prod-mainnet', 'mint', values['mint']), {
            'PROD_MAINNET_RGB_ASSET_ID': 'rgb:test-bfa-asset',
            'PROD_MAINNET_MULTISIG_CONTRACT': '0x' + '44' * 20,
            'PROD_MAINNET_BRIDGE_CONTRACT': '0x' + '55' * 20,
            'PROD_MAINNET_TOKEN_CONTRACT': '0x' + '66' * 20,
            'PROD_KMS_ALLOWED_ACCOUNT_IDS': ACCOUNTS})

    def test_missing_or_blank_input_is_refused(self):
        values = dict(entry.split('=', 1) for entry in IMAGE_ENV['burn'])
        for key, value in (('GAS_TX_ALLOWED_SELECTORS', None), ('RGB_ASSET_ID', ''), ('TOKEN_CONTRACT', '0x1 2')):
            changed = dict(values)
            if value is None:
                del changed[key]
            else:
                changed[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(reproduce.Refused, f'no usable {key}'):
                reproduce.build_inputs('stage-mainnet', 'burn', changed)

    def test_repeated_image_environment_key_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'IMAGE-ENV.json'
            path.write_text(json.dumps([*IMAGE_ENV['mint'], 'RGB_ASSET_ID=rgb:other']))
            with self.assertRaisesRegex(reproduce.Refused, 'RGB_ASSET_ID appears twice'):
                reproduce.image_env(path)

    def test_caller_environment_does_not_reach_the_build(self):
        with tempfile.TemporaryDirectory() as temp, \
                mock.patch.dict('os.environ', {'SOURCE_DATE_EPOCH': '315532800', 'RUST_LOG': 'trace',
                                               'TOKEN_CONTRACT': '0x' + '77' * 20, 'HOME': temp}, clear=True), \
                mock.patch.object(reproduce, 'run') as run, contextlib.redirect_stdout(io.StringIO()):
            inputs = {'STAGE_MAINNET_RGB_ASSET_ID': 'rgb:test-bfa-asset'}
            reproduce.build_role(Path(temp), TAG, Path(temp) / 'source', 'stage-mainnet', 'mint',
                                 {'dockerfile': 'Dockerfile.enclave.mint', 'eif_name': 'm.eif'},
                                 inputs, Path(temp) / 'bin', Path(temp) / 'blobs', 'reproduce-builder')
        env = run.call_args.kwargs['env']
        for name in ('SOURCE_DATE_EPOCH', 'RUST_LOG', 'TOKEN_CONTRACT'):
            self.assertNotIn(name, env)
        self.assertEqual(env['STAGE_MAINNET_RGB_ASSET_ID'], 'rgb:test-bfa-asset')
        self.assertEqual((env['HOME'], env['BUILD_PROFILE'], env['DOCKERFILE'], env['BUILDX_BUILDER']),
                         (temp, 'stage-mainnet', 'Dockerfile.enclave.mint', 'reproduce-builder'))


class CompareTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='reproduce-compare-')
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.release, self.out, self.blobs = base / 'release', base / 'out', base / 'blobs'
        write_release(self.release)
        reproduce.verify_release(TAG, self.release)
        self.out.mkdir()
        self.blobs.mkdir()
        for name, data in BLOBS.items():
            (self.blobs / name).write_bytes(data)
        self.write_build(PCRS['mint'], IMAGE_ENV['mint'])

    def write_build(self, pcrs, env):
        (self.out / 'PCR.json').write_text(json.dumps(pcrs))
        (self.out / 'IMAGE-ENV.json').write_text(json.dumps(env))

    def compare(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result = reproduce.compare(self.release, 'mint', PCRS['mint'], self.out, self.blobs)
        return result, out.getvalue()

    def test_identical_build_matches(self):
        result, out = self.compare()
        self.assertTrue(result, out)
        self.assertNotIn('MISMATCH', out)
        self.assertIn(f'MATCH    mint PCR0 {PCRS["mint"]["PCR0"]}', out)

    def test_differing_pcr_image_environment_or_blob_fails(self):
        for change in ('pcr', 'env', 'blob'):
            with self.subTest(change=change):
                self.setUp()
                if change == 'pcr':
                    self.write_build(dict(PCRS['mint'], PCR0='9' * 96), IMAGE_ENV['mint'])
                    expected = 'MISMATCH mint PCR0'
                elif change == 'env':
                    self.write_build(PCRS['mint'], [*IMAGE_ENV['mint'][:-1], 'RUST_LOG=info'])
                    expected = 'MISMATCH mint IMAGE-ENV.json'
                else:
                    (self.blobs / 'init').write_bytes(b'other')
                    expected = 'MISMATCH mint blob init'
                result, out = self.compare()
                self.assertFalse(result)
                self.assertIn(expected, out)


class ContainerTests(unittest.TestCase):
    def reproduce(self, work, returncode, tag=TAG):
        with mock.patch.object(reproduce.platform, 'system', return_value='Darwin'), \
                mock.patch.object(reproduce.platform, 'machine', return_value='arm64'), \
                mock.patch.object(reproduce.shutil, 'which', return_value='/usr/bin/docker'), \
                mock.patch.object(reproduce.subprocess, 'run') as run, contextlib.redirect_stdout(io.StringIO()):
            run.return_value.returncode = returncode
            matched = reproduce.reproduce_in_container(tag, work)
        return matched, [call.args[0] for call in run.call_args_list]

    def test_only_linux_x86_64_builds_without_the_container(self):
        for system, machine, native in (('Linux', 'x86_64', True), ('Linux', 'aarch64', False),
                                        ('Darwin', 'arm64', False), ('Darwin', 'x86_64', False)):
            with self.subTest(system=system, machine=machine), \
                    mock.patch.object(reproduce.platform, 'system', return_value=system), \
                    mock.patch.object(reproduce.platform, 'machine', return_value=machine):
                self.assertEqual(reproduce.is_native_host(), native)

    def test_container_is_x86_64_and_names_the_real_host(self):
        with tempfile.TemporaryDirectory() as temp:
            matched, (build, run) = self.reproduce(temp, 0)
        self.assertTrue(matched)
        for command in (build, run):
            self.assertEqual(command[command.index('--platform') + 1], 'linux/amd64')
        self.assertIn('REPRODUCE_CONTAINER_HOST=Darwin arm64', run)
        self.assertEqual(run[-1], TAG)

    def test_container_starts_dockerd_with_the_renamed_runc(self):
        with tempfile.TemporaryDirectory() as temp:
            _, (_, run) = self.reproduce(temp, 0)
        startup = run[run.index('-c') + 1]
        before, _, daemon = startup.partition('dockerd ')
        self.assertIn('cp "$(command -v runc)" /usr/local/bin/oci-runtime', before)
        self.assertIn('--add-runtime pinned=/usr/local/bin/oci-runtime --default-runtime pinned', daemon)

    def test_mismatch_in_the_container_fails(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertFalse(self.reproduce(temp, 1)[0])

    def test_result_of_an_earlier_run_is_removed(self):
        with tempfile.TemporaryDirectory() as temp:
            result = Path(temp) / 'reproduce-result.json'
            result.write_text('{"match": true}')
            self.reproduce(temp, 1)
            self.assertFalse(result.exists())

    def test_stopped_build_leaves_no_result_of_an_earlier_run(self):
        # The container keeps its work directory between runs and copies the result from it.
        with tempfile.TemporaryDirectory() as temp:
            result = Path(temp) / 'reproduce-result.json'
            result.write_text('{"match": true}')
            with mock.patch.object(reproduce, 'check_host', side_effect=reproduce.Refused('stopped')), \
                    self.assertRaises(reproduce.Refused):
                reproduce.main(TAG, temp)
            self.assertFalse(result.exists())

    def test_invalid_tag_does_not_reach_docker(self):
        with tempfile.TemporaryDirectory() as temp, self.assertRaisesRegex(reproduce.Refused, 'invalid release tag'):
            self.reproduce(temp, 0, tag='v1:/etc')

    def test_recipe_takes_each_tool_from_the_toolchain_profile(self):
        recipe = (ROOT / 'build/Dockerfile.reproduce').read_text()
        declared = {name for line in re.findall(r'^ARG (.+)$', recipe, re.M) for name in line.split()}
        self.assertEqual(declared, {name.upper() for name in reproduce.CONTAINER_TOOLS})
        with tempfile.TemporaryDirectory() as temp:
            _, (build, _) = self.reproduce(temp, 0)
        toolchain = json.loads((ROOT / 'build/toolchain.json').read_text())
        for name in reproduce.CONTAINER_TOOLS:
            self.assertIn(f'{name.upper()}={toolchain[name]}', build)

    def test_result_records_the_host_of_the_container(self):
        with mock.patch.object(reproduce, 'output', return_value='1'), \
                mock.patch.dict('os.environ', {'REPRODUCE_CONTAINER_HOST': 'Darwin arm64'}):
            self.assertEqual(reproduce.host_facts()['container_on'], 'Darwin arm64')


class RosettaTests(unittest.TestCase):
    IMAGE = 'moby/buildkit@sha256:' + 'ef' * 32

    def select(self, rosetta):
        with mock.patch.object(reproduce, 'uses_rosetta', return_value=rosetta), \
                mock.patch.object(reproduce.subprocess, 'run') as run, contextlib.redirect_stdout(io.StringIO()):
            run.return_value.returncode = 1
            name = reproduce.select_builder({'buildkit_image': self.IMAGE})
        return name, run.call_args_list

    def test_builder_gets_the_runc_wrapper_only_under_rosetta(self):
        name, calls = self.select(rosetta=False)
        self.assertEqual(name, 'reproduce-' + 'ef' * 6)
        self.assertFalse([call for call in calls if 'input' in call.kwargs])
        name, calls = self.select(rosetta=True)
        self.assertEqual(name, 'reproduce-rosetta-' + 'ef' * 6)
        self.assertEqual(calls[-1].kwargs['input'], reproduce.ROSETTA_RUNC.encode())
        self.assertIn(f'buildx_buildkit_{name}0', calls[-1].args[0])

    def test_wrapper_sets_home_and_passes_every_argument(self):
        with tempfile.TemporaryDirectory(prefix='rosetta runc ') as temp:
            runc, bundle = Path(temp) / 'buildkit-runc', Path(temp) / 'bundle'
            bundle.mkdir()
            config = {'process': {'args': ['sh', '-c', r"printf '%s\n' a\\b"], 'env': ['PATH=/bin', 'HOME=/recipe']}}
            (bundle / 'config.json').write_text(json.dumps(config, separators=(',', ':')))
            runc.write_text(reproduce.ROSETTA_RUNC)
            Path(f'{runc}.real').write_text('#!/bin/sh\nprintf "%s\\n" "$@"\nexit 7\n')
            for path in (runc, Path(f'{runc}.real')):
                path.chmod(0o755)
            command = ['--log', 'a b', 'run', '--bundle', str(bundle), 'id']
            result = subprocess.run([str(runc), *command], capture_output=True, text=True)
            self.assertEqual((result.stdout.splitlines(), result.returncode), (command, 7), result.stderr)
            # runc uses the last value of a repeated variable.
            config['process']['env'].insert(0, 'HOME=/dev/shm')
            self.assertEqual(json.loads((bundle / 'config.json').read_text()), config)

    def test_result_names_rosetta(self):
        for rosetta in (True, False):
            with self.subTest(rosetta=rosetta), mock.patch.object(reproduce, 'output', return_value='1'), \
                    mock.patch.object(reproduce, 'uses_rosetta', return_value=rosetta):
                self.assertEqual(reproduce.host_facts().get('emulator'), 'Rosetta' if rosetta else None)


if __name__ == '__main__':
    unittest.main()
