"""Build argument regression tests; stop before any Docker/Nitro build."""
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
RGB_RECIPES = (
    'Dockerfile.enclave.mint',
    'Dockerfile.enclave.burn',
)

KMS_PINS = dict(
    KMS_KEY_ARN='arn:aws:kms:eu-west-1:123456789012:key/12345678-1234-1234-1234-123456789012',
    KMS_REGION='eu-west-1',
    KMS_SEED_ID='mint-signer-1',
)
ACCOUNTS = '123456789012'
# The feature list of each production role recipe.
ROLE_FEATURES = {
    'mint': 'vsock,kms-recipient,mint-signer',
    'burn': 'vsock,nsm-attestation,burn-signer',
}
MEASURED_PINS = dict(
    BITCOIN_NETWORK='signet', BTC_RELAY_MODE='none', EVM_CHAIN_ID='42161',
    EVM_PROXY_CONTRACT_ADDRESS='0x' + '11' * 20,
    FUNDS_IN_CONTRACT='0x' + '22' * 20, TOKEN_CONTRACT='0x' + '33' * 20,
)
MEMBER_INPUT_NAMES = (
    'ENDPOINTS_SHA256', 'EVM_RPC_HOST', 'EVM_RPC_TLS_PORT',
    'EVM_RPC_TLS_CA_DER_FILE', 'EVM_RPC_TLS_CA_DER_HEX', 'EVM_RPC_URL',
    'EVM_RPC_PATH', 'EVM_RPC_PATH_FILE', 'EVM_RPC_API_KEY',
    'KMS_KEY_ARN', 'KMS_REGION', 'KMS_SEED_ID', 'KMS_EXPECTED_EVM_ADDRESS',
)
# build-enclave.sh uses the commit time of a Git checkout, and a fixed value
# without one.
_commit_time = subprocess.run(['git', '-C', str(ROOT), 'log', '-1', '--format=%ct'],
                              capture_output=True, text=True)
COMMIT_TIME = _commit_time.stdout.strip() if _commit_time.returncode == 0 else ''
BUILD_TIME = COMMIT_TIME or '1700000000'


class BuildArgumentsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='enclave-build-args-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.bin = self.base / 'bin'
        self.bin.mkdir()
        self.argv = self.base / 'docker-argv.json'
        self.docker_env = self.base / 'docker-env.json'
        docker = self.bin / 'docker'
        docker.write_text(
            '#!/usr/bin/env python3\n'
            'import json, os, pathlib, sys\n'
            'pathlib.Path(os.environ["TEST_DOCKER_ARGV"]).write_text(json.dumps(sys.argv[1:]))\n'
            'pins = {k: v for k, v in os.environ.items() '
            'if k.startswith("KMS_") or k == "RGB_ASSET_ID"}\n'
            'pathlib.Path(os.environ["TEST_DOCKER_ENV"]).write_text(json.dumps(pins))\n'
            'sys.exit(42)\n'
        )
        docker.chmod(0o700)
        for command in ('nitro-cli', 'jq'):
            stub = self.bin / command
            stub.write_text('#!/bin/sh\nexit 99\n')
            stub.chmod(0o700)
        self.env = dict(os.environ)
        for key in ('RGB_ASSET_ID', 'SOURCE_DATE_EPOCH',
                    'BUILD_PROFILE', 'STAGE_RGB_ASSET_ID', 'STAGE_TOKEN_CONTRACT',
                    'STAGE_GAS_TX_ALLOWED_SELECTORS', 'STAGE_MAINNET_RGB_ASSET_ID',
                    'STAGE_MAINNET_TOKEN_CONTRACT', 'STAGE_MAINNET_GAS_TX_ALLOWED_SELECTORS', 'RUST_LOG',
                    'GAS_TX_ALLOWED_TO', 'GAS_TX_ALLOWED_SELECTORS',
                    'KMS_ALLOWED_ACCOUNT_IDS', 'ENCLAVE_FEATURES', *MEASURED_PINS, *MEMBER_INPUT_NAMES):
            self.env.pop(key, None)
        self.env.update(
            PATH=f'{self.bin}:{os.environ["PATH"]}',
            KMS_ALLOWED_ACCOUNT_IDS=ACCOUNTS,
            OUT_DIR=str(self.base / 'out'),
            TEST_DOCKER_ARGV=str(self.argv),
            TEST_DOCKER_ENV=str(self.docker_env),
        )

    def invoke(self, recipe, **extra):
        self.argv.unlink(missing_ok=True)
        return subprocess.run(
            ['bash', str(ROOT / 'build/build-enclave.sh')],
            env=dict(self.env, DOCKERFILE=recipe, **extra),
            capture_output=True, text=True,
        )

    def production_inputs(self):
        return dict(BUILD_PROFILE='prod-mainnet', PROD_MAINNET_RGB_ASSET_ID='rgb:prod-fixture',
                    PROD_MAINNET_MULTISIG_CONTRACT='0x' + '44' * 20,
                    PROD_MAINNET_BRIDGE_CONTRACT='0x' + '55' * 20,
                    PROD_MAINNET_TOKEN_CONTRACT='0x' + '66' * 20,
                    PROD_KMS_ALLOWED_ACCOUNT_IDS='222222222222',
                    PROD_MAINNET_GAS_TX_ALLOWED_SELECTORS='0x12345678')

    def test_production_measures_explicit_inputs_for_both_roles(self):
        for role in ('mint', 'burn'):
            result = self.invoke('Dockerfile.enclave.' + role, **self.production_inputs())
            self.assertEqual(result.returncode, 42, result.stderr)
            args = self.captured_build_args()
            for value in ('BITCOIN_NETWORK=bitcoin', 'BTC_RELAY_MODE=required',
                          'EVM_CHAIN_ID=42161', 'RGB_ASSET_ID=rgb:prod-fixture',
                          'EVM_PROXY_CONTRACT_ADDRESS=0x' + '44' * 20,
                          'FUNDS_IN_CONTRACT=0x' + '55' * 20,
                          'RUST_LOG=info,alloy_transport_http=off'):
                self.assertIn(value, args)
            if role == 'mint':
                self.assertIn('KMS_ALLOWED_ACCOUNT_IDS=222222222222', args)
                self.assertNotIn('KMS_ALLOWED_ACCOUNT_IDS=' + ACCOUNTS, args)
            else:
                self.assertIn('GAS_TX_ALLOWED_TO=0x' + '44' * 20, args)

    def test_production_refuses_missing_pins_despite_stage_defaults(self):
        for key in self.production_inputs():
            if key == 'BUILD_PROFILE': continue
            role = 'mint' if key == 'PROD_KMS_ALLOWED_ACCOUNT_IDS' else 'burn'
            inputs = dict(self.production_inputs(), **{key: ''},
                          STAGE_MAINNET_RGB_ASSET_ID='rgb:stage-fixture', RGB_ASSET_ID='rgb:fallback')
            result = self.invoke('Dockerfile.enclave.' + role, **inputs)
            self.assertNotEqual(result.returncode, 42, result.stderr)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(self.argv.exists())

    def base_args(self, recipe):
        """Build args every RGB recipe gets. The mint recipe also pins the KMS accounts."""
        args = [f'SOURCE_DATE_EPOCH={BUILD_TIME}', 'RGB_ASSET_ID=rgb:test-bfa-asset']
        if recipe.endswith('.mint'):
            args.append(f'KMS_ALLOWED_ACCOUNT_IDS={ACCOUNTS}')
        return args

    def captured_build_args(self):
        argv = json.loads(self.argv.read_text())
        self.assertEqual(argv[:2], ['buildx', 'build'])
        return [argv[i + 1] for i, value in enumerate(argv) if value == '--build-arg']

    @unittest.skipUnless(COMMIT_TIME, 'needs a Git checkout')
    def test_inherited_timestamp_other_than_the_commit_time_stops_before_docker(self):
        # A Nix shell exports SOURCE_DATE_EPOCH=315532800 (1980-01-01).
        for recipe in RGB_RECIPES:
            with self.subTest(recipe=recipe):
                result = self.invoke(recipe, RGB_ASSET_ID='rgb:test-bfa-asset',
                                     SOURCE_DATE_EPOCH='315532800')
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(f'SOURCE_DATE_EPOCH=315532800 differs from the commit time {COMMIT_TIME}',
                              result.stderr)
                self.assertFalse(self.argv.exists())

    @unittest.skipUnless(COMMIT_TIME, 'needs a Git checkout')
    def test_inherited_commit_time_is_accepted(self):
        for recipe in RGB_RECIPES:
            with self.subTest(recipe=recipe):
                result = self.invoke(recipe, RGB_ASSET_ID='rgb:test-bfa-asset',
                                     SOURCE_DATE_EPOCH=COMMIT_TIME)
                self.assertEqual(result.returncode, 42, result.stderr)
                self.assertEqual(self.captured_build_args(), self.base_args(recipe))

    def test_rgb_recipes_reject_missing_asset_before_docker(self):
        for recipe in RGB_RECIPES:
            with self.subTest(recipe=recipe):
                result = self.invoke(recipe)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn('requires RGB_ASSET_ID', result.stderr)
                self.assertFalse(self.argv.exists())

    def test_mint_recipe_rejects_a_missing_or_malformed_account_list_before_docker(self):
        for value, message in (
            ('', 'requires KMS_ALLOWED_ACCOUNT_IDS'),
            (' ', 'comma-separated 12-digit'),
            (',', 'comma-separated 12-digit'),
            ('12345', 'comma-separated 12-digit'),
            ('12345678901a', 'comma-separated 12-digit'),
            (f'{ACCOUNTS},', 'comma-separated 12-digit'),
            (f'{ACCOUNTS}, {ACCOUNTS}', 'comma-separated 12-digit'),
        ):
            with self.subTest(value=value):
                result = self.invoke('Dockerfile.enclave.mint', RGB_ASSET_ID='rgb:test-bfa-asset',
                                     KMS_ALLOWED_ACCOUNT_IDS=value)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertFalse(self.argv.exists())

    def test_mint_recipe_forwards_a_list_of_accounts(self):
        accounts = f'{ACCOUNTS},111111111111'
        result = self.invoke('Dockerfile.enclave.mint', RGB_ASSET_ID='rgb:test-bfa-asset',
                             KMS_ALLOWED_ACCOUNT_IDS=accounts)
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertIn(f'KMS_ALLOWED_ACCOUNT_IDS={accounts}', self.captured_build_args())

    def test_rgb_asset_forwarded_once_without_implicit_debug(self):
        # Endpoint and KMS values in the caller's env never reach the build.
        for recipe in RGB_RECIPES:
            with self.subTest(recipe=recipe):
                result = self.invoke(recipe, RGB_ASSET_ID='rgb:test-bfa-asset',
                                     EVM_RPC_HOST='rpc.test', EVM_RPC_TLS_CA_DER_HEX='ab',
                                     **KMS_PINS)
                self.assertEqual(result.returncode, 42, result.stderr)
                self.assertEqual(self.captured_build_args(), self.base_args(recipe))
                self.assertNotIn('build override:', result.stdout)

    def test_role_overrides_are_forwarded_and_logged_only_when_declared(self):
        for role in ('mint', 'burn'):
            with self.subTest(role=role):
                overrides = dict(MEASURED_PINS, ENCLAVE_FEATURES=ROLE_FEATURES[role])
                result = self.invoke(f'Dockerfile.enclave.{role}',
                                     RGB_ASSET_ID='rgb:test-bfa-asset', **overrides)
                self.assertEqual(result.returncode, 42, result.stderr)
                applied = dict(overrides)
                self.assertCountEqual(self.captured_build_args(), [
                    *self.base_args(f'Dockerfile.enclave.{role}'),
                    *(f'{key}={value}' for key, value in applied.items()),
                ])
                self.assertCountEqual(
                    [line.strip() for line in result.stdout.splitlines()
                     if 'build override:' in line],
                    [f'build override: {key}={value}' for key, value in applied.items()],
                )

    def test_member_settings_do_not_change_role_build_arguments(self):
        # Capture the real wrapper's full Docker command for both network profiles.
        # No Docker/Nitro build runs here; ImageInputsTests separately checks that
        # the recipes cannot bake these member settings into ARG or ENV.
        for role in ('mint', 'burn'):
            for signet in (False, True):
                with self.subTest(role=role, signet=signet):
                    recipe = f'Dockerfile.enclave.{role}'
                    pins = dict(
                        RGB_ASSET_ID='rgb:test-bfa-asset',
                        ENCLAVE_FEATURES=ROLE_FEATURES[role],
                        BITCOIN_NETWORK='signet' if signet else 'bitcoin',
                        BTC_RELAY_MODE='none' if signet else 'required',
                    )
                    baseline = self.invoke(recipe, **pins)
                    self.assertEqual(baseline.returncode, 42, baseline.stderr)
                    baseline_argv = json.loads(self.argv.read_text())
                    for member in ('a', 'b'):
                        # Some of these inputs are not read anywhere. Neither
                        # credentials nor an endpoint digest may enter a measured build.
                        settings = dict(
                            ENDPOINTS_SHA256=('12' if member == 'a' else '34') * 32,
                            EVM_RPC_HOST=f'rpc-{member}.test',
                            EVM_RPC_TLS_PORT='443' if member == 'a' else '8443',
                            EVM_RPC_TLS_CA_DER_FILE=f'/member-{member}/ca.der',
                            EVM_RPC_TLS_CA_DER_HEX='aa' if member == 'a' else 'bb',
                            EVM_RPC_URL=f'https://rpc-{member}.test/v2/secret-{member}',
                            EVM_RPC_PATH=f'/v2/secret-{member}',
                            EVM_RPC_PATH_FILE=f'/member-{member}/rpc-path',
                            EVM_RPC_API_KEY=f'secret-{member}',
                            **dict(KMS_PINS, KMS_SEED_ID=f'member-{member}',
                                   KMS_EXPECTED_EVM_ADDRESS='0x' + ('11' if member == 'a' else '22') * 20),
                        )
                        self.assertCountEqual(settings, MEMBER_INPUT_NAMES)
                        result = self.invoke(recipe, **pins, **settings)
                        self.assertEqual(result.returncode, 42, result.stderr)
                        self.assertEqual(json.loads(self.argv.read_text()), baseline_argv)
                        self.assertEqual(result.stdout, baseline.stdout)
                        self.assertEqual(result.stderr, baseline.stderr)
                        build_arg_names = {arg.split('=', 1)[0]
                                           for arg in self.captured_build_args()}
                        self.assertTrue(build_arg_names.isdisjoint(MEMBER_INPUT_NAMES))

    def test_empty_role_overrides_keep_recipe_defaults(self):
        for role in ('mint', 'burn'):
            with self.subTest(role=role):
                empty = {key: '' for key in ('ENCLAVE_FEATURES', *MEASURED_PINS)}
                result = self.invoke(f'Dockerfile.enclave.{role}',
                                     RGB_ASSET_ID='rgb:test-bfa-asset', **empty)
                self.assertEqual(result.returncode, 42, result.stderr)
                self.assertEqual(self.captured_build_args(),
                                 self.base_args(f'Dockerfile.enclave.{role}'))
                self.assertNotIn('build override:', result.stdout)

    def invoke_make(self, target, **extra):
        self.argv.unlink(missing_ok=True)
        return subprocess.run(
            ['make', '--no-print-directory', target], cwd=ROOT,
            env=dict(self.env, **extra), capture_output=True, text=True,
        )

    def test_make_mint_passes_the_asset_and_the_account_list_as_environment_arguments(self):
        pins = dict(KMS_PINS, KMS_EXPECTED_EVM_ADDRESS='0x' + '34' * 20,
                    RGB_ASSET_ID='rgb:test-bfa-asset')
        result = self.invoke_make('build_enclave_mint', **pins)
        self.assertEqual(result.returncode, 2, result.stderr)  # Docker stub exits 42.
        argv = json.loads(self.argv.read_text())
        self.assertEqual(argv[0], 'build')
        self.assertIn('./build/Dockerfile.enclave.mint', argv)
        self.assertEqual([argv[i + 1] for i, arg in enumerate(argv) if arg == '--build-arg'],
                         ['RGB_ASSET_ID', 'KMS_ALLOWED_ACCOUNT_IDS'])
        docker_env = json.loads(self.docker_env.read_text())
        self.assertEqual(docker_env['RGB_ASSET_ID'], 'rgb:test-bfa-asset')
        self.assertEqual(docker_env['KMS_ALLOWED_ACCOUNT_IDS'], ACCOUNTS)
        self.assertNotIn('--secret', argv)

    def test_make_mint_rejects_missing_asset_before_docker(self):
        result = self.invoke_make('build_enclave_mint')
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('RGB_ASSET_ID required', result.stderr)
        self.assertFalse(self.argv.exists())

    def test_make_mint_rejects_a_missing_account_list_before_docker(self):
        result = self.invoke_make('build_enclave_mint', RGB_ASSET_ID='rgb:test-bfa-asset',
                                  KMS_ALLOWED_ACCOUNT_IDS='')
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('KMS_ALLOWED_ACCOUNT_IDS required', result.stderr)
        self.assertFalse(self.argv.exists())

    def test_the_measured_image_env_is_published(self):
        stubs = {
            'docker': ('#!/bin/sh\n[ "$1 $2" = "image inspect" ] && '
                       'echo \'["EVM_CHAIN_ID=42161"]\'\nexit 0\n'),
            'nitro-cli': ('#!/bin/sh\n[ "$1" = build-enclave ] && touch "$5"\n'
                          '[ "$1" = describe-eif ] && echo \'{"Measurements": {}}\'\nexit 0\n'),
            'jq': '#!/bin/sh\ncat\n',
        }
        for name, body in stubs.items():
            (self.bin / name).write_text(body)
        result = self.invoke('Dockerfile.enclave.mint', RGB_ASSET_ID='rgb:test-bfa-asset')
        self.assertEqual(result.returncode, 0, result.stderr)
        env = json.loads((self.base / 'out/IMAGE-ENV.json').read_text())
        self.assertEqual(env, ['EVM_CHAIN_ID=42161'])

    def test_no_recipe_takes_a_secret(self):
        for recipe in (*RGB_RECIPES, 'Dockerfile.enclave-dev.bfa'):
            with self.subTest(recipe=recipe):
                result = self.invoke(recipe, RGB_ASSET_ID='rgb:test-bfa-asset')
                self.assertEqual(result.returncode, 42, result.stderr)
                self.assertNotIn('--secret', json.loads(self.argv.read_text()))

    def stage_inputs(self):
        return dict(BUILD_PROFILE='stage-signet', STAGE_RGB_ASSET_ID='rgb:stage-signet-asset',
                    STAGE_TOKEN_CONTRACT='0x' + '33' * 20,
                    STAGE_GAS_TX_ALLOWED_SELECTORS='0x12345678,0xabcdef01')

    def test_stage_profile_requires_dedicated_pins_before_docker(self):
        for key in ('STAGE_RGB_ASSET_ID', 'STAGE_TOKEN_CONTRACT',
                    'STAGE_GAS_TX_ALLOWED_SELECTORS'):
            with self.subTest(key=key):
                inputs = self.stage_inputs()
                inputs[key] = ''
                result = self.invoke('Dockerfile.enclave.burn',
                                     RGB_ASSET_ID='rgb:other-asset', **inputs)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(key, result.stderr)
                self.assertFalse(self.argv.exists())

    def test_stage_profile_rejects_bad_pins(self):
        for key, value in (('STAGE_TOKEN_CONTRACT', '0x' + '00' * 20),
                           ('STAGE_TOKEN_CONTRACT', 'not-an-address'),
                           ('STAGE_GAS_TX_ALLOWED_SELECTORS', '0x1234')):
            with self.subTest(key=key, value=value):
                inputs = self.stage_inputs()
                inputs[key] = value
                result = self.invoke('Dockerfile.enclave.burn', **inputs)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.argv.exists())

    def test_stage_profile_pins_both_roles_and_uses_multisig_for_gas(self):
        for role in ('mint', 'burn'):
            with self.subTest(role=role):
                inputs = self.stage_inputs()
                if role == 'mint':
                    inputs.pop('STAGE_GAS_TX_ALLOWED_SELECTORS')
                result = self.invoke(f'Dockerfile.enclave.{role}',
                                     BITCOIN_NETWORK='bitcoin', ENCLAVE_FEATURES='vsock',
                                     RGB_ASSET_ID='rgb:other-asset', RUST_LOG='trace', **inputs)
                self.assertEqual(result.returncode, 42, result.stderr)
                args = dict(arg.split('=', 1) for arg in self.captured_build_args())
                self.assertEqual(args['ENCLAVE_FEATURES'], ROLE_FEATURES[role])
                self.assertEqual(args['RGB_ASSET_ID'], inputs['STAGE_RGB_ASSET_ID'])
                self.assertEqual(args['TOKEN_CONTRACT'], inputs['STAGE_TOKEN_CONTRACT'])
                self.assertNotIn('ENDPOINTS_SHA256', args)
                self.assertEqual(args['BITCOIN_NETWORK'], 'signet')
                self.assertEqual(args['BTC_RELAY_MODE'], 'none')
                self.assertEqual(args['RUST_LOG'], 'debug,alloy_transport_http=off')
                self.assertEqual(args['FUNDS_IN_CONTRACT'],
                                 '0xe67c9eb5006512525f597c3fa6119891bd4efaa6')
                if role == 'burn':
                    self.assertEqual(args['GAS_TX_ALLOWED_TO'],
                                     '0x4ab64dd591778ab9b65fd81062703595dfe64552')
                    self.assertEqual(args['GAS_TX_ALLOWED_TO'], args['EVM_PROXY_CONTRACT_ADDRESS'])
                    self.assertEqual(args['GAS_TX_ALLOWED_SELECTORS'], inputs['STAGE_GAS_TX_ALLOWED_SELECTORS'])
                else:
                    self.assertNotIn('GAS_TX_ALLOWED_TO', args)


    def mainnet_inputs(self):
        return dict(BUILD_PROFILE='stage-mainnet', STAGE_MAINNET_RGB_ASSET_ID='rgb:mainnet-asset',
                    STAGE_MAINNET_TOKEN_CONTRACT='0x' + '44' * 20,
                    STAGE_MAINNET_GAS_TX_ALLOWED_SELECTORS='0xd8220faf,0x8f6b3031')

    def test_mainnet_requires_its_own_valid_inputs_before_docker(self):
        cases = [(key, '') for key in self.mainnet_inputs() if key != 'BUILD_PROFILE'] + [
            ('STAGE_MAINNET_RGB_ASSET_ID', 'rgb:asset\n'),
            ('STAGE_MAINNET_TOKEN_CONTRACT', '0x' + '00' * 20),
            ('STAGE_MAINNET_TOKEN_CONTRACT', '0x' + '44' * 20 + '\n'),
            ('STAGE_MAINNET_GAS_TX_ALLOWED_SELECTORS', '0x1234'),
        ]
        for key, value in cases:
            with self.subTest(key=key, value=value):
                inputs = dict(self.stage_inputs(), **self.mainnet_inputs())
                inputs[key] = value
                result = self.invoke('Dockerfile.enclave.burn', RGB_ASSET_ID='rgb:wrong', **inputs)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(key, result.stderr)
                self.assertFalse(self.argv.exists())

    def test_mainnet_enforces_production_features_and_contracts_despite_caller_env(self):
        for role in ('mint', 'burn'):
            with self.subTest(role=role):
                inputs = dict(self.stage_inputs(), **self.mainnet_inputs())
                if role == 'mint':
                    inputs.pop('STAGE_MAINNET_GAS_TX_ALLOWED_SELECTORS')
                result = self.invoke(f'Dockerfile.enclave.{role}', **inputs,
                                     ENCLAVE_FEATURES='vsock,allow-seed-import,mock-attestation',
                                     **dict(MEASURED_PINS, EVM_CHAIN_ID='1'),
                                     RGB_ASSET_ID='rgb:wrong', RUST_LOG='trace',
                                     GAS_TX_ALLOWED_TO='0x' + '55' * 20,
                                     GAS_TX_ALLOWED_SELECTORS='0x00000000',
                                     SPV_MIN_CONFIRMATIONS='0', EVM_FINALITY_TAG='latest',
                                     EVM_RPC_PATH='/v2/private', **KMS_PINS)
                self.assertEqual(result.returncode, 42, result.stderr)
                args = dict(arg.split('=', 1) for arg in self.captured_build_args())
                self.assertEqual(args['ENCLAVE_FEATURES'], ROLE_FEATURES[role])
                self.assertEqual(args['BITCOIN_NETWORK'], 'bitcoin')
                self.assertEqual(args['BTC_RELAY_MODE'], 'required')
                self.assertEqual(args['EVM_CHAIN_ID'], '42161')
                self.assertEqual(args['RGB_ASSET_ID'], inputs['STAGE_MAINNET_RGB_ASSET_ID'])
                self.assertEqual(args['TOKEN_CONTRACT'], inputs['STAGE_MAINNET_TOKEN_CONTRACT'])
                self.assertEqual(args['EVM_PROXY_CONTRACT_ADDRESS'],
                                 '0x8ed92cd8c14b5ee2e006fcd7c24f000c87e72495')
                self.assertEqual(args['FUNDS_IN_CONTRACT'],
                                 '0xc16c969955343f0f7528bc0bccd09aaa7b5b4e34')
                self.assertEqual(args['RUST_LOG'], 'debug,alloy_transport_http=off')
                self.assertTrue(set(args).isdisjoint(MEMBER_INPUT_NAMES))
                self.assertNotIn('SPV_MIN_CONFIRMATIONS', args)
                self.assertNotIn('EVM_FINALITY_TAG', args)
                if role == 'burn':
                    self.assertEqual(args['GAS_TX_ALLOWED_TO'], args['EVM_PROXY_CONTRACT_ADDRESS'])
                    self.assertEqual(args['GAS_TX_ALLOWED_SELECTORS'], '0xd8220faf,0x8f6b3031')
                else:
                    self.assertFalse(any(key.startswith('GAS_TX_') for key in args))

    def test_mainnet_rejects_dev_recipe(self):
        result = self.invoke('Dockerfile.enclave-dev.bfa', **self.mainnet_inputs())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('supports only mint and burn', result.stderr)
        self.assertFalse(self.argv.exists())


class ImageInputsTests(unittest.TestCase):
    RECIPES = RGB_RECIPES

    def test_every_rgb_recipe_fixes_the_finality_tag_and_the_depth(self):
        # Every image uses `finalized` and 3. With no ARG, no build can change them.
        for recipe in RGB_RECIPES:
            text = (ROOT / 'build' / recipe).read_text()
            with self.subTest(recipe=recipe):
                self.assertRegex(text, r'(?m)^\s*EVM_FINALITY_TAG=finalized\b')
                self.assertRegex(text, r'(?m)^\s*SPV_MIN_CONFIRMATIONS=3\b')
                self.assertNotRegex(text, r'(?m)^ARG (EVM_FINALITY_TAG|SPV_MIN_CONFIRMATIONS)\b')

    def test_eif_recipes_pin_the_frontend_and_base_images_by_digest(self):
        for recipe in RGB_RECIPES:
            text = (ROOT / 'build' / recipe).read_text()
            with self.subTest(recipe=recipe):
                self.assertRegex(text.splitlines()[0], r'^# syntax=\S+@sha256:[0-9a-f]{64}$')
                for image in re.findall(r'(?m)^FROM\s+(\S+)', text):
                    self.assertRegex(image, r'@sha256:[0-9a-f]{64}$')

    def test_eif_recipes_set_the_mode_of_each_host_file(self):
        # Without --chmod a copied host file keeps the mode the host's umask gave it.
        for recipe in RGB_RECIPES:
            runtime = re.split(r'(?m)^FROM ', (ROOT / 'build' / recipe).read_text())[-1]
            for copy in re.findall(r'(?m)^COPY .*$', runtime):
                with self.subTest(recipe=recipe, copy=copy):
                    self.assertTrue('--from=' in copy or '--chmod=' in copy)

    def test_the_burn_recipe_sends_gas_to_the_multisig_proxy(self):
        # Every release calls the MultisigProxy, not the FundsIn contract.
        text = (ROOT / 'build' / 'Dockerfile.enclave.burn').read_text()
        self.assertRegex(text, r'(?m)^ARG GAS_TX_ALLOWED_TO=\$\{EVM_PROXY_CONTRACT_ADDRESS\}$')

    def test_eif_apt_uses_only_https_snapshots(self):
        for recipe in self.RECIPES:
            text = (ROOT / 'build' / recipe).read_text().replace('\\\n', ' ')
            stages = re.split(r'(?m)^FROM ', text)[1:]
            for stage in stages:
                with self.subTest(recipe=recipe, stage=stage.splitlines()[0]):
                    updates = [line for line in stage.splitlines()
                               if line.startswith('RUN ') and (
                                   'apt-get update' in line or
                                   'sh /usr/local/bin/apt-snapshot-install.sh' in line)]
                    self.assertTrue(updates, 'Stage must configure snapshot sources')
                    for update in updates:
                        tokens = shlex.split(update)
                        sources = [token.split() for token in tokens
                                   if token.startswith(('deb ', 'deb-src '))]
                        self.assertTrue(sources, 'APT must not use inherited live sources')
                        for source in sources:
                            self.assertRegex(
                                source[1],
                                r'^https://snapshot\.debian\.org/archive/'
                                r'debian(?:-security)?/[0-9]{8}T[0-9]{6}Z/?$',
                            )
                        self.assertIn('> /etc/apt/sources.list', update)
                        install = ('sh /usr/local/bin/apt-snapshot-install.sh'
                                   if 'apt-snapshot-install.sh' in update
                                   else 'apt-get update')
                        self.assertLess(update.index('> /etc/apt/sources.list'),
                                        update.index(install))
                        self.assertIn('rm -f /etc/apt/sources.list.d/*', update)
                        self.assertLess(update.index('rm -f /etc/apt/sources.list.d/*'),
                                        update.index(install))

    def test_no_build_input_names_an_endpoint(self):
        files = [ROOT / 'build' / r for r in self.RECIPES]
        files += [ROOT / 'build/build-enclave.sh', ROOT / '.github/workflows/build-eif.yml',
                  ROOT / 'Makefile']
        for path in files:
            text = path.read_text()
            for name in (*MEMBER_INPUT_NAMES, 'EVM_RPC_TLS_CA', 'EVM_RPC_CA'):
                with self.subTest(file=path.name, name=name):
                    self.assertNotIn(name, text)

    def test_no_member_setting_in_measured_image_environment(self):
        # Inspect real ENV declarations, including multiline ones, in all EIF
        # recipes. A wrapper-only test misses values baked directly in a recipe.
        for recipe in self.RECIPES:
            text = (ROOT / 'build' / recipe).read_text().replace('\\\n', ' ')
            for line in text.splitlines():
                if not line.startswith('ENV '):
                    continue
                for assignment in shlex.split(line[4:]):
                    name = assignment.split('=', 1)[0]
                    # A release pin, not a member setting: a host that chose
                    # this list could name a key in its own account.
                    if name == 'KMS_ALLOWED_ACCOUNT_IDS':
                        continue
                    with self.subTest(recipe=recipe, name=name):
                        self.assertNotEqual(name, 'ENDPOINTS_SHA256')
                        self.assertFalse(name.startswith(('EVM_RPC_', 'KMS_')))


if __name__ == '__main__':
    unittest.main()
