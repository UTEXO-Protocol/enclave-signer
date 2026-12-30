"""verify-attestations.py with stub cast and attest-verify; no network needed."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
A, B, OTHER = ('0x' + byte * 20 for byte in ('ab', 'cd', 'ef'))
PROXY = '0x' + '12' * 20
IMAGE_ENV = {
    'PATH': '/bin', 'EVM_CHAIN_ID': '42161', 'BITCOIN_NETWORK': 'bitcoin',
    'EVM_PROXY_CONTRACT_ADDRESS': PROXY, 'RGB_ASSET_ID': 'rgb:asset',
    'FUNDS_IN_CONTRACT': '0x' + '34' * 20, 'TOKEN_CONTRACT': '0x' + '56' * 20,
    'EVM_FINALITY_TAG': 'finalized', 'SPV_MIN_CONFIRMATIONS': '3',
    'GAS_TX_ALLOWED_TO': PROXY, 'GAS_TX_ALLOWED_SELECTORS': '0xd8220faf,0x8f6b3031',
}


class VerifyAttestationsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='verify-attestations-test-')
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.dir = self.base / 'bundles'
        self.dir.mkdir()
        self.bin = self.base / 'bin'
        self.bin.mkdir()
        self.argv = self.base / 'argv'
        self.stub('cast', '[ "$ETH_RPC_URL" = http://rpc.test/key ] || exit 1\n'
                          '[ -z "${CAST_FAIL:-}" ] || { echo "$ETH_RPC_URL" >&2; exit 1; }\n'
                          'if [ "$1" = chain-id ]; then echo "${CHAIN:-42161}"; else echo "[$SIGNERS]"; fi')
        # A stub bundle holds the address that its attestation proves.
        self.stub('attest-verify', f'printf "%s\\n" "$@" >> {self.argv}\n'
                                   'a=$(cat "$2"); [ "$a" != bad ] || { echo "bad PCR" >&2; exit 1; }\n'
                                   'echo OK; echo "  public_keys.evm_address: $a"')
        self.pcrs = self.base / 'PCR.json'
        self.pcrs.write_text(json.dumps({f'PCR{i}': str(i) * 96 for i in range(3)}))
        self.image_env = self.base / 'IMAGE-ENV.json'
        self.write_env(IMAGE_ENV)
        self.signers = [self.signer('01', A, ['01-a.json', '01-b.json']), self.signer('02', B, ['02.json'])]
        self.write_signers()
        for name, value in (('01-a.json', A), ('01-b.json', A), ('02.json', B)):
            (self.dir / name).write_text(value)
        self.env = dict(os.environ, PATH=f'{self.bin}:{os.environ["PATH"]}',
                        ARB_RPC_URL='http://rpc.test/key', SIGNERS=f'{B}, {A.upper().replace("0X", "0x")}')
        self.env.pop('ATTEST_VERIFY', None)

    def stub(self, name, body):
        path = self.bin / name
        path.write_text(f'#!/bin/sh\n{body}\n')
        path.chmod(0o700)

    def signer(self, name, evm_address, bundles):
        return {'name': name, 'evm_address': evm_address, 'evm_rpc_host': f'rpc-{name}.test',
                'evm_rpc_ca_sha256': name * 32, 'bundles': bundles}

    def write_env(self, env):
        self.image_env.write_text(json.dumps([f'{k}={v}' for k, v in env.items()]))

    def write_signers(self):
        (self.dir / 'signers.json').write_text(json.dumps(self.signers))

    def run_script(self, *args, **env):
        return subprocess.run([sys.executable, str(ROOT / 'build/verify-attestations.py'), str(self.dir),
                               '--pcr-file', str(self.pcrs), '--image-env', str(self.image_env), *args],
                              env=dict(self.env, **env), capture_output=True, text=True)

    def check(self, result, code, text=''):
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertIn(text, result.stdout + result.stderr)

    def test_equal_sets_pass_with_the_release_and_signer_values(self):
        self.check(self.run_script(), 0, 'OK: the 2 attested signers equal getEnclaveSigners(827166)')
        argv = self.argv.read_text().split('\n')
        for flag in ('--expect-signer-role=burn', f'--expect-bridge-contract={PROXY}',
                     '--expect-gas-selectors=0xd8220faf,0x8f6b3031',
                     '--expect-evm-rpc-host=rpc-01.test', '--expect-evm-rpc-host=rpc-02.test'):
            self.assertIn(flag, argv)
        self.assertEqual(argv.count('--from-file'), 3)

    def test_a_listed_address_without_a_bundle_fails(self):
        self.check(self.run_script(SIGNERS=f'{A}, {B}, {OTHER}'), 1,
                   f'{OTHER} is in getEnclaveSigners(827166)')

    def test_an_attested_address_that_is_not_registered_fails(self):
        self.check(self.run_script(SIGNERS=A), 1, f'{B} is attested but is not in')

    def test_a_rejected_copy_fails_its_signer(self):
        (self.dir / '01-b.json').write_text('bad')
        result = self.run_script()
        self.check(result, 1, 'FAIL: 01-b.json: attest-verify rejected the bundle: bad PCR')
        self.assertIn(f'{A} is in getEnclaveSigners(827166)', result.stderr)

    def test_a_bundle_of_another_address_fails(self):
        (self.dir / '02.json').write_text(OTHER)
        self.check(self.run_script(), 1, f'02.json: attests {OTHER}')

    def test_a_proposed_list_replaces_the_contract(self):
        self.check(self.run_script('--proposed-signers', f'{A},{B}', CAST_FAIL='1'), 0, 'the proposed list')
        self.check(self.run_script('--proposed-signers', f'{A},{OTHER}', CAST_FAIL='1'), 1,
                   f'{OTHER} is in the proposed list')
        for bad in ('', f'{A},{A}', f'{A},0x12'):
            self.check(self.run_script('--proposed-signers', bad), 2)

    def test_an_rpc_failure_does_not_print_the_url(self):
        result = self.run_script(CAST_FAIL='1')
        self.check(result, 1, 'cast chain-id failed')
        self.assertNotIn('rpc.test/key', result.stdout + result.stderr)
        self.check(self.run_script(CHAIN='1'), 1, 'RPC chain id 1 is not 42161')

    def test_the_directory_and_the_signer_list_must_agree(self):
        extra = self.dir / '03.json'
        extra.write_text(OTHER)
        self.check(self.run_script(), 2, '03.json')
        extra.unlink()
        self.signers[1]['evm_address'] = A
        self.write_signers()
        self.check(self.run_script(), 2, 'evm_address has a duplicate')
        self.signers[1] = self.signer('02', B, ['../02.json'])
        self.write_signers()
        self.check(self.run_script(), 2, 'is not a bundle file name')
        self.assertFalse(self.argv.exists())

    def test_a_missing_image_setting_is_refused(self):
        for name in set(IMAGE_ENV) - {'PATH'}:
            self.write_env({k: v for k, v in IMAGE_ENV.items() if k != name})
            self.check(self.run_script(), 2, f'has no {name}')


if __name__ == '__main__':
    unittest.main()
