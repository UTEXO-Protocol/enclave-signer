"""Exercise the release SSM payload with fake AWS; never contact a host."""
import base64
import gzip
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import textwrap

ROOT = Path(__file__).resolve().parents[2]
# The SSM size limit of a command document, its parameters included.
SSM_DOCUMENT_LIMIT = 64 * 1024


class MintReleaseWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='mint-workflow-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.workflow = (ROOT / '.github/workflows/release-eif.yml').read_text()
        self.step = self.workflow.split('      - name: Deploy to hosts via SSM\n', 1)[1].split('      - name: Summary', 1)[0]
        run = textwrap.dedent(self.step.split('        run: |\n', 1)[1])
        self.script = self.base / 'step.sh'
        self.script.write_text(run.replace('/tmp/deploy-run.sh', str(self.base / 'payload.sh')))
        aws = self.base / 'aws'
        aws.write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
root = pathlib.Path(os.environ['TEST_ROOT'])
with (root / 'calls').open('a') as f: f.write(json.dumps(args) + '\\n')
if args[1] == 'send-command':
    (root / 'parameters').write_text(args[args.index('--parameters') + 1])
    print('test-command-id')
elif args[args.index('--query') + 1] == 'Status': print('Success')
''')
        aws.chmod(0o755)
        self.env = dict(PATH=f'{self.base}:{os.environ["PATH"]}', TEST_ROOT=str(self.base),
                        GIT_SHA='a' * 40, SIGNER_ROLE='mint', ENCLAVE_CID='24',
                        BUCKET='test-artifacts', REGION='eu-north-1', CLUSTER_DIR='/opt/test-release',
                        DEPLOY_CONFIG_FILE='/etc/utexo/release-config/mint-24.json',
                        MINT_MODE='recovery', DEPLOY_ENVIRONMENT='release-test',
                        TEST_REGION='eu-north-1', TEST_BUCKET='isolated-artifacts',
                        TEST_CLUSTER_DIR='/opt/isolated-release',
                        INSTANCES_INPUT='i-test-only', INSTANCES_SECRET='i-stage-do-not-use')

    def run_step(self, **extra):
        return subprocess.run(['bash', str(self.script)], cwd=ROOT, env=dict(self.env, **extra),
                              capture_output=True, text=True, timeout=20)

    def test_payload_forwards_mint_config_mode_cid_without_stage_fallback(self):
        result = self.run_step()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        parameters = (self.base / 'parameters').read_text()
        encoded = parameters.split('echo ', 1)[1].split(' |', 1)[0]
        payload = gzip.decompress(base64.b64decode(encoded)).decode()
        # A margin below the limit leaves room for the script to grow.
        self.assertLess(len(parameters.encode()), SSM_DOCUMENT_LIMIT * 3 // 4)
        for line in ('export ENCLAVE_CID=24', 'export MINT_MODE=recovery',
                     'export DEPLOY_CONFIG_FILE=/etc/utexo/release-config/mint-24.json',
                     'export AWS_REGION=eu-north-1', 'export BUCKET=isolated-artifacts',
                     'export CLUSTER_DIR=/opt/isolated-release'):
            self.assertIn(line + '\n', payload)
        calls = (self.base / 'calls').read_text()
        self.assertIn('i-test-only', calls)
        self.assertNotIn('i-stage-do-not-use', calls)
        self.assertIn('DEPLOY_CONFIG_FILE: ${{ inputs.deployment_config }}', self.step)
        self.assertIn('environment: ${{ inputs.deployment_environment }}', self.workflow)

    def test_each_dispatch_runs_its_own_copy_and_stops_at_a_failed_step(self):
        result = self.run_step()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        commands = '\n'.join(json.loads((self.base / 'parameters').read_text())['commands'])
        # Run the commands as AWS-RunShellScript does, twice, with a bash that keeps its script.
        stubs = self.base / 'ssm-bin'
        stubs.mkdir()
        (stubs / 'bash').write_text(f'#!/bin/sh\necho "$1" >> {self.base}/ran\ncat "$1" > "$1.kept"\n')
        (stubs / 'bash').chmod(0o755)
        env = dict(os.environ, PATH=f'{stubs}:{os.environ["PATH"]}')
        for _ in range(2):
            subprocess.run(['sh', '-c', commands], check=True, timeout=20, env=env)
        scripts = (self.base / 'ran').read_text().split()
        self.assertEqual(len(set(scripts)), 2)
        for script in scripts:
            kept = Path(script + '.kept')
            self.addCleanup(kept.unlink)
            self.assertFalse(Path(script).exists())
            self.assertEqual(kept.read_text(), (self.base / 'payload.sh').read_text())
        (stubs / 'gunzip').write_text('#!/bin/sh\nexit 1\n')
        (stubs / 'gunzip').chmod(0o755)
        failed = subprocess.run(['sh', '-c', commands], timeout=20, env=env)
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual((self.base / 'ran').read_text().split(), scripts)

    def test_missing_config_or_test_target_fails_before_ssm(self):
        for extra in ({'DEPLOY_CONFIG_FILE': ''}, {'SIGNER_ROLE': 'burn', 'DEPLOY_CONFIG_FILE': ''},
                      {'INSTANCES_INPUT': ''}, {'TEST_BUCKET': ''}, {'TEST_REGION': ''}):
            with self.subTest(extra=extra):
                result = self.run_step(**extra)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.base / 'calls').exists())

    def test_summary_uses_selected_bucket_even_when_test_bucket_is_missing(self):
        step = self.workflow.split('      - name: Summary\n', 1)[1]
        self.assertIn('DEPLOY_ENVIRONMENT: ${{ inputs.deployment_environment }}', step)
        self.assertIn('TEST_BUCKET: ${{ vars.RELEASE_TEST_EIF_S3_BUCKET }}', step)
        script = textwrap.dedent(step.split('        run: |\n', 1)[1])
        summary = self.base / 'summary.md'
        for environment, test_bucket, expected in (
                ('release-test', 'isolated-artifacts', 'isolated-artifacts'),
                ('stage', 'isolated-artifacts', 'stage-artifacts'),
                ('release-test', '', 'not configured')):
            with self.subTest(environment=environment, test_bucket=test_bucket):
                summary.write_text('')
                env = dict(self.env, DEPLOY_ENVIRONMENT=environment,
                           BUCKET='stage-artifacts', TEST_BUCKET=test_bucket,
                           GITHUB_STEP_SUMMARY=str(summary))
                result = subprocess.run(['bash', '-euc', script], env=env,
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                rendered = summary.read_text()
                self.assertIn(f'- bucket: `{expected}`', rendered)
                self.assertIn(f'- environment: `{environment}`', rendered)
                if environment == 'release-test':
                    self.assertNotIn('stage-artifacts', rendered)


if __name__ == '__main__':
    unittest.main()
