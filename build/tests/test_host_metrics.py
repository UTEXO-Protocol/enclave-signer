"""Run the installed reporter with local Nitro, socket, CLI and CloudWatch fixtures."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


INSTALLER = Path(__file__).resolve().parents[2] / 'deploy/host-prep-metrics.sh'


class HostMetricsTests(unittest.TestCase):
    def setUp(self):
        major = subprocess.check_output(['bash', '-c', 'echo "${BASH_VERSINFO[0]}"'], text=True)
        if int(major) < 4 or not shutil.which('jq'):
            self.skipTest('the reporter requires Bash 4 or later and jq')
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.reporter = self.root / 'reporter.sh'
        installed = INSTALLER.read_text().split("<<'REPORTER_EOF'\n", 1)[1].split('\nREPORTER_EOF\n', 1)[0]
        self.reporter.write_text(installed.replace('/etc/utexo/', str(self.root) + '/') + '\n')
        for name, body in {
            'curl': 'case "$*" in */api/token*) echo token ;; */meta-data/instance-id*) echo test-host ;; *) exit 1 ;; esac',
            'nitro-cli': '[ "$*" = describe-enclaves ] && cat "$FIXTURES/inventory"',
            'ss': '[ "$*" = -ltnH ] && cat "$FIXTURES/listeners"',
            'systemctl': '[ "$*" = "is-active --quiet vsock-proxy-evmrpc" ]',
            'runuser': '[ "$1" = -u ] && [ "$3" = -- ] || exit 1\nshift 3\nexec "$@"',
            'aws': 'printf "%s\\n" "$@" > "$FIXTURES/metrics"',
        }.items():
            self.executable(self.bin / name, body)
        for cid in (16, 18, 20, 24):
            release = self.root / str(cid)
            release.mkdir()
            cli = release / 'utexo-bridge-parent-cli'
            self.executable(cli, f'[ "$*" = "--addr vsock://{cid}:5000 get-keys" ] || exit 1\n'
                                 f'echo {cid} >> "$FIXTURES/probes"\n[ "$UNRESPONSIVE" != {cid} ]')
            (self.root / f'parent-{cid}.env').write_text(f'CLUSTER_DIR={release}\n')
            (self.root / f'enclave-{cid}.env').write_text(f'CLI={cli}\n')

    @staticmethod
    def executable(path, body):
        path.write_text('#!/bin/sh\n' + body + '\n')
        path.chmod(0o755)

    def check_report(self, running, ports, unresponsive, expected):
        (self.root / 'inventory').write_text(json.dumps([{'EnclaveCID': cid, 'State': 'RUNNING'} for cid in running]))
        (self.root / 'listeners').write_text(''.join(f'LISTEN 0 128 127.0.0.1:{port} 0.0.0.0:*\n' for port in ports))
        env = dict(PATH=f'{self.bin}:{os.environ["PATH"]}', FIXTURES=str(self.root), UNRESPONSIVE=str(unresponsive))
        subprocess.run(['bash', str(self.reporter)], env=env, capture_output=True, text=True, check=True, timeout=15)
        args = (self.root / 'metrics').read_text().splitlines()
        self.assertEqual(args[:7], ['cloudwatch', 'put-metric-data', '--namespace', 'Utexo/EnclaveHost',
                                    '--region', 'eu-central-1', '--metric-data'])
        wanted = []
        for cid, values in expected.items():
            dims = f'Dimensions=[{{Name=Host,Value=test-host}},{{Name=Cid,Value={cid}}}]'
            for metric, value in zip(('EnclaveRunning', 'ParentListening', 'EnclaveResponsive'), values):
                wanted.append(f'MetricName={metric},{dims},Value={value},Unit=Count')
        wanted.append('MetricName=VsockProxyUp,Dimensions=[{Name=Host,Value=test-host},{Name=Proxy,Value=evmrpc}],Value=1,Unit=Count')
        self.assertCountEqual(args[7:], wanted)
        self.assertCountEqual((self.root / 'probes').read_text().splitlines(), map(str, running))

    def test_mint_and_existing_cids_publish_their_three_metrics(self):
        self.check_report([16, 20, 24], [50052, 50053, 50055], 20,
                          {16: (1, 0, 1), 18: (0, 1, 0), 20: (1, 1, 0), 24: (1, 1, 1)})

    def test_absent_mint_emits_zeroes_even_when_its_health_port_listens(self):
        self.check_report([16, 18, 20], [50051, 50052, 50053, 50065], None,
                          {16: (1, 1, 1), 18: (1, 1, 1), 20: (1, 1, 1), 24: (0, 0, 0)})

    def test_unresponsive_mint_with_a_listening_parent(self):
        self.check_report([24], [50055], 24,
                          {16: (0, 0, 0), 18: (0, 0, 0), 20: (0, 0, 0), 24: (1, 1, 0)})


if __name__ == '__main__':
    unittest.main()
