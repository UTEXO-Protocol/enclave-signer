"""Enclave control and host deploy script regressions with stub tools. No test starts an enclave."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CTL = ROOT / 'deploy/systemd/utexo-enclave-ctl.sh'
HOST = ROOT / 'deploy/deploy-host.sh'
# Blocks that the two copies of the control script must share word for word.
SHARED_BLOCKS = {
    'unit env load': re.compile(r'# systemd gives `start` the values.*?\nfi\n', re.S),
    'pool helpers': re.compile(r'# The Nitro allocator reserves hugepages.*?\npages_mib\(\) \{\n.*?\n\}\n', re.S),
    'memory check': re.compile(r'    case "\$MEM" in\n.*?\n    fi\n', re.S),
    # The checks that run before anything is touched, up to the exit of `check`.
    'start and check': re.compile(r'  start\|check\)\n.*?\n      exit 0\n    fi\n', re.S),
    'free pages': re.compile(r'    # Refuse with one clear message, not five failed attempts.*?\n    fi\n', re.S),
    'send limits': re.compile(r'# Send the limits of the operator\..*?\nsend_limits\(\) \{\n.*?\n\}\n', re.S),
    'proxies': re.compile(r'# The proxies that this enclave uses must run\..*?\nrequire_proxies\(\) \{\n.*?\n\}\n', re.S),
}


def bash_expands_empty_arrays():
    """bash before 4.4 stops on "${empty[@]}" under set -u; the control script
    expands one on the start path. The deploy hosts run a newer bash."""
    out = subprocess.run(
        ['bash', '-c', 'echo "${BASH_VERSINFO[0]}.${BASH_VERSINFO[1]}"'],
        capture_output=True, text=True,
    ).stdout.strip()
    major, minor = (int(part) for part in out.split('.')[:2])
    return (major, minor) >= (4, 4)


def embedded_ctl():
    """The copy of the control script that deploy-host.sh installs on the host."""
    match = re.search(
        r"stage 0755 \"\$CONTROL_DIR/utexo-enclave-ctl\.sh\" <<'EOF'\n(.*?)\nEOF\n", HOST.read_text(), re.S)
    assert match, 'embedded control script not found in deploy-host.sh'
    return match.group(1) + '\n'


class EnclaveCtlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='enclave-ctl-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.calls = self.base / 'nitro-cli.calls'
        # The two copies of the control script, with the releases of the CIDs in
        # the test directory.
        self.standalone = self.base / 'utexo-enclave-ctl.sh'
        self.embedded = self.base / 'embedded-ctl.sh'
        for script, body in ((self.standalone, CTL.read_text()), (self.embedded, embedded_ctl())):
            script.write_text(body.replace('/usr/local/lib/utexo/', f'{self.base}/lib/utexo/'))
        self.release = self.base / 'lib/utexo/16/release-0123456789ab-mint.Q1w2E3'
        self.release.mkdir(parents=True)
        (self.release / 'utexo-bridge-parent-cli').symlink_to(self.base / 'utexo-bridge-parent-cli')
        self.pool = self.base / 'allocator.yaml'
        self.pages = self.base / 'hugepages'
        self.env_file = self.base / 'enclave.env'
        # Three enclaves of 4096 MiB: twelve 1 GiB pages.
        self.write_pool(12288)
        self.write_pages(gib=12)
        self.env = dict(
            PATH=f'{self.base}:{os.environ["PATH"]}',
            RELEASE_DIR=str(self.release), EIF=str(self.release / 'utexo-bridge-enclave.eif'),
            PCR_FILE=str(self.release / 'PCR.json'), IMAGE_ENV=str(self.release / 'IMAGE-ENV.json'),
            SIGNER_ROLE='mint', CLI=str(self.release / 'utexo-bridge-parent-cli'),
            UTEXO_ENCLAVE_LOCK=str(self.base / 'start.lock'), CALLS=str(self.calls),
            NITRO_ALLOCATOR_CONFIG=str(self.pool), NITRO_HUGEPAGES_DIR=str(self.pages),
            # Never read the unit env file of the machine that runs the tests.
            # An empty ENCLAVE_ENV makes check use the environment.
            ENCLAVE_ENV='',
        )
        # nitro-cli records its arguments. describe-enclaves reports no enclave.
        self.stub('nitro-cli', '''
import os, sys
with open(os.environ['CALLS'], 'a') as f:
    f.write(' '.join(sys.argv[1:]) + '\\n')
if 'describe-enclaves' in sys.argv:
    print('[]')
''')
        # The parent CLI reports a ready enclave and accepts every command.
        self.stub('utexo-bridge-parent-cli', '''
import sys
if 'health' in sys.argv:
    print('Endpoints set: yes')
''')
        # flock and GNU timeout are not on every developer machine.
        self.stub('flock', '')
        # systemctl reports every unit as active, except the units in INACTIVE and
        # in the file INACTIVE_FILE.
        self.stub('systemctl', '''
import os, sys
inactive = os.environ.get('INACTIVE', '').split()
if os.path.exists(os.environ.get('INACTIVE_FILE', '')):
    inactive += open(os.environ['INACTIVE_FILE']).read().split()
sys.exit(3 if sys.argv[-1] in inactive else 0)
''')
        # deploy-host.sh needs the service user in group ne, the vsock guard and the
        # Nitro access of host-prep-vsock.sh.
        self.stub('getent', "print('ne:x:986:utexo')\n")
        self.stub('vsock-guard', '')
        self.stub('nitro-access', '')
        self.host = self.base / 'deploy-host.sh'
        self.host.write_text(HOST.read_text()
                             .replace('/usr/local/lib/utexo/vsock-guard', str(self.base / 'vsock-guard'))
                             .replace('/usr/local/lib/utexo/nitro-access', str(self.base / 'nitro-access')))
        self.stub('timeout', '''
import os, sys
args = sys.argv[1:]
while args and (args[0].startswith('-') or args[0][0].isdigit()):
    args = args[1:]
os.execvp(args[0], args)
''')

    def write_pool(self, memory_mib):
        # The layout of the file that the aws-nitro-enclaves-cli package installs.
        self.pool.write_text(
            '---\n# Enclave configuration file.\n#\n'
            '# How much memory to allocate for enclaves (in MiB).\n'
            f'memory_mib: {memory_mib}\n#\n'
            '# How many CPUs to reserve for enclaves.\ncpu_count: 6\n')

    def write_pages(self, gib, free_gib=None, mib2=0, free_mib2=None):
        # The counters of each hugepage size, as /sys/kernel/mm/hugepages shows them.
        for size_kb, total, free in ((1048576, gib, gib if free_gib is None else free_gib),
                                     (2048, mib2, mib2 if free_mib2 is None else free_mib2)):
            folder = self.pages / f'hugepages-{size_kb}kB'
            folder.mkdir(parents=True, exist_ok=True)
            (folder / 'nr_hugepages').write_text(f'{total}\n')
            (folder / 'free_hugepages').write_text(f'{free}\n')

    def write_env(self, text):
        # check takes its keys from the unit env file only. The last two lines
        # give it the pool and the pages of the test.
        self.env_file.write_bytes(text + (f'NITRO_ALLOCATOR_CONFIG={self.pool}\n'
                                          f'NITRO_HUGEPAGES_DIR={self.pages}\n').encode())

    def stub(self, name, body):
        path = self.base / name
        path.write_text('#!/usr/bin/env python3\n' + body)
        path.chmod(0o700)

    def run_ctl(self, script, memory, action='start', **extra):
        env = dict(self.env, **extra)
        if memory is not None:
            env['ENCLAVE_MEMORY'] = memory
        # macOS scans each new stub the first time it runs. On a busy host
        # this can take more than a minute.
        return subprocess.run(
            ['bash', str(script), action, '16'],
            env=env, capture_output=True, text=True, errors='replace', timeout=300,
        )

    def run_host(self, **extra):
        env = dict(
            PATH=self.env['PATH'], GIT_SHA='0' * 40, BUCKET='bucket',
            AWS_REGION='eu-central-1', CLUSTER_DIR=str(self.base), SIGNER_ROLE='burn',
            NITRO_ALLOCATOR_CONFIG=str(self.pool), NITRO_HUGEPAGES_DIR=str(self.pages),
            # Never read the limits file of the machine that runs the tests.
            ENCLAVE_LIMITS_FILE=str(self.base / 'absent' / 'enclave-limits.conf'),
        )
        env.update(extra)
        return subprocess.run(['bash', str(self.host)], env=env, capture_output=True, text=True,
                              timeout=300)

    def assert_refused(self, result, text):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(text, result.stderr)
        self.assertFalse(self.calls.exists(), 'nitro-cli ran')

    def scripts(self):
        return (self.standalone, self.embedded)

    def test_too_little_memory_is_refused_before_run_enclave(self):
        for script in self.scripts():
            for action in ('start', 'check'):
                for memory in ('3584', '4095', '0'):
                    with self.subTest(script=script.name, action=action, memory=memory):
                        result = self.run_ctl(script, memory, action)
                        self.assert_refused(
                            result, f'ENCLAVE_MEMORY={memory} MiB is below the 4096 MiB minimum')

    def test_a_value_that_is_not_a_number_is_refused(self):
        for script in self.scripts():
            # bash reads a leading zero as an octal number, and nitro-cli reads
            # it as a decimal one.
            for memory in ('4g', '4096 ', '-4096', '4096.0', '99999999999999999999',
                           '010000', '020000', '010240', '04096'):
                with self.subTest(script=script.name, memory=memory):
                    result = self.run_ctl(script, memory)
                    self.assert_refused(result, 'ENCLAVE_MEMORY must be a whole number of MiB')

    def test_a_value_that_is_not_a_whole_number_of_gib_is_refused(self):
        for script in self.scripts():
            for action in ('start', 'check'):
                for memory in ('4608', '5000', '8193'):
                    with self.subTest(script=script.name, action=action, memory=memory):
                        result = self.run_ctl(script, memory, action)
                        self.assert_refused(
                            result, f'ENCLAVE_MEMORY={memory} MiB is not a whole number of GiB')

    def test_the_default_and_a_larger_value_reach_run_enclave(self):
        if not bash_expands_empty_arrays():
            self.skipTest('bash 4.4 or later is needed for the start path')
        self.write_pages(gib=16)
        for script in self.scripts():
            for memory, expected in ((None, '4096'), ('4096', '4096'), ('8192', '8192')):
                with self.subTest(script=script.name, memory=memory):
                    if self.calls.exists():
                        self.calls.unlink()
                    result = self.run_ctl(script, memory)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    calls = self.calls.read_text()
                    self.assertIn('run-enclave', calls)
                    self.assertIn(f'--memory {expected} --enclave-cid 16', calls)

    def test_start_refuses_while_a_proxy_that_the_enclave_uses_does_not_run(self):
        if not bash_expands_empty_arrays():
            self.skipTest('bash 4.4 or later is needed for the start path')
        for extra, proxy in (({'EVM_RPC_HOST': 'rpc.example.test'}, 'vsock-proxy-evmrpc.service'),
                             ({'KMS_REGION': 'eu-central-1'}, 'vsock-proxy-kms.service')):
            for script in self.scripts():
                with self.subTest(script=script.name, proxy=proxy):
                    result = self.run_ctl(script, '4096', INACTIVE=proxy, **extra)
                    self.assert_refused(result, f'CID 16 needs {proxy}, which does not run')

    def test_start_goes_on_while_the_proxies_that_the_enclave_uses_run(self):
        if not bash_expands_empty_arrays():
            self.skipTest('bash 4.4 or later is needed for the start path')
        for script in self.scripts():
            with self.subTest(script=script.name):
                if self.calls.exists():
                    self.calls.unlink()
                # A proxy that this enclave does not use may be down.
                result = self.run_ctl(script, '4096', EVM_RPC_HOST='rpc.example.test',
                                      INACTIVE='vsock-proxy-kms.service')
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('run-enclave', self.calls.read_text())

    def test_start_checks_the_proxies_again_after_the_wait_for_the_lock(self):
        if not bash_expands_empty_arrays():
            self.skipTest('bash 4.4 or later is needed for the start path')
        down = self.base / 'inactive'
        # The proxy stops while start waits for the lock.
        self.stub('flock', f"open({str(down)!r}, 'w').write('vsock-proxy-evmrpc.service')\n")
        for script in self.scripts():
            with self.subTest(script=script.name):
                down.unlink(missing_ok=True)
                result = self.run_ctl(script, '4096', EVM_RPC_HOST='rpc.example.test',
                                      INACTIVE_FILE=str(down))
                self.assert_refused(result, 'CID 16 needs vsock-proxy-evmrpc.service, which does not run')

    def test_start_checks_the_proxies_before_each_launch_attempt(self):
        if not bash_expands_empty_arrays():
            self.skipTest('bash 4.4 or later is needed for the start path')
        down = self.base / 'inactive'
        # The first launch fails, and the proxy stops meanwhile.
        self.stub('nitro-cli', f'''
import os, sys
with open(os.environ['CALLS'], 'a') as f:
    f.write(' '.join(sys.argv[1:]) + '\\n')
if 'describe-enclaves' in sys.argv:
    print('[]')
if 'run-enclave' in sys.argv:
    open({str(down)!r}, 'w').write('vsock-proxy-evmrpc.service')
    sys.exit(1)
''')
        self.stub('sleep', '')
        for script in self.scripts():
            with self.subTest(script=script.name):
                down.unlink(missing_ok=True)
                if self.calls.exists():
                    self.calls.unlink()
                result = self.run_ctl(script, '4096', EVM_RPC_HOST='rpc.example.test',
                                      INACTIVE_FILE=str(down))
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn('CID 16 needs vsock-proxy-evmrpc.service, which does not run', result.stderr)
                self.assertEqual(self.calls.read_text().count('run-enclave'), 1)

    def test_start_runs_only_the_files_of_a_release_of_its_cid(self):
        if not bash_expands_empty_arrays():
            self.skipTest('bash 4.4 or later is needed for the start path')

        def files(release):
            return dict(RELEASE_DIR=str(release), EIF=str(release / 'utexo-bridge-enclave.eif'),
                        CLI=str(release / 'utexo-bridge-parent-cli'), PCR_FILE=str(release / 'PCR.json'),
                        IMAGE_ENV=str(release / 'IMAGE-ENV.json'))
        for case, extra in (
                ('no release', {'RELEASE_DIR': ''}),
                ('a release of another CID', files(self.base / 'lib/utexo/18/release-0123456789ab-mint.Q1w2E3')),
                ('a directory in the release', files(self.release / 'release-x')),
                ('the files of an earlier layout', {'EIF': str(self.base / 'cluster/utexo-bridge-enclave.eif'),
                                                    'CLI': str(self.base / 'cluster/utexo-bridge-parent-cli')}),
                ('a CLI outside the release', {'CLI': str(self.base / 'cluster/utexo-bridge-parent-cli')}),
                ('manifests outside the release', {'PCR_FILE': str(self.base / 'PCR.json')}),
                ('an image env outside the release', {'IMAGE_ENV': str(self.base / 'IMAGE-ENV.json')}),
                ('an RPC CA outside the release', {'EVM_RPC_TLS_CA_DER_FILE': '/etc/utexo/evm-rpc-ca-16.der'}),
                ('an RPC path outside the release', {'EVM_RPC_PATH_FILE': '/etc/utexo/evm-rpc-path-16'})):
            for script in self.scripts():
                with self.subTest(case=case, script=script.name):
                    result = self.run_ctl(script, '4096', **extra)
                    self.assert_refused(result, 'CID 16 runs only the files of a release that deploy-host.sh installed')

    def test_start_takes_the_evm_rpc_values_only_from_its_unit_env(self):
        # deploy-host.sh copies them into the enclave env, from which the proxy
        # checks and the endpoints come.
        for script in self.scripts():
            with self.subTest(script=script.name):
                self.assertNotIn('vsock-proxy-evmrpc.env', script.read_text())

    def inventory_stub(self):
        # nitro-cli lists the enclaves of the file INVENTORY, or fails with LIST_FAILS,
        # and terminate-enclave removes one.
        self.stub('nitro-cli', '''
import json, os, sys
with open(os.environ['CALLS'], 'a') as f:
    f.write(' '.join(sys.argv[1:]) + '\\n')
path = os.environ['INVENTORY']
if 'describe-enclaves' in sys.argv:
    if os.environ.get('LIST_FAILS') == '1': sys.exit(1)
    print(open(path).read())
elif 'terminate-enclave' in sys.argv:
    gone = sys.argv[sys.argv.index('--enclave-id') + 1]
    if os.environ.get('KEEP_RUNNING'):
        sys.exit(0)
    entries = json.load(open(path))
    open(path, 'w').write(json.dumps([e for e in entries if e.get('EnclaveID') != gone]))
''')
        return self.base / 'inventory.json'

    def test_stop_terminates_only_the_enclave_of_its_name_and_cid(self):
        inventory = self.inventory_stub()
        others = [{'EnclaveName': 'enclave-18', 'EnclaveCID': 18, 'EnclaveID': 'i-peer'},
                  {'EnclaveName': 'worker', 'EnclaveCID': 20, 'EnclaveID': 'i-worker'}]
        for script in self.scripts():
            with self.subTest(script=script.name):
                inventory.write_text(json.dumps(others + [{'EnclaveName': 'enclave-16', 'EnclaveCID': 16,
                                                           'EnclaveID': 'i-ours'}]))
                self.calls.unlink(missing_ok=True)
                result = self.run_ctl(script, None, 'stop', INVENTORY=str(inventory))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual([line for line in self.calls.read_text().splitlines() if 'terminate' in line],
                                 ['terminate-enclave --enclave-id i-ours'])
                self.assertEqual(json.loads(inventory.read_text()), others)

    def test_stop_and_start_fail_without_a_complete_inventory(self):
        inventory = self.inventory_stub()
        ours = {'EnclaveName': 'enclave-16', 'EnclaveCID': 16, 'EnclaveID': 'i-ours'}
        peer = {'EnclaveName': 'enclave-18', 'EnclaveCID': 18, 'EnclaveID': 'i-peer'}
        for case, entries, extra in (
                ('a listing that fails', [], {'LIST_FAILS': '1'}),
                ('invalid JSON', '[', {}),
                ('non-JSON number', json.dumps([dict(ours, MemoryMiB=float('nan'))]), {}),
                ('not a list', ours, {}),
                ('a repeated field', '[{"EnclaveName":"peer","EnclaveName":"enclave-16","EnclaveCID":16,"EnclaveID":"i-ours"}]', {}),
                ('no CID', [{'EnclaveName': 'enclave-16', 'EnclaveID': 'i-ours'}], {}),
                ('a string CID', [dict(ours, EnclaveCID='16')], {}),
                ('a boolean CID', [dict(ours, EnclaveCID=True)], {}),
                ('a reserved CID', [ours, dict(peer, EnclaveCID=3)], {}),
                ('name at a different CID', [dict(ours, EnclaveCID=18)], {}),
                ('different name at the CID', [dict(ours, EnclaveName='worker')], {}),
                ('no name', [dict(ours, EnclaveName=None)], {}),
                ('empty ID', [dict(ours, EnclaveID='')], {}),
                ('invalid ID', [dict(ours, EnclaveID=None)], {}),
                ('repeated record', [ours, ours], {}),
                ('shared enclave ID', [ours, dict(peer, EnclaveID=ours['EnclaveID'])], {}),
                ('shared name', [ours, peer, dict(peer, EnclaveCID=24, EnclaveID='i-another')], {}),
                ('shared CID', [ours, peer, dict(peer, EnclaveName='another', EnclaveID='i-another')], {})):
            for script in self.scripts():
                for action in ('stop', 'start'):
                    with self.subTest(case=case, script=script.name, action=action):
                        if action == 'start' and not bash_expands_empty_arrays():
                            continue
                        inventory.write_text(entries if isinstance(entries, str) else json.dumps(entries))
                        self.calls.unlink(missing_ok=True)
                        result = self.run_ctl(script, '4096' if action == 'start' else None, action,
                                              INVENTORY=str(inventory), **extra)
                        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                        self.assertIn('cannot list the enclaves for CID 16', result.stderr)
                        calls = self.calls.read_text()
                        self.assertNotIn('terminate-enclave', calls)
                        self.assertNotIn('run-enclave', calls)

    def test_start_waits_for_the_stale_enclave_to_stop(self):
        if not bash_expands_empty_arrays():
            self.skipTest('bash 4.4 or later is needed for the start path')
        inventory = self.inventory_stub()
        inventory.write_text(json.dumps([{'EnclaveName': 'enclave-16', 'EnclaveCID': 16, 'EnclaveID': 'i-ours'}]))
        for script in self.scripts():
            with self.subTest(script=script.name):
                self.calls.unlink(missing_ok=True)
                result = self.run_ctl(script, '4096', INVENTORY=str(inventory), KEEP_RUNNING='1')
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn('enclave CID 16 still running after terminate', result.stderr)
                self.assertIn('terminate-enclave --enclave-id i-ours', self.calls.read_text())
                self.assertNotIn('run-enclave', self.calls.read_text())

    def test_start_needs_only_free_pages_for_its_own_enclave(self):
        # At boot a pool that is short for every enclave still starts the ones
        # that fit. Free pages of both sizes count.
        if not bash_expands_empty_arrays():
            self.skipTest('bash 4.4 or later is needed for the start path')
        self.write_pool(9216)
        self.write_pages(gib=3, mib2=512)
        for script in self.scripts():
            with self.subTest(script=script.name):
                if self.calls.exists():
                    self.calls.unlink()
                result = self.run_ctl(script, None)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('--memory 4096 --enclave-cid 16', self.calls.read_text())

    def limits_stub(self, refuse):
        # The parent CLI records its commands. It can refuse `limits set`.
        calls = self.base / 'cli.calls'
        self.stub('utexo-bridge-parent-cli', f'''
import sys
with open({str(calls)!r}, 'a') as f:
    f.write(' '.join(sys.argv[1:]) + '\\n')
if 'health' in sys.argv:
    print('Endpoints set: yes')
if 'limits' in sys.argv and {refuse!r}:
    sys.exit(1)
''')
        return calls

    def test_start_sends_the_limits_file_before_the_endpoints(self):
        if not bash_expands_empty_arrays():
            self.skipTest('bash 4.4 or later is needed for the start path')
        calls = self.limits_stub(refuse=False)
        limits = self.base / 'enclave-limits.conf'
        limits.write_text('evm_rpc_timeout_secs=21\n')
        for script in self.scripts():
            with self.subTest(script=script.name):
                calls.write_text('')
                result = self.run_ctl(script, None, ENCLAVE_LIMITS_FILE=str(limits))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                sent = calls.read_text()
                self.assertIn(f'limits set --file {limits}', sent)
                self.assertLess(sent.index('limits set'), sent.index('set-endpoints'))

    def test_start_goes_on_without_a_limits_file_or_when_the_enclave_refuses_it(self):
        if not bash_expands_empty_arrays():
            self.skipTest('bash 4.4 or later is needed for the start path')
        limits = self.base / 'enclave-limits.conf'
        calls = self.limits_stub(refuse=True)
        for script in self.scripts():
            with self.subTest(script=script.name):
                calls.write_text('')
                result = self.run_ctl(script, None, ENCLAVE_LIMITS_FILE=str(limits))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn('limits set', calls.read_text())
                # The file is optional, so its absence is not reported.
                self.assertNotIn(str(limits), result.stdout + result.stderr)
                self.assertNotIn('image values', result.stdout + result.stderr)

                limits.write_text('evm_rpc_timeout_secs=1\n')
                calls.write_text('')
                result = self.run_ctl(script, None, ENCLAVE_LIMITS_FILE=str(limits))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('keeps the image values', result.stderr)
                self.assertIn('set-endpoints', calls.read_text())
                limits.unlink()

    def test_start_says_when_it_cannot_read_the_limits_file(self):
        # A limits file that the unit user cannot read leaves the image values,
        # as a refused file does. The launch says so and goes on. A link to no
        # file counts as a file. Root reads a file of mode 0.
        if not bash_expands_empty_arrays():
            self.skipTest('bash 4.4 or later is needed for the start path')
        calls = self.limits_stub(refuse=False)
        unreadable = self.base / 'enclave-limits.conf'
        unreadable.write_text('evm_rpc_timeout_secs=21\n')
        unreadable.chmod(0)
        dangling = self.base / 'linked-limits.conf'
        dangling.symlink_to(self.base / 'absent-limits.conf')
        for path in (dangling,) + ((unreadable,) if os.geteuid() else ()):
            for script in self.scripts():
                with self.subTest(script=script.name, path=path.name):
                    calls.write_text('')
                    result = self.run_ctl(script, None, ENCLAVE_LIMITS_FILE=str(path))
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn(f'cannot read {path} as user ', result.stderr)
                    self.assertIn('CID 16 keeps the image values', result.stderr)
                    sent = calls.read_text()
                    self.assertNotIn('limits set', sent)
                    self.assertIn('set-endpoints', sent)

    def test_start_sends_the_limits_file_that_deploy_host_names(self):
        # deploy-host.sh writes ENCLAVE_LIMITS_FILE into enclave.env, and systemd
        # gives `start` the values of that file.
        if not bash_expands_empty_arrays():
            self.skipTest('bash 4.4 or later is needed for the start path')
        heredoc = re.search(r'stage 0644 "/etc/utexo/enclave-\$ENCLAVE_CID\.env" <<EOF\n(.*?\nEOF\n)',
                            HOST.read_text(), re.S)
        self.assertTrue(heredoc, 'enclave.env heredoc not found in deploy-host.sh')
        limits = self.base / 'operator-limits.conf'
        limits.write_text('evm_rpc_timeout_secs=21\n')
        names = set(re.findall(r'\$([A-Z_][A-Z0-9_]*)', heredoc.group(1)))
        subprocess.run(['bash', '-c', 'set -eu\ncat > "$OUT" <<EOF\n' + heredoc.group(1)],
                       env=dict({name: '' for name in names}, ENCLAVE_LIMITS_FILE=str(limits),
                                OUT=str(self.env_file), PATH=os.environ['PATH']),
                       check=True)
        written = dict(line.split('=', 1) for line in self.env_file.read_text().splitlines())
        self.assertEqual(written['ENCLAVE_LIMITS_FILE'], str(limits))
        calls = self.limits_stub(refuse=False)
        for script in self.scripts():
            with self.subTest(script=script.name):
                calls.write_text('')
                result = self.run_ctl(script, None,
                                      ENCLAVE_LIMITS_FILE=written['ENCLAVE_LIMITS_FILE'])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f'limits set --file {limits}', calls.read_text())

    def test_start_refuses_when_the_free_pages_cannot_hold_its_enclave(self):
        for gib, free_gib, mib2, free_mib2, free_mib in ((12, 3, 0, 0, 3072), (3, 3, 511, 511, 4094)):
            self.write_pages(gib=gib, free_gib=free_gib, mib2=mib2, free_mib2=free_mib2)
            for script in self.scripts():
                with self.subTest(script=script.name, free_mib=free_mib):
                    if self.calls.exists():
                        self.calls.unlink()
                    result = self.run_ctl(script, None)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn(f'only {free_mib} MiB of hugepages are free', result.stderr)
                    self.assertNotIn('run-enclave', self.calls.read_text())

    def test_check_passes_and_changes_nothing(self):
        for script in self.scripts():
            with self.subTest(script=script.name):
                result = self.run_ctl(script, None, 'check')
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('one enclave of 4096 MiB fits: memory_mib 12288 MiB, hugepages '
                              '12288 MiB, values from the environment', result.stdout)
                self.assertFalse(self.calls.exists(), 'nitro-cli ran')

    def test_check_refuses_an_allocator_file_that_cannot_hold_the_enclave(self):
        for script in self.scripts():
            for pool in (3072, 2048):
                with self.subTest(script=script.name, pool=pool):
                    self.write_pool(pool)
                    result = self.run_ctl(script, None, 'check')
                    self.assert_refused(
                        result, f'memory_mib in {self.pool} is {pool} MiB, and one enclave '
                        'of 4096 MiB needs 4096 MiB')
                    self.assertNotIn('restart nitro-enclaves-allocator', result.stderr)
                    self.assertIn('restarts every enclave of this host', result.stderr)

    def test_check_refuses_pages_that_the_kernel_does_not_hold_yet(self):
        self.write_pages(gib=3)
        for script in self.scripts():
            with self.subTest(script=script.name):
                result = self.run_ctl(script, None, 'check')
                self.assert_refused(result, 'the kernel holds 3072 MiB of hugepages')
                self.assertIn('restarts every enclave of this host', result.stderr)

    def test_check_counts_the_pages_of_every_size(self):
        self.write_pages(gib=10, mib2=1024)
        for script in self.scripts():
            with self.subTest(script=script.name):
                result = self.run_ctl(script, None, 'check')
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('hugepages 12288 MiB', result.stdout)

    def test_check_reads_the_allocator_file_as_the_allocator_does(self):
        # The allocator removes the double quotes around a value.
        for script in self.scripts():
            for value, ok in (('"4096"', True), ('"4095"', False)):
                with self.subTest(script=script.name, value=value):
                    self.write_pool(value)
                    result = self.run_ctl(script, None, 'check')
                    if ok:
                        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    else:
                        self.assert_refused(result, f'memory_mib in {self.pool} is 4095 MiB')

    def test_a_file_that_the_allocator_refuses_is_refused(self):
        # The allocator refuses each of these files. It keeps a comment after
        # the value, and a double quote with no blank before it. It ignores the
        # lines before "---", so it reads nothing in a CRLF file or in a file
        # with no "---" line. It ignores a last line with no newline. It reads a
        # leading zero as an octal number.
        for text in ('---\nmemory_mib: 12288 # pool\ncpu_count: 6\n',
                     '---\nmemory_mib:"12288"\ncpu_count: 6\n',
                     '---\r\nmemory_mib: 12288\r\ncpu_count: 6\r\n',
                     'memory_mib: 12288\ncpu_count: 6\n',
                     '---\ncpu_count: 6\nmemory_mib: 12288',
                     '---\nmemory_mib: 012288\ncpu_count: 6\n'):
            self.pool.write_bytes(text.encode())
            for script in self.scripts():
                with self.subTest(script=script.name, text=text):
                    self.assert_refused(self.run_ctl(script, None, 'check'),
                                        'cannot read memory_mib from')
            with self.subTest(script=HOST.name, text=text):
                self.assert_refused(
                    self.run_host(GRPC_HOST='10.0.0.1', PARENT_TLS_DIR=str(self.base / 'tls')),
                    'cannot read memory_mib from')

    def test_check_reads_the_unit_env_file(self):
        self.write_env(b'ENCLAVE_MEMORY=8192\n')
        self.write_pool(4096)
        for script in self.scripts():
            with self.subTest(script=script.name):
                result = self.run_ctl(script, None, 'check', ENCLAVE_ENV=str(self.env_file))
                self.assert_refused(result, 'of 8192 MiB needs 8192 MiB')
        self.write_pool(8192)
        self.write_pages(gib=8)
        for script in self.scripts():
            with self.subTest(script=script.name, pool='large'):
                result = self.run_ctl(script, None, 'check', ENCLAVE_ENV=str(self.env_file))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f'values from {self.env_file}', result.stdout)

    def test_check_reads_the_env_file_as_systemd_does(self):
        # systemd keeps a comment after a value. It removes the blanks around
        # the key and the value, and a carriage return at the end of a line.
        # It removes one pair of quotes around the whole value. It ignores a
        # comment line. The last line of a key wins. An empty value gives the
        # default.
        for text, refusal in ((b'ENCLAVE_MEMORY=4096 # note\n', "got '4096 # note'"),
                              (b'ENCLAVE_MEMORY=8192;\n', "got '8192;'"),
                              (b'ENCLAVE_MEMORY = 8192\n', None),
                              (b"ENCLAVE_MEMORY='8192'\n", None),
                              (b'\tENCLAVE_MEMORY\t= "8192" \n', None),
                              (b'; a comment\nENCLAVE_MEMORY=8192\n', None),
                              (b'# ENCLAVE_MEMORY=8192\n', None),
                              (b'ENCLAVE_MEMORY=8192\nENCLAVE_MEMORY=4096\n', None),
                              (b'ENCLAVE_MEMORY=8192\nENCLAVE_MEMORY=\n', None),
                              (b'ENCLAVE_MEMORY=4096\r\n', None),
                              (b'\nENCLAVE_MEMORY=8192\n \t\n\r\n', None)):
            self.write_env(text)
            for script in self.scripts():
                with self.subTest(script=script.name, text=text):
                    result = self.run_ctl(script, None, 'check', ENCLAVE_ENV=str(self.env_file))
                    if refusal is None:
                        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                        self.assertIn('one enclave of', result.stdout)
                    else:
                        self.assert_refused(result, refusal)

    def test_check_refuses_a_line_that_is_not_plain(self):
        # In each file, a reader that skips the line that is not plain gets
        # ENCLAVE_MEMORY=4096, which the pool holds.
        for text, line in (
                # systemd ignores an export line.
                (b'ENCLAVE_MEMORY=4096\nexport ENCLAVE_MEMORY=8192\n', 2),
                # systemd gives start 8192. After a backslash at the end of a
                # line or an open quote, the value of KMS_REGION continues on
                # the next line.
                (b'ENCLAVE_MEMORY=8192\nKMS_REGION=eu-central-1\\\nENCLAVE_MEMORY=4096\n', 2),
                (b'ENCLAVE_MEMORY=8192\nKMS_REGION="eu-central-1\nENCLAVE_MEMORY=4096\n"\n', 2),
                (b"ENCLAVE_MEMORY=8192\nKMS_REGION='eu-central-1\nENCLAVE_MEMORY=4096\n'\n", 2),
                # systemd gives start 8192. A carriage return ends a line, also
                # in a comment.
                (b'ENCLAVE_MEMORY=4096\n# old\rENCLAVE_MEMORY=8192\n', 2),
                (b'ENCLAVE_MEMORY=4096\nKMS_REGION=eu-central-1\rENCLAVE_MEMORY=8192\n', 2),
                # systemd gives start 8192. It removes the backslash and joins
                # the quoted part to the rest of the value.
                (b'ENCLAVE_MEMORY=4096\nENCLAVE_MEMORY=81\\92\n', 2),
                (b'ENCLAVE_MEMORY=4096\nENCLAVE_MEMORY="81"92\n', 2),
                # systemd ignores the first key of a file that starts with a
                # byte order mark. It refuses a file that is not UTF-8, and
                # the unit does not start.
                (b'\xef\xbb\xbfENCLAVE_MEMORY=4096\n', 1),
                (b'ENCLAVE_MEMORY=4096\nKMS_SEED_ID=caf\xe9\n', 2),
                # systemd refuses a file with a NUL byte, and awk can miss
                # that byte.
                (b'ENCLAVE_MEMORY=8192\nKMS_SEED_ID=seed\x00\nENCLAVE_MEMORY=4096\n', 2),
                # systemd cannot start the unit with a value of more than
                # 128 KiB or with a much larger file. check refuses a line of
                # more than 4096 bytes and a file of more than 65536 bytes.
                (b'ENCLAVE_MEMORY=4096\nKMS_SEED_ID=' + b'x' * 140000 + b'\n', 2),
                (b'ENCLAVE_MEMORY=4096\n' + b'# note\n' * 10000, 9361),
                # systemd gives start 8192. A quote alone, or a quote after a
                # quoted part, opens a value that continues on the next line.
                (b'ENCLAVE_MEMORY=8192\nKMS_REGION="\nENCLAVE_MEMORY=4096\nKMS_SEED_ID="seed-1"\n', 2),
                (b'ENCLAVE_MEMORY=8192\nKMS_REGION="eu-central-1" "\nENCLAVE_MEMORY=4096\n'
                 b'KMS_SEED_ID="seed-1"\n', 2),
                # systemd before version 254 gives start 8192. After a backslash
                # at the end of a comment line, the comment continues on the
                # next line.
                (b'ENCLAVE_MEMORY=8192\n# was 8192 before the resize \\\nENCLAVE_MEMORY=4096\n', 2)):
            self.write_env(text)
            # gawk in a UTF-8 locale does not see a byte that is not UTF-8.
            for script, locale in ((s, l) for s in self.scripts() for l in ('C', 'C.UTF-8')):
                with self.subTest(script=script.name, text=text, locale=locale):
                    result = self.run_ctl(script, None, 'check', ENCLAVE_ENV=str(self.env_file),
                                          LC_ALL=locale)
                    self.assert_refused(
                        result, f'line {line} of {self.env_file} is not a plain line')
                    self.assertIn('Write the file again with plain KEY=value lines', result.stderr)

    def test_check_takes_its_keys_from_the_env_file_only(self):
        # systemd does not give start the environment of the shell that runs
        # check. A key that is not in the file gets its default.
        self.write_env(b'')
        for script in self.scripts():
            with self.subTest(script=script.name):
                result = self.run_ctl(script, '8192', 'check', ENCLAVE_ENV=str(self.env_file),
                                      ENCLAVE_CID='18')
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('one enclave of 4096 MiB fits', result.stdout)
        # systemd does not start the unit when the file is missing. check also
        # cannot see the values in a file that it cannot read.
        unreadable = self.base / 'unreadable.env'
        unreadable.write_bytes(b'ENCLAVE_MEMORY=4096\n')
        unreadable.chmod(0)
        paths = (self.base / 'absent.env', self.base) + ((unreadable,) if os.geteuid() else ())
        for path in paths:
            for script in self.scripts():
                with self.subTest(script=script.name, path=path.name):
                    result = self.run_ctl(script, None, 'check', ENCLAVE_ENV=str(path))
                    self.assert_refused(result, f'cannot read {path}.')

    def test_check_reads_the_file_that_deploy_host_writes(self):
        # bash expands the heredoc of deploy-host.sh as on a host. The values
        # are paths, an ARN, an address and numbers. Some are empty.
        heredoc = re.search(r'stage 0644 "/etc/utexo/enclave-\$ENCLAVE_CID\.env" <<EOF\n(.*?\nEOF\n)',
                            HOST.read_text(), re.S)
        self.assertTrue(heredoc, 'enclave.env heredoc not found in deploy-host.sh')
        self.write_pool(24576)
        self.write_pages(gib=24)
        optional = dict(
            EVM_RPC_TLS_CA_DER_FILE='',
            EVM_RPC_PATH_FILE='/etc/utexo/evm-rpc-path',
            KMS_KEY_ARN='arn:aws:kms:eu-central-1:123456789012:key/'
                        '0f0e0d0c-0b0a-0908-0706-050403020100',
            KMS_REGION='eu-central-1', KMS_SEED_ID='seed-1',
            KMS_EXPECTED_EVM_ADDRESS='0x52908400098527886E0F7030069857D2E4169EE7',
            LZ_ROUTES='137:30109,1:30101')
        for empty in (False, True):
            values = dict(
                REL='/usr/local/lib/utexo/16/release-0123456789ab-mint.Q1w2E3',
                EIF='/usr/local/lib/utexo/16/release-0123456789ab-mint.Q1w2E3/utexo-bridge-enclave.eif',
                ENCLAVE_CPU_COUNT='2', ENCLAVE_MEMORY='8192', NITRO_ALLOCATOR_CONFIG=str(self.pool),
                NITRO_HUGEPAGES_DIR=str(self.pages), ENCLAVE_DEBUG_MODE='0', SIGNER_ROLE='mint',
                EVM_RPC_HOST='rpc.example.test', EVM_RPC_TLS_PORT='443',
                ENCLAVE_LIMITS_FILE='/etc/utexo/enclave-limits.conf',
                **{key: '' if empty else value for key, value in optional.items()})
            subprocess.run(['bash', '-c', 'set -eu\nCIDS=(16)\ncat > "$OUT" <<EOF\n'
                            + heredoc.group(1)],
                           env=dict(values, OUT=str(self.env_file), PATH=os.environ['PATH']),
                           check=True)
            for script in self.scripts():
                with self.subTest(script=script.name, empty=empty):
                    # The environment gives other values. check takes the ones in the file.
                    result = self.run_ctl(script, '4096', 'check', ENCLAVE_ENV=str(self.env_file),
                                          ENCLAVE_CID='18',
                                          NITRO_ALLOCATOR_CONFIG=str(self.base / 'absent.yaml'),
                                          NITRO_HUGEPAGES_DIR=str(self.base / 'absent'))
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn('one enclave of 8192 MiB fits: memory_mib 24576 MiB, hugepages '
                                  f'24576 MiB, values from {self.env_file}', result.stdout)

    def test_check_defaults_to_the_requested_cids_launch_file(self):
        for cid, memory in ((16, 4096), (18, 8192)):
            (self.base / f'enclave-{cid}.env').write_text(
                f'ENCLAVE_MEMORY={memory}\nNITRO_ALLOCATOR_CONFIG={self.pool}\n'
                f'NITRO_HUGEPAGES_DIR={self.pages}\n')
        for script in self.scripts():
            mapped = self.base / f'mapped-{script.name}'
            mapped.write_text(script.read_text().replace('/etc/utexo/', f'{self.base}/'))
            env = dict(self.env, ENCLAVE_MEMORY='4096')
            del env['ENCLAVE_ENV']
            result = subprocess.run(['bash', str(mapped), 'check', '18'],
                                    env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('one enclave of 8192 MiB fits', result.stdout)
            self.assertIn('enclave-18.env', result.stdout)

    def test_a_missing_allocator_file_is_refused(self):
        for script in self.scripts():
            with self.subTest(script=script.name):
                result = self.run_ctl(script, None, 'check',
                                      NITRO_ALLOCATOR_CONFIG=str(self.base / 'absent.yaml'))
                self.assert_refused(result, 'cannot read memory_mib from')

    def test_deploy_host_refuses_before_any_step(self):
        for cid in ('0', '03', '17', '16 18'):
            with self.subTest(cid=cid):
                self.assert_refused(self.run_host(ENCLAVE_CID=cid), 'ENCLAVE_CID must')
        for memory, text in (('3584', 'is below the 4096 MiB minimum'),
                             ('4g', 'must be a whole number of MiB'),
                             ('010000', 'must be a whole number of MiB'),
                             ('4608', 'is not a whole number of GiB')):
            with self.subTest(memory=memory):
                self.assert_refused(self.run_host(ENCLAVE_MEMORY=memory), text)
        for pool, gib, text in ((3072, 4, f'memory_mib in {self.pool} is 3072 MiB'),
                                (None, 4, 'cannot read memory_mib from'),
                                (4096, 3, 'the kernel holds 3072 MiB of hugepages')):
            with self.subTest(pool=pool, gib=gib):
                if pool is None:
                    self.pool.unlink()
                else:
                    self.write_pool(pool)
                self.write_pages(gib=gib)
                self.assert_refused(self.run_host(), text)
        # The default one-enclave deployment needs only its own pool. The script
        # then stops at the mTLS files, the first step after the checks. It
        # declares associative arrays before that, which bash 3 does not have.
        if not bash_expands_empty_arrays():
            return
        self.write_pool(4096)
        self.write_pages(gib=4)
        result = self.run_host(GRPC_HOST='10.0.0.1', PARENT_TLS_DIR=str(self.base / 'tls'))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('provision mTLS file', result.stdout + result.stderr)
        self.assertFalse(self.calls.exists(), 'nitro-cli ran')

    def test_deploy_host_checks_the_limits_file_as_utexo_before_any_change(self):
        for path in ('enclave-limits.conf', "/etc/utexo/it's.conf", '/etc/utexo/a b.conf'):
            with self.subTest(path=path):
                self.assert_refused(self.run_host(ENCLAVE_LIMITS_FILE=path),
                                    'ENCLAVE_LIMITS_FILE must be an absolute path')
        # The check runs after the script declares associative arrays, which
        # bash 3 does not have.
        if not bash_expands_empty_arrays():
            return
        # systemd-run runs the command as the user that runs the tests, and records
        # the call.
        unit_calls = self.base / 'systemd-run.calls'
        self.stub('systemd-run', f'''
import os, sys
args = sys.argv[1:]
with open({str(unit_calls)!r}, 'a') as f:
    f.write(' '.join(args) + '\\n')
command = args[args.index('--') + 1:]
os.execvp(command[0], command)
''')
        host = dict(GRPC_HOST='10.0.0.1', PARENT_TLS_DIR=str(self.base / 'tls'))
        # A link to no file counts as a file. Root reads a file of mode 0.
        unreadable = self.base / 'enclave-limits.conf'
        unreadable.write_text('evm_rpc_timeout_secs=21\n')
        unreadable.chmod(0)
        dangling = self.base / 'linked-limits.conf'
        dangling.symlink_to(self.base / 'absent-limits.conf')
        for path in (dangling,) + ((unreadable,) if os.geteuid() else ()):
            with self.subTest(path=path.name):
                result = self.run_host(ENCLAVE_LIMITS_FILE=str(path), **host)
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 1, output)
                self.assertIn(f'user utexo cannot read {path}', output)
                self.assertNotIn('mTLS', output)
                self.assertIn('--property=User=utexo --property=PrivateTmp=yes --property=ProtectHome=yes '
                              f'-- /bin/sh -c test -r "$1" check {path}', unit_calls.read_text())
                self.assertFalse(self.calls.exists(), 'nitro-cli ran')
        # With no file, or with a file that utexo can read, the script goes on
        # to the mTLS files, the next check.
        readable = self.base / 'readable-limits.conf'
        readable.write_text('evm_rpc_timeout_secs=21\n')
        for path in (self.base / 'absent-limits.conf', readable):
            with self.subTest(path=path.name):
                result = self.run_host(ENCLAVE_LIMITS_FILE=str(path), **host)
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 1, output)
                self.assertIn('provision mTLS file', output)
                self.assertNotIn('cannot read', output)
                self.assertFalse(self.calls.exists(), 'nitro-cli ran')

    def test_the_embedded_copy_equals_the_standalone_one(self):
        standalone, embedded = CTL.read_text(), embedded_ctl()
        for name, block in SHARED_BLOCKS.items():
            with self.subTest(block=name):
                ours, theirs = block.search(standalone), block.search(embedded)
                self.assertTrue(ours and theirs, f'{name} block not found')
                self.assertEqual(ours.group(0), theirs.group(0))

    def test_deploy_host_reads_the_allocator_file_with_the_same_function(self):
        # deploy-host.sh has a third copy of file_pool_mib, at the top level.
        # All copies must read memory_mib as the allocator reads it.
        function = re.compile(r'\nfile_pool_mib\(\) \{\n.*?\n\}\n', re.S)
        ours, theirs = function.findall(CTL.read_text()), function.findall(HOST.read_text())
        self.assertEqual(len(ours), 1)
        self.assertEqual(theirs, ours * 2)



class DeployRpcPathTests(unittest.TestCase):
    """deploy-host.sh copies the EVM RPC CA and private path into the release, as utexo reads them."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='deploy-rpc-path-')
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.release = self.base / 'release'
        self.release.mkdir()
        self.calls = self.base / 'calls.log'
        (self.base / 'bin').mkdir()
        self.der = bytes.fromhex((ROOT / 'enclave/tests/fixtures/evm_rpc_tls/ca_a.der.hex').read_text())
        # Keep the real path parser and certificate parser. Only switching the
        # service identity and changing ownership require host privileges.
        for name, body in (('runuser', 'echo "runuser $*" >> "$CALLS"\nshift 3\nexec "$@"\n'),
                           ('chown', 'echo "chown $*" >> "$CALLS"\n')):
            (self.base / 'bin' / name).write_text('#!/bin/sh\n' + body)
            (self.base / 'bin' / name).chmod(0o755)
        self.env_file = self.base / 'enclave-16.env'

    def run_step(self, ca='', path='', kept=None):
        if kept is not None:
            self.env_file.write_text(f'EVM_RPC_PATH_FILE={kept}\n')
        step = re.search(r'# The CA and the private path are files of the release\..*?\n'
                         r'(?=stage 0644 "/etc/utexo/enclave-)', HOST.read_text(), re.S)
        self.assertTrue(step, 'RPC step not found in deploy-host.sh')
        script = step.group(0).replace('/etc/utexo/', f'{self.base}/')
        return subprocess.run(
            ['bash', '-c', 'set -euo pipefail\nlog(){ echo "$*"; }\n' + script
             + 'printf "%s|%s" "$EVM_RPC_TLS_CA_DER_FILE" "$EVM_RPC_PATH_FILE"'],
            env=dict(EVM_RPC_TLS_CA_DER_FILE=ca, EVM_RPC_PATH_FILE=path, REL=str(self.release),
                     RPC_CA_COPY=str(self.base / 'evm-rpc-ca-16.der'), RPC_PATH_COPY=str(self.base / 'evm-rpc-path-16'),
                     ENCLAVE_CID='16', CALLS=str(self.calls), PATH=f"{self.base / 'bin'}:{os.environ['PATH']}"),
            capture_output=True, text=True)

    def test_the_files_go_into_the_release_for_the_service_user(self):
        ca, path = self.base / 'ca.der', self.base / 'path'
        ca.write_bytes(self.der)
        path.write_text('/v2/key\n')
        result = self.run_step(str(ca), str(path))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, f'{self.release}/evm-rpc-ca.der|{self.release}/evm-rpc-path')
        self.assertEqual((self.release / 'evm-rpc-ca.der').read_bytes(), self.der)
        self.assertEqual((self.release / 'evm-rpc-ca.der').stat().st_mode & 0o777, 0o644)
        self.assertEqual((self.release / 'evm-rpc-path').read_text(), '/v2/key\n')
        self.assertEqual((self.release / 'evm-rpc-path').stat().st_mode & 0o777, 0o600)
        calls = self.calls.read_text()
        self.assertIn(f'runuser -u utexo -- realpath -- {ca}', calls)
        self.assertIn(f'runuser -u utexo -- realpath -- {path}', calls)
        self.assertIn('runuser -u utexo -- openssl x509 -inform DER -outform DER', calls)
        self.assertIn(f'chown utexo:utexo {self.release}/.evm-rpc-path', calls)
        self.assertEqual(sorted(p.name for p in self.release.iterdir()), ['evm-rpc-ca.der', 'evm-rpc-path'])

    def test_a_deploy_without_the_variables_keeps_the_files_of_the_release_that_runs(self):
        kept, ca = self.base / 'old-release-path', self.base / 'old-release-ca.der'
        kept.write_text('/v2/key\n')
        ca.write_bytes(self.der)
        self.env_file.write_text(f'EVM_RPC_TLS_CA_DER_FILE={ca}\nEVM_RPC_PATH_FILE={kept}\n')
        result = self.run_step()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'reusing the CA {ca}', result.stderr)
        self.assertIn(f'reusing {kept}', result.stderr)
        self.assertEqual(result.stdout, f'{self.release}/evm-rpc-ca.der|{self.release}/evm-rpc-path')
        self.assertEqual((self.release / 'evm-rpc-path').read_text(), '/v2/key\n')

    def test_files_that_the_release_cannot_use_are_refused(self):
        bad, ca, relative = self.base / 'bad.der', self.base / 'ca.der', self.base / 'relative'
        bad.write_bytes(self.der + b'trailing bytes')
        ca.write_bytes(self.der)
        relative.write_text('v2/key\n')
        for ca_file, path, message in ((str(bad), '', 'must be a DER certificate'),
                                       (str(self.base / 'absent.der'), '', 'must be a DER certificate'),
                                       ('', '', 'EVM_RPC_TLS_CA_DER_FILE is required'),
                                       (str(ca), str(self.base / 'absent'), 'must hold an RPC path that the CLI takes'),
                                       (str(ca), str(relative), 'must hold an RPC path that the CLI takes')):
            with self.subTest(ca=ca_file, path=path):
                result = self.run_step(ca_file, path)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stdout)
                # Only checked bytes reach the names of the release.
                self.assertEqual([p.name for p in self.release.iterdir() if not p.name.startswith('.')],
                                 ['evm-rpc-ca.der'] if ca_file == str(ca) else [])


if __name__ == '__main__':
    unittest.main()
