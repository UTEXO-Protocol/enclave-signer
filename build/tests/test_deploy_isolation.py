"""Run the host deploy script against a fake host; no AWS, root or Nitro needed."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HOST = ROOT / 'deploy/deploy-host.sh'
TLS_FIXTURES = ROOT / 'enclave/tests/fixtures/evm_rpc_tls'


def ca_for_cid(cid):
    fixture = 'ca_a.der.hex' if cid == 16 else 'ca_b.der.hex'
    return bytes.fromhex((TLS_FIXTURES / fixture).read_text())


class DeployIsolationTests(unittest.TestCase):
    def setUp(self):
        # deploy-host.sh reads its inputs only from directories that only their
        # owner can write.
        umask = os.umask(0o022)
        self.addCleanup(os.umask, umask)
        self.tmp = tempfile.TemporaryDirectory(prefix='deploy-isolation-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.bin = self.base / 'bin'
        self.bin.mkdir()
        self.etc = self.base / 'etc'
        self.local = self.base / 'usr/local'
        for folder in ('utexo', 'systemd/system', 'udev/rules.d', 'tmpfiles.d'):
            (self.etc / folder).mkdir(parents=True)
        (self.local / 'bin').mkdir(parents=True)
        self.cluster = self.base / 'artifacts'
        self.cluster.mkdir()
        (self.base / 'run').mkdir()
        self.pool = self.base / 'allocator.yaml'
        self.pool.write_text('---\nmemory_mib: 12288\ncpu_count: 6\n')
        self.pages = self.base / 'pages/hugepages-1048576kB'
        self.pages.mkdir(parents=True)
        (self.pages / 'nr_hugepages').write_text('12\n')
        self.state = self.base / 'state.json'
        self.state.write_text(json.dumps({'enclaves': [], 'parents': []}))
        self.calls = self.base / 'calls.jsonl'
        self.source = self.base / 'source'
        self.source.mkdir()
        self.script = self.base / 'deploy-host.sh'
        # Remap only filesystem roots. All deployment decisions and commands
        # run unchanged, including the installed units and verification code.
        # The vsock guard and the check of the Nitro access need a kernel, so stubs
        # answer them.
        self.script.write_text(HOST.read_text()
                               .replace('/usr/local/lib/utexo/vsock-guard', f'{self.bin}/vsock-guard')
                               .replace('/usr/local/lib/utexo/nitro-access', f'{self.bin}/nitro-access')
                               .replace('/run/utexo-deploy.lock', f'{self.base}/run/utexo-deploy.lock')
                               .replace('/proc/', f'{self.base}/proc/')
                               .replace('/etc/', f'{self.etc}/')
                               .replace('/usr/local/', f'{self.local}/')
                               .replace('st.st_uid != 0', f'st.st_uid != {os.getuid()}'))
        for cid in (16, 18, 20, 24):
            tls = self.etc / f'utexo/tls/{cid}'
            tls.mkdir(parents=True)
            for name in ('server.pem', 'server.key', 'client-ca.pem', 'clients.acl'):
                (tls / name).write_text('fixture\n')
        proxy_env = self.etc / 'nitro_enclaves/vsock-proxy-kms.env'
        proxy_env.parent.mkdir(parents=True)
        proxy_env.write_text('KMS_REGION=eu-central-1\n')
        (self.etc / 'nitro_enclaves/vsock-proxy-evmrpc.env').write_text(
            'EVM_RPC_HOST=rpc.example.test\nEVM_RPC_TLS_PORT=443\n')
        self.openssl = shutil.which('openssl')
        self.assertIsNotNone(self.openssl, 'the host deployment checks certificates with openssl')
        self.env = dict(
            PATH=f'{self.bin}:{os.environ["PATH"]}', FAKE_ROOT=str(self.base),
            REAL_OPENSSL=self.openssl,
            GIT_SHA='a' * 40, BUCKET='fixture', AWS_REGION='eu-central-1',
            CLUSTER_DIR=str(self.cluster), GRPC_HOST='127.0.0.1',
            NITRO_ALLOCATOR_CONFIG=str(self.pool), NITRO_HUGEPAGES_DIR=str(self.pages.parent),
            ENCLAVE_LIMITS_FILE=str(self.base / 'absent-limits'),
        )
        # One dispatcher emulates external host services and records every call.
        stub = self.bin / 'host-tool'
        stub.write_text('''#!/usr/bin/env python3
import json, os, pathlib, shutil, sys
root = pathlib.Path(os.environ['FAKE_ROOT'])
name, args = pathlib.Path(sys.argv[0]).name, sys.argv[1:]
with (root / 'calls.jsonl').open('a') as out:
    out.write(json.dumps([name, args]) + '\\n')
state_file = root / 'state.json'
state = json.loads(state_file.read_text())
def config(cid):
    return dict(line.split('=', 1) for line in
                (root / f'etc/utexo/enclave-{cid}.env').read_text().splitlines())
def write_proc(state):
    # The kernel reports listeners by address family, and the owner's open descriptors by PID.
    proc = root / 'proc'
    shutil.rmtree(proc, ignore_errors=True)
    (proc / 'net').mkdir(parents=True)
    header = '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode'
    tables = {'tcp': [header], 'tcp6': [header]}
    for cid in state['parents']:
        # The parent has descriptors of its own in any case.
        (proc / str(4000 + cid) / 'fd').mkdir(parents=True, exist_ok=True)
        (proc / str(4000 + cid) / 'fd/0').symlink_to('pipe:[1]')
        fds = proc / os.environ.get('PORT_OWNER_PID', str(4000 + cid)) / 'fd'
        fds.mkdir(parents=True, exist_ok=True)
        if os.environ.get('BAD_FD_LINK') == '1':
            (fds / '2').write_text('not a descriptor link')
        for n, base in enumerate((50051, 50061)):
            port = base + (cid - 16) // 2
            family = os.environ.get('LISTENER_TABLE', 'tcp')
            address = '0100007F' if family == 'tcp' else '00000000000000000000000001000000'
            prefix = f'   0: {address}:{port:04X} {"0" * len(address)}:0000 0A 00000000:00000000 00:00000000 00000000 997 0 '
            tables[family].append(prefix + f'{port}0 1')
            if os.environ.get('EXTRA_LISTENER') == '1':
                tables[family].append(prefix + f'{port}1 1')
            (fds / str(3 + n)).symlink_to(f'socket:[{port}0]')
    for family, rows in tables.items():
        table = proc / 'net' / family
        if family == os.environ.get('UNREADABLE_TABLE'):
            table.mkdir()
        elif family == os.environ.get('MALFORMED_TABLE'):
            table.write_text(header + '\\nmalformed socket row\\n')
        elif len(rows) > 1 or family == 'tcp':
            table.write_text('\\n'.join(rows) + '\\n')
def lock_held():
    import fcntl
    try:
        with open(root / 'run/utexo-deploy.lock') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except FileNotFoundError:
        pass
    return False
if name == 'runuser':
    # A process of utexo does not get the deploy lock.
    try:
        os.fstat(8)
        sys.exit('runuser got descriptor 8')
    except OSError:
        pass
    # RUN_AS_USER tells the stubs below which user runs them.
    command = args[args.index('--') + 1:]
    user = args[args.index('-u') + 1]
    # The two accounts share one UID in this fixture. Enforce the read permissions
    # of ubuntu's mode-0600 file when a command names it.
    if command[0] == 'python3' and os.environ.get('UBUNTU_PRIVATE_PATH') in command and user != 'ubuntu':
        sys.exit(77)
    os.execvpe(command[0], command, dict(os.environ, RUN_AS_USER=user))
elif name == 'getent':
    if args == ['group', 'ne']:
        print('ne:x:986:' + os.environ.get('NE_MEMBERS', 'utexo'))
elif name == 'systemd-run':
    # A transient unit with the sandbox of the services runs the check as utexo.
    # It does not see the paths under UNIT_HIDDEN.
    for option in ('--property=User=utexo', '--property=PrivateTmp=yes', '--property=ProtectHome=yes'):
        if option not in args: sys.exit(f'systemd-run without {option}')
    command = args[args.index('--') + 1:]
    hidden = os.environ.get('UNIT_HIDDEN')
    if hidden and any(arg.startswith(hidden) for arg in command): sys.exit(1)
    os.execvpe(command[0], command, dict(os.environ, RUN_AS_USER='utexo'))
elif name == 'flock':
    # As flock(1) on a descriptor: the lock goes with the open file of the caller.
    import fcntl
    try:
        fcntl.flock(int(args[-1]), fcntl.LOCK_EX | (fcntl.LOCK_NB if '-n' in args else 0))
    except BlockingIOError:
        sys.exit(1)
elif name == 'vsock-guard':
    sys.exit(int(os.environ.get('GUARD_RC', '0')))
elif name == 'nitro-access':
    sys.exit(int(os.environ.get('ACCESS_RC', '0')))
elif name == 'aws':
    if args[0] == 's3api':
        if os.environ.get('S3_DENIED') == '1': sys.exit(1)
        if args[1] == 'list-objects-v2':
            exists = os.environ.get('SEED_EXISTS', '1') == '1'
            key = args[args.index('--prefix') + 1]
            print(json.dumps({'Contents': [{'Key': key}] if exists else []}))
        else:
            if os.environ.get('S3_HEAD_DENIED') == '1': sys.exit(1)
            print(json.dumps({'ContentLength': int(os.environ.get('SEED_SIZE', '512'))}))
        sys.exit(0)
    # root downloads the artifacts: a file of utexo can change before root reads it.
    if os.environ.get('RUN_AS_USER'):
        sys.exit(f"{os.environ['RUN_AS_USER']} downloaded {args[2]}")
    shutil.copyfile(root / 'source' / pathlib.Path(args[2]).name, args[3])
    # TAMPER names a download that changes after its checksum was written.
    if pathlib.Path(args[3]).name == os.environ.get('TAMPER'):
        pathlib.Path(args[3]).write_text('changed')
elif name == 'install':
    if '-d' in args:
        dirs = args[1:]
        if '-m' in dirs:
            pos = dirs.index('-m')
            dirs = dirs[:pos] + dirs[pos + 2:]
        for arg in dirs: pathlib.Path(arg).mkdir(parents=True, exist_ok=True)
    else:
        shutil.copyfile(args[-2], args[-1])
        os.chmod(args[-1], int(args[args.index('-m') + 1], 8))
elif name == 'nitro-cli':
    # As root, nitro-cli follows a link that the ne group can put in its log directory.
    if os.environ.get('RUN_AS_USER') != 'utexo':
        sys.exit('root ran nitro-cli')
    if args[0] == 'describe-eif':
        path = pathlib.Path(args[args.index('--eif-path') + 1]).parent / 'PCR.json'
        print(json.dumps({'Measurements': json.loads(path.read_text())}))
    elif args[0] == 'describe-enclaves':
        phase = (root / 'phase').read_text()
        injecting = phase == os.environ.get('INVENTORY_PHASE', 'before-stop')
        if injecting and os.environ.get('LIST_FAILS') == '1': sys.exit(1)
        if injecting and 'RAW_INVENTORY' in os.environ:
            print(os.environ['RAW_INVENTORY'])
            sys.exit(0)
        bad = [json.loads(os.environ['BAD_ENTRY'])] if injecting and 'BAD_ENTRY' in os.environ else []
        print(json.dumps(state['enclaves'] + state.get('stuck', []) + bad))
elif name == 'openssl':
    # Instrument the staged input and then run the real X.509 parser.
    if os.environ.get('RUN_AS_USER') != 'utexo':
        sys.exit('root ran openssl')
    source = os.fstat(0)
    releases = root / 'usr/local/lib/utexo' / os.environ['ENCLAVE_CID']
    if source.st_mode & 0o077 or not any(
            os.path.samestat(source, p.stat()) and not (p.parent / 'evm-rpc-ca.der').exists()
            for p in releases.glob('release-*/.evm-rpc-ca.der')):
        sys.exit('the CA must be private in the target release until checked')
    os.execv(os.environ['REAL_OPENSSL'], ['openssl', *args])
elif name == 'systemctl':
    if args[0] == 'is-active':
        # The first PROXY_UP_CALLS checks find the proxies running.
        count = root / 'is-active.count'
        seen = int(count.read_text()) if count.exists() else 0
        count.write_text(str(seen + 1))
        if os.environ.get('PROXY_DOWN') == '1' or seen >= int(os.environ.get('PROXY_UP_CALLS', '1000')):
            sys.exit(1)
    if args[:2] == ['show', '-P']:
        # ActiveState and MainPID of a unit of a CID, from the state of the host.
        unit = args[3]
        cid = int(unit.split('@')[1].removesuffix('.service'))
        up = (cid in state['parents'] if unit.startswith('utexo-parent@')
              else any(e['EnclaveCID'] == cid for e in state['enclaves']))
        if args[2] == 'MainPID' and os.environ.get('MAINPID_FAILS') == '1': sys.exit(1)
        print(('active' if up else 'inactive') if args[2] == 'ActiveState' else (4000 + cid if up else 0))
        sys.exit(0)
    for unit in args[1:]:
        if '@' not in unit: continue
        cid = int(unit.split('@')[1].removesuffix('.service'))
        # The deploy holds the lock of the host while it stops or starts a unit.
        if args[0] in ('stop', 'restart') and not lock_held():
            (root / 'unlocked').write_text(' '.join(args))
        if args[0] == 'stop':
            if unit.startswith('utexo-parent@'):
                # STOP_FAILS: the parent does not stop.
                if os.environ.get('STOP_FAILS') != '1':
                    state['parents'] = [p for p in state['parents'] if p != cid]
            else:
                (root / 'phase').write_text('after-stop')
                # ENCLAVE_STAYS: the unit stops, and its enclave still runs.
                if os.environ.get('ENCLAVE_STAYS') == '1':
                    state.setdefault('stuck', []).extend(e for e in state['enclaves'] if e['EnclaveCID'] == cid)
                state['enclaves'] = [e for e in state['enclaves'] if e['EnclaveCID'] != cid]
        elif args[0] == 'restart':
            if unit.startswith('utexo-parent@'):
                state['parents'].append(cid)
            else:
                if os.environ.get('START_FAILURE') == '1': sys.exit(1)
                cfg = config(cid)
                pcr = json.loads(pathlib.Path(cfg['PCR_FILE']).read_text())['PCR0']
                entry = {'EnclaveName': f'enclave-{cid}', 'EnclaveID': f'i-fixture-enc{cid}', 'EnclaveCID': cid,
                         'State': os.environ.get('TARGET_STATE', 'RUNNING'),
                         'Measurements': {'PCR0': os.environ.get('TARGET_PCR', pcr)}}
                count = int(os.environ.get('TARGET_COUNT', '1'))
                state['enclaves'] = [e for e in state['enclaves'] if e['EnclaveCID'] != cid]
                state['enclaves'].extend([entry] * count)
                (root / 'phase').write_text('after-start')
    state_file.write_text(json.dumps(state))
    write_proc(state)
elif name == 'pkill':
    state['parents'] = []
    state_file.write_text(json.dumps(state))
''')
        stub.chmod(0o755)
        for name in ('runuser', 'aws', 'install', 'nitro-cli', 'systemctl', 'systemd-run', 'flock',
                     'pkill', 'openssl', 'getent', 'usermod', 'groupadd', 'udevadm',
                     'systemd-tmpfiles', 'sleep', 'chown', 'vsock-guard', 'nitro-access'):
            (self.bin / name).symlink_to(stub)

    def deploy(self, cid=18, role='burn', sha='a' * 40, umask=None, sums_omit=None, sums_extra='',
               **extra):
        files = {
            f'utexo-bridge-enclave-{role}.eif': f'image-{role}-{sha}',
            'utexo-bridge-parent': f'parent-{sha}',
            'utexo-bridge-parent-cli': f'cli-{sha}',
            'PCR.json': json.dumps({'PCR0': f'pcr-{role}-{sha}'}),
            'IMAGE-ENV.json': '{}',
        }
        digest = lambda value: hashlib.sha256(value.encode()).hexdigest()
        files['SHA256SUMS'] = digest(files[f'utexo-bridge-enclave-{role}.eif']) + '  image.eif\n'
        files['HOST-SHA256SUMS'] = ''.join(
            f'{digest(files[name])}  {name}\n'
            for name in ('utexo-bridge-parent', 'utexo-bridge-parent-cli') if name != sums_omit) + sums_extra
        for name, data in files.items():
            (self.source / name).write_text(data)
        ca, path = self.base / f'ca-{cid}', self.base / f'path-{cid}'
        ca.write_bytes(ca_for_cid(cid))
        path.write_text(f'/private/provider-{cid}')
        if role == 'mint':
            defaults = dict(
                KMS_KEY_ARN='arn:aws:kms:eu-central-1:123456789012:key/12345678-1234-1234-1234-123456789012',
                KMS_REGION='eu-central-1', KMS_SEED_ID='fixture-mint',
                KMS_S3_BUCKET='fixture-seeds', KMS_S3_KEY='mint/seed.kms',
                KMS_EXPECTED_EVM_ADDRESS='0x' + '11' * 20,
            )
            extra = dict(defaults, **extra)
        command = ['bash', str(self.script)]
        if umask is not None:
            command = ['bash', '-c', 'umask "$1"; exec bash "$2"', 'deploy-test',
                       umask, str(self.script)]
        env = dict(self.env, ENCLAVE_CID=str(cid), SIGNER_ROLE=role, GIT_SHA=sha,
                   EVM_RPC_TLS_CA_DER_FILE=str(ca), EVM_RPC_PATH_FILE=str(path))
        (self.base / 'is-active.count').unlink(missing_ok=True)
        (self.base / 'phase').write_text('before-stop')
        result = subprocess.run(command, text=True, capture_output=True, timeout=60,
                                env=dict(env, **extra))
        unlocked = self.base / 'unlocked'
        self.assertFalse(unlocked.exists(), unlocked.exists() and unlocked.read_text())
        return result

    def assert_success(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def config(self, cid):
        return dict(line.split('=', 1) for line in
                    (self.etc / f'utexo/enclave-{cid}.env').read_text().splitlines())

    def calls_made(self):
        return [json.loads(line) for line in self.calls.read_text().splitlines()]

    def etc_files(self):
        return {p: p.read_bytes() for p in (self.etc / 'utexo').iterdir() if p.is_file()}

    def snapshots(self):
        return {p: p.read_bytes() for folder in (self.etc, self.local, self.cluster)
                for p in folder.rglob('*') if p.is_file()}

    def test_mixed_roles_and_releases_preserve_every_peer_file_and_parent(self):
        # Existing template-based deployments must also keep their next-boot
        # settings and wrappers when a different CID is migrated.
        legacy = [self.etc / 'utexo/enclave.env', self.etc / 'utexo/evm-rpc-path',
                  self.local / 'bin/utexo-enclave-ctl.sh',
                  self.local / 'bin/utexo-parent-ctl.sh',
                  self.etc / 'systemd/system/utexo-enclave@.service',
                  self.etc / 'systemd/system/utexo-parent@.service']
        for p in legacy:
            p.write_text('legacy peer configuration\n')
        self.state.write_text(json.dumps({
            'enclaves': [{'EnclaveName': 'enclave-20', 'EnclaveID': 'i-fixture-enc20', 'EnclaveCID': 20,
                          'State': 'RUNNING',
                          'Measurements': {'PCR0': 'legacy-peer-pcr'}}],
            'parents': [20]}))
        self.assert_success(self.deploy(16, 'mint'))
        before = self.snapshots()
        self.calls.write_text('')
        self.assert_success(self.deploy(18, 'burn', sha='b' * 40))
        for path, content in before.items():
            self.assertEqual(path.read_bytes(), content, str(path))
        self.assertEqual(sorted(json.loads(self.state.read_text())['parents']), [16, 18, 20])
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertFalse(any(name == 'pkill' for name, _ in calls))
        for name, args in calls:
            if name == 'systemctl':
                self.assertFalse(any('@16' in arg or '@20' in arg for arg in args), args)
        for cid, role in ((16, 'mint'), (18, 'burn')):
            cfg = self.config(cid)
            self.assertEqual(cfg['SIGNER_ROLE'], role)
            self.assertEqual(Path(cfg['RELEASE_DIR']).parent, self.local / f'lib/utexo/{cid}')
            self.assertEqual(cfg['EIF'], f"{cfg['RELEASE_DIR']}/utexo-bridge-enclave.eif")
            self.assertTrue(Path(cfg['EIF']).read_text().startswith(f'image-{role}-'))
            self.assertEqual(Path(cfg['EVM_RPC_PATH_FILE']).read_text(), f'/private/provider-{cid}')
            self.assertEqual(Path(cfg['EVM_RPC_TLS_CA_DER_FILE']).read_bytes(), ca_for_cid(cid))
            for service in ('enclave', 'parent'):
                unit = self.etc / f'systemd/system/utexo-{service}@{cid}.service'
                self.assertIn(f'{self.local}/lib/utexo/%i/utexo-{service}-ctl.sh', unit.read_text())
        peer = {p: data for p, data in self.snapshots().items()
                if 'enclave-18' in str(p) or '/18/' in str(p) or '@18.' in str(p)}
        self.assert_success(self.deploy(16, 'mint', sha='c' * 40))
        for path, content in peer.items():
            self.assertEqual(path.read_bytes(), content, str(path))
        self.assertEqual(sorted(json.loads(self.state.read_text())['parents']), [16, 18, 20])

    def test_a_host_that_host_prep_did_not_prepare_is_refused_before_any_change(self):
        self.assert_success(self.deploy(16, 'mint'))
        before, state = self.snapshots(), self.state.read_bytes()
        for settings, message in (({'GUARD_RC': '1'}, 'the vsock guard does not run'),
                                  ({'ACCESS_RC': '1'}, 'users other than root and utexo can use the Nitro device'),
                                  ({'NE_MEMBERS': ''}, 'user utexo is missing or not in group ne'),
                                  ({'NE_MEMBERS': 'ubuntu,utexo2'}, 'not in group ne')):
            with self.subTest(settings=settings):
                self.calls.write_text('')
                result = self.deploy(18, **settings)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(message, result.stdout + result.stderr)
                self.assertEqual(self.snapshots(), before)
                self.assertEqual(self.state.read_bytes(), state)
                calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
                self.assertEqual([name for name, _ in calls
                                  if name not in ('getent', 'vsock-guard', 'nitro-access')], [])

    def test_a_cluster_dir_that_the_services_cannot_read_is_refused(self):
        # The units run with ProtectHome=yes.
        for cluster in ('/home/ubuntu/tee', '/root/tee', '/run/user/1000/tee', '/home',
                        '/var/lib/../../home/ubuntu/tee'):
            with self.subTest(cluster=cluster):
                result = self.deploy(CLUSTER_DIR=cluster)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('CLUSTER_DIR must not be under /home, /root or /run/user', result.stderr)
                self.assertFalse(self.calls.exists())

    def test_the_rpc_files_are_files_of_the_release(self):
        # Copies of the earlier layout, which a deploy that passes removes.
        legacy = [self.etc / 'utexo/evm-rpc-ca-16.der', self.etc / 'utexo/evm-rpc-path-16']
        for path in legacy:
            path.write_text('earlier layout')
        self.assert_success(self.deploy(16))
        first = self.config(16)
        release = Path(first['RELEASE_DIR'])
        self.assertEqual(first['EVM_RPC_TLS_CA_DER_FILE'], str(release / 'evm-rpc-ca.der'))
        self.assertEqual(first['EVM_RPC_PATH_FILE'], str(release / 'evm-rpc-path'))
        self.assertEqual((release / 'evm-rpc-ca.der').stat().st_mode & 0o777, 0o644)
        # Root owns the private path, and utexo reads it through its group.
        self.assertEqual((release / 'evm-rpc-path').stat().st_mode & 0o777, 0o640)
        self.assertEqual([p.exists() for p in legacy], [False, False])
        calls = self.calls_made()
        for source in (self.base / 'ca-16', self.base / 'path-16'):
            readers = [args[args.index('-u') + 1] for name, args in calls if name == 'runuser'
                       and 'python3' in args and str(source) in args]
            self.assertEqual(readers, ['utexo'])
        self.assertTrue(any(name == 'openssl' for name, args in calls))
        self.assertIn(['chown', ['root:utexo', str(release / '.evm-rpc-path')]], calls)
        # A deploy without EVM_RPC_PATH_FILE copies the path of the release that runs.
        self.calls.write_text('')
        result = self.deploy(16, EVM_RPC_PATH_FILE='')
        self.assert_success(result)
        self.assertIn(f'reusing {release}/evm-rpc-path', result.stderr)
        second = Path(self.config(16)['EVM_RPC_PATH_FILE'])
        self.assertEqual(second.parent, Path(self.config(16)['RELEASE_DIR']))
        self.assertEqual(second.read_text(), '/private/provider-16')
        self.assertEqual(second.stat().st_mode & 0o777, 0o640)

    def test_debug_deploy_allows_peers_with_different_measurements(self):
        self.assert_success(self.deploy(16, 'mint'))
        self.assert_success(self.deploy(18, ENCLAVE_DEBUG_MODE='1', TARGET_PCR='0' * 96))
        self.assertEqual(sorted(json.loads(self.state.read_text())['parents']), [16, 18])

    def test_restrictive_umask_keeps_control_directories_traversable(self):
        # Use the real install command so intermediate-directory permissions
        # follow the host's filesystem behavior rather than the tool stub.
        (self.bin / 'install').unlink()
        # The developer machine need not have a utexo user or root access.
        # Only omit ownership switches; preserve real mode/umask handling.
        (self.bin / 'install').write_text(
            '#!/usr/bin/env python3\nimport os, sys\n'
            'args = iter(sys.argv[1:]); kept = []\n'
            'for arg in args:\n'
            '    if arg in ("-o", "-g"): next(args)\n'
            '    else: kept.append(arg)\n'
            f'os.execv({shutil.which("install")!r}, ["install"] + kept)\n')
        (self.bin / 'install').chmod(0o755)
        (self.local / 'lib').mkdir(mode=0o755)
        self.assert_success(self.deploy(18, umask='077'))
        release = Path(self.config(18)['RELEASE_DIR'])
        for directory in (self.local / 'lib', self.local / 'lib/utexo',
                          self.local / 'lib/utexo/18', release):
            self.assertEqual(directory.stat().st_mode & 0o005, 0o005, str(directory))
        self.assertEqual((release / 'PCR.json').stat().st_mode & 0o777, 0o644)
        self.assertEqual((release / 'utexo-bridge-parent').stat().st_mode & 0o777, 0o755)
        # The units and the metrics probe read the env files as utexo.
        for name in ('parent-18.env', 'enclave-18.env'):
            self.assertEqual((self.etc / 'utexo' / name).stat().st_mode & 0o777, 0o644, name)

    def test_parent_profile_is_written_for_only_the_selected_cid(self):
        self.assert_success(self.deploy(16, 'mint'))
        peer = self.etc / 'utexo/parent-16.env'
        before = peer.read_bytes()
        self.assertIn(b'GRPC_REQUEST_TIMEOUT_SECS=120\n', before)
        self.assertIn(b'GRPC_MAX_CONCURRENT_SIGN=8\n', before)
        profile = dict(line.split('=', 1) for line in
                       (ROOT / 'deploy/profiles/burn-small-host.env').read_text().splitlines()
                       if line and not line.startswith('#'))
        self.assert_success(self.deploy(18, **profile))
        self.assertEqual(self.config(18)['ENCLAVE_CPU_COUNT'], '2')
        self.assertEqual(self.config(18)['ENCLAVE_MEMORY'], '4096')
        self.assertEqual(peer.read_bytes(), before)
        parent = (self.etc / 'utexo/parent-18.env').read_text()
        self.assertIn('GRPC_REQUEST_TIMEOUT_SECS=120\n', parent)
        self.assertIn('GRPC_MAX_CONCURRENT_SIGN=4\n', parent)

    def test_invalid_parent_timeout_fails_before_host_changes(self):
        before = self.snapshots()
        for name in ('GRPC_REQUEST_TIMEOUT_SECS', 'GRPC_MAX_CONCURRENT_SIGN'):
            for value in ('', '0', '0335', '-1', '1.5', '335s', '10000000',
                          '335\nGRPC_HOST=0.0.0.0'):
                with self.subTest(name=name, value=value):
                    result = self.deploy(**{name: value})
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f'{name} must be', result.stderr)
                    self.assertEqual(self.snapshots(), before)
                    self.assertFalse(self.calls.exists())

    def test_invalid_target_never_starts_its_parent_or_stops_a_peer(self):
        self.assert_success(self.deploy(16, 'mint'))
        for mode in ({'TARGET_COUNT': '0'}, {'TARGET_COUNT': '2'},
                     {'TARGET_STATE': 'STOPPED'}, {'TARGET_PCR': 'wrong'},
                     {'START_FAILURE': '1'},
                     {'ENCLAVE_DEBUG_MODE': '1', 'TARGET_COUNT': '0'},
                     {'ENCLAVE_DEBUG_MODE': '1', 'TARGET_COUNT': '2'},
                     {'ENCLAVE_DEBUG_MODE': '1', 'TARGET_STATE': 'STOPPED'}):
            with self.subTest(mode=mode):
                result = self.deploy(18, **mode)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(json.loads(self.state.read_text())['parents'], [16])

    def assert_mint_rejected_without_mutation(self, message, **extra):
        before = self.snapshots()
        state = self.state.read_bytes()
        self.calls.write_text('')
        result = self.deploy(24, 'mint', **extra)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(message, result.stdout + result.stderr)
        self.assertEqual(self.snapshots(), before)
        self.assertEqual(self.state.read_bytes(), state)
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        for name, args in calls:
            self.assertFalse(name == 'systemctl' and args[0] in ('stop', 'restart', 'start'), calls)
            self.assertFalse(name == 'aws' and args[0] != 's3api', calls)
            self.assertNotIn(name, ('install', 'usermod', 'groupadd', 'chown'), calls)

    def test_mint_requires_all_custody_fields_before_changing_a_live_host(self):
        self.assert_success(self.deploy(18))
        for name in ('KMS_KEY_ARN', 'KMS_REGION', 'KMS_SEED_ID', 'KMS_S3_BUCKET', 'KMS_S3_KEY'):
            with self.subTest(name=name):
                self.assert_mint_rejected_without_mutation(name, **{name: ''})

    def test_mint_recovery_requires_approved_pin(self):
        for pin in ('', '0x' + '00' * 20, '0x123', '0x' + '11' * 20 + '\n'):
            self.assert_mint_rejected_without_mutation('recovery requires', KMS_EXPECTED_EVM_ADDRESS=pin)

    def test_invalid_custody_values_are_rejected(self):
        for name, value in (
            ('KMS_REGION', 'eu-west-1'),
            ('KMS_KEY_ARN', 'arn:aws:kms:eu-central-1:123456789012:alias/test'),
            ('KMS_SEED_ID', 'bad\nSIGNER_ROLE=burn'),
            ('KMS_S3_KEY', 'seed$(touch /tmp/unexpected)'),
            ('KMS_S3_BUCKET', 'bad bucket'),
            ('MINT_MODE', 'automatic'),
        ):
            self.assert_mint_rejected_without_mutation('', **{name: value})

    def test_mint_checks_proxy_and_read_only_storage_prerequisites(self):
        for settings, message in (
            ({'PROXY_DOWN': '1'}, 'KMS proxy'),
            ({'S3_DENIED': '1'}, 'cannot inspect seed'),
            ({'SEED_EXISTS': '0'}, 'recovery seed object is absent'),
            ({'S3_HEAD_DENIED': '1'}, 'not readable'),
            ({'SEED_SIZE': '0'}, 'invalid ciphertext size'),
            ({'SEED_SIZE': '6145'}, 'invalid ciphertext size'),
            ({'MINT_MODE': 'bootstrap', 'KMS_EXPECTED_EVM_ADDRESS': ''}, 'seed object exists'),
            ({'MINT_MODE': 'bootstrap'}, 'bootstrap requires an empty address'),
        ):
            with self.subTest(settings=settings):
                self.assert_mint_rejected_without_mutation(message, **settings)

    def test_mint_cid24_bootstrap_and_recovery_preserve_burn_and_write_custody_config(self):
        self.assert_success(self.deploy(16, 'burn'))
        burn = self.etc / 'utexo/parent-16.env'
        before = burn.read_bytes()
        self.assertNotIn(b'KMS_', before)
        self.assert_success(self.deploy(24, 'mint', MINT_MODE='bootstrap',
                                       KMS_EXPECTED_EVM_ADDRESS='', SEED_EXISTS='0'))
        cfg = self.config(24)
        self.assertEqual(cfg['KMS_EXPECTED_EVM_ADDRESS'], '')
        parent = (self.etc / 'utexo/parent-24.env').read_text()
        for line in ('GRPC_PORT=50055', 'HEALTH_PORT=50065', 'AWS_REGION=eu-central-1',
                     'KMS_SEED_ID=fixture-mint', 'KMS_S3_BUCKET=fixture-seeds',
                     'KMS_S3_KEY=mint/seed.kms', 'KMS_ALLOWED_CIDS=24'):
            self.assertIn(line + '\n', parent)
        self.assert_success(self.deploy(24, 'mint'))
        self.assertEqual(self.config(24)['KMS_EXPECTED_EVM_ADDRESS'], '0x' + '11' * 20)
        self.assertEqual(burn.read_bytes(), before)
        self.assertEqual(sorted(json.loads(self.state.read_text())['parents']), [16, 24])
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        for name, args in calls:
            if name == 'aws' and args[0] != 's3':
                self.assertEqual(args[0], 's3api')
                self.assertIn(args[1], ('list-objects-v2', 'head-object'))

    def test_second_mint_broker_is_rejected_before_peer_is_changed(self):
        self.assert_success(self.deploy(16, 'mint'))
        self.assert_mint_rejected_without_mutation('one Mint per host')

    def test_burn_rejects_custody_configuration(self):
        result = self.deploy(KMS_S3_BUCKET='fixture-seeds')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('burn deployment must not', result.stderr)
        self.assertFalse(self.calls.exists())

    def write_mint_config(self):
        cfg = self.base / 'mint.json'
        data = dict(signer_role='mint', enclave_cid=24, settings=dict(
            KMS_KEY_ARN='arn:aws:kms:eu-central-1:123456789012:key/12345678-1234-1234-1234-123456789012',
            KMS_REGION='eu-central-1', KMS_SEED_ID='from-json',
            KMS_EXPECTED_EVM_ADDRESS='0x' + '22' * 20,
            KMS_S3_BUCKET='json-seeds', KMS_S3_KEY='mint/json.kms'))
        cfg.write_text(json.dumps(data))
        cfg.chmod(0o600)
        return cfg, data

    def test_json_config_reaches_both_enclave_and_parent(self):
        cfg, _ = self.write_mint_config()
        self.assert_success(self.deploy(24, 'mint', DEPLOY_CONFIG_FILE=str(cfg)))
        self.assertEqual(self.config(24)['KMS_SEED_ID'], 'from-json')
        parent = (self.etc / 'utexo/parent-24.env').read_text()
        self.assertIn('KMS_SEED_ID=from-json\n', parent)
        self.assertIn('KMS_S3_KEY=mint/json.kms\n', parent)

    def test_json_cannot_retarget_deploy_or_execute_shell(self):
        for mutation in ('role', 'cid', 'unknown', 'shell', 'writable', 'missing', 'duplicate'):
            cfg, data = self.write_mint_config()
            if mutation == 'role': data['signer_role'] = 'burn'
            if mutation == 'cid': data['enclave_cid'] = 16
            if mutation == 'unknown': data['settings']['GIT_SHA'] = 'b' * 40
            if mutation == 'shell': data['settings']['KMS_SEED_ID'] = '$(id)'
            if mutation == 'missing': del data['settings']['KMS_KEY_ARN']
            cfg.write_text(json.dumps(data))
            if mutation == 'writable': cfg.chmod(0o666)
            if mutation == 'duplicate': cfg.write_text('{"signer_role":"mint","signer_role":"burn"}')
            self.assert_mint_rejected_without_mutation('', DEPLOY_CONFIG_FILE=str(cfg))

    def test_each_config_setting_is_read_and_the_doc_sample_passes(self):
        script = HOST.read_text()
        allowed = set(re.findall(r"'([A-Z0-9_]+)'", re.search(r'allowed = \{(.*?)\}', script, re.S)[1]))
        self.assertEqual(sorted(n for n in allowed if not re.search(rf'\$\{{?{n}\b', script)), [])
        sample = re.search(r'```json\n(.*?)\n```', (ROOT / 'docs/mint-release.md').read_text(), re.S)[1]
        self.assertEqual(sorted(set(json.loads(sample)['settings']) - allowed), [])

    def test_the_units_run_a_root_owned_release_outside_the_cluster_dir(self):
        self.assert_success(self.deploy(18, 'burn'))
        control, config, sha = self.local / 'lib/utexo/18', self.config(18), 'a' * 40
        release = Path(config['RELEASE_DIR'])
        self.assertEqual(release.parent, control)
        self.assertTrue(release.name.startswith(f'release-{sha[:12]}-burn.'), release.name)
        for key, name in (('EIF', 'utexo-bridge-enclave.eif'), ('CLI', 'utexo-bridge-parent-cli'),
                          ('PCR_FILE', 'PCR.json'), ('IMAGE_ENV', 'IMAGE-ENV.json')):
            self.assertEqual(config[key], str(release / name))
        self.assertEqual((release / 'utexo-bridge-enclave.eif').read_text(), f'image-burn-{sha}')
        self.assertEqual((release / 'utexo-bridge-parent-cli').read_text(), f'cli-{sha}')
        self.assertEqual((release / 'utexo-bridge-parent').read_text(), f'parent-{sha}')
        self.assertTrue(os.access(release / 'utexo-bridge-parent', os.X_OK))
        # The parent runs the release of the enclave env.
        self.assertIn(f'RELEASE_DIR={release}\n', (self.etc / 'utexo/parent-18.env').read_text())
        self.assertIn('exec "$RELEASE_DIR/utexo-bridge-parent"', (control / 'utexo-parent-ctl.sh').read_text())
        # root downloaded each file into the release, and none into the cluster dir.
        downloads = [args for name, args in self.calls_made() if name == 'aws' and args[:2] == ['s3', 'cp']]
        self.assertEqual(sorted(Path(args[3]).relative_to(release).as_posix() for args in downloads),
                         sorted(['utexo-bridge-enclave.eif', 'PCR.json', 'IMAGE-ENV.json', 'SHA256SUMS.eif',
                                 'HOST-SHA256SUMS', 'utexo-bridge-parent', 'utexo-bridge-parent-cli']))
        self.assertEqual(list((self.cluster / f'enclave-18/{sha}/rgb-burn').iterdir()), [])
        # Only root can open the lock file of the deploys of the host.
        self.assertEqual((self.base / 'run/utexo-deploy.lock').stat().st_mode & 0o777, 0o600)
        # The enclave unit reads only the env file of its release.
        unit = (ROOT / 'deploy/systemd/utexo-enclave@.service').read_text().splitlines()
        self.assertEqual([line for line in unit if line.startswith('EnvironmentFile=')],
                         ['EnvironmentFile=/etc/utexo/enclave-%i.env'])
        # Each file was written whole under a new name, and renamed over the old one.
        self.assertEqual([p for p in self.base.rglob('.*.??????')], [])
        # host-prep-vsock.sh owns the device rule and the runtime directory of nitro-cli.
        self.assertEqual(list((self.etc / 'udev/rules.d').iterdir()), [])
        self.assertEqual(list((self.etc / 'tmpfiles.d').iterdir()), [])

    def test_a_deploy_moves_the_units_to_its_release_and_removes_the_old_one(self):
        self.assert_success(self.deploy(18, 'burn'))
        old = Path(self.config(18)['RELEASE_DIR'])
        self.assert_success(self.deploy(18, 'burn', sha='b' * 40))
        new = Path(self.config(18)['RELEASE_DIR'])
        self.assertNotEqual(new, old)
        self.assertEqual(sorted((self.local / 'lib/utexo/18').glob('release-*')), [new])
        self.assertEqual((new / 'utexo-bridge-parent').read_text(), 'parent-' + 'b' * 40)
        self.assertIn(f'RELEASE_DIR={new}\n', (self.etc / 'utexo/parent-18.env').read_text())

    def test_a_release_that_fails_its_checks_leaves_the_env_files_and_goes(self):
        self.assert_success(self.deploy(18, 'burn'))
        control = self.local / 'lib/utexo/18'
        release = Path(self.config(18)['RELEASE_DIR'])
        env, files = self.etc_files(), {p.name: p.read_bytes() for p in release.iterdir()}
        twice = hashlib.sha256(('parent-' + 'b' * 40).encode()).hexdigest() + '  utexo-bridge-parent\n'
        for settings, message in (
                ({'TAMPER': 'utexo-bridge-parent'}, 'host binary sha mismatch (utexo-bridge-parent:'),
                ({'TAMPER': 'utexo-bridge-parent-cli'}, 'host binary sha mismatch (utexo-bridge-parent-cli:'),
                ({'TAMPER': 'utexo-bridge-enclave.eif'}, 'EIF sha mismatch'),
                ({'sums_omit': 'utexo-bridge-parent'}, 'HOST-SHA256SUMS must list utexo-bridge-parent once'),
                ({'sums_omit': 'utexo-bridge-parent-cli'}, 'HOST-SHA256SUMS must list utexo-bridge-parent-cli once'),
                ({'sums_extra': twice}, 'HOST-SHA256SUMS must list utexo-bridge-parent once'),
                ({'TARGET_PCR': 'wrong'}, 'runtime PCR0 mismatch')):
            with self.subTest(settings=settings):
                result = self.deploy(18, 'burn', sha='b' * 40, **settings)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(message, result.stdout + result.stderr)
                if 'TARGET_PCR' in settings:
                    # The enclave env names the new release, which stays with it.
                    self.assertEqual(len(list(control.glob('release-*'))), 2)
                    self.assertTrue(Path(self.config(18)['RELEASE_DIR']).is_dir())
                    continue
                self.assertEqual(self.etc_files(), env)
                self.assertEqual(sorted(control.glob('release-*')), [release])
                self.assertEqual({p.name: p.read_bytes() for p in release.iterdir()}, files)

    def test_root_hashes_only_the_programs_of_the_host_checksums(self):
        # Records of other files do not count, so they need not match.
        outside = self.base / 'outside'
        outside.write_text('outside the release')
        self.assert_success(self.deploy(18, 'burn', sums_extra=f'{"0" * 64}  {outside}\n'
                                                               f'{"1" * 64}  ../../etc/shadow\n'))

    def test_a_deploy_is_refused_while_another_runs_on_the_host(self):
        self.assert_success(self.deploy(18, 'burn'))
        before, state = self.snapshots(), self.state.read_bytes()
        tree = sorted(self.cluster.rglob('*'))
        with open(self.base / 'run/utexo-deploy.lock') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            # Also a Mint deploy of another CID: it checks the broker only under the lock.
            for cid, role in ((18, 'burn'), (20, 'burn'), (24, 'mint')):
                with self.subTest(cid=cid):
                    self.calls.write_text('')
                    result = self.deploy(cid, role, sha='b' * 40)
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn('another deploy runs on this host', result.stdout + result.stderr)
                    self.assertFalse([args for name, args in self.calls_made() if name in ('aws', 'install')
                                      or name == 'systemctl' and args[0] != 'is-active'])
                    self.assertEqual(self.snapshots(), before)
                    self.assertEqual(self.state.read_bytes(), state)
                    self.assertEqual(sorted(self.cluster.rglob('*')), tree)

    def test_rpc_files_that_the_release_cannot_use_stop_the_deploy_before_the_enclave_stops(self):
        self.assert_success(self.deploy(18, 'burn'))
        control = self.local / 'lib/utexo/18'
        env, state, release = self.etc_files(), self.state.read_bytes(), sorted(control.glob('release-*'))
        bad = self.base / 'bad.der'
        bad.write_text('not a certificate')
        # Also a CA at the path of the copy of the earlier layout.
        old_copy = self.etc / 'utexo/evm-rpc-ca-18.der'
        # utexo reads the path file; the user of the tests stands in for it.
        unreadable = self.base / 'unreadable-path'
        unreadable.write_text('/v2/key\n')
        unreadable.chmod(0)
        cases = [({'EVM_RPC_TLS_CA_DER_FILE': str(self.base / 'absent.der')}, 'must be a DER certificate'),
                 ({'EVM_RPC_TLS_CA_DER_FILE': str(bad)}, 'must be a DER certificate'),
                 ({'EVM_RPC_TLS_CA_DER_FILE': str(old_copy)}, 'must be a DER certificate'),
                 ({'EVM_RPC_PATH_FILE': str(unreadable)}, 'must hold an RPC path that the CLI takes')]
        for settings, message in cases:
            if os.geteuid() == 0 and settings.get('EVM_RPC_PATH_FILE'):
                continue
            with self.subTest(settings=settings):
                old_copy.write_text('not a certificate')
                env = self.etc_files()
                self.calls.write_text('')
                result = self.deploy(18, 'burn', sha='b' * 40, **settings)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(message, result.stdout + result.stderr)
                self.assertFalse([args for name, args in self.calls_made()
                                  if name == 'systemctl' and args[0] in ('stop', 'restart')])
                self.assertEqual(self.state.read_bytes(), state)
                self.assertEqual(self.etc_files(), env)
                self.assertEqual(sorted(control.glob('release-*')), release)
                self.assertEqual([p for p in self.base.rglob('.*.??????')], [])

    def test_the_proxies_are_checked_before_any_change_and_before_the_enclave_stops(self):
        (self.etc / 'nitro_enclaves/vsock-proxy-evmrpc.env').write_text(
            'EVM_RPC_HOST=rpc.example.test\nEVM_RPC_TLS_PORT=443\n')
        self.assert_success(self.deploy(18, 'burn'))
        before, state = self.snapshots(), self.state.read_bytes()
        release = Path(self.config(18)['RELEASE_DIR'])
        # The proxy stops before the deploy, or while it downloads.
        for up in (0, 1):
            with self.subTest(up=up):
                self.calls.write_text('')
                result = self.deploy(18, 'burn', sha='b' * 40, PROXY_UP_CALLS=str(up))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('CID 18 needs vsock-proxy-evmrpc.service, which does not run',
                              result.stdout + result.stderr)
                calls = self.calls_made()
                self.assertEqual(any(name == 'aws' for name, _ in calls), up == 1)
                self.assertFalse([args for name, args in calls if name == 'systemctl' and args[0] in ('stop', 'restart')])
                self.assertEqual(self.state.read_bytes(), state)
                self.assertEqual(self.snapshots(), before)
                self.assertEqual(sorted((self.local / 'lib/utexo/18').glob('release-*')), [release])

    def test_paths_that_the_units_do_not_see_are_refused_before_any_change(self):
        hidden = self.base / 'hidden'
        (hidden / 'tls/18').mkdir(parents=True)
        for name in ('server.pem', 'server.key', 'client-ca.pem', 'clients.acl'):
            (hidden / 'tls/18' / name).write_text('fixture\n')
        limits = hidden / 'limits.conf'
        limits.write_text('evm_rpc_timeout_secs=21\n')
        for settings, message in (
                ({'ENCLAVE_LIMITS_FILE': str(limits)}, f'user utexo cannot read {limits} in the units'),
                ({'PARENT_TLS_DIR': str(hidden / 'tls')}, 'provision mTLS file'),
                ({'CLUSTER_DIR': str(hidden / 'cluster')}, 'the parent unit cannot enter')):
            with self.subTest(settings=settings):
                before = self.snapshots()
                self.calls.write_text('')
                result = self.deploy(18, UNIT_HIDDEN=str(hidden), **settings)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(message, result.stdout + result.stderr)
                calls = self.calls_made()
                self.assertFalse([name for name, args in calls if name in ('aws', 'install')
                                  or name == 'systemctl' and args[0] != 'is-active'])
                self.assertEqual(self.snapshots(), before)
                # The check ran in a unit with the sandbox of the services.
                self.assertIn(['--quiet', '--wait', '--pipe', '--collect', '--property=User=utexo',
                               '--property=PrivateTmp=yes', '--property=ProtectHome=yes', '--'],
                              [args[:8] for name, args in calls if name == 'systemd-run'])

    def test_the_evm_rpc_values_are_data_of_a_root_owned_file(self):
        env = self.etc / 'nitro_enclaves/vsock-proxy-evmrpc.env'
        marker = self.base / 'sourced'
        # Only the two values count: the deploy never runs the file as shell code.
        env.write_text(f'EVM_RPC_HOST=rpc.example.test\nEVM_RPC_TLS_PORT=8443\nOTHER=$(touch {marker})\n')
        self.assert_success(self.deploy(18))
        self.assertFalse(marker.exists())
        cfg = self.config(18)
        self.assertEqual((cfg['EVM_RPC_HOST'], cfg['EVM_RPC_TLS_PORT']), ('rpc.example.test', '8443'))
        unrelated = lambda: {p: data for p, data in self.snapshots().items() if 'nitro_enclaves' not in str(p)}
        before = unrelated()
        target = self.base / 'elsewhere.env'
        target.write_text('EVM_RPC_HOST=rpc.example.test\nEVM_RPC_TLS_PORT=443\n')
        for case, content, mode in (
                ('shell syntax', f'EVM_RPC_HOST=$(touch {marker})\nEVM_RPC_TLS_PORT=443\n', 0o644),
                ('no port', 'EVM_RPC_HOST=rpc.example.test\n', 0o644),
                ('quotes', 'EVM_RPC_HOST="rpc.example.test"\nEVM_RPC_TLS_PORT=443\n', 0o644),
                ('a port out of range', 'EVM_RPC_HOST=rpc.example.test\nEVM_RPC_TLS_PORT=70000\n', 0o644),
                ('a trailing dot', 'EVM_RPC_HOST=rpc.example.test.\nEVM_RPC_TLS_PORT=443\n', 0o644),
                ('an IP literal', 'EVM_RPC_HOST=10.0.0.1\nEVM_RPC_TLS_PORT=443\n', 0o644),
                ('an underscore', 'EVM_RPC_HOST=rpc_1.example.test\nEVM_RPC_TLS_PORT=443\n', 0o644),
                ('a label that starts with a hyphen', 'EVM_RPC_HOST=-rpc.example.test\nEVM_RPC_TLS_PORT=443\n', 0o644),
                ('a label over the limit', 'EVM_RPC_HOST=' + 'a' * 64 + '.test\nEVM_RPC_TLS_PORT=443\n', 0o644),
                ('group-writable', 'EVM_RPC_HOST=rpc.example.test\nEVM_RPC_TLS_PORT=443\n', 0o664),
                ('a link', None, None)):
            with self.subTest(case=case):
                env.unlink()
                if content is None:
                    env.symlink_to(target)
                else:
                    env.write_text(content)
                    env.chmod(mode)
                self.calls.write_text('')
                result = self.deploy(18, sha='b' * 40)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('cannot take the EVM RPC host and port', result.stdout + result.stderr)
                self.assertFalse(marker.exists())
                self.assertEqual(unrelated(), before)
                self.assertFalse([name for name, _ in self.calls_made() if name in ('aws', 'flock')])

    def test_a_migration_that_stops_before_the_switch_keeps_every_file(self):
        # A CID of an earlier layout: its release files in the cluster dir, its units run as ubuntu.
        legacy = {
            self.etc / 'utexo/enclave-18.env': f'EIF={self.cluster}/old/utexo-bridge-enclave.eif\n'
                                              f'CLI={self.cluster}/old/utexo-bridge-parent-cli\n',
            self.etc / 'utexo/parent-18.env': f'CLUSTER_DIR={self.cluster}/old\n',
            self.local / 'lib/utexo/18/utexo-enclave-ctl.sh': '#!/usr/bin/env bash\n# earlier layout\n',
            self.local / 'lib/utexo/18/utexo-parent-ctl.sh': '#!/usr/bin/env bash\n# earlier layout\n',
            self.etc / 'systemd/system/utexo-enclave@18.service': '[Service]\nUser=ubuntu\n',
            self.etc / 'systemd/system/utexo-parent@18.service': '[Service]\nUser=ubuntu\n',
        }
        for path, content in legacy.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        (self.etc / 'nitro_enclaves/vsock-proxy-evmrpc.env').write_text(
            'EVM_RPC_HOST=rpc.example.test\nEVM_RPC_TLS_PORT=443\n')
        for settings, message in (({'PROXY_UP_CALLS': '1'}, 'CID 18 needs vsock-proxy-evmrpc.service'),
                                  ({'STOP_FAILS': '1'}, 'utexo-parent@18 is active after the stop')):
            with self.subTest(settings=settings):
                self.state.write_text(json.dumps({
                    'enclaves': [{'EnclaveName': 'enclave-18', 'EnclaveID': 'i-fixture-enc18',
                                  'EnclaveCID': 18, 'State': 'RUNNING', 'Measurements': {'PCR0': 'old'}}],
                    'parents': [18]}))
                self.calls.write_text('')
                result = self.deploy(18, **settings)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(message, result.stdout + result.stderr)
                for path, content in legacy.items():
                    self.assertEqual(path.read_text(), content, str(path))
                self.assertEqual([p for p in self.base.rglob('.*.??????')], [])
                self.assertEqual(list((self.local / 'lib/utexo/18').glob('release-*')), [])
                self.assertNotIn(['daemon-reload'], [args for name, args in self.calls_made() if name == 'systemctl'])

    def test_a_parent_port_of_another_process_fails_the_deploy_and_keeps_the_old_release(self):
        # The kernel may expose the parent's listeners only in the IPv6 table.
        self.assert_success(self.deploy(18, LISTENER_TABLE='tcp6'))
        for settings in ({'PORT_OWNER_PID': '999'}, {'EXTRA_LISTENER': '1'}, {'MAINPID_FAILS': '1'},
                         {'UNREADABLE_TABLE': 'tcp'}, {'UNREADABLE_TABLE': 'tcp6'},
                         {'MALFORMED_TABLE': 'tcp6'}, {'BAD_FD_LINK': '1'}):
            with self.subTest(settings=settings):
                self.assert_success(self.deploy(18, 'burn'))
                old = Path(self.config(18)['RELEASE_DIR'])
                result = self.deploy(18, 'burn', sha='b' * 40, **settings)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('parents NOT listening on: 50052 50062', result.stdout + result.stderr)
                self.assertTrue(old.is_dir())

    def test_the_switch_waits_for_the_nitro_inventory(self):
        # The unit stops but its enclave still runs, or the inventory cannot be read.
        for settings in ({'ENCLAVE_STAYS': '1'}, {'LIST_FAILS': '1', 'INVENTORY_PHASE': 'after-stop'},
                         {'RAW_INVENTORY': '{}', 'INVENTORY_PHASE': 'after-stop'}):
            with self.subTest(settings=settings):
                self.assert_success(self.deploy(18, 'burn'))
                env, release = self.etc_files(), sorted((self.local / 'lib/utexo/18').glob('release-*'))
                self.calls.write_text('')
                result = self.deploy(18, 'burn', sha='b' * 40, **settings)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('still runs after the stop, or nitro-cli cannot identify the enclave',
                              result.stdout + result.stderr)
                self.assertEqual(self.etc_files(), env)
                self.assertEqual(sorted((self.local / 'lib/utexo/18').glob('release-*')), release)
                self.assertEqual([p for p in self.base.rglob('.*.??????')], [])
                self.assertNotIn(['daemon-reload'], [args for name, args in self.calls_made() if name == 'systemctl'])
                state = json.loads(self.state.read_text())
                state['enclaves'] += state.pop('stuck', [])
                self.state.write_text(json.dumps(state))

    def test_the_inventory_must_identify_the_selected_enclave_before_stopping_it(self):
        self.assert_success(self.deploy(18, 'burn'))
        env, state = self.etc_files(), self.state.read_bytes()
        release = sorted((self.local / 'lib/utexo/18').glob('release-*'))
        peer = {'EnclaveCID': 20, 'EnclaveName': 'enclave-20', 'EnclaveID': 'i-fixture-enc20'}
        for entry in ('18', {k: v for k, v in peer.items() if k != 'EnclaveCID'},
                      dict(peer, EnclaveCID='20'), dict(peer, EnclaveCID=True), dict(peer, EnclaveID=''),
                      dict(peer, EnclaveCID=18), dict(peer, EnclaveName='enclave-18'),
                      dict(peer, EnclaveID='i-fixture-enc18')):
            with self.subTest(entry=entry):
                self.calls.write_text('')
                result = self.deploy(18, 'burn', sha='b' * 40, BAD_ENTRY=json.dumps(entry))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('cannot identify the enclave for CID 18 before the stop', result.stdout + result.stderr)
                self.assertEqual(self.state.read_bytes(), state)
                self.assertEqual(self.etc_files(), env)
                self.assertEqual(sorted((self.local / 'lib/utexo/18').glob('release-*')), release)
                self.assertFalse([args for name, args in self.calls_made() if name == 'systemctl'
                                  and args[0] in ('stop', 'daemon-reload', 'restart')])

    def test_unusable_inventory_after_start_keeps_the_parent_stopped(self):
        for data in ('{"EnclaveCID":18}', '[', '[{"EnclaveCID":"18"}]'):
            with self.subTest(data=data):
                self.calls.write_text('')
                result = self.deploy(18, RAW_INVENTORY=data, INVENTORY_PHASE='after-start')
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('nitro-cli could not identify the enclave for CID 18 after the start',
                              result.stdout + result.stderr)
                self.assertIn(['systemctl', ['restart', 'utexo-enclave@18']], self.calls_made())
                self.assertNotIn(['systemctl', ['restart', 'utexo-parent@18']], self.calls_made())

    def test_both_roles_need_the_evm_rpc_values_and_ca(self):
        proxy = self.etc / 'nitro_enclaves/vsock-proxy-evmrpc.env'
        proxy.unlink()
        before, state = self.snapshots(), self.state.read_bytes()
        for cid, role in ((18, 'burn'), (24, 'mint')):
            with self.subTest(role=role, missing='proxy'):
                self.calls.write_text('')
                result = self.deploy(cid, role)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('cannot take the EVM RPC host and port', result.stdout + result.stderr)
                self.assertEqual(self.snapshots(), before)
                self.assertEqual(self.state.read_bytes(), state)
                self.assertFalse([name for name, args in self.calls_made()
                                  if name in ('aws', 'install', 'systemctl')])
        proxy.write_text('EVM_RPC_HOST=rpc.example.test\nEVM_RPC_TLS_PORT=443\n')
        # Without a CA and without a release that names one.
        previous = self.etc_files()
        for cid, role in ((18, 'burn'), (24, 'mint')):
            with self.subTest(role=role):
                self.calls.write_text('')
                result = self.deploy(cid, role, EVM_RPC_TLS_CA_DER_FILE='')
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('EVM_RPC_TLS_CA_DER_FILE is required', result.stdout + result.stderr)
                self.assertFalse([args for name, args in self.calls_made()
                                  if name == 'systemctl' and args[0] in ('stop', 'restart')])
                self.assertEqual(self.state.read_bytes(), state)
                self.assertEqual(self.etc_files(), previous)
                self.assertFalse(list((self.local / f'lib/utexo/{cid}').glob('release-*')))
        # A deploy without the variable keeps the CA of the release that runs.
        self.assert_success(self.deploy(18))
        first = Path(self.config(18)['EVM_RPC_TLS_CA_DER_FILE'])
        result = self.deploy(18, sha='b' * 40, EVM_RPC_TLS_CA_DER_FILE='')
        self.assert_success(result)
        self.assertIn(f'reusing the CA {first}', result.stderr)
        second = Path(self.config(18)['EVM_RPC_TLS_CA_DER_FILE'])
        self.assertNotEqual(second, first)
        self.assertEqual(second.read_bytes(), ca_for_cid(18))

    def ca_with_size(self, size):
        # A noncritical extension lets the test vary the size of a genuine CA.
        # The RSA public key and signature have a fixed encoded size.
        config = self.base / 'size.cnf'

        def issue(padding):
            config.write_text('[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ca\n'
                              '[dn]\nCN=Size fixture CA\n[ca]\nbasicConstraints=critical,CA:TRUE\n'
                              '1.2.3.4=ASN1:UTF8String:' + 'A' * padding + '\n')
            return subprocess.run([self.openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256',
                                   '-set_serial', '1', '-days', '1', '-keyout', os.devnull,
                                   '-outform', 'DER', '-config', str(config)],
                                  check=True, capture_output=True, timeout=20).stdout

        # Use a long extension for the first certificate too, so DER length
        # fields have the same widths on both passes.
        initial = size // 2
        cert = issue(initial + size - len(issue(initial)))
        self.assertEqual(len(cert), size)
        return cert

    def test_rpc_files_must_pass_the_checks_of_the_enclave_and_the_cli(self):
        self.assert_success(self.deploy(18, 'burn'))
        control = self.local / 'lib/utexo/18'
        env, state, release = self.etc_files(), self.state.read_bytes(), sorted(control.glob('release-*'))
        limit = int(re.search(r'^EVM_RPC_CA_MAX_BYTES=(\d+)$', HOST.read_text(), re.M)[1])
        path_limit = int(re.search(r'^EVM_RPC_PATH_MAX_BYTES=(\d+)$', HOST.read_text(), re.M)[1])
        cases = []
        for label, data in (('oversize', self.ca_with_size(limit + 1)), ('trailing', ca_for_cid(18) + b'\x00'),
                            ('second-cert', ca_for_cid(18) + ca_for_cid(16))):
            bad = self.base / f'{label}.der'
            bad.write_bytes(data)
            cases.append(({'EVM_RPC_TLS_CA_DER_FILE': str(bad)}, 'must be a DER certificate within the CA size limit'))
        for name, data in (('relative', b'v2/key'), ('double-slash', b'//host/key'), ('dot-dot', b'/v2/../key'),
                           ('dot', b'/v2/./key'), ('space', b'/v2/a key'), ('query', b'/v2?key=private-marker'),
                           ('fragment', b'/v2/key#part'), ('escape', b'/v2/%2fkey'), ('empty', b''),
                           ('line-ending-only', b'\n'), ('not-utf8', b'/v2/\xff'), ('nul', b'/v2/\x00key'),
                           ('too-long', b'/' + b'a' * path_limit), ('two-lines', b'/v2/a\n/v2/b\n'),
                           ('file-too-long', b'/' + b'a' * (path_limit - 1) + b'\n\n\n')):
            bad = self.base / f'path-{name}'
            bad.write_bytes(data)
            cases.append(({'EVM_RPC_PATH_FILE': str(bad)}, 'must hold an RPC path that the CLI takes'))
        for setting, data, message in (('EVM_RPC_TLS_CA_DER_FILE', ca_for_cid(18), 'must be a DER certificate'),
                                       ('EVM_RPC_PATH_FILE', b'/v2/key', 'must hold an RPC path that the CLI takes')):
            # Keep valid bytes in the FIFO after the writer closes. A reader that
            # forgets the regular-file check would otherwise reject an empty input.
            fifo = self.base / f'{setting}.fifo'
            os.mkfifo(fifo, mode=0o600)
            self.addCleanup(os.close, os.open(fifo, os.O_RDONLY | os.O_NONBLOCK))
            fifo.write_bytes(data)
            cases.append(({setting: str(fifo)}, message))
        for settings, message in cases:
            with self.subTest(settings=settings):
                self.calls.write_text('')
                result = self.deploy(18, 'burn', sha='b' * 40, **settings)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(message, result.stdout + result.stderr)
                self.assertNotIn('private-marker', result.stdout + result.stderr)
                self.assertFalse([args for name, args in self.calls_made()
                                  if name == 'systemctl' and args[0] in ('stop', 'restart')])
                self.assertEqual(self.state.read_bytes(), state)
                self.assertEqual(self.etc_files(), env)
                self.assertEqual(sorted(control.glob('release-*')), release)
        # The longest path, with a line ending, and a CA at the limit pass.
        good, ca = self.base / 'path-good', self.base / 'ca-good'
        prefix = b'/v2/A._-~9/'
        good.write_bytes(prefix + b'a' * (path_limit - len(prefix)) + b'\r\n')
        ca.write_bytes(self.ca_with_size(limit))
        self.assert_success(self.deploy(18, 'burn', sha='c' * 40, EVM_RPC_PATH_FILE=str(good),
                                        EVM_RPC_TLS_CA_DER_FILE=str(ca)))
        new = Path(self.config(18)['RELEASE_DIR'])
        self.assertEqual((new / 'evm-rpc-path').read_bytes(), good.read_bytes())
        self.assertEqual((new / 'evm-rpc-ca.der').read_bytes(), ca.read_bytes())
        self.assertEqual(sorted(p.name for p in new.glob('.evm-rpc-*')), [])

    def test_the_limits_of_the_deploy_are_those_of_the_enclave_and_the_cli(self):
        host = HOST.read_text()
        enclave = (ROOT / 'enclave/src/config.rs').read_text()
        cli = (ROOT / 'parent/src/bin/cli.rs').read_text()
        a, b = re.search(r'pub const MAX_EVM_RPC_CA_DER_BYTES: usize = (\d+) \* (\d+);', enclave).groups()
        self.assertEqual(re.search(r'^EVM_RPC_CA_MAX_BYTES=(\d+)$', host, re.M)[1], str(int(a) * int(b)))
        read_rpc_path = cli[cli.index('fn read_rpc_path'):]
        path_limit = re.search(r'^EVM_RPC_PATH_MAX_BYTES=(\d+)$', host, re.M)[1]
        self.assertIn(f'value.len() > {path_limit}', read_rpc_path)

    def test_a_deploy_keeps_the_rpc_files_that_its_variables_name(self):
        copies = [self.etc / 'utexo/evm-rpc-ca-18.der', self.etc / 'utexo/evm-rpc-path-18']
        copies[0].write_bytes(ca_for_cid(16))
        copies[1].write_text('/v2/earlier-key\n')
        self.assert_success(self.deploy(18, EVM_RPC_TLS_CA_DER_FILE=str(copies[0])))
        self.assertTrue(copies[0].exists())
        self.assertFalse(copies[1].exists())
        self.assertEqual(Path(self.config(18)['EVM_RPC_TLS_CA_DER_FILE']).read_bytes(), ca_for_cid(16))
        # The same variables work again.
        self.assert_success(self.deploy(18, sha='b' * 40, EVM_RPC_TLS_CA_DER_FILE=str(copies[0])))

    def test_a_deploy_migrates_the_rpc_copies_of_an_earlier_deploy(self):
        # The earlier service ran as ubuntu and kept its private file at mode 0600.
        copies = [self.etc / 'utexo/evm-rpc-ca-18.der', self.etc / 'utexo/evm-rpc-path-18']
        copies[0].write_bytes(ca_for_cid(16))
        copies[1].write_text('/v2/earlier-key\n')
        copies[1].chmod(0o600)
        (self.etc / 'utexo/enclave-18.env').write_text(
            f'EIF={self.cluster}/old/utexo-bridge-enclave.eif\n'
            f'EVM_RPC_TLS_CA_DER_FILE={copies[0]}\nEVM_RPC_PATH_FILE={copies[1]}\n')
        settings = dict(EVM_RPC_TLS_CA_DER_FILE='', EVM_RPC_PATH_FILE='', UBUNTU_PRIVATE_PATH=str(copies[1]))
        original = copies[1].stat()
        env = self.etc_files()
        failed = self.deploy(18, PROXY_UP_CALLS='1', **settings)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('CID 18 needs vsock-proxy-evmrpc.service', failed.stdout + failed.stderr)
        self.assertEqual(self.etc_files(), env)
        kept = copies[1].stat()
        self.assertEqual((kept.st_ino, kept.st_uid, kept.st_gid, kept.st_mode, kept.st_ctime_ns),
                         (original.st_ino, original.st_uid, original.st_gid, original.st_mode, original.st_ctime_ns))
        self.assertFalse(any(name == 'chown' and str(copies[1]) in args for name, args in self.calls_made()))
        self.calls.write_text('')
        result = self.deploy(18, **settings)
        self.assert_success(result)
        cfg = self.config(18)
        self.assertEqual(Path(cfg['EVM_RPC_TLS_CA_DER_FILE']).read_bytes(), ca_for_cid(16))
        target = Path(cfg['EVM_RPC_PATH_FILE'])
        self.assertEqual(target.read_text(), '/v2/earlier-key\n')
        self.assertEqual(target.stat().st_mode & 0o777, 0o640)
        self.assertEqual([args[1] for name, args in self.calls_made() if name == 'runuser'
                          and 'python3' in args and str(copies[1]) in args], ['utexo', 'ubuntu'])
        self.assertIn(['chown', ['root:utexo', str(target.parent / '.evm-rpc-path')]], self.calls_made())
        self.assertEqual([p.exists() for p in copies], [False, False])

    def test_explicit_inputs_in_an_older_release_and_at_a_legacy_alias_can_be_reused(self):
        self.assert_success(self.deploy(18))
        ca = Path(self.config(18)['EVM_RPC_TLS_CA_DER_FILE'])
        legacy = self.etc / 'utexo/evm-rpc-path-18'
        legacy.write_text('/v2/retained-source\n')
        legacy.chmod(0o600)
        alias = self.base / 'operator-path'
        alias.symlink_to(legacy)
        for commit in ('b', 'c'):
            with self.subTest(commit=commit):
                result = self.deploy(18, sha=commit * 40, EVM_RPC_TLS_CA_DER_FILE=str(ca),
                                     EVM_RPC_PATH_FILE=str(alias), UBUNTU_PRIVATE_PATH=str(legacy))
                self.assert_success(result)
                cfg = self.config(18)
                self.assertEqual(ca.read_bytes(), ca_for_cid(18))
                self.assertEqual(alias.read_text(), '/v2/retained-source\n')
                self.assertEqual(Path(cfg['EVM_RPC_TLS_CA_DER_FILE']).read_bytes(), ca.read_bytes())
                self.assertEqual(Path(cfg['EVM_RPC_PATH_FILE']).read_bytes(), legacy.read_bytes())

    def test_the_ubuntu_reader_only_accepts_the_protected_private_copy(self):
        self.assert_success(self.deploy(18))
        current = self.config(18)
        state = self.state.read_bytes()
        outside = self.base / 'private-file'
        outside.write_text('/v2/another-private-key')
        outside.chmod(0o600)
        copy = self.etc / 'utexo/evm-rpc-path-18'
        for case in ('outside', 'group-readable', 'hard-link', 'symlink'):
            with self.subTest(case=case):
                copy.unlink(missing_ok=True)
                source = copy
                if case == 'outside':
                    source = outside
                elif case == 'group-readable':
                    copy.write_bytes(outside.read_bytes())
                    copy.chmod(0o640)
                elif case == 'hard-link':
                    os.link(outside, copy)
                else:
                    copy.symlink_to(outside)
                self.calls.write_text('')
                result = self.deploy(18, EVM_RPC_PATH_FILE=str(source), UBUNTU_PRIVATE_PATH=str(source))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('must hold an RPC path that the CLI takes', result.stdout + result.stderr)
                self.assertEqual(self.config(18), current)
                self.assertEqual(self.state.read_bytes(), state)
                calls = self.calls_made()
                if case == 'outside':
                    self.assertFalse([args for name, args in calls if name == 'runuser' and args[1] == 'ubuntu'])
                self.assertFalse([args for name, args in calls if name == 'systemctl' and args[0] == 'stop'])

    def test_a_cluster_dir_that_utexo_cannot_write_is_refused(self):
        if os.geteuid() == 0:
            self.skipTest('root can write the directory')
        target = self.cluster / f'enclave-18/{"a" * 40}/rgb-burn'
        target.mkdir(parents=True)
        target.chmod(0o555)
        self.addCleanup(target.chmod, 0o755)
        result = self.deploy(18)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f'user utexo cannot write {target}', result.stdout + result.stderr)
        self.assertFalse([args for name, args in self.calls_made() if name in ('aws', 'install')])

    def test_installed_units_and_wrappers_match_the_standalone_files(self):
        for service in ('enclave', 'parent'):
            for path, standalone in (
                (rf'"\$CONTROL_DIR/utexo-{service}-ctl.sh"', f'utexo-{service}-ctl.sh'),
                (rf'"/etc/systemd/system/utexo-{service}@\$ENCLAVE_CID.service"',
                 f'utexo-{service}@.service')):
                body = re.search(rf"stage 0\d+ {path} <<'EOF'\n(.*?)\nEOF\n", HOST.read_text(), re.S)
                self.assertIsNotNone(body)
                self.assertEqual(body[1] + '\n', (ROOT / 'deploy/systemd' / standalone).read_text())


class ParentCtlTests(unittest.TestCase):
    """utexo-parent-ctl.sh, as the parent unit runs it."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='parent-ctl-')
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.release = self.base / 'usr/local/lib/utexo/18/release-0123456789ab-burn.Q1w2E3'
        self.release.mkdir(parents=True)
        parent = self.release / 'utexo-bridge-parent'
        parent.write_text('#!/bin/sh\necho "parent in $(pwd -P)"\n')
        parent.chmod(0o755)
        self.cluster = self.base / 'cluster'
        self.cluster.mkdir()
        (self.base / 'etc/utexo').mkdir(parents=True)
        self.script = self.base / 'utexo-parent-ctl.sh'
        self.script.write_text((ROOT / 'deploy/systemd/utexo-parent-ctl.sh').read_text()
                               .replace('/etc/', f'{self.base}/etc/')
                               .replace('/usr/local/', f'{self.base}/usr/local/'))

    def run_ctl(self, enclave_release, cluster=None, cid='18', release=None):
        (self.base / 'etc/utexo/enclave-18.env').write_text(
            f'EIF={enclave_release}/utexo-bridge-enclave.eif\nRELEASE_DIR={enclave_release}\n')
        return subprocess.run(['bash', str(self.script), cid], capture_output=True, text=True, timeout=30,
                              env=dict(PATH=os.environ['PATH'], RELEASE_DIR=str(release or self.release),
                                       CLUSTER_DIR=str(cluster or self.cluster)))

    def test_the_parent_of_the_release_runs_in_the_cluster_dir(self):
        result = self.run_ctl(self.release)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, f'parent in {self.cluster.resolve()}\n')

    def test_the_parent_does_not_start_while_the_env_files_name_other_releases(self):
        for other in (self.base / 'other', f'{self.release}/', f'{self.release}.old'):
            with self.subTest(other=other):
                result = self.run_ctl(other)
                self.assertEqual(result.returncode, 1)
                self.assertIn('the env files of CID 18 name different releases', result.stderr)
                self.assertEqual(result.stdout, '')
        # Both env files name a directory that is not a release of CID 18.
        for other in (self.base / 'usr/local/lib/utexo/16/release-0123456789ab-burn.Q1w2E3', self.base / 'release'):
            with self.subTest(both=other):
                other.mkdir(parents=True, exist_ok=True)
                (other / 'utexo-bridge-parent').write_text('#!/bin/sh\necho parent\n')
                (other / 'utexo-bridge-parent').chmod(0o755)
                result = self.run_ctl(other, release=other)
                self.assertEqual(result.returncode, 1)
                self.assertIn('the env files of CID 18 name different releases', result.stderr)
                self.assertEqual(result.stdout, '')

    def test_the_parent_does_not_start_outside_its_cluster_dir_or_for_a_bad_cid(self):
        result = self.run_ctl(self.release, cluster=self.base / 'absent')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        for cid in ('0', '018', '../18', '18 '):
            with self.subTest(cid=cid):
                result = self.run_ctl(self.release, cid=cid)
                self.assertEqual(result.returncode, 2)
                self.assertIn(f'invalid enclave CID: {cid}', result.stderr)
                self.assertEqual(result.stdout, '')
        result = self.run_ctl(self.release, cid='')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('usage: utexo-parent-ctl.sh <cid>', result.stderr)


if __name__ == '__main__':
    unittest.main()
