#!/usr/bin/env python3
"""Rebuild the EIFs of a published release and compare PCR0, PCR1 and PCR2 with it.

Usage: build/reproduce-release.py TAG [WORK_DIR]

The script downloads the release assets and checks them against the release's
SHA256SUMS and release-manifest.json. It builds nitro-cli and selects BuildKit
as the release's toolchain.json pins them, clones the repository at the
release commit, and runs that commit's build/build-enclave.sh for each role.
The measured inputs come from the role's IMAGE-ENV.json in the release, not
from repository variables or the caller's environment. A wrong input gives a
mismatch, never a false match: the PCRs are compared, not the inputs.

On a host other than Linux x86_64, such as a Mac, the script runs itself in a
Linux x86_64 container (build/Dockerfile.reproduce).

See docs/reproduce-a-release.md.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request

REPOSITORY = 'UTEXO-Protocol/enclave-signer'
NITRO_REPOSITORY = 'https://github.com/aws/aws-nitro-enclaves-cli'
PCRS = ('PCR0', 'PCR1', 'PCR2')
ROLES = ('mint', 'burn')
DOWNLOAD_TIMEOUT = 300  # seconds for one connection attempt or read

# The input variables of each profile in build/profiles/, and the IMAGE-ENV.json
# entry each one sets. test_reproduce_release.py checks this table against the
# profile scripts of this checkout. A release of an older commit whose profile
# read other names gives an IMAGE-ENV.json mismatch.
PROFILE_INPUTS = {
    'stage-signet': {
        'mint': {'STAGE_RGB_ASSET_ID': 'RGB_ASSET_ID', 'STAGE_TOKEN_CONTRACT': 'TOKEN_CONTRACT',
                 'KMS_ALLOWED_ACCOUNT_IDS': 'KMS_ALLOWED_ACCOUNT_IDS'},
        'burn': {'STAGE_RGB_ASSET_ID': 'RGB_ASSET_ID', 'STAGE_TOKEN_CONTRACT': 'TOKEN_CONTRACT',
                 'STAGE_GAS_TX_ALLOWED_SELECTORS': 'GAS_TX_ALLOWED_SELECTORS'},
    },
    'stage-mainnet': {
        'mint': {'STAGE_MAINNET_RGB_ASSET_ID': 'RGB_ASSET_ID',
                 'STAGE_MAINNET_TOKEN_CONTRACT': 'TOKEN_CONTRACT',
                 'KMS_ALLOWED_ACCOUNT_IDS': 'KMS_ALLOWED_ACCOUNT_IDS'},
        'burn': {'STAGE_MAINNET_RGB_ASSET_ID': 'RGB_ASSET_ID',
                 'STAGE_MAINNET_TOKEN_CONTRACT': 'TOKEN_CONTRACT',
                 'STAGE_MAINNET_GAS_TX_ALLOWED_SELECTORS': 'GAS_TX_ALLOWED_SELECTORS'},
    },
    'prod-mainnet': {
        'mint': {'PROD_MAINNET_RGB_ASSET_ID': 'RGB_ASSET_ID',
                 'PROD_MAINNET_MULTISIG_CONTRACT': 'EVM_PROXY_CONTRACT_ADDRESS',
                 'PROD_MAINNET_BRIDGE_CONTRACT': 'FUNDS_IN_CONTRACT',
                 'PROD_MAINNET_TOKEN_CONTRACT': 'TOKEN_CONTRACT',
                 'PROD_KMS_ALLOWED_ACCOUNT_IDS': 'KMS_ALLOWED_ACCOUNT_IDS'},
        'burn': {'PROD_MAINNET_RGB_ASSET_ID': 'RGB_ASSET_ID',
                 'PROD_MAINNET_MULTISIG_CONTRACT': 'EVM_PROXY_CONTRACT_ADDRESS',
                 'PROD_MAINNET_BRIDGE_CONTRACT': 'FUNDS_IN_CONTRACT',
                 'PROD_MAINNET_TOKEN_CONTRACT': 'TOKEN_CONTRACT',
                 'PROD_MAINNET_GAS_TX_ALLOWED_SELECTORS': 'GAS_TX_ALLOWED_SELECTORS'},
    },
}

# The only variables of the caller's environment that reach the build. Docker
# and Nitro need them to run; none of them is a build input.
PASSED_ENV = ('HOME', 'USER', 'LOGNAME', 'TMPDIR', 'LANG', 'LC_ALL', 'XDG_RUNTIME_DIR', 'DOCKER_HOST',
              'DOCKER_CONFIG', 'DOCKER_CONTEXT', 'DOCKER_CERT_PATH', 'DOCKER_TLS_VERIFY')

BUILD_DIR = Path(__file__).resolve().parent
# The build arguments of Dockerfile.reproduce, from build/toolchain.json.
CONTAINER_TOOLS = ('docker_version', 'docker_sha256', 'buildx_version', 'buildx_sha256',
                   'rustup_version', 'rustup_sha256', 'rust_version')
# The builds need their own x86_64 Docker daemon: the host's daemon builds for the host's architecture.
# OrbStack 2.3.2 can fail to exec in the builder when the runtime is named runc.
# Run the bundled runc under a different name. BuildKit still uses its own buildkit-runc.
CONTAINER_COMMAND = """
cp "$(command -v runc)" /usr/local/bin/oci-runtime || exit 1
dockerd --add-runtime pinned=/usr/local/bin/oci-runtime --default-runtime pinned > /work/dockerd.log 2>&1 &
for _ in $(seq 60); do docker info > /dev/null 2>&1 && break; sleep 1; done
docker info > /dev/null 2>&1 || {
    tail -20 /work/dockerd.log
    echo 'dockerd did not start. On an Apple silicon Mac, the Docker VM must use Rosetta.'
    exit 1
}
python3 -u /reproduce-release.py "$1" /work/build
status=$?
cp /work/build/reproduce-result.json /result/ 2> /dev/null
exit $status
"""
# Rosetta creates $HOME/.cache/rosetta in each container, so in the measured image too.
# This runc wrapper sets HOME to /dev/shm, a mount outside the image. A HOME of the recipe has precedence.
ROSETTA_RUNC = r"""#!/bin/sh
set -eu
previous=
for argument; do
    if [ "$previous" = --bundle ]; then
        config=$(sed 's|"env":\[|"env":["HOME=/dev/shm",|' "$argument/config.json")
        printf '%s\n' "$config" > "$argument/config.json"
    fi
    previous=$argument
done
exec "$0.real" "$@"
"""


class Refused(Exception):
    """A release, an input or the host that the script does not accept."""


def require(condition, message):
    if not condition:
        raise Refused(message)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        raise Refused(f'cannot read {path}: {error}') from error


def asset_names(tag, roles):
    return ['release-manifest.json', 'toolchain.json', *(f'{tag}-{role}.tar.gz' for role in roles)]


def check_sums(release, names):
    """Each downloaded asset must have its line in the release's SHA256SUMS."""
    sums = {}
    for line in (release / 'SHA256SUMS').read_text().splitlines():
        match = re.fullmatch(r'([0-9a-f]{64}) [ *](.+)', line)
        require(match, f'malformed SHA256SUMS line: {line!r}')
        sums[match[2]] = match[1]
    for name in names:
        require(name in sums, f'SHA256SUMS has no entry for {name}')
        require(sha256(release / name) == sums[name], f'{name} does not match SHA256SUMS')


def check_manifest(manifest, tag):
    """Return the release commit, profile and roles of a checked manifest."""
    require(manifest.get('release_tag') == tag, f'the manifest names release {manifest.get("release_tag")!r}')
    git_sha = manifest.get('git_sha')
    require(isinstance(git_sha, str) and re.fullmatch(r'[0-9a-f]{40}', git_sha), 'the manifest has no commit SHA')
    profile = manifest.get('build_profile')
    require(profile in PROFILE_INPUTS, f'unsupported build profile {profile!r}')
    roles = manifest.get('roles')
    require(isinstance(roles, dict) and roles and set(roles) <= set(ROLES),
            f'unexpected roles in the manifest: {sorted(roles or [])}')
    for role, entry in roles.items():
        for key in PCRS:
            value = entry.get('pcrs', {}).get(key)
            require(isinstance(value, str) and re.fullmatch(r'[0-9a-f]{96}', value),
                    f'{role} {key} in the manifest is not a SHA-384 measurement')
    return git_sha, profile, sorted(roles)


def extract(release, tag, role):
    """Unpack the role archive. The data filter refuses links and paths out of the directory."""
    require(hasattr(tarfile, 'data_filter'), 'this Python has no tarfile extraction filter')
    target = release / role
    if target.exists():
        shutil.rmtree(target)
    with tarfile.open(release / f'{tag}-{role}.tar.gz') as archive:
        for member in archive.getmembers():
            require(member.name == role or member.name.startswith(role + '/'),
                    f'{tag}-{role}.tar.gz holds {member.name!r} outside {role}/')
        archive.extractall(release, filter='data')


def check_role(release, manifest, toolchain_bytes, role):
    """Check the extracted files of one role against the manifest; return its metadata."""
    files = manifest['roles'][role].get('files')
    require(isinstance(files, dict) and files, f'the manifest lists no {role} files')
    for name in ('metadata.json', 'IMAGE-ENV.json', 'PCR.json', 'builder-info.json', 'toolchain.json'):
        require(name in files, f'the manifest does not list {role}/{name}')
    for name, digest in files.items():
        path = release / role / name
        require('/' not in name and path.is_file(), f'{role}/{name} is missing from the archive')
        require(sha256(path) == digest, f'{role}/{name} does not match the manifest')
    require((release / role / 'toolchain.json').read_bytes() == toolchain_bytes,
            f'{role}/toolchain.json differs from the release toolchain.json')
    published = read_json(release / role / 'PCR.json')
    require(all(published.get(key) == manifest['roles'][role]['pcrs'][key] for key in PCRS),
            f'{role}/PCR.json differs from the manifest PCRs')
    metadata = read_json(release / role / 'metadata.json')
    require(metadata.get('git_sha') == manifest['git_sha'], f'{role} metadata names another commit')
    require(metadata.get('build_profile') == manifest['build_profile'], f'{role} metadata names another profile')
    require(metadata.get('dockerfile') == f'Dockerfile.enclave.{role}', f'{role} metadata names another recipe')
    eif_name = metadata.get('eif_name')
    require(isinstance(eif_name, str) and re.fullmatch(r'[A-Za-z0-9._-]+\.eif', eif_name),
            f'{role} metadata has no valid EIF name')
    return metadata


def image_env(path):
    """Parse IMAGE-ENV.json, a list of KEY=VALUE strings, refusing a repeated key."""
    entries = read_json(path)
    require(isinstance(entries, list), f'{path} is not a list')
    values = {}
    for entry in entries:
        require(isinstance(entry, str) and '=' in entry, f'{path}: malformed entry {entry!r}')
        key, value = entry.split('=', 1)
        require(key not in values, f'{path}: {key} appears twice')
        values[key] = value
    return values


def build_inputs(profile, role, values):
    """The profile inputs for build-enclave.sh, taken from the release IMAGE-ENV.json."""
    inputs = {}
    for name, key in PROFILE_INPUTS[profile][role].items():
        value = values.get(key, '')
        require(value and re.fullmatch(r'[\x21-\x7e]+', value),
                f'the {role} IMAGE-ENV.json has no usable {key}')
        inputs[name] = value
    return inputs


def blob_hashes(builder_info):
    hashes = {name.removeprefix('blobs/'): digest
              for name, digest in builder_info.get('hashes', {}).items() if name.startswith('blobs/')}
    require(hashes, 'builder-info.json records no Nitro blob hashes')
    return hashes


def compare(release, role, expected_pcrs, out, blobs):
    """Print a MATCH or MISMATCH line for each check; return True when all match."""
    lines, ok = [], True

    def report(match, text):
        nonlocal ok
        ok = ok and match
        lines.append(f'{"MATCH   " if match else "MISMATCH"} {role} {text}')

    for name, digest in sorted(blob_hashes(read_json(release / role / 'builder-info.json')).items()):
        path = Path(blobs) / name
        got = sha256(path) if path.is_file() else 'missing'
        report(got == digest, f'blob {name} {got}' + ('' if got == digest else f' want={digest}'))
    want_env = read_json(release / role / 'IMAGE-ENV.json')
    got_env = read_json(Path(out) / 'IMAGE-ENV.json')
    report(got_env == want_env, 'IMAGE-ENV.json' + ('' if got_env == want_env else
                                                    f' got={json.dumps(got_env)} want={json.dumps(want_env)}'))
    built = read_json(Path(out) / 'PCR.json')
    for key in PCRS:
        got = built.get(key)
        report(got == expected_pcrs[key], f'{key} {got}' + ('' if got == expected_pcrs[key]
                                                           else f' want={expected_pcrs[key]}'))
    for line in lines:
        print(line)
    return ok


def run(command, **kwargs):
    print('+', ' '.join(str(part) for part in command), flush=True)
    subprocess.run(command, check=True, **kwargs)


def output(command, **kwargs):
    return subprocess.run(command, check=True, capture_output=True, text=True, **kwargs).stdout.strip()


def download(url, path):
    print(f'downloading {url}', flush=True)
    with urllib.request.urlopen(url, timeout=DOWNLOAD_TIMEOUT) as response, open(path, 'wb') as file:
        shutil.copyfileobj(response, file)


def is_native_host():
    return platform.system() == 'Linux' and platform.machine() == 'x86_64'


def uses_rosetta():
    """Rosetta gives x86_64 programs its own CPU model name."""
    try:
        return 'VirtualApple' in Path('/proc/cpuinfo').read_text()
    except OSError:
        return False


def check_tag(tag):
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}', tag), f'invalid release tag {tag!r}')


def check_host():
    require(is_native_host(), f'nitro-cli needs Linux x86_64, not {platform.system()} {platform.machine()}')
    for tool in ('git', 'docker', 'cargo', 'jq', 'sha256sum'):
        require(shutil.which(tool), f'{tool} not found')
    output(['docker', 'buildx', 'version'])


def fetch_release(tag, release):
    release.mkdir(parents=True, exist_ok=True)
    base = f'https://github.com/{REPOSITORY}/releases/download/{tag}'
    for name in ('SHA256SUMS', 'release-manifest.json', 'toolchain.json'):
        download(f'{base}/{name}', release / name)
    _, _, roles = check_manifest(read_json(release / 'release-manifest.json'), tag)
    for role in roles:
        download(f'{base}/{tag}-{role}.tar.gz', release / f'{tag}-{role}.tar.gz')


def verify_release(tag, release):
    """Check the downloaded assets; return the manifest, commit, profile, roles and role metadata."""
    manifest = read_json(release / 'release-manifest.json')
    git_sha, profile, roles = check_manifest(manifest, tag)
    check_sums(release, asset_names(tag, roles))
    toolchain_bytes = (release / 'toolchain.json').read_bytes()
    require(hashlib.sha256(toolchain_bytes).hexdigest() == manifest.get('toolchain_sha256'),
            'toolchain.json does not match the manifest')
    metadata = {}
    for role in roles:
        extract(release, tag, role)
        metadata[role] = check_role(release, manifest, toolchain_bytes, role)
    return manifest, git_sha, profile, roles, metadata


def build_nitro(work, toolchain):
    commit, version = toolchain.get('nitro_commit', ''), toolchain.get('nitro_version', '')
    require(re.fullmatch(r'[0-9a-f]{40}', commit), 'toolchain.json has no nitro_commit')
    nitro = work / 'nitro'
    if not nitro.exists():
        run(['git', 'clone', '--quiet', NITRO_REPOSITORY, str(nitro)])
    run(['git', '-C', str(nitro), 'checkout', '--quiet', '--detach', commit])
    run(['cargo', 'build', '--release', '--locked', '-p', 'nitro-cli'], cwd=nitro)
    binary = nitro / 'target/release/nitro-cli'
    reported = output([str(binary), '--version'])
    require(reported == f'Nitro CLI {version}', f'nitro-cli reports {reported!r}, toolchain.json pins {version!r}')
    bin_dir = work / 'bin'
    bin_dir.mkdir(exist_ok=True)
    link = bin_dir / 'nitro-cli'
    link.unlink(missing_ok=True)
    link.symlink_to(binary)
    return bin_dir, nitro / 'blobs/x86_64'


def select_builder(toolchain):
    """Create a docker-container builder on the pinned BuildKit, without making it the default."""
    image = toolchain.get('buildkit_image', '')
    require(re.fullmatch(r'[a-z0-9./_-]+@sha256:[0-9a-f]{64}', image), 'toolchain.json has no digest-pinned buildkit_image')
    rosetta = uses_rosetta()
    # A separate name: the cache of a builder without the wrapper can hold layers with Rosetta's directory.
    name = ('reproduce-rosetta-' if rosetta else 'reproduce-') + image.rsplit(':', 1)[1][:12]
    inspect = subprocess.run(['docker', 'buildx', 'inspect', name], capture_output=True, text=True)
    if inspect.returncode != 0:
        run(['docker', 'buildx', 'create', '--name', name, '--driver', 'docker-container',
             '--driver-opt', f'image={image}'])
    else:
        require(image in inspect.stdout, f'Buildx builder {name} exists without image {image}; remove it')
    if rosetta:
        install_rosetta_runc(name)
    return name


def install_rosetta_runc(builder):
    """Put ROSETTA_RUNC in front of the builder's runc; a second call changes nothing."""
    run(['docker', 'buildx', 'inspect', '--bootstrap', builder], stdout=subprocess.DEVNULL)
    run(['docker', 'exec', '-i', f'buildx_buildkit_{builder}0', 'sh', '-euc',
         'cd /usr/bin; [ -e buildkit-runc.real ] || mv buildkit-runc buildkit-runc.real; '
         'cat > buildkit-runc; chmod 755 buildkit-runc'], input=ROSETTA_RUNC.encode())


def checkout_source(work, git_sha, toolchain_bytes):
    source = work / 'source'
    if not source.exists():
        run(['git', 'clone', '--quiet', '--no-checkout', f'https://github.com/{REPOSITORY}', str(source)])
    run(['git', '-C', str(source), 'fetch', '--quiet', 'origin', git_sha])
    run(['git', '-C', str(source), 'checkout', '--quiet', '--detach', git_sha])
    require(output(['git', '-C', str(source), 'rev-parse', 'HEAD']) == git_sha, 'the checkout is not the release commit')
    # Untracked or ignored files would enter the Docker build context.
    require(output(['git', '-C', str(source), 'status', '--porcelain', '--ignored']) == '',
            f'{source} has local changes or extra files; remove the directory and re-run')
    require((source / 'build/toolchain.json').read_bytes() == toolchain_bytes,
            'build/toolchain.json at the release commit differs from the release toolchain.json')
    return source


def build_role(work, tag, source, profile, role, metadata, inputs, bin_dir, blobs, builder):
    out = work / 'out' / role
    if out.exists():
        shutil.rmtree(out)
    nitro_state = work / 'nitro-state'
    (nitro_state / 'artifacts').mkdir(parents=True, exist_ok=True)
    (nitro_state / 'logs').mkdir(parents=True, exist_ok=True)
    # A fresh environment: no SOURCE_DATE_EPOCH, RUST_LOG or measured override
    # of the caller reaches build-enclave.sh. It uses the commit time, as the
    # release build did.
    env = {key: os.environ[key] for key in PASSED_ENV if key in os.environ}
    env.update(inputs,
               PATH=f'{bin_dir}:{os.environ.get("PATH", "/usr/bin:/bin")}',
               BUILDX_BUILDER=builder,
               NITRO_CLI_BLOBS=str(blobs),
               NITRO_CLI_ARTIFACTS=str(nitro_state / 'artifacts'),
               NITRO_CLI_LOGS_PATH=str(nitro_state / 'logs'),
               BUILD_PROFILE=profile,
               DOCKERFILE=metadata['dockerfile'],
               EIF_NAME=metadata['eif_name'],
               OUT_DIR=str(out),
               IMAGE_TAG=f'utexo-bridge-enclave-{role}:{tag}')
    for name, value in inputs.items():
        print(f'    input {name}={value}')
    run(['./build/build-enclave.sh'], cwd=source, env=env)
    return out


def host_facts():
    facts = {'machine': platform.machine(), 'cpus': os.cpu_count()}
    try:
        facts['os'] = platform.freedesktop_os_release().get('PRETTY_NAME')
    except OSError:
        facts['os'] = platform.platform()
    for key, command in (('docker_client', ['docker', 'version', '--format', '{{.Client.Version}}']),
                         ('docker_server', ['docker', 'version', '--format', '{{.Server.Version}}']),
                         ('buildx', ['docker', 'buildx', 'version'])):
        facts[key] = output(command)
    if 'REPRODUCE_CONTAINER_HOST' in os.environ:
        facts['container_on'] = os.environ['REPRODUCE_CONTAINER_HOST']
    if uses_rosetta():
        facts['emulator'] = 'Rosetta'
    return facts


def reproduce_in_container(tag, work):
    """Run this script in a Linux x86_64 container; return True when all checks match."""
    check_tag(tag)
    require(shutil.which('docker'), 'docker not found')
    work = Path(work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    result = work / 'reproduce-result.json'
    result.unlink(missing_ok=True)
    toolchain = read_json(BUILD_DIR / 'toolchain.json')
    image = 'utexo-reproduce-host'
    build_args = [part for name in CONTAINER_TOOLS for part in ('--build-arg', f'{name.upper()}={toolchain[name]}')]
    run(['docker', 'build', '--platform', 'linux/amd64', '-t', image, *build_args, '-'],
        input=(BUILD_DIR / 'Dockerfile.reproduce').read_bytes())
    # Volumes, not the work directory: a macOS directory ignores case and is slow to build in.
    command = ['docker', 'run', '--rm', '--platform', 'linux/amd64', '--privileged',
               '-e', f'REPRODUCE_CONTAINER_HOST={platform.system()} {platform.machine()}',
               '-v', f'reproduce-{tag}-docker:/var/lib/docker', '-v', f'reproduce-{tag}-work:/work',
               '-v', f'{Path(__file__).resolve()}:/reproduce-release.py:ro', '-v', f'{work}:/result',
               image, 'sh', '-c', CONTAINER_COMMAND, 'sh', tag]
    matched = subprocess.run(command).returncode == 0
    if result.exists():
        print(f'Result on this host: {result}')
    return matched


def main(tag, work):
    check_tag(tag)
    work = Path(work).resolve()
    (work / 'reproduce-result.json').unlink(missing_ok=True)
    check_host()
    release = work / 'release'
    fetch_release(tag, release)
    manifest, git_sha, profile, roles, metadata = verify_release(tag, release)
    print(f'release {tag}: commit {git_sha}, profile {profile}, roles {" ".join(roles)}')
    toolchain_bytes = (release / 'toolchain.json').read_bytes()
    toolchain = read_json(release / 'toolchain.json')
    inputs = {role: build_inputs(profile, role, image_env(release / role / 'IMAGE-ENV.json')) for role in roles}
    bin_dir, blobs = build_nitro(work, toolchain)
    builder = select_builder(toolchain)
    source = checkout_source(work, git_sha, toolchain_bytes)
    outs = {role: build_role(work, tag, source, profile, role, metadata[role], inputs[role],
                             bin_dir, blobs, builder) for role in roles}
    print(f'\n=== {tag}: commit {git_sha}, profile {profile}')
    ok = all([compare(release, role, manifest['roles'][role]['pcrs'], outs[role], blobs) for role in roles])
    facts = host_facts()
    for key, value in facts.items():
        print(f'host {key}: {value}')
    result = {'release_tag': tag, 'git_sha': git_sha, 'build_profile': profile, 'match': ok, 'host': facts,
              'pcrs': {role: {key: read_json(outs[role] / 'PCR.json').get(key) for key in PCRS} for role in roles}}
    (work / 'reproduce-result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f'\n{"All PCRs match the release." if ok else "A check did not match the release."} '
          f'Result: {work / "reproduce-result.json"}')
    return ok


if __name__ == '__main__':
    if len(sys.argv) not in (2, 3):
        sys.exit('Usage: build/reproduce-release.py TAG [WORK_DIR]')
    reproduce = main if is_native_host() else reproduce_in_container
    try:
        sys.exit(0 if reproduce(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else f'reproduce-{sys.argv[1]}') else 1)
    except (Refused, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f'Reproduction stopped: {error}')
