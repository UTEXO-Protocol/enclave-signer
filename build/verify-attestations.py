#!/usr/bin/env python3
"""Verify the attestation bundles of all burn signers, and compare the attested
addresses with the enclave signers of the MultisigProxy, in both directions.

Usage:
  ARB_RPC_URL=<Arbitrum One RPC> [ATTEST_VERIFY=attest-verify] \\
  python3 build/verify-attestations.py <dir> --pcr-file PCR-burn.json \\
    --image-env IMAGE-ENV.json [--proposed-signers 0x...,0x...]

<dir>/signers.json lists the signers. Take the PCR file and the image settings
from the approved release, not from <dir>. With --proposed-signers the script
compares with that list and does not read the contract. See
docs/verify-a-signer.md.

Exit: 0 = every bundle verifies and the two address sets are equal.
      1 = a check failed.
      2 = usage or configuration error.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

EVM_CHAIN_ID = '42161'
# The bridge's id for the RGB network.
SOURCE_CHAIN_ID = '827166'
SIGNERS_FILE = 'signers.json'
SIGNER_FIELDS = {'name', 'evm_address', 'evm_rpc_host', 'evm_rpc_ca_sha256', 'bundles'}
# Image settings that the attested policy commits, with their flags.
IMAGE_FLAGS = {
    'EVM_CHAIN_ID': '--expect-chain-id',
    'BITCOIN_NETWORK': '--expect-bitcoin-network',
    'EVM_PROXY_CONTRACT_ADDRESS': '--expect-bridge-contract',
    'RGB_ASSET_ID': '--expect-rgb-asset-id',
    'FUNDS_IN_CONTRACT': '--expect-funds-in-contract',
    'TOKEN_CONTRACT': '--expect-token-contract',
    'EVM_FINALITY_TAG': '--expect-evm-finality-tag',
    'SPV_MIN_CONFIRMATIONS': '--expect-spv-min-confirmations',
    'GAS_TX_ALLOWED_TO': '--expect-gas-tx-to',
    'GAS_TX_ALLOWED_SELECTORS': '--expect-gas-selectors',
}


class ConfigError(Exception):
    """A wrong input: exit 2."""


class CheckError(Exception):
    """A failed check: exit 1."""


def address(value, source):
    if not isinstance(value, str) or not re.fullmatch(r'0x[0-9a-fA-F]{40}', value):
        raise ConfigError(f'{source}: {value!r} is not an EVM address')
    return value.lower()


def unique(values, source):
    if len(set(values)) != len(values):
        raise ConfigError(f'{source} has a duplicate')
    return set(values)


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        raise ConfigError(f'cannot read {path}: {error}') from error


def release_flags(pcr_file, image_env):
    """The attest-verify flags that are equal for every signer, and the proxy."""
    pcrs = read_json(pcr_file)
    flags = []
    for name in ('PCR0', 'PCR1', 'PCR2'):
        value = pcrs.get(name) if isinstance(pcrs, dict) else None
        if not isinstance(value, str) or not re.fullmatch(r'[0-9a-fA-F]{96}', value):
            raise ConfigError(f'{pcr_file} has no valid {name}')
        flags += [f'--{name.lower()}', value]
    entries = read_json(image_env)
    if not isinstance(entries, list) or not all(isinstance(e, str) and '=' in e for e in entries):
        raise ConfigError(f'{image_env} is not a list of NAME=value')
    env = dict(e.split('=', 1) for e in entries)
    for name, flag in IMAGE_FLAGS.items():
        if not env.get(name):
            raise ConfigError(f'{image_env} has no {name}')
        flags.append(f'{flag}={env[name]}')
    if env['EVM_CHAIN_ID'] != EVM_CHAIN_ID:
        raise ConfigError(f'{image_env} is not for chain {EVM_CHAIN_ID}')
    return flags, address(env['EVM_PROXY_CONTRACT_ADDRESS'], image_env)


def read_signers(directory):
    path = directory / SIGNERS_FILE
    signers = read_json(path)
    if not isinstance(signers, list) or not signers:
        raise ConfigError(f'{path} is not a list of signers')
    bundles = []
    for signer in signers:
        if not isinstance(signer, dict) or set(signer) != SIGNER_FIELDS:
            raise ConfigError(f'{path}: each signer needs exactly {sorted(SIGNER_FIELDS)}')
        for field in ('name', 'evm_rpc_host', 'evm_rpc_ca_sha256'):
            if not isinstance(signer[field], str) or not signer[field]:
                raise ConfigError(f'{path}: {field} is not a text value')
        signer['evm_address'] = address(signer['evm_address'], path)
        names = signer['bundles']
        if not isinstance(names, list) or not names:
            raise ConfigError(f'{path}: signer {signer["name"]} has no bundle')
        for name in names:
            if not isinstance(name, str) or name != Path(name).name or name == SIGNERS_FILE:
                raise ConfigError(f'{path}: {name!r} is not a bundle file name')
        bundles += names
    unique([s['name'] for s in signers], f'{path}: name')
    # The copies of one signer share one address and are one entry.
    unique([s['evm_address'] for s in signers], f'{path}: evm_address')
    listed = unique(bundles, f'{path}: bundles')
    present = {p.name for p in directory.glob('*.json')} - {SIGNERS_FILE}
    if listed != present:
        raise ConfigError(f'{path} and the bundle files differ: {sorted(listed ^ present)}')
    return signers


def verify_bundle(path, signer, flags):
    """Run attest-verify, and compare the attested address with the signer."""
    command = [os.environ.get('ATTEST_VERIFY') or 'attest-verify', '--from-file', str(path), *flags,
               '--expect-signer-role=burn', f'--expect-evm-rpc-host={signer["evm_rpc_host"]}',
               f'--expect-evm-rpc-ca-sha256={signer["evm_rpc_ca_sha256"]}']
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        raise CheckError(f'attest-verify rejected the bundle: {result.stderr.strip()}')
    # The address comes from the verified output, not from the file.
    found = re.findall(r'^ *public_keys\.evm_address: *(0x[0-9a-fA-F]{40})$', result.stdout, re.M)
    if len(found) != 1:
        raise CheckError('attest-verify did not print one EVM address')
    if found[0].lower() != signer['evm_address']:
        raise CheckError(f'attests {found[0]}, but {SIGNERS_FILE} has {signer["evm_address"]}')


def cast(*args):
    # The RPC URL can carry a key: pass it in the environment, and print no
    # cast error text.
    env = dict(os.environ, ETH_RPC_URL=os.environ['ARB_RPC_URL'])
    result = subprocess.run(['cast', *args], capture_output=True, text=True, env=env)
    if result.returncode != 0:
        raise CheckError(f'cast {args[0]} failed')
    return result.stdout.strip()


def contract_signers(proxy):
    chain = cast('chain-id')
    if chain != EVM_CHAIN_ID:
        raise CheckError(f'RPC chain id {chain} is not {EVM_CHAIN_ID}')
    output = cast('call', proxy, 'getEnclaveSigners(uint256)(address[])', SOURCE_CHAIN_ID)
    return {a.lower() for a in re.findall(r'0x[0-9a-fA-F]{40}', output)}


def run(args):
    flags, proxy = release_flags(args.pcr_file, args.image_env)
    signers = read_signers(args.directory)
    if args.proposed_signers is not None:
        source = 'the proposed list'
        expected = unique([address(a.strip(), '--proposed-signers')
                           for a in args.proposed_signers.split(',')], '--proposed-signers')
    else:
        source = f'getEnclaveSigners({SOURCE_CHAIN_ID}) of {proxy}'
        if not os.environ.get('ARB_RPC_URL'):
            raise ConfigError('ARB_RPC_URL required (an Arbitrum One RPC)')
        expected = contract_signers(proxy)

    failed = False
    attested = set()
    for signer in signers:
        passed = True
        for name in signer['bundles']:
            try:
                verify_bundle(args.directory / name, signer, flags)
                print(f'OK: {name}: signer {signer["name"]}, {signer["evm_address"]}, '
                      f'RPC host {signer["evm_rpc_host"]}, CA {signer["evm_rpc_ca_sha256"]}')
            except CheckError as error:
                passed = False
                print(f'FAIL: {name}: {error}', file=sys.stderr)
        if passed:
            attested.add(signer['evm_address'])
        failed |= not passed
    for missing in sorted(attested - expected):
        failed = True
        print(f'FAIL: {missing} is attested but is not in {source}', file=sys.stderr)
    for unproven in sorted(expected - attested):
        failed = True
        print(f'FAIL: {unproven} is in {source} but has no verified attestation', file=sys.stderr)
    if failed:
        return 1
    print(f'OK: the {len(attested)} attested signers equal {source}')
    return 0


def main():
    parser = argparse.ArgumentParser(description='Verify all burn signer attestations.')
    parser.add_argument('directory', type=Path)
    parser.add_argument('--pcr-file', required=True)
    parser.add_argument('--image-env', required=True)
    parser.add_argument('--proposed-signers', help='compare with this list, not with the contract')
    try:
        return run(parser.parse_args())
    except ConfigError as error:
        print(f'verify-attestations: {error}', file=sys.stderr)
        return 2
    except (CheckError, OSError) as error:
        print(f'FAIL: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
