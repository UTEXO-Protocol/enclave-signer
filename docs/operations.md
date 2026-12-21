# Operations

How to launch, check and restart an enclave on a Nitro host. The settings
are in [configuration.md](configuration.md), the image build in
[building.md](building.md), and local development in the
[README](../README.md#run-locally).

## Launch

A launch has these steps, in this order:

1. Start the host proxies for the endpoints that the enclave reaches.
2. Run the enclave.
3. Send the runtime limits file, if the host has one
   ([runtime-limits.md](runtime-limits.md#after-a-restart)).
4. Send the launch values once (`set-endpoints`).
5. Check the attested launch policy (`verify-launch`).
6. Start the parent.
7. Initialize the keys: `init` on a mint signer,
   `init --cloning-secret-file <file>` on the first burn signer, and `clone`
   on each other burn signer ([cloning.md](cloning.md)). A burn signer that
   got `init` without the secret can never donate its seed.

By hand:

```bash
# Host proxies. Allowlist each upstream.
vsock-proxy 8002 <EVM_RPC_HOST> 443

nitro-cli run-enclave --cpu-count 2 --memory 4096 --enclave-cid 16 \
  --eif-path build/utexo-bridge-enclave.eif

# Once per boot. The enclave signs nothing before it.
utexo-bridge-parent-cli --addr vsock://16:5000 set-endpoints \
  --evm-rpc-host <EVM_RPC_HOST> --evm-rpc-tls-port 443 --evm-rpc-ca-der-file ca.der \
  --kms-key-arn <KMS_KEY_ARN> --kms-region <KMS_REGION> --kms-seed-id <KMS_SEED_ID>   # mint only

GRPC_HOST=0.0.0.0 GRPC_PORT=50051 USE_VSOCK=true ENCLAVE_VSOCK_CID=16 \
  GRPC_TLS_CERT_FILE=server.pem GRPC_TLS_KEY_FILE=server.key \
  GRPC_TLS_CLIENT_CA_FILE=client-ca.pem GRPC_TLS_ACL_FILE=clients.acl \
  HEADER_ELECTRUM_URL=ssl://<electrum-host>:50002 \
  ./utexo-bridge-parent
```

- A burn signer gets its Bitcoin headers from the header sync of the
  parent. Without `HEADER_ELECTRUM_URL` it never becomes ready.
- A mint signer also needs the KMS proxy and the parent's storage settings
  ([kms-persistence.md](kms-persistence.md)).
- The CLI of a Nitro host is built with the parent feature `vsock`
  ([building.md](building.md#workspaces)).
- On a host with the vsock guard, run each of these commands through
  `sudo utexo-run` ([Vsock access](#vsock-access)).

Before an enclave takes traffic, check that a genuine request of its flow
succeeds and that a request of the other flow is refused. Complete
[rollout acceptance](role-rollout.md) for the intended backend deployment;
it covers attested identities, registration, routing and configuration.

### `deploy-host.sh`

`deploy/deploy-host.sh` runs steps 2 to 6 for one enclave and its parent. It
needs `GIT_SHA`, `BUCKET`, `AWS_REGION`, `CLUSTER_DIR` and `SIGNER_ROLE`
(`mint` or `burn`). It installs the systemd units of that enclave and fetches
the artifacts of that commit from S3.

- It starts no host proxy. Run `deploy/host-prep-evmrpc.sh` first: it starts
  the EVM RPC proxy and writes the `EVM_RPC_HOST` and `EVM_RPC_TLS_PORT`
  that the launch sends.
- Root downloads the artifacts and their checksums into a new release
  directory that only root can write. It checks the checksums of the EIF and
  of the host binaries, and the PCR0 of the EIF file, against the published
  files. `utexo` hashes the files that `HOST-SHA256SUMS` names.
- Deployment and the enclave controller check the entire host's Nitro inventory.
  A malformed identity or a duplicate name, CID or enclave ID blocks enclave
  start, stop and deployment for every CID on that host. With a valid inventory,
  the deploy stops the two units for the selected CID. It publishes the staged
  environment files, controllers and units only after the units have stopped
  and Nitro confirms that the selected enclave is absent. A failed check
  keeps the staged release out of service.
- After startup, the deploy checks the selected enclave's identity, state
  and PCR0. Debug mode skips the PCR0 comparison. It matches the TCP listener
  inodes on the gRPC and health ports to the file descriptors of this CID's
  active Parent. A missing or foreign listener keeps the older releases.
- It checks its inputs before it changes a service: the `utexo` user, the
  vsock guard and the access to the Nitro device
  ([Vsock access](#vsock-access)), the proxies that the enclave uses, the TLS
  files of the parent and the limits file as the units see them, the working directory of
  the parent, the RPC files, and the memory pool. Just before stopping the
  running enclave, it opens `/dev/nitro_enclaves` read-write as `utexo`
  and checks the proxies again.
- One deploy runs at a time on a host. Another deploy, also one of another
  CID, stops before it changes anything.
- It does a cold deployment. It does not initialize keys, and it is not a
  rolling restart.
- `ENCLAVE_CID` sets the enclave's VSOCK context ID, its address on this host.
  The default is `16`. The supported CIDs `16`, `18`, `20` and `24` use parent
  gRPC ports `50051`, `50052`, `50053` and `50055`, respectively. `SIGNER_ROLE`
  selects the Burn or Mint image independently of the CID.
- `ENCLAVE_CPU_COUNT` defaults to 2 vCPUs. Request whole cores from the
  Nitro CPU pool. A replacement can reuse its CID's vCPUs. Other running
  enclaves keep theirs.

Each CID has its own files, and a deploy changes only those:

| What | Where |
|------|-------|
| Working directory of the parent, and the attestation bundles of `deploy/verify-identity.sh` | `<CLUSTER_DIR>/enclave-<CID>/<git_sha>/rgb-<role>/` |
| Launch file of the enclave | `/etc/utexo/enclave-<CID>.env` |
| Settings of the parent | `/etc/utexo/parent-<CID>.env` |
| Control scripts | `/usr/local/lib/utexo/<CID>/` |
| Release that the units run: the EIF, its manifests, the parent, the CLI, and the copies of the EVM RPC CA and the private RPC path | `/usr/local/lib/utexo/<CID>/release-<short git_sha>-<role>.<random>/`, named by `RELEASE_DIR` in the two env files |
| Units | `utexo-enclave@<CID>.service`, `utexo-parent@<CID>.service` |

- `CLUSTER_DIR` is the root of the working directories. The `utexo` user must
  be able to write it. It must not be under `/home`, `/root`, `/run/user`,
  `/tmp` or `/var/tmp`: the units do not see these directories.
- The parent starts only while its env file and the enclave env file name
  the same release. Run `deploy-host.sh` again when they do not.
- The deploy stops and starts only the two units of its CID. These instance
  units take precedence over a shared template unit.
- The deploy does not kill a process by its name. An unmanaged parent that
  holds the ports of the selected CID must be stopped by its operator.

A host with the shared `/etc/utexo/enclave.env` and shared template units
moves to this layout one CID at a time. Deploy each CID with its approved
launch inputs, and supply its CA and private RPC path again, also when they
are in the shared files: the script copies them into the release directory for
that CID. On the first deploy of each CID after `host-prep-vsock.sh`, supply
them in files that `utexo` can read. The script leaves the shared files,
templates and wrappers in place for the CIDs that use them. Do not remove them
until every CID is deployed this way. Verify the identity and the readiness of
each CID before it takes traffic, and keep the quorum that the other signers
need.

### Memory

`--memory` must be at least 4096 MiB, a whole number of GiB. The enclave
needs 3072 MiB of usable memory (`enclave/src/memory.rs`), and the kernel and
the root file system keep part of the launch value. A release enclave refuses
to start with less, or when it cannot read its memory total. It also refuses
to start when its limits in force need more, with a scratch file and a
validator child for each request: the refusal names the MiB they need.
nitro-cli gives an enclave whole hugepages, 1 GiB pages first, so the deploy
scripts refuse a value that is not a whole number of GiB. `ENCLAVE_MEMORY` sets the value for `deploy-host.sh`; its default is the
minimum.

A release signer also refuses to start when its probe validator child
does not start or confine itself, or when the OOM settings of the kernel or
the OOM score adjustment of the enclave process could end the enclave
process before a validator child
([tee-spec.md](tee-spec.md#validator-child)). It sets
`vm.overcommit_memory` itself first, and refuses to start when it cannot. Its
panic on the console names the reason. A start logs "validator child ready".

The allocator pool. `memory_mib` in `/etc/nitro_enclaves/allocator.yaml`
sets the hugepage pool when `nitro-enclaves-allocator.service` starts.

- The pool comes out of the memory of the parent instance. Leave enough for
  the system and the parents. If the allocator cannot reserve the pool, its
  service fails and no enclave of the host starts. A new start of the
  allocator does not start the enclave units: set `memory_mib` to a value
  that the instance can hold, then reboot the host or start the
  `utexo-parent@` units. Each parent unit also starts its enclave unit and
  the allocator.
- The allocator refuses to change the pool while an enclave runs, and the
  enclave units require its service. So a restart of the allocator stops and
  restarts every enclave of the host, which removes their keys. Change the
  pool only when every enclave of the host can stop.
- `deploy-host.sh` refuses a pool that is smaller than the launch value of
  its one enclave, before it downloads or stops anything. It does not count
  the pages that another enclave holds.
- `/usr/local/lib/utexo/<CID>/utexo-enclave-ctl.sh check <CID>` makes the
  same checks and changes nothing. Run it before each step of a rolling
  restart: `systemctl restart` stops the old enclave before the new one
  starts. `start` itself refuses only when the free hugepages cannot hold its
  own enclave.

`check` reads its values from `/etc/utexo/enclave-<CID>.env`, the file that
systemd gives to the unit. Run it as root, or as a user that can read the
file. A key that is not in the file gets its default. `check` reads only
plain lines, on which it reads the same values as systemd:

- `KEY=value`. The key has only ASCII letters, digits and `_`, and does not
  start with a digit. The key and the `=` can have blanks around them. The
  value has no backslash. It can have one pair of the same quotes around it,
  and no other quote.
- A comment line. Its first character that is not a blank is `#` or `;`, and
  it does not end with a backslash.
- A blank line.

A plain line has only tabs and printable ASCII, and at most 4096 bytes. It
can end with a carriage return. The file has at most 65536 bytes. `check`
refuses a file with any other line, because systemd joins, splits, changes
or ignores such lines. Write the file again with plain lines only.

A new launch value needs one check before a release. Run one image at that
value with `ENCLAVE_DEBUG_MODE=1`. `nitro-cli describe-enclaves` must show
the value in `MemoryMiB`, and the "memory check passed" line on the console
must report a `total_mib` of at least the usable minimum.

## Vsock access

The signer host uses the Ubuntu Server 26.04.1 LTS amd64 EC2 AMI. On its
`7.0.0-1018-aws` kernel with systemd 259, the guard loaded at boot and refused
a vsock socket outside `utexo.slice`. Before changing
the host, `deploy/host-prep-vsock.sh` checks that `systemd-run` accepts
`--expand-environment=no` so `utexo-run` can pass command arguments literally.

A process that can open a vsock socket on the parent instance can send every
enclave request to the enclave
([parent-mtls.md](parent-mtls.md#access-matrix)). On a host that
`deploy/host-prep-vsock.sh` prepared, only the UTEXO services can open one:

- The enclave, parent and metrics units run as `utexo`, a system user with no
  login shell. The Nitro device and `/run/nitro_enclaves`, where the sockets
  of the running enclaves are, belong to the `ne` group of nitro-cli.
  An existing `utexo` account must use the `nologin` shell and have `utexo`
  as its primary group. Host preparation refuses any other local account with
  that GID as a primary or supplementary group because the group can read the
  private RPC path. It also checks the member list of `ne` and each account's primary GID.
  It removes `ubuntu` as a supplementary member and refuses the host if any
  account besides `utexo` would retain access. Before
  `utexo` joins `ne`, the script stops the metrics reporter of
  `deploy/host-prep-metrics.sh` and makes it run as `utexo` in `utexo.slice`.
- These units run in `utexo.slice`. A BPF LSM program, the vsock guard,
  refuses a vsock socket with `EPERM` to every process outside that slice.
  `utexo-vsock-guard.service` loads it at boot. The kernel must run the BPF
  LSM: `bpf` in its `lsm=` parameter at every boot. A process keeps a vsock
  socket that it opened before the guard, so the guard attaches only at boot.
  When `utexo.slice` starts again, the guard unit starts before the units and
  the `utexo-run` commands in the slice, and changes the allowed cgroup to the
  new slice cgroup.
- Each vsock proxy, `vsock-proxy-evmrpc.service` and
  `vsock-proxy-kms.service`, runs in `utexo.slice` as a dynamic user of its
  own. Another service that needs vsock must also run in `utexo.slice`, and
  must run the guard check before it starts. The script masks and stops
  `sshd-vsock.socket`, the SSH server on vsock that `systemd-ssh-generator`
  can add: the guard refuses its socket.
- The enclave, parent and proxy units refuse to start while the guard does
  not run. A proxy unit counts as started once its process listens on the
  vsock port that the enclave uses for it. An enclave unit starts after the
  proxy units, and only while the proxies that it uses run. A process outside
  the slice cannot take a proxy port, because it cannot open a vsock socket.
  If a required proxy fails during boot, its retry does not start the failed
  CID. Once the EVM RPC proxy (and the KMS proxy for Mint) is active and
  listening, run `sudo systemctl start utexo-parent@16.service` for CID 16,
  substituting the affected CID. The Parent unit starts its enclave dependency.
  Follow [Restart and upgrade](#restart-and-upgrade) to recover and verify the
  signing identity before returning the CID to service.
- Users other than root can log in only after the guard check passes: a
  drop-in runs it before `systemd-user-sessions.service`. When the guard does
  not load at boot, `/run/nologin` stays and no vsock unit starts, so no
  enclave or proxy runs. A background process can still create a vsock socket
  in that boot, but finds no enclave or proxy to reach. Use SSM Run Command or
  the serial console as root, and read `journalctl -u utexo-vsock-guard.service`.

Limits:

- Root can run any process in `utexo.slice`, remove the guard, or boot the
  host without it. A user that can use `sudo`, such as `ubuntu`, is root here.
- A process in `utexo.slice` can open any vsock connection. Every signing
  check still runs inside the enclave.
- The guard covers vsock sockets only. The TCP ports of the parent have their
  own access rules ([parent-mtls.md](parent-mtls.md#access-matrix)).

Prepare a host once. Each reboot stops every enclave of the host. Before the
first reboot, make sure that each signer of the host can get its seed again: a
mint signer through KMS, and a burn signer from a live donor on another host
with the same PCRs and attested policy ([Restart and upgrade](#restart-and-upgrade)).

Before that reboot, check that the Parent can read its mTLS files for every CID
you plan to deploy on this host. If the `utexo` service account does not yet
exist, create it with the same settings as host preparation:

```bash
sudo useradd --system --user-group --home-dir /var/lib/utexo --no-create-home \
  --shell /usr/sbin/nologin utexo
```

Set the CID list and TLS directory to the values for this host. The check opens
each file as `utexo` with the Parent's filesystem restrictions and reports the
path of any missing, empty or unreadable file.

```bash
cids=(16 24)  # Replace with every CID planned on this host.
sudo systemd-run --quiet --wait --pipe --collect --expand-environment=no \
  -p User=utexo -p ProtectHome=yes -p PrivateTmp=yes -- \
  /bin/sh -c '
    dir=$1
    shift
    [ "$#" -gt 0 ] || exit 1
    status=0
    for cid do
      for name in server.pem server.key client-ca.pem clients.acl; do
        file=$dir/$cid/$name
        if ! (test -f "$file" && test -s "$file" && : < "$file"); then
          printf "Missing, empty or unreadable: %s\n" "$file" >&2
          status=1
        fi
      done
    done
    exit "$status"
  ' check "${PARENT_TLS_DIR:-/etc/utexo/tls}" "${cids[@]}"
```

If the check fails, provision the named files and grant `utexo` access through
their parent directories. Keep the server key private. Repeat the check and
proceed with the reboot only when it succeeds.

1. When `/sys/kernel/security/lsm` has no `bpf`, add `bpf` at the end of the
   `lsm=` kernel parameter and reboot. On this AMI, a GRUB drop-in under
   `/etc/default/grub.d/` can append
   `lsm=<list>,bpf` to `GRUB_CMDLINE_LINUX_DEFAULT`, then run `update-grub`.
   For `<list>`, take the `lsm=` that the GRUB settings give, or else the
   content of `/sys/kernel/security/lsm`.
2. Run `bash deploy/host-prep-vsock.sh` as root. It checks the service account,
   installs the guard, `utexo.slice`, `utexo-run` and the proxy settings, and
   enables the guard.
3. Reboot. The guard loads at boot, before the services start. Until the
   reboot, a proxy that restarts does not start, and a unit that wants the
   guard makes `utexo-vsock-guard.service` fail: the loader attaches a first
   guard only at boot. A run of the script before the reboot accepts that
   failure and asks for the reboot again.
4. Run `bash deploy/host-prep-vsock.sh` again. It checks the guard and
   restarts the running proxies.
5. On every Stage and release-test target host, create a working directory
   that `utexo` can enter and write. Choose an absolute path outside `/home`,
   `/root`, `/run/user`, `/tmp` and `/var/tmp`. This example uses
   `/var/lib/utexo/tee`.

   ```bash
   sudo -u utexo -- mkdir -p -m 0700 /var/lib/utexo/tee
   sudo -u utexo -- sh -c 'cd /var/lib/utexo/tee && test -w .'
   ```

6. Before the first rollout, the repository owner or an administrator sets both
   GitHub Actions variables to the base directory prepared on the hosts. The
   deploy appends the CID, commit and signer role.

   | Deployment | Variable scope | Variable | Value |
   | --- | --- | --- | --- |
   | Stage | Repository | `CLUSTER_DIR` | `/var/lib/utexo/tee` |
   | Release test | `release-test` environment | `RELEASE_TEST_CLUSTER_DIR` | `/var/lib/utexo/tee` |

7. For one CID at a time, run `deploy-host.sh`, initialize or clone the keys
   ([Launch](#launch), step 7), and run `deploy/verify-identity.sh`. Go to the
   next CID only when this one passes. On a host that reports metrics, run
   `deploy/host-prep-metrics.sh` again after the deploys. Until then, the
   reporter can report `EnclaveResponsive` as 0 for every CID.

Run the parent CLI, `nitro-cli run-enclave` and `nitro-cli console` as root
through `utexo-run`. It
runs the guard check, then one command as `utexo` in `utexo.slice`, with the
working directory, terminal and environment of the caller. The command can read
only the files that `utexo` can read. Use the active release's `CLI` from
`/etc/utexo/enclave-<CID>.env`, as in the [readiness check](#readiness).

Run `nitro-cli describe-enclaves` and `nitro-cli terminate-enclave` as
`utexo` too, with `sudo runuser -u utexo -- nitro-cli`: they open no vsock
socket. Do not run nitro-cli as root: the
`ne` group can write the log directory of nitro-cli, and nitro-cli as root
follows a link there and makes its target writable by all users.
`deploy/verify-identity.sh` runs as root, and runs nitro-cli and the CLI as
`utexo` itself.

## Launch check

`utexo-enclave-ctl.sh start` runs `set-endpoints` and then
`utexo-bridge-parent-cli verify-launch --pcr-file <PCR.json> --image-env <IMAGE-ENV.json> --signer-role <role>`,
with the launch values as flags or in its environment.

Before keys exist, `GetAttestedPublicKey` attests the policy only.
`verify-launch` verifies that document for a fresh nonce against `PCR.json`.
It then compares every attested policy field with the deploy inputs: the
image role, `IMAGE-ENV.json` (the env of the measured image, from the build)
and the `set-endpoints` values. On a mismatch it names the field, the
expected value and the attested value. The enclave is then terminated, its
unit stops, and the deploy exits before a parent starts.

- `verify-launch` accepts a `Production` policy only. It refuses a
  public-Signet image.
- `export-attestation --allow-development-policy` exports a bundle of an
  enclave that attests `Development` with a real NSM document, such as a
  public-Signet image. It needs approved PCRs that are not zero. It verifies
  those PCRs, not the role and not the endpoint settings. Approve the launch
  values separately.
- `ENCLAVE_DEBUG_MODE=1` skips the check, because the PCRs are zero.
- The check runs on the host. It protects against a wrong launch, not against
  a compromised host. An outside verifier runs its own check
  ([verify-a-signer.md](verify-a-signer.md)).

## Readiness

```bash
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5001/health
```

- `200`: the launch values are set and the signing key is loaded. A burn
  signer also needs a fresh header chain with at least
  `SPV_MIN_CONFIRMATIONS` headers above the checkpoint. A mint signer does
  not.
- `503`: the enclave is not ready, cannot be reached, or did not answer
  within the probe timeout (5 s). While other requests still occupy the
  enclave, an unanswered probe gives the enclave's last answer instead: the
  enclave queues the probe behind the signs it runs.

A `200` does not prove that a signing request will succeed. The probe does
not contact the EVM RPC.

The body has the readiness, key, phase and SPV fields, and the header-sync
status of the parent:

```json
{"header_sync": {"state": "synced", "source_tip": 412345, "enclave_tip": 412345, "lag_blocks": 0, "tip_age_secs": 41, "last_ok_unix": 1790000000, "last_error": null}}
```

`state` is `synced`, `syncing`, `stalled` (three failed steps in a row),
`off` (a build with no header chain) or `unconfigured` (no
`HEADER_ELECTRUM_URL`). It does not change the HTTP code.

The probe binds to loopback (`HEALTH_HOST`, `HEALTH_PORT`). Keep it away from
other hosts. The deploy script gives the three parents the health ports
50061 to 50063, and the parent Docker image uses the probe as its
`HEALTHCHECK`. The CLI gives the enclave part of the answer, without
`header_sync`:

```bash
CLI=$(sed -n 's/^CLI=//p' /etc/utexo/enclave-16.env)
sudo utexo-run "$CLI" --addr vsock://16:5000 health
```

`GET /live` on the same port answers `200` while the parent serves. It does
not ask the enclave, so a liveness check that restarts the parent uses it,
not `/health`.

Hosts that reach the parent over gRPC, such as the listener, call
`ParentService.Health`. It runs the same probe and answers `ready`, a
`reason` when not ready, the enclave fields and the `header_sync` state. A
parent that is not ready answers normally with `ready: false`. An error
status means the call did not reach the probe: a transport or ACL failure, an
overloaded parent shedding the call, or the request timeout.

## Lost `SetEndpoints` reply

`utexo-enclave-ctl.sh start` terminates the enclave that it launched if
`set-endpoints` or the launch check fails. That enclave has no key. Run
`start` again.

After a manual `set-endpoints` with no reply, do not send it again blindly:
the enclave refuses a second set. Read the state first with the `health`
command. Its exit code 1 means "not ready" or no answer: read the
`Endpoints set` and `Key loaded` lines. With no such lines, the read failed.

| `Endpoints set` | `Key loaded` | Action |
| --- | --- | --- |
| false | any | The set did not take effect. Send `set-endpoints` again. |
| true | false | The set took effect. Run `verify-launch` with `--pcr-file`, `--image-env`, `--signer-role` and the same launch values. On a mismatch, terminate the enclave and start it again. It has no key to lose. |
| true | true | The set took effect. Do not run `verify-launch`: it refuses an enclave with keys. Do not restart: a restart removes the keys. Check the attested values with `attest-verify`, through the parent. On a mismatch, stop and report. |

## Restart and upgrade

A restart removes the keys in memory. systemd restores only the processes.
A fault of rgb-lib, on the consignment of a burn or the fascia of a mint or
refill, ends only a validator child, not the enclave process, so it removes
no key ([tee-spec.md](tee-spec.md#validator-child)). So does a fault of the
decoder of a PSBT, a header batch or an EVM RPC response: the child decodes
each one before the enclave process does.

- A mint signer recovers its seed with `init`, through KMS. It needs the
  verified address pin ([kms-persistence.md](kms-persistence.md)).
- A burn signer clones its seed again from a live donor with the same PCRs
  and the same attested policy ([cloning.md](cloning.md)). The seed exists
  only in enclave memory, so recovery needs a live donor.
- A new image has new PCRs. Approve them, and update the verifier
  expectations and the KMS key policy, before the image takes traffic. A burn
  signer on a new image cannot clone from an enclave of the old image: it
  starts from a new seed.
- New launch values need a new launch of the same EIF. The PCR allowlists do
  not change. On a mint signer a new EVM RPC host or CA also needs a
  [re-encrypted seed](kms-persistence.md#re-encrypt-a-seed-under-another-context).

Follow [rollback and identity continuity](role-rollout.md#rollback-and-identity-continuity)
for verifier/KMS approvals, retained burn donors and registration transitions.
Do not stop the last compatible burn donor during an upgrade.

## Debug mode

`nitro-cli run-enclave ... --debug-mode` zeroes PCR0, PCR1 and PCR2, so
attestation against pinned PCRs fails. Use it only to read logs:

```bash
sudo utexo-run nitro-cli console --enclave-id $(sudo runuser -u utexo -- nitro-cli describe-enclaves | jq -r '.[0].EnclaveID')
sudo runuser -u utexo -- nitro-cli describe-enclaves
sudo runuser -u utexo -- nitro-cli terminate-enclave --enclave-id <id>
```
