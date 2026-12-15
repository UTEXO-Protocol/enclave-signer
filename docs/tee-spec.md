# Nitro Enclave Signer: technical specification

- **Component:** `enclave-signer` (the enclave validator and signer, and its
  parent adapter).
- **Reviewed:** 2026-11-10 against repository code. Deployment was not
  checked.

This document states what the enclave trusts, what it checks and what it
signs. It describes implemented behavior and its limits. It is not a security
audit, and it says nothing about the deployed listener or contracts. MUST and
MUST NOT name rules that the code enforces under the stated build and trust
assumptions. [Known limits](#10-known-limits) lists what the rules do not
cover.

The bridge has two flows. Each flow has its own signer image:

| Flow | Direction | Image | Ordered checks |
|------|-----------|-------|----------------|
| Mint | EVM -> RGB | `mint-signer` | [mint-flow.md](mint-flow.md) |
| Burn | RGB -> EVM | `burn-signer` | [burn-flow.md](burn-flow.md) |

The flow documents give the checks of one request, in order. This document
gives the rules that the flows share. The [documentation index](README.md)
lists the other documents.

## 1. Purpose

The enclave signer authorizes bridge operations. It runs inside an AWS Nitro
Enclave. It makes EVM release signatures and Bitcoin PSBT signatures with its
own keys. The receiving contracts and wallets must accept the intended signing
identities.

Its job is to move trust away from the host operator. A request from a
compromised parent, listener or backend must pass the checks of its route. The
enclave derives the evidence itself: RGB consensus over a consignment (burn),
the RGB data that a mint transaction commits (mint), Bitcoin SPV inclusion,
EVM deposit events, and the bindings between the chains. A flag in a request
is never evidence. The EVM RPC is a trust exception (section 2).

A failed check returns an error and no signature. In a release image a
missing pin, proof, receipt or feature refuses the request; it never selects
a weaker path.

## 2. Trust model

```
Internet -- orchestrator -- EC2 parent (UNTRUSTED) -- vsock -- Nitro Enclave (TRUSTED)
                                  |                                    |
                              listener, backend,                 keys, validation,
                              vsock proxies                      signing
```

| Actor | Trusted for | Not trusted for |
|-------|-------------|-----------------|
| Nitro hardware and NSM | Isolation, measurement (PCRs), attestation signing, entropy | - |
| Enclave code (this repository) | Validation, key custody, signing | - (the attestation measures it) |
| Validator child | The verdict of rgb-lib on one consignment of a burn, or its inspection of one fascia of a mint or refill. It is this code in a new process, with no key or secret. It also decodes each PSBT, header batch and EVM RPC response of the request first; the enclave takes nothing from that decode but its end. | Any resolver answer: the enclave gives each one. The parts of a verdict or an inspection that the enclave checks again, and every rule the enclave applies to an inspection ([section 3](#validator-child)). |
| Parent, listener, backend | Liveness and delivery of data. On a public-Signet image, also the Bitcoin headers that the parent sends ([known limits](#10-known-limits)). | Every claim in a request. The enclave checks each one. |
| EVM RPC (pinned host and CA) | Mint signer: receipts, canonical blocks and the selected finality head. Burn signer: only the content of an asset's reject list. | TLS authenticates the endpoint. It does not prove EVM history or the answer of an `eth_call`. |
| Bitcoin indexer | Nothing. The enclave makes no indexer call. | - |
| Bridge contracts and their governance | Honest deposit events. The on-chain release rules and the signature quorum. | - |
| Operator | Deployment, launch values, the cloning secret | Export of the plaintext seed |
| AWS KMS (mint only) | Seed generation, encryption and decryption, under the configured key policy | - |

**Residual trust.** AWS (Nitro isolation and the attestation root CA), this
code and its validation libraries, the compiled-in Bitcoin checkpoint, the
pinned EVM RPC, and the Bridge contract with its governance. The enclave pins
the Bridge address, not its code: an upgraded Bridge could emit false
`FundsIn` events and so back mints that have no deposit. Mint seed recovery
also trusts AWS KMS, its key policy and the administrators of that key: a
principal that can change the policy or re-encrypt a seed selects the EVM RPC
endpoint of the signer. A public-Signet image also trusts the parent for its
Bitcoin headers.

**EVM RPC (accepted by design).** TLS ends inside the enclave and
authenticates the configured host against the pinned CA. The host relay can
block or delay traffic. It cannot change an answer without detection. A TLS or
RPC failure refuses the request.

The mint signer checks that a deposit receipt succeeded, that it holds
exactly the expected events from the pinned contract, that the operation id
and the amounts match the request, that the head selected by
`EVM_FINALITY_TAG` covers the receipt, and that the block hash at its height
is the canonical one. The receipt, the blocks and the head come from the same
provider. So these are consistency checks, not a proof of EVM consensus: an
approved provider that is faulty or compromised can return a false history
that is consistent with itself. A production policy refuses the `latest`
tag.

The burn signer reads no deposit. It derives each deposit id, and it reads
the RPC only for a reject list.

**Clock.** The deadline check, the SPV tip-age and tip-height checks, the
header time rule, the header rate limit and the certificate checks read the
system clock.
Inside Nitro this is the hypervisor clock, and the enclave uses no attested
time. So the AWS hypervisor is trusted for coarse time, as it is for
isolation. No request sets the clock. On Linux the enclave copies the
hypervisor PTP clock into `CLOCK_REALTIME` at boot and then at a fixed
interval (`enclave/src/clocksync.rs`). A release build refuses to boot when
the first copy fails or the sync thread does not start; a dev build logs it
and runs without the sync. A failed later copy is logged and leaves the
clock unchanged.

## 3. Architecture

Four crates:

- **`enclave`** runs inside the enclave: boot, the connection loop, request
  dispatch, the security policy, key custody, cloning, attestation, and the
  validators under `networks/rgb/` and `networks/evm/`.
- **`enclave-proto`** is the vendored `enclave` protobuf package. Its Rust is
  committed, so no code generator enters the measured build.
- **`attestation-verify`** verifies Nitro attestation documents and defines
  the encoding of the security-policy commitment. The enclave and every
  verifier use the same code.
- **`parent`** is the untrusted adapter on the EC2 host: the gRPC server, the
  operator CLI and the `attest-verify` CLI.

Diagrams: [components](diagrams/01-components.md),
[deployment](diagrams/02-deployment.md).

### Request path

The listener calls the parent over gRPC with mTLS. The parent sends one
`EnclaveRequest` to the enclave over vsock and reads one `EnclaveResponse`.
The frame is a 4-byte little-endian length and a protobuf message, with no
version field. Each connection carries one request.

- Before it decodes a frame, the enclave refuses one above
  `max_message_bytes`, and one with more field occurrences than
  `max_wire_elements`.
- 4 worker threads (`WORKER_THREADS`) serve a queue of 16 connections
  (`MAX_QUEUED_CONNECTIONS`).
- Each socket read or write can block for `io_idle_timeout_secs`. The socket
  deadline `total_request_timeout_secs` starts when the connection is
  accepted, time in the queue included.
- The socket deadline does not cancel the work of a handler, with two
  exceptions: a validator child
  ([validator child](#validator-child)) and the EVM RPC calls of a
  sign request both end `RESPONSE_MARGIN` before it, which leaves time to
  parse the last response. Other work can go on after the deadline; its reply is then lost.

### Validator child

Each signer runs rgb-lib in a child process: the burn signer its
consignment validation and inspection, the mint signer its fascia
inspection. A fault of rgb-lib then ends the child, not the enclave process
that holds the seed. The same child first decodes the other external bytes
that the enclave decodes with a third-party decoder: each PSBT, header batch
and EVM RPC response.

**What runs in the child.** On the burn signer, the rgb-lib part of Stage 2
of a burn ([burn-flow.md](burn-flow.md)) on one consignment: the strict
decode of the file, rgb-lib's validation and inspection, and the summary of
the burn. The payload checks of Stage 1, every resolver answer, and every
check on the summary run in the enclave process.

On the mint signer, rgb-lib's `inspect_fascia` on the fascia of one mint or
refill ([mint-flow.md](mint-flow.md), Stage 3): the strict decode of the
fascia, the proof of its commitments, and the check of each transition of
the pinned asset against the BFA schema. The checks before it, and every
rule on the inspection, run in the enclave process: the close method, the
one transition that the signer reads, the side transitions, and the mint and
refill rules after them.

On both signers, a decode job: before the enclave process decodes a PSBT, the
headers of a `SubmitHeaders` or the body of an EVM RPC response, the child
runs the decoder that the enclave runs on those bytes next. For a PSBT that is
`Psbt::deserialize`. For a header it is the consensus decode, the proof of
work against the header's own target and its work. For an EVM RPC response it
is the JSON-RPC packet decode, Alloy's typed result decode, and the decode
of a receipt's deposit logs and of an `eth_call` result. If a result has the
wrong type, Alloy also tries to read it as an RPC error in both processes.
The decoders are deterministic, and the child decodes on a thread with half
the stack of a worker thread (`DECODE_STACK_BYTES`). So when
the child ends its decode, the enclave's decode of the same bytes ends too.
The enclave then decodes the bytes itself, and keeps its own result and its
own error. The decode covers only the code that the child runs: the checks of
a header against the chain, such as linkage and `nBits`, run in the enclave
process. The child decodes a PSBT once for a request, although the enclave
decodes it at several steps. The enclave sends a PSBT to the child before it
takes the lock of its keys, so a slow decode does not hold the keys from
other requests. Before the child gets a header batch, the
enclave refuses a batch over `max_headers_per_submit` and a header that is not
80 bytes. Each EVM RPC call has a deadline that includes the child's decode
and the enclave's typed result decode. Synchronous decoding in the enclave
can finish after the deadline. The worker then discards the late result and
returns the call's timeout error.

These decodes stay in the enclave process: the request frame, the gas
transaction and its calldata, attestation documents, the replies of the KMS
broker, and TLS and HTTP.

**How it starts.** For each burn `Sign` that passes Stage 1, the enclave
writes the consignment to a scratch file. For each mint `Sign` and each
`SignRightsRefill` that reaches its fascia, the enclave writes the fascia to
one. The first job of a request, a validation, an inspection or a decode,
starts the child of the request: the enclave starts its own binary again,
through `/proc/self/exe`, with the one argument `--rgb-validator`
(`CHILD_ARG`). With exactly this argument, `main` serves the jobs of the
request before any boot step. The enclave itself starts with no argument, so
the host cannot select this mode.

- The exec gives the child a new address space: it holds no seed, key,
  cloning secret or RPC client.
- Its environment has only the `RUST_LOG` of the enclave, if set.
- Its fd 0 is one end of a Unix socket pair. Its stdout is `/dev/null`, and
  its stderr is the console of the enclave.
- A request has at most one child. Each job of the request goes to that
  child, one at a time. The worker ends and reaps it before it writes the
  reply. A job that ends without a verdict ends the child, and the next job
  of the request starts a new one.

**What crosses the boundary.** Frames with the layout of a request frame.
Their messages are private to this binary (`validation/ipc.rs`); they are
not in `enclave-proto`. On the burn signer:

- The enclave sends a start frame: the limits in force, the path of the
  file, the network, the safe height that it read once for this validation,
  the asset id to expect, and whether it binds mint anchors and reads a
  reject list. The asset id to expect is the pinned `RGB_ASSET_ID`; a burn
  signer does not start without it. A request carries no asset id. rgb-lib
  refuses a consignment of another asset before it asks any question.
- The child asks, one question at a time, and the enclave gives each answer
  itself: the lock of each mint anchor, as B2.4 derives it; the
  header at a height, from its own chain, at least `SPV_MIN_CONFIRMATIONS`
  deep and not above the safe height; and the reject list, over the pinned
  EVM RPC. The list is read at most once.
- The child ends with its verdict: the contract id, the network, the
  witness blocks, the settling transition, the mint locks and its peak
  memory. Or it ends with a refusal: the kind and the text of its error.

When the enclave refuses a question, it keeps its own error and answers
that it refused. The child then ends with a held refusal, and the request
gets the error that the enclave kept, with its code: for example code 9 for
a header wait. A question after a refusal, a frame that does not decode,
and a frame over its cap end the exchange. The enclave reads a frame of the
child under the length of the consignment plus
`VALIDATOR_FRAME_FIXED_BYTES`. The child reads each answer under a cap that
holds a reject list of `max_reject_list_entries`, as its start frame gives
it. A change of the limits does not reach a running child, so the enclave
refuses the question when the list is longer than that.

On the mint signer, the start frame carries the PSBT in base64, the path of
the fascia file, the network and the pinned asset id. The child asks no
question. It ends with rgb-lib's inspection in JSON, or with a refusal: the
kind and the text of its error. The enclave reads that frame under
`INSPECTION_FRAME_BYTES`. A question, a consignment verdict, a held refusal,
an inspection that does not decode, a frame that does not decode and a
frame over the cap break the protocol. The child of each signer refuses the
job of the other signer.

A decode job has a start frame with the bytes to decode: the PSBT, the
headers, or the HTTP status, the body and the JSON-RPC methods of an EVM RPC
response. The child ends it with a verdict that it decoded, whatever its
decoder returned, and keeps running for the next job. It gives the heap that
the job freed back to the kernel (`malloc_trim`) before it writes the
verdict. The enclave reads that frame under `VALIDATOR_FRAME_FIXED_BYTES`.
On the burn signer, the enclave reads a reject list while the child of the
request waits for it. A decode of the RPC response then goes to the same
child: the child decodes it while it waits, and then reads its answer.

**Confinement.** Before it reads its job, the child closes each inherited
descriptor above fd 2. It sets its OOM score adjustment to the highest
value and reads it back, turns core files off, and sets its stack limit to
`VALIDATOR_STACK_BYTES`, or to the hard limit if that is lower. A panic
aborts the child in every build. A release child that could not do these
steps refuses its job. The child has no heap cap. When the enclave runs out
of memory, the kernel ends the process with the highest OOM score, which is
a child while one runs.

**Boot check.** After the memory check, a release signer sets
`vm.overcommit_memory` to `OVERCOMMIT_ALWAYS`, so the kernel grants each
allocation. Under the other values, the enclave kernel fails an allocation
of whichever process asks when free memory runs short, so the enclave
process can stop before the kernel ends a child. Then the signer
starts a probe child, and reads three kernel settings and the OOM score
adjustment of the enclave process. A release build refuses to start when it
cannot set `vm.overcommit_memory`, or when the probe child does not answer
within `IO_IDLE_TIMEOUT` or did not confine itself. It also refuses when
`vm.overcommit_memory` is not `OVERCOMMIT_ALWAYS`, `vm.panic_on_oom` is
set, `vm.oom_kill_allocating_task` is set, the OOM score adjustment of the
enclave process is above 0, or one of these values cannot be read: with
these values, an out-of-memory can end the enclave process first. A debug
build leaves `vm.overcommit_memory` as it is, logs a warning and starts.
When the probe child answers, the enclave logs "validator child ready" with
the time the child took to answer, and its OOM score adjustment and memory.

**End before the deadline.** The enclave ends the child at the kill time,
`RESPONSE_MARGIN` before the request deadline, so the reply can still be
written. When the kill time has passed before the start, the enclave
writes no scratch file, starts no child and refuses with a timeout, code 1. It
checks the time again after it writes the file. Each read and write on the
socket stops at the kill time. A timer thread of the worker sends `SIGKILL`
at the kill time, also while the worker answers a question, and each EVM
RPC call of an answer uses the kill time as its latest deadline. An answer
still open at the kill time ends the validation with code 10, and the
enclave logs the call it cut. A reject-list call that no longer fits the
deadline is not made, and gives code 10 too. The decode of an EVM RPC
response ends at the end of the time of its call when that comes first: the
timer sends `SIGKILL` then, and the decode gets code 10 as at the kill time.
After a verdict, the enclave stops the timer and the child waits for the
next job of the request. The timer can send `SIGKILL` after the enclave read
the verdict and before the timer stops. For a standalone job the verdict
still counts, and the next job starts a new child. During a burn resolver
call the same child also holds the unfinished consignment validation. If
the RPC timer kills it after its decode verdict, the burn returns code 10.
After the end of the socket, the kill time or a broken protocol, the enclave
stops the timer, sends `SIGKILL` and reaps the child. The enclave removes
the scratch file once the child has sent its verdict or been reaped. The
worker ends and reaps the child of the request before it writes the reply.

**Codes.** The enclave decides the result after it reaps the child. An
error that the enclave kept before the kill time comes before any end of
the child:

| The job ends with | Result | Code |
|---|---|---|
| A question that the enclave refused | The error that the enclave kept | Its own |
| A verdict that passes the checks below | Stage 3 and the binds of the release run | - |
| An inspection that decodes and is of the PSBT's transaction | The rules of the mint signer run on it | - |
| A refusal of the child | Its error | 3 for a cross-check or SPV error, 1 for another |
| The kill time, or for the decode of an EVM RPC response the end of the time of its call | Refused: the job did not end in time | 10 |
| A decode verdict | The enclave decodes the bytes itself | - |
| A crash signal: `SIGABRT`, `SIGSEGV`, `SIGBUS`, `SIGILL` or `SIGFPE` | Refused: a panic, a failed allocation or a stack overflow on this consignment, fascia, PSBT, header batch or EVM RPC response | 3 |
| A `SIGKILL` that the enclave did not send, from the OOM killer | A fault of the enclave | 1 |
| Another signal or exit, a broken protocol, a verdict that fails the checks, or a failed start | A fault of the enclave | 1 |

A retry repeats a crash on the same bytes, so a crash refuses them. A crash
on an EVM RPC response refuses the request, although another response can
come for the same call.
As the kernel grants each allocation, an allocation fails only at a size
that no memory holds. An out-of-memory kill depends on the load at the time.
A refusal of the child gives the reply that the same error gives in the
enclave process: the child cuts its text as dispatch cuts an error text, to
`MAX_ERROR_TEXT_BYTES` with its full length, so dispatch returns it as it
is.

**What the enclave checks again.** The enclave trusts the verdict as it
would trust this validation in its own process: for the consensus result
and the settling transition. It checks that the verdict is for the asset
id that it sent and for its own network, and that its mint locks are
the locks the enclave bound, in the order it bound them. It checks that
the witness blocks are in strictly ascending txid order, and each have a
height from 1 to the safe height of the start. It checks that the witness of
the settling transition has one of those blocks, and that each field and
record has its exact length. The child made the check of B3.2 on rgb-lib's
report, so the verdict holds one witness block for each witness transaction.
Then Stage 3 confirms every witness block in the chain of the enclave under
one lock, as for any burn.

On the mint signer, the enclave trusts the inspection as it would trust
`inspect_fascia` in its own process. It checks that the inspection is of
the PSBT's transaction, then applies its own rules to it.

**Faults, not exploits.** The boundary contains a fault of rgb-lib: a
panic, a failed allocation, a stack overflow, an out-of-memory kill or a
validation past its time. It does not contain an exploit. The child runs as
the same user as the enclave process, so code that takes control of rgb-lib
can reach what that user can reach, the enclave process included.

### Outbound connections

The enclave has no network stack of its own. It reaches the EVM RPC and KMS
through loopback forwarders that bridge to `vsock-proxy` processes on the
host. TLS ends inside the enclave, so a proxy relays bytes only. Each
forwarder passes only a connection that starts with a TLS handshake, so no
client in the enclave can send plaintext through a forwarder. The EVM RPC client
follows no redirect. A mint signer also connects to the seed broker of the
parent over vsock, for the AWS credentials and the stored ciphertext of the
seed.

The host can accept a connection and then never serve it. A proxy whose
endpoint does not answer does the same. The client in the enclave gives up at
its own timeout and closes, but the host side stays open. So each forwarder
holds at most `MAX_CONNECTIONS` connections and closes a new one over that
number. It also closes a connection when a write moves no byte for
`io_idle_timeout_secs`, and when one direction stays open for that time after
the other has ended. These times end a connection that does not move. A host
that moves bytes slowly can keep one for longer, and `MAX_CONNECTIONS` is then
the bound. A connection that is open in both directions has no time limit, so
a client can keep it for its next call. The forwarder therefore relies on each
client to close a connection that the host does not serve: the EVM RPC client
and the KMS client each have a connect timeout and a call timeout. A
connection thread that cannot start closes its connection; it does not stop
the enclave.

### The parent

The parent decides who may call the enclave. It checks nothing that a
signature depends on.

- It implements `parent.ParentService`. mTLS and a client ACL give each caller
  a role ([parent-mtls.md](parent-mtls.md)).
- `Sign` routes by `data_type`: `TRANSACTION` to `Sign`, `EVM_GAS_TX` to
  `SignRawDigest`, `BTC_UTXO` to `SignBtc`, `RGB_RIGHTS_REFILL` to
  `SignRightsRefill`.
- It refuses `SubmitHeaders` from every client. Its own header sync reads
  headers from `HEADER_ELECTRUM_URL` and writes them to the enclave.
- It waits longer for a reply than the request deadline of the enclave, so
  the enclave gives up first ([runtime-limits.md](runtime-limits.md#the-parent)).
- It keeps the reply of each EVM -> RGB sign and answers a retry of the same
  request from it ([mint-flow.md](mint-flow.md), section 6).

A process on the parent instance can also reach the enclave directly over
vsock. The vsock guard of a prepared host allows this only to the processes in
`utexo.slice`, and root can start any process there
([operations.md](operations.md#vsock-access)). So every signing check runs
inside the enclave.

### Launch values

The operator sends the chain endpoints once after launch, in `SetEndpoints`:
the EVM RPC host, CA, port and optional path, and on a mint signer the KMS
values ([configuration.md](configuration.md#launch-values)).

- Until the set, the enclave refuses `Sign`, `SignBtc`, `SignRightsRefill`,
  `SignRawDigest`, `GetAttestedPublicKey`, `GetClone`, `SetClone` and, on the
  mint signer, `InitializeKey`. It opens no chain connection, and `Health`
  reports not ready.
- The enclave refuses a second set. A refused set leaves the enclave unset, so
  a retry works. New values need a restart, which clears the keys in memory.
- The values, and any digest of them, are outside the image. Members with the
  same role, release and build profile run one EIF with different endpoints.
  A mint image also holds `KMS_ALLOWED_ACCOUNT_IDS`, so members share it only
  if the list has the account of each member's key.
- A `Production` policy commits the EVM RPC host, the CA hash and the KMS
  values (section 4). A `Development` policy commits none of them.

Endpoint approval is a deployment duty. The enclave checks no operator
signature on these values. TLS authenticates the endpoint that the launch
selected; it does not show that the operator approved it.

A mint signer binds its seed to the EVM RPC endpoint. The KMS encryption
context carries the EVM RPC host and the CA hash, and KMS decrypts a seed
only under the context it was encrypted under
([kms-persistence.md](kms-persistence.md)). So a host that launches the mint
image with another host or CA gets no saved seed, whatever the policy of the
image is. The key policy pins the two values, and that is where the endpoint
is approved. A burn signer keeps no seed across a launch. It gets the seed of
its cluster only from a clone donor, which requires the same policy
commitment ([cloning.md](cloning.md)). A `Development` commitment holds no
endpoint.

### Runtime limits and memory

The operator can change the time, memory and size limits of a running
enclave. The attestation does not cover them. The rule and its one exception,
the bounds of a gas transaction, are in
[runtime-limits.md](runtime-limits.md#what-the-attestation-shows). The safety
rules stay in the image. [runtime-limits.md](runtime-limits.md) lists the limits and their
image values.

The enclave has a fixed amount of memory and no swap. So the heap that one
request can use has a bound that does not depend on the content of the
request: `REQUEST_MEMORY_FACTOR` times the frame, plus a term for the decoded
protobuf elements. A parser that can take more has its own size limit. The
answers of the EVM RPC are outside the model, except a reject list, whose
entry limit the model counts. The bound covers the enclave process and the
validator child of the request together: the enclave holds the decoded
request, and the child the validation of a burn, the inspection of a
fascia, or the decode of a PSBT, header batch or EVM RPC response. The
decode in the child and the decode in the enclave of the same bytes do not
overlap: the child gives back the heap of each job before its verdict. At boot, before
the workers start, the enclave fixes the mmap threshold of glibc
(`M_MMAP_THRESHOLD`), so glibc unmaps a freed frame and it does not stay
resident beside the next request. A release build refuses to start when
glibc refuses the setting. Each child
also holds a reserve beside that heap: its process, its two stacks and its
largest frame, a verdict or a decode job (`validator_reserve`). A change of
limits counts one reserve for each worker
([runtime-limits.md](runtime-limits.md#rules-for-a-change)). A release build
refuses to start with less usable memory than the model needs for all its
workers.
`enclave/src/memory.rs` holds the model and its measured factors; the tests
are next to the parsers that they measure.
[operations.md](operations.md#memory) gives the launch value.

## 4. Security policy

The enclave resolves one security policy when the launch values are set. It
commits the policy next to the public-key bundle in the attestation. The
policy covers the fields below, not all configuration.

```
SecurityPolicy = Production {
    chain_id, bridge_contract, rgb_asset_id,     -- bridge pins
    bitcoin_network,                             -- BITCOIN_NETWORK
    funds_in_contract, token_contract,           -- deposit and burnId pins
    evm_finality_tag: Latest | Safe | Finalized, -- required receipt head
    spv_min_confirmations,                       -- Bitcoin witness depth
    allow_vanilla_psbt,                          -- plain-BTC signing on or off
    signer_role: Mint | Burn | Combined,
    attestation: Real,
    evm_source:  Disabled | PinnedTlsRpc,
    evm_rpc_tls, gas_tx_rule,
    btc_source:  SpvVerified,
    kms,                                         -- mint signer only
    clone_peer_pcr3,                             -- cloning roles only
} | Development { reason }
```

**Resolution** (`enclave/src/policy.rs`). Only a release bridge build with
`EVM_CHAIN_ID`, `EVM_PROXY_CONTRACT_ADDRESS` and `RGB_ASSET_ID` set, on a
Bitcoin network whose proof of work the enclave checks (`bitcoin`, `testnet3`
or `testnet4`), resolves to `Production`. A debug or test build, a build with
a dev feature, a build with a missing pin and a build on `signet`,
`signetcustom` or `regtest` resolve to `Development`. Of the last three, only
the public-Signet image (`BITCOIN_NETWORK=signet` with `BTC_RELAY_MODE=none`)
resolves to `Development { PublicSignet }`.

**Boot gate.** A release bridge build that does not resolve to a valid
`Production` policy, or to `Development { PublicSignet }`, refuses to boot.
So a release build on `signetcustom` or `regtest`, or on `signet` with
`BTC_RELAY_MODE=required`, does not boot with any `EVM_CHAIN_ID`.
A release build also refuses to boot without a vsock listener, and without
a first copy of the hypervisor PTP clock (section 2). A release build without
`kms-persistence`, such as the burn signer, refuses to boot with
`UTEXO_CLONING_SECRET` set in its image env
([configuration](configuration.md#transport-limits-and-dev-settings)).
An image setting that is set but does not parse stops the boot of every
build, with the exceptions that
[configuration](configuration.md#image-settings) lists.
A mint or burn signer of any build does not start without `RGB_ASSET_ID`, or
with one that is not a contract id in canonical form.
`SetEndpoints` runs the gate again with the launch values and refuses the set
on an error. The `Production` gate requires:

- a non-zero FundsIn contract (`FUNDS_IN_CONTRACT`, or its default, the
  proxy address) and a non-zero `TOKEN_CONTRACT`;
- `BTC_RELAY_MODE=required`;
- `BITCOIN_NETWORK=bitcoin` when `EVM_CHAIN_ID` is 1 or 42161;
- an `EVM_FINALITY_TAG` of `safe` or `finalized`;
- `SPV_MIN_CONFIRMATIONS` of at least 1;
- at `SetEndpoints`: a host and CA pin for the pinned-TLS source;
- at `SetEndpoints`, for a cloning role: a PCR3 that is not all zero.

A release public-Signet image needs at least one confirmation in
`SPV_MIN_CONFIRMATIONS`, the bridge pins, a non-zero FundsIn contract
(`FUNDS_IN_CONTRACT`, or its default, the proxy address) and a non-zero
`TOKEN_CONTRACT`. It boots and signs on `Development { PublicSignet }`.
Each dev feature (`mock-attestation`, `allow-seed-import`, `allow-debug-pcrs`)
fails to compile in a release build. A build with both signer roles, or with
`rgb-validation` and no role, fails to compile. A `vsock` build needs one
attestation source: `nsm-attestation` or `mock-attestation`, not both.

**Commitment.** When the enclave has keys, the attestation carries
`user_data = sha256(canonical_pubkey_bundle || attested_policy)`. Before
keys exist, it attests the policy only, and `user_data` is
`attestation_verify::policy_commitment(attested_policy)`, which `verify-launch`
checks ([pubkey-attestation.md](pubkey-attestation.md#protocol)). The
encoding is versioned and shared (`attestation-verify/src/policy.rs`), so the
enclave and every verifier produce the same bytes
([pubkey-attestation.md](pubkey-attestation.md#security-policy-commitment)).
An unset gas pin commits as its zero value, which is the rule it enforces. So
"unpinned" is attested too.

**Verification.** A verifier builds the policy it expects from independently
approved values and fails on any difference. A weaker posture (plain-BTC
signing on, another EVM source, a dev build) then fails verification. Values
copied from the signer under check prove nothing. Attestation shows which
endpoint is configured; it does not show that the provider is honest.

**Not in the commitment.**

- Launch values that nothing attests or measures: the port and path of the
  EVM RPC.
- Image settings that PCR0 measures and the policy does not commit: the
  value of `BTC_MAX_TOTAL_SATS` (only "plain BTC on or off" is committed),
  `MINT_WITNESS_SAT` and `KMS_ALLOWED_ACCOUNT_IDS`.
- The runtime limits in force, which nothing attests. PCR0 measures only
  their image values.

On a public-Signet image the `Development` policy commits no field. Its gas
rule and `SPV_MIN_CONFIRMATIONS` are measured, not attested.

## 5. Keys and lifecycle

**Seed.** A burn signer makes its seed inside the enclave from OS entropy
(BIP-39 mnemonic, BIP-32 seed). A mint signer gets its 64-byte seed from AWS
KMS through recipient attestation ([kms-persistence.md](kms-persistence.md)).
The seed stays in a `SecretBox`. The enclave MUST NOT export it in plaintext.
Mnemonic and seed import need `allow-seed-import`, which a release build
refuses.

| Key | Path | Use |
|-----|------|-----|
| EVM bridge key | `m/44'/60'/0'/0/0` | Signs the release (burn). Its address is the cluster identity. |
| EVM gas key | `m/44'/60'/0'/0/1` | Signs the outer gas transaction (burn). |
| Vanilla Taproot account | `m/86'/<coin>'/0'`, coin 0 on mainnet and 1 elsewhere | Plain-BTC `SignBtc` only. |
| Colored Taproot account | `m/86'/<rgb_coin>'/0'`, 827166 on mainnet and 827167 elsewhere | Mint and refill PSBTs only. |

Key derivation and the shape of the attested key bundle are the same in every
build. The role gates the request path, not the keys.

**Phases.** Signing requires `Active`. `Active` is terminal: a process cannot
replace or rotate its keys.

| Phase | Holds | Entry |
|-------|-------|-------|
| `Initial` | Nothing | Boot |
| `Initializing` | A KMS initialization in progress (mint only) | `InitializeKey` |
| `Cloning` | A requester session: an ephemeral key, the target cluster key, the pending secret | `InitiateCloning` |
| `Active` | The keys | `InitializeKey`, or `SetClone` on a requester |

`InitializeKey` from `Active` or `Cloning` fails. A failed KMS recovery
returns to `Initial`. A new `InitiateCloning` can replace an expired `Cloning`
session. See the [phase diagram](diagrams/09-state-phase.md).

**Upgrade.** A new image runs as a new enclave process, with measurements that
must be approved before use. A mint signer recovers its seed through KMS when
the key policy permits the new image and the encryption context of its
launch ([kms-persistence.md](kms-persistence.md)). A burn signer on a new image cannot
take the seed of an old image, because cloning needs equal PCR0, PCR1 and
PCR2 ([cloning.md](cloning.md)). It makes a new seed, or it clones from
another enclave of the new image.

**Clones are one identity.** A cloned enclave signs as the same EVM address.
Replicas of one seed are not independent quorum members.

## 6. Requests

| Request | Phase | Signer | What it does |
|---------|-------|--------|--------------|
| `SetEndpoints` | any | all | Sets the launch values. Once per boot. |
| `SetLimits`, `GetLimits` | any | all | Change or read the runtime limits. |
| `InitializeKey` | `Initial` | all | Mint: recover or create the KMS seed. Burn: make a seed from OS entropy. |
| `GetPublicKey` | `Active` | all | The public-key bundle and the boot pins. |
| `GetAttestedPublicKey` | any, after `SetEndpoints` | all | The bundle and an attestation document for a nonce. Before keys exist it attests the policy only. |
| `Sign` | `Active` | mint, burn | Bridge signing. Mint signer: EVM -> RGB. Burn signer: RGB -> EVM. |
| `SignBtc` | `Active` | mint | A plain-BTC PSBT on the vanilla account. |
| `SignRightsRefill` | `Active` | mint | A send of one mint right to new rights of the mint wallet. |
| `SignRawDigest` | `Active` | burn | A gas transaction under the attested allowlist. |
| `SignRawMessage` | - | none | Refused in every build. |
| `SubmitHeaders` | any | mint, burn | Bitcoin headers for the header chain. |
| `GetLastSavedBlock` | any | mint, burn | The tip of the header chain, or the checkpoint when the chain is empty. |
| `InitiateCloning`, `GetClone`, `SetClone` | see [cloning.md](cloning.md) | burn | The seed cloning handshake. |
| `Health` | any | all | Readiness: launch values set, keys loaded and, where a release needs it, a ready header chain. |

### 6.1 `Sign`

One request carries a source network and a destination network. The accepted
routes are RGB -> EVM and EVM -> RGB. Any other pair is refused. A signer
compiles one direction only and refuses the other.

**RGB -> EVM (burn signer).** The enclave validates the consignment with
full RGB consensus, in its [validator child](#validator-child),
proves every witness transaction in its own header chain, and binds the
release to the burn. It signs an EIP-712 digest over the decoded calldata
fields: `TeeFundsOut` on the direct route, `TeeLzFundsOut` on the LayerZero
route. It builds no batch digest and signs no opaque calldata. Section 8
lists the predicates. [burn-flow.md](burn-flow.md) gives the checks in
order.

**EVM -> RGB (mint signer).** The enclave reads the mint from the fascia that
rgb-lib wrote for the PSBT's transaction, and it validates no consignment.
rgb-lib's wallet-less fascia inspection, in the
[validator child](#validator-child), proves the commitments. It
proves that the transaction commits exactly one mint of the pinned asset, that
the mint issues exactly the deposited amount less the commission, and that
the deposit names this mint and this transaction. It does not see which RGB
state the spent output holds. It then signs with the colored account.
[mint-flow.md](mint-flow.md) gives the checks in order.

### 6.2 Other signing requests

- **`SignBtc`** signs a plain-BTC PSBT with the vanilla account only. It is
  off unless the image sets `BTC_MAX_TOTAL_SATS`; a `Production` policy
  attests that switch. Each request must pay its
  outputs back into the custody of its inputs, within a value cap, an
  unowned-sats budget and the fee policy, and at most
  `MAX_BTC_SIGNS_PER_HOUR` signed PSBT requests pass in any hour
  ([mint-flow.md](mint-flow.md#7-plain-btc-signbtc)).
- **`SignRightsRefill`** signs the mint wallet's own send of one mint right
  to new rights. No deposit backs it, so its rule checks shape only: every
  new right and every sat stays on the enclave's outputs, and no units move
  ([mint-flow.md](mint-flow.md#8-rights-refill-signrightsrefill)).
- **`SignRawDigest`** signs the gas transaction that sends a release. The
  request carries the unsigned transaction; the enclave decodes it, checks it
  against the attested gas rule and computes the digest itself. It never
  signs a digest that a caller supplies
  ([burn-flow.md](burn-flow.md#6-the-gas-transaction-signrawdigest)).
- **`SignRawMessage`** asks for an EIP-191 signature over caller bytes with
  the bridge key. No rule could limit such a signature, so the enclave refuses
  the request in every build.

### 6.3 Errors

A refused request gets an `ErrorResponse` with a code. The parent maps the
code to a gRPC status. A direct caller identifies a retryable state by the
code, not by the text. The parent gives codes 3, 8, 9 and 10 the same gRPC
status, so a gRPC caller identifies each of the last three by its fixed
prefix.

| Code | Meaning | gRPC status |
|------|---------|-------------|
| 1 | Any other error. A request that needs keys before they exist gets this code. So do `InitializeKey` and `InitiateCloning` on an enclave that has keys or a live cloning session, and a second `SetEndpoints`. | `INTERNAL` |
| 2 | Not ready: the launch values are not set, an `InitializeKey` comes while a mint signer loads its seed, a `SetClone` comes without a cloning session, or a `GetClone` donor has no cloning secret. On a mint signer also an unavailable KMS or seed store. | `UNAVAILABLE` |
| 3 | A failed cross-check or SPV check. On `GetClone` also a donor without keys. | `FAILED_PRECONDITION` |
| 4 | `GetClone`: invalid input | `INVALID_ARGUMENT` |
| 5 | `GetClone`: refused credential, attestation, PCR or public key | `PERMISSION_DENIED` |
| 6 | `GetClone`: replayed attestation nonce | `ALREADY_EXISTS` |
| 7 | `GetClone`: seed-export cap reached | `RESOURCE_EXHAUSTED` |
| 8 | The deposit receipt is above the `safe` or `finalized` head. The caller waits and retries. | `FAILED_PRECONDITION`, with the fixed prefix `evm event pending finality:` |
| 9 | The header chain has not reached a block that a proof names, or has not buried it at the required depth. The caller waits for the signer's headers and retries. The message ends with `[needs tip N, has tip M]`: the tip height the enclave needs, a lower bound, and the one it has. A block at or below the checkpoint is code 3, since no header comes for it. | `FAILED_PRECONDITION`, with the fixed prefix `bitcoin headers pending:` |
| 10 | A validator job ran out of time. This includes a burn whose RPC timer killed the child while it was waiting for a resolver answer, even if its nested decode returned a verdict. A reject-list read that can no longer fit before the deadline also gets this code. The same request can pass on retry. | `FAILED_PRECONDITION`, with the fixed prefix `rgb validation timed out:` |

## 7. Bitcoin header chain (SPV)

A signer build keeps its own Bitcoin header chain. The parent feeds it with
`SubmitHeaders`, and the enclave validates every header
([sequence](diagrams/08-seq-spv-submit-headers.md)). An RGB -> EVM release
needs a proof in this chain for every witness transaction of its consignment.
The mint signer checks no witness.

1. **Header validity.** On mainnet and the testnets the enclave checks
   linkage, proof of work, `nBits` and the version: from the activation
   heights of BIP34, BIP66 and BIP65 a header needs a version of at least 2,
   3 and 4, as in Bitcoin Core. The testnets apply the 20-minute
   minimum-difficulty rule. Testnet4 adds BIP94: the retarget starts from the
   first block of the period, and that block may be at most 600 s older than
   its parent.
2. **Header time.** On every network a header may be at most
   `MAX_FUTURE_BLOCK_TIME_SECS` (two hours) ahead of the enclave clock, and it
   must be newer than the median time of the eleven blocks below it. These
   are Bitcoin Core's `time-too-new` and `time-too-old` rules. A chain from
   genesis takes the median of the blocks it has. Above any other checkpoint
   the median rule starts at the eleventh block above the checkpoint. Without
   these rules a host could date min-difficulty blocks to lower the
   difficulty of its own fork.
3. **Reorganization.** The enclave accepts a replacement chain only when it
   has more cumulative work and replaces at most `MAX_REORG_DEPTH` (100)
   stored blocks in one `SubmitHeaders` request. A replacement can have fewer
   blocks than it replaces, so the tip can go down, and the next request
   counts from the lower tip.
4. **Retention.** The enclave keeps every header above the checkpoint, so old
   RGB anchors stay verifiable. It refuses a submission that would pass
   `MAX_STORED_HEADERS` (1,000,000).
5. **Rate.** At most `max_headers_per_submit` headers per call and
   `max_headers_per_minute` per fixed 60-second window. Submitted headers
   count before validation, invalid ones included.
6. **Inclusion.** A consignment carries one SPV proof for each of its witness
   transactions, and a witness without one is refused. rgb-lib checks each
   proof against the header the enclave serves from this chain: the path has
   at most 32 levels and uses up the transaction position, one bit per level.
   The enclave serves a header only when its block is at least
   `SPV_MIN_CONFIRMATIONS` deep, and looks no transaction up. On the
   testnets a block at the minimum difficulty adds no depth. The enclave
   serves no header above the height that was that deep when the validation
   began, which is also the safe height rgb-lib checks each witness against.
   A block that gets that deep while the validation runs refuses it. rgb-lib
   reports, for each witness, the hash of the header its proof holds against,
   and the enclave takes the block of the witness from that report alone. It
   refuses a witness that rgb-lib reports without that hash, which is the
   case when the proof holds against two headers the enclave served for one
   height and rgb-lib cannot tell them apart. After the validation, the
   enclave confirms under one lock that its chain still holds each of these
   blocks, so a header that changes while the validation runs refuses the
   request; the caller sends the request again. rgb-lib also refuses
   a path on which a hashed node is a 64-byte transaction (CVE-2017-12842).
   A proof that does not hold refuses the witness: rgb-lib then asks the
   enclave for the witness status, and the enclave refuses.
7. **Freshness.** The chain tip must be at most `SPV_MAX_TIP_AGE_SECS` old
   and at most `SPV_MAX_TIP_FUTURE_SECS` in the future (two hours each). This
   checks timestamps. It does not prove that the parent sent the network tip.
   On mainnet, the tip may also trail the height predicted from the
   checkpoint time by at most `SPV_MAX_TIP_HEIGHT_LAG_BLOCKS` (2,500). This
   refuses a fork of a BtcRelay tip stale for more than about 17 days,
   longer if blocks came faster than every 10 minutes since the checkpoint.
8. **Pins until the key is used.** The enclave records the hash and the
   required depth of each block that a check used. It checks both again while
   it holds the lock of the header chain, and keeps the lock until it has
   signed. A changed hash, or a block shallower than its check required,
   refuses the signature. The caller sends the request again when
   the block is deep enough.

`SPV_MIN_CONFIRMATIONS` and `BITCOIN_NETWORK` come from the image env, so
PCR0 measures them, and a `Production` policy commits them. A Nitro enclave
takes no env from the host. The limits of rule 5 are runtime limits. The
other SPV thresholds are compile-time constants.

**Checkpoints.** The checkpoint is the trust anchor of the chain. A release
build uses only the compiled-in value. `SPV_CHECKPOINT` can move the anchor
on a dev build; a production-shaped build refuses to start when it is set.

| Network | Checkpoint | Header checks |
|---------|------------|---------------|
| `bitcoin` | Block 951,552 | Full: linkage, version, proof of work, `nBits`, time. |
| `testnet4` | Block 155,232, without chainwork | Full, with the testnet rules. Test-grade: min-difficulty blocks count for freshness, not for depth. |
| `testnet3` | Placeholder. A release build refuses to boot. | Full, with the 20-minute rule. |
| `signet` | Block 320,544 of public Signet, without chainwork | No proof of work, `nBits` or signet challenge signature. Linkage, time, reorganization, rate and freshness rules only. |
| `signetcustom` | Block 334,000 of the UTEXO signet, without chainwork | As `signet`. |
| `regtest` | Genesis | No proof of work or `nBits`. |

An RGB -> EVM release under `BTC_RELAY_MODE=required` needs the chainwork of
the checkpoint. So it fails on `testnet4` and the signets, unless a dev build
sets `SPV_CHECKPOINT` with chainwork.

## 8. Release authorization (burn)

The table lists what an RGB -> EVM release must pass. The enclave enforces
each row before it signs. [burn-flow.md](burn-flow.md) gives the checks in
order; the [signing gate diagram](diagrams/10-signing-gate.md) shows them as
decisions.

| # | Required | Enforcement |
|---|----------|-------------|
| P1 | Valid RGB consignment | Full RGB consensus validation by rgb-lib in the validator child, under the pinned schema. |
| P2 | Expected transition | The settling transition must be a `TS_BURN`: the one burn of the bundles the inspection reads. Two burns are refused. |
| P3 | Exact amount | `burnedAsset` must equal the calldata `amount`. The host's `rgb_amount` is not evidence. |
| P4 | Valid calldata | An allowed selector, a size limit, canonical ABI encoding, the destination-chain rule of the route, and a bounded deadline. |
| P5 | Correct destination | The pinned chain and contract. The payee, `destinationChainId` and LayerZero `dstEid` must match the burn destination (`burnReason`). |
| P6 | Release identity | Source chain 827166, an empty source address, the recomputed `burnId`, `sourceBurnTxId` equal to the burn OpId, and settlement ids equal to the derived deposits. |
| P7 | Accepted Bitcoin history | Every witness is in the enclave's header chain. |
| P8 | Inclusion and relay agreement | Merkle inclusion, depth, tip freshness and the BtcRelay proof. |
| P9 | Backed mints | The enclave derives the deposit id of every mint in the consignment. It reads nothing from the chain. |
| P10 | Signed payload matches the checks | The typed digest commits to the decoded fields that the checks read. |
| P11 | No signature on failure | A failed check returns an error. |

The contracts complete two of these rows. `RgbSettlementModule.beforeFundsOut`
checks that each cited deposit exists (P9). The Bridge refuses a `burnId` or a
`sourceBurnTxId` that it already used (P6). A signature from the enclave does
not prove that a release will succeed on chain.

## 9. Quorum and replay

- **Quorum.** `MultisigProxy` enforces M of N enclave signatures on chain. The
  EIP-712 digest is a function of the calldata, the nonce and the deadline, so
  quorum members sign the same payload.
- **Release replay.** The burn signer keeps no release state. The
  `MultisigProxy` nonce is in the signed digest, and the Bridge refuses a
  used `burnId`. A signature expires at its deadline.
- **Mint replay.** M6 binds every signature for one deposit to the one
  transaction that its lockId names, so Bitcoin confirms it at most once. An
  in-memory guard also refuses a second request for a deposit for a time. It
  is not the safety control ([mint-flow.md](mint-flow.md), section 6).
- **Clone replay.** Each donor records the attestation nonces that it
  accepted ([cloning.md](cloning.md)).

## 10. Known limits

Read these before a deployment. The production images are the mint signer
(`build/Dockerfile.enclave.mint`) and the burn signer
(`build/Dockerfile.enclave.burn`). A build recipe is not evidence of what is
deployed.

**Burn**

- **Stuck burns.** A V1 burn whose destination record is lost, or whose route
  is later disabled, cannot be released. The units are already burned, and
  the backing stays in the Bridge. The backend must keep the record
  ([burn-destination.md](burn-destination.md)).
- **Settlement ancestry.** `settlementData` must cite the deposit of every
  `TS_MINT` in the consignment, not only of the mints that fed the burned
  units. A consignment carries the whole lineage to genesis, so the mint
  count only grows, and every later holder inherits it. A release can cite
  only so many mints: `max_funds_out_call_data_bytes`, the frame and gRPC
  limits, the runtime limit `gas_tx_max_gas_limit` (each cited id costs gas
  in `beforeFundsOut`) and the EVM transaction size. The operator can raise
  the limits among these on a running enclave
  ([runtime-limits.md](runtime-limits.md)). A burn above that is
  refused after its units are burned, and it is never released. The backend
  or wallet must count the lineage mints before a burn.
- **Consignment size.** A burn whose consignment is over
  `max_consignment_bytes` is refused after its units are burned. Nothing
  stops a wallet from making one, and the history only grows. The operator
  can raise the limit only so far ([runtime-limits.md](runtime-limits.md)),
  and a burn above that is never released. Today the wallet checks the
  size of the burn consignment only after it broadcasts the burn. Planned
  follow-ups: first, the wallet checks the final consignment against the
  bridge's limit before it broadcasts the burn. Longer term, rgb-lib itself
  refuses a burn whose consignment is over that limit, since consignments
  only get larger.
- **Release route (contracts).** The Bridge release route for source chain
  827166 must use `RgbSettlementModule`. Only its `beforeFundsOut` checks that
  each cited deposit exists.
- **Reject list.** For an asset whose genesis names a reject list, the burn
  signer reads the whole list over the pinned EVM RPC on each request and
  trusts the RPC for its content. A provider that hides an entry lets a
  rejected lineage release. A failed read, or a list above
  `max_reject_list_entries`, refuses every burn of the asset. Whoever can
  append to the list can stop every release. A burn of rejected units stays
  refused until an allow for them is finalized, and its units are already
  burned ([burn-flow.md](burn-flow.md), Stage 3b).
- **Validation time.** Only the request deadline bounds the work of rgb-lib
  on a consignment: the enclave ends the validator child before it, and the
  burn gets error code 10 instead of a reason. A forged consignment can hold
  a worker until then, so the worst case is the workers times the deadline.
  An honest burn whose history one validation cannot finish within the
  deadline stays refused until the operator raises
  `total_request_timeout_secs` ([runtime-limits.md](runtime-limits.md)).
- **Validator child.** The child contains a fault of rgb-lib or of a decoder
  that it runs first, not an exploit: it runs as the same user as the
  enclave process ([validator child](#validator-child)). A decode in the
  child protects the enclave only when its decoder ends the same way on the
  same bytes in both processes. A fault that depends on the state of the
  enclave process, such as a fault on a header against the chain, is not
  covered. The decodes that stay in the enclave process are listed in that
  section.
- **Gas transactions.** The gas and fee limits apply to one transaction, not
  to a sum. A gas transaction is not linked to one checked release, and the
  LayerZero fee is not bound to its release. A compromised listener can ask
  for many transactions within the limits and drain the gas account. The gas
  limit, the fee for each unit of gas and the native value are runtime
  limits, so the operator of a parent can raise them, and the attestation
  does not show the values in force. The image fixes a ceiling for each
  ([runtime limits](runtime-limits.md#what-the-attestation-shows)), so one
  transaction cannot cost more than the ceilings allow.

**Mint**

- **EVM RPC trust.** A false history that is consistent with itself, from the
  approved provider, passes the deposit checks of the mint signer. This is
  accepted by design (section 2).
- **No history check.** The mint signer validates no RGB history: no
  consensus, genesis, ancestor, witness depth or reject list. A host that
  controls the bridge can make a mint that no wallet accepts, after the user
  locked. It cannot mint units that no deposit backs, and it cannot move
  other state of the pinned contract out of the wallet
  ([mint-flow.md](mint-flow.md), section 11).
- **Mint recipient.** The enclave checks that the signed mint is the one that
  the deposit's lockId names. It does not check that this mint pays the user.
  The lockId commits the mint transition with its seal, and the mint
  transaction, and so the script that the output of a witness seal pays. The
  user locks the lockId that the bridge hands out, so the bridge must name
  the mint that pays the user. The depositor's wallet must check that before
  the lock ([mint flow](mint-flow.md#11-the-main-idea)).
- **Fee-on-transfer tokens.** A mint issues exactly the deposit amount less
  the commission (M5). The Bridge records the amount it actually received, so
  a token that takes a fee on transfer nets less, and the mint signer refuses
  every deposit of it. The pinned token must not take such a fee.
- **Large RPC responses.** A deposit whose receipt is over
  `MAX_EVM_RPC_RESPONSE_BYTES` backs no mint. A burn of an asset with a reject
  list refuses while the latest or finalized block is over
  `MAX_BURN_RPC_RESPONSE_BYTES`
  ([runtime limits](runtime-limits.md#the-reject-list)).
- **Fee after the lock.** The mint transaction cannot change after the lock,
  and no fee bump is implemented. It must confirm at its original fee.
- **Spent state.** The mint signer does not see which RGB state an input
  holds. A compromised host can make it sign a mint or a refill that spends a
  Colored UTXO of the enclave with other state, such as a right, without
  moving that state or moving less than the UTXO holds, and that state is
  lost. A mint may spend one such UTXO as its fee input (F7) and a refill
  one beside its right (RR0). One UTXO can hold more than one right, so one
  mint or refill can destroy several; each such mint needs a real deposit
  (M6). The host cannot take state of the pinned contract: a mint may move
  it only to a Colored output of the enclave (M9). State of another contract it can
  move anywhere, so the mint wallet must hold none of value. A refill needs
  no deposit, and its inputs can be any Colored UTXOs of the enclave that RR0
  and RR10 allow, with fees from the enclave's Colored sats. A refill closes
  one right and makes at least `MIN_REFILL_RIGHTS`, and can lose the rights
  on its fee input. The hourly refill limit is in memory and per process,
  not a total: it bounds how fast refills destroy state and drain free
  Colored UTXOs and their sats, faster after a relaunch or with a second
  replica
  ([mint-flow.md](mint-flow.md), section 8).
- **SignBtc spending.** `SignBtc` has an hourly rate limit, not a total. A
  compromised host can submit the change again and again and turn the
  vanilla balance into miner fees, at most `MAX_FEE_SATS` per request and
  `MAX_BTC_SIGNS_PER_HOUR` signed PSBT requests an hour per enclave process. It cannot
  pay an address outside the wallet. The enclave does not check that an
  input exists, and the attested key bundle publishes the vanilla account
  key. So any caller that reaches the enclave can use up the hour with
  self-paying PSBTs on made-up inputs, and the connector's own plain-BTC
  requests, such as making UTXOs for refills, are refused until slots free
  ([mint-flow.md](mint-flow.md), section 7).
- **Replay guard.** The EVM -> RGB guard is in memory and per enclave. A
  restart, its expiry or another replica lets a second request through. M6
  is the bound (section 9).

**Both**

- **Policy coverage.** The commitment does not hold every enforced setting
  (section 4). A verifier must compare the attested chain, contract and asset
  pins with the intended deployment.
- **Public Signet.** A public-Signet image attests `Development`, which
  commits no endpoint and no KMS value, so a compromised host can launch it
  with its own endpoints. A mint signer recovers no saved seed at such a
  launch (section 3, launch values); a burn signer can still get a clone.
  Its header checks skip proof of work, `nBits` and
  the signet challenge (section 7), so the host can also feed headers of its
  own. `attest-verify` and `verify-launch` refuse this policy. The stage
  profile (`build/profiles/stage-signet.sh`) pins Arbitrum One mainnet
  (`EVM_CHAIN_ID=42161`), so its burn signers sign real mainnet releases: a
  compromised stage host can report forged burns and release up to the
  stage Bridge's outflow limits. The stage token must have no market value.
- **Tip height lag.** The 2,500-block slack assumes a checkpoint under about
  a year old. A larger hashrate drop than in 2021, or an older checkpoint,
  refuses every burn until a new image ships.
- **Test networks.** Testnet4 SPV is test-grade: a host can make
  min-difficulty blocks at almost no cost. They add no depth, but they count
  for freshness. Run it with `BTC_RELAY_MODE=required` and a relay that applies
  the same rule. The signets and regtest check no proof of work (section 7),
  so they never resolve to `Production`.
- **Request deadline.** Apart from the validator child and the EVM RPC calls,
  the socket deadline cancels no work of a handler.
- **Build reproducibility.** For a pull request, `reproducible-eif.yml` builds
  the mint and burn EIFs twice, with the tools pinned in
  [`build/toolchain.json`](../build/toolchain.json), and fails when the PCRs of
  the two builds differ. The two builds run on GitHub-hosted Ubuntu 22.04
  runners only. The APT packages of the builder host and the packages that the
  Nitro CLI helper image installs are not frozen. So a pass of
  `reproducible-eif.yml` does not show that another builder host gives the
  same PCRs. Approve PCR0, PCR1 and PCR2 only after an independent build gives
  the same values ([building.md](building.md#reproducibility)).
- **Contract integration.** The Bridge must derive RGB deposit ids as the
  enclave does. Tests compare identifiers, the EIP-712 domain and digests
  with [independent protocol vectors](burn-vector-provenance.md). They do
  not read deployed contracts or establish acceptance of an enclave signature
  by a contract.
- **Amounts.** Asset amounts on the wire are `u64`. The enclave refuses a
  larger value.
