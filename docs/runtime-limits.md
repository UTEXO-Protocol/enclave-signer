# Runtime limits

The enclave has time, memory and size limits. The operator can change them on a
running enclave. A change needs no new image, so the PCR values and the keys do
not change.

Each limit sets when the enclave refuses a request, or how long it waits. The
three bounds of a gas transaction are the exception: they also set how much one
signed gas transaction may spend, up to ceilings that the image fixes (see
[What the attestation shows](#what-the-attestation-shows)).
The safety rules stay in the image (see
[What stays in the image](#what-stays-in-the-image)). The gas limit of a gas
transaction is a limit too: it decides how many deposits a release can cite,
and that count grows with the mint ancestry of the asset. The fee for each
unit of gas and the native value of a gas transaction are limits as well. The
image still fixes what a gas transaction may call: its destination and its
selectors. The mint replay guard is a
limit because it is not a safety rule (see
[The mint replay guard](#the-mint-replay-guard)).

## Commands

The commands use the parent CLI. Give the address of each enclave. A change
applies to that enclave only. On a host with the vsock guard, run the CLI
through `utexo-run` ([operations.md](operations.md#vsock-access)).

```bash
utexo-bridge-parent-cli --addr vsock://16:5000 limits show
```

```bash
utexo-bridge-parent-cli --addr vsock://16:5000 limits set evm_rpc_timeout_secs=20 total_request_timeout_secs=60
```

```bash
utexo-bridge-parent-cli --addr vsock://16:5000 limits set --file /etc/utexo/enclave-limits.conf
```

```bash
utexo-bridge-parent-cli --addr vsock://16:5000 limits reset
```

`limits show` prints the current value and the image value of each limit.
`limits set` changes the limits that it names, and the other limits keep their
values. `limits set --reset` goes back to the image values first. `limits reset`
goes back to the image values. Each command prints the table of `limits show`.

The next request uses the new values. A request that is in progress reads each
limit when it needs it, so a change can reach it between two steps. The
enclave does not check values from two sets against each other. A forwarder
connection keeps the `io_idle_timeout_secs` it started with, and a new
connection uses the new value. Change the limits when the enclave is idle.

## After a restart

A change stays until the enclave restarts. Then the enclave uses the image values.

To keep values, put them in `/etc/utexo/enclave-limits.conf`.
`ENCLAVE_LIMITS_FILE` can name another file: `deploy-host.sh` takes it from its
environment and writes it into `/etc/utexo/enclave-<CID>.env`, which the enclave unit
reads. The path has only letters, digits, `_`, `.`, `/` and `-`. The file has one
`NAME=VALUE` on each line. The text after a `#` is a comment:

```text
# Shorter calls to the EVM RPC.
evm_rpc_timeout_secs=20
```

A deadline above the image's 90 s is not a change of this file alone: raise
the timeouts above the enclave first ([The parent](#the-parent)).

`deploy-host.sh` and `utexo-enclave-ctl.sh` send this file at each launch, before
`set-endpoints`. The file is optional: with no file, the launch sends nothing and
logs nothing. The enclave unit runs as `utexo`, so that user must be able to read
the file. If the launch cannot read the file, or the enclave refuses it, the launch
logs this and continues, and the enclave keeps the image values. For the bounds
of a gas transaction an image value can be higher than the value the file asks
for, so a gas transaction can then spend more than the file allows. A line that names
a limit reserved in the schema (`max_rgb_lib_ms`, `max_witness_check_cost`,
`max_bundle_id_cost`, `max_reject_walk_cost`) sets nothing: the CLI skips it with a
note, and the other lines apply.

Before it downloads or stops anything, `deploy-host.sh` checks the file as
`utexo`. When the file, or a link at its path, exists and `utexo` cannot read it,
the deploy stops with an error. The deploy does not check the values: the enclave
checks them at launch.

## Limits

| Limit | Image | Lowest | Highest | Sets |
|---|---|---|---|---|
| `total_request_timeout_secs` | 90 | 10 | 86400 | Socket deadline of a request, from accept. |
| `io_idle_timeout_secs` | 10 | 2 | 3600 | Longest block of one read or write on a request socket. A forwarder also gives this time to a write that moves no byte, and to the second direction of a connection after the first has ended ([outbound connections](tee-spec.md#outbound-connections)). |
| `first_bytes_timeout_secs` | 10 | 1 | 3600 | Time for the first bytes of an egress client. |
| `evm_rpc_timeout_secs` | 15 | 1 | 3600 | Deadline for accepting an EVM RPC result, including the child and enclave decodes. |
| `max_reject_list_entries` | 10000 | 1 | 2^32 | Entries of a reject list. |
| `reject_list_page_entries` | 1000 | 1 | 2^20 | Entries in one RPC call that reads a reject list. |
| `max_message_bytes` | 25165824 | 1048576 | 2^32 - 1 | Size of one frame. |
| `max_wire_elements` | 524288 | 1024 | 2^32 | Protobuf field occurrences in a request. |
| `max_consignment_bytes` | 10485760 | 1024 | 2^32 | Size of a consignment. |
| `max_psbt_bytes` | 1048576 | 1024 | 2^32 | Size of a PSBT. A fascia has its own limit, `MAX_FASCIA_BYTES`, which is compiled in ([mint flow](mint-flow.md)). |
| `max_gas_tx_bytes` | 1048576 | 1024 | 2^32 | Size of an unsigned gas transaction. |
| `max_rlp_items` | 1024 | 16 | 2^20 | RLP items of a gas transaction. |
| `max_funds_out_call_data_bytes` | 98304 | 1024 | 2^32 | Size of the calldata of a fundsOut. |
| `max_headers_per_submit` | 10000 | 1 | 2^32 | Headers in one `SubmitHeaders`. |
| `max_headers_per_minute` | 100000 | 1 | 2^40 | Headers in one minute. |
| `mint_replay_ttl_secs` | 3600 | 120 | 31622400 | Time that the mint signer refuses a second request for a deposit. |
| `mint_replay_max_entries` | 100000 | 1024 | 2^32 | Deposits in the mint replay guard. |
| `mint_max_inputs` | 16 | 1 | 2^20 | Inputs of a mint transaction, before the enclave decodes a fascia. |
| `mint_max_outputs` | 16 | 1 | 2^20 | Outputs of a mint transaction, before the enclave decodes a fascia. |
| `gas_tx_max_gas_limit` | 3000000 | 21000 | 32000000 | The highest `gasLimit` of a gas transaction ([burn flow](burn-flow.md), G4). A release pays gas for each deposit that it cites, so a burn with a long mint ancestry needs a higher value. |
| `gas_tx_max_fee_per_gas` | 1000000000 | 1 | 10000000000 | The highest fee in wei for each unit of gas of a gas transaction: `maxFeePerGas`, `maxPriorityFeePerGas` and the legacy `gasPrice` ([burn flow](burn-flow.md), G4). A block can include the transaction only while its base fee is at or below this fee, so while the base fee is above it the signed transaction waits until the base fee falls. |
| `gas_tx_max_value_wei` | 5000000000000000 | 1 | 50000000000000000 | The highest native value in wei of a gas transaction ([burn flow](burn-flow.md), G6). Only `lzFundsOutCall` carries a value: the LayerZero fee. |

The image env can set the image value of `max_consignment_bytes`, to a lower
value only ([configuration.md](configuration.md#transport-limits-and-dev-settings)).
Then `limits show` prints that value as the image value.

The lowest values keep the enclave reachable, so the operator can always send a
new `limits set`. The highest values are very wide on purpose, because validation
takes longer as histories grow. They only stop a typing error and an overflow. The
rules below protect the enclave.

## Rules for a change

The enclave checks all the new values first. If one check fails, the enclave
refuses the request and changes nothing.

- Each value must be in its range.
- Each per-call timeout must be at most `total_request_timeout_secs`:
  `io_idle_timeout_secs`, `first_bytes_timeout_secs` and `evm_rpc_timeout_secs`.
  The EVM RPC calls of a sign request reserve a margin before the request
  deadline. If synchronous decoding uses the remaining call time, the worker
  returns a timeout when the decode finishes. Other network calls rely on
  their own timeouts, so a longer timeout can hold a worker past the
  deadline. With the image timeouts, a deadline below 15 s also needs a lower
  `evm_rpc_timeout_secs`.
- `mint_replay_ttl_secs` must be above `total_request_timeout_secs`, so an entry
  outlives the request that made it.
- The densest consignment at `max_consignment_bytes` must fit the heap of a frame
  (`enclave/src/memory.rs`). So a larger consignment needs a larger
  `max_message_bytes`.
- A densest consignment, a reject list at `max_reject_list_entries` and one EVM
  RPC response must fit the heap of a frame together. At the image values, the
  list limit stops at about 10,400 entries. Each MiB less of
  `max_consignment_bytes` gives room for about 140,000 more entries.
- Two dense PSBTs at `max_psbt_bytes` and one EVM RPC response at its size limit
  must fit the heap of a frame.
- A reject-list page must fit one EVM RPC response of the burn signer: at most
  1,008 entries.
- A release build must have enough usable memory for four requests at the new
  limits, a scratch file for each request, a validator reserve for each
  request, and the baseline. rgb-lib reads a consignment, and a fascia, only
  from a file, and the enclave keeps that file in RAM. A consignment file takes
  up to `max_consignment_bytes` and a fascia file up to `MAX_FASCIA_BYTES`, and
  never more than `max_message_bytes`. A request holds one such file at a time.
  The enclave removes the file when rgb-lib ends, also after a refusal: it
  writes the file before the job of the validator child that reads it, and
  removes it when the job ends, after the verdict of the child or after it
  reaps a child that ended without one. The reserve is the memory of the validator child of a
  request beside the request heap: its process, its two stacks, and its
  largest frame (`memory::validator_reserve`). That frame is the larger of the
  verdict frame that the enclave reads and the frame of a decode job
  (`memory::decode_frame_bytes`). On the burn signer the verdict frame grows
  with `max_consignment_bytes`; on the mint signer it is the inspection frame
  of the widest fascia, `memory::INSPECTION_FRAME_BYTES`. A decode job carries
  a PSBT of up to `max_psbt_bytes` on the mint signer, the headers of one
  `SubmitHeaders`, or one EVM RPC response at its size limit. This check counts one
  file at the larger of the two limits and one reserve for each request, and
  the boot check counts them the same way for the values in force at boot. A
  refusal states how many MiB the new limits need. A
  larger frame or consignment limit can need a larger `run-enclave --memory`
  value, which needs a new launch ([operations.md](operations.md#memory)).

## The reject list

The enclave refuses each burn of an asset whose list is over
`max_reject_list_entries`. The list is append-only, so it cannot get shorter. Raise
the limit before the list reaches it.

Each page is one RPC call, and the calls use the time of the request deadline. At
about a second for each page, a long list also needs a larger
`total_request_timeout_secs`. `reject_list_page_entries` does not change what the
enclave reads.

The enclave refuses an EVM RPC response over a compiled-in size: 4 MiB on the
mint signer (`MAX_EVM_RPC_RESPONSE_BYTES`), 256 KiB on the burn signer
(`MAX_BURN_RPC_RESPONSE_BYTES`). An honest deposit receipt is far smaller; only
a transaction that does little but emit events can reach it. 256 KiB holds a
page of 1,000 entries or a block of about 3,800 transactions.

## The mint replay guard

The mint signer refuses a second request for a deposit for `mint_replay_ttl_secs`.
The PSBT is not part of the key. So the guard also refuses a mint that the listener
builds again with other inputs or a higher fee.

This guard is not the safety control of a mint. Each signature for one deposit is
for the one transaction that its lockId names (M6), so at most one can reach the
chain ([mint-flow.md](mint-flow.md), section 6). A restart clears the guard. So a
change gives the host nothing that it does not have already. The guard reads the two
limits at each record. A key keeps the `mint_replay_ttl_secs` in force when it was
recorded, so a lower value does not release the keys that the guard holds. A full
guard removes the keys closest to expiry first, so a lower
`mint_replay_max_entries` removes them at the next record.

Keep `SIGNED_RESPONSE_TTL_SECS` on the parent at the same value or higher. If the
parent drops a reply first, the enclave refuses the retry until the window ends.
After a lower `mint_replay_ttl_secs`, the keys recorded before the change keep the
previous value. So keep `SIGNED_RESPONSE_TTL_SECS` at or above the previous value
until that much time has passed since the change. The parent logs a warning only
when its value is below the value in force, so it does not warn in that time.

## Measured times

`total_request_timeout_secs` bounds the time of rgb-lib on one consignment:
the burn signer ends its validator child before the deadline and refuses the
burn with error code 10
([tee-spec.md](tee-spec.md#validator-child)). No limit refuses a
consignment for the work it asks before rgb-lib runs.

These times come from a debug-mode enclave on an `m6i.2xlarge` (Intel Xeon Platinum
8375C at 2.9 GHz, nitro-cli 1.4.5, enclave kernel 4.14.256) on 2026-11-23, with
2 vCPUs and 4096 MiB. `MemTotal` was 3943 MiB. Each request is a burn of 10,000
transfers with a 13-sibling SPV proof on each, 8,932,383 bytes, with a consignment
of its own. The production burn build validates it as the validator child, so each
time includes the start of the child and its questions to the enclave. Two runs
gave the same times within 0.3 s.

| Requests at once | Time of each request, 2 vCPUs (1 core) |
|---|---|
| 1 | 12.0 to 12.1 s |
| 2 | 21.3 to 21.5 s |
| 4 | 42.9 to 43.2 s |

The default launch has 2 vCPUs, and these are two threads of one core. So four
requests take 3.6 times as long as one. 4 vCPUs were not measured through the
validator child.

Four of these requests at once fit the deadline of the image, 90 s, less
`RESPONSE_MARGIN`. A request that takes longer, alone or beside others, does not:
the burn signer ends its validator child before the deadline and refuses the burn.
Before a change that cuts this headroom on purpose (a shorter deadline, a
larger `max_consignment_bytes`, fewer vCPUs or more workers), measure the
longest history that the bridge accepts on the CPU of the burn enclaves, at
the concurrency of the host.

## Smaller production host

For a 4-vCPU, 16-GiB host, use a burn enclave with **2 vCPUs (one core)**,
**4096 MiB** and `GRPC_MAX_CONCURRENT_SIGN=4`.

The deadline stays the image's 90 s, so the parent, node and backend timeouts
stay at their defaults too. This is the enclave of
[Measured times](#measured-times): four requests at once take 43 s there.
Every request can hold a worker until the deadline, so a longer deadline only
raises what a forged consignment costs.

Use [the parent profile](../deploy/profiles/burn-small-host.env) on every
host deploy. The release workflow does not forward the profile overrides.

## What the attestation shows

The attestation does not cover these values. Two enclaves with the same PCR values
can have different limits. With `vsock`, a caller on the parent instance can
change them. Without it, a caller who can reach `ENCLAVE_LISTEN_ADDR` can
change them. The enclave accepts `SetLimits` in every phase. The gRPC service of the parent does not expose
`SetLimits`, so a gRPC client cannot change them.

The image fixes the range of every limit, and PCR0 measures it. For the three
bounds of a gas transaction the highest value is a safety rule: the constants
`GAS_TX_GAS_LIMIT_CEILING`, `GAS_TX_FEE_PER_GAS_CEILING` and
`GAS_TX_VALUE_WEI_CEILING` of `enclave/src/limits.rs`. No limit change can
make the enclave sign a gas transaction above them, so one gas transaction
costs at most the gas ceiling times the fee ceiling, plus the value ceiling.

## What stays in the image

These values stay in the image, because they decide what the enclave signs:

- the SPV depth, the SPV tip age and the header rules
- `EVM_FINALITY_TAG`
- the fee limits of Bitcoin transactions, the sats budgets and the mint witness
  amount
- the destination and the selectors of a gas transaction, and the ceilings of
  its three runtime limits
- the replay guard of the clone handshake and the rate of rights refills
- the pins: chain ids, contracts, the asset, the KMS accounts

These values also stay constants:

- `WORKER_THREADS` and `MAX_QUEUED_CONNECTIONS`: the enclave sets up the accept
  loop at boot.
- `MAX_CONNECTIONS` of `enclave/src/vsock_forwarder.rs`: the open connections of
  one forwarder. The clients of the enclave stay far below it.
- `MAX_RLP_DEPTH`: it keeps the decoder from using all of the stack.
- `MAX_STORED_HEADERS`: at the mainnet block rate, the chain reaches it in about
  19 years.
- The rates of the memory model (`memory.rs`). They describe the code of the
  image, so they change with the code.
- Small fixed formats, such as a mnemonic, a KMS reply and an attestation document.
- The KMS and seed recovery timeouts, and the connect timeout of the EVM RPC
  client.

## The parent

The parent reads the limits in force from the enclave every 5 s. It waits 10 s
longer than `total_request_timeout_secs` for each reply. The enclave must give up
first. Its failed write rolls the replay key back. A parent that gives up first
leaves a committed key and a response that nobody read. So a change of the deadline
needs no change on the parent. For up to 5 s after a change, the parent can use the
old value.

The header sync of the parent follows the header limits of the same read. It sends
at most `max_headers_per_submit` headers in one batch, and at most half of
`max_headers_per_minute` in a minute. Before its first read, it uses the image
values. A fork repair resends the headers below the tip, and its batch must reach
past the old tip. So a lower batch limit also repairs only shallower forks.

The CLI follows the deadline too. Before each request other than `GetLimits`, it
reads `total_request_timeout_secs` with `GetLimits`. Each socket read and write of
the request can then block for that deadline plus `ENCLAVE_WAIT_MARGIN_SECS`
(`parent/src/grpc_server.rs`), so the enclave gives up before the CLI, as it does
before the parent. If `GetLimits` gets no answer within `LIMITS_IO_TIMEOUT`
(`parent/src/client.rs`), the command ends with that error. If the enclave answers
`GetLimits` with an error, or closes the connection, the CLI starts from the image
deadline.

Timeouts above the parent do not follow the deadline: `GRPC_REQUEST_TIMEOUT_SECS` on
the parent (default 120 s), `PARENT_ADAPTER_GRPC_ATTEMPT_TIMEOUT` (default 110 s) and
`PARENT_ADAPTER_GRPC_TIMEOUT` (default 120 s) on the signer node, its inbound
`GRPC_REQUEST_TIMEOUT` (default 120 s, and `GRPC_SHUTDOWN_TIMEOUT` at least as long),
`NODE_SIGN_TIMEOUT` of the backend's signer for each node (default 2 minutes), and the
backend's own request timeout. Each must stay above the deadline plus
`ENCLAVE_WAIT_MARGIN_SECS`. The image's 90 s fits these defaults; a longer deadline
needs every one of them raised first, the node's attempt timeout too. A
shorter one ends a slow request before the enclave answers, so the refusal of a
validation that ran out of time (code 10) never reaches the backend, and a node retry then
makes the enclave validate the same release again.

The parent refuses to start when `GRPC_REQUEST_TIMEOUT_SECS` does not exceed the image
deadline plus the wait margin. After a runtime deadline change, it logs an error when the
deadline plus the margin reaches that timeout. It does not stop; restart it with a larger
value.

The parent has its own frame limit (`parent/src/framing.rs`). A value of
`max_message_bytes` above 24 MiB has no effect until the parent limit also changes.
The same holds for `max_wire_elements` above 2^19: the parent keeps a fixed
limit (`parent/src/request_shape.rs`). The `limits` command prints a note for
such a value.
