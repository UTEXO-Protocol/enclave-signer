# SubmitHeaders — parent-driven SPV chain sync

```mermaid
sequenceDiagram
    participant Electrum as Electrum server<br/>HEADER_ELECTRUM_URL
    participant Parent as utexo-bridge-parent<br/>header_sync.rs
    participant Srv as enclave/server/spv.rs<br/>handle_submit_headers
    participant Chain as spv::HeaderChain
    participant Val as spv::validation
    participant Cp as spv::checkpoint

    Note over Parent,Srv: Each step (external gRPC SubmitHeaders is refused)
    loop every HEADER_SYNC_INTERVAL_SECS, at once while behind
        Parent->>Srv: Health probe (stop when the build has no SPV chain)
        Parent->>Srv: GetLastSavedBlockRequest
        Srv->>Chain: tip_height + tip_hash
        Chain-->>Srv: (height, hash) — checkpoint when empty
        Srv-->>Parent: GetLastSavedBlockResponse (N, hash)
        Note over Parent,Electrum: one connection per step, one 15 s deadline<br/>(name lookup, connect, TLS, every read)
        Parent->>Electrum: blockchain.headers.subscribe → tip S + header S
        opt S > N
            Parent->>Electrum: blockchain.block.headers(N, 1)
        end
        alt header N hashes to hash
            Parent->>Electrum: blockchain.block.headers(N+1, ≤ 2016)
        else fork, and S > N
            Parent->>Electrum: blockchain.block.headers(max(N−99, checkpoint+1), ≤ 2016)
        end
        Electrum-->>Parent: raw 80-byte headers
        Parent->>Parent: check linkage, <= 50 000 headers per 60 s
        Parent->>Srv: SubmitHeadersRequest

        Srv->>Srv: rate limiter: ≤ max_headers_per_minute headers per 60 s window<br/>(cumulative, counted before validation)
        Srv->>Chain: submit_headers(start_height, &headers, now)
        Chain->>Chain: batch ≤ max_headers_per_submit
        Chain->>Chain: check bounds:<br/>start_height > checkpoint AND<br/>start_height ≤ tip+1
        Chain->>Chain: reorg_depth := (tip+1) − start_height
        Chain->>Chain: require reorg_depth ≤ MAX_REORG_DEPTH (100)
        Chain->>Chain: projected retained count ≤<br/>MAX_STORED_HEADERS (1 000 000) — REJECT, never prune

        loop staged in batch
            Chain->>Chain: deserialize 80-byte Header (atomic fail)
            Chain->>Chain: bits_input: period-first block on retarget heights,<br/>period bits on testnets (staged batch → chain → checkpoint)
            Chain->>Val: expected_bits(BitsInput, network)
            Val-->>Chain: Some(bits) for mainnet/testnets (20-minute rule, BIP94 on testnet4),<br/>None for signet/regtest
            Chain->>Chain: median_time_past_below: median of the 11 times below,<br/>or of fewer on a chain from genesis (staged batch → chain → checkpoint.<br/>None within 10 of a checkpoint above genesis)
            Chain->>Val: validate_header_full(<br/>header, height, Predecessor{hash, time}, median_time_past, expected_bits, net, now)
            Val->>Val: check_linkage (prev_blockhash equality)
            Val->>Val: check_version (BIP34/66/65 minimum, mainnet/testnets)
            Val->>Val: check_timewarp (testnet4 boundary: ≥ parent − 600 s)
            Val->>Val: check_future_time (≤ enclave clock + 2 h, every network)
            Val->>Val: check_time_too_old (> median time past, every network)
            Val->>Val: nBits match if Some(expected)
            Val->>Val: check_pow (skipped on signet/regtest)
            Val-->>Chain: Ok / SpvError
        end

        alt reorg_depth > 0
            Chain->>Chain: compare cumulative Work:<br/>require sum(new) > sum(existing)
            Chain->>Chain: else: SpvError::WeakerChain
            Chain->>Chain: truncate displaced tail
        end

        Chain->>Chain: append all staged (all-or-nothing)
        Chain-->>Srv: SubmitOutcome{last_block_height, last_block_hash,<br/>headers_accepted, reorg_depth}

        Srv-->>Parent: SubmitHeadersResponse
        Parent->>Parent: require the whole batch accepted<br/>and its last hash, else reread the tip
        Note over Parent: a BelowCheckpoint refusal names the checkpoint,<br/>later fork repairs start above it
    end

    Note over Chain: Boot-time invariants:<br/>— Checkpoint::assert_real_in_release() panics<br/> on placeholder checkpoint in release builds.<br/>— assert_retarget_aligned() panics (all profiles)<br/> on a non-retarget-aligned PoW checkpoint.<br/>— header_at(checkpoint.height) returns None<br/> (we never store the checkpoint header itself,<br/> only its hash/bits/time metadata).<br/>Retention: ALL headers from the checkpoint are kept<br/>(no sliding window - deep RGB anchors stay verifiable).
```
