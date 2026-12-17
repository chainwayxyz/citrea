# Changelog
## [Unreleased]
### Changed
- Upgrade the EVM stack to evm2 1.0.0, reth 2.12.1, and alloy 2.8. Citrea keeps its Cancun and Prague rules.
- Batch provers and verifiers use the guest active at the last L2 block in the proof. This lets them follow security council updates to the batch proof method ID.
- JavaScript tracers now receive only a `fault` callback for `REVERT`, which previously also triggered a `step` callback. `log.getCost()` now returns the gas cost of the opcode being traced.
- fix(rpc): return `null` from `citrea_getL2StatusHeightsByL1Height` for L1 heights the full node has not processed yet ([#3376](https://github.com/chainwayxyz/citrea/pull/3376))
- fix(rpc): improve `eth_getLogs` performance: run RPC storage reads concurrently, serve `/metrics` from its own thread, and limit concurrent log scans ([#3351](https://github.com/chainwayxyz/citrea/pull/3351))\
  **New env vars:**\
  `RPC_MAX_LOG_REQUESTS`: Max concurrent block-range log scans (`eth_getLogs`, `eth_getFilterLogs`, `eth_getFilterChanges`); the rest queue (default: 4)

## [v3.0.1](2026-12-1)
### Changed
- fix(rpc): validate all `eth_feeHistory` reward percentiles before reading block history. ([#3356](https://github.com/chainwayxyz/citrea/pull/3356))
- fix(succinct): resubmit on request timeout error ([#3373](https://github.com/chainwayxyz/citrea/pull/3373))

## [v3.0.0](2026-11-23)
v3.0.0 introduces the Pomelo upgrade and migrates proving from RISC Zero to SP1.

Pomelo activates on mainnet at L2 block `15759000` (~Nov 25 2026, 3:30 PM UTC). Nodes have until then to upgrade: a v2 node stops syncing at the first Pomelo block until it runs v3.0.0.

With this upgrade:
- Batch proofs and light client proofs are SP1 proofs. Mainnet SP1 proving continues from the RISC Zero light client proof of Bitcoin block `977169`.
- Several other fixes

### Full nodes
Stop v2 and start v3.0.0 on the same database. No rollback is needed: on its first start v3.0.0 rescans L1 from Bitcoin block `977169` on its own, to read the SP1 proofs v2 discarded.

A full node synced from scratch on v3.0.0 accepts the RISC Zero proofs up to Bitcoin block `977169` on the batch prover's DA signature, without verifying them. To verify them, sync with v2.10.0 up to that block and then switch to v3.0.0.


## [v2.10.0](2026-11-02)
### Changed
- fix(rpc): return all unpolled logs from `eth_getFilterChanges` ([#3349](https://github.com/chainwayxyz/citrea/pull/3349))
- fix(rpc): bound method labels in RPC metrics ([#3348](https://github.com/chainwayxyz/citrea/pull/3348))
- fix(rpc): cap `eth_feeHistory` reward percentiles to 100 ([#3347](https://github.com/chainwayxyz/citrea/pull/3347))
- fix(rpc): limit `eth_getProof` storage keys to 1024 ([#3346](https://github.com/chainwayxyz/citrea/pull/3346))

## [v2.9.0](2026-10-26)
### Changed
- feat(rpc): configurable gas, memory, and concurrency limits for `debug_trace*` and `eth_call` ([#3344](https://github.com/chainwayxyz/citrea/pull/3344))\
  **New env vars:**\
  `RPC_GAS_CAP`: Max gas for `eth_call` and `debug_traceCall`, decoupled from the block gas limit (default: 100000000, also the enforced maximum; 0 keeps the block gas limit)\
  `RPC_TRACE_MEMORY_LIMIT_MB`: Approximate memory a single `debug_trace*` request may retain before it is aborted (default: 512; 0 disables)\
  `RPC_TRACE_CACHE_LIMIT_MB`: Megabytes of block traces kept in the `debug_trace*` cache (default: 512)\
  `RPC_MAX_TRACING_REQUESTS`: Max concurrent `debug_trace*` requests; the rest queue (default: 4)
- feat(sequencer): Snapshot the in-memory mempool on graceful shutdown and revalidate transactions on startup, without going through DB.
- fix(rpc): return one noopTracer result per tx in block traces ([#3339](https://github.com/chainwayxyz/citrea/pull/3339))

## [v2.8.0](2026-09-10)
### Changed
- fix(bitcoin-da): Harden DA monitoring reveal restore ([#3329](https://github.com/chainwayxyz/citrea/pull/3329))
- fix(rpc): Set archival state in estimate tx expenses ([#3321](https://github.com/chainwayxyz/citrea/pull/3321))
- fix(rpc): with log config in debug trace cache ([#3323](https://github.com/chainwayxyz/citrea/pull/3323))

## [v2.7.0](2026-07-29)
### Changed
- perf: better tx validation in mempool ([#3311](https://github.com/chainwayxyz/citrea/pull/3311))\
  **New env vars:**\
  `SEQUENCER_MEMPOOL_ADDITIONAL_VALIDATION_TASKS`: Number of additional parallel transaction validation tasks in the sequencer mempool (default: 4)\
  `SEQUENCER_DRY_RUN_TIME_LIMIT_MS`: Time budget in milliseconds for the sequencer's per-block transaction-selection (dry run) loop (default: 500)
- fix(fullnode): pending commitment overwrites & failing pending proofs ([#3317](https://github.com/chainwayxyz/citrea/pull/3317))
### Added
- feat: full node state diff rpc ([#3310](https://github.com/chainwayxyz/citrea/pull/3310))

## [v2.6.0](2026-06-16)
### Added
- feat: support get last scanned l1 height in sequencer rpc ([#3298](https://github.com/chainwayxyz/citrea/pull/3298))

## [v2.5.0](2026-06-04)
Due to a bug in the build system, this version is unusable. Please skip this version and use `v2.6.0` instead.
### Added
- feat: Get raw transaction rpcs. ([#3201](https://github.com/chainwayxyz/citrea/pull/3201))
- feat: add `lightClientProver_createCircuitInput` RPC to return serialized light client circuit input by L1 height ([#3290](https://github.com/chainwayxyz/citrea/pull/3290))
- fix: Fix ignoring state overrides in eth_estimateDiffSize ([#3296](https://github.com/chainwayxyz/citrea/pull/3296))

### Changed
- fix: use deterministic boundless patch and unpin ubuntu ci.([#3216](https://github.com/chainwayxyz/citrea/pull/3216))
- fix(bitcoin-da): correct doc comment on `INITIAL_TESTNET4_STATE`. ([#3227](https://github.com/chainwayxyz/citrea/pull/3227))
- refactor: remove proving session recovery ([#3288](https://github.com/chainwayxyz/citrea/pull/3288))\
  **Removed env var:**\
    `ENABLE_RECOVERY`
- fix: Use price related fields in Boundless pricing client as U256. ([#3291](https://github.com/chainwayxyz/citrea/pull/3291))

## [v2.4.0](2026-04-06)
This version updates RocksDB, underlying database of Citrea nodes.
### Changed
- perf: Mine reveal prefix relying on `sign_schnorr` internal randomness.([#3192](https://github.com/chainwayxyz/citrea/pull/3192))
- chore: bump rocksdb and use jemalloc feature ([#2983](https://github.com/chainwayxyz/citrea/pull/2983))

## [v2.3.1](2026-03-31)
Fix version. Only provers must update.

### Changed
- fix: Set image id in request builder ([#3195](https://github.com/chainwayxyz/citrea/pull/3195))

## [v2.3.0](2026-03-23)
### Added
- feat: Stop at height full-node arguments\
  **New hidden node args:**\
  `--stop-at-l1-height`: Stop the full node L1 sync after reaching this L1 height
  `--stop-at-l2-height`: Stop the full node L2 sync after reaching this L2 height

### Changed
- fix(fullnode): avoid rewriting pending proofs on retry (reduces PendingProof retry-path rewrite amplification). ([#3176](https://github.com/chainwayxyz/citrea/pull/3176))
- fix: set L1 fee rate to zero in `eth_estimateGas` if sender has no balance ([#3169](https://github.com/chainwayxyz/citrea/pull/3169))

## [v2.2.0](2026-03-02)
### Added
- feat: Reactivate pruning. ([#3010](https://github.com/chainwayxyz/citrea/pull/3010))
- feat: Support `eth_sendRawTransactionSync` on websocket disabled nodes. ([#3164](https://github.com/chainwayxyz/citrea/pull/3164))
- feat: Rocksdb diff script.([#3170](https://github.com/chainwayxyz/citrea/pull/3170))

### Changed
- refactor: Remove `dev_mode` field from local prover config to fix prover config confusion.(This change does not require no env var change because it was set with `RISC0_DEV_MODE` env var, right now dev mode is determined with `PROVING_MODE` in batch prover config) ([#3160](https://github.com/chainwayxyz/citrea/pull/3160))
- fix: Subscription server unordered log delivery ([#3156](https://github.com/chainwayxyz/citrea/pull/3156))
- refactor: Use reth task manager instead of tokio spawn in sequencer services ([#3145](https://github.com/chainwayxyz/citrea/pull/3145))
- perf: Skip re-execution of proof request in boundless([#3144](https://github.com/chainwayxyz/citrea/pull/3144))
- perf: Mine DA transaction prefix using transaction locktime([#3111](https://github.com/chainwayxyz/citrea/pull/3111))
- fix: Check for shutdown signal when processing blocks in L1/L2 syncers loops ([#3152](https://github.com/chainwayxyz/citrea/pull/3152))
- perf: Set rocksdb bloom filter policy ([#3180](https://github.com/chainwayxyz/citrea/pull/3180))

## [v2.1.0](2026-02-17)
### Added
- Add `linux/arm64` release binary and support for multi-arch (arm64/amd64) docker image. ([#3130](https://github.com/chainwayxyz/citrea/pull/3130))
- feat: implement `eth_sendRawTransactionSync` RPC as per EIP-7966. ([#3095](https://github.com/chainwayxyz/citrea/pull/3095))\
**New env var:**\
  `RPC_MAX_SYNC_SEND_TIMEOUT_MS`: Maximum timeout in milliseconds for `eth_sendRawTransactionSync` (EIP-7966) (default: 20 seconds).

### Changed
- feat: Separate l1 fee rate from block update ([#3131](https://github.com/chainwayxyz/citrea/pull/3131))\
**New env var:**\
  `L1_FEE_RATE_UPDATE_INTERVAL_MS`: L1 fee rate update interval in milliseconds (default: 30 seconds)\
- fix: apply state overrides before `create_txn_env` in `debug_traceCall` ([#3135](https://github.com/chainwayxyz/citrea/issues/3135))

## [v2.0.0] (2026-02-05)
### Changed
- fix: selfdestruct behaviour ([Commit `73aa141`](https://github.com/chainwayxyz/citrea/commit/73aa14186d3e033963b6f396da11900ff33ac9ea))
  See security advisory here: https://github.com/chainwayxyz/citrea/security/advisories/GHSA-356c-q573-6pcq

## [v1.2.2] (2026-01-28)
### Changed
- feat: boundless uses claim digest match ([#3121](https://github.com/chainwayxyz/citrea/pull/3121))

## [v1.2.1] (2026-01-27)
### Added
- docs: Add mainnet run guide at `docs/run-mainnet.md` ([#3119](https://github.com/chainwayxyz/citrea/pull/3119)).

### Changed
- feat: unify fullnode docker image to be usable on mainnet ([#3119](https://github.com/chainwayxyz/citrea/pull/3119)).

## [v1.2.0] (2026-01-07)
### Added
- feat: Initialize metrics at startup. ([#2954](https://github.com/chainwayxyz/citrea/pull/2954))

### Changed
- fix: `bitcoin::network::Testnet` vs `bitcoin::network::Testnet4` confusion in mempool.space fee retrieval ([#3087](https://github.com/chainwayxyz/citrea/pull/3087))
- fix: Limit available RPC methods per node type ([#3088](https://github.com/chainwayxyz/citrea/pull/3088))

## [v1.1.0] (2025-12-17)
### Added
- feat: add with_proof option to `batchProver_getProvingJob` ([#3071](https://github.com/chainwayxyz/citrea/pull/3071))
- feat: Add `batchProver_getLatestProvingSessionInfos` rpc ([#3070](https://github.com/chainwayxyz/citrea/pull/3070))
- feat: Use floating point precision in calculating bitcoin fee rate. ([#3066](https://github.com/chainwayxyz/citrea/pull/3066))

## [v1.0.2] (2025-12-09)
### Added
- perf: Remove validation from backup creation. Backup validation should now be handled by `backup_validate` RPC method. ([#3045](https://github.com/chainwayxyz/citrea/pull/3045))
- feat: Add create backup `citrea-cli` command([#3047](https://github.com/chainwayxyz/citrea/pull/3047))\
  Usage: `citrea-cli create-backup --node-type <NODE_TYPE> --db-path <DB_PATH> --backup-path <BACKUP_PATH>`
- feat: Add `validate-backup` `citrea-cli` command([#3068](https://github.com/chainwayxyz/citrea/pull/3068))\
  Usage: `citrea-cli validate-backup --backup-path <BACKUP_PATH>`
- feat: Store proving session info of LCP ([#3050](https://github.com/chainwayxyz/citrea/pull/3050))\
  `lightClientProver_getLightClientProofByL1Height` endpoint now returns information about the proving session, using the same structure as the batch prover responses.
- ci: Run citrea-e2e tests against bitcoin v30 ([#3054](https://github.com/chainwayxyz/citrea/pull/3054))
- feat: Add `citrea-cli db-migrate` subcommand ([#3015](https://github.com/chainwayxyz/citrea/pull/3015))\
  Usage: `citrea-cli db-migrate --node-type <NODE_TYPE> --db-path <DB_PATH>`

### Changed
- chore: renamed `BOUNDLESS_S3_NO_PRESIGNED` to `BOUNDLESS_S3_USE_PRESIGNED`. ([#3046](https://github.com/chainwayxyz/citrea/pull/3046))\
  **New env var:**\
  `BOUNDLESS_S3_USE_PRESIGNED`: Use presigned URLs for S3 (default: false)\
  New configuration values can also be set inside `batch_prover_config.toml` files under `[risc0_host.prover.Boundless.storage]` with key `s3_use_presigned`.
- fix: multiple tracing related issues fixed. ([#3064](https://github.com/chainwayxyz/citrea/pull/3064))

## [v1.0.1] (2025-12-03)
- chore: Upgrade debian ([#3048](https://github.com/chainwayxyz/citrea/pull/3048))\
  Fixes docker container `chainwayxyz/citrea-full-node`

## [v1.0.0] (2025-12-01)
### Added
- feat(prover): Store proving info by job id ([#3011](https://github.com/chainwayxyz/citrea/pull/3011))\
  `batchProver_getProvingJob*` endpoints now return information about the proving session, including cycle counts and request IDs (bonsai and boundless proofs).
- chore: Add/modify Citrea mainnet values and ZK circuits. ([#3024](https://github.com/chainwayxyz/citrea/pull/3024), [#3025](https://github.com/chainwayxyz/citrea/pull/3025), [#3026](https://github.com/chainwayxyz/citrea/pull/3026), [#3027](https://github.com/chainwayxyz/citrea/pull/3027), [#3028](https://github.com/chainwayxyz/citrea/pull/3028), [#3029](https://github.com/chainwayxyz/citrea/pull/3029), [#3030](https://github.com/chainwayxyz/citrea/pull/3030), [#3031](https://github.com/chainwayxyz/citrea/pull/3031))

## v0.9.0 (2025-11-12)
- feat: Implement eth filter rpc endpoints. ([#2956](https://github.com/chainwayxyz/citrea/pull/2956))\
  &nbsp;&nbsp;**New env vars:**\
  &nbsp;&nbsp;&nbsp;&nbsp; `RPC_STALE_FILTER_TTL` duration in seconds before a stale filter is evicted from active filters cache (default: 300)\
  &nbsp;&nbsp;&nbsp;&nbsp; `RPC_ENABLE_FILTERS` enables or disables the eth filter RPC endpoints (default: true)
  &nbsp;\
  New configuration values can also be set inside `rollup_config.toml` files under `[rpc]` with keys `stale_filter_ttl` or `enable_filters`.

- fix: `eth_estimateGas` and `eth_createAccessList` now supports `state_overrides`. ([#3013](https://github.com/chainwayxyz/citrea/pull/3013))

- feat: Risc0 host configs can now be passed from `prover_config.toml` files. ([#2994](https://github.com/chainwayxyz/citrea/pull/2994))

## v0.8.1 (2025-10-25)
Fixes Testnet guest list for Light Client Prover.

## v0.8.0 (2025-10-24)
Release for Citrea Tangelo network upgrade.

With this upgrade:
- Minimum base fee is reduced to 0.001 Gwei.
- Security fixes from past audits are applied.
- Light Client Proof Batch Proof Method ID updates are now done by the security council.

## v0.7.5 (2025-10-02)
- New config `RPC_ENABLE_JS_TRACER` to enable/disable `JsTracer` for EVM trace RPCs. (Default true).
- Better mempool handling in the sequencer.
- `eth_getBlockByNumber` now supports `pending` block tag.
- Miscellaneous security fixes.

## v0.7.4 (2025-09-08)
Release for improved memory usage in L1 syncing. Node operators on v0.7.3 are highly recommended to upgrade to v0.7.4.

Shutdown pre-v0.7.4 node run below citrea-cli command before running v0.7.4:
```sh
citrea-cli rollback --node-type fullnode --db-path path/to/db --l2-target 9999999999 --l1-target 74247 --sequencer-commitment-index 0
```

## v0.7.3 (2025-08-28)
Release for various bug & vulnerability fixes.

Node operators need to rescan L1:
```sh
citrea-cli rollback --node-type fullnode --db-path path/to/db --l2-target 9999999999 --l1-target 74247 --sequencer-commitment-index 0
```

## v0.7.2 (2025-05-2)
Release for bridge smart contract upgrade and various bug fixes.

Node operators need to rescan L1:

```sh
# use citrea-cli v0.7.2
citrea-cli --rollback --node-type fullnode --db-path path/to/db --l2-target 9999999999 --l1-target 74247 --sequencer-commitment-index 0

citrea-cli clear-pending --db-path path/to/dbs
```


## v0.7.1 (2025-05-2)
Release for risc0 v2.0.2 fix for heap corruption bug.

Node operators need to rescan L1:

```sh
# use citrea-cli v0.7.1
citrea-cli --rollback --node-type fullnode --db-path path/to/db --l2-target 9999999999 --l1-target 74247 --sequencer-commitment-index 0

citrea-cli clear-pending --db-path path/to/dbs
```

## v0.7.0 (2025-04-18)
Release for Citrea Tangerine upgrade. Full nodes needs to be resynced.
- EVM Pectra support (except eip-2935)
- p256r1 precompile.
- Schnorr Verify precompile.
- Rewrite of EVM storage layout, resulting smaller state diffs.
- Rewrite of L2 block and transaction structures.
- Increased block gas limit to 10 million gas.
- Constant sized light client proof.


## v0.6.1 (2025-1-21)
- Fix LedgerDB migration process ([#1730](https://github.com/chainwayxyz/citrea/pull/1730))

## v0.6.0 (2025-1-20)
Citrea Kumquat upgrade will go live on testnet at block 5546000, activating many new features:
- EVM Cancun support.
  - BLOBBASEFEE returns 1 always as blob transactions are not supported.
  - KZG precompile is not activated.
- Offchain smart contracts.
  - Smart contract bytecodes are not committed to the state any more, reducing transaction costs when deploying smart contracts.
- Reduced diff size estimation by accounting for brotli compression discount, resulting in lower transaction costs for all transactions.
- Light client proofs are activated.
  - Succinct ZK proofs for any actor to know Citrea's final state trustlessly by verifying a single ZK proof.

For a detailed list of changes, see auto generated changelog at [v0.6.0 release notes](https://github.com/chainwayxyz/citrea/releases/tag/v0.6.0).

## v0.5.7 (2024-12-21)
- Compatibility version for upcoming v0.6.0

## v0.5.6 (2024-12-13)
- Bitcoin DA finality depth increased to 30 due to long and common testnet4 reorgs. ([commit](https://github.com/chainwayxyz/citrea/commit/cb4a86e8de714fea15698742d77dbafeef82a95a))

## v0.5.5 (2024-12-9)
- 100 wei constant priority fee suggestion from nodes. ([#1561](https://github.com/chainwayxyz/citrea/pull/1561))
- Sequencer checks compressed diff size of a commitment before committing. ([#1349](https://github.com/chainwayxyz/citrea/pull/1349) and [#1557](https://github.com/chainwayxyz/citrea/pull/1557))
- `prover_prove` RPC method now available. ([#1335](https://github.com/chainwayxyz/citrea/pull/1335))
- Prover can now prove locally. ([#1326](https://github.com/chainwayxyz/citrea/pull/1326))
- Prover, sequencer and node configs can now be passed through environment variables. ([#1320](https://github.com/chainwayxyz/citrea/pull/1320))
- Fix Bitcoin DA adapter fee estimation infinite loop bug. ([#1330](https://github.com/chainwayxyz/citrea/pull/1330))

## v0.5.4 (2024-10-11)
- Fixed gas estimation for when a tx has gas limit < block gas limit but with the L1 fee overhead the gas estimation is returned > block gas limit. Preventing transactions from landing on chain. ([#1323](https://github.com/chainwayxyz/citrea/pull/1323))
- Better use of `tokio::spawn_blocking` in Bitcoin DA adapter. ([#1321](https://github.com/chainwayxyz/citrea/pull/1321) [#1324](https://github.com/chainwayxyz/citrea/pull/1324))

## v0.5.3 (2024-10-10)
- `eth_call` RPC now supports state and block overrides. ([#1270](https://github.com/chainwayxyz/citrea/pull/1270))
- `eth_call`, `eth_estimateGas` and `eth_createAccessList` RPCs now supports "pending" block tag. ([#1303](https://github.com/chainwayxyz/citrea/pull/1303))
- Bitcoin DA adapter uses mempool.space API for fee estimation. ([#1302](https://github.com/chainwayxyz/citrea/pull/1302))
- New RPC for prover node: `prover_generateInput`. ([#1280](https://github.com/chainwayxyz/citrea/pull/1280))
- Enhance `eth_estimateGas` RPC L1 fee estimation. ([#1261](https://github.com/chainwayxyz/citrea/pull/1261))
- Structured concurrency and graceful shutdown: fixes breaking storage on shutdown while syncing for the first time. ([#1214](https://github.com/chainwayxyz/citrea/pull/1214) and [#1216](https://github.com/chainwayxyz/citrea/pull/1216))

## v0.5.2 (2024-09-30)
- Added config for disabling prover proving session recovery. ([#1241](https://github.com/chainwayxyz/citrea/pull/1241))
- Nodes now log each RPC request and response. ([#1236](https://github.com/chainwayxyz/citrea/pull/1236))

## v0.5.1 (2024-09-26)

- Fix bug where full nodes would query more l2 blocks than intended. ([#1230](https://github.com/chainwayxyz/citrea/pull/1230))
- Fix bug where full nodes try verifying sequencer commitments which they have not synced up to. ([#1220](https://github.com/chainwayxyz/citrea/pull/1220))
- Set default priority fee to 0. ([#1226](https://github.com/chainwayxyz/citrea/pull/1226))

[unreleased]: https://github.com/chainwayxyz/citrea/compare/v3.0.1...HEAD
[v3.0.1]: https://github.com/chainwayxyz/citrea/compare/v3.0.0...v3.0.1
[v3.0.0]: https://github.com/chainwayxyz/citrea/compare/v2.10.0...v3.0.0
[v2.10.0]: https://github.com/chainwayxyz/citrea/compare/v2.9.0...v2.10.0
[v2.9.0]: https://github.com/chainwayxyz/citrea/compare/v2.8.0...v2.9.0
[v2.8.0]: https://github.com/chainwayxyz/citrea/compare/v2.7.0...v2.8.0
[v2.7.0]: https://github.com/chainwayxyz/citrea/compare/v2.6.0...v2.7.0
[v2.6.0]: https://github.com/chainwayxyz/citrea/compare/v2.5.0...v2.6.0
[v2.5.0]: https://github.com/chainwayxyz/citrea/compare/v2.4.0...v2.5.0
[v2.4.0]: https://github.com/chainwayxyz/citrea/compare/v2.3.1...v2.4.0
[v2.3.1]: https://github.com/chainwayxyz/citrea/compare/v2.3.0...v2.3.1
[v2.3.0]: https://github.com/chainwayxyz/citrea/compare/v2.2.0...v2.3.0
[v2.2.0]: https://github.com/chainwayxyz/citrea/compare/v2.1.0...v2.2.0
[v2.1.0]: https://github.com/chainwayxyz/citrea/compare/v2.0.0...v2.1.0
[v2.0.0]: https://github.com/chainwayxyz/citrea/compare/v1.2.2...v2.0.0
[v1.2.2]: https://github.com/chainwayxyz/citrea/compare/v1.2.1...v1.2.2
[v1.2.1]: https://github.com/chainwayxyz/citrea/compare/v1.2.0...v1.2.1
[v1.2.0]: https://github.com/chainwayxyz/citrea/compare/v1.1.0...v1.2.0
[v1.1.0]: https://github.com/chainwayxyz/citrea/compare/v1.0.2...v1.1.0
[v1.0.2]: https://github.com/chainwayxyz/citrea/compare/v1.0.1...v1.0.2
[v1.0.1]: https://github.com/chainwayxyz/citrea/compare/v1.0.0...v1.0.1
[v1.0.0]: https://github.com/chainwayxyz/citrea/compare/v0.9.0...v1.0.0
