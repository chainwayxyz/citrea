mod ethereum;
mod gas_price;
mod subscription;
mod trace;
mod trace_cache;

use std::sync::Arc;
use std::time::Duration;

use alloy_network::eip2718::Encodable2718;
use alloy_network::AnyTransactionReceipt;
use alloy_primitives::{keccak256, Address, Bytes, B256, U256, U64};
use alloy_rpc_types::serde_helpers::JsonStorageKey;
use alloy_rpc_types::state::StateOverride;
use alloy_rpc_types::{
    BlockId, BlockNumberOrTag, BlockOverrides, EIP1186AccountProofResponse, FeeHistory, Filter,
    FilterChanges, FilterId, Index, Log, SyncInfo, SyncStatus as EthSyncStatus, Transaction,
    TransactionRequest,
};
use alloy_rpc_types_trace::geth::{
    GethDebugTracerType, GethDebugTracingCallOptions, GethDebugTracingOptions, GethTrace,
    TraceResult,
};
use citrea_common::rpc::eip_7966;
use citrea_common::rpc::utils::internal_rpc_error;
use citrea_common::RpcConfig;
use citrea_evm::{generate_eth_proof, into_rpc_error, Evm, FilterKind, RpcGasCap};
use citrea_sequencer::SequencerRpcClient;
pub use ethereum::{EthRpcConfig, Ethereum};
pub use gas_price::fee_history::FeeHistoryCacheConfig;
pub use gas_price::gas_oracle::GasPriceOracleConfig;
use jsonrpsee::core::{RpcResult, SubscriptionResult};
use jsonrpsee::http_client::HttpClientBuilder;
use jsonrpsee::proc_macros::rpc;
use jsonrpsee::types::ErrorObjectOwned;
use jsonrpsee::{PendingSubscriptionSink, RpcModule};
use reth_rpc_eth_types::EthApiError;
use serde_json::{json, Value};
use sov_db::ledger_db::{LedgerDB, SharedLedgerOps};
use sov_ledger_rpc::LedgerRpcClient;
use sov_modules_api::da::BlockHeaderTrait;
use sov_modules_api::utils::to_jsonrpsee_error_object;
use sov_modules_api::WorkingSet;
use sov_rollup_interface::services::da::DaService;
use sov_state::storage::NativeStorage;
use tokio::join;
use tokio::sync::{broadcast, OwnedSemaphorePermit, Semaphore};
use trace::{debug_trace_by_block_number, handle_debug_trace_chain};

/// Maximum storage keys per `eth_getProof` request, matching Geth's `maxGetProofKeys`.
/// Bounds storage reads, JMT proof generation, and response memory per request.
const MAX_GET_PROOF_KEYS: usize = 1024;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SyncValues {
    pub head_block_number: U64,
    pub synced_block_number: U64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum LayerStatus {
    Synced(U64),
    Syncing(SyncValues),
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatus {
    pub l1_status: LayerStatus,
    pub l2_status: LayerStatus,
}

#[rpc(server)]
pub trait EthereumRpc {
    #[method(name = "eth_call", blocking)]
    fn eth_call(
        &self,
        request: TransactionRequest,
        block_id: Option<BlockId>,
        state_overrides: Option<StateOverride>,
        block_overrides: Option<BlockOverrides>,
    ) -> RpcResult<Bytes>;

    /// Returns the client version.
    #[method(name = "web3_clientVersion")]
    fn web3_client_version(&self) -> RpcResult<String>;

    /// Returns Keccak-256 hash of the given data.
    #[method(name = "web3_sha3", blocking)]
    fn web3_sha3(&self, data: Bytes) -> RpcResult<B256>;

    /// Returns the current gas price.
    #[method(name = "eth_gasPrice", blocking)]
    fn eth_gas_price(&self) -> RpcResult<U256>;

    /// Returns the maximum fee per gas.
    #[method(name = "eth_maxFeePerGas", blocking)]
    fn eth_max_fee_per_gas(&self) -> RpcResult<U256>;

    /// Returns the maximum priority fee per gas.
    #[method(name = "eth_maxPriorityFeePerGas", blocking)]
    fn eth_max_priority_fee_per_gas(&self) -> RpcResult<U256>;

    /// Returns fee history.
    #[method(name = "eth_feeHistory", blocking)]
    fn eth_fee_history(
        &self,
        block_count: Index,
        newest_block: BlockNumberOrTag,
        reward_percentiles: Option<Vec<f64>>,
    ) -> RpcResult<FeeHistory>;

    /// Returns zkproof by EIP-1186.
    /// At most 1024 storage keys may be requested.
    #[method(name = "eth_getProof", blocking)]
    fn eth_get_proof(
        &self,
        address: Address,
        keys: Vec<JsonStorageKey>,
        block_id: Option<BlockId>,
    ) -> RpcResult<EIP1186AccountProofResponse>;

    /// Returns traces for a block by hash.
    #[method(name = "debug_traceBlockByHash")]
    async fn debug_trace_block_by_hash(
        &self,
        block_hash: B256,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<Vec<TraceResult>>;

    /// Returns traces for a block by number.
    #[method(name = "debug_traceBlockByNumber")]
    async fn debug_trace_block_by_number(
        &self,
        block_number: BlockNumberOrTag,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<Vec<TraceResult>>;

    /// Returns trace for a transaction.
    #[method(name = "debug_traceTransaction")]
    async fn debug_trace_transaction(
        &self,
        tx_hash: B256,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<GethTrace>;

    /// Handler for `debug_traceCall`
    #[method(name = "debug_traceCall")]
    async fn debug_trace_call(
        &self,
        request: TransactionRequest,
        block_id: Option<BlockId>,
        opts: Option<GethDebugTracingCallOptions>,
    ) -> RpcResult<GethTrace>;

    /// Returns the transaction pool content.
    #[method(name = "txpool_content")]
    fn txpool_content(&self) -> RpcResult<Value>;

    /// Gets uncle by block hash and index.
    #[method(name = "eth_getUncleByBlockHashAndIndex")]
    fn get_uncle_by_block_hash_and_index(
        &self,
        block_hash: String,
        uncle_index: String,
    ) -> RpcResult<Value>;

    /// Sends raw transaction (full node only).
    #[method(name = "eth_sendRawTransaction")]
    async fn eth_send_raw_transaction(&self, data: Bytes) -> RpcResult<B256>;

    /// Submits a raw transaction, wait until the transaction has been included in a block and return its receipt (full node only).
    #[method(name = "eth_sendRawTransactionSync")]
    async fn eth_send_raw_transaction_sync(
        &self,
        data: Bytes,
        timeout_ms: Option<u64>,
    ) -> RpcResult<AnyTransactionReceipt>;

    /// Gets transaction by hash (full node only).
    #[method(name = "eth_getTransactionByHash")]
    async fn eth_get_transaction_by_hash(
        &self,
        hash: B256,
        mempool_only: Option<bool>,
    ) -> RpcResult<Option<Transaction>>;

    /// Gets sync status (full node only).
    #[method(name = "eth_syncing")]
    async fn eth_syncing(&self) -> RpcResult<EthSyncStatus>;

    /// Gets sync status (full node only).
    #[method(name = "citrea_syncStatus")]
    async fn citrea_sync_status(&self) -> RpcResult<SyncStatus>;

    /// Subscribe to debug events.
    #[subscription(name = "debug_subscribe" => "debug_subscription", unsubscribe = "debug_unsubscribe", item = GethTrace)]
    async fn subscribe_debug(
        &self,
        topic: String,
        start_block: BlockNumberOrTag,
        end_block: BlockNumberOrTag,
        opts: Option<GethDebugTracingOptions>,
    ) -> SubscriptionResult;

    /// Subscribe to Ethereum events.
    #[subscription(name = "eth_subscribe" => "eth_subscription", unsubscribe = "eth_unsubscribe", item = Value)]
    async fn subscribe_eth(&self, topic: String, filter: Option<Filter>) -> SubscriptionResult;

    /// Returns logs matching the given filter. At most `max_log_requests` log scans run at once.
    #[method(name = "eth_getLogs")]
    async fn eth_get_logs(&self, filter: Filter) -> RpcResult<Vec<Log>>;

    /// Install a new filter.
    #[method(name = "eth_newFilter")]
    async fn new_filter(&self, filter: Filter) -> RpcResult<FilterId>;

    /// Uninstall a filter
    #[method(name = "eth_uninstallFilter")]
    async fn uninstall_filter(&self, filter_id: FilterId) -> RpcResult<bool>;

    /// Filter changes
    #[method(name = "eth_getFilterChanges")]
    async fn get_filter_changes(&self, id: FilterId) -> RpcResult<FilterChanges<Transaction>>;

    /// Filter logs
    #[method(name = "eth_getFilterLogs")]
    async fn get_filter_logs(&self, id: FilterId) -> RpcResult<Vec<Log>>;

    /// Install a new block filter
    #[method(name = "eth_newBlockFilter")]
    async fn new_block_filter(&self) -> RpcResult<FilterId>;

    /// Get raw transaction by hash
    #[method(name = "eth_getRawTransactionByHash")]
    async fn eth_get_raw_transaction_by_hash(
        &self,
        hash: B256,
        mempool_only: Option<bool>,
    ) -> RpcResult<Option<Bytes>>;
}

const ETH_RPC_ERROR: &str = "ETH_RPC_ERROR";

fn to_eth_rpc_error(err: impl ToString) -> ErrorObjectOwned {
    to_jsonrpsee_error_object(ETH_RPC_ERROR, err)
}

/// How long a `debug_trace*` or log-scan request waits for a permit before giving up.
///
/// Half the RPC timeout, so a request that is admitted still keeps a comparable share of the
/// window to actually run. Waiting nearly the whole timeout (e.g. 29s of 30s) admitted requests
/// with no time left to be served, spending a permit and CPU on a trace whose response the RPC
/// layer had already timed out and dropped. Floored at 1s so a tiny configured timeout still waits.
fn tracing_queue_timeout(rpc_timeout_secs: u64) -> Duration {
    Duration::from_secs((rpc_timeout_secs / 2).max(1))
}

const TRACING_BUSY_MSG: &str =
    "timed out waiting for a tracing slot, too many concurrent debug_trace requests";
const LOG_REQUESTS_BUSY_MSG: &str =
    "timed out waiting for a log query slot, too many concurrent eth_getLogs and filter requests";

/// Waits up to `queue_timeout` for one of `permits`, and returns `busy_msg` as an RPC error if
/// none frees up in time.
///
/// Waiting is asynchronous on purpose: a queued request costs a suspended future rather than a
/// thread, and if the caller goes away while it is queued the future is dropped and the slot is
/// never spent on work nobody will read.
async fn acquire_permit(
    permits: &Arc<Semaphore>,
    queue_timeout: Duration,
    busy_msg: &'static str,
) -> RpcResult<OwnedSemaphorePermit> {
    let permit = tokio::time::timeout(queue_timeout, permits.clone().acquire_owned())
        .await
        .map_err(|_| to_eth_rpc_error(busy_msg))?
        .expect("RPC permit semaphores are never closed");
    Ok(permit)
}

pub struct EthereumRpcServerImpl<C, Da>
where
    C: sov_modules_api::Context,
    Da: DaService,
{
    ethereum: Arc<Ethereum<C, Da>>,
    starting_l2_height: U64,
    trace_chain_block_limit: Option<u64>,
    enable_js_tracer: bool,
    trace_memory_limit_mb: u64,
    /// Caps how many debug_trace* requests run at once. With `trace_memory_limit_mb` this is what
    /// bounds the memory tracing can hold: a request that cannot get a permit waits for one.
    tracing_permits: Arc<Semaphore>,
    /// Caps how many block-range log scans (`eth_getLogs`, `eth_getFilterLogs`,
    /// `eth_getFilterChanges`) run at once, so a flood of log queries cannot take the CPU and disk
    /// that L2 block sync needs. The handler holds its permit until the scan returns.
    log_permits: Arc<Semaphore>,
    /// How long a tracing or log-scan request waits for a permit before giving up. Kept below the
    /// RPC timeout so a caller that will not be served gets a clear error rather than a timeout.
    tracing_queue_timeout: Duration,
    l2_block_rx: Option<broadcast::Receiver<u64>>,
    max_sync_send_timeout_ms: u64,
    gas_cap: RpcGasCap,
}

impl<C, Da> EthereumRpcServerImpl<C, Da>
where
    C: sov_modules_api::Context,
    Da: DaService,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ethereum: Arc<Ethereum<C, Da>>,
        starting_l2_height: U64,
        trace_chain_block_limit: Option<u64>,
        enable_js_tracer: bool,
        trace_memory_limit_mb: u64,
        max_tracing_requests: usize,
        max_log_requests: usize,
        timeout: u64,
        l2_block_rx: Option<broadcast::Receiver<u64>>,
        max_sync_send_timeout_ms: u64,
        gas_cap: RpcGasCap,
    ) -> Self {
        Self {
            ethereum,
            starting_l2_height,
            trace_chain_block_limit,
            enable_js_tracer,
            trace_memory_limit_mb,
            // Clamp into the range `Semaphore::new` accepts: 0 would deadlock every trace, and a
            // value above `MAX_PERMITS` panics at startup. A misconfiguration should not take the
            // node down, so round up to 1 and cap at the maximum.
            tracing_permits: Arc::new(Semaphore::new(
                max_tracing_requests.clamp(1, Semaphore::MAX_PERMITS),
            )),
            log_permits: Arc::new(Semaphore::new(
                max_log_requests.clamp(1, Semaphore::MAX_PERMITS),
            )),
            tracing_queue_timeout: tracing_queue_timeout(timeout),
            l2_block_rx,
            max_sync_send_timeout_ms,
            gas_cap,
        }
    }

    /// Runs a tracing request on the blocking pool while holding one of the tracing permits.
    async fn with_tracing_permit<T, F>(&self, trace: F) -> RpcResult<T>
    where
        T: Send + 'static,
        F: FnOnce() -> RpcResult<T> + Send + 'static,
    {
        let permit = acquire_permit(
            &self.tracing_permits,
            self.tracing_queue_timeout,
            TRACING_BUSY_MSG,
        )
        .await?;

        tokio::task::spawn_blocking(move || {
            // The permit is tied to the work, not to this future. Blocking tasks cannot be
            // cancelled, so a request that has already timed out keeps running; releasing its slot
            // early would let another trace start while its memory is still held.
            let _permit = permit;
            trace()
        })
        .await
        .map_err(to_eth_rpc_error)?
    }

    /// Waits for one of the log-scan permits. The caller keeps the permit until its scan returns:
    /// the scan runs in `block_in_place`, so the future cannot be dropped while it runs, and a
    /// client that disconnects cannot free a slot that is still in use.
    async fn log_permit(&self) -> RpcResult<OwnedSemaphorePermit> {
        acquire_permit(
            &self.log_permits,
            self.tracing_queue_timeout,
            LOG_REQUESTS_BUSY_MSG,
        )
        .await
    }
}

#[async_trait::async_trait]
impl<C, Da> EthereumRpcServer for EthereumRpcServerImpl<C, Da>
where
    C: sov_modules_api::Context,
    C::Storage: NativeStorage,
    Da: DaService,
{
    fn eth_call(
        &self,
        request: TransactionRequest,
        block_id: Option<BlockId>,
        state_overrides: Option<StateOverride>,
        block_overrides: Option<BlockOverrides>,
    ) -> RpcResult<Bytes> {
        let mut working_set = WorkingSet::new(self.ethereum.storage.clone());
        Evm::<C>::default().get_call_with_gas_cap(
            request,
            block_id,
            state_overrides,
            block_overrides,
            &mut working_set,
            &self.ethereum.ledger_db,
            self.gas_cap,
        )
    }

    fn web3_client_version(&self) -> RpcResult<String> {
        Ok(self.ethereum.web3_client_version.clone())
    }

    fn web3_sha3(&self, data: Bytes) -> RpcResult<B256> {
        Ok(B256::from_slice(keccak256(&data).as_slice()))
    }

    fn eth_gas_price(&self) -> RpcResult<U256> {
        let mut working_set = WorkingSet::new(self.ethereum.storage.clone());
        let (base_fee, suggested_tip) = self.ethereum.max_fee_per_gas(&mut working_set);
        Ok(suggested_tip + base_fee)
    }

    fn eth_max_fee_per_gas(&self) -> RpcResult<U256> {
        let mut working_set = WorkingSet::new(self.ethereum.storage.clone());
        let (base_fee, suggested_tip) = self.ethereum.max_fee_per_gas(&mut working_set);
        Ok(suggested_tip + base_fee)
    }

    fn eth_max_priority_fee_per_gas(&self) -> RpcResult<U256> {
        let mut working_set = WorkingSet::new(self.ethereum.storage.clone());
        let (_base_fee, suggested_tip) = self.ethereum.max_fee_per_gas(&mut working_set);
        Ok(suggested_tip)
    }

    fn eth_fee_history(
        &self,
        block_count: Index,
        newest_block: BlockNumberOrTag,
        reward_percentiles: Option<Vec<f64>>,
    ) -> RpcResult<FeeHistory> {
        let block_count = block_count.0 as u64;
        let mut working_set = WorkingSet::new(self.ethereum.storage.clone());

        self.ethereum
            .gas_price_oracle
            .fee_history(
                block_count,
                newest_block,
                reward_percentiles,
                &mut working_set,
            )
            .map_err(to_eth_rpc_error)
    }

    // For account we return one of:
    //  - index_proof, 'n' (account_exists)
    //  - index_proof, index (little endian, 8 bytes), account_proof, 'y' (account_exists)
    //
    // For storages we return:
    //  value_proof, value_exists (y/n)
    fn eth_get_proof(
        &self,
        address: Address,
        keys: Vec<JsonStorageKey>,
        block_id: Option<BlockId>,
    ) -> RpcResult<EIP1186AccountProofResponse> {
        if keys.len() > MAX_GET_PROOF_KEYS {
            // Match Geth's storage-key cap check before state access:
            // https://github.com/ethereum/go-ethereum/blob/bd14ba80c6a7ab5a7c37aa21cd0a3d784a2b1c69/internal/ethapi/api.go#L388-L391
            return Err(into_rpc_error(EthApiError::InvalidParams(format!(
                "too many storage keys requested (max {MAX_GET_PROOF_KEYS}, got {})",
                keys.len()
            ))));
        }

        let mut working_set = WorkingSet::new(self.ethereum.storage.clone());

        let evm = Evm::<C>::default();

        let block_id_internal = evm
            .block_number_from_state(block_id, &mut working_set, &self.ethereum.ledger_db)
            .map_err(into_rpc_error)?;

        evm.set_state_to_end_of_evm_block_by_block_id(
            block_id,
            &mut working_set,
            &self.ethereum.ledger_db,
        )
        .map_err(into_rpc_error)?;

        let version = if block_id == Some(BlockId::Number(BlockNumberOrTag::Pending)) {
            // if pending it will already be last block + 1
            block_id_internal
        } else {
            block_id_internal
                .checked_add(1) // We need to set block_id to the end
                .ok_or_else(|| into_rpc_error(EthApiError::EvmCustom("Block id overflow".into())))?
        };

        let proof = generate_eth_proof(&evm, address, keys, version, &mut working_set);
        Ok(proof)
    }

    async fn debug_trace_block_by_hash(
        &self,
        block_hash: B256,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<Vec<TraceResult>> {
        let ethereum = self.ethereum.clone();
        let enable_js_tracer = self.enable_js_tracer;
        let trace_memory_limit_mb = self.trace_memory_limit_mb;
        self.with_tracing_permit(move || {
            let evm = Evm::<C>::default();
            let mut working_set = WorkingSet::new(ethereum.storage.clone());

            let block_number =
                match evm.get_block_number_by_block_hash(block_hash, &mut working_set) {
                    Some(block_number) => block_number,
                    None => {
                        return Err(into_rpc_error(EthApiError::HeaderNotFound(
                            block_hash.into(),
                        )));
                    }
                };

            debug_trace_by_block_number(
                block_number,
                None,
                &ethereum,
                &evm,
                &mut working_set,
                opts,
                enable_js_tracer,
                trace_memory_limit_mb,
            )
            .map_err(to_eth_rpc_error)
        })
        .await
    }

    async fn debug_trace_block_by_number(
        &self,
        block_number: BlockNumberOrTag,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<Vec<TraceResult>> {
        let ethereum = self.ethereum.clone();
        let enable_js_tracer = self.enable_js_tracer;
        let trace_memory_limit_mb = self.trace_memory_limit_mb;
        self.with_tracing_permit(move || {
            let mut working_set = WorkingSet::new(ethereum.storage.clone());
            let evm = Evm::<C>::default();
            let latest_block_number: u64 = evm.block_number(&mut working_set)?.saturating_to();

            let block_number = match block_number {
                BlockNumberOrTag::Number(block_number) => block_number,
                BlockNumberOrTag::Latest => latest_block_number,
                _ => return Err(into_rpc_error(EthApiError::Unsupported(
                    "Earliest, pending, safe and finalized are not supported for debug_traceBlockByNumber",
                ))),
            };

            debug_trace_by_block_number(
                block_number,
                None,
                &ethereum,
                &evm,
                &mut working_set,
                opts,
                enable_js_tracer,
                trace_memory_limit_mb,
            )
            .map_err(to_eth_rpc_error)
        })
        .await
    }

    // the main rpc handler for debug_traceTransaction
    // Checks the cache in ethereum struct if the trace exists
    // if found; returns the trace
    // else; calls the debug_trace_transaction_block function in evm
    // that function traces the entire block, returns all the traces to here
    // then we put them into cache and return the trace of the requested transaction
    async fn debug_trace_transaction(
        &self,
        tx_hash: B256,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<GethTrace> {
        let ethereum = self.ethereum.clone();
        let enable_js_tracer = self.enable_js_tracer;
        let trace_memory_limit_mb = self.trace_memory_limit_mb;
        self.with_tracing_permit(move || {
            let evm = Evm::<C>::default();
            let mut working_set = WorkingSet::new(ethereum.storage.clone());

            let tx = evm
                .get_transaction_by_hash(tx_hash, &mut working_set)
                .unwrap()
                .ok_or_else(|| into_rpc_error(EthApiError::UnknownBlockOrTxIndex))?;

            let trace_idx: u64 = tx
                .transaction_index
                .expect("Tx index must be set for tx inside block");

            let block_number: u64 = tx
                .block_number
                .expect("Block number must be set for tx inside block");

            let traces = debug_trace_by_block_number(
                block_number,
                Some(trace_idx as usize),
                &ethereum,
                &evm,
                &mut working_set,
                opts,
                enable_js_tracer,
                trace_memory_limit_mb,
            )
            .map_err(to_eth_rpc_error)?;

            match &traces[0] {
                TraceResult::Success { result, .. } => Ok(result.clone()),
                // this should never happen since we propagate any tracing error
                TraceResult::Error { error, tx_hash: _ } => {
                    Err(into_rpc_error(EthApiError::EvmCustom(error.clone())))
                }
            }
        })
        .await
    }

    async fn debug_trace_call(
        &self,
        request: TransactionRequest,
        block_id: Option<BlockId>,
        opts: Option<GethDebugTracingCallOptions>,
    ) -> RpcResult<GethTrace> {
        let is_js_tracer = matches!(
            opts.as_ref()
                .and_then(|o| o.tracing_options.tracer.as_ref()),
            Some(GethDebugTracerType::JsTracer(_))
        );
        if is_js_tracer && !self.enable_js_tracer {
            return Err(into_rpc_error(EthApiError::Unsupported(
                "JsTracer is disabled.",
            )));
        }

        let ethereum = self.ethereum.clone();
        let trace_memory_limit_mb = self.trace_memory_limit_mb;
        let gas_cap = self.gas_cap;
        self.with_tracing_permit(move || {
            let mut working_set = WorkingSet::new(ethereum.storage.clone());
            let evm = Evm::<C>::default();
            evm.debug_trace_call_with_gas_cap(
                request,
                block_id,
                opts,
                &mut working_set,
                &ethereum.ledger_db,
                trace_memory_limit_mb,
                gas_cap,
            )
        })
        .await
    }

    // This method is implemented only for full nodes.
    // Sequencer has a real implementation of txpool_content.
    // Full nodes return an empty txpool content not to create
    // problems with 3rd party tools.
    fn txpool_content(&self) -> RpcResult<Value> {
        // This is a simple mock for serde.
        Ok(json!({
            "pending": {},
            "queued": {}
        }))
    }

    fn get_uncle_by_block_hash_and_index(
        &self,
        _block_hash: String,
        _uncle_index: String,
    ) -> RpcResult<Value> {
        Ok(json!(null))
    }

    async fn eth_send_raw_transaction(&self, data: Bytes) -> RpcResult<B256> {
        self.ethereum
            .sequencer_client
            .as_ref()
            .unwrap()
            .eth_send_raw_transaction(data)
            .await
            .map_err(|e| match e {
                jsonrpsee::core::client::Error::Call(e_owned) => e_owned,
                _ => to_jsonrpsee_error_object("SEQUENCER_CLIENT_ERROR", e),
            })
    }

    /// eth_sendRawTransactionSync RPC call implementation (EIP-7966)
    /// - Send raw transaction to sequencer
    /// - If subscriptions are enabled, subscribes to new block subscription and waits for transaction to be included in a block
    /// - Otherwise, falls back to polling for transaction receipt until transaction is included in a block
    /// - Returns the transaction receipt
    /// - Timeout in milliseconds (default: 5_000ms, max: configurable via RpcConfig, default max: 30_000ms)
    ///
    /// Error codes:
    /// - Code 4: Transaction not included within timeout period
    /// - Code 32603: Node is running without subscriptions enabled or block channel closed while waiting on transaction inclusion
    async fn eth_send_raw_transaction_sync(
        &self,
        data: Bytes,
        timeout_ms: Option<u64>,
    ) -> RpcResult<AnyTransactionReceipt> {
        let block_rx = self.l2_block_rx.as_ref().map(|rx| rx.resubscribe());

        let hash: B256 = self
            .ethereum
            .sequencer_client
            .as_ref()
            .unwrap()
            .eth_send_raw_transaction(data)
            .await
            .map_err(|e| match e {
                jsonrpsee::core::client::Error::Call(e_owned) => e_owned,
                _ => to_jsonrpsee_error_object("SEQUENCER_CLIENT_ERROR", e),
            })?;

        let evm = Evm::<C>::default();
        let mut working_set = WorkingSet::new(self.ethereum.storage.clone());

        // Fast path
        if let Ok(Some(receipt)) = evm.get_transaction_receipt(hash, &mut working_set) {
            return Ok(receipt);
        }

        let timeout = eip_7966::calculate_timeout_ms(timeout_ms, self.max_sync_send_timeout_ms);
        let timeout_duration = tokio::time::Duration::from_millis(timeout);

        tracing::info!(
            transaction_hash = ?hash,
            timeout_ms = timeout,
            "Waiting for transaction inclusion"
        );

        let wait_for_receipt = async |mut block_rx: broadcast::Receiver<u64>| {
            loop {
                match block_rx.recv().await {
                    Ok(_) => {
                        let mut working_set = WorkingSet::new(self.ethereum.storage.clone());
                        if let Ok(Some(receipt)) =
                            evm.get_transaction_receipt(hash, &mut working_set)
                        {
                            return Ok(receipt);
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!("Block subscription lagged by {skipped} blocks");
                        // Receiver lagged but try looking up the receipt anyway
                        let mut working_set = WorkingSet::new(self.ethereum.storage.clone());
                        if let Ok(Some(receipt)) =
                            evm.get_transaction_receipt(hash, &mut working_set)
                        {
                            return Ok(receipt);
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        return Err(internal_rpc_error("Block subscription channel closed"));
                    }
                }
            }
        };

        let wait_for_receipt_without_subscription = async {
            loop {
                let mut working_set = WorkingSet::new(self.ethereum.storage.clone());
                if let Ok(Some(receipt)) = evm.get_transaction_receipt(hash, &mut working_set) {
                    return Ok(receipt);
                }
                let duration_ms = eip_7966::POLL_INTERVAL_NO_SUBSCRIPTION_MS;
                tokio::time::sleep(tokio::time::Duration::from_millis(duration_ms)).await;
            }
        };

        let result = tokio::time::timeout(timeout_duration, async {
            match block_rx {
                Some(block_rx) => wait_for_receipt(block_rx).await,
                None => wait_for_receipt_without_subscription.await,
            }
        })
        .await;

        match result {
            Ok(result) => result,
            Err(_) => Err(eip_7966::timeout_error(hash, timeout)),
        }
    }

    async fn eth_get_transaction_by_hash(
        &self,
        hash: B256,
        mempool_only: Option<bool>,
    ) -> RpcResult<Option<Transaction>> {
        match mempool_only {
            Some(true) => {
                match self
                    .ethereum
                    .sequencer_client
                    .as_ref()
                    .unwrap()
                    .eth_get_transaction_by_hash(hash, Some(true))
                    .await
                {
                    Ok(tx) => Ok(tx),
                    Err(e) => match e {
                        jsonrpsee::core::client::Error::Call(e_owned) => Err(e_owned),
                        _ => Err(to_jsonrpsee_error_object("SEQUENCER_CLIENT_ERROR", e)),
                    },
                }
            }
            _ => {
                let evm = Evm::<C>::default();
                let mut working_set = WorkingSet::new(self.ethereum.storage.clone());
                match evm.get_transaction_by_hash(hash, &mut working_set) {
                    Ok(Some(tx)) => Ok(Some(tx)),
                    Ok(None) => {
                        match self
                            .ethereum
                            .sequencer_client
                            .as_ref()
                            .unwrap()
                            .eth_get_transaction_by_hash(hash, Some(true))
                            .await
                        {
                            Ok(tx) => Ok(tx),
                            Err(e) => match e {
                                jsonrpsee::core::client::Error::Call(e_owned) => Err(e_owned),
                                _ => Err(to_jsonrpsee_error_object("SEQUENCER_CLIENT_ERROR", e)),
                            },
                        }
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    async fn eth_syncing(&self) -> RpcResult<EthSyncStatus> {
        let highest_block = self
            .ethereum
            .sequencer_client
            .as_ref()
            .unwrap()
            .get_head_l2_block_height()
            .await
            .map_err(|e| to_jsonrpsee_error_object("SEQUENCER_CLIENT_ERROR", e))?;

        let head_l2_block = match self.ethereum.ledger_db.get_head_l2_block() {
            Ok(Some((height, _))) => height.0,
            Ok(None) => 0u64,
            Err(e) => return Err(to_jsonrpsee_error_object("LEDGER_DB_ERROR", e)),
        };

        let sync_status = if head_l2_block == highest_block.saturating_to::<u64>() {
            EthSyncStatus::None
        } else {
            EthSyncStatus::Info(Box::new(SyncInfo {
                starting_block: U256::from(self.starting_l2_height),
                current_block: U256::from(head_l2_block),
                highest_block: U256::from(highest_block),
                warp_chunks_amount: None,
                warp_chunks_processed: None,
                stages: None,
            }))
        };
        Ok(sync_status)
    }

    async fn citrea_sync_status(&self) -> RpcResult<SyncStatus> {
        let (sequencer_response, da_response) = join!(
            self.ethereum
                .sequencer_client
                .as_ref()
                .unwrap()
                .get_head_l2_block_height(),
            self.ethereum.da_service.get_last_finalized_block_header()
        );

        let l2_head_block_number = match sequencer_response {
            Ok(block_number) => block_number,
            Err(e) => match e {
                jsonrpsee::core::client::Error::Call(e_owned) => return Err(e_owned),
                _ => return Err(to_jsonrpsee_error_object("SEQUENCER_CLIENT_ERROR", e)),
            },
        };

        let head_l2_block = self.ethereum.ledger_db.get_head_l2_block();
        let l2_synced_block_number = match head_l2_block {
            Ok(Some((height, _))) => height.0,
            Ok(None) => 0u64,
            Err(e) => return Err(to_jsonrpsee_error_object("LEDGER_DB_ERROR", e)),
        };

        let l1_head_block_number = match da_response {
            Ok(header) => header.height(),
            Err(e) => return Err(to_jsonrpsee_error_object("DA_SERVICE_ERROR", e)),
        };

        let l1_synced_block_number = match self.ethereum.ledger_db.get_last_scanned_l1_height() {
            Ok(Some(slot_number)) => slot_number.0,
            Ok(None) => 0u64,
            Err(e) => return Err(to_jsonrpsee_error_object("LEDGER_DB_ERROR", e)),
        };

        let l1_status = if l1_synced_block_number < l1_head_block_number {
            LayerStatus::Syncing(SyncValues {
                synced_block_number: U64::from(l1_synced_block_number),
                head_block_number: U64::from(l1_head_block_number),
            })
        } else {
            LayerStatus::Synced(U64::from(l1_head_block_number))
        };

        let l2_status = if l2_synced_block_number < l2_head_block_number.to() {
            LayerStatus::Syncing(SyncValues {
                synced_block_number: U64::from(l2_synced_block_number),
                head_block_number: U64::from(l2_head_block_number),
            })
        } else {
            LayerStatus::Synced(U64::from(l2_head_block_number))
        };

        Ok(SyncStatus {
            l1_status,
            l2_status,
        })
    }

    async fn subscribe_debug(
        &self,
        pending: PendingSubscriptionSink,
        topic: String,
        start_block: BlockNumberOrTag,
        end_block: BlockNumberOrTag,
        opts: Option<GethDebugTracingOptions>,
    ) -> SubscriptionResult {
        if &topic == "traceChain" {
            handle_debug_trace_chain(
                start_block,
                end_block,
                opts,
                pending,
                self.ethereum.clone(),
                self.trace_chain_block_limit,
                self.enable_js_tracer,
                self.trace_memory_limit_mb,
                self.tracing_permits.clone(),
            )
            .await;
        } else {
            pending
                .reject(to_eth_rpc_error("Unsupported subscription topic"))
                .await;
        }
        Ok(())
    }

    async fn subscribe_eth(
        &self,
        pending: PendingSubscriptionSink,
        topic: String,
        filter: Option<Filter>,
    ) -> SubscriptionResult {
        match topic.as_str() {
            "newHeads" => {
                let subscription = pending.accept().await?;
                self.ethereum
                    .subscription_manager
                    .as_ref()
                    .unwrap()
                    .register_new_heads_subscription(subscription);
            }
            "logs" => {
                let subscription = pending.accept().await?;
                self.ethereum
                    .subscription_manager
                    .as_ref()
                    .unwrap()
                    .register_new_logs_subscription(filter, subscription);
            }
            _ => {
                pending
                    .reject(into_rpc_error(EthApiError::Unsupported(
                        "Unsupported subscription topic",
                    )))
                    .await;
            }
        }
        Ok(())
    }

    async fn eth_get_logs(&self, filter: Filter) -> RpcResult<Vec<Log>> {
        let _permit = self.log_permit().await?;
        let storage = self.ethereum.storage.clone();
        // The scan reads up to `max_blocks_per_filter` blocks. block_in_place moves this worker's
        // other tasks to another thread, so /metrics, other RPC calls and L2 sync keep running.
        tokio::task::block_in_place(|| {
            let mut working_set = WorkingSet::new(storage);
            Evm::<C>::default().eth_get_logs(filter, &mut working_set)
        })
    }

    async fn new_filter(&self, filter: Filter) -> RpcResult<FilterId> {
        let evm = Evm::<C>::default();
        let mut working_set = WorkingSet::new(self.ethereum.storage.clone());
        self.ethereum
            .citrea_filter
            .install_filter(&mut working_set, &evm, FilterKind::Log(Box::new(filter)))
            .await
    }

    async fn new_block_filter(&self) -> RpcResult<FilterId> {
        let evm = Evm::<C>::default();
        let mut working_set = WorkingSet::new(self.ethereum.storage.clone());
        self.ethereum
            .citrea_filter
            .install_filter(&mut working_set, &evm, FilterKind::Block)
            .await
    }

    async fn uninstall_filter(&self, filter_id: FilterId) -> RpcResult<bool> {
        self.ethereum
            .citrea_filter
            .uninstall_filter(filter_id)
            .await
    }

    async fn get_filter_changes(&self, id: FilterId) -> RpcResult<FilterChanges<Transaction>> {
        // Take the permit before `filter_changes` moves the filter cursor, so a busy error does
        // not skip any blocks.
        let _permit = self.log_permit().await?;
        let evm = Evm::<C>::default();
        let mut working_set = WorkingSet::new(self.ethereum.storage.clone());
        Ok(self
            .ethereum
            .citrea_filter
            .filter_changes(&mut working_set, &evm, id)
            .await?)
    }

    async fn get_filter_logs(&self, id: FilterId) -> RpcResult<Vec<Log>> {
        let _permit = self.log_permit().await?;
        let evm = Evm::<C>::default();
        let mut working_set = WorkingSet::new(self.ethereum.storage.clone());
        Ok(self
            .ethereum
            .citrea_filter
            .filter_logs(&mut working_set, &evm, id)
            .await?)
    }

    async fn eth_get_raw_transaction_by_hash(
        &self,
        hash: B256,
        mempool_only: Option<bool>,
    ) -> RpcResult<Option<Bytes>> {
        match mempool_only {
            Some(true) => {
                match self
                    .ethereum
                    .sequencer_client
                    .as_ref()
                    .unwrap()
                    .eth_get_raw_transaction_by_hash(hash, Some(true))
                    .await
                {
                    Ok(raw) => Ok(raw),
                    Err(e) => match e {
                        jsonrpsee::core::client::Error::Call(e_owned) => Err(e_owned),
                        _ => Err(to_jsonrpsee_error_object("SEQUENCER_CLIENT_ERROR", e)),
                    },
                }
            }
            _ => {
                let evm = Evm::<C>::default();
                let mut working_set = WorkingSet::new(self.ethereum.storage.clone());
                match evm.get_transaction_by_hash(hash, &mut working_set) {
                    Ok(Some(tx)) => Ok(Some(tx.as_recovered().encoded_2718().into())),
                    Ok(None) => {
                        match self
                            .ethereum
                            .sequencer_client
                            .as_ref()
                            .unwrap()
                            .eth_get_raw_transaction_by_hash(hash, Some(true))
                            .await
                        {
                            Ok(raw) => Ok(raw),
                            Err(e) => match e {
                                jsonrpsee::core::client::Error::Call(e_owned) => Err(e_owned),
                                _ => Err(to_jsonrpsee_error_object("SEQUENCER_CLIENT_ERROR", e)),
                            },
                        }
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn create_rpc_module<C, Da>(
    da_service: Arc<Da>,
    eth_rpc_config: EthRpcConfig,
    rpc_config: RpcConfig,
    storage: C::Storage,
    ledger_db: LedgerDB,
    sequencer_client_url: Option<String>,
    l2_block_rx: Option<broadcast::Receiver<u64>>,
    task_executor: reth_tasks::TaskExecutor,
) -> RpcModule<EthereumRpcServerImpl<C, Da>>
where
    C: sov_modules_api::Context,
    C::Storage: NativeStorage,
    Da: DaService,
{
    let head_l2_block = match ledger_db.get_head_l2_block().unwrap() {
        Some((height, _)) => height.0,
        None => 0u64,
    };

    // If the node does not have a sequencer client, then it is the sequencer.
    let is_sequencer = sequencer_client_url.is_none();
    let enable_subscriptions = l2_block_rx.is_some();
    let enable_filters = eth_rpc_config.enable_filters;

    // If the running node is a full node rpc context should also have sequencer client so that it can send txs to sequencer
    let ethereum = Arc::new(Ethereum::new(
        da_service,
        eth_rpc_config,
        storage,
        ledger_db,
        sequencer_client_url.map(|url| HttpClientBuilder::default().build(url).unwrap()),
        &l2_block_rx,
        task_executor,
    ));
    // Both call RPCs receive this server's immutable cap, passed explicitly to the EVM helpers.
    // Another server or in-process test cannot change the cap used by these requests.
    // RpcGasCap construction preserves zero and clamps to the maximum.
    if rpc_config.gas_cap > citrea_evm::RPC_DEFAULT_GAS_CAP {
        tracing::warn!(
            configured = rpc_config.gas_cap,
            max = citrea_evm::RPC_DEFAULT_GAS_CAP,
            "configured RPC gas_cap exceeds the maximum; clamping to the maximum"
        );
    }
    let gas_cap = RpcGasCap::new(rpc_config.gas_cap);

    let server = EthereumRpcServerImpl::new(
        ethereum,
        U64::from(head_l2_block),
        rpc_config.trace_chain_block_limit,
        rpc_config.enable_js_tracer,
        rpc_config.trace_memory_limit_mb,
        rpc_config.max_tracing_requests,
        rpc_config.max_log_requests,
        rpc_config.timeout,
        l2_block_rx,
        rpc_config.max_sync_send_timeout_ms,
        gas_cap,
    );

    let mut module = EthereumRpcServer::into_rpc(server);

    if is_sequencer {
        module.remove_method("eth_sendRawTransaction");
        module.remove_method("eth_sendRawTransactionSync");
        module.remove_method("eth_getTransactionByHash");
        module.remove_method("eth_getRawTransactionByHash");
        module.remove_method("eth_syncing");
        module.remove_method("citrea_syncStatus");
        module.remove_method("txpool_content");
    }

    if !enable_subscriptions {
        module.remove_method("eth_subscribe");
        module.remove_method("eth_unsubscribe");
        module.remove_method("debug_subscribe");
        module.remove_method("debug_unsubscribe");
    }

    if !enable_filters {
        module.remove_method("eth_newFilter");
        module.remove_method("eth_newBlockFilter");
        module.remove_method("eth_uninstallFilter");
        module.remove_method("eth_getFilterChanges");
        module.remove_method("eth_getFilterLogs");
    }

    module
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_timeout_leaves_time_to_serve() {
        // half the window, so an admitted request keeps a comparable share to actually run
        assert_eq!(tracing_queue_timeout(30), Duration::from_secs(15));
        // never the near-whole timeout that admitted un-servable requests (29s of 30s)
        assert!(tracing_queue_timeout(30) < Duration::from_secs(30));
        // floored so a tiny or zero configured timeout still waits briefly
        assert_eq!(tracing_queue_timeout(1), Duration::from_secs(1));
        assert_eq!(tracing_queue_timeout(0), Duration::from_secs(1));
    }

    #[tokio::test]
    async fn acquire_permit_returns_busy_error_while_all_permits_are_held() {
        let permits = Arc::new(Semaphore::new(1));
        let held = permits.clone().acquire_owned().await.unwrap();

        let err = acquire_permit(&permits, Duration::from_millis(50), LOG_REQUESTS_BUSY_MSG)
            .await
            .unwrap_err();
        assert!(err
            .data()
            .is_some_and(|data| data.get().contains(LOG_REQUESTS_BUSY_MSG)));

        drop(held);
        assert!(
            acquire_permit(&permits, Duration::from_millis(50), LOG_REQUESTS_BUSY_MSG)
                .await
                .is_ok()
        );
    }
}
