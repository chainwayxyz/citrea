use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use alloy::eips::eip2930::AccessListWithGasUsed;
use alloy::eips::eip7702::SignedAuthorization;
use alloy::network::{AnyTransactionReceipt, TransactionBuilder7702, TransactionResponse};
use alloy::providers::network::{Ethereum, EthereumWallet};
use alloy::providers::{PendingTransactionBuilder, Provider as AlloyProvider, ProviderBuilder};
use alloy::rpc::types::eth::{Block, Transaction, TransactionRequest};
use alloy::serde::WithOtherFields;
use alloy::signers::local::PrivateKeySigner;
use alloy_primitives::{Address, Bytes, TxHash, TxKind, B256, U256, U32, U64};
use alloy_rpc_types::state::StateOverride;
use alloy_rpc_types::{
    BlockId, BlockNumberOrTag, BlockOverrides, EIP1186AccountProofResponse, Filter, FilterChanges,
    Log,
};
// use reth_rpc_types::TransactionReceipt;
use alloy_rpc_types::{FilterId, SyncStatus as EthSyncStatus};
use alloy_rpc_types_trace::geth::{
    GethDebugTracingCallOptions, GethDebugTracingOptions, GethTrace, TraceResult,
};
use alloy_rpc_types_txpool::TxpoolContent;
use citrea_batch_prover::rpc::{
    BatchProverRpcClient, ProvingJobResponse, ProvingSessionInfoResponse,
};
use citrea_batch_prover::PartitionMode;
use citrea_evm::EstimatedDiffSize;
use ethereum_rpc::SyncStatus;
use jsonrpsee::core::client::{ClientT, Error, SubscriptionClientT};
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
use jsonrpsee::rpc_params;
use jsonrpsee::ws_client::{PingConfig, WsClient, WsClientBuilder};
use sov_db::schema::types::L2HeightAndIndex;
use sov_ledger_rpc::{HexHash, LedgerRpcClient};
use sov_rollup_interface::rpc::block::L2BlockResponse;
use sov_rollup_interface::rpc::{
    JobRpcResponse, LastVerifiedBatchProofResponse, SequencerCommitmentResponse,
    SequencerCommitmentRpcParam, VerifiedBatchProofResponse,
};
use uuid::Uuid;

pub const SEND_ETH_GAS: u64 = 21001;
pub const MAX_FEE_PER_GAS: u128 = 1000000001;

pub struct TestClient {
    pub(crate) chain_id: u64,
    pub(crate) from_addr: Address,
    //client: SignerMiddleware<Provider<Http>, PrivateKeySigner>,
    pub(crate) client: Box<dyn AlloyProvider<Ethereum>>,
    http_client: HttpClient,
    ws_client: WsClient,
    current_nonce: AtomicU64,
    pub(crate) rpc_addr: std::net::SocketAddr,
}

impl TestClient {
    pub(crate) async fn new(
        chain_id: u64,
        key: PrivateKeySigner,
        from_addr: Address,
        rpc_addr: std::net::SocketAddr,
    ) -> anyhow::Result<Self> {
        let http_host = format!("http://localhost:{}", rpc_addr.port());
        let ws_host = format!("ws://localhost:{}", rpc_addr.port());

        let provider = ProviderBuilder::default()
            .with_chain_id(chain_id)
            // .with_recommended_fillers()
            .wallet(EthereumWallet::from(key))
            .on_hyper_http(http_host.parse().unwrap());

        let client: Box<dyn AlloyProvider<Ethereum>> = Box::new(provider);

        let http_client = HttpClientBuilder::default()
            .request_timeout(Duration::from_secs(120))
            .build(http_host)?;

        let ws_client = WsClientBuilder::default()
            .enable_ws_ping(PingConfig::default().inactive_limit(Duration::from_secs(10)))
            .build(ws_host)
            .await?;

        let client = Self {
            chain_id,
            from_addr,
            client,
            ws_client,
            http_client,
            current_nonce: AtomicU64::new(0),
            rpc_addr,
        };
        client.sync_nonce().await;
        Ok(client)
    }

    pub(crate) fn http_client(&self) -> &HttpClient {
        &self.http_client
    }

    pub(crate) async fn healthcheck(&self) -> Result<u16, Box<dyn std::error::Error>> {
        let healthcheck_url = format!("http://localhost:{}/health", self.rpc_addr.port());
        let resp = reqwest::get(healthcheck_url).await?;
        Ok(resp.status().as_u16())
    }

    pub(crate) async fn spam_publish_batch_request(
        &self,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.http_client
            .request("citrea_testPublishBlock", rpc_params![])
            .await
            .map_err(|e| e.into())
    }

    pub(crate) async fn send_publish_batch_request(&self) {
        let _: () = self
            .http_client
            .request("citrea_testPublishBlock", rpc_params![])
            .await
            .unwrap();
        // Do not decrease the sleep time, otherwise the test will fail!
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    pub(crate) async fn sync_nonce(&self) {
        let nonce = self
            .eth_get_transaction_count(self.from_addr, None)
            .await
            .unwrap();
        self.current_nonce.store(nonce, Ordering::Relaxed);
    }

    pub(crate) async fn deploy_contract(
        &self,
        byte_code: Vec<u8>,
        nonce: Option<u64>,
    ) -> Result<PendingTransactionBuilder<Ethereum>, Box<dyn std::error::Error>> {
        let nonce = match nonce {
            Some(nonce) => nonce,
            None => self.current_nonce.fetch_add(1, Ordering::Relaxed),
        };

        let mut req = TransactionRequest::default()
            .from(self.from_addr)
            .input(byte_code.into());
        req.to = Some(TxKind::Create);
        let gas = self.client.estimate_gas(req.clone()).await.unwrap();

        let req = req
            .gas_limit(gas)
            .nonce(nonce)
            .max_priority_fee_per_gas(10)
            .max_fee_per_gas(MAX_FEE_PER_GAS);

        let receipt_req = self.client.send_transaction(req).await?;
        Ok(receipt_req)
    }

    pub(crate) async fn deploy_contract_call(
        &self,
        byte_code: Vec<u8>,
        nonce: Option<u64>,
    ) -> Result<Bytes, Box<dyn std::error::Error>> {
        let nonce = match nonce {
            Some(nonce) => nonce,
            None => self.current_nonce.load(Ordering::Relaxed),
        };

        let req = TransactionRequest::default()
            .from(self.from_addr)
            .input(byte_code.into())
            .nonce(nonce);
        let gas = self.client.estimate_gas(req.clone()).await.unwrap();

        let req = req
            .gas_limit(gas)
            .max_priority_fee_per_gas(10)
            .max_fee_per_gas(MAX_FEE_PER_GAS);

        let receipt_req = self.client.call(req).await?;

        Ok(receipt_req)
    }

    pub(crate) async fn contract_transaction(
        &self,
        contract_address: Address,
        data: Vec<u8>,
        nonce: Option<u64>,
    ) -> PendingTransactionBuilder<Ethereum> {
        let nonce = match nonce {
            Some(nonce) => nonce,
            None => self.current_nonce.fetch_add(1, Ordering::Relaxed),
        };
        let req = TransactionRequest::default()
            .from(self.from_addr)
            .to(contract_address)
            .input(data.into());

        let gas = self.client.estimate_gas(req.clone()).await.unwrap();

        let req = req
            .gas_limit(gas)
            .nonce(nonce)
            .max_priority_fee_per_gas(10)
            .max_fee_per_gas(MAX_FEE_PER_GAS);

        self.client.send_transaction(req).await.unwrap()
    }

    #[allow(dead_code)]
    pub(crate) async fn contract_transaction_with_custom_fee(
        &self,
        contract_address: Address,
        data: Vec<u8>,
        max_priority_fee_per_gas: u64,
        max_fee_per_gas: u64,
        value: Option<u64>,
        nonce: Option<u64>,
    ) -> PendingTransactionBuilder<Ethereum> {
        let nonce = match nonce {
            Some(nonce) => nonce,
            None => self.current_nonce.fetch_add(1, Ordering::Relaxed),
        };
        let req = TransactionRequest::default()
            .from(self.from_addr)
            .to(contract_address)
            .input(data.into())
            .value(value.map(U256::from).unwrap_or_default());

        let gas = self.client.estimate_gas(req.clone()).await.unwrap();

        let req = req
            .gas_limit(gas)
            .nonce(nonce)
            .max_priority_fee_per_gas(max_priority_fee_per_gas.into())
            .max_fee_per_gas(max_fee_per_gas.into());

        self.client.send_transaction(req).await.unwrap()
    }

    pub(crate) async fn contract_call<T: FromStr>(
        &self,
        contract_address: Address,
        data: Vec<u8>,
        _nonce: Option<u64>,
    ) -> Result<T, Box<dyn std::error::Error>> {
        let req = TransactionRequest::default()
            .from(self.from_addr)
            .to(contract_address)
            .input(data.into());

        let receipt_req = self.client.call(req).await?;

        T::from_str(&receipt_req.to_string()).map_err(|_| "Failed to parse bytes".into())
    }

    pub(crate) async fn send_eth(
        &self,
        to_addr: Address,
        max_priority_fee_per_gas: Option<u128>,
        max_fee_per_gas: Option<u128>,
        nonce: Option<u64>,
        value: u128,
    ) -> Result<PendingTransactionBuilder<Ethereum>, anyhow::Error> {
        let nonce = match nonce {
            Some(nonce) => nonce,
            None => self.current_nonce.fetch_add(1, Ordering::Relaxed),
        };

        let req = TransactionRequest::default()
            .from(self.from_addr)
            .to(to_addr)
            .value(U256::from(value))
            .gas_limit(SEND_ETH_GAS)
            .nonce(nonce)
            .max_priority_fee_per_gas(max_priority_fee_per_gas.unwrap_or(10))
            .max_fee_per_gas(max_fee_per_gas.unwrap_or(MAX_FEE_PER_GAS));

        self.client
            .send_transaction(req)
            .await
            .map_err(|e| e.into())
    }

    pub(crate) async fn send_eip7702_transaction(
        &self,
        to_addr: Address,
        data: Vec<u8>,
        nonce: Option<u64>,
        authorization_list: Vec<SignedAuthorization>,
    ) -> Result<PendingTransactionBuilder<Ethereum>, anyhow::Error> {
        let nonce = match nonce {
            Some(nonce) => nonce,
            None => self.current_nonce.fetch_add(1, Ordering::Relaxed),
        };

        let req = TransactionRequest::default()
            .from(self.from_addr)
            .to(to_addr)
            .input(data.into())
            .nonce(nonce)
            .with_authorization_list(authorization_list);

        let gas = self.client.estimate_gas(req.clone()).await?;

        let req = req
            .gas_limit(gas)
            .max_priority_fee_per_gas(10)
            .max_fee_per_gas(MAX_FEE_PER_GAS);

        self.client
            .send_transaction(req)
            .await
            .map_err(|e| e.into())
    }

    pub(crate) async fn send_eth_with_gas(
        &self,
        to_addr: Address,
        max_priority_fee_per_gas: Option<u128>,
        max_fee_per_gas: Option<u128>,
        gas: u64,
        value: u128,
    ) -> Result<PendingTransactionBuilder<Ethereum>, anyhow::Error> {
        let nonce = self.current_nonce.fetch_add(1, Ordering::Relaxed);

        let req = TransactionRequest::default()
            .from(self.from_addr)
            .to(to_addr)
            .value(U256::from(value))
            .gas_limit(gas)
            .nonce(nonce)
            .max_priority_fee_per_gas(max_priority_fee_per_gas.unwrap_or(10))
            .max_fee_per_gas(max_fee_per_gas.unwrap_or(MAX_FEE_PER_GAS));

        self.client
            .send_transaction(req)
            .await
            .map_err(|e| e.into())
    }

    pub(crate) async fn web3_client_version(&self) -> String {
        self.http_client
            .request("web3_clientVersion", rpc_params![])
            .await
            .unwrap()
    }

    pub(crate) async fn web3_sha3(&self, bytes: String) -> String {
        self.http_client
            .request("web3_sha3", rpc_params![bytes])
            .await
            .unwrap()
    }

    pub(crate) async fn eth_chain_id(&self) -> u64 {
        self.client.get_chain_id().await.unwrap()
    }

    pub(crate) async fn eth_get_balance(
        &self,
        address: Address,
        block_id: Option<BlockId>,
    ) -> Result<U256, Box<dyn std::error::Error>> {
        self.http_client
            .request("eth_getBalance", rpc_params![address, block_id])
            .await
            .map_err(|e| e.into())
    }

    pub(crate) async fn eth_get_storage_at(
        &self,
        address: Address,
        index: U256,
        block_id: Option<BlockId>,
    ) -> Result<U256, Box<dyn std::error::Error>> {
        self.http_client
            .request("eth_getStorageAt", rpc_params![address, index, block_id])
            .await
            .map_err(|e| e.into())
    }

    pub(crate) async fn eth_get_code(
        &self,
        address: Address,
        block_id: Option<BlockId>,
    ) -> anyhow::Result<Bytes> {
        self.http_client
            .request("eth_getCode", rpc_params![address, block_id])
            .await
            .map_err(|e| e.into())
    }

    pub(crate) async fn eth_get_transaction_count(
        &self,
        address: Address,
        block_id: Option<BlockId>,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        match self
            .http_client
            .request::<U64, _>("eth_getTransactionCount", rpc_params![address, block_id])
            .await
        {
            Ok(count) => Ok(count.saturating_to()),
            Err(e) => Err(e.into()),
        }
    }

    // TODO actually this function returns gas price from the last block (already committed) and it may
    //  be different from the current gas price (for the next block being committed).
    //  So because of that users can't fully rely on the returned value.
    //  A part of https://github.com/chainwayxyz/citrea/issues/150
    pub(crate) async fn eth_gas_price(&self) -> U256 {
        self.http_client
            .request("eth_gasPrice", rpc_params![])
            .await
            .unwrap()
    }

    pub(crate) async fn eth_fee_history(
        &self,
        block_count: String,
        newest_block: BlockNumberOrTag,
        reward_percentiles: Option<Vec<f64>>,
    ) -> FeeHistory {
        let rpc_params = rpc_params![block_count, newest_block, reward_percentiles];
        self.http_client
            .request("eth_feeHistory", rpc_params)
            .await
            .unwrap()
    }

    pub(crate) async fn eth_get_block_by_number(
        &self,
        block_number: Option<BlockNumberOrTag>,
    ) -> Block {
        self.http_client
            .request("eth_getBlockByNumber", rpc_params![block_number, false])
            .await
            .unwrap()
    }

    pub(crate) async fn eth_get_block_by_hash(&self, block_hash: B256) -> Block {
        self.http_client
            .request("eth_getBlockByHash", rpc_params![block_hash, false])
            .await
            .unwrap()
    }

    pub(crate) async fn eth_get_block_by_number_with_detail(
        &self,
        block_number: Option<BlockNumberOrTag>,
    ) -> WithOtherFields<Block> {
        self.http_client
            .request("eth_getBlockByNumber", rpc_params![block_number, true])
            .await
            .unwrap()
    }

    #[allow(dead_code)]
    pub(crate) async fn eth_get_transaction_by_hash(
        &self,
        tx_hash: TxHash,
        mempool_only: Option<bool>,
    ) -> Option<Transaction> {
        self.http_client
            .request(
                "eth_getTransactionByHash",
                rpc_params![tx_hash, mempool_only],
            )
            .await
            .unwrap()
    }

    pub(crate) async fn eth_get_block_receipts(
        &self,
        block_number_or_hash: BlockId,
    ) -> Vec<AnyTransactionReceipt> {
        self.http_client
            .request("eth_getBlockReceipts", rpc_params![block_number_or_hash])
            .await
            .unwrap()
    }

    pub(crate) async fn eth_get_transaction_by_hash_result(
        &self,
        tx_hash: TxHash,
        mempool_only: Option<bool>,
    ) -> Result<Option<Transaction>, Box<dyn std::error::Error>> {
        self.http_client
            .request(
                "eth_getTransactionByHash",
                rpc_params![tx_hash, mempool_only],
            )
            .await
            .map_err(|e| e.into())
    }

    pub(crate) async fn eth_get_transaction_receipt_result(
        &self,
        tx_hash: TxHash,
    ) -> Result<Option<AnyTransactionReceipt>, Box<dyn std::error::Error>> {
        self.http_client
            .request("eth_getTransactionReceipt", rpc_params![tx_hash])
            .await
            .map_err(|e| e.into())
    }

    pub(crate) async fn eth_get_transaction_receipt(
        &self,
        tx_hash: TxHash,
    ) -> Option<AnyTransactionReceipt> {
        self.http_client
            .request("eth_getTransactionReceipt", rpc_params![tx_hash])
            .await
            .unwrap()
    }

    pub(crate) async fn eth_get_tx_by_block_hash_and_index(
        &self,
        block_hash: B256,
        index: U256,
    ) -> Transaction {
        self.http_client
            .request(
                "eth_getTransactionByBlockHashAndIndex",
                rpc_params![block_hash, index],
            )
            .await
            .unwrap()
    }

    pub(crate) async fn eth_get_tx_by_block_number_and_index(
        &self,
        block_number: BlockNumberOrTag,
        index: U256,
    ) -> Transaction {
        self.http_client
            .request(
                "eth_getTransactionByBlockNumberAndIndex",
                rpc_params![block_number, index],
            )
            .await
            .unwrap()
    }

    #[allow(dead_code)]
    pub(crate) async fn eth_get_raw_transaction_by_hash(
        &self,
        tx_hash: TxHash,
        mempool_only: Option<bool>,
    ) -> Option<Bytes> {
        self.http_client
            .request(
                "eth_getRawTransactionByHash",
                rpc_params![tx_hash, mempool_only],
            )
            .await
            .unwrap()
    }

    #[allow(dead_code)]
    pub(crate) async fn eth_get_raw_tx_by_block_hash_and_index(
        &self,
        block_hash: B256,
        index: U64,
    ) -> Option<Bytes> {
        self.http_client
            .request(
                "eth_getRawTransactionByBlockHashAndIndex",
                rpc_params![block_hash, index],
            )
            .await
            .unwrap()
    }

    #[allow(dead_code)]
    pub(crate) async fn eth_get_raw_tx_by_block_number_and_index(
        &self,
        block_number: BlockNumberOrTag,
        index: U64,
    ) -> Option<Bytes> {
        self.http_client
            .request(
                "eth_getRawTransactionByBlockNumberAndIndex",
                rpc_params![block_number, index],
            )
            .await
            .unwrap()
    }

    /// params is a tuple of (fromBlock, toBlock, address, topics, blockHash)
    /// any of these params are optional
    pub(crate) async fn eth_get_logs<P>(&self, params: P) -> Vec<Log>
    where
        P: serde::Serialize,
    {
        let rpc_params = rpc_params!(params);
        let eth_logs: Vec<Log> = self
            .http_client
            .request("eth_getLogs", rpc_params)
            .await
            .unwrap();
        eth_logs
    }

    pub(crate) async fn eth_get_proof(
        &self,
        address: Address,
        keys: Vec<U256>,
        block_number: Option<BlockId>,
    ) -> Result<EIP1186AccountProofResponse, Error> {
        self.http_client
            .request("eth_getProof", rpc_params![address, keys, block_number])
            .await
    }

    pub(crate) async fn eth_create_access_list(
        &self,
        tx: TransactionRequest,
    ) -> Result<AccessListWithGasUsed, Box<dyn std::error::Error>> {
        self.http_client
            .request("eth_createAccessList", rpc_params![tx])
            .await
            .map_err(|e| e.into())
    }

    pub(crate) async fn eth_estimate_diff_size(
        &self,
        tx: TransactionRequest,
    ) -> Result<EstimatedDiffSize, Box<dyn std::error::Error>> {
        self.http_client
            .request("eth_estimateDiffSize", rpc_params![tx])
            .await
            .map_err(|e| e.into())
    }

    pub(crate) async fn eth_estimate_gas(
        &self,
        tx: TransactionRequest,
    ) -> Result<U256, Box<dyn std::error::Error>> {
        self.http_client
            .request("eth_estimateGas", rpc_params![tx])
            .await
            .map_err(|e| e.into())
    }

    pub(crate) async fn ledger_get_l2_block_by_number(&self, num: u64) -> Option<L2BlockResponse> {
        self.http_client
            .get_l2_block_by_number(U64::from(num))
            .await
            .unwrap()
    }

    pub(crate) async fn ledger_get_last_scanned_l1_height(&self) -> u64 {
        self.http_client
            .get_last_scanned_l1_height()
            .await
            .unwrap()
            .to()
    }

    pub(crate) async fn ledger_get_sequencer_commitments_on_slot_by_number(
        &self,
        height: u64,
    ) -> anyhow::Result<Option<Vec<SequencerCommitmentResponse>>> {
        self.http_client
            .get_sequencer_commitments_on_slot_by_number(U64::from(height))
            .await
            .map_err(|e| e.into())
    }

    pub(crate) async fn ledger_get_verified_batch_proofs_by_slot_height(
        &self,
        height: u64,
    ) -> Option<Vec<VerifiedBatchProofResponse>> {
        self.http_client
            .get_verified_batch_proofs_by_slot_height(U64::from(height))
            .await
            .unwrap()
    }

    pub(crate) async fn ledger_get_last_verified_batch_proof(
        &self,
    ) -> Option<LastVerifiedBatchProofResponse> {
        self.http_client
            .get_last_verified_batch_proof()
            .await
            .unwrap()
    }

    pub(crate) async fn ledger_get_sequencer_commitments_on_slot_by_hash(
        &self,
        hash: [u8; 32],
    ) -> Result<Option<Vec<SequencerCommitmentResponse>>, Box<dyn std::error::Error>> {
        self.http_client
            .get_sequencer_commitments_on_slot_by_hash(HexHash(hash))
            .await
            .map_err(|e| e.into())
    }

    pub(crate) async fn ledger_get_head_l2_block(
        &self,
    ) -> Result<Option<L2BlockResponse>, Box<dyn std::error::Error>> {
        self.http_client
            .get_head_l2_block()
            .await
            .map_err(|e| e.into())
    }

    pub(crate) async fn ledger_get_head_l2_block_height(
        &self,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        self.http_client
            .get_head_l2_block_height()
            .await
            .map(|v| v.to())
            .map_err(|e| e.into())
    }

    pub(crate) async fn get_max_l2_blocks_per_l1(&self) -> u64 {
        self.http_client
            .request("L2BlockRuleEnforcer_getMaxL2BlocksPerL1", rpc_params![])
            .await
            .unwrap()
    }

    pub(crate) async fn debug_trace_transaction(
        &self,
        tx_hash: TxHash,
        opts: Option<GethDebugTracingOptions>,
    ) -> GethTrace {
        self.http_client
            .request("debug_traceTransaction", rpc_params![tx_hash, opts])
            .await
            .unwrap()
    }

    pub(crate) async fn debug_trace_call(
        &self,
        request: TransactionRequest,
        block_id: Option<BlockId>,
        opts: Option<GethDebugTracingCallOptions>,
    ) -> GethTrace {
        self.http_client
            .request("debug_traceCall", rpc_params![request, block_id, opts])
            .await
            .unwrap()
    }

    /// Like [`Self::debug_trace_call`], but surfaces the RPC error instead of panicking on it.
    pub(crate) async fn debug_trace_call_result(
        &self,
        request: TransactionRequest,
        block_id: Option<BlockId>,
        opts: Option<GethDebugTracingCallOptions>,
    ) -> Result<GethTrace, Error> {
        self.http_client
            .request("debug_traceCall", rpc_params![request, block_id, opts])
            .await
    }

    /// `eth_call` surfacing the RPC error, with optional state and block overrides.
    pub(crate) async fn eth_call_result(
        &self,
        request: TransactionRequest,
        block_id: Option<BlockId>,
        state_override: Option<StateOverride>,
        block_override: Option<BlockOverrides>,
    ) -> Result<Bytes, Error> {
        self.http_client
            .request(
                "eth_call",
                rpc_params![request, block_id, state_override, block_override],
            )
            .await
    }

    pub(crate) async fn debug_trace_block_by_number(
        &self,
        block_number: BlockNumberOrTag,
        opts: Option<GethDebugTracingOptions>,
    ) -> Vec<TraceResult> {
        self.http_client
            .request("debug_traceBlockByNumber", rpc_params![block_number, opts])
            .await
            .unwrap()
    }

    pub(crate) async fn debug_trace_block_by_hash(
        &self,
        block_hash: B256,
        opts: Option<GethDebugTracingOptions>,
    ) -> Vec<TraceResult> {
        self.http_client
            .request("debug_traceBlockByHash", rpc_params![block_hash, opts])
            .await
            .unwrap()
    }

    pub(crate) async fn debug_trace_chain(
        &self,
        start_block: BlockNumberOrTag,
        end_block: BlockNumberOrTag,
        opts: Option<GethDebugTracingOptions>,
    ) -> Result<Vec<TraceResult>, Error> {
        let mut subscription = self
            .ws_client
            .subscribe(
                "debug_subscribe",
                rpc_params!["traceChain", start_block, end_block, opts],
                "debug_unsubscribe",
            )
            .await?;

        let BlockNumberOrTag::Number(start_block) = start_block else {
            panic!("Only numbers for start block");
        };
        let end_block = match end_block {
            BlockNumberOrTag::Number(b) => b,
            BlockNumberOrTag::Latest => self.eth_block_number().await,
            _ => panic!("Only number and latest"),
        };
        let mut traces: Vec<Vec<TraceResult>> = vec![];
        for _ in start_block..end_block {
            let block_traces = subscription.next().await.unwrap().unwrap();
            traces.push(block_traces);
        }

        Ok(traces.into_iter().flatten().collect())
    }

    pub(crate) async fn subscribe_new_heads(&self) -> mpsc::Receiver<WithOtherFields<Block>> {
        let (tx, rx) = mpsc::channel();
        let mut subscription = self
            .ws_client
            .subscribe("eth_subscribe", rpc_params!["newHeads"], "eth_unsubscribe")
            .await
            .unwrap();

        tokio::spawn(async move {
            loop {
                let Some(Ok(block)) = subscription.next().await else {
                    return;
                };
                tx.send(block).unwrap();
            }
        });

        rx
    }

    pub(crate) async fn subscribe_logs(&self, filter: Filter) -> mpsc::Receiver<Log> {
        let (tx, rx) = mpsc::channel();
        let mut subscription = self
            .ws_client
            .subscribe(
                "eth_subscribe",
                rpc_params!["logs", filter],
                "eth_unsubscribe",
            )
            .await
            .unwrap();

        tokio::spawn(async move {
            loop {
                let Some(Ok(log)) = subscription.next().await else {
                    return;
                };
                tx.send(log).unwrap();
            }
        });

        rx
    }

    pub(crate) async fn eth_block_number(&self) -> u64 {
        let block_number: U256 = self
            .http_client
            .request("eth_blockNumber", rpc_params![])
            .await
            .unwrap();

        block_number.saturating_to()
    }

    pub(crate) async fn eth_syncing(&self) -> EthSyncStatus {
        self.http_client
            .request("eth_syncing", rpc_params![])
            .await
            .unwrap()
    }

    pub(crate) async fn citrea_sync_status(&self) -> SyncStatus {
        self.http_client
            .request("citrea_syncStatus", rpc_params![])
            .await
            .unwrap()
    }

    pub(crate) async fn get_last_committed_l2_height(&self) -> Option<L2HeightAndIndex> {
        self.http_client
            .request("citrea_getLastCommittedL2Height", rpc_params![])
            .await
            .unwrap()
    }

    pub(crate) async fn get_last_proven_l2_height(&self) -> Option<L2HeightAndIndex> {
        self.http_client
            .request("citrea_getLastProvenL2Height", rpc_params![])
            .await
            .unwrap()
    }

    pub(crate) async fn batch_prover_set_commitments(
        &self,
        commitments: Vec<SequencerCommitmentRpcParam>,
    ) {
        self.http_client.set_commitments(commitments).await.unwrap()
    }

    pub(crate) async fn batch_prover_prove(&self, mode: Option<PartitionMode>) -> Vec<Uuid> {
        self.http_client
            .prove(mode.unwrap_or(PartitionMode::Normal))
            .await
            .unwrap()
    }

    pub(crate) async fn batch_prover_pause_proving(&self) {
        self.http_client.pause_proving().await.unwrap()
    }

    pub(crate) async fn get_proving_job(
        &self,
        id: Uuid,
        with_proof: Option<bool>,
    ) -> Option<JobRpcResponse> {
        self.http_client
            .get_proving_job(id, with_proof)
            .await
            .unwrap()
    }

    pub(crate) async fn get_proving_jobs(
        &self,
        limit: usize,
        skip: Option<usize>,
    ) -> Vec<ProvingJobResponse> {
        self.http_client
            .get_proving_jobs(U64::from(limit as u64), skip.map(|v| U64::from(v as u64)))
            .await
            .unwrap()
    }

    pub(crate) async fn get_proving_sessions(
        &self,
        limit: usize,
        skip: Option<usize>,
    ) -> Vec<ProvingSessionInfoResponse> {
        self.http_client
            .get_proving_session_infos(U64::from(limit as u64), skip.map(|v| U64::from(v as u64)))
            .await
            .unwrap()
    }

    pub(crate) async fn batch_prover_get_commitments_by_l1(
        &self,
        l1_height: u64,
    ) -> Option<Vec<SequencerCommitmentResponse>> {
        let indices = self
            .http_client
            .get_commitment_indices_by_l1(l1_height)
            .await
            .unwrap()?;
        let mut commitments = Vec::with_capacity(indices.len());
        for index in indices {
            let commitment = self
                .http_client
                .get_sequencer_commitment_by_index(U32::from(index))
                .await
                .unwrap()
                .unwrap();
            commitments.push(commitment);
        }

        Some(commitments)
    }

    /// Halt sequencer commitments
    pub(crate) async fn sequencer_halt_commitments(
        &self,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let _: () = self
            .http_client
            .request("citrea_haltCommitments", rpc_params![])
            .await?;
        Ok(())
    }

    /// Resume sequencer commitments
    pub(crate) async fn sequencer_resume_commitments(
        &self,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let _: () = self
            .http_client
            .request("citrea_resumeCommitments", rpc_params![])
            .await?;
        Ok(())
    }

    /// Get the number of transactions in the mempool
    pub(crate) async fn get_mempool_transaction_count(
        &self,
    ) -> Result<usize, Box<dyn std::error::Error>> {
        let pool_content: TxpoolContent<Transaction> = self
            .http_client
            .request("txpool_content", rpc_params![])
            .await?;

        let pending_count = pool_content
            .pending
            .values()
            .map(|account_txs| account_txs.len())
            .sum::<usize>();
        let queued_count = pool_content
            .queued
            .values()
            .map(|account_txs| account_txs.len())
            .sum::<usize>();

        Ok(pending_count + queued_count)
    }

    /// Check if a specific transaction is in the mempool
    pub(crate) async fn is_transaction_in_mempool(
        &self,
        tx_hash: TxHash,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let pool_content: TxpoolContent<Transaction> = self
            .http_client
            .request("txpool_content", rpc_params![])
            .await?;

        // Check pending transactions
        for account_txs in pool_content.pending.values() {
            for tx in account_txs.values() {
                if tx.tx_hash() == tx_hash {
                    return Ok(true);
                }
            }
        }

        // Check queued transactions
        for account_txs in pool_content.queued.values() {
            for tx in account_txs.values() {
                if tx.tx_hash() == tx_hash {
                    return Ok(true);
                }
            }
        }

        Ok(false)
    }

    pub(crate) async fn install_filter(
        &self,
        filter: Filter,
    ) -> Result<FilterId, jsonrpsee::core::client::Error> {
        self.http_client
            .request("eth_newFilter", rpc_params![filter])
            .await
    }

    pub(crate) async fn uninstall_filter(
        &self,
        id: FilterId,
    ) -> Result<bool, jsonrpsee::core::client::Error> {
        self.http_client
            .request("eth_uninstallFilter", rpc_params![id])
            .await
    }

    pub(crate) async fn new_block_filter(
        &self,
    ) -> Result<FilterId, jsonrpsee::core::client::Error> {
        self.http_client
            .request("eth_newBlockFilter", rpc_params![])
            .await
    }

    pub(crate) async fn get_filter_changes(
        &self,
        id: FilterId,
    ) -> Result<FilterChanges<Transaction>, jsonrpsee::core::client::Error> {
        self.http_client
            .request("eth_getFilterChanges", rpc_params![id])
            .await
    }

    pub(crate) async fn get_filter_logs(
        &self,
        id: FilterId,
    ) -> Result<Vec<Log>, jsonrpsee::core::client::Error> {
        self.http_client
            .request("eth_getFilterLogs", rpc_params![id])
            .await
    }
}

#[derive(serde::Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
// ethers version of FeeHistory doesn't accept None reward
pub struct FeeHistory {
    pub base_fee_per_gas: Vec<U256>,
    pub gas_used_ratio: Vec<f64>,
    pub oldest_block: U256,
    pub reward: Option<Vec<Vec<U256>>>,
}
