use std::ops::{Range, RangeInclusive};

use alloy_consensus::constants::{EMPTY_RECEIPTS, EMPTY_TRANSACTIONS};
use alloy_consensus::{
    Block as AlloyConsensusBlock, BlockBody, Header as AlloyConsensusHeader,
    Transaction as AlloyTransaction, TxReceipt, EMPTY_OMMER_ROOT_HASH,
};
use alloy_eips::eip2718::Encodable2718;
use alloy_eips::eip2930::AccessListWithGasUsed;
use alloy_eips::eip7685::EMPTY_REQUESTS_HASH;
use alloy_eips::{BlockId, BlockNumHash, BlockNumberOrTag};
use alloy_network::AnyTransactionReceipt;
use alloy_primitives::TxKind::{Call, Create};
use alloy_primitives::{Address, Bloom, Bytes, Uint, B256, U256, U64};
use alloy_rpc_types::state::StateOverride;
use alloy_rpc_types::{
    AnyReceiptEnvelope, BlockOverrides, BloomFilter, Filter, FilterBlockOption, FilteredParams,
    Header as AlloyHeader, Log, ReceiptWithBloom, Transaction, TransactionInfo, TransactionReceipt,
};
use alloy_rpc_types_eth::transaction::TransactionRequest;
use alloy_rpc_types_eth::Block as AlloyRpcBlock;
use alloy_rpc_types_trace::geth::{
    GethDebugTracingCallOptions, GethDebugTracingOptions, GethTrace, TraceResult,
};
use alloy_serde::{OtherFields, WithOtherFields};
use citrea_primitives::basefee::calculate_next_block_base_fee;
use citrea_primitives::forks::fork_from_block_number;
use jsonrpsee::core::RpcResult;
use reth_primitives::{Recovered, SealedHeader, TransactionSigned};
use reth_provider::ProviderError;
use reth_rpc::eth::filter::EthFilterError;
use reth_rpc::eth::EthTxBuilder;
use reth_rpc_eth_api::TransactionCompat;
use reth_rpc_eth_types::error::{
    ensure_success, EthApiError, EthResult, RevertError, RpcInvalidTransactionError,
};
use reth_rpc_eth_types::logs_utils::log_matches_filter;
use revm::context::result::{EVMError, ExecutionResult, HaltReason, InvalidTransaction};
use revm::context::{BlockEnv, Cfg, CfgEnv, TransactTo};
use revm::context_interface::block::BlobExcessGasAndPrice;
use revm::primitives::hardfork::SpecId;
use revm::{Database, DatabaseCommit};
use revm_inspectors::access_list::AccessListInspector;
use revm_inspectors::tracing::{TracingInspector, TracingInspectorConfig};
use serde::{Deserialize, Serialize};
use sov_db::ledger_db::NodeLedgerOps;
use sov_db::schema::types::L2HeightStatus;
use sov_modules_api::fork::Fork;
use sov_modules_api::macros::rpc_gen;
use sov_modules_api::prelude::*;
use sov_modules_api::{SpecId as CitreaSpecId, WorkingSet};

use crate::call::get_cfg_env;
use crate::conversions::{create_tx_env, sealed_block_to_block_env};
use crate::evm::call::{create_txn_env, prepare_call_env};
use crate::evm::db::EvmDb;
use crate::evm::primitive_types::{
    CitreaReceiptWithBloom, SealedBlock, TransactionSignedAndRecovered,
};
use crate::handler::{diff_size_send_eth_eoa, TxInfo};
use crate::rpc_helpers::*;
use crate::{citrea_spec_id_to_evm_spec_id, Evm, EvmChainConfig, RpcGasCap};
/// Gas per transaction not creating a contract.
pub const MIN_TRANSACTION_GAS: u64 = 21_000u64;

/// https://github.com/paradigmxyz/reth/pull/7133/files
/// Allowed error ratio for gas estimation
/// Taken from Geth's implementation in order to pass the hive tests
/// <https://github.com/ethereum/go-ethereum/blob/a5a4fa7032bb248f5a7c40f4e8df2b131c4186a4/internal/ethapi/api.go#L56>
const ESTIMATE_GAS_ERROR_RATIO: f64 = 0.015;

/// The result of gas/diffsize estimation.
/// This struct holds estimated gas and l1_fee_overhead.
/// This is very useful for users to test their balance after calling to `eth_estimateGas`
/// whether they can afford to execute a transaction.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct EstimatedTxExpenses {
    /// Evm gas used.
    pub gas_used: U64,
    /// Gas limit of the block used for simulation.
    block_gas_limit: U64,
    /// Base fee of the L2 block when tx was executed.
    base_fee: U256,
    /// L1 fee.
    l1_fee: U256,
    /// L1 diff size.
    l1_diff_size: u64,
}

impl EstimatedTxExpenses {
    /// Return total estimated gas used including evm gas and L1 fee.
    pub(crate) fn gas_with_l1_overhead(&self) -> U256 {
        // Actually not an L1 fee but l1_fee / base_fee.
        let l1_fee_overhead = U256::from(1).max(self.l1_fee.div_ceil(self.base_fee));
        l1_fee_overhead + U256::from(self.gas_used)
    }

    /// The L1 data-availability fee the transaction is expected to owe post-execution.
    pub fn l1_fee(&self) -> U256 {
        self.l1_fee
    }
}

/// Result of estimation of diff size.
#[derive(Clone, Default, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EstimatedDiffSize {
    /// Gas used.
    pub gas: U64,
    /// Diff size.
    pub l1_diff_size: U64,
}

#[rpc_gen(client, server)]
impl<C: sov_modules_api::Context> Evm<C> {
    /// Handler for `net_version`
    #[rpc_method(name = "net_version")]
    pub fn net_version(&self, working_set: &mut WorkingSet<C::Storage>) -> RpcResult<String> {
        // Network ID is the same as chain ID for most networks
        let chain_id = self
            .cfg
            .get(working_set)
            .expect("EVM config must be set at genesis")
            .chain_id;

        Ok(chain_id.to_string())
    }

    /// Handler for: `eth_chainId`
    #[rpc_method(name = "eth_chainId")]
    pub fn chain_id(&self, working_set: &mut WorkingSet<C::Storage>) -> RpcResult<Option<U64>> {
        let chain_id = U64::from(
            self.cfg
                .get(working_set)
                .expect("EVM config must be set at genesis")
                .chain_id,
        );

        Ok(Some(chain_id))
    }

    /// Handler for `eth_getBlockByHash`
    #[rpc_method(name = "eth_getBlockByHash")]
    pub fn get_block_by_hash(
        &self,
        block_hash: B256,
        details: Option<bool>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> RpcResult<Option<WithOtherFields<AlloyRpcBlock>>> {
        // if block hash is not known, return None
        let block_number = match self
            .block_hashes
            .get(&block_hash, &mut working_set.accessory_state())
        {
            Some(block_number) => block_number,
            None => return Ok(None),
        };

        self.get_block_by_number(
            Some(BlockNumberOrTag::Number(block_number)),
            details,
            working_set,
            ledger_db,
        )
    }

    /// Handler for: `eth_getBlockByNumber`
    #[rpc_method(name = "eth_getBlockByNumber")]
    pub fn get_block_by_number(
        &self,
        block_number: Option<BlockNumberOrTag>,
        details: Option<bool>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> RpcResult<Option<WithOtherFields<AlloyRpcBlock>>> {
        // Handle pending block
        if block_number == Some(BlockNumberOrTag::Pending) {
            let latest_block = self
                .blocks
                .last(&mut working_set.accessory_state())
                .expect("Head block must be set");

            let pending_env = get_pending_block_env(self, working_set);

            let citrea_spec_id = fork_from_block_number(pending_env.number).spec_id;
            let evm_spec_id = citrea_spec_id_to_evm_spec_id(citrea_spec_id);

            let pending_consensus_header = AlloyConsensusHeader {
                number: pending_env.number,
                timestamp: pending_env.timestamp,
                base_fee_per_gas: Some(pending_env.basefee),
                gas_limit: latest_block.header.gas_limit,
                parent_hash: latest_block.header.hash(),
                state_root: B256::ZERO,
                transactions_root: EMPTY_TRANSACTIONS,
                receipts_root: EMPTY_RECEIPTS,
                difficulty: U256::ZERO,
                gas_used: 0,
                extra_data: Bytes::default(),
                mix_hash: B256::ZERO,
                nonce: 0u64.into(),
                logs_bloom: Bloom::default(),
                ommers_hash: EMPTY_OMMER_ROOT_HASH,
                beneficiary: pending_env.beneficiary,
                withdrawals_root: None,
                parent_beacon_block_root: None,
                blob_gas_used: None,
                excess_blob_gas: None,
                requests_hash: if let SpecId::PRAGUE = evm_spec_id {
                    Some(EMPTY_REQUESTS_HASH)
                } else {
                    None
                },
            };

            let pending_header = AlloyHeader::new(pending_consensus_header);

            let transactions = match details {
                Some(true) => alloy_rpc_types::BlockTransactions::Full(vec![]),
                _ => alloy_rpc_types::BlockTransactions::Hashes(vec![]),
            };

            let block = AlloyRpcBlock {
                header: pending_header,
                uncles: Default::default(),
                transactions,
                withdrawals: Default::default(),
            };

            let rpc_block = WithOtherFields {
                inner: block,
                other: OtherFields::from_iter([(
                    "l1FeeRate".to_string(),
                    format!("{:#x}", latest_block.l1_fee_rate).into(),
                )]),
            };

            return Ok(Some(rpc_block));
        }

        let sealed_block =
            match self.get_sealed_block_by_number(block_number, working_set, ledger_db)? {
                Some(sealed_block) => sealed_block,
                None => return Ok(None), // if block doesn't exist return null
            };
        // Collect transactions with ids from db
        let Some(transactions) = sealed_block
            .transactions
            .clone()
            .map(|id| {
                self.transactions
                    .get(id as usize, &mut working_set.accessory_state())
            })
            .collect::<Option<Vec<_>>>()
        else {
            return Err(EthApiError::from(
                self.missing_block_body(sealed_block.header.number, working_set),
            )
            .into());
        };

        let block_body: BlockBody<TransactionSignedAndRecovered, AlloyConsensusHeader> =
            BlockBody {
                transactions,
                ..Default::default()
            };

        let block_size =
            AlloyConsensusBlock::rlp_length_for(sealed_block.header.header(), &block_body);

        // Build rpc transactions response
        let transactions = match details {
            Some(true) => alloy_rpc_types::BlockTransactions::Full(
                block_body
                    .transactions
                    .iter()
                    .enumerate()
                    .map(|(idx, tx)| {
                        let tx_info = TransactionInfo {
                            hash: Some(*tx.signed_transaction.hash()),
                            block_hash: Some(sealed_block.header.hash()),
                            block_number: Some(tx.block_number),
                            base_fee: sealed_block.header.base_fee_per_gas,
                            index: Some(idx as u64),
                        };
                        EthTxBuilder::default()
                            .fill(tx.clone().into(), tx_info)
                            .expect("EthTxBuilder fill can't fail")
                    })
                    .collect::<Vec<_>>(),
            ),
            _ => alloy_rpc_types::BlockTransactions::Hashes({
                block_body
                    .transactions
                    .iter()
                    .map(|tx| *tx.signed_transaction.hash())
                    .collect::<Vec<_>>()
            }),
        };

        let block = AlloyRpcBlock {
            header: AlloyHeader::new(sealed_block.header.unseal())
                .with_size(Some(U256::from(block_size))),
            uncles: Default::default(),
            transactions,
            withdrawals: Default::default(),
        };

        let rpc_block = WithOtherFields {
            inner: block,
            other: OtherFields::from_iter([(
                "l1FeeRate".to_string(),
                format!("{:#x}", sealed_block.l1_fee_rate).into(),
            )]),
        };

        Ok(Some(rpc_block))
    }

    /// Handler for: `eth_getBlockReceipts`
    #[rpc_method(name = "eth_getBlockReceipts")]
    pub fn get_block_receipts(
        &self,
        block_number_or_hash: BlockId,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> RpcResult<Option<Vec<AnyTransactionReceipt>>> {
        let block = match block_number_or_hash {
            BlockId::Hash(block_hash) => {
                let block_number = match self
                    .block_hashes
                    .get(&block_hash.block_hash, &mut working_set.accessory_state())
                {
                    Some(block_number) => block_number,
                    None => return Ok(None), // if hash is unknown, return None
                };

                match self.get_sealed_block_by_height(block_number, working_set)? {
                    Some(block) => block,
                    None => return Ok(None),
                }
            }
            BlockId::Number(block_number) => {
                match self.get_sealed_block_by_number(Some(block_number), working_set, ledger_db)? {
                    Some(block) => block,
                    None => return Ok(None), // if block doesn't exist return null
                }
            }
        };

        let mut accessory_state = working_set.accessory_state();
        let receipts = block
            .transactions
            .clone()
            .map(|id| {
                let tx = self.transactions.get(id as usize, &mut accessory_state)?;
                let receipt = self.receipts.get(id as usize, &mut accessory_state)?;
                Some(build_rpc_receipt(&block, tx, id, receipt))
            })
            .collect::<Option<Vec<_>>>();

        match receipts {
            Some(receipts) => Ok(Some(receipts)),
            None => Err(EthApiError::from(
                self.missing_block_body(block.header.number, working_set),
            )
            .into()),
        }
    }

    /// Handler for: `eth_getBalance`
    #[rpc_method(name = "eth_getBalance")]
    pub fn get_balance(
        &self,
        address: Address,
        block_id: Option<BlockId>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> RpcResult<U256> {
        Ok(
            self.with_state_at_evm_block(block_id, working_set, ledger_db, |state| {
                self.account_info(&address, state)
                    .unwrap_or_default()
                    .balance
            })?,
        )
    }

    /// Handler for: `eth_getStorageAt`
    #[rpc_method(name = "eth_getStorageAt")]
    pub fn get_storage_at(
        &self,
        address: Address,
        index: U256,
        block_id: Option<BlockId>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> RpcResult<B256> {
        Ok(
            self.with_state_at_evm_block(block_id, working_set, ledger_db, |state| {
                self.storage_get(&address, &index, state)
                    .unwrap_or_default()
                    .into()
            })?,
        )
    }

    /// Handler for: `eth_getTransactionCount`
    #[rpc_method(name = "eth_getTransactionCount")]
    pub fn get_transaction_count(
        &self,
        address: Address,
        block_id: Option<BlockId>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> RpcResult<U64> {
        Ok(
            self.with_state_at_evm_block(block_id, working_set, ledger_db, |state| {
                let nonce = self
                    .account_info(&address, state)
                    .map(|account| account.nonce);
                U64::from(nonce.unwrap_or_default())
            })?,
        )
    }

    /// Handler for: `eth_getCode`
    #[rpc_method(name = "eth_getCode")]
    pub fn get_code(
        &self,
        address: Address,
        block_id: Option<BlockId>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> RpcResult<Bytes> {
        Ok(
            self.with_state_at_evm_block(block_id, working_set, ledger_db, |state| {
                let account = self.account_info(&address, state).unwrap_or_default();
                let code = if let Some(code_hash) = account.code_hash {
                    self.offchain_code
                        .get(&code_hash, &mut state.offchain_state())
                        .expect("for a given code hash code should exist")
                } else {
                    Default::default()
                };
                code.original_bytes()
            })?,
        )
    }

    /// Handler for: `eth_getTransactionByBlockHashAndIndex`
    #[rpc_method(name = "eth_getTransactionByBlockHashAndIndex")]
    pub fn get_transaction_by_block_hash_and_index(
        &self,
        block_hash: B256,
        index: U64,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> RpcResult<Option<Transaction>> {
        let Some(block_number) = self.get_block_number_by_block_hash(block_hash, working_set)
        else {
            return Ok(None);
        };
        let Some(block) = self.get_sealed_block_by_height(block_number, working_set)? else {
            return Ok(None);
        };

        match check_tx_range(&block.transactions, index) {
            Some(_) => (),
            None => return Ok(None),
        }

        let tx_number = block.transactions.start + index.to::<u64>();

        let Some(tx) = self
            .transactions
            .get(tx_number as usize, &mut working_set.accessory_state())
        else {
            return Err(EthApiError::from(
                self.missing_block_body(block.header.number, working_set),
            )
            .into());
        };

        let tx_info = TransactionInfo {
            hash: Some(*tx.signed_transaction.hash()),
            block_hash: Some(block.header.hash()),
            block_number: Some(tx.block_number),
            base_fee: block.header.base_fee_per_gas,
            index: Some(tx_number - block.transactions.start),
        };

        let transaction = EthTxBuilder::default()
            .fill(tx.clone().into(), tx_info)
            .expect("EthTxBuilder fill can't fail");

        Ok(Some(transaction))
    }

    /// Handler for: `eth_getRawTransactionByBlockHashAndIndex`
    #[rpc_method(name = "eth_getRawTransactionByBlockHashAndIndex")]
    pub fn get_raw_transaction_by_block_hash_and_index(
        &self,
        block_hash: B256,
        index: U64,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> RpcResult<Option<Bytes>> {
        let Some(block_number) = self.get_block_number_by_block_hash(block_hash, working_set)
        else {
            return Ok(None);
        };
        let Some(block) = self.get_sealed_block_by_height(block_number, working_set)? else {
            return Ok(None);
        };

        match check_tx_range(&block.transactions, index) {
            Some(_) => (),
            None => return Ok(None),
        }

        let tx_number = block.transactions.start + index.to::<u64>();

        let Some(tx) = self
            .transactions
            .get(tx_number as usize, &mut working_set.accessory_state())
        else {
            return Err(EthApiError::from(
                self.missing_block_body(block.header.number, working_set),
            )
            .into());
        };

        Ok(Some(tx.signed_transaction.encoded_2718().into()))
    }

    /// Handler for: `eth_getTransactionByBlockNumberAndIndex`
    #[rpc_method(name = "eth_getTransactionByBlockNumberAndIndex")]
    pub fn get_transaction_by_block_number_and_index(
        &self,
        block_number: BlockNumberOrTag,
        index: U64,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> RpcResult<Option<Transaction>> {
        let block =
            match self.get_sealed_block_by_number(Some(block_number), working_set, ledger_db) {
                Ok(Some(block)) => block,
                Ok(None) => return Ok(None),
                Err(err) => return Err(err.into()),
            };

        match check_tx_range(&block.transactions, index) {
            Some(_) => (),
            None => return Ok(None),
        }

        let tx_number = block.transactions.start + index.to::<u64>();

        let Some(tx) = self
            .transactions
            .get(tx_number as usize, &mut working_set.accessory_state())
        else {
            return Err(EthApiError::from(
                self.missing_block_body(block.header.number, working_set),
            )
            .into());
        };

        let tx_info = TransactionInfo {
            hash: Some(*tx.signed_transaction.hash()),
            block_hash: Some(block.header.hash()),
            block_number: Some(tx.block_number),
            base_fee: block.header.base_fee_per_gas,
            index: Some(tx_number - block.transactions.start),
        };

        let transaction = EthTxBuilder::default()
            .fill(tx.into(), tx_info)
            .expect("EthTxBuilder fill can't fail");

        Ok(Some(transaction))
    }

    /// Handler for: `eth_getRawTransactionByBlockNumberAndIndex`
    #[rpc_method(name = "eth_getRawTransactionByBlockNumberAndIndex")]
    pub fn get_raw_transaction_by_block_number_and_index(
        &self,
        block_number: BlockNumberOrTag,
        index: U64,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> RpcResult<Option<Bytes>> {
        let block =
            match self.get_sealed_block_by_number(Some(block_number), working_set, ledger_db) {
                Ok(Some(block)) => block,
                Ok(None) => return Ok(None),
                Err(err) => return Err(err.into()),
            };

        match check_tx_range(&block.transactions, index) {
            Some(_) => (),
            None => return Ok(None),
        }

        let tx_number = block.transactions.start + index.to::<u64>();

        let Some(tx) = self
            .transactions
            .get(tx_number as usize, &mut working_set.accessory_state())
        else {
            return Err(EthApiError::from(
                self.missing_block_body(block.header.number, working_set),
            )
            .into());
        };

        Ok(Some(tx.signed_transaction.encoded_2718().into()))
    }

    /// Handler for: `eth_getTransactionReceipt`
    #[rpc_method(name = "eth_getTransactionReceipt")]
    pub fn get_transaction_receipt(
        &self,
        hash: B256,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> RpcResult<Option<AnyTransactionReceipt>> {
        let Some((number, tx, block)) = self.transaction_with_block_by_hash(hash, working_set)?
        else {
            return Ok(None);
        };
        let Some(receipt) = self
            .receipts
            .get(number as usize, &mut working_set.accessory_state())
        else {
            return Err(EthApiError::from(
                self.missing_block_body(block.header.number, working_set),
            )
            .into());
        };
        Ok(Some(build_rpc_receipt(&block, tx, number, receipt)))
    }

    /// Handler for: `eth_call`, bounded by the server's RPC gas cap.
    //https://github.com/paradigmxyz/reth/blob/f577e147807a783438a3f16aad968b4396274483/crates/rpc/rpc/src/eth/api/transactions.rs#L502
    //https://github.com/paradigmxyz/reth/blob/main/crates/rpc/rpc-types/src/eth/call.rs#L7
    #[allow(clippy::too_many_arguments)]
    pub fn get_call_with_gas_cap(
        &self,
        request: TransactionRequest,
        block_id: Option<BlockId>,
        state_overrides: Option<StateOverride>,
        block_overrides: Option<BlockOverrides>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
        gas_cap: RpcGasCap,
    ) -> RpcResult<Bytes> {
        self.get_call_inner_with_gas_cap(
            request,
            block_id,
            state_overrides,
            block_overrides,
            working_set,
            ledger_db,
            fork_from_block_number,
            gas_cap,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn get_call_inner(
        &self,
        request: TransactionRequest,
        block_id: Option<BlockId>,
        state_overrides: Option<StateOverride>,
        block_overrides: Option<BlockOverrides>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
        fork_fn: impl Fn(u64) -> Fork,
    ) -> RpcResult<Bytes> {
        self.get_call_inner_with_gas_cap(
            request,
            block_id,
            state_overrides,
            block_overrides,
            working_set,
            ledger_db,
            fork_fn,
            RpcGasCap::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn get_call_inner_with_gas_cap(
        &self,
        request: TransactionRequest,
        block_id: Option<BlockId>,
        state_overrides: Option<StateOverride>,
        block_overrides: Option<BlockOverrides>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
        fork_fn: impl Fn(u64) -> Fork,
        gas_cap: RpcGasCap,
    ) -> RpcResult<Bytes> {
        let block_number = match block_id {
            Some(BlockId::Number(block_num)) => block_num,
            Some(BlockId::Hash(block_hash)) => {
                let block_number = self
                    .get_block_number_by_block_hash(block_hash.block_hash, working_set)
                    .ok_or_else(|| EthApiError::UnknownBlockOrTxIndex)?;
                BlockNumberOrTag::Number(block_number)
            }
            None => BlockNumberOrTag::Latest,
        };

        let mut block_env = match block_number {
            BlockNumberOrTag::Pending => get_pending_block_env(self, working_set),
            _ => {
                let block = self
                    .get_sealed_block_by_number(Some(block_number), working_set, ledger_db)?
                    .ok_or(EthApiError::HeaderNotFound(
                        block_id.unwrap_or(BlockNumberOrTag::Latest.into()),
                    ))?;

                sealed_block_to_block_env(&block.header)
            }
        };

        let block_num: u64 = block_env.number;

        self.recheck_pruning(block_num, working_set, |working_set| {
            // Set evm state to block if needed
            match block_number {
                BlockNumberOrTag::Pending | BlockNumberOrTag::Latest => {}
                _ => set_state_to_end_of_evm_block::<C>(block_num, working_set),
            };

            let cfg = self
                .cfg
                .get(working_set)
                .expect("EVM chain config should be set");

            let citrea_spec_id = fork_fn(block_num).spec_id;
            let evm_spec_id = citrea_spec_id_to_evm_spec_id(citrea_spec_id);

            let mut cfg_env = get_cfg_env(cfg, evm_spec_id);

            let mut evm_db = self.get_db(working_set, citrea_spec_id);

            // The RPC gas cap bounds the transaction gas (in `create_txn_env`), letting a read-only
            // call run above the real block gas limit up to the cap. `block_env.gas_limit` is left as
            // the real block gas limit so the `GASLIMIT` opcode still reports the chain's value.
            let gas_cap = gas_cap.get();

            if let Some(mut block_overrides) = block_overrides {
                apply_block_overrides(&mut block_env, &mut block_overrides, &mut evm_db);
            }

            if let Some(state_overrides) = state_overrides {
                apply_state_overrides(state_overrides, &mut evm_db)?;
            }
            let account = evm_db
                .basic(request.from.unwrap_or_default())
                .map_err(EthApiError::from)?
                .unwrap_or_default();
            let cap_to_balance = account.balance;
            let nonce = account.nonce;
            let chain_id = cfg_env.chain_id();

            let tx_env = prepare_call_env(
                &block_env,
                &mut cfg_env,
                request,
                cap_to_balance,
                nonce,
                chain_id,
                gas_cap,
            )?;

            let result = match execute_with_citrea_handler(
                evm_db, cfg_env, block_env, tx_env, /* l1_fee_rate */ 0,
            ) {
                Ok((result, _)) => result.result,
                Err(err) => {
                    return Err(EthApiError::from(err).into());
                }
            };

            Ok(ensure_success::<_, EthApiError>(result)?)
        })
    }

    /// Handler for: `eth_blockNumber`
    #[rpc_method(name = "eth_blockNumber")]
    pub fn block_number(&self, working_set: &mut WorkingSet<C::Storage>) -> RpcResult<U256> {
        let block_number = U256::from(
            self.blocks
                .len(&mut working_set.accessory_state())
                .saturating_sub(1),
        );
        Ok(block_number)
    }

    /// Handler for `eth_createAccessList`
    #[rpc_method(name = "eth_createAccessList", blocking)]
    pub fn create_access_list(
        &self,
        request: TransactionRequest,
        block_number: Option<BlockNumberOrTag>,
        state_overrides: Option<StateOverride>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> RpcResult<AccessListWithGasUsed> {
        self.create_access_list_inner(
            request,
            block_number,
            state_overrides,
            working_set,
            ledger_db,
            fork_from_block_number,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_access_list_inner(
        &self,
        request: TransactionRequest,
        block_number: Option<BlockNumberOrTag>,
        state_overrides: Option<StateOverride>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
        fork_fn: impl Fn(u64) -> Fork,
    ) -> RpcResult<AccessListWithGasUsed> {
        let mut request = request.clone();

        let (l1_fee_rate, block_env) = match block_number {
            Some(BlockNumberOrTag::Pending) => {
                let l1_fee_rate = self
                    .blocks
                    .last(&mut working_set.accessory_state())
                    .expect("Head block must be set")
                    .l1_fee_rate;
                (l1_fee_rate, get_pending_block_env(self, working_set))
            }
            _ => {
                let block = self
                    .get_sealed_block_by_number(block_number, working_set, ledger_db)?
                    // Is this ok : block_number.unwrap_or_default()
                    .ok_or(EthApiError::HeaderNotFound(
                        block_number.unwrap_or_default().into(),
                    ))?;
                (block.l1_fee_rate, sealed_block_to_block_env(&block.header))
            }
        };
        let block_num: u64 = block_env.number;

        self.recheck_pruning(block_num, working_set, |working_set| {
            match block_number {
                None | Some(BlockNumberOrTag::Pending | BlockNumberOrTag::Latest) => {}
                _ => set_state_to_end_of_evm_block::<C>(block_num, working_set),
            };

            let cfg = self
                .cfg
                .get(working_set)
                .expect("EVM chain config should be set");

            let citrea_spec_id = fork_fn(block_num).spec_id;
            let evm_spec_id = citrea_spec_id_to_evm_spec_id(citrea_spec_id);

            let mut cfg_env = get_cfg_env(cfg, evm_spec_id);

            // we want to disable this in eth_createAccessList, since this is common practice used by
            // other node impls and providers <https://github.com/foundry-rs/foundry/issues/4388>
            cfg_env.disable_block_gas_limit = true;

            // The basefee should be ignored for eth_createAccessList
            // See:
            // <https://github.com/ethereum/go-ethereum/blob/8990c92aea01ca07801597b00c0d83d4e2d9b811/internal/ethapi/api.go#L1476-L1476>
            cfg_env.disable_base_fee = true;

            let mut evm_db = self.get_db(working_set, citrea_spec_id);

            if let Some(ref state_overrides) = state_overrides {
                apply_state_overrides(state_overrides.clone(), &mut evm_db)?;
            }

            let from = request.from.unwrap_or_default();
            let account = evm_db
                .basic(from)
                .map_err(EthApiError::from)?
                .unwrap_or_default();

            let nonce = request.nonce.unwrap_or(account.nonce);
            let chain_id = cfg_env.chain_id();

            let tx_env = create_txn_env(
                &block_env,
                request.clone(),
                Some(account.balance),
                nonce,
                chain_id,
                // eth_createAccessList stays bounded by the block gas limit, not the RPC gas cap
                0,
            )?;

            // can consume the list since we're not using the request anymore
            let access_list = request.access_list.take().unwrap_or_default();

            let mut inspector = AccessListInspector::new(access_list);

            let (result, _) = inspect_with_citrea_handler(
                evm_db,
                cfg_env.clone(),
                block_env.clone(),
                tx_env,
                /* l1_fee_rate */ 0,
                &mut inspector,
            )
            .map_err(EthApiError::from)?;

            match result.result {
                ExecutionResult::Halt { reason, .. } => Err(match reason {
                    HaltReason::NonceOverflow => RpcInvalidTransactionError::NonceMaxValue,
                    halt => RpcInvalidTransactionError::EvmHalt(halt),
                }),
                ExecutionResult::Revert { output, .. } => {
                    Err(RpcInvalidTransactionError::Revert(RevertError::new(output)))
                }
                ExecutionResult::Success { .. } => Ok(()),
            }?;

            let access_list = inspector.into_access_list();

            request.access_list = Some(access_list.clone());

            let estimated = self.estimate_gas_with_env(
                request,
                l1_fee_rate,
                block_env.clone(),
                cfg_env,
                citrea_spec_id,
                state_overrides.clone(),
                working_set,
            )?;

            Ok(AccessListWithGasUsed {
                access_list,
                gas_used: gas_limit_to_return(estimated),
            })
        })
    }

    // This is a common function for both eth_estimateGas and eth_estimateDiffSize.
    // The point of this function is to prepare env and call estimate_gas_with_env.
    #[allow(clippy::too_many_arguments)]
    fn estimate_tx_expenses(
        &self,
        request: TransactionRequest,
        block_number: Option<BlockNumberOrTag>,
        state_overrides: Option<StateOverride>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
        fork_fn: impl Fn(u64) -> Fork,
    ) -> RpcResult<EstimatedTxExpenses> {
        let (l1_fee_rate, block_env) = match block_number {
            Some(BlockNumberOrTag::Pending) => {
                let l1_fee_rate = self
                    .blocks
                    .last(&mut working_set.accessory_state())
                    .expect("Head block must be set")
                    .l1_fee_rate;
                (l1_fee_rate, get_pending_block_env(self, working_set))
            }
            _ => {
                let block = self
                    .get_sealed_block_by_number(block_number, working_set, ledger_db)?
                    .ok_or(EthApiError::HeaderNotFound(
                        block_number.unwrap_or_default().into(),
                    ))?;
                (
                    block.l1_fee_rate,
                    sealed_block_to_block_env(&block.header), // correct spec will be set later
                )
            }
        };
        let block_num = block_env.number;
        self.recheck_pruning(block_num, working_set, |working_set| {
            // Set evm state to block if needed
            match block_number {
                None | Some(BlockNumberOrTag::Pending | BlockNumberOrTag::Latest) => {}
                _ => set_state_to_end_of_evm_block::<C>(block_num, working_set),
            };

            let cfg = self
                .cfg
                .get(working_set)
                .expect("EVM chain config should be set");

            let citrea_spec_id = fork_fn(block_num).spec_id;
            let evm_spec_id = citrea_spec_id_to_evm_spec_id(citrea_spec_id);

            let cfg_env = get_cfg_env(cfg, evm_spec_id);

            self.estimate_gas_with_env(
                request,
                l1_fee_rate,
                block_env,
                cfg_env,
                citrea_spec_id,
                state_overrides,
                working_set,
            )
        })
    }

    /// Handler for: `eth_estimateGas`
    // https://github.com/paradigmxyz/reth/blob/main/crates/rpc/rpc/src/eth/api/call.rs#L172
    #[rpc_method(name = "eth_estimateGas", blocking)]
    pub fn eth_estimate_gas(
        &self,
        request: TransactionRequest,
        block_number: Option<BlockNumberOrTag>,
        state_overrides: Option<StateOverride>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> RpcResult<U256> {
        self.eth_estimate_gas_inner(
            request,
            block_number,
            state_overrides,
            working_set,
            ledger_db,
            fork_from_block_number,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn eth_estimate_gas_inner(
        &self,
        request: TransactionRequest,
        block_number: Option<BlockNumberOrTag>,
        state_overrides: Option<StateOverride>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
        fork_fn: impl Fn(u64) -> Fork,
    ) -> RpcResult<U256> {
        let estimated = self.estimate_tx_expenses(
            request,
            block_number,
            state_overrides,
            working_set,
            ledger_db,
            fork_fn,
        )?;

        Ok(gas_limit_to_return(estimated))
    }

    /// Handler for: `eth_estimateDiffSize`
    #[rpc_method(name = "eth_estimateDiffSize", blocking)]
    pub fn eth_estimate_diff_size(
        &self,
        request: TransactionRequest,
        block_number: Option<BlockNumberOrTag>,
        state_overrides: Option<StateOverride>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> RpcResult<EstimatedDiffSize> {
        self.eth_estimate_diff_size_inner(
            request,
            block_number,
            state_overrides,
            working_set,
            ledger_db,
            fork_from_block_number,
        )
    }

    pub(crate) fn eth_estimate_diff_size_inner(
        &self,
        request: TransactionRequest,
        block_number: Option<BlockNumberOrTag>,
        state_overrides: Option<StateOverride>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
        fork_fn: impl Fn(u64) -> Fork,
    ) -> RpcResult<EstimatedDiffSize> {
        let estimated = self.estimate_tx_expenses(
            request,
            block_number,
            state_overrides,
            working_set,
            ledger_db,
            fork_fn,
        )?;

        Ok(EstimatedDiffSize {
            gas: estimated.gas_used,
            l1_diff_size: U64::from(estimated.l1_diff_size),
        })
    }

    /// Handler for: `eth_getBlockTransactionCountByHash`
    // https://github.com/paradigmxyz/reth/blob/main/crates/rpc/rpc/src/eth/api/call.rs#L172
    #[rpc_method(name = "eth_getBlockTransactionCountByHash")]
    pub fn eth_get_block_transaction_count_by_hash(
        &self,
        block_hash: B256,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> RpcResult<Option<U256>> {
        // Get the number of transactions in a block given blockhash
        let block = self.get_block_by_hash(block_hash, None, working_set, ledger_db)?;
        match block {
            Some(block) => Ok(Some(U256::from(block.transactions.len()))),
            None => Ok(None),
        }
    }

    /// Handler for: `eth_getBlockTransactionCountByNumber`
    #[rpc_method(name = "eth_getBlockTransactionCountByNumber")]
    pub fn eth_get_block_transaction_count_by_number(
        &self,
        block_number: BlockNumberOrTag,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> RpcResult<Option<U256>> {
        // Get the number of transactions in a block given block number
        let block = self.get_block_by_number(Some(block_number), None, working_set, ledger_db)?;
        match block {
            Some(block) => Ok(Some(U256::from(block.transactions.len()))),
            None => Ok(None),
        }
    }

    /// Inner gas estimator
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn estimate_gas_with_env(
        &self,
        mut request: TransactionRequest,
        l1_fee_rate: u128,
        block_env: BlockEnv,
        mut cfg_env: CfgEnv,
        citrea_spec_id: CitreaSpecId,
        state_overrides: Option<StateOverride>,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> RpcResult<EstimatedTxExpenses> {
        let mut evm_db = self.get_db(working_set, citrea_spec_id);

        if let Some(ref state_overrides) = state_overrides {
            apply_state_overrides(state_overrides.clone(), &mut evm_db)?;
        }

        let account: crate::AccountInfo = evm_db
            .basic(request.from.unwrap_or_default())
            .map_err(EthApiError::from)?
            .map(|acc| acc.into())
            .unwrap_or_default();
        // Disabled because eth_estimateGas is sometimes used with eoa senders
        // See <https://github.com/paradigmxyz/reth/issues/1959>
        // The revm feature is enabled through reth-rpc dependencies
        // luckily the execution paths in our evm module use CfgEnv::default, which
        // sets this and other similar properties to false
        cfg_env.disable_eip3607 = true;

        // The basefee should be ignored for eth_estimateGas and similar
        // See:
        // <https://github.com/ethereum/go-ethereum/blob/ee8e83fa5f6cb261dad2ed0a7bbcde4930c41e6c/internal/ethapi/api.go#L985>
        cfg_env.disable_base_fee = true;

        // set nonce to None so that the correct nonce is chosen by the EVM
        request.nonce = None;

        let request_gas_limit = request.gas;
        let request_gas_price = request.gas_price;
        let block_env_gas_limit = block_env.gas_limit;
        let block_gas_limit = U64::from(block_env_gas_limit);
        let block_env_base_fee = U256::from(block_env.basefee);

        let inspect_l1_fee_rate = if request.from.is_some() && account.balance > 0 {
            l1_fee_rate
        } else {
            0 // run with l1 fee rate = 0, so that we don't get "Not enough funds for L1 fee" in simulations
        };

        let nonce = request.nonce.unwrap_or(account.nonce);
        let chain_id = cfg_env.chain_id();

        // create tx env; eth_estimateGas stays bounded by the block gas limit, not the RPC gas cap
        let mut tx_env = create_txn_env(
            &block_env,
            request,
            Some(account.balance),
            nonce,
            chain_id,
            0,
        )?;

        // if the request is a simple transfer we can optimize
        if tx_env.data.is_empty() {
            if let TransactTo::Call(to) = tx_env.kind {
                // Fetch recipient account info from evm_db after overrides are applied
                let to_account: crate::AccountInfo = evm_db
                    .basic(to)
                    .map_err(EthApiError::from)?
                    .map(|acc| acc.into())
                    .unwrap_or_default();
                if to_account.code_hash.is_none() {
                    // If the tx is a simple transfer (call to an account with no code) we can
                    // shortcircuit But simply returning

                    // `MIN_TRANSACTION_GAS` is dangerous because there might be additional
                    // field combos that bump the price up, so we try executing the function
                    // with the minimum gas limit to make sure.

                    let mut inspect_tx_env = tx_env.clone();
                    inspect_tx_env.gas_limit = MIN_TRANSACTION_GAS;

                    let res = execute_with_citrea_handler(
                        evm_db,
                        cfg_env.clone(),
                        block_env.clone(),
                        inspect_tx_env.clone(),
                        inspect_l1_fee_rate,
                    );

                    if let Ok((res, tx_info)) = res {
                        if res.result.is_success() {
                            // If value is zero we should add extra balance transfer diff size assuming the first estimate gas was done by metamask
                            // we do this because on metamask when trying to send max amount to an address it will send 2 estimate_gas requests
                            // One with 0 value and the other with the remaining balance that extract from the current balance after the gas fee is deducted
                            // This causes the diff size to be lower than the actual diff size, and the tx to fail due to not enough l1 fee
                            let mut diff_size = tx_info.l1_diff_size;
                            if tx_env.value.is_zero() {
                                // Calculation taken from diff size calculation in handler.rs
                                let balance_diff_size = diff_size_send_eth_eoa() as u64;

                                diff_size += balance_diff_size;
                            }
                            let l1_fee = U256::from(l1_fee_rate) * (U256::from(diff_size));
                            return Ok(EstimatedTxExpenses {
                                gas_used: U64::from(MIN_TRANSACTION_GAS),
                                block_gas_limit,
                                base_fee: block_env_base_fee,
                                l1_fee,
                                l1_diff_size: diff_size,
                            });
                        }
                    }
                }
            }
        }

        // Recreate evm_db with overrides if it was consumed by the early return optimization
        let mut evm_db = self.get_db(working_set, citrea_spec_id);
        if let Some(ref state_overrides) = state_overrides {
            apply_state_overrides(state_overrides.clone(), &mut evm_db)?;
        }

        // get the highest possible gas limit, either the request's set value or the currently
        // configured gas limit
        let highest_gas_limit = request_gas_limit
            .map(|req_gas_limit| req_gas_limit.max(block_env_gas_limit))
            .unwrap_or(block_env_gas_limit);

        // if the provided gas limit is less than computed cap, use that
        tx_env.gas_limit = std::cmp::min(tx_env.gas_limit, highest_gas_limit); // highest_gas_limit is capped to u64::MAX

        // execute the call without writing to db
        let result = execute_with_citrea_handler(
            evm_db,
            cfg_env.clone(),
            block_env.clone(),
            tx_env.clone(),
            inspect_l1_fee_rate,
        );

        // Exceptional case: init used too much gas, we need to increase the gas limit and try
        // again
        if let Err(EVMError::Transaction(InvalidTransaction::CallerGasLimitMoreThanBlock)) = result
        {
            // if price or limit was included in the request then we can execute the request
            // again with the block's gas limit to check if revert is gas related or not
            if request_gas_limit.is_some() || request_gas_price.is_some() {
                let mut evm_db = self.get_db(working_set, citrea_spec_id);
                if let Some(ref state_overrides) = state_overrides {
                    apply_state_overrides(state_overrides.clone(), &mut evm_db)?;
                }
                return Err(map_out_of_gas_err(
                    block_env.clone(),
                    tx_env.clone(),
                    cfg_env,
                    evm_db,
                    inspect_l1_fee_rate,
                )
                .into());
            }
        } else if let Err(EVMError::Transaction(
            InvalidTransaction::CallGasCostMoreThanGasLimit { .. },
        )) = result
        {
            // This failed because the configured gas cost of the tx was lower than what
            // actually consumed by the tx This can happen if the
            // request provided fee values manually and the resulting gas cost exceeds the
            // sender's allowance, so we return the appropriate error here
            return Err(RpcInvalidTransactionError::GasRequiredExceedsAllowance {
                gas_limit: tx_env.gas_limit,
            }
            .into());
        }

        let (result, mut l1_fee, mut diff_size) = match result {
            Ok((result, tx_info)) => match result.result {
                ExecutionResult::Success { .. } => {
                    let TxInfo { l1_diff_size, .. } = tx_info;
                    let l1_fee = U256::from(l1_fee_rate) * (U256::from(l1_diff_size));
                    (result.result, l1_fee, l1_diff_size)
                }
                ExecutionResult::Halt { reason, gas_used } => {
                    return Err(RpcInvalidTransactionError::halt(reason, gas_used).into())
                }
                ExecutionResult::Revert { output, .. } => {
                    // if price or limit was included in the request then we can execute the request
                    // again with the block's gas limit to check if revert is gas related or not
                    return if request_gas_limit.is_some() || request_gas_price.is_some() {
                        let mut evm_db = self.get_db(working_set, citrea_spec_id);
                        if let Some(ref state_overrides) = state_overrides {
                            apply_state_overrides(state_overrides.clone(), &mut evm_db)?;
                        }
                        Err(map_out_of_gas_err(
                            block_env.clone(),
                            tx_env.clone(),
                            cfg_env,
                            evm_db,
                            inspect_l1_fee_rate,
                        )
                        .into())
                    } else {
                        // the transaction did revert
                        Err(RpcInvalidTransactionError::Revert(RevertError::new(output)).into())
                    };
                }
            },
            Err(err) => return Err(EthApiError::from(err).into()),
        };

        // at this point we know the call succeeded but want to find the _best_ (lowest) gas the
        // transaction succeeds with. We find this by doing a binary search over the
        // possible range NOTE: this is the gas the transaction used, which is less than the
        // transaction requires to succeed
        let gas_used = result.gas_used();
        let mut highest_gas_limit: u64 = highest_gas_limit;

        // https://github.com/paradigmxyz/reth/pull/7133/files
        // the lowest value is capped by the gas used by the unconstrained transaction
        let mut lowest_gas_limit = gas_used.saturating_sub(1);

        let gas_refund = match result {
            ExecutionResult::Success { gas_refunded, .. } => gas_refunded,
            _ => 0,
        };
        // As stated in Geth, there is a good change that the transaction will pass if we set the
        // gas limit to the execution gas used plus the gas refund, so we check this first
        // <https://github.com/ethereum/go-ethereum/blob/a5a4fa7032bb248f5a7c40f4e8df2b131c4186a4/eth/gasestimator/gasestimator.go#L135
        let optimistic_gas_limit = (gas_used + gas_refund) * 64 / 63;
        if optimistic_gas_limit < highest_gas_limit {
            tx_env.gas_limit = optimistic_gas_limit;
            // (result, env) = executor::transact(&mut db, env)?;
            let mut evm_db = self.get_db(working_set, citrea_spec_id);
            if let Some(ref state_overrides) = state_overrides {
                apply_state_overrides(state_overrides.clone(), &mut evm_db)?;
            }
            let curr_result = execute_with_citrea_handler(
                evm_db,
                cfg_env.clone(),
                block_env.clone(),
                tx_env.clone(),
                inspect_l1_fee_rate,
            );
            let (curr_result, tx_info) = match curr_result {
                Ok(result) => result,
                Err(err) => return Err(EthApiError::from(err).into()),
            };
            update_estimated_gas_range(
                curr_result.result,
                optimistic_gas_limit,
                &mut highest_gas_limit,
                &mut lowest_gas_limit,
                &mut l1_fee,
                &mut diff_size,
                tx_info,
                l1_fee_rate,
            )?;
        };

        // pick a point that's close to the estimated gas
        let mut mid_gas_limit = std::cmp::min(
            gas_used * 3,
            ((highest_gas_limit as u128 + lowest_gas_limit as u128) / 2) as u64,
        );
        // binary search
        while (highest_gas_limit - lowest_gas_limit) > 1 {
            // An estimation error is allowed once the current gas limit range used in the binary
            // search is small enough (less than 1.5% of the highest gas limit)
            // <https://github.com/ethereum/go-ethereum/blob/a5a4fa7032bb248f5a7c40f4e8df2b131c4186a4/eth/gasestimator/gasestimator.go#L152
            if (highest_gas_limit - lowest_gas_limit) as f64 / (highest_gas_limit as f64)
                < ESTIMATE_GAS_ERROR_RATIO
            {
                break;
            };

            let mut tx_env = tx_env.clone();
            tx_env.gas_limit = mid_gas_limit;

            let mut evm_db = self.get_db(working_set, citrea_spec_id);
            if let Some(ref state_overrides) = state_overrides {
                apply_state_overrides(state_overrides.clone(), &mut evm_db)?;
            }
            let result = execute_with_citrea_handler(
                evm_db,
                cfg_env.clone(),
                block_env.clone(),
                tx_env.clone(),
                inspect_l1_fee_rate,
            );

            // Exceptional case: init used too much gas, we need to increase the gas limit and try
            // again
            if let Err(EVMError::Transaction(InvalidTransaction::CallerGasLimitMoreThanBlock)) =
                result
            {
                // gas too high, decrease the highest gas limit
                highest_gas_limit = mid_gas_limit;
            } else if let Err(EVMError::Transaction(
                InvalidTransaction::CallGasCostMoreThanGasLimit { .. },
            )) = result
            {
                // gas was too low, increase the lowest gas limit
                lowest_gas_limit = mid_gas_limit;
            } else {
                let (result, tx_info) = match result {
                    Ok(result) => result,
                    Err(err) => return Err(EthApiError::from(err).into()),
                };

                update_estimated_gas_range(
                    result.result,
                    mid_gas_limit,
                    &mut highest_gas_limit,
                    &mut lowest_gas_limit,
                    &mut l1_fee,
                    &mut diff_size,
                    tx_info,
                    l1_fee_rate,
                )?;
            }

            // new midpoint
            mid_gas_limit = ((highest_gas_limit as u128 + lowest_gas_limit as u128) / 2) as u64;
        }

        Ok(EstimatedTxExpenses {
            gas_used: U64::from(highest_gas_limit),
            block_gas_limit,
            base_fee: block_env_base_fee,
            l1_fee,
            l1_diff_size: diff_size,
        })
    }

    /// Returns logs matching given filter object.
    ///
    /// Handler for `eth_getLogs`
    #[rpc_method(name = "eth_getLogs")]
    pub fn eth_get_logs(
        &self,
        filter: Filter,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> RpcResult<Vec<Log>> {
        // https://github.com/paradigmxyz/reth/blob/8892d04a88365ba507f28c3314d99a6b54735d3f/crates/rpc/rpc/src/eth/filter.rs#L302
        Ok(self.logs_for_filter(filter, working_set)?)
    }

    /// Handler for: `eth_getTransactionByHash`
    /// RPC method is moved to sequencer and ethereum-rpc modules
    pub fn get_transaction_by_hash(
        &self,
        hash: B256,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> RpcResult<Option<Transaction>> {
        let Some((number, tx, block)) = self.transaction_with_block_by_hash(hash, working_set)?
        else {
            return Ok(None);
        };
        let tx_info = TransactionInfo {
            hash: Some(hash),
            block_hash: Some(block.header.hash()),
            block_number: Some(block.header.number),
            base_fee: block.header.base_fee_per_gas,
            index: Some(number - block.transactions.start),
        };

        let transaction = EthTxBuilder::default()
            .fill(tx.into(), tx_info)
            .expect("EthTxBuilder fill can't fail");
        Ok(Some(transaction))
    }

    fn transaction_with_block_by_hash(
        &self,
        hash: B256,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> EthResult<Option<(u64, TransactionSignedAndRecovered, SealedBlock)>> {
        let mut accessory_state = working_set.accessory_state();
        let Some(number) = self.transaction_hashes.get(&hash, &mut accessory_state) else {
            return Ok(None);
        };
        // Older pruning runs may have left an index without its transaction.
        let Some(tx) = self.transactions.get(number as usize, &mut accessory_state) else {
            return Ok(None);
        };
        let block = self.get_sealed_block_by_height(tx.block_number, working_set)?;
        Ok(block.map(|block| (number, tx, block)))
    }

    /// Traces the entire block txs and returns the traces
    #[allow(clippy::too_many_arguments)]
    pub fn trace_block_transactions_by_number(
        &self,
        block_number: u64,
        opts: Option<GethDebugTracingOptions>,
        stop_at: Option<usize>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
        fork_fn: impl Fn(u64) -> Fork,
        memory_limit_mb: u64,
    ) -> RpcResult<Vec<TraceResult>> {
        let sealed_block = self
            .get_sealed_block_by_number(
                Some(BlockNumberOrTag::Number(block_number)),
                working_set,
                ledger_db,
            )?
            .ok_or_else(|| EthApiError::HeaderNotFound(block_number.into()))?;

        let tx_range = sealed_block.transactions.clone();
        if tx_range.is_empty() {
            return Ok(Vec::new());
        }
        let parent_block_number = block_number - 1;
        self.check_if_l2_block_pruned(parent_block_number, working_set)
            .map_err(EthApiError::from)?;
        let Some(block_txs) = tx_range
            .clone()
            .map(|id| {
                self.transactions
                    .get(id as usize, &mut working_set.accessory_state())
                    .map(Recovered::<TransactionSigned>::from)
            })
            .collect::<Option<Vec<_>>>()
        else {
            return Err(
                EthApiError::from(self.missing_block_body(block_number, working_set)).into(),
            );
        };

        self.recheck_pruning(parent_block_number, working_set, |working_set| {
            // set state to end of the previous block
            set_state_to_end_of_evm_block::<C>(parent_block_number, working_set);
            // the begin hook of this block sets the parent hash, which the end-of-previous-block state lacks
            let parent_block_hash = &sealed_block.header.parent_hash;
            self.blockhash_set(parent_block_number, parent_block_hash, working_set);

            let citrea_spec_id = fork_fn(block_number).spec_id;
            let evm_spec_id = citrea_spec_id_to_evm_spec_id(citrea_spec_id);

            let block_env = sealed_block_to_block_env(&sealed_block.header);
            let cfg = self
                .cfg
                .get(working_set)
                .expect("EVM chain config should be set");

            let cfg_env = get_cfg_env(cfg, evm_spec_id);
            let l1_fee_rate = sealed_block.l1_fee_rate;

            // One budget for the whole request. When the request wants the whole block (`stop_at` is
            // `None`) every transaction is traced and the traces are retained together until the
            // response is built, so the budget is shared across them. When the request wants a single
            // transaction (`stop_at` is `Some`) only that transaction is traced; the transactions
            // before it are executed to advance state, not traced, so they cost nothing against the
            // budget. Tracing the prefix would charge the target's budget for traces that are thrown
            // away, and could make a late transaction in a busy block permanently untraceable.
            let usage = TraceMemoryUsage::new(memory_limit_mb);

            // TODO: Convert below steps to blocking task like in reth after implementing the semaphores
            let mut traces = Vec::new();
            let mut transactions = block_txs.into_iter().enumerate().peekable();
            let target = stop_at.unwrap_or(usize::MAX);
            while let Some((index, tx)) = transactions.next() {
                // Trace every transaction for a whole-block request, otherwise only the requested one.
                let trace_this = stop_at.is_none() || index == target;

                let state_changes = if trace_this {
                    let mut evm_db = self.get_db(working_set, citrea_spec_id);
                    let (trace, state_changes) = trace_transaction(
                        opts.clone().unwrap_or_default(),
                        cfg_env.clone(),
                        block_env.clone(),
                        create_tx_env(&tx),
                        tx.hash(),
                        &mut evm_db,
                        l1_fee_rate,
                        &usage,
                    )?;
                    traces.push(TraceResult::new_success(trace, Some(*tx.hash())));
                    state_changes
                } else {
                    // Execute without an inspector: this transaction is only a step toward the state
                    // the requested transaction runs against, and its trace is never returned.
                    let evm_db = self.get_db(working_set, citrea_spec_id);
                    let (result_and_state, _tx_info) = execute_with_citrea_handler(
                        evm_db,
                        cfg_env.clone(),
                        block_env.clone(),
                        create_tx_env(&tx),
                        l1_fee_rate,
                    )
                    .map_err(EthApiError::from)?;
                    result_and_state.state
                };

                if index == target {
                    break;
                }

                if transactions.peek().is_some() {
                    // apply this transaction's state changes before running the next one
                    let mut evm_db = self.get_db(working_set, citrea_spec_id);
                    evm_db.commit(state_changes);
                }
            }
            Ok(traces)
        })
    }

    /// [`Self::debug_trace_call_with_gas_cap`] with the default gas cap. Test-only, so production
    /// code cannot bypass the server's configured cap.
    #[cfg(test)]
    pub fn debug_trace_call(
        &self,
        request: TransactionRequest,
        block_id: Option<BlockId>,
        opts: Option<GethDebugTracingCallOptions>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
        memory_limit_mb: u64,
    ) -> RpcResult<GethTrace> {
        self.debug_trace_call_with_gas_cap(
            request,
            block_id,
            opts,
            working_set,
            ledger_db,
            memory_limit_mb,
            RpcGasCap::default(),
        )
    }

    /// Handler for `debug_traceCall`, bounded by the server's RPC gas cap.
    #[allow(clippy::too_many_arguments)]
    pub fn debug_trace_call_with_gas_cap(
        &self,
        request: TransactionRequest,
        block_id: Option<BlockId>,
        opts: Option<GethDebugTracingCallOptions>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
        memory_limit_mb: u64,
        gas_cap: RpcGasCap,
    ) -> RpcResult<GethTrace> {
        let block_number = match block_id {
            Some(BlockId::Number(block_num)) => block_num,
            Some(BlockId::Hash(block_hash)) => {
                let block_number = self
                    .get_block_number_by_block_hash(block_hash.block_hash, working_set)
                    .ok_or_else(|| EthApiError::UnknownBlockOrTxIndex)?;
                BlockNumberOrTag::Number(block_number)
            }
            None => BlockNumberOrTag::Latest,
        };

        let mut block_env = match block_number {
            BlockNumberOrTag::Pending => get_pending_block_env(self, working_set),
            _ => {
                let block = self
                    .get_sealed_block_by_number(Some(block_number), working_set, ledger_db)?
                    .ok_or(EthApiError::HeaderNotFound(
                        block_id.unwrap_or(BlockNumberOrTag::Latest.into()),
                    ))?;

                sealed_block_to_block_env(&block.header)
            }
        };

        let block_num = block_env.number;

        self.recheck_pruning(block_num, working_set, |working_set| {
            // Set evm state to block if needed
            match block_number {
                BlockNumberOrTag::Pending | BlockNumberOrTag::Latest => {}
                _ => set_state_to_end_of_evm_block::<C>(block_num, working_set),
            };

            let citrea_spec_id = fork_from_block_number(block_num).spec_id;
            let evm_spec_id = citrea_spec_id_to_evm_spec_id(citrea_spec_id);

            let cfg = self
                .cfg
                .get(working_set)
                .expect("EVM chain config should be set");

            let mut cfg_env = get_cfg_env(cfg, evm_spec_id);

            let l1_fee_block_num = match block_number {
                // use l1 fee rate of latest block for pending block
                BlockNumberOrTag::Pending => BlockNumberOrTag::Latest,
                _ => block_number,
            };
            let l1_fee_block = self
                .get_sealed_block_by_number(Some(l1_fee_block_num), working_set, ledger_db)?
                .ok_or_else(|| EthApiError::HeaderNotFound(block_id.unwrap()))?;
            let l1_fee_rate = l1_fee_block.l1_fee_rate;

            let mut evm_db = self.get_db(working_set, citrea_spec_id);

            let GethDebugTracingCallOptions {
                tracing_options,
                state_overrides,
                block_overrides,
            } = opts.unwrap_or_default();

            // Apply state overrides before create_txn_env so that balance overrides
            // are reflected in gas allowance calculation (issue #3135).
            if let Some(state_overrides) = state_overrides {
                apply_state_overrides(state_overrides, &mut evm_db)?;
            }

            // The RPC gas cap bounds the transaction gas (in `create_txn_env`), letting a read-only
            // call run above the real block gas limit up to the cap. `block_env.gas_limit` is left as
            // the real block gas limit so the `GASLIMIT` opcode still reports the chain's value.
            let gas_cap = gas_cap.get();

            if let Some(mut block_overrides) = block_overrides {
                apply_block_overrides(&mut block_env, &mut block_overrides, &mut evm_db);
            }

            let from = request.from.unwrap_or_default();
            let account = evm_db
                .basic(from)
                .map_err(EthApiError::from)?
                .unwrap_or_default();

            let nonce = request.nonce.unwrap_or(account.nonce);
            let chain_id = cfg_env.chain_id();

            // create tx env
            let tx_env = prepare_call_env(
                &block_env,
                &mut cfg_env,
                request,
                account.balance,
                nonce,
                chain_id,
                gas_cap,
            )?;
            let trace = trace_call(
                tracing_options,
                cfg_env,
                block_env,
                tx_env,
                &mut evm_db,
                l1_fee_rate,
                &TraceMemoryUsage::new(memory_limit_mb),
            )?;
            Ok(trace)
        })
    }

    /// https://github.com/paradigmxyz/reth/blob/8892d04a88365ba507f28c3314d99a6b54735d3f/crates/rpc/rpc/src/eth/filter.rs#L349
    pub fn logs_for_filter(
        &self,
        filter: Filter,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> Result<Vec<Log>, EthFilterError> {
        match filter.block_option {
            FilterBlockOption::AtBlockHash(block_hash) => {
                let block_number = match self
                    .block_hashes
                    .get(&block_hash, &mut working_set.accessory_state())
                {
                    Some(block_number) => block_number,
                    None => {
                        return Err(EthFilterError::EthAPIError(
                            ProviderError::BlockHashNotFound(block_hash).into(),
                        ))
                    }
                };

                let block = self
                    .get_sealed_block_by_height(block_number, working_set)?
                    .ok_or(ProviderError::BlockHashNotFound(block_hash))?;

                // all of the logs we have in the block
                let mut all_logs: Vec<Log> = Vec::new();

                self.append_matching_block_logs(working_set, &mut all_logs, filter.clone(), block)?;

                Ok(all_logs)
            }
            FilterBlockOption::Range {
                from_block,
                to_block,
            } => {
                // we start at the most recent block if unset in filter
                let start_block = self
                    .blocks
                    .last(&mut working_set.accessory_state())
                    .expect("Head block must be set")
                    .header
                    .number;
                let from = from_block
                    .map(|num| convert_block_number(num, start_block))
                    .transpose()?
                    .flatten();
                let to = to_block
                    .map(|num| convert_block_number(num, start_block))
                    .transpose()?
                    .flatten();

                if matches!((from, to), (Some(from), Some(to)) if to < from) {
                    return Err(EthFilterError::InvalidBlockRangeParams);
                }

                let (from_block_number, to_block_number) =
                    get_filter_block_range(from, to, start_block, start_block);
                self.get_logs_in_block_range(
                    working_set,
                    &filter,
                    from_block_number,
                    to_block_number,
                    get_max_logs_per_response(),
                )
            }
        }
    }

    // https://github.com/paradigmxyz/reth/blob/8892d04a88365ba507f28c3314d99a6b54735d3f/crates/rpc/rpc/src/eth/filter.rs#L423
    /// Returns all logs in the given _inclusive_ range that match the filter
    ///
    /// Returns an error if:
    ///  - block range is invalid
    ///  - underlying database error
    ///  - amount of matches exceeds configured limit
    pub fn get_logs_in_block_range(
        &self,
        working_set: &mut WorkingSet<C::Storage>,
        filter: &Filter,
        from_block_number: u64,
        to_block_number: u64,
        max_logs_per_response: usize,
    ) -> Result<Vec<Log>, EthFilterError> {
        if to_block_number < from_block_number {
            return Err(EthFilterError::InvalidBlockRangeParams);
        }

        let max_blocks_per_filter: u64 = get_max_blocks_per_filter();
        if to_block_number - from_block_number >= max_blocks_per_filter {
            return Err(EthFilterError::QueryExceedsMaxBlocks(max_blocks_per_filter));
        }
        let first_non_genesis = from_block_number.max(1);
        if first_non_genesis <= to_block_number {
            self.check_if_l2_block_pruned(first_non_genesis, working_set)?;
        }

        // all of the logs we have in the block
        let mut all_logs: Vec<Log> = Vec::new();

        let address_filter: BloomFilter = filter.address.to_bloom_filter();
        let topics_filter: Vec<BloomFilter> =
            filter.topics.iter().map(|t| t.to_bloom_filter()).collect();

        // Loop over the range of blocks and check logs if the filter matches the block bloom.
        for idx in from_block_number..=to_block_number {
            let Some(block) = self
                .blocks
                .get(idx as usize, &mut working_set.accessory_state())
            else {
                self.check_if_missing_block_pruned(idx, working_set)?;
                return Err(ProviderError::BlockBodyIndicesNotFound(idx).into());
            };

            let logs_bloom = block.header.logs_bloom;
            if FilteredParams::matches_address(logs_bloom, &address_filter)
                && FilteredParams::matches_topics(logs_bloom, &topics_filter)
            {
                self.append_matching_block_logs(working_set, &mut all_logs, filter.clone(), block)?;
                // size check but only if range is multiple blocks, so we always return all
                // logs of a single block
                let is_multi_block_range = from_block_number != to_block_number;
                if is_multi_block_range && all_logs.len() > max_logs_per_response {
                    return Err(EthFilterError::QueryExceedsMaxResults {
                        max_logs: max_logs_per_response,
                        from_block: from_block_number,
                        to_block: idx - 1,
                    });
                }
            }
        }
        Ok(all_logs)
    }

    // https://github.com/paradigmxyz/reth/blob/main/crates/rpc/rpc/src/eth/logs_utils.rs#L21
    fn append_matching_block_logs(
        &self,
        working_set: &mut WorkingSet<C::Storage>,
        all_logs: &mut Vec<Log>,
        filter: Filter,
        block: SealedBlock,
    ) -> Result<(), ProviderError> {
        // tracks the index of a log in the entire block
        let mut log_index: u64 = 0;

        // TODO: Understand how to handle this
        // TAG - true when the log was removed, due to a chain reorganization. false if its a valid log.
        let removed = false;

        let tx_range = block.transactions;
        let first_tx = tx_range.start;
        let filter = FilteredParams::new(Some(filter));
        for i in tx_range {
            let receipt = self
                .receipts
                .get(i as usize, &mut working_set.accessory_state());
            let tx = self
                .transactions
                .get(i as usize, &mut working_set.accessory_state());
            let (Some(receipt), Some(tx)) = (receipt, tx) else {
                return Err(self.missing_block_body(block.header.number, working_set));
            };

            for log in receipt.receipt.logs() {
                let num_hash = BlockNumHash::new(block.header.number, block.header.hash());

                if log_matches_filter(num_hash, log, &filter) {
                    all_logs.push(Log {
                        inner: log.clone(),
                        block_hash: Some(block.header.hash()),
                        block_number: Some(block.header.number),
                        block_timestamp: Some(block.header.timestamp),
                        transaction_hash: Some(*tx.signed_transaction.hash()),
                        transaction_index: Some(i - first_tx),
                        log_index: Some(log_index),
                        removed,
                    });
                }
                log_index += 1;
            }
        }
        Ok(())
    }

    /// Helper function to get chain config
    pub fn get_chain_config(&self, working_set: &mut WorkingSet<C::Storage>) -> EvmChainConfig {
        self.cfg
            .get(working_set)
            .expect("EVM chain config should be set")
    }

    /// Helper function to get block hash from block number
    pub fn block_hash_from_number(
        &self,
        block_number: u64,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> Option<B256> {
        let block = self
            .blocks
            .get(block_number as usize, &mut working_set.accessory_state())?;
        Some(block.header.hash())
    }

    /// Helper function to get headers in range
    pub fn sealed_headers_range(
        &self,
        range: RangeInclusive<u64>,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> Result<Vec<SealedHeader>, EthApiError> {
        let mut headers = Vec::new();
        for i in range {
            let block = self
                .blocks
                .get(i as usize, &mut working_set.accessory_state())
                .ok_or_else(|| EthApiError::InvalidBlockRange)?;
            headers.push(block.header);
        }
        Ok(headers)
    }

    /// Helper function to check if the block number is valid
    /// If returns None, block doesn't exist
    pub fn block_number_for_id(
        &self,
        block_id: &BlockNumberOrTag,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> Result<u64, EthApiError> {
        let latest_block_number = self
            .blocks
            .last(&mut working_set.accessory_state())
            .map(|block| block.header.number)
            .expect("Head block must be set");
        match block_id {
            BlockNumberOrTag::Earliest => Ok(0),
            BlockNumberOrTag::Latest => Ok(latest_block_number),
            BlockNumberOrTag::Pending => Err(EthApiError::HeaderNotFound((*block_id).into())),
            BlockNumberOrTag::Number(block_number) => {
                if *block_number <= latest_block_number {
                    Ok(*block_number)
                } else {
                    Err(EthApiError::HeaderNotFound((*block_id).into()))
                }
            }
            BlockNumberOrTag::Safe => {
                let block_number = ledger_db
                    .get_highest_l2_height_for_status(L2HeightStatus::Committed, None)
                    .expect("Failed to get highest L2 height for status Committed");
                let block_number = block_number.map(|b| b.height).unwrap_or_default(); // use 0 if no block is committed
                Ok(block_number)
            }
            BlockNumberOrTag::Finalized => {
                let block_number = ledger_db
                    .get_highest_l2_height_for_status(L2HeightStatus::Proven, None)
                    .expect("Failed to get highest L2 height for status Proven");
                let block_number = block_number.map(|b| b.height).unwrap_or_default(); // use 0 if no block is proven
                Ok(block_number)
            }
        }
    }

    /// Return block number using the state
    pub fn block_number_from_state(
        &self,
        block_id: Option<BlockId>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> Result<u64, EthApiError> {
        let block_number = match block_id {
            Some(BlockId::Number(block_num)) => block_num,
            Some(BlockId::Hash(block_hash)) => {
                let block_number = self
                    .get_block_number_by_block_hash(block_hash.block_hash, working_set)
                    .ok_or_else(|| EthApiError::UnknownBlockOrTxIndex)?;
                BlockNumberOrTag::Number(block_number)
            }
            None => BlockNumberOrTag::Latest,
        };

        let res = match block_number {
            BlockNumberOrTag::Pending => {
                self.block_number_for_id(&BlockNumberOrTag::Latest, working_set, ledger_db)? + 1
            }
            _ => self.block_number_for_id(&block_number, working_set, ledger_db)?,
        };
        Ok(res)
    }

    /// Helper function to get sealed block by number
    /// If returns None, block doesn't exist
    fn get_sealed_block_by_number(
        &self,
        block_number: Option<BlockNumberOrTag>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> Result<Option<SealedBlock>, EthApiError> {
        match block_number {
            Some(BlockNumberOrTag::Number(number)) => {
                self.get_sealed_block_by_height(number, working_set)
            }
            Some(BlockNumberOrTag::Earliest) => self.get_sealed_block_by_height(0, working_set),
            Some(tag @ (BlockNumberOrTag::Safe | BlockNumberOrTag::Finalized)) => {
                let number = self.block_number_for_id(&tag, working_set, ledger_db)?;
                self.get_sealed_block_by_height(number, working_set)
            }
            Some(BlockNumberOrTag::Pending) => Err(EthApiError::InvalidParams(
                "pending block not supported".to_string(),
            )),
            Some(BlockNumberOrTag::Latest) | None => Ok(Some(
                self.blocks
                    .last(&mut working_set.accessory_state())
                    .expect("Head block must be set"),
            )),
        }
    }

    fn get_sealed_block_by_height(
        &self,
        block_number: u64,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> EthResult<Option<SealedBlock>> {
        self.check_if_l2_block_pruned(block_number, working_set)?;
        let block = self
            .blocks
            .get(block_number as usize, &mut working_set.accessory_state());
        if block.is_some() {
            return Ok(block);
        }
        // The block may have been pruned since the check above.
        self.check_if_missing_block_pruned(block_number, working_set)?;
        Ok(block)
    }

    /// Returns `ProviderError::StateAtBlockPruned` if a block that is missing was pruned, which
    /// may have happened since its pruning was last checked. Older pruning runs deleted the
    /// genesis block but kept its state, so a missing genesis block counts as pruned once any
    /// block was.
    fn check_if_missing_block_pruned(
        &self,
        block_number: u64,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> Result<(), ProviderError> {
        self.check_if_l2_block_pruned(block_number, working_set)?;
        if block_number == 0
            && working_set
                .get_last_pruned_l2_height()
                .map_err(|error| ProviderError::other(std::io::Error::other(error)))?
                .is_some_and(|height| height > 0)
        {
            return Err(ProviderError::StateAtBlockPruned(0));
        }
        Ok(())
    }

    /// Returns the block number given block hash
    /// If block not found returns None
    pub fn get_block_number_by_block_hash(
        &self,
        block_hash: B256,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> Option<u64> {
        let block_number = self
            .block_hashes
            .get(&block_hash, &mut working_set.accessory_state());
        block_number
    }

    fn with_state_at_evm_block<T>(
        &self,
        block_id: Option<BlockId>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
        read: impl FnOnce(&mut WorkingSet<C::Storage>) -> T,
    ) -> EthResult<T> {
        let historical_block =
            self.set_state_to_end_of_evm_block_by_block_id(block_id, working_set, ledger_db)?;
        let result = read(working_set);
        // A pruning run may have started while reading historical state.
        if let Some(block_number) = historical_block {
            self.check_if_l2_block_pruned(block_number, working_set)?;
        }
        Ok(result)
    }

    /// Rewind the working set and return the resolved historical block, if requested.
    pub fn set_state_to_end_of_evm_block_by_block_id(
        &self,
        block_id: Option<BlockId>,
        working_set: &mut WorkingSet<C::Storage>,
        ledger_db: &crate::LedgerDB,
    ) -> EthResult<Option<u64>> {
        let block_num = match block_id {
            None | Some(BlockId::Number(BlockNumberOrTag::Latest | BlockNumberOrTag::Pending)) => {
                return Ok(None);
            }
            Some(BlockId::Number(tag)) => self.block_number_for_id(&tag, working_set, ledger_db)?,
            Some(BlockId::Hash(block_hash)) => self
                .get_block_number_by_block_hash(block_hash.block_hash, working_set)
                .ok_or_else(|| EthApiError::UnknownBlockOrTxIndex)?,
        };
        self.check_if_l2_block_pruned(block_num, working_set)?;
        set_state_to_end_of_evm_block::<C>(block_num, working_set);
        Ok(Some(block_num))
    }

    /// Returns the error for an existing block whose transactions or receipts are missing.
    /// Pruning can remove them during a read, so report the block as pruned if it now is.
    fn missing_block_body(
        &self,
        block_number: u64,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> ProviderError {
        match self.check_if_l2_block_pruned(block_number, working_set) {
            Err(error) => error,
            Ok(()) => ProviderError::BlockBodyIndicesNotFound(block_number),
        }
    }

    /// Runs `read` on the state at `block_number`, then returns `StateAtBlockPruned` instead of
    /// its result if pruning reached the block in the meantime. A read of half-pruned state can
    /// succeed with wrong data or fail in a misleading way, such as an account without balance.
    fn recheck_pruning<T>(
        &self,
        block_number: u64,
        working_set: &mut WorkingSet<C::Storage>,
        read: impl FnOnce(&mut WorkingSet<C::Storage>) -> RpcResult<T>,
    ) -> RpcResult<T> {
        let result = read(working_set);
        self.check_if_l2_block_pruned(block_number, working_set)
            .map_err(EthApiError::from)?;
        result
    }

    /// Returns `ProviderError::StateAtBlockPruned` if the state at the given block number is pruned
    pub fn check_if_l2_block_pruned(
        &self,
        block_number: u64,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> Result<(), ProviderError> {
        if block_number != 0
            && working_set
                .get_last_pruned_l2_height()
                .map_err(|error| ProviderError::other(std::io::Error::other(error)))?
                .is_some_and(|height| block_number <= height)
        {
            return Err(ProviderError::StateAtBlockPruned(block_number));
        }
        Ok(())
    }
}

// modified from: https://github.com/paradigmxyz/reth/blob/cc576bc8690a3e16e6e5bf1cbbbfdd029e85e3d4/crates/rpc/rpc/src/eth/api/transactions.rs#L849
pub(crate) fn build_rpc_receipt(
    block: &SealedBlock,
    tx: TransactionSignedAndRecovered,
    tx_number: u64,
    receipt: CitreaReceiptWithBloom,
) -> AnyTransactionReceipt {
    let transaction: Recovered<TransactionSigned> = tx.into();
    let transaction_kind = transaction.kind();

    let transaction_hash = *transaction.hash();
    let transaction_index = tx_number - block.transactions.start;
    let block_hash = block.header.hash();
    let block_number = block.header.number;
    let block_timestamp = block.header.timestamp;
    let block_base_fee = block.header.base_fee_per_gas;
    let other = OtherFields::new(
        [
            (
                "l1FeeRate".into(),
                format!("{:#x}", block.l1_fee_rate).into(),
            ),
            (
                "l1DiffSize".into(),
                format!("{:#x}", receipt.l1_diff_size).into(),
            ),
        ]
        .into_iter()
        .collect(),
    );

    let logs = receipt
        .receipt
        .logs()
        .iter()
        .enumerate()
        .map(|(tx_log_idx, log)| Log {
            inner: log.clone(),
            block_hash: Some(block_hash),
            block_number: Some(block_number),
            block_timestamp: Some(block_timestamp),
            transaction_hash: Some(transaction_hash),
            transaction_index: Some(transaction_index),
            log_index: Some(receipt.log_index_start + tx_log_idx as u64),
            removed: false,
        })
        .collect();

    let rpc_receipt = alloy_rpc_types::Receipt {
        status: receipt.receipt.status_or_post_state(),
        cumulative_gas_used: receipt.receipt.cumulative_gas_used(),
        logs,
    };

    let res_receipt = TransactionReceipt {
        inner: AnyReceiptEnvelope {
            inner: ReceiptWithBloom {
                receipt: rpc_receipt,
                logs_bloom: receipt.receipt.bloom(),
            },
            r#type: transaction.tx_type().into(),
        },
        transaction_hash,
        transaction_index: Some(transaction_index),
        block_hash: Some(block_hash),
        block_number: Some(block_number),
        from: transaction.signer(),
        to: match transaction_kind {
            Create => None,
            Call(addr) => Some(addr),
        },
        gas_used: receipt.gas_used,
        contract_address: match transaction_kind {
            Create => Some(transaction.signer().create(transaction.nonce())),
            Call(_) => None,
        },
        effective_gas_price: transaction.effective_gas_price(block_base_fee),
        // EIP-4844 related
        // https://github.com/Sovereign-Labs/sovereign-sdk/issues/912
        // None because eip-4844 txs are not accepted
        blob_gas_price: None,
        blob_gas_used: None,
    };
    AnyTransactionReceipt {
        inner: res_receipt,
        other,
    }
}

// range is not inclusive, if we have the block but the transaction
// index is out of range, return None
fn check_tx_range(transactions_range: &Range<u64>, index: Uint<64, 1>) -> Option<()> {
    let range_len = transactions_range.end - transactions_range.start;
    if index.to::<u64>() >= range_len {
        None
    } else {
        Some(())
    }
}

fn map_out_of_gas_err<C: sov_modules_api::Context>(
    block_env: BlockEnv,
    mut tx_env: revm::context::TxEnv,
    cfg_env: CfgEnv,
    db: EvmDb<'_, C>,
    inspect_l1_fee_rate: u128,
) -> EthApiError {
    let req_gas_limit = tx_env.gas_limit;
    tx_env.gas_limit = block_env.gas_limit;

    match execute_with_citrea_handler(db, cfg_env, block_env, tx_env, inspect_l1_fee_rate) {
        Ok((res, _tx_info)) => match res.result {
            ExecutionResult::Success { .. } => {
                // transaction succeeded by manually increasing the gas limit to
                // highest, which means the caller lacks funds to pay for the tx
                RpcInvalidTransactionError::BasicOutOfGas(req_gas_limit).into()
            }
            ExecutionResult::Revert { output, .. } => {
                // reverted again after bumping the limit
                RpcInvalidTransactionError::Revert(RevertError::new(output)).into()
            }
            ExecutionResult::Halt { reason, .. } => {
                RpcInvalidTransactionError::EvmHalt(reason).into()
            }
        },
        Err(err) => EthApiError::from(err),
    }
}

/// Updates the highest and lowest gas limits for binary search
/// based on the result of the execution
#[inline]
#[allow(clippy::too_many_arguments)]
fn update_estimated_gas_range(
    result: ExecutionResult,
    tx_gas_limit: u64,
    highest_gas_limit: &mut u64,
    lowest_gas_limit: &mut u64,
    l1_fee: &mut U256,
    diff_size: &mut u64,
    tx_info: TxInfo,
    l1_fee_rate: u128,
) -> EthResult<()> {
    match result {
        ExecutionResult::Success { .. } => {
            // cap the highest gas limit with succeeding gas limit
            *highest_gas_limit = tx_gas_limit;
            *l1_fee = U256::from(tx_info.l1_diff_size) * U256::from(l1_fee_rate);
            *diff_size = tx_info.l1_diff_size;
        }
        ExecutionResult::Revert { .. } => {
            // increase the lowest gas limit
            *lowest_gas_limit = tx_gas_limit;

            *l1_fee = U256::from(tx_info.l1_diff_size) * U256::from(l1_fee_rate);
            *diff_size = tx_info.l1_diff_size;
        }
        ExecutionResult::Halt { reason, .. } => {
            match reason {
                HaltReason::OutOfGas(_) | HaltReason::InvalidFEOpcode => {
                    // either out of gas or invalid opcode can be thrown dynamically if
                    // gasLeft is too low, so we treat this as `out of gas`, we know this
                    // call succeeds with a higher gaslimit. common usage of invalid opcode in openzeppelin <https://github.com/OpenZeppelin/openzeppelin-contracts/blob/94697be8a3f0dfcd95dfb13ffbd39b5973f5c65d/contracts/metatx/ERC2771Forwarder.sol#L360-L367>

                    // increase the lowest gas limit
                    *lowest_gas_limit = tx_gas_limit;
                }
                err => {
                    // these should be unreachable because we know the transaction succeeds,
                    // but we consider these cases an error
                    return Err(RpcInvalidTransactionError::EvmHalt(err).into());
                }
            }
        }
    };
    Ok(())
}

#[inline]
fn set_state_to_end_of_evm_block<C: sov_modules_api::Context>(
    block_number: u64,
    working_set: &mut WorkingSet<C::Storage>,
) {
    // genesis is committed at db version 1
    // so every block is offset by 1
    working_set.set_archival_version(block_number + 1);
}

impl<C: sov_modules_api::Context> Evm<C> {
    /// Prices the Citrea L1 data-availability fee a concrete, already-signed transaction is
    /// expected to owe *post-execution*, by simulating it once against the pending (next) block.
    ///
    /// Unlike [`Evm::estimate_gas_with_env`], this performs a **single** execution at the
    /// transaction's own gas limit — no gas binary search — because the caller already has a
    /// concrete tx and only needs its diff-size/L1 fee. Intended for mempool admission, where
    /// running the full gas search per incoming tx would be needlessly expensive.
    ///
    /// The inner execution runs with `l1_fee_rate = 0` so the [`CitreaHandler`](crate::handler)
    /// never trips the "Not enough funds for L1 fee" error; `l1_diff_size` is rate-independent
    /// (it is the *structure* of the state diff), so the real fee is recovered afterwards as
    /// `next_block_l1_fee_rate * l1_diff_size`.
    pub fn simulate_tx_l1_fee(
        &self,
        tx: &Recovered<TransactionSigned>,
        working_set: &mut WorkingSet<C::Storage>,
        fork_fn: impl Fn(u64) -> Fork,
    ) -> Result<EstimatedTxExpenses, EthApiError> {
        // Rate the block builder will price the next block with (last sealed block's rate).
        // Guard explicitly instead of relying on the `.expect()` inside `get_pending_block_env`,
        // as a panic here would take down the mempool validation task.
        let l1_fee_rate = self
            .blocks
            .last(&mut working_set.accessory_state())
            .ok_or(EthApiError::HeaderNotFound(BlockNumberOrTag::Latest.into()))?
            .l1_fee_rate;

        let block_env = get_pending_block_env(self, working_set);
        let citrea_spec_id = fork_fn(block_env.number).spec_id;
        let evm_spec_id = citrea_spec_id_to_evm_spec_id(citrea_spec_id);

        let cfg = self
            .cfg
            .get(working_set)
            .expect("EVM chain config should be set");
        let mut cfg_env = get_cfg_env(cfg, evm_spec_id);
        // The pool legitimately holds transactions that are not yet includable: below the
        // current base fee (base-fee subpool) or with a future nonce (queued subpool). We only
        // want the diff size, so relax these checks. Balance checks stay ON so the L2 spend
        // semantics remain real (reth already guaranteed `balance >= cost()`).
        cfg_env.disable_base_fee = true;
        cfg_env.disable_nonce_check = true;
        cfg_env.disable_eip3607 = true;

        let mut tx_env = create_tx_env(tx);
        // Never let the simulation claim more gas than a block can hold.
        tx_env.gas_limit = tx_env.gas_limit.min(block_env.gas_limit);

        // Capture block-derived fields before `block_env` is moved into the executor.
        let base_fee = U256::from(block_env.basefee);
        let block_gas_limit = U64::from(block_env.gas_limit);

        let evm_db = self.get_db(working_set, citrea_spec_id);
        let (result_and_state, tx_info) = inspect_with_citrea_handler(
            evm_db,
            cfg_env,
            block_env,
            tx_env,
            0, // l1_fee_rate = 0; real fee recovered below
            TracingInspector::new(TracingInspectorConfig::none()),
        )
        .map_err(EthApiError::from)?;

        let l1_diff_size = tx_info.l1_diff_size;
        let l1_fee = U256::from(l1_fee_rate).saturating_mul(U256::from(l1_diff_size));

        Ok(EstimatedTxExpenses {
            gas_used: U64::from(result_and_state.result.gas_used()),
            block_gas_limit,
            base_fee,
            l1_fee,
            l1_diff_size,
        })
    }
}

/// We add some kind of L1 fee overhead to the estimated gas
/// so that the receiver can check if their balance is enough to
/// cover L1 fees, without ever knowing about L1 fees.
///
/// However, there is a chance that the real gas used is not bigger than
/// block gas limit, but it is bigger with the overhead added. In this
/// case the mempool will reject the transaction and even if it didn't, the sequencer
/// wouldn't put it into a block since it's against EVM rules to have a tx that
/// has more gas limit than the block.
///
/// But in the case where the gas used is already bigger than the block gas limit
/// we want to return the gas estimation as is since the mempool will reject it
/// anyway.
#[inline]
fn gas_limit_to_return(estimated_tx_expenses: EstimatedTxExpenses) -> U256 {
    let block_gas_limit = estimated_tx_expenses.block_gas_limit;

    if estimated_tx_expenses.gas_used > block_gas_limit {
        estimated_tx_expenses.gas_with_l1_overhead()
    } else {
        let with_l1_overhead = estimated_tx_expenses.gas_with_l1_overhead();

        with_l1_overhead.min(U256::from(block_gas_limit))
    }
}

/// Creates the next blocks `BlockEnv` based on the latest block
/// Also updates `Evm::latest_block_hashes` with the new block hash
fn get_pending_block_env<C: sov_modules_api::Context>(
    evm: &Evm<C>,
    working_set: &mut WorkingSet<C::Storage>,
) -> BlockEnv {
    let latest_block = evm
        .blocks
        .last(&mut working_set.accessory_state())
        .expect("Head block must be set");

    // Use the default interval at genesis or when pruning removed the parent.
    let time_diff = latest_block
        .header
        .number
        .checked_sub(1)
        .and_then(|parent| {
            evm.blocks
                .get(parent as usize, &mut working_set.accessory_state())
        })
        .map_or(2, |parent| {
            latest_block
                .header
                .timestamp
                .saturating_sub(parent.header.timestamp)
        });

    evm.blockhash_set(
        latest_block.header.number,
        &latest_block.header.hash(),
        working_set,
    );

    let cfg = evm
        .cfg
        .get(working_set)
        .expect("EVM chain config should be set");

    // set the lowest block id because we'll need to calculate the active spec id again
    // where this function is called
    let mut block_env = sealed_block_to_block_env(&latest_block.header);
    block_env.number += 1;

    let citrea_spec_id = fork_from_block_number(block_env.number).spec_id;

    block_env.basefee = calculate_next_block_base_fee(
        latest_block.header.gas_used,
        latest_block.header.gas_limit,
        latest_block.header.base_fee_per_gas.unwrap_or_default(),
        cfg.base_fee_params,
        citrea_spec_id,
    );
    // assume timestamp will increment the same between last block and the one before that
    block_env.timestamp += time_diff;

    let evm_spec_id = citrea_spec_id_to_evm_spec_id(citrea_spec_id);
    block_env.blob_excess_gas_and_price = Some(BlobExcessGasAndPrice::new(
        0,
        evm_spec_id.is_enabled_in(SpecId::PRAGUE),
    ));

    block_env
}

#[test]
fn test_gas_limit_to_return() {
    assert_eq!(
        gas_limit_to_return(EstimatedTxExpenses {
            gas_used: U64::from(5_000_000),
            block_gas_limit: U64::from(8_000_000),
            base_fee: U256::from(10000000), // 0.01 gwei
            l1_fee: U256::from(40_000_000_000_000u128),
            l1_diff_size: 1 // not relevant to this test
        }),
        U256::from(8_000_000)
    );

    assert_eq!(
        gas_limit_to_return(EstimatedTxExpenses {
            gas_used: U64::from(8_000_001),
            block_gas_limit: U64::from(8_000_000),
            base_fee: U256::from(10000000), // 0.01 gwei
            l1_fee: U256::from(40_000_000u128),
            l1_diff_size: 1 // not relevant to this test
        }),
        U256::from(8_000_005)
    );
}
