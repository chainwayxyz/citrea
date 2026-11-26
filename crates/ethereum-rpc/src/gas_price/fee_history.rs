//! Consist of types adjacent to the fee history cache and its configs
use std::fmt::Debug;

use alloy_consensus::Transaction;
use alloy_network::AnyTransactionReceipt;
use alloy_primitives::B256;
use alloy_rpc_types::{Block, BlockTransactions, Transaction as RpcTransaction, TxGasAndReward};
use alloy_serde::WithOtherFields;
use reth_rpc_eth_types::{EthApiError, EthResult};
use schnellru::{ByLength, LruMap};
use serde::{Deserialize, Serialize};
use sov_modules_api::WorkingSet;

use super::cache::BlockCache;
use super::gas_oracle::MAX_HEADER_HISTORY;

/// Settings for the [FeeHistoryCache].
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeeHistoryCacheConfig {
    /// Max number of blocks in cache.
    ///
    /// Default is [MAX_HEADER_HISTORY] plus some change to also serve slightly older blocks from
    /// cache, since fee_history supports the entire range
    pub max_blocks: u64,
    /// Percentile approximation resolution
    ///
    /// Default is 4 which means 0.25
    pub resolution: u64,
}

impl Default for FeeHistoryCacheConfig {
    fn default() -> Self {
        FeeHistoryCacheConfig {
            max_blocks: MAX_HEADER_HISTORY + 100,
            resolution: 4,
        }
    }
}

/// Wrapper struct for BTreeMap
pub struct FeeHistoryCache<C: sov_modules_api::Context> {
    /// Config for FeeHistoryCache, consists of resolution for percentile approximation
    /// and max number of blocks
    config: FeeHistoryCacheConfig,
    /// Stores the entries of the cache
    entries: LruMap<u64, FeeHistoryEntry, ByLength>,
    /// Block cache
    pub(crate) block_cache: BlockCache<C>,
}

impl<C: sov_modules_api::Context> FeeHistoryCache<C> {
    /// Creates new FeeHistoryCache instance, initialize it with the most recent data, set bounds
    pub fn new(config: FeeHistoryCacheConfig, block_cache: BlockCache<C>) -> Self {
        let max_blocks = config.max_blocks;
        Self {
            config,
            entries: LruMap::new(ByLength::new(max_blocks as u32)),
            block_cache,
        }
    }

    /// How the cache is configured.
    #[inline]
    pub fn config(&self) -> &FeeHistoryCacheConfig {
        &self.config
    }

    /// Returns the configured resolution for percentile approximation.
    #[inline]
    pub fn resolution(&self) -> u64 {
        self.config().resolution
    }

    /// Collect fee history for a range, fetching missing entries from storage.
    pub fn get_history(
        &mut self,
        start_block: u64,
        end_block: u64,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> EthResult<Vec<FeeHistoryEntry>> {
        let mut result = Vec::new();
        let mut percentiles = None;
        for block_number in start_block..=end_block {
            if let Some(entry) = self.entries.get(&block_number) {
                result.push(entry.clone());
                continue;
            }

            let (block, receipts) = self
                .block_cache
                .get_block_with_receipts(block_number, working_set)?
                .ok_or_else(|| EthApiError::HeaderNotFound(block_number.into()))?;
            let BlockTransactions::Full(transactions) = &block.transactions else {
                return Err(EthApiError::InvalidBlockRange);
            };

            let mut entry = FeeHistoryEntry::new(&block);
            entry.rewards = calculate_reward_percentiles_for_block(
                percentiles.get_or_insert_with(|| self.predefined_percentiles()),
                entry.gas_used,
                entry.base_fee_per_gas,
                transactions,
                &receipts,
            )?;
            self.entries.insert(block_number, entry.clone());
            result.push(entry);
        }
        Ok(result)
    }

    /// Generates predefined set of percentiles
    ///
    /// This returns 100 * resolution points
    pub fn predefined_percentiles(&self) -> Vec<f64> {
        let res = self.resolution() as f64;
        (0..=100 * self.resolution())
            .map(|p| p as f64 / res)
            .collect()
    }
}

/// Calculates reward percentiles for transactions in a block header.
/// Given a list of percentiles and a sealed block header, this function computes
/// the corresponding rewards for the transactions at each percentile.
///
/// The results are returned as a vector of U256 values.
pub(crate) fn calculate_reward_percentiles_for_block(
    percentiles: &[f64],
    gas_used: u64,
    base_fee_per_gas: u64,
    transactions: &[RpcTransaction],
    receipts: &[AnyTransactionReceipt],
) -> Result<Vec<u128>, EthApiError> {
    let mut transactions = transactions
        .iter()
        .zip(receipts)
        .scan(0, |previous_gas, (tx, receipt)| {
            // Convert the cumulative gas used in the receipts
            // to the gas usage by the transaction
            //
            // While we will sum up the gas again later, it is worth
            // noting that the order of the transactions will be different,
            // so the sum will also be different for each receipt.
            let cumulative_gas_used = receipt.inner.inner.cumulative_gas_used();
            let gas_used = cumulative_gas_used - *previous_gas;
            *previous_gas = cumulative_gas_used;

            Some(TxGasAndReward {
                gas_used,
                reward: tx
                    .effective_tip_per_gas(base_fee_per_gas)
                    .unwrap_or_default(),
            })
        })
        .collect::<Vec<_>>();

    // Sort the transactions by their rewards in ascending order
    transactions.sort_by_key(|tx| tx.reward);

    // Find the transaction that corresponds to the given percentile
    //
    // We use a `tx_index` here that is shared across all percentiles, since we know
    // the percentiles are monotonically increasing.
    let mut tx_index = 0;
    let mut cumulative_gas_used = transactions
        .first()
        .map(|tx| tx.gas_used)
        .unwrap_or_default();
    let mut rewards_in_block = Vec::new();
    for percentile in percentiles {
        // Empty blocks should return in a zero row
        if transactions.is_empty() {
            rewards_in_block.push(0);
            continue;
        }

        let threshold = (gas_used as f64 * percentile / 100.) as u64;
        while cumulative_gas_used < threshold && tx_index < transactions.len() - 1 {
            tx_index += 1;
            cumulative_gas_used += transactions[tx_index].gas_used;
        }
        rewards_in_block.push(transactions[tx_index].reward);
    }

    Ok(rewards_in_block)
}

/// A cached entry for a block's fee history.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct FeeHistoryEntry {
    /// The base fee per gas for this block.
    pub base_fee_per_gas: u64,
    /// Gas used ratio this block.
    pub gas_used_ratio: f64,
    /// Gas used by this block.
    pub gas_used: u64,
    /// Gas limit by this block.
    pub gas_limit: u64,
    #[allow(dead_code)]
    /// Hash of the block.
    pub header_hash: B256,
    /// Approximated rewards for the configured percentiles.
    pub rewards: Vec<u128>,
}

impl FeeHistoryEntry {
    /// Creates a new entry from a sealed block.
    ///
    /// Note: This does not calculate the rewards for the block.
    pub fn new(block: &WithOtherFields<Block>) -> Self {
        let base_fee_per_gas = block.header.base_fee_per_gas.unwrap_or_default();

        let gas_used = block.header.gas_used;
        let gas_limit = block.header.gas_limit;
        let gas_used_ratio = gas_used as f64 / gas_limit as f64;

        FeeHistoryEntry {
            base_fee_per_gas,
            gas_used_ratio,
            gas_used,
            header_hash: block.header.hash,
            gas_limit,
            rewards: Vec::new(),
        }
    }
}
