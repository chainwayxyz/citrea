//! An implementation of the eth gas price oracle, used for providing gas price estimates based on
//! previous blocks.
#![allow(unused)]

// Adopted from: https://github.com/paradigmxyz/reth/blob/main/crates/rpc/rpc/src/eth/gas_oracle.rs

use alloy_consensus::BlockHeader;
use alloy_network::eip2718::Typed2718;
use alloy_network::{AnyNetwork, BlockResponse};
use alloy_primitives::{B256, U256};
use alloy_rpc_types::{
    BlockNumberOrTag, BlockTransactions, FeeHistory, Transaction, TransactionTrait,
};
use citrea_evm::{Evm, SYSTEM_SIGNER};
use citrea_primitives::basefee::calculate_next_block_base_fee;
use citrea_primitives::forks::fork_from_block_number;
use parking_lot::Mutex;
use reth_rpc_eth_api::RpcTransaction;
use reth_rpc_eth_types::error::{EthApiError, EthResult, RpcInvalidTransactionError};
use serde::{Deserialize, Serialize};
use sov_db::ledger_db::LedgerDB;
use sov_modules_api::WorkingSet;
use tracing::warn;

use super::cache::BlockCache;
use super::fee_history::{FeeHistoryCache, FeeHistoryCacheConfig, FeeHistoryEntry};

/// The number of transactions sampled in a block
pub const SAMPLE_NUMBER: u32 = 3;

/// The default maximum number of blocks to use for the gas price oracle.
pub const MAX_HEADER_HISTORY: u64 = 1024;

/// Maximum `rewardPercentiles` entries `eth_feeHistory` will accept.
///
/// Matches Reth v1.3.7's default maximum of 100 entries (`MAX_REWARD_PERCENTILE_COUNT`):
/// <https://github.com/paradigmxyz/reth/blob/v1.3.7/crates/rpc/rpc-server-types/src/constants.rs#L72>
/// Reth rejects arrays exceeding its configured maximum before building the reward matrix:
/// <https://github.com/paradigmxyz/reth/blob/v1.3.7/crates/rpc/rpc-eth-api/src/helpers/fee.rs>
///
/// Block count is already capped, but each accepted percentile is stored once per block, and
/// duplicate values pass the monotonicity check. A request body of repeated zeros would otherwise
/// allocate `max_block_history` vectors of that length.
pub const MAX_REWARD_PERCENTILE_COUNT: u64 = 100;

/// The default maximum gas price to use for the estimate
pub const DEFAULT_MAX_PRICE: U256 = U256::from_limbs([500_000_000_000u64, 0, 0, 0]);

/// The default minimum gas price, under which the sample will be ignored
pub const DEFAULT_IGNORE_PRICE: U256 = U256::from_limbs([2u64, 0, 0, 0]);

/// Settings for the gas price oracle configured by node operators
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GasPriceOracleConfig {
    /// The number of populated blocks to produce the gas price estimate
    pub blocks: u32,

    /// The percentile of gas prices to use for the estimate
    pub percentile: u32,

    /// The maximum number of headers to keep in the cache
    pub max_header_history: u64,

    /// The maximum number of blocks for estimating gas price
    pub max_block_history: u64,

    /// The default gas price to use if there are no blocks to use
    pub default: Option<u128>,

    /// The maximum gas price to use for the estimate
    pub max_price: Option<u128>,

    /// The minimum gas price, under which the sample will be ignored
    pub ignore_price: Option<u128>,
}

impl Default for GasPriceOracleConfig {
    fn default() -> Self {
        GasPriceOracleConfig {
            blocks: 20,
            percentile: 60,
            max_header_history: MAX_HEADER_HISTORY,
            max_block_history: MAX_HEADER_HISTORY,
            default: None,
            max_price: Some(DEFAULT_MAX_PRICE.saturating_to()),
            ignore_price: Some(DEFAULT_IGNORE_PRICE.saturating_to()),
        }
    }
}

impl GasPriceOracleConfig {
    /// Creating a new gpo config with blocks, ignoreprice, maxprice and percentile
    pub fn new(
        blocks: Option<u32>,
        ignore_price: Option<u64>,
        max_price: Option<u64>,
        percentile: Option<u32>,
    ) -> Self {
        Self {
            blocks: blocks.unwrap_or(20),
            percentile: percentile.unwrap_or(60),
            max_header_history: 1024,
            max_block_history: 1024,
            default: None,
            max_price: max_price
                .map(u128::from)
                .or(Some(DEFAULT_MAX_PRICE.saturating_to())),
            ignore_price: ignore_price
                .map(u128::from)
                .or(Some(DEFAULT_IGNORE_PRICE.saturating_to())),
        }
    }
}

/// Calculates a gas price depending on recent blocks.
pub struct GasPriceOracle<C: sov_modules_api::Context> {
    /// The type used to get block and tx info
    provider: Evm<C>,
    /// The config for the oracle
    oracle_config: GasPriceOracleConfig,
    /// The latest calculated price and its block hash
    last_price: Mutex<GasPriceOracleResult>,
    /// Fee history cache with lifetime
    fee_history_cache: Mutex<FeeHistoryCache<C>>,
    /// LedgerDb
    ledger_db: LedgerDB,
}

impl<C: sov_modules_api::Context> GasPriceOracle<C> {
    /// Creates and returns the [GasPriceOracle].
    pub fn new(
        provider: Evm<C>,
        mut oracle_config: GasPriceOracleConfig,
        fee_history_config: FeeHistoryCacheConfig,
        ledger_db: LedgerDB,
    ) -> Self {
        // sanitize the percentile to be less than 100
        if oracle_config.percentile > 100 {
            warn!(prev_percentile = ?oracle_config.percentile, "Invalid configured gas price percentile, assuming 100.");
            oracle_config.percentile = 100;
        }

        let max_header_history = oracle_config.max_header_history as u32;

        let block_cache = BlockCache::new(max_header_history, provider.clone(), ledger_db.clone());
        let fee_history_cache = FeeHistoryCache::new(fee_history_config, block_cache);

        Self {
            provider: provider.clone(),
            oracle_config,
            last_price: Default::default(),
            fee_history_cache: Mutex::new(fee_history_cache),
            ledger_db,
        }
    }

    /// Returns the config for the oracle
    pub fn config(&self) -> &GasPriceOracleConfig {
        &self.oracle_config
    }

    /// Reports the fee history
    pub fn fee_history(
        &self,
        mut block_count: u64,
        newest_block: BlockNumberOrTag,
        reward_percentiles: Option<Vec<f64>>,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> EthResult<FeeHistory> {
        if block_count == 0 {
            return Ok(FeeHistory::default());
        }

        if let Some(percentiles) = &reward_percentiles {
            // Reject invalid inputs before accessing storage or allocating per-block rewards.
            // Equal adjacent values are allowed for compatibility with existing clients.
            if percentiles.len() as u64 > MAX_REWARD_PERCENTILE_COUNT
                || percentiles
                    .iter()
                    .any(|percentile| !(0.0..=100.0).contains(percentile))
                || percentiles.windows(2).any(|pair| pair[0] > pair[1])
            {
                return Err(EthApiError::InvalidRewardPercentiles);
            }
        }

        // See https://github.com/ethereum/go-ethereum/blob/2754b197c935ee63101cbbca2752338246384fec/eth/gasprice/feehistory.go#L218C8-L225
        let max_fee_history = if reward_percentiles.is_none() {
            self.config().max_header_history
        } else {
            self.config().max_block_history
        };

        if block_count > max_fee_history {
            block_count = max_fee_history
        }

        let end_block =
            self.provider
                .block_number_for_id(&newest_block, working_set, &self.ledger_db)?;

        // need to add 1 to the end block to get the correct (inclusive) range
        let end_block_plus_one = end_block + 1;
        // Ensure that we would not be querying outside of genesis
        if end_block_plus_one < block_count {
            block_count = end_block_plus_one;
        }

        // Fetch the headers and ensure we got all of them
        //
        // Treat a request for 1 block as a request for `newest_block..=newest_block`,
        // otherwise `newest_block - 2
        // SAFETY: We ensured that block count is capped
        let start_block = end_block_plus_one - block_count;
        let first_non_genesis = start_block.max(1);
        if first_non_genesis <= end_block {
            self.provider
                .check_if_l2_block_pruned(first_non_genesis, working_set)?;
        }

        // Collect base fees, gas usage ratios and (optionally) reward percentile data
        let mut base_fee_per_gas: Vec<u128> = Vec::new();
        let mut gas_used_ratio: Vec<f64> = Vec::new();
        let mut rewards: Vec<Vec<u128>> = Vec::new();

        let (fee_entries, resolution) = {
            let mut fee_history_cache = self.fee_history_cache.lock();

            (
                fee_history_cache.get_history(start_block, end_block, working_set)?,
                fee_history_cache.resolution(),
            )
        };

        for entry in &fee_entries {
            base_fee_per_gas.push(entry.base_fee_per_gas as u128);
            gas_used_ratio.push(entry.gas_used_ratio);

            if let Some(percentiles) = &reward_percentiles {
                let mut block_rewards = Vec::with_capacity(percentiles.len());
                for &percentile in percentiles.iter() {
                    block_rewards.push(self.approximate_percentile(entry, percentile, resolution));
                }
                rewards.push(block_rewards);
            }
        }
        let last_entry = fee_entries.last().expect("is not empty");
        let spec_id = fork_from_block_number(end_block_plus_one).spec_id;
        base_fee_per_gas.push(
            calculate_next_block_base_fee(
                last_entry.gas_used,
                last_entry.gas_limit,
                last_entry.base_fee_per_gas,
                self.provider.get_chain_config(working_set).base_fee_params,
                spec_id,
            )
            .into(),
        );

        Ok(FeeHistory {
            base_fee_per_gas,
            gas_used_ratio,
            oldest_block: start_block,
            reward: reward_percentiles.map(|_| rewards),
            base_fee_per_blob_gas: Default::default(),
            blob_gas_used_ratio: Default::default(),
        })
    }

    /// Returns the last pruned L2 height, or zero if nothing was pruned.
    fn last_pruned_l2_height(working_set: &mut WorkingSet<C::Storage>) -> EthResult<u64> {
        Ok(working_set
            .get_last_pruned_l2_height()
            .map_err(|error| EthApiError::EvmCustom(error.to_string()))?
            .unwrap_or_default())
    }

    /// Suggests a gas price estimate based on recent blocks, using the configured percentile.
    pub fn suggest_tip_cap(&self, working_set: &mut WorkingSet<C::Storage>) -> EthResult<u128> {
        let header = &self
            .provider
            .get_block_by_number(None, None, working_set, &self.ledger_db)
            .unwrap()
            .unwrap()
            .header;

        let mut last_price = self.last_price.lock();

        // if we have stored a last price, then we check whether or not it was for the same head
        if last_price.block_hash == header.hash {
            return Ok(last_price.price);
        }

        // if all responses are empty, then we can return a maximum of 2*check_block blocks' worth
        // of prices
        //
        // we only return more than check_block blocks' worth of prices if one or more return empty
        // transactions
        let mut current_hash = header.hash;
        let mut results = Vec::new();
        let mut populated_blocks = 0;

        let last_pruned = Self::last_pruned_l2_height(working_set)?;
        let max_blocks = self
            .oracle_config
            .max_block_history
            .saturating_mul(2)
            .min(header.number.saturating_sub(last_pruned));

        for offset in 0..max_blocks {
            let block_values =
                self.get_block_values(current_hash, SAMPLE_NUMBER as usize, working_set);
            let (parent_hash, block_values) = match block_values {
                Ok(Some(block_values)) => block_values,
                // Pruning may have removed blocks since the walk started. Price from the blocks
                // seen so far.
                _ if header.number - offset <= Self::last_pruned_l2_height(working_set)? => break,
                Ok(None) => return Err(EthApiError::HeaderNotFound(current_hash.into())),
                Err(error) => return Err(error),
            };

            if block_values.is_empty() {
                results.push(last_price.price);
            } else {
                results.extend(block_values);
                populated_blocks += 1;
            }

            // break when we have enough populated blocks
            if populated_blocks >= self.oracle_config.blocks {
                break;
            }

            current_hash = parent_hash;
        }

        // sort results then take the configured percentile result
        let mut price = last_price.price;
        if !results.is_empty() {
            results.sort_unstable();
            price = *results
                .get((results.len() - 1) * self.oracle_config.percentile as usize / 100)
                .expect("gas price index is a percent of nonzero array length, so a value always exists; qed");
        }

        // constrain to the max price
        if let Some(max_price) = self.oracle_config.max_price {
            if price > max_price {
                price = max_price;
            }
        }

        *last_price = GasPriceOracleResult {
            block_hash: header.hash,
            price,
        };

        Ok(price)
    }

    /// Get the `limit` lowest effective tip values for the given block. If the oracle has a
    /// configured `ignore_price` threshold, then tip values under that threshold will be ignored
    /// before returning a result.
    ///
    /// If the block cannot be found, then this will return `None`.
    ///
    /// This method also returns the parent hash for the given block.
    fn get_block_values(
        &self,
        block_hash: B256,
        limit: usize,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> EthResult<Option<(B256, Vec<u128>)>> {
        // check the cache (this will hit the disk if the block is not cached)
        let block_hit = {
            let mut cache = self.fee_history_cache.lock();
            cache.block_cache.get_block(block_hash, working_set)?
        };
        let mut block = match block_hit {
            Some(block) => block,
            None => return Ok(None),
        };

        let base_fee_per_gas = block.header().base_fee_per_gas();
        let parent_hash = block.header().parent_hash();
        let beneficiary = block.header().beneficiary();

        // get the transactions (block.transactions is a enum but we only care about the 2nd arm)
        let txs = match &mut block.transactions {
            BlockTransactions::Full(txs) => txs,
            _ => return Ok(None),
        };
        // sort the transactions by ascending effective tip first
        txs.sort_by_cached_key(|tx| {
            if let Some(base_fee) = base_fee_per_gas {
                (*tx).effective_tip_per_gas(base_fee)
            } else {
                Some((*tx).priority_fee_or_price())
            }
        });

        let mut prices = Vec::with_capacity(limit);

        for tx in txs {
            let effective_tip = if let Some(base_fee) = base_fee_per_gas {
                tx.effective_tip_per_gas(base_fee)
            } else {
                Some(tx.priority_fee_or_price())
            };

            // ignore transactions with a tip under the configured threshold
            if let Some(ignore_under) = self.oracle_config.ignore_price {
                if effective_tip < Some(ignore_under) {
                    continue;
                }
            }

            // check if the sender was the coinbase, if so, ignore
            if tx.inner.signer() == beneficiary || tx.inner.signer() == SYSTEM_SIGNER {
                continue;
            }

            // a `None` effective_gas_tip represents a transaction where the max_fee_per_gas is
            // less than the base fee which would be invalid
            prices.push(effective_tip.ok_or(RpcInvalidTransactionError::FeeCapTooLow)?);

            // we have enough entries
            if prices.len() >= limit {
                break;
            }
        }

        Ok(Some((parent_hash, prices)))
    }

    /// Approximates reward at a given percentile for a specific block
    /// Based on the configured resolution
    fn approximate_percentile(
        &self,
        entry: &FeeHistoryEntry,
        requested_percentile: f64,
        resolution: u64,
    ) -> u128 {
        let rounded_percentile =
            (requested_percentile * resolution as f64).round() / resolution as f64;
        let clamped_percentile = rounded_percentile.clamp(0.0, 100.0);

        // Calculate the index in the precomputed rewards array
        let index = (clamped_percentile / (1.0 / resolution as f64)).round() as usize;
        // Fetch the reward from the FeeHistoryEntry
        entry.rewards.get(index).cloned().unwrap_or_default()
    }
}

/// Stores the last result that the oracle returned
#[derive(Debug, Clone)]
pub struct GasPriceOracleResult {
    /// The block hash that the oracle used to calculate the price
    pub block_hash: B256,
    /// The price that the oracle calculated
    pub price: u128,
}

impl Default for GasPriceOracleResult {
    fn default() -> Self {
        Self {
            block_hash: B256::ZERO,
            // Defaults to 0 so that priority fee is low when there are no txs to calculate a median tip
            price: 0_u128,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_consensus::constants::GWEI_TO_WEI;

    use super::*;

    #[test]
    fn max_price_sanity() {
        assert_eq!(DEFAULT_MAX_PRICE, U256::from(500_000_000_000u64));
        assert_eq!(DEFAULT_MAX_PRICE, U256::from(500 * GWEI_TO_WEI))
    }

    #[test]
    fn ignore_price_sanity() {
        assert_eq!(DEFAULT_IGNORE_PRICE, U256::from(2u64));
    }

    fn oracle_with_storage(
        tmpdir: &std::path::Path,
        with_genesis: bool,
    ) -> (
        GasPriceOracle<sov_modules_api::default_context::DefaultContext>,
        WorkingSet<sov_state::ProverStorage>,
    ) {
        use sov_db::rocks_db_config::RocksdbConfig;
        use sov_modules_api::Module;

        let storage = sov_prover_storage_manager::new_orphan_storage(tmpdir).unwrap();
        let mut working_set = WorkingSet::new(storage);
        let evm = Evm::default();
        if with_genesis {
            // Minimal empty-state genesis (`EvmConfig::default` is test-only in citrea-evm).
            let config: citrea_evm::EvmConfig = serde_json::from_value(serde_json::json!({
                "data": [],
                "chain_id": 5655,
                "limit_contract_code_size": null,
                "coinbase": "0x0000000000000000000000000000000000000000",
                "starting_base_fee": 1_000_000_000u64,
                "block_gas_limit": 30_000_000u64,
                "base_fee_params": { "max_change_denominator": 8, "elasticity_multiplier": 2 },
                "timestamp": 0,
                "extra_data": "0x",
                "nonce": 0,
                "difficulty": "0x0",
            }))
            .unwrap();
            evm.genesis(&config, &mut working_set);
            evm.finalize_hook(&[0u8; 32], &mut working_set.accessory_state());
        }
        let ledger_db = LedgerDB::with_config(&RocksdbConfig::new(tmpdir, None, None)).unwrap();
        let oracle = GasPriceOracle::new(
            evm,
            GasPriceOracleConfig::default(),
            FeeHistoryCacheConfig::default(),
            ledger_db,
        );
        (oracle, working_set)
    }

    #[test]
    fn fee_history_rejects_invalid_reward_percentiles_before_storage() {
        // No genesis: any storage read (`block_number_for_id`, history) would panic with
        // "Head block must be set", so an `Err` proves validation runs before storage access.
        let tmpdir = tempfile::tempdir().unwrap();
        let (oracle, mut working_set) = oracle_with_storage(tmpdir.path(), false);

        let cases: &[&[f64]] = &[
            &[101.0],
            &[150.0],
            &[0.0, 150.0],
            &[10.0, 101.0],
            &[-1.0],
            &[-5.0],
            &[-1.0, 50.0],
            &[50.0, 10.0],
            &[f64::NAN],
            &[f64::INFINITY],
            &[0.0, f64::NAN],
            &[0.0; MAX_REWARD_PERCENTILE_COUNT as usize + 1],
        ];
        for percentiles in cases {
            let result = oracle.fee_history(
                1,
                BlockNumberOrTag::Latest,
                Some(percentiles.to_vec()),
                &mut working_set,
            );
            assert!(
                matches!(result, Err(EthApiError::InvalidRewardPercentiles)),
                "percentiles {percentiles:?} not rejected before storage access"
            );
        }
    }

    #[test]
    fn fee_history_accepts_valid_reward_percentiles() {
        let tmpdir = tempfile::tempdir().unwrap();
        let (oracle, mut working_set) = oracle_with_storage(tmpdir.path(), true);

        let cases: &[&[f64]] = &[&[100.0], &[0.0, 50.0, 100.0], &[0.0, 0.0, 100.0], &[]];
        for percentiles in cases {
            let history = oracle
                .fee_history(
                    1,
                    BlockNumberOrTag::Latest,
                    Some(percentiles.to_vec()),
                    &mut working_set,
                )
                .unwrap_or_else(|e| panic!("percentiles {percentiles:?} rejected: {e:?}"));
            let reward = history.reward.unwrap();
            assert_eq!(reward.len(), 1);
            assert_eq!(reward[0].len(), percentiles.len());
        }
    }
}
