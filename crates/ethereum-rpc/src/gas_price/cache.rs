use alloy_network::AnyTransactionReceipt;
use alloy_primitives::B256;
use alloy_rpc_types::{BlockId, BlockNumberOrTag};
use alloy_rpc_types_eth::Block as AlloyRpcBlock;
use alloy_serde::WithOtherFields;
use reth_rpc_eth_types::{EthApiError, EthResult};
use schnellru::{ByLength, LruMap};
use sov_db::ledger_db::LedgerDB;
use sov_modules_api::WorkingSet;

/// Cache for gas oracle
pub struct BlockCache<C: sov_modules_api::Context> {
    number_to_hash: LruMap<u64, B256, ByLength>, // Number -> hash mapping
    cache: LruMap<B256, WithOtherFields<AlloyRpcBlock>, ByLength>,
    provider: citrea_evm::Evm<C>,
    ledger_db: LedgerDB,
}

impl<C: sov_modules_api::Context> BlockCache<C> {
    pub fn new(max_size: u32, provider: citrea_evm::Evm<C>, ledger_db: LedgerDB) -> Self {
        Self {
            number_to_hash: LruMap::new(ByLength::new(max_size)),
            cache: LruMap::new(ByLength::new(max_size)),
            provider,
            ledger_db,
        }
    }

    /// Gets block from cache or from provider
    #[allow(unused)]
    pub fn get_block(
        &mut self,
        block_hash: B256,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> EthResult<Option<WithOtherFields<AlloyRpcBlock>>> {
        // Check if block is in cache
        if let Some(block) = self.cache.get(&block_hash) {
            // Even though block is in cache, ask number_to_hash to keep it in sync
            let number = block.header.number;
            self.number_to_hash.get(&number);
            return Ok(Some(block.clone()));
        }

        // Get block from provider
        let block = self
            .provider
            .get_block_by_hash(block_hash, Some(true), working_set, &self.ledger_db)
            .map_err(EthApiError::other)?;

        // Add block to cache if it exists
        if let Some(block) = &block {
            let number = block.header.number;

            self.number_to_hash.insert(number, block_hash);
            self.cache.insert(block_hash, block.clone());
        }

        Ok(block)
    }

    /// Gets block from cache or from provider by block number
    pub fn get_block_by_number(
        &mut self,
        block_number: u64,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> EthResult<Option<WithOtherFields<AlloyRpcBlock>>> {
        // Check if block is in cache
        if let Some(block) = self
            .number_to_hash
            .get(&block_number)
            .and_then(|hash| self.cache.get(hash))
        {
            return Ok(Some(block.clone()));
        }

        // Get block from provider
        let block = self
            .provider
            .get_block_by_number(
                Some(BlockNumberOrTag::Number(block_number)),
                Some(true),
                working_set,
                &self.ledger_db,
            )
            .map_err(EthApiError::other)?;

        // Add block to cache if it exists
        if let Some(block) = &block {
            let number = block.header.number;
            let hash = block.header.hash;

            self.number_to_hash.insert(number, hash);
            self.cache.insert(hash, block.clone());
        }

        Ok(block)
    }

    pub fn get_block_with_receipts(
        &mut self,
        block_number: u64,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> EthResult<Option<(WithOtherFields<AlloyRpcBlock>, Vec<AnyTransactionReceipt>)>> {
        let Some(block) = self.get_block_by_number(block_number, working_set)? else {
            return Ok(None);
        };
        let receipts = self
            .provider
            .get_block_receipts(BlockId::number(block_number), working_set, &self.ledger_db)
            .map_err(EthApiError::other)?
            .ok_or_else(|| EthApiError::ReceiptsNotFound(BlockId::number(block_number)))?;
        Ok(Some((block, receipts)))
    }
}
