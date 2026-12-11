use std::cell::RefCell;

use alloy_consensus::Transaction;
use alloy_eips::Typed2718;
use alloy_primitives::{keccak256, U256};
use alloy_sol_types::SolCall;
use evm2::evm::Db;
use evm2::registry::{HandlerError, HandlerResult};
use evm2::{ExecutionConfig, TxResult};
use reth_ethereum_primitives::TransactionSigned;
use reth_primitives_traits::Recovered;
use short_header_proof_provider::{ShortHeaderProofProviderError, SHORT_HEADER_PROOF_PROVIDER};
use sov_modules_api::{native_error, native_trace, L2BlockModuleCallError, WorkingSet};
#[cfg(feature = "native")]
use tracing::trace_span;

use super::conversions::to_evm_tx;
use super::db::SharedEvmDb;
use super::env::{BlockEnv, CfgEnv};
use super::handler::{
    citrea_precompiles, citrea_tx_registry, install_citrea_crypto, CitreaEvmExt, CitreaTypes,
    NotEnoughFundsForL1Fee,
};
use super::l1_fee::L1FeeTracker;
use super::state_writes::StateWrites;
use super::system_contracts::BitcoinLightClientContract;
use super::BITCOIN_LIGHT_CLIENT_CONTRACT_ADDRESS;
use crate::{Evm, EvmDb, SYSTEM_SIGNER};

/// Result of executing one transaction.
pub(crate) type CitreaTxResult = TxResult<CitreaTypes>;

/// An EVM over Citrea's database for one block, or one RPC simulation.
pub(crate) struct CitreaEvm<'r, 'a, C: sov_modules_api::Context> {
    pub(crate) evm: evm2::Evm<'r, CitreaTypes>,
    pub(crate) db: &'r RefCell<EvmDb<'a, C>>,
}

impl<'r, 'a, C: sov_modules_api::Context> CitreaEvm<'r, 'a, C> {
    /// Creates an EVM that reads from `db`.
    pub(crate) fn new(
        db: &'r RefCell<EvmDb<'a, C>>,
        block_env: &BlockEnv,
        cfg_env: &CfgEnv,
        l1_fee_rate: u128,
    ) -> Self {
        let citrea_spec = db.borrow().citrea_spec;
        let evm = build_evm(
            Db::new(SharedEvmDb(db)),
            block_env,
            cfg_env,
            l1_fee_rate,
            citrea_spec,
        );
        Self { evm, db }
    }

    /// Runs a single transaction and returns its result, including the state it writes, without
    /// committing it.
    pub(crate) fn transact(
        &mut self,
        tx: &Recovered<TransactionSigned>,
    ) -> HandlerResult<CitreaTxResult> {
        let tx = to_evm_tx(tx);
        let result = self.evm.transact(&tx).map(evm2::evm::ExecutedTx::discard);
        self.forget_reads();
        result
    }

    /// Commits a transaction's writes to the database.
    pub(crate) fn commit(&mut self, writes: &StateWrites) {
        self.db.borrow_mut().commit(writes)
    }

    /// Drops the accounts and slots the EVM cached from the database, so the next transaction
    /// reads the state as committed. Code and block hashes cannot change and stay cached.
    pub(crate) fn forget_reads(&mut self) {
        let cache = &mut self.evm.overlay_db_mut().cache;
        cache.accounts.clear();
        cache.storage.clear();
    }
}

/// Returns Citrea's EVM over `database`, with the L1 fee tracker installed.
pub(crate) fn build_evm<'r>(
    database: impl evm2::evm::DynDatabase + 'r,
    block_env: &BlockEnv,
    cfg_env: &CfgEnv,
    l1_fee_rate: u128,
    citrea_spec: sov_modules_api::SpecId,
) -> evm2::Evm<'r, CitreaTypes> {
    install_citrea_crypto();
    let spec = cfg_env.spec;
    let config = ExecutionConfig::<CitreaTypes>::for_spec_and_version(spec, cfg_env.version());
    let mut evm = evm2::Evm::new_with_execution_config_and_ext(
        config,
        spec,
        block_env.to_evm2(),
        citrea_tx_registry(spec),
        database,
        citrea_precompiles(spec),
        CitreaEvmExt {
            l1_fee_rate,
            citrea_spec,
            ..Default::default()
        },
    );
    evm.set_inspector(L1FeeTracker);
    evm
}

/// Maps a transaction the EVM rejects to the block error.
pub(crate) fn to_block_error(error: &HandlerError) -> L2BlockModuleCallError {
    if error.external_ref::<NotEnoughFundsForL1Fee>().is_some() {
        return L2BlockModuleCallError::EvmNotEnoughFundsForL1Fee;
    }
    L2BlockModuleCallError::EvmTransactionExecutionError(error_message(error))
}

/// Describes a rejected transaction the way revm did, so node logs and errors keep their wording.
fn error_message(error: &HandlerError) -> String {
    match error {
        HandlerError::Database(_) | HandlerError::Fatal(_) | HandlerError::External(_) => {
            error.to_string()
        }
        HandlerError::InvalidNonce { expected, got } if got > expected => {
            format!("transaction validation error: nonce {got} too high, expected {expected}")
        }
        HandlerError::InvalidNonce { expected, got } => {
            format!("transaction validation error: nonce {got} too low, expected {expected}")
        }
        error => format!("transaction validation error: {error}"),
    }
}

/// Will fail on the first error.
/// Rendering the l2 block invalid
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_multiple_tx<C: sov_modules_api::Context>(
    db: EvmDb<C>,
    block_env: &BlockEnv,
    txs: &[Recovered<TransactionSigned>],
    config_env: &CfgEnv,
    l1_fee_rate: u128,
    prev_gas_used: u64,
    l2_height: u64,
    should_be_end_of_sys_txs: &mut bool,
) -> Result<Vec<CitreaTxResult>, L2BlockModuleCallError> {
    if txs.is_empty() {
        return Ok(vec![]);
    }

    let block_gas_limit: u64 = block_env.gas_limit;

    let mut cumulative_gas_used = prev_gas_used;

    let db = RefCell::new(db);
    let mut evm = CitreaEvm::new(&db, block_env, config_env, l1_fee_rate);

    let mut tx_results = Vec::with_capacity(txs.len());

    for (_i, tx) in txs.iter().enumerate() {
        #[cfg(feature = "native")]
        let _span =
            trace_span!("Processing tx", i = _i, signer = %tx.signer(), tx_hash = %tx.hash())
                .entered();

        if tx.signer() == SYSTEM_SIGNER {
            if *should_be_end_of_sys_txs {
                native_error!("System transaction found after user txs");
                return Err(L2BlockModuleCallError::EvmSystemTransactionPlacedAfterUserTx);
            }

            verify_system_tx(&mut db.borrow_mut(), tx, l2_height)?;
        } else {
            // Set to true as soon as a user tx is found
            // If a sys tx is encountered after a user tx it is an error
            *should_be_end_of_sys_txs = true;
        }

        // if tx is eip4844 error out
        if tx.is_eip4844() {
            native_error!("EIP-4844 transaction is not supported");
            return Err(L2BlockModuleCallError::EvmTxTypeNotSupported(
                "EIP-4844".to_string(),
            ));
        }

        let result = evm.transact(tx).map_err(|e| {
            native_error!("Invalid tx {}. Error: {}", tx.hash(), e);
            to_block_error(&e)
        })?;

        if !*should_be_end_of_sys_txs && !result.is_success() {
            native_error!("System transaction not successful. Result: {:?}", result);
            return Err(L2BlockModuleCallError::EvmSystemTransactionNotSuccessful);
        }

        // Check if the transaction used more gas than the available block gas limit
        if cumulative_gas_used + result.tx_gas_used() > block_gas_limit {
            native_error!("Gas used exceeds block gas limit");
            return Err(L2BlockModuleCallError::EvmGasUsedExceedsBlockGasLimit {
                cumulative_gas: cumulative_gas_used,
                tx_gas_used: result.tx_gas_used(),
                block_gas_limit,
            });
        }

        native_trace!("Committing tx to DB");
        evm.commit(&result.ext.writes);
        cumulative_gas_used += result.tx_gas_used();

        tx_results.push(result);
    }

    Ok(tx_results)
}

fn verify_system_tx<C: sov_modules_api::Context>(
    db: &mut EvmDb<C>,
    tx: &Recovered<TransactionSigned>,
    l2_height: u64,
) -> Result<(), L2BlockModuleCallError> {
    let function_selector: [u8; 4] = tx
        .input()
        .get(0..4)
        .ok_or(L2BlockModuleCallError::EvmSystemTxParseError)?
        .try_into()
        .map_err(|_| L2BlockModuleCallError::EvmSystemTxParseError)?;

    if function_selector == BitcoinLightClientContract::setBlockInfoCall::SELECTOR {
        let call = BitcoinLightClientContract::setBlockInfoCall::abi_decode_validate(tx.input())
            .map_err(|_| L2BlockModuleCallError::EvmSystemTxParseError)?;

        let l1_block_hash = call._blockHash;
        let txs_commitment = call._witnessRoot;
        let coinbase_depth = call
            ._coinbaseDepth
            .try_into()
            .map_err(|_| L2BlockModuleCallError::EvmSystemTxParseError)?;

        let (last_l1_height, prev_hash) =
            get_last_l1_height_and_hash_in_light_client::<C>(db.evm, db.working_set);

        // counter intuitively the contract stores next block height (expected on setBlockInfo)
        let next_l1_height: u64 = last_l1_height.to::<u64>();

        let shp_provider = SHORT_HEADER_PROOF_PROVIDER
            .get()
            .expect("Short header proof provider not set");
        match shp_provider.get_and_verify_short_header_proof_by_l1_hash(
            l1_block_hash.0,
            prev_hash.to_be_bytes(),
            next_l1_height,
            txs_commitment.0,
            coinbase_depth,
            l2_height,
        ) {
            Ok(true) => return Ok(()),
            Ok(false) => {
                // Failed to verify shp
                return Err(L2BlockModuleCallError::ShortHeaderProofVerificationError);
            }
            Err(ShortHeaderProofProviderError::ShortHeaderProofNotFound) => {
                return Err(L2BlockModuleCallError::ShortHeaderProofNotFound);
            }
            Err(ShortHeaderProofProviderError::VectorAllocationFailed(e)) => {
                return Err(L2BlockModuleCallError::ShortHeaderProofAllocationError(e));
            }
        }
    }

    // TODO: should we check for other system txs?

    Ok(())
}

/// Returns the last set l1 block height in bitcoin light client contract
pub fn get_last_l1_height_in_light_client<C: sov_modules_api::Context>(
    evm: &Evm<C>,
    working_set: &mut WorkingSet<C::Storage>,
) -> Option<U256> {
    evm.storage_get(
        &BITCOIN_LIGHT_CLIENT_CONTRACT_ADDRESS,
        &U256::ZERO,
        working_set,
    )
    .map(|v| v.saturating_sub(U256::from(1u64)))
}

/// Returns the last set l1 block height with its corresponding l1 block hash in bitcoin light client contract
/// If the hash is not set, it returns a zero hash as it should be since in evm if a storage key is not set, it defaults to zero
pub fn get_last_l1_height_and_hash_in_light_client<C: sov_modules_api::Context>(
    evm: &Evm<C>,
    working_set: &mut WorkingSet<C::Storage>,
) -> (U256, U256) {
    let last_l1_height_in_contract = evm
        .storage_get(
            &BITCOIN_LIGHT_CLIENT_CONTRACT_ADDRESS,
            &U256::ZERO,
            working_set,
        )
        .unwrap_or(U256::ZERO);
    let mut bytes = [0u8; 64];
    bytes[0..32].copy_from_slice(
        &(last_l1_height_in_contract.saturating_sub(U256::from(1u64))).to_be_bytes::<32>(),
    );
    // counter intuitively the contract stores next block height (expected on setBlockInfo)
    bytes[32..64].copy_from_slice(&U256::from(1).to_be_bytes::<32>());
    let last_l1_hash = evm
        .storage_get(
            &BITCOIN_LIGHT_CLIENT_CONTRACT_ADDRESS,
            &keccak256(bytes).into(),
            working_set,
        )
        // If the hash is not set, we return a zero hash as it should be in since in evm if a storage key is not set, it defaults to zero
        .unwrap_or_default();

    (last_l1_height_in_contract, last_l1_hash)
}
