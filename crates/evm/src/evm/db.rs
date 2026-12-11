use core::error::Error;
use std::cell::RefCell;
#[cfg(feature = "native")]
use std::collections::HashMap;

use alloy_primitives::{keccak256, Address, B256, KECCAK256_EMPTY, U256};
use evm2::bytecode::Bytecode;
use sov_modules_api::{SpecId, StateMapAccessor, WorkingSet};

use super::stored_bytecode::StoredBytecode;
use super::AccountInfo;
use crate::Evm;

// infallible
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum DBError {
    CodeHashMismatch,
    MalformedCode,
    UnknownCodeHash,
}

impl Error for DBError {}

impl std::fmt::Display for DBError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CodeHashMismatch => {
                write!(f, "Code does not match provided hash")
            }
            Self::MalformedCode => {
                write!(f, "Stored code is malformed")
            }
            Self::UnknownCodeHash => {
                write!(f, "Code hash is unknown")
            }
        }
    }
}

/// Checks that the original bytes hash to `code_hash` and that recomputing the stored
/// representation reproduces its padding, length, jump table, and EIP-7702 delegation target.
fn verify_code(code_hash: B256, code: &StoredBytecode) -> Result<(), DBError> {
    let committed = code.committed_bytes().ok_or(DBError::MalformedCode)?;
    if keccak256(&committed) != code_hash {
        return Err(DBError::CodeHashMismatch);
    }

    let analyzed = Bytecode::new_raw_checked(committed).map_err(|_| DBError::MalformedCode)?;
    if StoredBytecode::from_runtime(&analyzed) != *code {
        return Err(DBError::MalformedCode);
    }

    Ok(())
}

pub(crate) struct EvmDb<'a, C: sov_modules_api::Context> {
    pub(crate) evm: &'a Evm<C>,
    pub(crate) working_set: &'a mut WorkingSet<C::Storage>,
    pub(crate) citrea_spec: SpecId,
}

impl<'a, C: sov_modules_api::Context> EvmDb<'a, C> {
    pub(crate) fn new(
        evm: &'a Evm<C>,
        working_set: &'a mut WorkingSet<C::Storage>,
        citrea_spec: SpecId,
    ) -> Self {
        Self {
            evm,
            working_set,
            citrea_spec,
        }
    }

    #[cfg(feature = "native")]
    pub(crate) fn override_block_hash(&mut self, number: u64, hash: B256) {
        self.evm.blockhash_set(number, &hash, self.working_set);
    }

    #[cfg(feature = "native")]
    pub(crate) fn override_account(&mut self, account: &Address, info: AccountInfo) {
        self.evm.account_set(account, &info, self.working_set);
    }

    #[cfg(feature = "native")]
    pub(crate) fn override_set_account_storage(
        &mut self,
        account: &Address,
        state_diff: HashMap<B256, B256, alloy_primitives::map::FbBuildHasher<32>>,
    ) {
        for (slot, value) in state_diff {
            self.evm.storage_set(
                account,
                &slot.into(),
                &U256::from_be_bytes(value.0),
                self.working_set,
            );
        }
    }
}

impl<C: sov_modules_api::Context> Evm<C> {
    /// Loads contract bytecode by hash and converts it to the EVM's runtime format.
    pub fn get_bytecode(
        &self,
        code_hash: &B256,
        working_set: &mut WorkingSet<C::Storage>,
    ) -> Result<Option<Bytecode>, DBError> {
        self.offchain_code
            .get_with_verification_on_no_cache(
                code_hash,
                |val| {
                    val.as_ref()
                        .map_or(Ok(()), |code| verify_code(*code_hash, code))
                },
                &mut working_set.offchain_state(),
            )?
            .map(|code| code.to_runtime().map_err(|_| DBError::MalformedCode))
            .transpose()
    }
}

impl<C: sov_modules_api::Context> EvmDb<'_, C> {
    /// Returns the account at `address`, or `None` if the database has no account there.
    pub(crate) fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        self.evm.account_info(address, self.working_set)
    }

    pub(crate) fn code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, DBError> {
        self.evm
            .get_bytecode(code_hash, self.working_set)?
            .ok_or(DBError::UnknownCodeHash)
    }

    fn storage(&mut self, address: &Address, index: &U256) -> U256 {
        self.evm
            .storage_get(address, index, self.working_set)
            .unwrap_or_default()
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        // The EVM only asks for the last 256 blocks, which are always stored.
        self.evm
            .blockhash_get(number, self.working_set)
            .expect("Block hash does not exist for range checked by the EVM")
    }
}

/// An [`EvmDb`] the EVM reads from while the executor keeps access to it.
///
/// The executor commits each transaction to the database between transactions, while the EVM
/// holds this handle. The two never borrow the database at the same time.
pub(crate) struct SharedEvmDb<'r, 'a, C: sov_modules_api::Context>(
    pub(crate) &'r RefCell<EvmDb<'a, C>>,
);

impl<C: sov_modules_api::Context> evm2::evm::Database for EvmDb<'_, C> {
    type Error = DBError;

    fn get_account(
        &mut self,
        address: &Address,
    ) -> Result<Option<evm2::evm::AccountInfo>, Self::Error> {
        Ok(self.basic(address).map(Into::into))
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        self.code_by_hash(code_hash)
    }

    fn get_storage(&mut self, address: &Address, key: &U256) -> Result<U256, Self::Error> {
        Ok(self.storage(address, key))
    }

    fn get_block_hash(&mut self, number: &U256) -> Result<B256, Self::Error> {
        Ok(self.block_hash(number.saturating_to()))
    }
}

impl<C: sov_modules_api::Context> evm2::evm::Database for SharedEvmDb<'_, '_, C> {
    type Error = DBError;

    fn get_account(
        &mut self,
        address: &Address,
    ) -> Result<Option<evm2::evm::AccountInfo>, Self::Error> {
        Ok(self.0.borrow_mut().basic(address).map(Into::into))
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        self.0.borrow_mut().code_by_hash(code_hash)
    }

    fn get_storage(&mut self, address: &Address, key: &U256) -> Result<U256, Self::Error> {
        Ok(self.0.borrow_mut().storage(address, key))
    }

    fn get_block_hash(&mut self, number: &U256) -> Result<B256, Self::Error> {
        Ok(self.0.borrow_mut().block_hash(number.saturating_to()))
    }
}

impl From<AccountInfo> for evm2::evm::AccountInfo {
    fn from(info: AccountInfo) -> Self {
        Self::new(
            info.balance,
            info.nonce,
            info.code_hash.unwrap_or(KECCAK256_EMPTY),
            None,
        )
    }
}

#[cfg(feature = "native")]
impl From<DBError> for reth_rpc_eth_types::error::EthApiError {
    fn from(_value: DBError) -> Self {
        reth_rpc_eth_types::error::EthApiError::InternalEthError
    }
}
