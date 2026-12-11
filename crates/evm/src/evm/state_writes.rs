//! The state a transaction writes, in the form Citrea commits it.
//!
//! Citrea's commit rules (`db_commit.rs`) predate evm2 and decide which accounts and slots reach
//! the state tree. They were written against revm's post-transaction state: every account the
//! transaction touched, with every storage slot it loaded, before any EIP-161 cleanup. evm2
//! finalizes a transaction by deleting touched empty accounts and wiping destroyed ones, so that
//! view is captured here, at settlement, before finalization.

use alloy_primitives::{Address, B256, U256};
use evm2::bytecode::Bytecode;
use evm2::evm::State;
use evm2::DatabaseError;

/// The writes of one transaction, accounts sorted by address.
#[derive(Clone, Debug, Default)]
pub struct StateWrites {
    pub(crate) accounts: Vec<AccountWrite>,
}

/// The post-transaction state of one touched account.
#[derive(Clone, Debug)]
pub(crate) struct AccountWrite {
    pub(crate) address: Address,
    /// Created and self-destructed in the transaction (EIP-6780).
    pub(crate) destroyed: bool,
    /// Balance, nonce and code hash. An account that does not exist reads as empty.
    pub(crate) balance: U256,
    pub(crate) nonce: u64,
    pub(crate) code_hash: B256,
    /// The account's code when it differs from the code at the start of the transaction.
    pub(crate) new_code: Option<Bytecode>,
    /// Every storage slot the transaction loaded, sorted by key: `(key, value, changed)`.
    pub(crate) storage: Vec<(U256, U256, bool)>,
}

impl AccountWrite {
    /// Returns whether the account is empty under EIP-161.
    pub(crate) fn is_empty(&self) -> bool {
        self.balance.is_zero()
            && self.nonce == 0
            && self.code_hash == alloy_primitives::KECCAK256_EMPTY
    }
}

impl StateWrites {
    /// Captures the touched accounts of the transaction executed so far.
    pub(crate) fn collect(state: &mut State<'_>) -> Result<Self, DatabaseError> {
        let mut loaded: Vec<(Address, Vec<U256>)> = state
            .loaded_accounts()
            .map(|(address, keys)| (*address, keys.copied().collect()))
            .collect();
        loaded.sort_unstable_by_key(|(address, _)| *address);

        let mut accounts = Vec::new();
        for (address, mut keys) in loaded {
            let (destroyed, balance, nonce, code_hash, original_code_hash) = {
                let account = state.account(&address)?;
                if !account.is_touched() {
                    continue;
                }
                let original_code_hash = account
                    .original()
                    .map_or(alloy_primitives::KECCAK256_EMPTY, |info| info.code_hash);
                match account.get() {
                    Some(info) => (
                        account.is_destructed(),
                        info.balance,
                        info.nonce,
                        info.code_hash,
                        original_code_hash,
                    ),
                    None => (
                        account.is_destructed(),
                        U256::ZERO,
                        0,
                        alloy_primitives::KECCAK256_EMPTY,
                        original_code_hash,
                    ),
                }
            };

            if destroyed {
                accounts.push(AccountWrite {
                    address,
                    destroyed,
                    balance,
                    nonce,
                    code_hash,
                    new_code: None,
                    storage: Vec::new(),
                });
                continue;
            }

            let new_code = if code_hash != original_code_hash {
                Some(state.account(&address)?.load_code()?)
            } else {
                None
            };

            keys.sort_unstable();
            let mut storage = Vec::with_capacity(keys.len());
            for key in keys {
                let slot = state.storage_slot(&address, key)?;
                let (value, original) = (slot.current(), slot.original());
                storage.push((key, value, value != original));
            }

            accounts.push(AccountWrite {
                address,
                destroyed,
                balance,
                nonce,
                code_hash,
                new_code,
                storage,
            });
        }
        Ok(Self { accounts })
    }
}

#[cfg(test)]
impl AccountWrite {
    /// A touched account that ends the transaction empty: one that does not exist, or one that
    /// existed and was emptied.
    pub(crate) fn empty(address: Address) -> Self {
        let empty_nonce = 0;
        Self::touched(
            address,
            U256::ZERO,
            empty_nonce,
            alloy_primitives::KECCAK256_EMPTY,
        )
    }

    /// A touched account with the given info and no storage.
    pub(crate) fn touched(address: Address, balance: U256, nonce: u64, code_hash: B256) -> Self {
        Self {
            address,
            destroyed: false,
            balance,
            nonce,
            code_hash,
            new_code: None,
            storage: Vec::new(),
        }
    }

    /// An account created and self-destructed in the transaction.
    pub(crate) fn destroyed(address: Address) -> Self {
        Self {
            destroyed: true,
            ..Self::empty(address)
        }
    }

    /// Adds a loaded slot. Keep keys ascending.
    pub(crate) fn with_slot(mut self, key: U256, original: U256, value: U256) -> Self {
        self.storage.push((key, value, value != original));
        self
    }

    /// Sets new code, as a deployment does.
    pub(crate) fn with_new_code(mut self, code: Bytecode) -> Self {
        self.code_hash = code.hash_slow();
        self.new_code = Some(code);
        self
    }
}

#[cfg(test)]
impl FromIterator<AccountWrite> for StateWrites {
    fn from_iter<I: IntoIterator<Item = AccountWrite>>(iter: I) -> Self {
        let mut accounts: Vec<_> = iter.into_iter().collect();
        accounts.sort_unstable_by_key(|account| account.address);
        Self { accounts }
    }
}
