use alloy_primitives::{B256, KECCAK256_EMPTY, U256};
use sov_modules_api::{SpecId, StateMapAccessor};

use super::db::EvmDb;
use super::state_writes::{AccountWrite, StateWrites};
use super::stored_bytecode::StoredBytecode;
use super::AccountInfo as DbAccountInfo;

impl<C: sov_modules_api::Context> EvmDb<'_, C> {
    /// Commits a transaction's writes.
    ///
    /// Accounts are committed in address order and slots in key order: new accounts get their
    /// index in that order, so nodes must agree on it to reach the same state root.
    pub(crate) fn commit(&mut self, writes: &StateWrites) {
        for account in &writes.accounts {
            self.commit_account(account);
        }
    }

    fn commit_account(&mut self, account: &AccountWrite) {
        let address = account.address;
        if account.destroyed {
            if self.citrea_spec >= SpecId::Pomelo {
                // EIP-6780: an account is only destroyed when it was also created in this
                // transaction. A prefunded address already has an index and is cleared in place
                // instead.
                //
                // Any cBTC in the contract before selfdestruct is sent to some beneficiary.
                // Any cBTC sent after selfdestruct is lost (matches Ethereum behavior).
                self.evm.account_clear_if_exists(&address, self.working_set);
            } else if self.citrea_spec >= SpecId::TangeloSelfdestructFix {
                // Preserve the historical tombstone allocation before Pomelo.
                let info = DbAccountInfo::default();
                self.evm.account_set(&address, &info, self.working_set);
            }
            // As we only deal with post-cancun spec, storage couldn't have been
            // set before for a selfdestructed account (it was just created).
            return;
        }

        let prev_info = self.evm.account_info(&address, self.working_set);

        if let Some(code) = &account.new_code {
            // Only store code an account did not already have. Probing `offchain_code` for
            // presence instead would be a read of unauthenticated state -- in the circuit its
            // answer is a raw witness hint -- and it would seed the offchain cache with that
            // answer, so the later verified read in `code_by_hash` would be served from cache
            // and skip verification entirely. `prev_info` comes from the JMT, so comparing
            // against it decides the same question without reading offchain state at all.
            //
            // The value written here is always canonical: the EVM derives it in-circuit, either
            // from the deploy output or as an EIP-7702 designator. That is what makes it safe
            // to write over an existing entry when the same code is deployed twice.
            if !code.is_empty()
                && prev_info.as_ref().and_then(|info| info.code_hash) != Some(account.code_hash)
            {
                self.evm.offchain_code.set(
                    &account.code_hash,
                    &StoredBytecode::from_runtime(code),
                    &mut self.working_set.offchain_state(),
                );
            }
        }

        // Before Pomelo every loaded slot is written back, read-only ones included.
        let only_commit_changed_storage = self.citrea_spec >= SpecId::Pomelo;
        // Slots are sorted by key: insert to StateVec keys must sorted -- or else nodes will
        // have different state roots.
        for (key, value, changed) in &account.storage {
            if only_commit_changed_storage && !changed {
                continue;
            }
            self.evm.storage_set(&address, key, value, self.working_set);
        }

        let is_eip161_fork_fix_enabled = self.citrea_spec >= SpecId::Pomelo;
        let should_skip_empty_account_creation =
            is_eip161_fork_fix_enabled && prev_info.is_none() && account.is_empty();

        if !should_skip_empty_account_creation
            && prev_info.as_ref().is_none_or(|prev_info| {
                check_account_info_changed(
                    prev_info,
                    account.balance,
                    account.nonce,
                    account.code_hash,
                )
            })
        {
            let info = DbAccountInfo {
                balance: account.balance,
                nonce: account.nonce,
                code_hash: (account.code_hash != KECCAK256_EMPTY).then_some(account.code_hash),
            };
            self.evm.account_set(&address, &info, self.working_set)
        }
    }
}

/// Compares the stored account with the new values. An EOA's stored code hash is `None` while
/// the EVM's is the empty code hash, so a touched EOA always reads as changed and is rewritten
/// with the same value. That rewrite is part of historical behaviour and is kept.
fn check_account_info_changed(
    old: &DbAccountInfo,
    balance: U256,
    nonce: u64,
    code_hash: B256,
) -> bool {
    old.balance != balance || old.code_hash != Some(code_hash) || old.nonce != nonce
}
