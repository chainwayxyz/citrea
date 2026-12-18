//! L1 data fee: the size of the state diff a transaction writes to the DA layer.
//!
//! Citrea charges each transaction for the accounts and storage slots it changes. The rules were
//! defined against revm 21's journal, so historical transactions must keep the exact same diff
//! size, or their fees, balances and state roots change. A full node replays those transactions on
//! sync, so the rules below cannot change without a fork.
//!
//! # What is charged
//!
//! An account is charged as changed ("account info") when, in a part of the transaction that was
//! not reverted:
//!
//! - it is the transaction's sender;
//! - its nonce went up (sender, `CREATE`/`CREATE2` creators, EIP-7702 authorities);
//! - its code changed (deployments, EIP-7702 delegations);
//! - it was created by `CREATE`/`CREATE2` or a create transaction;
//! - it sent or received a non-zero value in a `CALL`, `CALLCODE` or create, including a call
//!   that moves value from an account to itself (revm 21 journaled those; see
//!   [`L1FeeTracker`]);
//! - it is the target of a `SELFDESTRUCT`, with the two rules revm journals differently:
//!   - an account created earlier in the transaction (EIP-6780) charges its target only on its
//!     first self-destruct, and only when that moved a non-zero balance to another address;
//!   - any other account charges both itself and the target when the target is another address,
//!     even with a zero balance;
//! - it is an EIP-7702 authority whose final code matches one of its authorizations (see
//!   [`calc_diff_size`]).
//!
//! A storage slot is charged when an `SSTORE` changed its value, even if a later `SSTORE` restored
//! it. Fee payments (gas, base fee vault, L1 fee vault) are not charged.
//!
//! evm2 keeps an undo journal of account snapshots, not revm's typed events, so value transfers,
//! creations and self-destructs are recorded per frame by [`L1FeeTracker`] and dropped when their
//! frame fails. Nonce, code and storage changes are read from the transaction state at settlement:
//! nonces only go up within a transaction, so a higher nonce means a surviving bump, and evm2
//! journals a storage write exactly when it changes the slot's value, like revm.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256};
use evm2::evm::JournalEntry;
use evm2::interpreter::{Interpreter, Message, MessageKind, MessageResult};
use evm2::{DatabaseError, Evm, Inspector, InspectorConfig};
use sov_modules_api::native_debug;

use super::handler::CitreaTypes;

/// 4 bytes of prefix ("E/i/") + 20 bytes of address = 24 bytes
const ACCOUNT_IDX_KEY_SIZE: usize = 24;

/// Account index is 64 bit integer
const ACCOUNT_IDX_SIZE: usize = 8;

/// Eoa size is reduced because code_hash for eoas are None on state diff, converted to empty Keccak internally for evm operations
const DB_ACCOUNT_SIZE_EOA: usize = 41;
const DB_ACCOUNT_SIZE_CONTRACT: usize = 73;

/// 4 bytes of prefix ("E/a/") + 8 bytes of account id = 12 bytes
const DB_ACCOUNT_KEY_SIZE: usize = 12;

/// 4 bytes of prefix ("E/s/") + 32 bytes of storage hash = 36 bytes
const STORAGE_KEY_SIZE: usize = 36;

/// Storage value is 32 bytes
const STORAGE_VALUE_SIZE: usize = 32;

/// We write data to da besides account and code data like block hashes, pending transactions and some other state variables that are in modules: evm, l2_block_rule_enforcer and sov_accounts
/// The L1 fee overhead is to compensate for the data written to da that is not accounted for in the diff size
/// It is calculated by measuring the state diff we write to da in a single batch every 10 minutes which is about 300 l2 blocks
/// The full calculation can be found here: https://github.com/chainwayxyz/citrea/blob/erce/l1-fee-overhead-calculations/l1_fee_overhead.md
pub const L1_FEE_OVERHEAD: usize = 2;

/// The brotli average compression ratio (compressed size / uncompressed size) was calculated by measuring the size of state diffs of batches before and after brotli compression.
/// calculated diff size * BROTLI_COMPRESSION_PERCENTAGE/100 gives the estimated size of the state diff that is written to the da.
pub const BROTLI_COMPRESSION_PERCENTAGE: usize = 48;

/// We want to charge the user for the amount of data written as fairly as possible, the problem is at the time of when we write batch proof to the da we cannot know the exact state diff
/// So we calculate the state diff created by a single transaction and use that to charge user
/// However at the time of the batch proof some state diffs will be merged and some users will be overcharged.
/// To tackle this we calculated statistics on the ratio between the merged state diff and unique changes vs total changes
/*
Let's consider a batch of 1 block with the following transactions:

    Block 1:
        Transaction 1: Account A transfers balance to Account C
        Transaction 2: Account B transfers balance to Account C

    In this account A and B pays for the account info diff of C, but at the end of the batch the diffs are merged and there is one state diff for C
    So A and B should share that cost
    So the ratio would be something like this in this simple scenario:
    3 unique account info slots (A,B,C) / 4 total changes (A,B,C,C) = 3/4 = 0.75
    If every user pays 0.75 of the account info state diff they created, the total state diff will be covered
*/
const STORAGE_DISCOUNTED_PERCENTAGE: usize = 66;
const ACCOUNT_DISCOUNTED_PERCENTAGE: usize = 32;

/// A state change that is charged for when the frame that made it succeeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum L1Event {
    /// A non-zero value moved by a `CALL`, `CALLCODE` or create. `from == to` for a call that
    /// moves value from an account to itself.
    Transfer { from: Address, to: Address },
    /// An account created by `CREATE`, `CREATE2` or a create transaction.
    Created(Address),
    /// A `SELFDESTRUCT`.
    Selfdestruct {
        contract: Address,
        target: Address,
        /// Whether `contract` was created earlier in the transaction.
        contract_created: bool,
        /// Whether `contract` held a non-zero balance.
        had_balance: bool,
    },
}

/// Per-transaction record of the [`L1Event`]s of frames that succeeded.
///
/// Stored in the EVM's extension state so [`L1FeeTracker`] can stay stateless and be combined
/// with any RPC inspector.
#[derive(Clone, Debug, Default)]
pub(crate) struct L1DiffEvents {
    /// Events of the frames still running, innermost last.
    frames: Vec<Vec<L1Event>>,
    /// Events of the top-level frame, once it succeeded.
    committed: Vec<L1Event>,
}

impl L1DiffEvents {
    /// Clears the events of the previous transaction.
    pub(crate) fn clear(&mut self) {
        self.frames.clear();
        self.committed.clear();
    }

    fn enter(&mut self, events: Vec<L1Event>) {
        self.frames.push(events);
    }

    fn exit(&mut self, success: bool) {
        let Some(events) = self.frames.pop() else {
            return;
        };
        if !success {
            return;
        }
        match self.frames.last_mut() {
            Some(parent) => parent.extend(events),
            None => self.committed.extend(events),
        }
    }

    fn record(&mut self, event: L1Event) {
        if let Some(frame) = self.frames.last_mut() {
            frame.push(event);
        }
    }
}

/// Records value transfers, creations and self-destructs per frame for [`calc_diff_size`].
///
/// Installed on every EVM that executes transactions, including RPC simulations, where it runs
/// alongside the RPC inspector. It keeps no state of its own; events go to
/// [`super::handler::CitreaEvmExt`].
///
/// # Self-transfers
///
/// A `CALL` with non-zero value to the caller's own address or a `CALLCODE` with non-zero value
/// counts as an account change even though the balance stays the same. revm 21 journaled that call
/// as a `BalanceTransfer`, which [`calc_diff_size`] counted. [revm PR #2963] introduced a shortcut
/// for self-transfers that changed the L1 fee of mainnet L2 block 8113798. `DELEGATECALL` moves no
/// value and `STATICCALL` carries none, so neither produces a transfer event.
///
/// A successful call passes its event to the parent frame. The tracker discards the event if the
/// call or any enclosing frame reverts, preserving the original journal's checkpoint behavior.
/// The `self_transfer_l1_diff_size` regression test covers successful `CALL` and `CALLCODE`,
/// a reverted self-call, and a baseline without a transfer.
///
/// [revm PR #2963]: https://github.com/bluealloy/revm/pull/2963
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct L1FeeTracker;

impl Inspector<CitreaTypes> for L1FeeTracker {
    fn inspector_config(&self) -> InspectorConfig {
        InspectorConfig::without_steps()
    }

    fn call(
        &mut self,
        interp: &mut Interpreter<'_, '_, CitreaTypes>,
        message: &mut Message<CitreaTypes>,
    ) -> Option<MessageResult<CitreaTypes>> {
        let moves_value = matches!(message.kind, MessageKind::Call | MessageKind::CallCode)
            && !message.value.is_zero();
        let events = if moves_value {
            vec![L1Event::Transfer {
                from: message.caller,
                to: message.destination,
            }]
        } else {
            Vec::new()
        };
        interp.host().ext_mut().l1_events.enter(events);
        None
    }

    fn call_end(
        &mut self,
        interp: &mut Interpreter<'_, '_, CitreaTypes>,
        _message: &Message<CitreaTypes>,
        result: &mut MessageResult<CitreaTypes>,
    ) {
        interp.host().ext_mut().l1_events.exit(result.is_success());
    }

    fn create(
        &mut self,
        interp: &mut Interpreter<'_, '_, CitreaTypes>,
        message: &mut Message<CitreaTypes>,
    ) -> Option<MessageResult<CitreaTypes>> {
        let mut events = vec![L1Event::Created(message.destination)];
        if !message.value.is_zero() {
            events.push(L1Event::Transfer {
                from: message.caller,
                to: message.destination,
            });
        }
        interp.host().ext_mut().l1_events.enter(events);
        None
    }

    fn create_end(
        &mut self,
        interp: &mut Interpreter<'_, '_, CitreaTypes>,
        _message: &Message<CitreaTypes>,
        result: &mut MessageResult<CitreaTypes>,
    ) {
        interp.host().ext_mut().l1_events.exit(result.is_success());
    }

    fn selfdestruct(
        &mut self,
        contract: &Address,
        target: &Address,
        value: &U256,
        host: &mut Evm<'_, CitreaTypes>,
    ) {
        // The hook runs after the account is marked destroyed, so creation is read from the
        // account's flags, which also survive destruction.
        let contract_created = host
            .state_mut()
            .account(contract)
            .is_ok_and(|account| account.is_created());
        host.ext_mut().l1_events.record(L1Event::Selfdestruct {
            contract: *contract,
            target: *target,
            contract_created,
            had_balance: !value.is_zero(),
        });
    }
}

#[derive(Default)]
struct AccountChange {
    storage_changes: BTreeSet<U256>,
    account_info_changed: bool, // implies balance, nonce or code_hash changed
}

/// Returns the uncompressed state diff size of the transaction executed so far.
///
/// Call after execution and fee settlement, before the transaction state is finalized.
/// `authorizations` holds each EIP-7702 authorization's recovered authority and delegation
/// target; a failed recovery is left out.
pub(crate) fn calc_diff_size(
    evm: &mut Evm<'_, CitreaTypes>,
    caller: Address,
    authorizations: &[(Address, Address)],
) -> Result<usize, DatabaseError> {
    let events = core::mem::take(&mut evm.ext_mut().l1_events.committed);
    evm.ext_mut().l1_events.clear();

    let mut account_changes: BTreeMap<Address, AccountChange> = BTreeMap::new();

    // The sender always changes: its nonce went up.
    account_changes
        .entry(caller)
        .or_default()
        .account_info_changed = true;

    let state = evm.state_mut();
    let loaded: BTreeSet<Address> = state.loaded_accounts().map(|(addr, _)| *addr).collect();

    // EIP-7702: an authority is charged when it is loaded and its final code is the delegation of
    // one of its authorizations, or empty for an authorization that clears the delegation. This
    // is checked per authorization, as Citrea always did, so it also charges an authority whose
    // authorization was rejected while its code already matched.
    for (authority, delegated_to) in authorizations {
        if !loaded.contains(authority) {
            continue;
        }
        let code_hash = state
            .account(authority)?
            .get()
            .map_or(KECCAK_EMPTY, |info| info.code_hash);
        let matches = if delegated_to.is_zero() {
            code_hash == KECCAK_EMPTY
        } else {
            code_hash == eip7702_code_hash(delegated_to)
        };
        if matches {
            account_changes
                .entry(*authority)
                .or_default()
                .account_info_changed = true;
        }
    }

    let mut destroyed_created = BTreeSet::new();
    for event in events {
        match event {
            L1Event::Transfer { from, to } => {
                account_changes
                    .entry(from)
                    .or_default()
                    .account_info_changed = true;
                account_changes.entry(to).or_default().account_info_changed = true;
            }
            L1Event::Created(address) => {
                account_changes
                    .entry(address)
                    .or_default()
                    .account_info_changed = true;
            }
            L1Event::Selfdestruct {
                contract,
                target,
                contract_created,
                had_balance,
            } => {
                if contract_created {
                    // Only the first self-destruct of a created account counts, and its target
                    // only changes when it received a balance.
                    if destroyed_created.insert(contract) && contract != target && had_balance {
                        account_changes
                            .entry(target)
                            .or_default()
                            .account_info_changed = true;
                    }
                } else if contract != target {
                    // EIP-6780: an older contract keeps existing and moves its balance to the
                    // target, both charged even when the balance is zero.
                    account_changes
                        .entry(contract)
                        .or_default()
                        .account_info_changed = true;
                    account_changes
                        .entry(target)
                        .or_default()
                        .account_info_changed = true;
                }
            }
        }
    }

    for address in &loaded {
        let account = state.account(address)?;
        let (original_nonce, original_code_hash) = account
            .original()
            .map_or((0, KECCAK_EMPTY), |info| (info.nonce, info.code_hash));
        let (nonce, code_hash) = account
            .get()
            .map_or((0, KECCAK_EMPTY), |info| (info.nonce, info.code_hash));
        if nonce != original_nonce || code_hash != original_code_hash {
            account_changes
                .entry(*address)
                .or_default()
                .account_info_changed = true;
        }
    }

    for entry in state.journal() {
        if let JournalEntry::StorageChange { address, key, .. } = entry {
            account_changes
                .entry(*address)
                .or_default()
                .storage_changes
                .insert(*key);
        }
    }

    native_debug!(
        accounts = account_changes.len(),
        "Total accounts for diff size"
    );

    let mut account_based_diff = 0usize;
    let mut storage_based_diff = 0usize;
    let mut new_account_based_diff = 0usize;

    for (addr, change) in account_changes {
        let account = state.account(&addr)?;

        // Apply size of account_info
        if change.account_info_changed {
            let is_eoa = account
                .get()
                .is_none_or(|info| info.code_hash == KECCAK_EMPTY);
            let db_account_size = if is_eoa {
                DB_ACCOUNT_SIZE_EOA
            } else {
                DB_ACCOUNT_SIZE_CONTRACT
            };
            // Account size is added because when any of those changes the db account is written to the state
            // because these fields are part of the account info and not state values
            account_based_diff += db_account_size + DB_ACCOUNT_KEY_SIZE;
        }

        // Apply size of changed slots
        let slot_size = STORAGE_KEY_SIZE + STORAGE_VALUE_SIZE; // key + value;
        storage_based_diff += slot_size * change.storage_changes.len();

        // An account the database does not have yet gets a new index. The EVM state is read
        // from the database at the start of each transaction, so `original` is what the database
        // holds before this transaction is committed.
        if account.original().is_none() {
            new_account_based_diff += ACCOUNT_IDX_KEY_SIZE + ACCOUNT_IDX_SIZE;
        }
    }

    // final diff size
    Ok((account_based_diff * ACCOUNT_DISCOUNTED_PERCENTAGE / 100)
        + (storage_based_diff * STORAGE_DISCOUNTED_PERCENTAGE / 100)
        + new_account_based_diff)
}

/// Returns the estimated compressed diff size charged for an uncompressed diff of
/// `uncompressed_size` bytes.
pub(crate) fn l1_diff_size(uncompressed_size: usize) -> u64 {
    (uncompressed_size * BROTLI_COMPRESSION_PERCENTAGE / 100) as u64 + L1_FEE_OVERHEAD as u64
}

const KECCAK_EMPTY: B256 = alloy_primitives::KECCAK256_EMPTY;

/// Code hash of the EIP-7702 delegation designator to `address`.
fn eip7702_code_hash(address: &Address) -> B256 {
    let mut code = [0u8; 23];
    code[..3].copy_from_slice(&[0xef, 0x01, 0x00]);
    code[3..].copy_from_slice(address.as_slice());
    alloy_primitives::keccak256(code)
}

#[cfg(feature = "native")]
pub(crate) fn diff_size_send_eth_eoa() -> usize {
    DB_ACCOUNT_KEY_SIZE * ACCOUNT_DISCOUNTED_PERCENTAGE / 100
        + (DB_ACCOUNT_SIZE_EOA + DB_ACCOUNT_KEY_SIZE) * ACCOUNT_DISCOUNTED_PERCENTAGE / 100
}
