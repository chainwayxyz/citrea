//! Backward-compatibility shims that keep revm 43 producing the consensus data revm 21 produced.
//!
//! Citrea's historical L2 blocks were executed with revm 21. Full nodes re-execute them on sync
//! and provers re-prove them, so each one must still produce the same receipts, fees and state
//! root.
//!
//! Citrea's L1 data fee (`calc_diff_size` in `handler.rs`) reads revm's journal. A change to
//! which entries revm journals is invisible on Ethereum but changes Citrea's fees and state roots.
//! revm does not treat the journal as consensus data, and nothing upstream reads it this way:
//! reth, alloy-evm, op-revm and revm-inspectors never inspect `JournalEntry`. So revm has no
//! switch for its old behaviour. Each divergence that matters to Citrea is restored here.
//!
//! These shims cannot be deleted, because full sync replays the blocks they protect. A shim can
//! only be fork-gated: kept for blocks before a fork and disabled after it.
//!
//! On every revm bump, diff these functions against the previous version before running a full
//! sync: `JournalInner::transfer_loaded`, `EthFrame::make_call_frame`, `JournalInner::selfdestruct`,
//! and the nonce and create journaling. Then check that `calc_diff_size` still sees the same
//! entries.

use revm::context::ContextSetters;
use revm::handler::evm::{ContextDbError, FrameInitResult};
use revm::handler::{EthFrame, EvmTr, ItemOrResult};
use revm::interpreter::interpreter::EthInterpreter;
use revm::interpreter::interpreter_action::{FrameInit, FrameInput};
use revm::interpreter::CallValue;
use revm::primitives::{Address, U256};
use revm::{Journal, JournalEntry};

use super::handler::{CitreaContextTr, CitreaEvm};

impl<CTX, INSP> CitreaEvm<CTX, INSP>
where
    CTX: CitreaContextTr + ContextSetters,
{
    /// **Backward compatibility with revm 21.** Same as revm's [`EvmTr::frame_init`], except that
    /// a call that moves value from an account to itself is journaled the way revm 21 did.
    ///
    /// # What changed in revm
    ///
    /// When a call carries a value, `make_call_frame` opens a checkpoint for the call and moves
    /// the value from `caller` to `target_address` inside it.
    ///
    /// - **revm 21** always touches both accounts and pushes
    ///   `JournalEntry::BalanceTransfer { from, to, balance }` for any non-zero value, even when
    ///   `from == to`: [`JournalInner::transfer`][r21-transfer], called from
    ///   [`make_call_frame`][r21-make-call-frame].
    /// - **revm 43** returns early from [`JournalInner::transfer_loaded`][r43-transfer-loaded] when
    ///   `from == to`. It only checks that the balance covers the value, and neither touches the
    ///   account nor pushes an entry. The shortcut came from revm PR [#2963][revm-2963]
    ///   ("send bytecode with call input", merged 2025-09-17).
    ///
    /// Both behaviours leave the same post-state, which is why the change is harmless on
    /// Ethereum.
    ///
    /// # Why Citrea cares
    ///
    /// `calc_diff_size` (in `handler.rs`) marks both accounts named by a `BalanceTransfer` as
    /// changed and charges the L1 fee for them. Without the entry, a self-transfer from an account
    /// that nothing else changes in the transaction is no longer counted. The transaction then
    /// pays a smaller L1 fee than when it was produced, which changes balances and the state root.
    /// Mainnet diverged this way at L2 block 8113798.
    ///
    /// A self-transfer is a call with a non-zero value whose `caller == target_address`. In revm
    /// 43's [`CALL`/`CALLCODE` input construction][r43-call-inputs], that is:
    /// - a `CALL` with value to the caller's own address, and
    /// - any `CALLCODE` with value, because `CALLCODE` keeps the current account as
    ///   `target_address`.
    ///
    /// `DELEGATECALL` carries `CallValue::Apparent` and never transfers. `STATICCALL` carries a zero
    /// value. revm 21 journaled nothing for a zero-value transfer, so neither needs the shim.
    ///
    /// # How the entry is restored
    ///
    /// revm 21 pushed the entry inside the call's checkpoint, so it was dropped whenever the call
    /// reverted. The shim runs revm 43's `frame_init` and then pushes the entry only if that
    /// checkpoint survived. [`make_call_frame`][r43-make-call-frame] returns one of three outcomes:
    ///
    /// | `frame_init` returned        | Checkpoint                                   | Push? |
    /// |------------------------------|----------------------------------------------|-------|
    /// | `Item(frame)`                | open, owned by the new frame                 | yes   |
    /// | `Result(ok)`                 | committed: precompile, or callee has no code | yes   |
    /// | `Result(not ok)`             | reverted, or never opened (call too deep)    | no    |
    ///
    /// - **`Item`**: the entry lands in the new frame's checkpoint before any of its code runs, so
    ///   it is reverted along with the frame.
    /// - **`Result(ok)`**: [`checkpoint_commit`][r43-checkpoint-commit] only decrements the
    ///   journal depth and leaves the entries where they are. Pushing just after the commit is
    ///   therefore the same as pushing just before it: the entry is reverted if an enclosing call
    ///   reverts.
    /// - **`Result(not ok)`**: covers a call deeper than the call stack limit, a balance below the
    ///   value (revm 21 failed before pushing too), and a failed precompile called with
    ///   `CALLCODE`. revm 21 would have reverted the entry along with the checkpoint, so nothing is
    ///   pushed.
    ///
    /// In revm 21 the entry came before anything the callee journaled. Here it can come after a
    /// committed precompile's entries. `calc_diff_size` only collects the set of changed accounts,
    /// so the order does not affect the fee.
    ///
    /// When the entry is reverted, [`BalanceTransfer`'s revert][r43-entry-revert] adds and
    /// subtracts the same value on one account, which leaves its balance unchanged.
    ///
    /// # Why `frame_init`
    ///
    /// `frame_init` is the only per-call hook that runs during block execution, inside the call's
    /// checkpoint. The traced path uses it too, because revm's
    /// [`inspect_frame_init`][r43-inspect-frame-init] calls `frame_init`. So `debug_trace*`,
    /// `eth_call` and gas estimation compute the same L1 fee as block execution. The alternatives
    /// were rejected:
    /// - An inspector `call` hook does not run during block execution, and it fires before the
    ///   checkpoint opens, so it would miss reverts.
    /// - A side list kept outside the journal loses revert semantics.
    /// - `calc_diff_size` cannot detect the transfer after the fact, because revm 43 leaves no
    ///   trace of it.
    /// - A custom `JournalTr` would mean about 60 delegating items and still need the same push.
    ///
    /// Regression test: `crate::tests::self_transfer_tests::self_transfer_l1_diff_size`.
    ///
    /// [r21-transfer]: https://github.com/bluealloy/revm/blob/d8c560d97f00eda8d0bc376b9405b274b3591e84/crates/context/src/journal/inner.rs#L207-L252
    /// [r21-make-call-frame]: https://github.com/bluealloy/revm/blob/d8c560d97f00eda8d0bc376b9405b274b3591e84/crates/handler/src/frame.rs#L189-L204
    /// [r43-transfer-loaded]: https://github.com/bluealloy/revm/blob/v120/crates/context/src/journal/inner.rs#L459-L472
    /// [revm-2963]: https://github.com/bluealloy/revm/pull/2963
    /// [r43-call-inputs]: https://github.com/bluealloy/revm/blob/v120/crates/interpreter/src/instructions/contract.rs#L202-L216
    /// [r43-make-call-frame]: https://github.com/bluealloy/revm/blob/v120/crates/handler/src/frame.rs#L180-L254
    /// [r43-checkpoint-commit]: https://github.com/bluealloy/revm/blob/v120/crates/context/src/journal/inner.rs#L614-L618
    /// [r43-entry-revert]: https://github.com/bluealloy/revm/blob/v120/crates/context/interface/src/journaled_state/entry.rs#L403-L409
    /// [r43-inspect-frame-init]: https://github.com/bluealloy/revm/blob/v120/crates/inspector/src/traits.rs#L97-L111
    pub(super) fn frame_init_with_revm21_self_transfer_compat(
        &mut self,
        frame_input: FrameInit,
    ) -> Result<FrameInitResult<'_, EthFrame<EthInterpreter>>, ContextDbError<CTX>> {
        let Some((address, value)) = self_transfer_journaled_by_revm21(&frame_input.frame_input)
        else {
            return self.0.frame_init(frame_input);
        };

        // `Item` holds a mutable borrow of the frame stack, which would block the journal write
        // below. Drop it here and fetch the same frame (the top of the stack) again at the end.
        let result = match self.0.frame_init(frame_input)? {
            ItemOrResult::Item(_) => None,
            ItemOrResult::Result(result) => Some(result),
        };

        // See "How the entry is restored" above.
        let checkpoint_survived = result
            .as_ref()
            .is_none_or(|result| result.instruction_result().is_ok());
        if checkpoint_survived {
            journal_self_transfer_like_revm21(self.0.ctx.journal_mut(), address, value);
        }

        Ok(match result {
            Some(result) => ItemOrResult::Result(result),
            None => ItemOrResult::Item(self.0.frame_stack.get()),
        })
    }
}

/// Returns `(account, value)` if `frame_input` is a call that revm 21 would have journaled as a
/// `BalanceTransfer` from an account to itself, and revm 43 does not journal at all.
///
/// That is a call with a non-zero `CallValue::Transfer` whose `caller == target_address`: a
/// `CALL` to the caller's own address, or any `CALLCODE` with value. Creates, `DELEGATECALL`
/// (`CallValue::Apparent`) and zero-value calls are excluded.
fn self_transfer_journaled_by_revm21(frame_input: &FrameInput) -> Option<(Address, U256)> {
    let FrameInput::Call(inputs) = frame_input else {
        return None;
    };
    match inputs.value {
        CallValue::Transfer(value)
            if !value.is_zero() && inputs.caller == inputs.target_address =>
        {
            Some((inputs.caller, value))
        }
        _ => None,
    }
}

/// Journals a self-transfer the way revm 21's [`JournalInner::transfer`][r21-transfer] did for
/// `from == to`: it touches the account and pushes
/// `BalanceTransfer { from: address, to: address, balance: value }`.
///
/// The balance is not changed, because revm 21's subtract-then-add cancelled out. Only the
/// `BalanceTransfer` entry matters to `calc_diff_size`. The touch is kept so the journal matches
/// revm 21. It is normally a no-op: the account is the one whose code is making the call, so it
/// was already touched when its own frame was entered, and [`touch`][r43-touch] does not journal
/// an already-touched account again.
///
/// Must run inside the call's checkpoint; see
/// [`CitreaEvm::frame_init_with_revm21_self_transfer_compat`].
///
/// [r21-transfer]: https://github.com/bluealloy/revm/blob/d8c560d97f00eda8d0bc376b9405b274b3591e84/crates/context/src/journal/inner.rs#L207-L252
/// [r43-touch]: https://github.com/bluealloy/revm/blob/v120/crates/context/src/journal/inner.rs#L342-L359
fn journal_self_transfer_like_revm21<DB>(journal: &mut Journal<DB>, address: Address, value: U256) {
    journal.touch(address);
    journal.journal.push(JournalEntry::BalanceTransfer {
        from: address,
        to: address,
        balance: value,
    });
}
