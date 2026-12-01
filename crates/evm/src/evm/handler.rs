use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use revm::context::result::{
    EVMError, ExecResultAndState, ExecutionResult, FromStringError, HaltReason, InvalidTransaction,
    ResultGas,
};
use revm::context::transaction::AuthorizationTr;
use revm::context::{
    Block, BlockEnv, Cfg, CfgEnv, ContextSetters, ContextTr, Evm, JournalTr, Transaction, TxEnv,
};
use revm::context_interface::journaled_state::account::JournaledAccountTr;
use revm::context_interface::journaled_state::entry::SelfdestructionRevertStatus;
use revm::handler::instructions::EthInstructions;
// use revm::handler::register::{EvmHandler, HandleRegisterBox, HandleRegisters};
use revm::handler::{
    EthFrame, EthPrecompiles, EvmTr, EvmTrError, FrameResult, FrameTr, Handler, ItemOrResult,
    MainnetHandler, PrecompileProvider,
};
#[cfg(feature = "native")]
use revm::inspector::{InspectEvm, Inspector, InspectorEvmTr, InspectorFrame, InspectorHandler};
use revm::interpreter::interpreter::EthInterpreter;
use revm::interpreter::interpreter_action::{FrameInit, FrameInput};
use revm::interpreter::{
    CallInputs, CallValue, InitialAndFloorGas, InstructionResult, InterpreterResult,
};
use revm::precompile::secp256r1::P256VERIFY;
use revm::precompile::Precompiles;
use revm::primitives::hardfork::SpecId;
use revm::primitives::{Address, AddressSet, B256, KECCAK_EMPTY, U256};
use revm::state::Bytecode;
use revm::{Context, Database, ExecuteEvm, Journal, JournalEntry};
use sov_modules_api::{native_debug, native_error};
#[cfg(feature = "native")]
use tracing::instrument;

use super::db::AccountExistsProvider;
use crate::precompiles::schnorr::SCHNORRVERIFY;
use crate::system_events::SYSTEM_SIGNER;
use crate::{BASE_FEE_VAULT, L1_FEE_VAULT};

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

#[derive(Copy, Clone, Default, Debug)]
pub struct TxInfo {
    pub l1_diff_size: u64,
    #[allow(unused)]
    pub l1_fee: U256,
}

/// An external context appended to the EVM.
/// In terms of Revm this is the trait for CHAIN for `ContextTr<Chain = CHAIN>`.
pub(crate) trait CitreaChainExt {
    /// Get current l1 fee rate.
    fn l1_fee_rate(&self) -> u128;
    /// Set tx hash for the current execution context.
    fn set_current_tx_hash(&mut self, hash: &B256);
    /// Set tx info for the current tx hash.
    fn set_tx_info(&mut self, info: TxInfo);
    /// Get tx info for the given tx by its hash.
    fn get_tx_info(&self, tx_hash: &B256) -> Option<TxInfo>;
}

// Blanked impl for &mut T: CitreaExternalExt
impl<T: CitreaChainExt> CitreaChainExt for &mut T {
    fn l1_fee_rate(&self) -> u128 {
        (**self).l1_fee_rate()
    }
    fn set_current_tx_hash(&mut self, hash: &B256) {
        (**self).set_current_tx_hash(hash);
    }
    fn set_tx_info(&mut self, info: TxInfo) {
        (**self).set_tx_info(info)
    }
    fn get_tx_info(&self, tx_hash: &B256) -> Option<TxInfo> {
        (**self).get_tx_info(tx_hash)
    }
}

/// This is an external context to be passed to the EVM.
/// In terms of Revm this type replaces EXT in `Evm<'a, EXT, DB>`.
#[derive(Default)]
pub(crate) struct CitreaChain {
    l1_fee_rate: u128,
    current_tx_hash: Option<B256>,
    tx_infos: BTreeMap<B256, TxInfo>,
}

impl CitreaChain {
    pub(crate) fn new(l1_fee_rate: u128) -> Self {
        Self {
            l1_fee_rate,
            ..Default::default()
        }
    }
}

impl CitreaChainExt for CitreaChain {
    fn l1_fee_rate(&self) -> u128 {
        self.l1_fee_rate
    }
    #[cfg_attr(feature = "native", instrument(level = "trace", skip(self)))]
    fn set_current_tx_hash(&mut self, hash: &B256) {
        self.current_tx_hash.replace(hash.to_owned());
    }
    #[cfg_attr(feature = "native", instrument(level = "trace", skip(self)))]
    fn set_tx_info(&mut self, info: TxInfo) {
        let current_tx_hash = self.current_tx_hash.take();
        if let Some(hash) = current_tx_hash {
            self.tx_infos.insert(hash, info);
        } else {
            native_error!("No hash set for the current tx in Citrea handler");
        }
    }
    fn get_tx_info(&self, tx_hash: &B256) -> Option<TxInfo> {
        self.tx_infos.get(tx_hash).copied()
    }
}

/// Additional methods applied to the EVM environment.
trait CitreaCallExt {
    /// Whether the call is made by `SYSTEM_SIGNER`.
    fn is_system_caller(&self) -> bool;
}

impl<EVM: EvmTr> CitreaCallExt for EVM {
    fn is_system_caller(&self) -> bool {
        SYSTEM_SIGNER == self.ctx_ref().tx().caller()
    }
}

pub struct CitreaEvm<CTX, INSP>(
    pub  Evm<
        CTX,
        INSP,
        EthInstructions<EthInterpreter, CTX>,
        CitreaPrecompiles,
        EthFrame<EthInterpreter>,
    >,
);

impl<CTX: CitreaContextTr, INSP> CitreaEvm<CTX, INSP> {
    pub fn new(ctx: CTX, inspector: INSP) -> Self {
        let spec = ctx.cfg().spec().into();
        Self(Evm::new_with_inspector(
            ctx,
            inspector,
            EthInstructions::new_mainnet_with_spec(spec),
            CitreaPrecompiles::new_with_spec(spec),
        ))
    }
}

impl<CTX, INSP> EvmTr for CitreaEvm<CTX, INSP>
where
    CTX: CitreaContextTr + ContextSetters,
{
    type Context = CTX;
    type Instructions = EthInstructions<EthInterpreter, CTX>;
    type Precompiles = CitreaPrecompiles;
    type Frame = EthFrame<EthInterpreter>;

    fn all(
        &self,
    ) -> (
        &Self::Context,
        &Self::Instructions,
        &Self::Precompiles,
        &revm::context_interface::FrameStack<Self::Frame>,
    ) {
        (
            &self.0.ctx,
            &self.0.instruction,
            &self.0.precompiles,
            &self.0.frame_stack,
        )
    }

    fn all_mut(
        &mut self,
    ) -> (
        &mut Self::Context,
        &mut Self::Instructions,
        &mut Self::Precompiles,
        &mut revm::context_interface::FrameStack<Self::Frame>,
    ) {
        (
            &mut self.0.ctx,
            &mut self.0.instruction,
            &mut self.0.precompiles,
            &mut self.0.frame_stack,
        )
    }

    fn frame_init(
        &mut self,
        frame_input: <Self::Frame as FrameTr>::FrameInit,
    ) -> Result<
        revm::handler::evm::FrameInitResult<'_, Self::Frame>,
        revm::handler::evm::ContextDbError<Self::Context>,
    > {
        let self_transfer = self_transfer(&frame_input.frame_input);
        let result = match self.0.frame_init(frame_input)? {
            ItemOrResult::Item(_) => None,
            ItemOrResult::Result(result) => Some(result),
        };

        if let Some((address, value)) = self_transfer {
            let committed = result
                .as_ref()
                .is_none_or(|result| result.instruction_result().is_ok());
            if committed {
                journal_self_transfer(self.0.ctx.journal_mut(), address, value);
            }
        }

        Ok(match result {
            Some(result) => ItemOrResult::Result(result),
            None => ItemOrResult::Item(self.0.frame_stack.get()),
        })
    }

    fn frame_run(
        &mut self,
    ) -> Result<
        revm::handler::FrameInitOrResult<Self::Frame>,
        revm::handler::evm::ContextDbError<Self::Context>,
    > {
        self.0.frame_run()
    }

    fn frame_return_result(
        &mut self,
        result: <Self::Frame as FrameTr>::FrameResult,
    ) -> Result<
        Option<<Self::Frame as FrameTr>::FrameResult>,
        revm::handler::evm::ContextDbError<Self::Context>,
    > {
        self.0.frame_return_result(result)
    }
}

/// Returns the account and value of a call that transfers a non-zero value to its own caller:
/// a `CALL` to the caller's own address or any `CALLCODE` with value.
fn self_transfer(frame_input: &FrameInput) -> Option<(Address, U256)> {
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

/// Records a self-transfer the way revm 21 did: the account is touched and a
/// `BalanceTransfer { from: address, to: address }` entry is journaled. revm 43 skips both, but
/// `calc_diff_size` charges the L1 fee for every account named by a `BalanceTransfer`, so dropping
/// the entry would change the L1 fee, and therefore the state root, of historical transactions.
///
/// Must run inside the call's checkpoint so the entries are reverted with the call. Reverting
/// the transfer adds and subtracts the same value on one account, leaving its balance unchanged.
fn journal_self_transfer<DB>(journal: &mut Journal<DB>, address: Address, value: U256) {
    journal.touch(address);
    journal.journal.push(JournalEntry::BalanceTransfer {
        from: address,
        to: address,
        balance: value,
    });
}

#[cfg(feature = "native")]
impl<CTX, INSP> InspectorEvmTr for CitreaEvm<CTX, INSP>
where
    CTX: CitreaContextTr + ContextSetters,
    INSP: Inspector<CTX, EthInterpreter>,
{
    type Inspector = INSP;

    fn all_inspector(
        &self,
    ) -> (
        &Self::Context,
        &Self::Instructions,
        &Self::Precompiles,
        &revm::context_interface::FrameStack<Self::Frame>,
        &Self::Inspector,
    ) {
        (
            &self.0.ctx,
            &self.0.instruction,
            &self.0.precompiles,
            &self.0.frame_stack,
            &self.0.inspector,
        )
    }

    fn all_mut_inspector(
        &mut self,
    ) -> (
        &mut Self::Context,
        &mut Self::Instructions,
        &mut Self::Precompiles,
        &mut revm::context_interface::FrameStack<Self::Frame>,
        &mut Self::Inspector,
    ) {
        (
            &mut self.0.ctx,
            &mut self.0.instruction,
            &mut self.0.precompiles,
            &mut self.0.frame_stack,
            &mut self.0.inspector,
        )
    }
}

/// Type alias for the error type of the CitreaEvm.
type CitreaError<CTX> =
    EVMError<<<CTX as ContextTr>::Db as Database>::Error /*CitreaTransactionError*/>;

#[cfg(feature = "native")]
type InspectReplayResult<CTX> = Result<
    ExecResultAndState<
        ExecutionResult<HaltReason>,
        <<CTX as ContextTr>::Journal as JournalTr>::State,
    >,
    CitreaError<CTX>,
>;

impl<CTX, INSP> ExecuteEvm for CitreaEvm<CTX, INSP>
where
    CTX: CitreaContextTr + ContextSetters,
{
    type ExecutionResult = ExecutionResult<HaltReason /*TODO CitreaHaltReason */>;
    type State = <CTX::Journal as JournalTr>::State;
    type Error = CitreaError<CTX>;
    type Tx = <CTX as ContextTr>::Tx;
    type Block = <CTX as ContextTr>::Block;

    fn transact_one(&mut self, tx: Self::Tx) -> Result<Self::ExecutionResult, Self::Error> {
        self.0.ctx.set_tx(tx);
        let mut h = CitreaHandler::<_, _, EthFrame<EthInterpreter>>::new();
        h.run(self)
    }

    fn finalize(&mut self) -> Self::State {
        self.0.ctx.journal_mut().finalize()
    }

    fn set_block(&mut self, block: Self::Block) {
        self.0.ctx.set_block(block);
    }

    fn replay(
        &mut self,
    ) -> Result<ExecResultAndState<Self::ExecutionResult, Self::State>, Self::Error> {
        let mut h = CitreaHandler::<_, _, EthFrame<EthInterpreter>>::new();
        h.run(self).map(|result| {
            let state = self.finalize();
            ExecResultAndState::new(result, state)
        })
    }
}

#[cfg(feature = "native")]
impl<CTX, INSP> InspectEvm for CitreaEvm<CTX, INSP>
where
    CTX: CitreaContextTr + ContextSetters,
    INSP: Inspector<CTX, EthInterpreter>,
{
    type Inspector = INSP;

    fn set_inspector(&mut self, inspector: Self::Inspector) {
        self.0.inspector = inspector;
    }

    fn inspect_one_tx(&mut self, tx: Self::Tx) -> Result<Self::ExecutionResult, Self::Error> {
        self.0.ctx.set_tx(tx);
        let mut h = CitreaHandler::<_, _, EthFrame<EthInterpreter>>::new();
        h.inspect_run(self)
    }
}

#[cfg(feature = "native")]
impl<CTX, INSP> CitreaEvm<CTX, INSP>
where
    CTX: CitreaContextTr + ContextSetters,
    INSP: Inspector<CTX, EthInterpreter>,
{
    /// Replays the configured transaction with the active inspector and returns the
    /// execution result and finalized journal state.
    pub fn inspect_replay(&mut self) -> InspectReplayResult<CTX> {
        let mut h = CitreaHandler::<_, _, EthFrame<EthInterpreter>>::new();
        h.inspect_run(self).map(|result| {
            let state = self.finalize();
            ExecResultAndState::new(result, state)
        })
    }
}

/// Type alias for the default context type of the CitreaEvm.
pub type CitreaContext<'a, DB> =
    Context<BlockEnv, TxEnv, CfgEnv, DB, Journal<DB>, &'a mut CitreaChain>;

// Type alias for Citrea context
pub trait CitreaContextTr:
    ContextTr<
    Journal = Journal<<Self as ContextTr>::Db>,
    Tx: Transaction,
    Cfg: Cfg,
    Chain: CitreaChainExt,
    Db: Database + AccountExistsProvider,
>
{
}

impl<T, DB: Database + AccountExistsProvider> CitreaContextTr for T where
    T: ContextTr<Db = DB, Journal = Journal<DB>, Chain: CitreaChainExt>
{
}

/// Trait that allows for citrea CitreaEvm to be built.
pub trait CitreaBuilder {
    /// Type of the context.
    type Context;

    /// Build citrea.
    fn build_citrea(self) -> CitreaEvm<Self::Context, ()>;

    /// Build citrea with an inspector.
    #[cfg(feature = "native")]
    fn build_citrea_with_inspector<INSP>(self, inspector: INSP) -> CitreaEvm<Self::Context, INSP>;
}

impl<BLOCK, TX, CFG, DB, CHAIN> CitreaBuilder for Context<BLOCK, TX, CFG, DB, Journal<DB>, CHAIN>
where
    BLOCK: Block,
    TX: Transaction,
    CFG: Cfg,
    DB: Database + AccountExistsProvider,
    CHAIN: CitreaChainExt,
{
    type Context = Self;

    fn build_citrea(self) -> CitreaEvm<Self::Context, ()> {
        CitreaEvm::new(self, ())
    }

    #[cfg(feature = "native")]
    fn build_citrea_with_inspector<INSP>(self, inspector: INSP) -> CitreaEvm<Self::Context, INSP> {
        CitreaEvm::new(self, inspector)
    }
}

// Citrea precompile provider
#[derive(Debug, Clone)]
pub struct CitreaPrecompiles {
    /// Inner precompile provider is same as Ethereums.
    inner: EthPrecompiles,
}

// Returns precompiles for Citrea's Cancun spec.
pub fn cancun() -> &'static Precompiles {
    static INSTANCE: OnceLock<Box<Precompiles>> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        // Berlin because POINT_EVALUATION precompile(0x0A) is enabled in Cancun
        Box::new(Precompiles::berlin().clone())
    })
}

// Returns precompiles for Citrea's Prague spec.
pub fn prague() -> &'static Precompiles {
    static INSTANCE: OnceLock<Box<Precompiles>> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let mut precompiles = cancun().clone();

        // Citrea's own precompiles; KZG (Cancun) and BLS12-381 (EIP-2537) are not enabled.
        precompiles.extend([P256VERIFY, SCHNORRVERIFY]);
        Box::new(precompiles)
    })
}

impl CitreaPrecompiles {
    /// Create a new precompile provider with the given Spec.
    #[inline]
    pub fn new_with_spec(spec: SpecId) -> Self {
        let precompiles = match spec {
            SpecId::CANCUN => cancun(),
            SpecId::PRAGUE => prague(),
            _ => panic!("Citrea precompiles are not supported for this spec"),
        };
        Self {
            inner: EthPrecompiles { precompiles, spec },
        }
    }
}

impl<CTX> PrecompileProvider<CTX> for CitreaPrecompiles
where
    CTX: ContextTr,
{
    type Output = InterpreterResult;

    #[inline]
    fn set_spec(&mut self, spec: <CTX::Cfg as Cfg>::Spec) -> bool {
        let spec = spec.into();
        // generate new precompiles only on new spec
        if spec == self.inner.spec {
            return false;
        }
        *self = Self::new_with_spec(spec);
        true
    }

    #[inline]
    fn run(
        &mut self,
        context: &mut CTX,
        inputs: &CallInputs,
    ) -> Result<Option<Self::Output>, String> {
        self.inner.run(context, inputs)
    }

    #[inline]
    fn warm_addresses(&self) -> &AddressSet {
        self.inner.warm_addresses()
    }

    #[inline]
    fn contains(&self, address: &Address) -> bool {
        self.inner.contains(address)
    }
}

impl Default for CitreaPrecompiles {
    fn default() -> Self {
        Self::new_with_spec(SpecId::PRAGUE)
    }
}

pub(crate) struct CitreaHandler<EVM, ERROR, FRAME> {
    pub mainnet: MainnetHandler<EVM, ERROR, FRAME>,
}

impl<EVM, ERROR, FRAME> CitreaHandler<EVM, ERROR, FRAME> {
    fn new() -> Self {
        Self {
            mainnet: Default::default(),
        }
    }
}

impl<EVM, ERROR, FRAME> Handler for CitreaHandler<EVM, ERROR, FRAME>
where
    EVM: EvmTr<Context: CitreaContextTr, Frame = FRAME>,
    ERROR: EvmTrError<EVM> /*+ From<CitreaTransactionError>*/ + FromStringError, /*+ IsTxError*/
    FRAME: FrameTr<FrameResult = FrameResult, FrameInit = FrameInit>,
{
    type Evm = EVM;
    type Error = ERROR;
    type HaltReason = HaltReason; // TODO: CitreaHaltReason ??

    fn validate_against_state_and_deduct_caller(
        &self,
        evm: &mut Self::Evm,
        init_and_floor_gas: &mut InitialAndFloorGas,
    ) -> Result<(), Self::Error> {
        if evm.is_system_caller() {
            // The system caller pays no gas fees. Validate its nonce and increment it on calls.
            let context = evm.ctx();
            let caller = context.tx().caller();
            let tx_nonce = context.tx().nonce();
            let is_call = context.tx().kind().is_call();

            let mut caller_account = context.journal_mut().load_account_mut(caller)?;
            // Check that the transaction's nonce is correct
            let state_nonce = caller_account.nonce();
            match tx_nonce.cmp(&state_nonce) {
                Ordering::Greater => {
                    Err(InvalidTransaction::NonceTooHigh {
                        tx: tx_nonce,
                        state: state_nonce,
                    })?;
                }
                Ordering::Less => {
                    Err(InvalidTransaction::NonceTooLow {
                        tx: tx_nonce,
                        state: state_nonce,
                    })?;
                }
                _ => {}
            }

            // Bump the nonce for calls. Nonce for CREATE will be bumped in `handle_create`.
            if is_call {
                // Nonce is already checked
                caller_account.set_nonce(state_nonce.saturating_add(1));
            }

            // Touch account so we know it is changed.
            caller_account.touch();

            return Ok(());
        }
        self.mainnet
            .validate_against_state_and_deduct_caller(evm, init_and_floor_gas)
    }

    #[cfg_attr(feature = "native", instrument(level = "trace", skip_all))]
    fn reimburse_caller(
        &self,
        evm: &mut Self::Evm,
        exec_result: &mut <<Self::Evm as EvmTr>::Frame as FrameTr>::FrameResult,
    ) -> Result<(), Self::Error> {
        if evm.is_system_caller() {
            // System caller doesn't spend gas.
            return Ok(());
        }
        self.mainnet.reimburse_caller(evm, exec_result)
    }

    #[cfg_attr(
        feature = "native",
        instrument(level = "trace", fields(exec_result), skip_all)
    )]
    fn reward_beneficiary(
        &self,
        evm: &mut Self::Evm,
        exec_result: &mut <<Self::Evm as EvmTr>::Frame as FrameTr>::FrameResult,
    ) -> Result<(), Self::Error> {
        if evm.is_system_caller() {
            // System caller doesn't spend gas.
            return Ok(());
        }

        let gas = exec_result.gas();
        let gas_used = U256::from(gas.total_gas_spent() - gas.refunded() as u64);

        let context = evm.ctx();
        // Only add base fee if eip-1559 is enabled
        if context.cfg().spec().into().is_enabled_in(SpecId::LONDON) {
            // add base fee to base fee vault
            let base_fee_per_gas = context.block().basefee();
            let base_fee_per_gas = U256::from(base_fee_per_gas);
            let base_fee = base_fee_per_gas * gas_used;
            change_balance(context, base_fee, true, BASE_FEE_VAULT)?;
        }

        self.mainnet.reward_beneficiary(evm, exec_result)
    }

    #[cfg_attr(feature = "native", instrument(level = "trace", skip_all, fields(caller = %evm.ctx_ref().tx().caller())))]
    fn execution_result(
        &mut self,
        evm: &mut Self::Evm,
        result: <<Self::Evm as EvmTr>::Frame as FrameTr>::FrameResult,
        result_gas: ResultGas,
    ) -> Result<ExecutionResult<Self::HaltReason>, Self::Error> {
        let uncompressed_size = calc_diff_size(evm.ctx());

        // Estimate the size of the state diff after the brotli compression and add L1 fee overhead
        let diff_size = (uncompressed_size * BROTLI_COMPRESSION_PERCENTAGE / 100) as u64
            + L1_FEE_OVERHEAD as u64;

        let l1_fee_rate = evm.ctx_ref().chain().l1_fee_rate();
        let l1_fee = U256::from(l1_fee_rate) * U256::from(diff_size);
        evm.ctx().chain_mut().set_tx_info(TxInfo {
            l1_diff_size: diff_size,
            l1_fee,
        });
        // System caller doesn't pay L1 fee.
        if !evm.is_system_caller() {
            if let Some(_out_of_funds) = decrease_caller_balance(evm.ctx(), l1_fee)? {
                return Err(ERROR::from_string(format!(
                    "Not enough funds for L1 fee: {l1_fee}"
                )));
            }
            // add l1 fee to l1 fee vault
            change_balance(evm.ctx(), l1_fee, true, L1_FEE_VAULT)?;
        }

        self.mainnet.execution_result(evm, result, result_gas)
    }
}

#[cfg(feature = "native")]
impl<EVM, ERROR, FRAME> InspectorHandler for CitreaHandler<EVM, ERROR, FRAME>
where
    EVM: InspectorEvmTr<
        Context: CitreaContextTr,
        Inspector: Inspector<<<Self as Handler>::Evm as EvmTr>::Context, EthInterpreter>,
        Frame = FRAME,
    >,
    ERROR: EvmTrError<EVM> + FromStringError,
    FRAME: InspectorFrame<IT = EthInterpreter>,
{
    type IT = EthInterpreter;
}

/// Calculates the diff of the modified state.
#[cfg_attr(feature = "native", instrument(level = "trace", skip_all))]
fn calc_diff_size<CTX>(context: &mut CTX) -> usize
where
    CTX: CitreaContextTr,
{
    let (journaled_state, tx) = (context.journal_ref(), context.tx());

    // For each call there is a journal entry.
    // We need to iterate over all journal entries to get the size of the diff.
    let journal = journaled_state.journal.iter();
    let state = &journaled_state.state;

    #[derive(Default)]
    struct AccountChange {
        storage_changes: BTreeSet<U256>,
        account_info_changed: bool, // implies balance, nonce or code_hash changed
    }

    let mut account_changes: BTreeMap<Address, AccountChange> = BTreeMap::new();

    // tx.from always has `account_info_changed` because its nonce is incremented
    let tx_caller = tx.caller();
    let from = account_changes.entry(tx_caller).or_default();
    from.account_info_changed = true;

    // Special handling for eip7702 transactions
    // as there is no journal entry for changes on the authority

    // collecting then consuming the iterator
    // to avoid borrowing issues
    // also not doing tx type check as authorization_list will return empty list
    let auths = tx
        .authorization_list()
        .filter_map(|auth| {
            let delegated_to = auth.address();
            let authority = auth.authority();
            authority.map(|authority| (authority, delegated_to))
        })
        .collect::<Vec<_>>();

    for (authority, delegated_to) in &auths {
        // if returns None, the authorization failed at one of the following checks:
        // - if the chain id check failed
        // - if nonce was u64::MAX
        // - if the signer couldn't be recovered <-- this case is not possible as we checked this on the above
        //   if let
        if let Some(authority_in_state) = journaled_state.state.get(authority) {
            // if the final code of the authority is equal to delegated address
            // or the delegated address is zero and the account code hash is KECCAK_EMPTY
            // we know the authorization went through
            if (delegated_to == &Address::ZERO && authority_in_state.info.code_hash == KECCAK_EMPTY)
                || authority_in_state
                    .info
                    .code
                    .as_ref()
                    .is_some_and(|code| *code == Bytecode::new_eip7702(*delegated_to))
            {
                // we set account changed for the authority
                let account = account_changes.entry(*authority).or_default();
                account.account_info_changed = true;
            }
        }
    }

    for entry in journal {
        match entry {
            JournalEntry::NonceChange { address, .. } | JournalEntry::NonceBump { address } => {
                let account = account_changes.entry(*address).or_default();
                account.account_info_changed = true;
            }
            JournalEntry::BalanceTransfer { from, to, .. } => {
                // No need to check balance for 0 value sent, revm does not add it to the journal
                let from = account_changes.entry(*from).or_default();
                from.account_info_changed = true;
                let to = account_changes.entry(*to).or_default();
                to.account_info_changed = true;
            }
            JournalEntry::StorageChanged { address, key, .. } => {
                let account = account_changes.entry(*address).or_default();
                account.storage_changes.insert(*key);
            }
            JournalEntry::CodeChange { address, .. } => {
                let account = account_changes.entry(*address).or_default();
                account.account_info_changed = true;
            }
            // Only added to the journal on smart contract creation
            JournalEntry::AccountCreated { address, .. } => {
                let account = account_changes.entry(*address).or_default();
                account.account_info_changed = true;
            }
            JournalEntry::AccountDestroyed {
                address,
                target,
                destroyed_status,
                had_balance,
            } => {
                // This event is produced only if acc.is_created() || !is_cancun_enabled
                // State is not changed:
                // * if we are after Cancun upgrade and
                // * Selfdestruct account that is created in the same transaction and
                // * Specify the target is same as selfdestructed account. The balance stays unchanged.

                if matches!(
                    destroyed_status,
                    SelfdestructionRevertStatus::RepeatedSelfdestruction
                ) {
                    // It was already destroyed before in the log, no need to do anything.
                    continue;
                }

                // transferred balance causes account diff change on target
                if address != target && !had_balance.is_zero() {
                    // mark changes to the target account
                    let target = account_changes.entry(*target).or_default();
                    target.account_info_changed = true;
                }
            }
            _ => {}
        }
    }
    native_debug!(
        accounts = account_changes.len(),
        "Total accounts for diff size"
    );

    // Check if it's a new address to charge for new index
    let mut addresses_to_check = Vec::with_capacity(account_changes.len());

    let mut account_based_diff = 0usize;
    let mut storage_based_diff = 0usize;

    for (addr, account) in account_changes {
        // cloning addresses to avoid borrowing issues
        addresses_to_check.push(addr);

        // Apply size of account_info
        if account.account_info_changed {
            let db_account_size = {
                let account = &state[&addr];
                if account.info.code_hash == KECCAK_EMPTY {
                    DB_ACCOUNT_SIZE_EOA
                } else {
                    DB_ACCOUNT_SIZE_CONTRACT
                }
            };
            // Account size is added because when any of those changes the db account is written to the state
            // because these fields are part of the account info and not state values
            account_based_diff += db_account_size + DB_ACCOUNT_KEY_SIZE;
        }

        // Apply size of changed slots
        let slot_size = STORAGE_KEY_SIZE + STORAGE_VALUE_SIZE; // key + value;

        storage_based_diff += slot_size * account.storage_changes.len();

        // No checks on code change as it is not part of the state diff
    }
    let mut new_account_based_diff = 0usize;
    for addr in addresses_to_check {
        if context.db_mut().is_first_time_committing_address(&addr) {
            new_account_based_diff += ACCOUNT_IDX_KEY_SIZE + ACCOUNT_IDX_SIZE;
        }
    }

    // final diff size
    (account_based_diff * ACCOUNT_DISCOUNTED_PERCENTAGE / 100)
        + (storage_based_diff * STORAGE_DISCOUNTED_PERCENTAGE / 100)
        + new_account_based_diff
}

// #[cfg_attr(feature = "native", instrument(level = "trace", skip(context)))]
fn change_balance<CTX: ContextTr>(
    context: &mut CTX,
    amount: U256,
    positive: bool,
    address: Address,
) -> Result<Option<InstructionResult>, <<CTX as ContextTr>::Db as Database>::Error> {
    let journaled_state = context.journal_mut();
    let mut account = journaled_state.load_account_mut(address)?;
    let balance = *account.balance();
    native_debug!(%balance);

    if positive {
        account.set_balance(balance.saturating_add(amount));
    } else if !account.decr_balance(amount) {
        return Ok(Some(InstructionResult::OutOfFunds));
    }

    Ok(None)
}

/// Decreases the balance of the caller by the given amount.
/// Returns Ok(Some) if the caller's balance is not enough.
fn decrease_caller_balance<CTX: ContextTr>(
    context: &mut CTX,
    amount: U256,
) -> Result<Option<InstructionResult>, <<CTX as ContextTr>::Db as Database>::Error> {
    let address = context.tx().caller();
    change_balance(context, amount, false, address)
}

#[cfg(feature = "native")]
pub(crate) fn diff_size_send_eth_eoa() -> usize {
    DB_ACCOUNT_KEY_SIZE * ACCOUNT_DISCOUNTED_PERCENTAGE / 100
        + (DB_ACCOUNT_SIZE_EOA + DB_ACCOUNT_KEY_SIZE) * ACCOUNT_DISCOUNTED_PERCENTAGE / 100
}
