//! Executes RPC requests (`eth_call`, `eth_estimateGas`, access lists, tracing) on Citrea's EVM.
//!
//! RPC execution runs the same handlers as block execution, including the L1 data fee, against a
//! throwaway working set. The types here keep the shapes the RPC code was written against.

use std::cell::RefCell;

use alloy_consensus::transaction::Recovered;
use alloy_consensus::{TxEip1559, TxEip2930, TxEip7702, TxLegacy};
use alloy_eips::eip2930::AccessList;
use alloy_eips::eip7702::SignedAuthorization;
use alloy_primitives::{Address, Bytes, Log, TxKind, U256};
use evm2::ethereum::TxEnvelope;
use evm2::interpreter::InstrStop;
use evm2::registry::HandlerError;
use evm2::Inspector;
use reth_rpc_eth_types::error::{EthApiError, RpcInvalidTransactionError};

use super::db::EvmDb;
use super::env::{BlockEnv, CfgEnv};
use super::executor::{CitreaEvm, CitreaTxResult};
use super::handler::{CitreaTypes, NotEnoughFundsForL1Fee};
use super::l1_fee::L1FeeTracker;
use super::state_writes::StateWrites;

/// Errors of RPC execution: the transaction is invalid, or the database failed.
pub(crate) type EVMError = HandlerError;

/// A transaction to simulate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TxEnv {
    /// EIP-2718 type: 0 legacy, 1 EIP-2930, 2 EIP-1559 or 4 EIP-7702.
    pub tx_type: u8,
    /// Sender.
    pub caller: Address,
    /// Gas limit.
    pub gas_limit: u64,
    /// Gas price, or the max fee per gas for EIP-1559 and EIP-7702.
    pub gas_price: u128,
    /// Max priority fee per gas for EIP-1559 and EIP-7702.
    pub gas_priority_fee: Option<u128>,
    /// Call target or create.
    pub kind: TxKind,
    /// Value.
    pub value: U256,
    /// Input data.
    pub data: Bytes,
    /// Chain ID.
    pub chain_id: Option<u64>,
    /// Nonce.
    pub nonce: u64,
    /// EIP-2930 access list.
    pub access_list: AccessList,
    /// EIP-7702 authorizations.
    pub authorization_list: Vec<SignedAuthorization>,
}

/// An EIP-7702 transaction cannot create a contract.
#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("EIP-7702 transactions cannot create contracts")]
pub(crate) struct Eip7702Create;

impl TxEnv {
    /// Returns the environment of a signed transaction.
    pub(crate) fn from_signed(
        tx: &reth_primitives_traits::Recovered<reth_ethereum_primitives::TransactionSigned>,
    ) -> Self {
        use alloy_consensus::Transaction;
        use alloy_eips::Typed2718;

        Self {
            tx_type: tx.ty(),
            caller: tx.signer(),
            gas_limit: tx.gas_limit(),
            gas_price: if tx.is_dynamic_fee() {
                tx.max_fee_per_gas()
            } else {
                tx.gas_price().unwrap_or_default()
            },
            gas_priority_fee: tx.max_priority_fee_per_gas(),
            kind: tx.kind(),
            value: tx.value(),
            data: tx.input().clone(),
            chain_id: tx.chain_id(),
            nonce: tx.nonce(),
            access_list: tx.access_list().cloned().unwrap_or_default(),
            authorization_list: tx.authorization_list().unwrap_or_default().to_vec(),
        }
    }

    /// Returns the transaction in the form the EVM executes it.
    pub(crate) fn to_evm_tx(&self) -> Result<Recovered<TxEnvelope>, HandlerError> {
        let chain_id = self.chain_id.unwrap_or_default();
        let max_priority_fee_per_gas = self.gas_priority_fee.unwrap_or_default();
        let envelope = match self.tx_type {
            0 => TxEnvelope::Legacy(TxLegacy {
                chain_id: self.chain_id,
                nonce: self.nonce,
                gas_price: self.gas_price,
                gas_limit: self.gas_limit,
                to: self.kind,
                value: self.value,
                input: self.data.clone(),
            }),
            1 => TxEnvelope::Eip2930(TxEip2930 {
                chain_id,
                nonce: self.nonce,
                gas_price: self.gas_price,
                gas_limit: self.gas_limit,
                to: self.kind,
                value: self.value,
                access_list: self.access_list.clone(),
                input: self.data.clone(),
            }),
            4 => {
                let TxKind::Call(to) = self.kind else {
                    return Err(HandlerError::external(Eip7702Create));
                };
                TxEip7702 {
                    chain_id,
                    nonce: self.nonce,
                    gas_limit: self.gas_limit,
                    max_fee_per_gas: self.gas_price,
                    max_priority_fee_per_gas,
                    to,
                    value: self.value,
                    access_list: self.access_list.clone(),
                    authorization_list: self.authorization_list.clone(),
                    input: self.data.clone(),
                }
                .into()
            }
            _ => TxEnvelope::Eip1559(TxEip1559 {
                chain_id,
                nonce: self.nonce,
                gas_limit: self.gas_limit,
                max_fee_per_gas: self.gas_price,
                max_priority_fee_per_gas,
                to: self.kind,
                value: self.value,
                access_list: self.access_list.clone(),
                input: self.data.clone(),
            }),
        };
        Ok(Recovered::new_unchecked(envelope, self.caller))
    }
}

/// Gas of an executed transaction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResultGas {
    total_gas_spent: u64,
    refunded: u64,
    floor_gas: u64,
}

impl ResultGas {
    /// Gas refunded after the EIP-7623 floor.
    pub(crate) const fn final_refunded(&self) -> u64 {
        if self.total_gas_spent.saturating_sub(self.refunded) < self.floor_gas {
            0
        } else {
            self.refunded
        }
    }

    /// Gas used by the transaction, as in its receipt.
    pub(crate) const fn tx_gas_used(&self) -> u64 {
        let spent = self.total_gas_spent.saturating_sub(self.refunded);
        if spent > self.floor_gas {
            spent
        } else {
            self.floor_gas
        }
    }
}

/// Output of a successful transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Output {
    Call(Bytes),
    Create(Bytes, Option<Address>),
}

impl Output {
    /// Returns the returned data.
    pub(crate) fn into_data(self) -> Bytes {
        match self {
            Self::Call(data) | Self::Create(data, _) => data,
        }
    }
}

/// Outcome of an executed transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ExecutionResult {
    Success {
        gas: ResultGas,
        logs: Vec<Log>,
        output: Output,
    },
    Revert {
        gas: ResultGas,
        output: Bytes,
    },
    Halt {
        reason: InstrStop,
        gas: ResultGas,
    },
}

impl ExecutionResult {
    fn new(result: CitreaTxResult, is_create: bool) -> Self {
        let gas = ResultGas {
            total_gas_spent: result.total_gas_spent,
            refunded: result.refunded,
            floor_gas: result.floor_gas,
        };
        if result.is_success() {
            let output = if is_create {
                Output::Create(result.output, result.created_address)
            } else {
                Output::Call(result.output)
            };
            Self::Success {
                gas,
                logs: result.logs,
                output,
            }
        } else if result.is_revert() {
            Self::Revert {
                gas,
                output: result.output,
            }
        } else {
            Self::Halt {
                reason: result.stop,
                gas,
            }
        }
    }

    pub(crate) const fn is_success(&self) -> bool {
        matches!(self, Self::Success { .. })
    }

    pub(crate) const fn gas(&self) -> &ResultGas {
        match self {
            Self::Success { gas, .. } | Self::Revert { gas, .. } | Self::Halt { gas, .. } => gas,
        }
    }

    /// Gas used by the transaction, as in its receipt.
    pub(crate) const fn tx_gas_used(&self) -> u64 {
        self.gas().tx_gas_used()
    }
}

/// An executed transaction and the state it writes.
#[derive(Clone, Debug)]
pub(crate) struct ResultAndState {
    pub(crate) result: ExecutionResult,
    pub(crate) state: StateWrites,
}

/// The L1 data fee of an executed transaction.
#[derive(Copy, Clone, Default, Debug)]
pub(crate) struct TxInfo {
    pub(crate) l1_diff_size: u64,
    #[allow(unused)]
    pub(crate) l1_fee: U256,
}

fn split(mut result: CitreaTxResult, is_create: bool) -> (ResultAndState, TxInfo) {
    let tx_info = TxInfo {
        l1_diff_size: result.ext.l1_diff_size,
        l1_fee: result.ext.l1_fee,
    };
    let state = std::mem::take(&mut result.ext.writes);
    let result = ExecutionResult::new(result, is_create);
    (ResultAndState { result, state }, tx_info)
}

/// Executes `tx_env` and returns its result and writes, without committing them.
pub(crate) fn execute_with_citrea_handler<C: sov_modules_api::Context>(
    db: EvmDb<'_, C>,
    config_env: CfgEnv,
    block_env: BlockEnv,
    tx_env: TxEnv,
    l1_fee_rate: u128,
) -> Result<(ResultAndState, TxInfo), EVMError> {
    let db = RefCell::new(db);
    let mut evm = CitreaEvm::new(&db, &block_env, &config_env, l1_fee_rate);
    let tx = tx_env.to_evm_tx()?;
    let result = evm.evm.transact(&tx).map(evm2::evm::ExecutedTx::discard)?;
    Ok(split(result, tx_env.kind.is_create()))
}

/// Like [`execute_with_citrea_handler`], with `inspector` observing the execution.
pub(crate) fn inspect_with_citrea_handler<C, I>(
    db: EvmDb<'_, C>,
    config_env: CfgEnv,
    block_env: BlockEnv,
    tx_env: TxEnv,
    l1_fee_rate: u128,
    inspector: &mut I,
) -> Result<(ResultAndState, TxInfo), EVMError>
where
    C: sov_modules_api::Context,
    I: Inspector<CitreaTypes>,
{
    let db = RefCell::new(db);
    inspect_with_shared_db(
        &db,
        &config_env,
        &block_env,
        &tx_env,
        l1_fee_rate,
        inspector,
    )
}

/// Like [`inspect_with_citrea_handler`], over a database the caller keeps.
pub(crate) fn inspect_with_shared_db<C, I>(
    db: &RefCell<EvmDb<'_, C>>,
    config_env: &CfgEnv,
    block_env: &BlockEnv,
    tx_env: &TxEnv,
    l1_fee_rate: u128,
    inspector: &mut I,
) -> Result<(ResultAndState, TxInfo), EVMError>
where
    C: sov_modules_api::Context,
    I: Inspector<CitreaTypes>,
{
    let mut evm = CitreaEvm::new(db, block_env, config_env, l1_fee_rate);
    let tx = tx_env.to_evm_tx()?;
    // The L1 fee tracker must observe every execution; the RPC inspector runs after it.
    let mut inspector = (L1FeeTracker, inspector);
    let result = evm
        .evm
        .transact_with_inspector(&tx, &mut inspector)
        .map(evm2::evm::ExecutedTx::discard)?;
    Ok(split(result, tx_env.kind.is_create()))
}

/// Converts an RPC execution error to the RPC error, following reth.
pub(crate) fn to_eth_api_error(error: EVMError) -> EthApiError {
    match error {
        HandlerError::Database(error) => EthApiError::from(error),
        HandlerError::Fatal(_) => EthApiError::InternalEthError,
        HandlerError::External(_) if error.external_ref::<NotEnoughFundsForL1Fee>().is_some() => {
            EthApiError::EvmCustom(error.to_string())
        }
        HandlerError::External(_) => EthApiError::EvmCustom(error.to_string()),
        error => RpcInvalidTransactionError::from(error).into(),
    }
}
