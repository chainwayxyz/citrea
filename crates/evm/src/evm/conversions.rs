use alloy_eips::eip2718::Decodable2718;
use alloy_primitives::Bytes as RethBytes;
#[cfg(feature = "native")]
use alloy_primitives::U256;
use reth_ethereum_primitives::TransactionSigned;
use reth_primitives_traits::{Recovered, SignedTransaction};

use super::primitive_types::{
    CitreaReceiptWithBloom, RlpEvmTransaction, TransactionSignedAndRecovered,
};
use super::system_events::SYSTEM_SIGNATURE;
use super::AccountInfo;
use crate::SYSTEM_SIGNER;

impl From<AccountInfo> for reth_primitives_traits::Account {
    fn from(acc: AccountInfo) -> Self {
        Self {
            balance: acc.balance,
            bytecode_hash: acc.code_hash,
            nonce: acc.nonce,
        }
    }
}

/// Returns the transaction in the form the EVM executes it.
pub(crate) fn to_evm_tx(
    tx: &Recovered<TransactionSigned>,
) -> alloy_consensus::transaction::Recovered<evm2::ethereum::TxEnvelope> {
    alloy_consensus::transaction::Recovered::new_unchecked(tx.inner().clone().into(), tx.signer())
}

#[derive(Debug, PartialEq, Clone)]
pub enum ConversionError {
    EmptyRawTransactionData,
    FailedToDecodeSignedTransaction,
    InvalidSignature,
}

impl TryFrom<RlpEvmTransaction> for TransactionSigned {
    type Error = ConversionError;

    fn try_from(data: RlpEvmTransaction) -> Result<Self, Self::Error> {
        let data = RethBytes::from(data.rlp);
        if data.is_empty() {
            return Err(ConversionError::EmptyRawTransactionData);
        }

        // According to this pr: https://github.com/paradigmxyz/reth/pull/11218
        // decode_enveloped -> decode_2718
        TransactionSigned::decode_2718(&mut data.as_ref())
            .map_err(|_| ConversionError::FailedToDecodeSignedTransaction)
    }
}

impl TryFrom<RlpEvmTransaction> for Recovered<TransactionSigned> {
    type Error = ConversionError;

    fn try_from(evm_tx: RlpEvmTransaction) -> Result<Self, Self::Error> {
        let tx = TransactionSigned::try_from(evm_tx)?;
        if tx.signature() == &SYSTEM_SIGNATURE {
            return Ok(Self::new_unchecked(tx, SYSTEM_SIGNER));
        }
        tx.try_into_recovered()
            .map_err(|_| ConversionError::InvalidSignature)
    }
}

impl From<TransactionSignedAndRecovered> for Recovered<TransactionSigned> {
    fn from(value: TransactionSignedAndRecovered) -> Self {
        Self::new_unchecked(value.signed_transaction, value.signer)
    }
}

#[cfg(feature = "native")]
pub(crate) fn sealed_block_to_block_env(
    sealed_header: &reth_primitives_traits::SealedHeader,
) -> super::env::BlockEnv {
    use citrea_primitives::forks::fork_from_block_number;

    use super::env::BlobExcessGasAndPrice;
    use crate::citrea_spec_id_to_evm_spec_id;
    let evm_spec_id =
        citrea_spec_id_to_evm_spec_id(fork_from_block_number(sealed_header.number).spec_id);
    super::env::BlockEnv {
        slot_num: 0,
        number: U256::from(sealed_header.number),
        beneficiary: sealed_header.beneficiary,
        timestamp: U256::from(sealed_header.timestamp),
        prevrandao: Some(sealed_header.mix_hash),
        basefee: sealed_header.base_fee_per_gas.unwrap_or_default(),
        gas_limit: sealed_header.gas_limit,
        difficulty: U256::from(0),
        blob_excess_gas_and_price: sealed_header
            .excess_blob_gas
            .or(Some(0))
            .map(|gas| BlobExcessGasAndPrice::new_with_spec(gas, evm_spec_id)),
    }
}

/// Converts CitreaReceiptWithBloom to Reth Receipt
impl From<&CitreaReceiptWithBloom> for reth_ethereum_primitives::Receipt {
    fn from(receipt: &CitreaReceiptWithBloom) -> Self {
        receipt.receipt.receipt.clone()
    }
}
