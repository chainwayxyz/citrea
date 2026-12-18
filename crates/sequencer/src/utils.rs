//! Commonly used code snippets

use alloy_network::eip2718::Decodable2718;
use alloy_primitives::Bytes;
use reth_ethereum_primitives::PooledTransactionVariant;
use reth_primitives_traits::{Recovered, SignedTransaction};
use reth_rpc_eth_types::error::{EthApiError, EthResult};

/// Decodes an EIP-2718 transaction envelope and recovers the transaction's signer.
///
/// See [`Decodable2718::decode_2718`] for the decoding step.
pub(crate) fn recover_raw_transaction(
    data: Bytes,
) -> EthResult<Recovered<PooledTransactionVariant>> {
    if data.is_empty() {
        return Err(EthApiError::EmptyRawTransactionData);
    }

    let transaction: PooledTransactionVariant = Decodable2718::decode_2718(&mut data.as_ref())
        .map_err(|_| EthApiError::FailedToDecodeSignedTransaction)?;

    transaction
        .try_into_recovered()
        .or(Err(EthApiError::InvalidTransactionSignature))
}
