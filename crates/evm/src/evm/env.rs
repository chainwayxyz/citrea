//! Block and chain environments for Citrea's EVM.
//!
//! These are Citrea's own types, so the rest of the crate does not depend on the EVM library's
//! environment types. [`CfgEnv::version`] and [`BlockEnv::to_evm2`] are the only places that map
//! them to evm2.

use alloy_primitives::{Address, B256, U256};
pub use evm2::SpecId;
use evm2::{EvmFeatures, Version};

/// Blob gas fields of a block. Citrea has no blobs, so the excess blob gas is always zero and the
/// price is the minimum, but `BLOBBASEFEE` still reads the price.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlobExcessGasAndPrice {
    /// Excess blob gas of the block.
    pub excess_blob_gas: u64,
    /// Blob gas price derived from `excess_blob_gas`.
    pub blob_gasprice: u128,
}

impl BlobExcessGasAndPrice {
    /// Derives the blob gas price with the update fraction of `spec` (EIP-4844, EIP-7691).
    pub fn new_with_spec(excess_blob_gas: u64, spec: SpecId) -> Self {
        let update_fraction = if spec.enables(SpecId::PRAGUE) {
            alloy_eips::eip7691::BLOB_GASPRICE_UPDATE_FRACTION_PECTRA
        } else {
            alloy_eips::eip4844::BLOB_GASPRICE_UPDATE_FRACTION
        };
        let blob_gasprice = alloy_eips::eip4844::fake_exponential(
            alloy_eips::eip4844::BLOB_TX_MIN_BLOB_GASPRICE,
            excess_blob_gas as u128,
            update_fraction,
        );
        Self {
            excess_blob_gas,
            blob_gasprice,
        }
    }
}

/// Block environment of an L2 block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockEnv {
    /// Block number.
    pub number: U256,
    /// Fee recipient (`COINBASE`).
    pub beneficiary: Address,
    /// Block timestamp.
    pub timestamp: U256,
    /// Block gas limit.
    pub gas_limit: u64,
    /// EIP-1559 base fee.
    pub basefee: u64,
    /// Difficulty, always zero after the merge.
    pub difficulty: U256,
    /// `PREVRANDAO`.
    pub prevrandao: Option<B256>,
    /// Blob gas fields.
    pub blob_excess_gas_and_price: Option<BlobExcessGasAndPrice>,
    /// Unused slot number.
    pub slot_num: u64,
}

/// Same defaults as revm's `BlockEnv`.
impl Default for BlockEnv {
    fn default() -> Self {
        Self {
            number: U256::ZERO,
            beneficiary: Address::ZERO,
            timestamp: U256::ONE,
            gas_limit: u64::MAX,
            basefee: 0,
            difficulty: U256::ZERO,
            prevrandao: Some(B256::ZERO),
            blob_excess_gas_and_price: Some(BlobExcessGasAndPrice::new_with_spec(
                0,
                SpecId::PRAGUE,
            )),
            slot_num: 0,
        }
    }
}

impl BlockEnv {
    /// Returns the evm2 block environment.
    pub(crate) fn to_evm2<E: Copy + Default>(&self) -> evm2::env::BlockEnvExt<E> {
        evm2::env::BlockEnvExt {
            number: self.number,
            beneficiary: self.beneficiary,
            timestamp: self.timestamp,
            gas_limit: U256::from(self.gas_limit),
            basefee: U256::from(self.basefee),
            difficulty: self.difficulty,
            prevrandao: self
                .prevrandao
                .map(|prevrandao| U256::from_be_bytes(prevrandao.0))
                .unwrap_or_default(),
            blob_basefee: U256::from(
                self.blob_excess_gas_and_price
                    .map(|blob| blob.blob_gasprice)
                    .unwrap_or_default(),
            ),
            slot_num: U256::from(self.slot_num),
            ..Default::default()
        }
    }
}

/// Chain configuration for one execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfgEnv {
    /// Chain ID used by `CHAINID` and transaction validation.
    pub chain_id: u64,
    /// Ethereum spec the L2 block runs under.
    pub spec: SpecId,
    /// Deployed code size limit. The initcode limit is twice this value.
    pub limit_contract_code_size: Option<usize>,
    /// Skips the transaction gas limit check against the block gas limit (RPC simulations).
    pub disable_block_gas_limit: bool,
    /// Skips EIP-3607 sender code rejection (RPC simulations).
    pub disable_eip3607: bool,
    /// Skips the gas price check against the base fee (RPC simulations).
    pub disable_base_fee: bool,
    /// Skips the transaction nonce check (RPC simulations).
    pub disable_nonce_check: bool,
}

impl CfgEnv {
    /// Returns a configuration for `spec` with every check enabled.
    pub fn new_with_spec(spec: SpecId) -> Self {
        Self {
            chain_id: 1,
            spec,
            limit_contract_code_size: None,
            disable_block_gas_limit: false,
            disable_eip3607: false,
            disable_base_fee: false,
            disable_nonce_check: false,
        }
    }

    /// Returns the Ethereum spec.
    pub fn spec(&self) -> &SpecId {
        &self.spec
    }

    /// Returns the evm2 version for this configuration.
    pub(crate) fn version(&self) -> Version {
        let mut version = Version::new(self.spec);
        version.chain_id = self.chain_id;
        if let Some(limit) = self.limit_contract_code_size {
            version.max_code_size = limit;
            // Same as revm: the initcode limit defaults to twice the code size limit.
            version.max_initcode_size = limit.saturating_mul(2);
        }
        // Memory growth is bounded by gas alone, natively and in the circuit. At Citrea's gas
        // limits memory cannot reach a few MiB, so this limit is never hit.
        version.memory_limit = u32::MAX as u64;
        let features = &mut version.features;
        features.set(
            EvmFeatures::BLOCK_GAS_LIMIT_CHECK,
            !self.disable_block_gas_limit,
        );
        features.set(EvmFeatures::EIP3607, !self.disable_eip3607);
        features.set(EvmFeatures::BASE_FEE_CHECK, !self.disable_base_fee);
        features.set(EvmFeatures::NONCE_CHECK, !self.disable_nonce_check);
        version
    }
}
