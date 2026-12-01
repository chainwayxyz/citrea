use std::collections::HashMap;

use alloy_consensus::constants::{
    EMPTY_OMMER_ROOT_HASH, EMPTY_RECEIPTS, EMPTY_TRANSACTIONS, EMPTY_WITHDRAWALS, KECCAK_EMPTY,
};
use alloy_consensus::Header;
use alloy_eips::eip1559::BaseFeeParams;
use alloy_eips::eip7685::EMPTY_REQUESTS_HASH;
use alloy_primitives::{keccak256, Address, Bloom, Bytes, B256, U256};
use citrea_primitives::forks::fork_from_block_number;
use revm::primitives::hardfork::SpecId;
use revm::state::Bytecode;
use serde::{Deserialize, Deserializer};
use sov_modules_api::prelude::*;
use sov_modules_api::WorkingSet;

use crate::evm::db_init::InitEvmDb;
use crate::evm::primitive_types::Block;
use crate::evm::{AccountInfo, EvmChainConfig};
#[cfg(all(test, feature = "native"))]
use crate::tests::DEFAULT_CHAIN_ID;
use crate::{citrea_spec_id_to_evm_spec_id, Evm};

/// Evm account.
#[derive(Clone, Debug, serde::Serialize, Eq, PartialEq)]
pub struct AccountData {
    /// Account address.
    pub address: Address,
    /// Account balance.
    pub balance: U256,
    /// Code hash.
    pub code_hash: B256,
    /// Smart contract code.
    pub code: Bytes,
    #[serde(
        default = "Default::default",
        skip_serializing_if = "HashMap::is_empty"
    )]
    /// Smart contract storage
    pub storage: HashMap<U256, U256>,
    /// Account nonce.
    pub nonce: u64,
}

impl AccountData {
    /// Create new account.
    pub fn new(
        address: Address,
        balance: U256,
        code: Bytes,
        nonce: u64,
        storage: HashMap<U256, U256>,
    ) -> Self {
        let code_hash = if code.is_empty() {
            KECCAK_EMPTY
        } else {
            keccak256(&code)
        };
        AccountData {
            address,
            balance,
            code_hash,
            code,
            nonce,
            storage,
        }
    }

    /// Empty code hash.
    pub fn empty_code() -> B256 {
        KECCAK_EMPTY
    }

    /// Account balance.
    pub fn balance(balance: u64) -> U256 {
        U256::from(balance)
    }
}

impl<'de> Deserialize<'de> for AccountData {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct AccountDataHelper {
            address: Address,
            balance: U256,
            code: Bytes,
            #[serde(
                default = "Default::default",
                skip_serializing_if = "HashMap::is_empty"
            )]
            storage: HashMap<U256, U256>,
        }

        let helper = AccountDataHelper::deserialize(deserializer)?;
        let (code_hash, nonce) = if helper.code.is_empty() {
            (KECCAK_EMPTY, 0)
        } else {
            (keccak256(&helper.code), 1)
        };

        Ok(AccountData {
            address: helper.address,
            balance: helper.balance,
            code_hash,
            code: helper.code,
            nonce,
            storage: helper.storage,
        })
    }
}

/// Genesis configuration.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, Eq, PartialEq)]
pub struct EvmConfig {
    /// Genesis accounts.
    pub data: Vec<AccountData>,
    /// Chain id.
    pub chain_id: u64,
    /// Limits size of contract code size.
    pub limit_contract_code_size: Option<usize>,
    /// Coinbase where all the fees go
    pub coinbase: Address,
    /// Starting base fee.
    pub starting_base_fee: u64,
    /// Gas limit for single block
    pub block_gas_limit: u64,
    /// Base fee params.
    pub base_fee_params: BaseFeeParams,
    /// Timestamp of the genesis block.
    pub timestamp: u64,
    /// Extra data for the genesis block.
    pub extra_data: Bytes,
    /// Nonce of the genesis block.
    pub nonce: u64,
    /// Difficulty of the genesis block.
    pub difficulty: U256,
}

#[cfg(all(test, feature = "native"))]
impl Default for EvmConfig {
    fn default() -> Self {
        use alloy_eips::eip1559::{ETHEREUM_BLOCK_GAS_LIMIT_30M, INITIAL_BASE_FEE};
        Self {
            data: vec![],
            chain_id: DEFAULT_CHAIN_ID,
            limit_contract_code_size: None,
            // spec: vec![(0, SpecId::SHANGHAI)].into_iter().collect(),
            coinbase: Address::ZERO,
            starting_base_fee: INITIAL_BASE_FEE,
            block_gas_limit: ETHEREUM_BLOCK_GAS_LIMIT_30M,
            base_fee_params: BaseFeeParams::ethereum(),
            timestamp: 0,
            extra_data: Bytes::default(),
            nonce: 0,
            difficulty: U256::ZERO,
        }
    }
}

impl<C: sov_modules_api::Context> Evm<C> {
    pub(crate) fn init_module(
        &self,
        config: &<Self as sov_modules_api::Module>::Config,
        working_set: &mut WorkingSet<C::Storage>,
    ) {
        let citrea_spec = fork_from_block_number(0);

        // the spec id param doesn't matter here at all
        let mut evm_db = self.get_db(working_set, citrea_spec.spec_id);

        for acc in &config.data {
            let code = Bytecode::new_raw(acc.code.clone());
            // hash_slow returns EMPTY_KECCAK if code is empty
            let code_hash = if !code.is_empty() {
                Some(code.hash_slow())
            } else {
                None
            };
            evm_db.insert_account_info(
                acc.address,
                AccountInfo {
                    balance: acc.balance,
                    code_hash,
                    nonce: acc.nonce,
                },
            );

            if !acc.code.is_empty() {
                evm_db.insert_code(acc.code_hash, code);

                for (k, v) in acc.storage.iter() {
                    evm_db.insert_storage(acc.address, *k, *v);
                }
            }
        }

        let chain_cfg = EvmChainConfig {
            chain_id: config.chain_id,
            limit_contract_code_size: config.limit_contract_code_size,
            coinbase: config.coinbase,
            block_gas_limit: config.block_gas_limit,
            base_fee_params: config.base_fee_params,
        };

        self.cfg.set(&chain_cfg, working_set);

        let evm_spec = citrea_spec_id_to_evm_spec_id(citrea_spec.spec_id);

        let header = Header {
            parent_hash: B256::default(),
            ommers_hash: EMPTY_OMMER_ROOT_HASH,
            beneficiary: config.coinbase,
            // This will be set in finalize_hook or in the next begin_slot_hook
            state_root: KECCAK_EMPTY,
            transactions_root: EMPTY_TRANSACTIONS,
            receipts_root: EMPTY_RECEIPTS,
            logs_bloom: Bloom::default(),
            difficulty: config.difficulty,
            number: 0,
            gas_limit: config.block_gas_limit,
            gas_used: 0,
            timestamp: config.timestamp,
            mix_hash: B256::default(),
            nonce: config.nonce.into(),
            base_fee_per_gas: Some(config.starting_base_fee),
            extra_data: config.extra_data.clone(),
            // EIP-4844 related fields
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            withdrawals_root: Some(EMPTY_WITHDRAWALS),
            // EIP-4788 related field
            // unrelated for rollups
            parent_beacon_block_root: Some(B256::ZERO),
            block_access_list_hash: None,
            slot_number: None,
            requests_hash: if let SpecId::PRAGUE = evm_spec {
                Some(EMPTY_REQUESTS_HASH)
            } else {
                None
            },
        };

        let block = Block {
            header,
            l1_fee_rate: 0,
            transactions: 0u64..0u64,
        };

        self.head.set(&block, working_set);

        #[cfg(feature = "native")]
        self.pending_head
            .set(&block, &mut working_set.accessory_state());
    }
}

#[cfg(all(test, feature = "native"))]
mod tests {
    use std::collections::HashMap;
    use std::str::FromStr;

    use alloy_primitives::{hex, keccak256, Address, Bytes};

    use super::U256;
    use crate::{AccountData, EvmConfig};

    #[test]
    fn test_config_deserialization() {
        let address = Address::from_str("0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266").unwrap();
        let config = EvmConfig {
            data: vec![AccountData {
                address,
                balance: AccountData::balance(u64::MAX),
                code_hash: AccountData::empty_code(),
                code: Bytes::default(),
                nonce: 0,
                storage: Default::default(),
            }],
            chain_id: 1,
            limit_contract_code_size: None,
            timestamp: 0,
            nonce: 0,
            difficulty: U256::ZERO,
            extra_data: Bytes::default(),
            ..Default::default()
        };

        let data = r#"
        {
            "data":[
                {
                    "address":"0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
                    "balance":"0xffffffffffffffff",
                    "code":"0x"
                }],
                "chain_id":1,
                "limit_contract_code_size":null,
                "spec":{
                    "0":"SHANGHAI"
                },
                "coinbase":"0x0000000000000000000000000000000000000000",
                "starting_base_fee":1000000000,
                "block_gas_limit":30000000,
                "base_fee_params":{
                    "max_change_denominator":8,
                    "elasticity_multiplier":2
                },
                "difficulty": 0,
                "extra_data": "0x",
                "timestamp": 0,
                "nonce": 0
        }"#;

        let parsed_config: EvmConfig = serde_json::from_str(data).unwrap();
        assert_eq!(config, parsed_config);

        let mut storage = HashMap::new();
        storage.insert(U256::from(0), U256::from(0x1234));
        storage.insert(
            U256::from_be_slice(
                &hex::decode("6661e9d6d8b923d5bbaab1b96e1dd51ff6ea2a93520fdc9eb75d059238b8c5e9")
                    .unwrap(),
            ),
            U256::from(1),
        );

        let address = Address::from_str("0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266").unwrap();
        let code = hex!("60606040526000357c0100000000000000000000000000000000000000000000000000000000900463ffffffff168063a223e05d1461006a578063");
        let config = EvmConfig {
            data: vec![AccountData {
                address,
                balance: AccountData::balance(u64::MAX),
                code_hash: keccak256(code),
                code: code.into(),
                nonce: 1,
                storage,
            }],
            chain_id: 1,
            limit_contract_code_size: None,
            ..Default::default()
        };

        // code and hash are invalid
        // just to test that serialization works
        let data = r#"
        {
            "data":[
                {
                    "address":"0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
                    "balance":"0xffffffffffffffff",
                    "code":"0x60606040526000357c0100000000000000000000000000000000000000000000000000000000900463ffffffff168063a223e05d1461006a578063",
                    "storage": {
                        "0x0000000000000000000000000000000000000000000000000000000000000000": "0x1234",
                        "0x6661e9d6d8b923d5bbaab1b96e1dd51ff6ea2a93520fdc9eb75d059238b8c5e9": "0x01"
                    }
                }],
                "chain_id":1,
                "limit_contract_code_size":null,
                "spec":{
                    "0":"SHANGHAI"
                },
                "coinbase":"0x0000000000000000000000000000000000000000",
                "starting_base_fee":1000000000,
                "block_gas_limit":30000000,
                "base_fee_params":{
                    "max_change_denominator":8,
                    "elasticity_multiplier":2
                },
                "difficulty": 0,
                "extra_data": "0x",
                "timestamp": 0,
                "nonce": 0
        }"#;

        let parsed_config: EvmConfig = serde_json::from_str(data).unwrap();
        assert_eq!(config, parsed_config)
    }
}
