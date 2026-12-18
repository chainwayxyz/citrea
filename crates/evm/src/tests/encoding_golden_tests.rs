//! Golden encoding tests.
//!
//! These tests compare EVM encodings byte for byte with `encoding_golden.json`, recorded
//! with revm 21, reth 1.3.7, and alloy 0.13. Changes to Borsh or BCS encodings can change
//! the state root or make existing databases and batch-proof witnesses unreadable.
//! The tests also pin RLP encodings and derived hashes because they affect block,
//! transaction, and receipt hashes.
//!
//! Run with `CITREA_UPDATE_ENCODING_GOLDEN=1` to rewrite the fixture. Only do that for an
//! intentional, fork-gated format change.

use std::collections::BTreeMap;
use std::path::PathBuf;

use alloy_consensus::constants::{EMPTY_OMMER_ROOT_HASH, EMPTY_WITHDRAWALS, KECCAK_EMPTY};
use alloy_consensus::{
    proofs, Header as AlloyHeader, ReceiptWithBloom, SignableTransaction, TxEip1559, TxEip2930,
    TxEip7702, TxLegacy, TxReceipt,
};
use alloy_eips::eip1559::BaseFeeParams;
use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_eips::eip7685::EMPTY_REQUESTS_HASH;
use alloy_eips::eip7702::Authorization;
use alloy_primitives::{
    address, b256, bytes, keccak256, Address, Bloom, Bytes, Log, LogData, TxKind, B256, B64, U256,
};
use alloy_rlp::{Decodable, Encodable};
use citrea_primitives::basefee::calculate_next_block_base_fee;
use sov_modules_api::SpecId as CitreaSpecId;
use sov_state::codec::{BcsCodec, BorshCodec};
use sov_state::storage::{StateKeyCodec, StateValueCodec};

use self::compat::{
    stored_code, Receipt, RecoverSigner as _, Signature, StoredCode, TransactionSigned,
};
use crate::evm::primitive_types::{
    Block, CitreaReceiptWithBloom, SealedBlock, TransactionSignedAndRecovered,
};
use crate::evm::{AccountInfo, EvmChainConfig};
use crate::smart_contracts::SimpleStorageContract;

/// Adapts dependency-specific types and helpers for the encoding tests.
mod compat {
    /// Provides `recover_signer`.
    pub(super) use alloy_consensus::transaction::SignerRecoverable as RecoverSigner;
    use alloy_primitives::Bytes;
    pub(super) use alloy_primitives::Signature;
    pub(super) use reth_ethereum_primitives::{Receipt, TransactionSigned};

    /// The value type of `Evm::offchain_code`.
    pub(super) type StoredCode = crate::evm::stored_bytecode::StoredBytecode;

    /// The offchain value written for runtime code `raw`.
    pub(super) fn stored_code(raw: Bytes) -> StoredCode {
        StoredCode::from_runtime(&evm2::bytecode::Bytecode::new_raw(raw))
    }
}

const UPDATE_ENV: &str = "CITREA_UPDATE_ENCODING_GOLDEN";

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/encoding_golden.json")
}

#[derive(Default)]
struct Golden(BTreeMap<String, String>);

impl Golden {
    fn bytes(&mut self, name: impl Into<String>, bytes: impl AsRef<[u8]>) {
        let name = name.into();
        let prev = self.0.insert(name.clone(), hex::encode(bytes.as_ref()));
        assert!(prev.is_none(), "duplicate golden vector {name}");
    }

    fn value(&mut self, name: impl Into<String>, value: impl ToString) {
        let name = name.into();
        let prev = self.0.insert(name.clone(), value.to_string());
        assert!(prev.is_none(), "duplicate golden vector {name}");
    }
}

fn rlp<T: Encodable>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    value.encode(&mut out);
    out
}

/// Checks that an RLP round trip preserves the value and its original encoding.
fn rlp_roundtrip<T: Encodable + Decodable + PartialEq + core::fmt::Debug>(value: &T) {
    let encoded = rlp(value);
    let decoded = T::decode(&mut encoded.as_slice()).expect("golden RLP decodes");
    assert_eq!(&decoded, value);
    assert_eq!(rlp(&decoded), encoded);
}

fn addresses() -> Vec<Address> {
    vec![
        Address::ZERO,
        address!("3100000000000000000000000000000000000001"),
        address!("deadbeefcafebabe0123456789abcdef01234567"),
        Address::repeat_byte(0xff),
    ]
}

fn u256s() -> Vec<U256> {
    vec![
        U256::ZERO,
        U256::from(1u64),
        U256::from(u64::MAX) + U256::from(1u64),
        U256::from_be_bytes(*b256!(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )),
        U256::MAX,
    ]
}

fn b256s() -> Vec<B256> {
    vec![B256::ZERO, keccak256(b"citrea"), B256::repeat_byte(0xff)]
}

/// Runtime code samples for jump-table and padding edge cases.
fn code_samples() -> Vec<(&'static str, Bytes)> {
    use evm2::interpreter::op::{JUMPDEST, POP, PUSH1, PUSH32, STOP};
    vec![
        ("empty", Bytes::new()),
        ("stop", Bytes::from(vec![STOP])),
        // Both positions contain `0x5b`. Index 1 is PUSH1 data and index 3 is a JUMPDEST.
        (
            "push_data_jumpdest",
            Bytes::from(vec![PUSH1, JUMPDEST, POP, JUMPDEST, STOP]),
        ),
        // Truncated PUSH32 immediate at the end of the code.
        ("trailing_push32", Bytes::from(vec![JUMPDEST, PUSH32, 0x01])),
        // More than one byte of jump table.
        ("jumpdests_17", Bytes::from(vec![JUMPDEST; 17])),
        (
            "simple_storage",
            Bytes::from(SimpleStorageContract::default().byte_code()),
        ),
        (
            "eip7702",
            bytes!("ef01001111111111111111111111111111111111111111"),
        ),
    ]
}

fn chain_configs() -> Vec<EvmChainConfig> {
    vec![
        EvmChainConfig {
            chain_id: 4114,
            limit_contract_code_size: None,
            coinbase: address!("3100000000000000000000000000000000000005"),
            block_gas_limit: 10_000_000,
            base_fee_params: BaseFeeParams::ethereum(),
        },
        EvmChainConfig {
            chain_id: u64::MAX,
            limit_contract_code_size: Some(0x6000),
            coinbase: Address::repeat_byte(0xab),
            block_gas_limit: u64::MAX,
            base_fee_params: BaseFeeParams::new(u128::MAX, 3),
        },
    ]
}

/// A fixed signing key. ECDSA signing is deterministic (RFC 6979), so the signed
/// transactions, and therefore every hash derived from them, are reproducible.
fn signer() -> alloy::signers::local::PrivateKeySigner {
    alloy::signers::local::PrivateKeySigner::from_bytes(&b256!(
        "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
    ))
    .unwrap()
}

fn sign<T: SignableTransaction<Signature>>(tx: T) -> Vec<u8>
where
    alloy_consensus::TxEnvelope: From<alloy_consensus::Signed<T>>,
{
    use alloy::signers::SignerSync;
    let signature = signer().sign_hash_sync(&tx.signature_hash()).unwrap();
    alloy_consensus::TxEnvelope::from(tx.into_signed(signature)).encoded_2718()
}

/// EIP-2718 encodings of one signed transaction of every type Citrea accepts.
fn raw_transactions() -> Vec<(&'static str, Vec<u8>)> {
    let access_list = AccessList(vec![AccessListItem {
        address: address!("3100000000000000000000000000000000000002"),
        storage_keys: vec![B256::ZERO, B256::repeat_byte(0x01)],
    }]);
    let authorization = {
        use alloy::signers::SignerSync;
        let auth = Authorization {
            chain_id: U256::from(4114u64),
            address: address!("1111111111111111111111111111111111111111"),
            nonce: 7,
        };
        let signature = signer().sign_hash_sync(&auth.signature_hash()).unwrap();
        auth.into_signed(signature)
    };
    vec![
        (
            "legacy_eip155",
            sign(TxLegacy {
                chain_id: Some(4114),
                nonce: 0,
                gas_price: 10_000_000,
                gas_limit: 21_000,
                to: TxKind::Call(Address::repeat_byte(0x22)),
                value: U256::from(1_000_000_000_000_000_000u128),
                input: Bytes::new(),
            }),
        ),
        (
            "legacy_create_pre_eip155",
            sign(TxLegacy {
                chain_id: None,
                nonce: 1,
                gas_price: 1,
                gas_limit: 1_000_000,
                to: TxKind::Create,
                value: U256::ZERO,
                input: Bytes::from(SimpleStorageContract::default().byte_code()),
            }),
        ),
        (
            "eip2930",
            sign(TxEip2930 {
                chain_id: 4114,
                nonce: 2,
                gas_price: 12_345,
                gas_limit: 100_000,
                to: TxKind::Call(Address::repeat_byte(0x33)),
                value: U256::from(5u64),
                access_list: access_list.clone(),
                input: bytes!("a9059cbb"),
            }),
        ),
        (
            "eip1559",
            sign(TxEip1559 {
                chain_id: 4114,
                nonce: 3,
                gas_limit: 1_000_000,
                max_fee_per_gas: 100_000_000_000,
                max_priority_fee_per_gas: 1_000,
                to: TxKind::Call(address!("3100000000000000000000000000000000000002")),
                value: U256::MAX,
                access_list,
                input: Bytes::from(vec![0xab; 100]),
            }),
        ),
        (
            "eip1559_create",
            sign(TxEip1559 {
                chain_id: 4114,
                nonce: 4,
                gas_limit: 1_000_000,
                max_fee_per_gas: 1,
                max_priority_fee_per_gas: 0,
                to: TxKind::Create,
                value: U256::ZERO,
                access_list: AccessList::default(),
                input: Bytes::from(SimpleStorageContract::default().byte_code()),
            }),
        ),
        (
            "eip7702",
            sign(TxEip7702 {
                chain_id: 4114,
                nonce: 5,
                gas_limit: 100_000,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 1,
                to: Address::repeat_byte(0x44),
                value: U256::ZERO,
                access_list: AccessList::default(),
                authorization_list: vec![authorization],
                input: Bytes::new(),
            }),
        ),
    ]
}

fn header(number: u64, prague: bool) -> AlloyHeader {
    // Mirrors the header built in `Evm::end_block_hook`.
    AlloyHeader {
        parent_hash: keccak256(number.to_be_bytes()),
        ommers_hash: EMPTY_OMMER_ROOT_HASH,
        beneficiary: address!("3100000000000000000000000000000000000005"),
        state_root: KECCAK_EMPTY,
        transactions_root: B256::repeat_byte(0x01),
        receipts_root: B256::repeat_byte(0x02),
        withdrawals_root: Some(EMPTY_WITHDRAWALS),
        logs_bloom: Bloom::repeat_byte(0x10),
        difficulty: U256::ZERO,
        number,
        gas_limit: 10_000_000,
        gas_used: 1_234_567,
        timestamp: 1_750_000_000 + number,
        mix_hash: B256::ZERO,
        nonce: B64::ZERO,
        base_fee_per_gas: Some(10_000_000),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some(B256::ZERO),
        requests_hash: prague.then_some(EMPTY_REQUESTS_HASH),
        extra_data: Bytes::new(),
        ..Default::default()
    }
}

fn logs(seed: u8, count: usize) -> Vec<Log> {
    (0..count)
        .map(|i| Log {
            address: Address::repeat_byte(seed.wrapping_add(i as u8)),
            data: LogData::new_unchecked(
                (0..i % 5)
                    .map(|t| B256::repeat_byte(t as u8 + seed))
                    .collect(),
                Bytes::from(vec![seed; i * 7]),
            ),
        })
        .collect()
}

fn collect() -> Golden {
    let mut g = Golden::default();

    // ---- Borsh state codecs (JMT keys and values) ----
    for (i, a) in addresses().iter().enumerate() {
        g.bytes(
            format!("borsh/key/address/{i}"),
            StateKeyCodec::<Address>::encode_key(&BorshCodec, a),
        );
    }
    for (i, v) in u256s().iter().enumerate() {
        g.bytes(
            format!("borsh/key/u256/{i}"),
            StateKeyCodec::<U256>::encode_key(&BorshCodec, v),
        );
        g.bytes(
            format!("borsh/value/u256/{i}"),
            StateValueCodec::<U256>::encode_value(&BorshCodec, v),
        );
    }
    for (i, v) in b256s().iter().enumerate() {
        g.bytes(
            format!("borsh/key/b256/{i}"),
            StateKeyCodec::<B256>::encode_key(&BorshCodec, v),
        );
        g.bytes(
            format!("borsh/value/b256/{i}"),
            StateValueCodec::<B256>::encode_value(&BorshCodec, v),
        );
    }
    for v in [0u64, 1, u64::MAX] {
        g.bytes(
            format!("borsh/key/u64/{v}"),
            StateKeyCodec::<u64>::encode_key(&BorshCodec, &v),
        );
        g.bytes(
            format!("borsh/value/u64/{v}"),
            StateValueCodec::<u64>::encode_value(&BorshCodec, &v),
        );
    }
    let account_infos = [
        AccountInfo::default(),
        AccountInfo {
            balance: U256::MAX,
            nonce: u64::MAX,
            code_hash: Some(keccak256(b"code")),
        },
        AccountInfo {
            balance: U256::from(21_000_000_000_000_000_000u128),
            nonce: 1,
            code_hash: None,
        },
    ];
    for (i, info) in account_infos.iter().enumerate() {
        let encoded = StateValueCodec::<AccountInfo>::encode_value(&BorshCodec, info);
        let decoded: AccountInfo =
            StateValueCodec::<AccountInfo>::try_decode_value(&BorshCodec, &encoded).unwrap();
        assert_eq!(&decoded, info);
        g.bytes(format!("borsh/value/account_info/{i}"), encoded);
    }

    // ---- BCS: chain config (in the JMT) and offchain code ----
    for (i, cfg) in chain_configs().iter().enumerate() {
        let encoded = StateValueCodec::<EvmChainConfig>::encode_value(&BcsCodec, cfg);
        let decoded: EvmChainConfig =
            StateValueCodec::<EvmChainConfig>::try_decode_value(&BcsCodec, &encoded).unwrap();
        assert_eq!(&decoded, cfg);
        g.bytes(format!("bcs/value/evm_chain_config/{i}"), encoded);
    }
    for (i, v) in b256s().iter().enumerate() {
        g.bytes(
            format!("bcs/key/b256/{i}"),
            StateKeyCodec::<B256>::encode_key(&BcsCodec, v),
        );
    }
    for (name, raw) in code_samples() {
        let stored = stored_code(raw);
        let encoded = StateValueCodec::<StoredCode>::encode_value(&BcsCodec, &stored);
        let decoded: StoredCode =
            StateValueCodec::<StoredCode>::try_decode_value(&BcsCodec, &encoded).unwrap();
        assert_eq!(decoded, stored);
        assert_eq!(
            StateValueCodec::<StoredCode>::encode_value(&BcsCodec, &decoded),
            encoded
        );
        g.bytes(format!("bcs/value/offchain_code/{name}"), encoded);
    }

    // ---- RLP: transactions ----
    let mut signed_txs = Vec::new();
    for (i, (name, raw)) in raw_transactions().into_iter().enumerate() {
        let tx = TransactionSigned::decode_2718(&mut raw.as_slice()).unwrap();
        assert_eq!(tx.encoded_2718(), raw, "{name}: 2718 roundtrip");
        let signer = tx.recover_signer().unwrap();
        assert_eq!(signer, self::signer().address());
        let recovered = TransactionSignedAndRecovered {
            signer,
            signed_transaction: tx.clone(),
            block_number: 1_000 + i as u64,
        };
        rlp_roundtrip(&recovered);
        g.bytes(format!("tx/{name}/eip2718"), &raw);
        g.bytes(format!("tx/{name}/hash"), tx.hash());
        g.bytes(format!("tx/{name}/rlp"), rlp(&tx));
        g.bytes(
            format!("tx/{name}/signed_and_recovered_rlp"),
            rlp(&recovered),
        );
        signed_txs.push((name, tx));
    }
    g.bytes(
        "derived/transactions_root",
        proofs::calculate_transaction_root(
            &signed_txs
                .iter()
                .map(|(_, tx)| tx.clone())
                .collect::<Vec<_>>(),
        ),
    );

    // ---- RLP: receipts ----
    let mut receipts = Vec::new();
    let mut cumulative_gas_used = 0;
    for (i, (name, tx)) in signed_txs.iter().enumerate() {
        cumulative_gas_used += 21_000 + 1_000 * i as u64;
        let receipt = Receipt {
            tx_type: tx.tx_type(),
            success: i % 3 != 2,
            cumulative_gas_used,
            logs: logs(i as u8 * 16, i),
        };
        let logs_bloom = receipt.bloom();
        let with_bloom = ReceiptWithBloom {
            receipt,
            logs_bloom,
        };
        let citrea_receipt = CitreaReceiptWithBloom {
            receipt: with_bloom.clone(),
            gas_used: 21_000 + 1_000 * i as u64,
            log_index_start: 3 * i as u64,
            l1_diff_size: 100 + i as u64,
        };
        rlp_roundtrip(&citrea_receipt);
        g.bytes(format!("receipt/{name}/bloom"), logs_bloom);
        g.bytes(format!("receipt/{name}/citrea_rlp"), rlp(&citrea_receipt));
        receipts.push(with_bloom);
    }
    g.bytes(
        "derived/receipts_root",
        proofs::calculate_receipt_root(&receipts),
    );
    g.bytes(
        "derived/logs_bloom",
        receipts
            .iter()
            .fold(Bloom::ZERO, |bloom, r| bloom | r.bloom()),
    );

    // ---- RLP: blocks (the `head` StateValue is in the JMT) ----
    for (name, number, prague) in [("cancun", 1u64, false), ("prague", 2_000_000, true)] {
        let header = header(number, prague);
        let block = Block {
            header: header.clone(),
            l1_fee_rate: 1_000_000_000_000_000_000_000_000u128,
            transactions: 10..10 + signed_txs.len() as u64,
        };
        let sealed: SealedBlock = block.clone().seal();
        rlp_roundtrip(&block);
        rlp_roundtrip(&sealed);
        g.bytes(format!("block/{name}/header_rlp"), rlp(&header));
        g.bytes(format!("block/{name}/header_hash"), header.hash_slow());
        g.bytes(format!("block/{name}/block_rlp"), rlp(&block));
        g.bytes(format!("block/{name}/sealed_block_rlp"), rlp(&sealed));
        g.bytes(format!("block/{name}/sealed_hash"), sealed.header.hash());
    }
    let bare = AlloyHeader {
        number: 7,
        ..Default::default()
    };
    g.bytes("block/no_optional_fields/header_rlp", rlp(&bare));
    g.bytes("block/no_optional_fields/header_hash", bare.hash_slow());

    // ---- Other consensus-relevant alloy helpers ----
    for (i, (gas_used, gas_limit, base_fee)) in [
        (0u64, 10_000_000u64, 10_000_000u64),
        (5_000_000, 10_000_000, 10_000_000),
        (10_000_000, 10_000_000, 10_000_000),
        (9_999_999, 10_000_000, 1_000_000_007),
        (1, 30_000_000, 7),
    ]
    .into_iter()
    .enumerate()
    {
        for (spec_name, spec) in [
            ("kumquat", CitreaSpecId::Kumquat),
            ("latest", CitreaSpecId::latest()),
        ] {
            g.value(
                format!("derived/next_base_fee/{i}/{spec_name}"),
                calculate_next_block_base_fee(
                    gas_used,
                    gas_limit,
                    base_fee,
                    BaseFeeParams::ethereum(),
                    spec,
                ),
            );
        }
    }
    for (i, msg) in [&b""[..], b"citrea", &[0xffu8; 100][..]].iter().enumerate() {
        g.bytes(
            format!("derived/eip191_hash/{i}"),
            alloy_primitives::eip191_hash_message(msg),
        );
    }

    g
}

#[test]
fn encodings_match_golden_fixture() {
    let golden = collect();
    let path = fixture_path();
    if std::env::var_os(UPDATE_ENV).is_some() {
        let json = serde_json::to_string_pretty(&golden.0).unwrap();
        std::fs::write(&path, json + "\n").unwrap();
        return;
    }
    let expected: BTreeMap<String, String> =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();

    let mismatches: Vec<_> = expected
        .keys()
        .chain(golden.0.keys())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter(|k| expected.get(*k) != golden.0.get(*k))
        .map(|k| {
            format!(
                "{k}:\n  expected {:?}\n  actual   {:?}",
                expected.get(k),
                golden.0.get(k)
            )
        })
        .collect();
    assert!(
        mismatches.is_empty(),
        "{} encoding(s) differ from {}:\n{}",
        mismatches.len(),
        path.display(),
        mismatches.join("\n")
    );
}

/// Every stored offchain code value in the fixture must still decode, and re-encode to the
/// same bytes.
#[test]
fn golden_offchain_code_decodes() {
    let expected: BTreeMap<String, String> =
        serde_json::from_str(&std::fs::read_to_string(fixture_path()).unwrap()).unwrap();
    let mut seen = 0;
    for (name, hex_value) in &expected {
        if !name.starts_with("bcs/value/offchain_code/") {
            continue;
        }
        let bytes = hex::decode(hex_value).unwrap();
        let decoded: StoredCode =
            StateValueCodec::<StoredCode>::try_decode_value(&BcsCodec, &bytes).unwrap();
        assert_eq!(
            StateValueCodec::<StoredCode>::encode_value(&BcsCodec, &decoded),
            bytes,
            "{name}"
        );
        seen += 1;
    }
    assert_eq!(seen, code_samples().len());
}
