use std::str::FromStr;

use alloy_eips::eip1559::ETHEREUM_BLOCK_GAS_LIMIT_30M;
use alloy_primitives::{Address, TxKind, U256};
use reth_ethereum_primitives::TransactionSigned;
use reth_primitives_traits::Recovered;
use revm::context::result::{ExecutionResult, Output};
use revm::context::{BlockEnv, CfgEnv};
use revm::precompile::secp256r1::P256VERIFY;
use revm::precompile::{PrecompileHalt, PrecompileStatus};
use revm::primitives::hardfork::SpecId;
use revm::primitives::AddressMap;
use revm::state::{Account, EvmStorageSlot};
use revm::DatabaseCommit;
use sov_modules_api::{Spec, SpecId as CitreaSpecId, StateValueAccessor, WorkingSet};
use sov_prover_storage_manager::new_orphan_storage;

use self::executor::CitreaEvm;
use super::db::EvmDb;
use super::db_init::InitEvmDb;
use super::executor;
use crate::evm::handler::{cancun, prague, CitreaChain};
use crate::evm::AccountInfo;
use crate::smart_contracts::SimpleStorageContract;
use crate::tests::test_signer::TestSigner;
use crate::Evm;

type C = sov_modules_api::default_context::DefaultContext;

use crate::tests::DEFAULT_CHAIN_ID;

#[test]
fn prague_p256verify_uses_rip7212_gas() {
    let address = *P256VERIFY.address();
    assert!(!cancun().contains(&address));
    let precompile = prague().get(&address).unwrap();

    let output = precompile.execute(&[], 3_450, 0).unwrap();
    assert_eq!(output.status, PrecompileStatus::Success);
    assert_eq!(output.gas_used, 3_450);
    assert!(output.bytes.is_empty());

    let output = precompile.execute(&[], 3_449, 0).unwrap();
    assert_eq!(
        output.status,
        PrecompileStatus::Halt(PrecompileHalt::OutOfGas)
    );
}

mod prague_regressions {
    use revm::bytecode::opcode::{BALANCE, MSTORE, POP, PUSH0, PUSH1, PUSH20, SSTORE, STOP};
    use revm::context::result::{HaltReason, OutOfGasError};
    use revm::context::JournalTr;
    use revm::handler::precompile_output_to_interpreter_result;
    use revm::interpreter::InstructionResult;
    use revm::precompile::PrecompileOutput;
    use revm::state::Bytecode;
    use revm::Journal;

    use super::*;
    use crate::call::get_cfg_env;
    use crate::evm::EvmChainConfig;

    fn with_db(test: impl FnOnce(EvmDb<'_, C>, TestSigner)) {
        let tmpdir = tempfile::tempdir().unwrap();
        let mut working_set = WorkingSet::new(new_orphan_storage(tmpdir.path()).unwrap());
        let evm = Evm::<C>::default();
        let mut db = evm.get_db(&mut working_set, CitreaSpecId::Pomelo);
        let signer = TestSigner::new_default();
        db.insert_account_info(
            signer.address(),
            AccountInfo {
                balance: U256::from(10u128.pow(20)),
                ..Default::default()
            },
        );
        test(db, signer);
    }

    fn insert_contract(db: &mut EvmDb<'_, C>, address: Address, code: Bytecode) {
        let code_hash = code.hash_slow();
        db.insert_code(code_hash, code);
        db.insert_account_info(
            address,
            AccountInfo {
                code_hash: Some(code_hash),
                nonce: 1,
                ..Default::default()
            },
        );
    }

    fn executor<'a, 'db>(
        db: EvmDb<'db, C>,
        chain: &'a mut CitreaChain,
    ) -> CitreaEvm<'a, EvmDb<'db, C>> {
        let spec = crate::citrea_spec_id_to_evm_spec_id(CitreaSpecId::Pomelo);
        assert_eq!(spec, SpecId::PRAGUE);
        CitreaEvm::new(
            db,
            BlockEnv::default(),
            get_cfg_env(EvmChainConfig::default(), spec),
            chain,
        )
    }

    #[test]
    fn prague_transfer_calldata_and_storage_gas() {
        with_db(|mut db, signer| {
            let recipient = Address::repeat_byte(0xaa);
            let contract = Address::repeat_byte(0xbb);
            insert_contract(
                &mut db,
                contract,
                Bytecode::new_raw(vec![PUSH1, 1, PUSH0, SSTORE, STOP].into()),
            );
            let mut chain = CitreaChain::new(0);
            let mut evm = executor(db, &mut chain);
            // Account sequence numbers. Integer literals bound to `nonce` are what
            // CodeQL reports as hard-coded cryptographic nonces.
            for (nonce, (address, data, value, gas_used)) in [
                (recipient, vec![], 1, 21_000),
                (recipient, vec![1; 32], 0, 22_280),
                (contract, vec![], 0, 43_105),
            ]
            .into_iter()
            .enumerate()
            {
                let tx = signer
                    .sign_default_transaction(TxKind::Call(address), data, nonce as u64, value)
                    .unwrap()
                    .try_into()
                    .unwrap();
                let result = evm.transact(&tx).unwrap();
                assert!(result.result.is_success());
                assert_eq!(result.result.tx_gas_used(), gas_used);
                assert_eq!(result.result.gas().block_state_gas_used(), 0);
                evm.commit(result.state);
            }
        });
    }

    #[test]
    fn prague_account_warmth_resets_between_transactions() {
        with_db(|mut db, signer| {
            let contract = Address::repeat_byte(0xbb);
            let observed = Address::repeat_byte(0xcc);
            let mut code = Vec::new();
            for _ in 0..2 {
                code.push(PUSH20);
                code.extend_from_slice(observed.as_slice());
                code.extend([BALANCE, POP]);
            }
            code.push(STOP);
            insert_contract(&mut db, contract, Bytecode::new_raw(code.into()));
            let mut chain = CitreaChain::new(0);
            let mut evm = executor(db, &mut chain);
            for nonce in 0..2 {
                let tx = signer
                    .sign_default_transaction(TxKind::Call(contract), vec![], nonce, 0)
                    .unwrap()
                    .try_into()
                    .unwrap();
                let result = evm.transact(&tx).unwrap();
                assert!(result.result.is_success());
                assert_eq!(result.result.tx_gas_used(), 23_710);
                evm.commit(result.state);
            }
        });
    }

    #[test]
    fn prague_discard_clears_access_list_warmth() {
        with_db(|db, _| {
            let mut journal = Journal::<_>::new(db);
            journal.set_spec_id(SpecId::PRAGUE);
            let address = Address::repeat_byte(0xaa);
            journal.warm_access_list(AddressMap::from_iter([(address, Default::default())]));
            assert!(!journal.load_account(address).unwrap().is_cold);
            journal.discard_tx();
            assert!(journal.load_account(address).unwrap().is_cold);
        });
    }

    #[test]
    fn prague_delegation_preserves_the_authority_account_nonemptiness() {
        with_db(|mut db, _| {
            let authority = Address::repeat_byte(0xaa);
            let target = Address::repeat_byte(0xbb);
            insert_contract(&mut db, authority, Bytecode::new_eip7702(target));
            let mut journal = Journal::<_>::new(db);
            journal.set_spec_id(SpecId::PRAGUE);
            let account = journal.load_account_delegated(authority).unwrap();
            assert!(!account.data.is_empty);
            assert_eq!(account.data.is_delegate_account_cold, Some(true));
        });
    }

    #[test]
    fn prague_reports_memory_and_precompile_out_of_gas() {
        with_db(|mut db, signer| {
            let contract = Address::repeat_byte(0xaa);
            insert_contract(
                &mut db,
                contract,
                Bytecode::new_raw(vec![PUSH0, PUSH1, 32, MSTORE, STOP].into()),
            );
            let mut chain = CitreaChain::new(0);
            let mut evm = executor(db, &mut chain);
            // Account sequence numbers. Integer literals bound to `nonce` are what
            // CodeQL reports as hard-coded cryptographic nonces.
            for (nonce, (address, gas_limit, reason)) in [
                (contract, 21_008, OutOfGasError::Memory),
                (*P256VERIFY.address(), 24_449, OutOfGasError::Precompile),
            ]
            .into_iter()
            .enumerate()
            {
                let tx = signer
                    .sign_default_transaction_with_fee_and_gas_limit(
                        TxKind::Call(address),
                        vec![],
                        nonce as u64,
                        0,
                        10_000_000_000,
                        gas_limit,
                    )
                    .unwrap()
                    .try_into()
                    .unwrap();
                let result = evm.transact(&tx).unwrap();
                assert!(
                    matches!(
                        result.result,
                        ExecutionResult::Halt { reason: HaltReason::OutOfGas(actual), .. }
                            if actual == reason
                    ),
                    "{:?}",
                    result.result
                );
                assert_eq!(result.result.tx_gas_used(), gas_limit);
                evm.commit(result.state);
            }
        });
    }

    #[test]
    fn precompile_gas_accounting_rejects_an_over_budget_report() {
        let report = PrecompileOutput::new(101, Default::default(), 0);
        let result = precompile_output_to_interpreter_result(report, 100);
        assert_eq!(result.result, InstructionResult::PrecompileOOG);
        assert_eq!(result.gas.remaining(), 0);
        assert_eq!(result.gas.total_gas_spent(), 100);
    }
}

#[test]
fn simple_contract_execution_sov_state() {
    let tmpdir = tempfile::tempdir().unwrap();
    let mut working_set = WorkingSet::new(new_orphan_storage(tmpdir.path()).unwrap());

    let evm = Evm::<C>::default();
    let evm_db: EvmDb<'_, C> = evm.get_db(&mut working_set, CitreaSpecId::latest());

    simple_contract_execution(evm_db);
}

#[test]
fn db_commit_pre_sload_fix_persists_unchanged_storage_slots() {
    let tmpdir = tempfile::tempdir().unwrap();
    let mut working_set = WorkingSet::new(new_orphan_storage(tmpdir.path()).unwrap());

    let evm = Evm::<C>::default();
    let address = Address::from([0x44; 20]);
    let key = U256::from(0x1234);

    let mut account = Account::default();
    account.mark_touch();
    account
        .storage
        .insert(key, EvmStorageSlot::new(U256::ZERO, Default::default()));

    let mut changes = AddressMap::default();
    changes.insert(address, account);

    {
        let mut evm_db: EvmDb<'_, C> =
            EvmDb::new(&evm, &mut working_set, CitreaSpecId::TangeloSelfdestructFix);
        evm_db.commit(changes);
    }

    assert_eq!(
        evm.storage_get(&address, &key, &mut working_set),
        Some(U256::ZERO)
    );
}

#[test]
fn db_commit_sload_fix_skips_unchanged_storage_slots() {
    let tmpdir = tempfile::tempdir().unwrap();
    let mut working_set: WorkingSet<<C as Spec>::Storage> =
        WorkingSet::new(new_orphan_storage(tmpdir.path()).unwrap());

    let evm = Evm::<C>::default();
    let address = Address::from([0x45; 20]);
    let unchanged_key = U256::from(0x1234);
    let changed_key = U256::from(0x5678);
    let changed_value = U256::from(0x09);

    let mut account = Account::default();
    account.mark_touch();
    account.storage.insert(
        unchanged_key,
        EvmStorageSlot::new(U256::ZERO, Default::default()),
    );
    account.storage.insert(
        changed_key,
        EvmStorageSlot::new_changed(U256::ZERO, changed_value, Default::default()),
    );

    let mut changes = AddressMap::default();
    changes.insert(address, account);

    {
        let mut evm_db: EvmDb<'_, C> = EvmDb::new(&evm, &mut working_set, CitreaSpecId::Pomelo);
        evm_db.commit(changes);
    }

    assert_eq!(
        evm.storage_get(&address, &unchanged_key, &mut working_set),
        None
    );
    assert_eq!(
        evm.storage_get(&address, &changed_key, &mut working_set),
        Some(changed_value)
    );
}

#[test]
fn db_commit_pomelo_selfdestruct_does_not_allocate_an_empty_account() {
    let tmpdir = tempfile::tempdir().unwrap();
    let mut working_set: WorkingSet<<C as Spec>::Storage> =
        WorkingSet::new(new_orphan_storage(tmpdir.path()).unwrap());

    let evm = Evm::<C>::default();
    let address = Address::from([0x46; 20]);

    let mut account = Account::new_not_existing(Default::default());
    account.mark_touch();
    account.mark_selfdestruct();

    let mut changes = AddressMap::default();
    changes.insert(address, account);

    {
        let mut evm_db: EvmDb<'_, C> = EvmDb::new(&evm, &mut working_set, CitreaSpecId::Pomelo);
        evm_db.commit(changes);
    }

    assert!(!evm.account_exists(&address, &mut working_set));
    assert_eq!(evm.account_info(&address, &mut working_set), None);
    assert_eq!(
        evm.account_amount.get(&mut working_set).unwrap_or_default(),
        0,
        "a same-transaction SELFDESTRUCT must not allocate an account index"
    );
}

#[test]
fn db_commit_pre_pomelo_selfdestruct_preserves_legacy_empty_account() {
    let tmpdir = tempfile::tempdir().unwrap();
    let mut working_set: WorkingSet<<C as Spec>::Storage> =
        WorkingSet::new(new_orphan_storage(tmpdir.path()).unwrap());

    let evm = Evm::<C>::default();
    let address = Address::from([0x47; 20]);

    let mut account = Account::new_not_existing(Default::default());
    account.mark_touch();
    account.mark_selfdestruct();

    let mut changes = AddressMap::default();
    changes.insert(address, account);

    {
        let mut evm_db: EvmDb<'_, C> =
            EvmDb::new(&evm, &mut working_set, CitreaSpecId::TangeloSelfdestructFix);
        evm_db.commit(changes);
    }

    assert_eq!(
        evm.account_info(&address, &mut working_set),
        Some(AccountInfo::default())
    );
    assert_eq!(
        evm.account_amount.get(&mut working_set).unwrap_or_default(),
        1,
        "the historical SELFDESTRUCT path must retain its allocated account index"
    );
}

fn simple_contract_execution<C: sov_modules_api::Context>(mut evm_db: EvmDb<C>) {
    let dev_signer = TestSigner::new_default();
    let caller = dev_signer.address();
    evm_db.insert_account_info(
        caller,
        AccountInfo {
            balance: U256::from_str("100000000000000000000").unwrap(),
            code_hash: None,
            nonce: 1,
        },
    );

    let contract = SimpleStorageContract::default();

    let mut cfg_env = CfgEnv::new_with_spec(SpecId::CANCUN);
    cfg_env.chain_id = DEFAULT_CHAIN_ID;

    let mut citrea_ext = CitreaChain::new(0);

    let contract_address: Address = {
        let tx = dev_signer
            .sign_default_transaction(TxKind::Create, contract.byte_code(), 1, 0)
            .unwrap();

        let tx = &tx.try_into().unwrap();
        let block_env = BlockEnv {
            gas_limit: ETHEREUM_BLOCK_GAS_LIMIT_30M,
            ..Default::default()
        };

        let result = execute_tx(&mut evm_db, block_env, tx, cfg_env.clone(), &mut citrea_ext);
        contract_address(&result).expect("Expected successful contract creation")
    };

    let set_arg = 21989;

    {
        let call_data = contract.set_call_data(set_arg);

        let tx = dev_signer
            .sign_default_transaction(TxKind::Call(contract_address), call_data.clone(), 2, 0)
            .unwrap();
        let tx = &tx.try_into().unwrap();

        execute_tx(
            &mut evm_db,
            BlockEnv::default(),
            tx,
            cfg_env.clone(),
            &mut citrea_ext,
        );
    }

    let get_res = {
        let call_data = contract.get_call_data();

        let tx = dev_signer
            .sign_default_transaction(TxKind::Call(contract_address), call_data.clone(), 3, 0)
            .unwrap();

        let tx = &tx.try_into().unwrap();

        let result = execute_tx(
            &mut evm_db,
            BlockEnv::default(),
            tx,
            cfg_env.clone(),
            &mut citrea_ext,
        );

        let out = output(result);
        U256::from_be_slice(out.to_vec().as_slice())
    };

    assert_eq!(U256::from(set_arg), get_res);

    {
        let failing_call_data = contract.failing_function_call_data();

        let tx = dev_signer
            .sign_default_transaction(TxKind::Call(contract_address), failing_call_data, 4, 0)
            .unwrap();
        let tx = &tx.try_into().unwrap();

        let result = execute_tx(
            &mut evm_db,
            BlockEnv::default(),
            tx,
            cfg_env.clone(),
            &mut citrea_ext,
        );

        assert!(matches!(result, ExecutionResult::Revert { .. }));
    }
}

fn contract_address(result: &ExecutionResult) -> Option<Address> {
    match result {
        ExecutionResult::Success {
            output: Output::Create(_, Some(addr)),
            ..
        } => Some(*addr),
        _ => None,
    }
}

fn output(result: ExecutionResult) -> alloy_primitives::Bytes {
    match result {
        ExecutionResult::Success { output, .. } => match output {
            Output::Call(out) => out,
            Output::Create(out, _) => out,
        },
        _ => panic!("Expected successful ExecutionResult"),
    }
}

pub(crate) fn execute_tx<C: sov_modules_api::Context>(
    db: &mut EvmDb<C>,
    block_env: BlockEnv,
    tx: &Recovered<TransactionSigned>,
    config_env: CfgEnv,
    ext: &mut CitreaChain,
) -> ExecutionResult {
    let mut evm = CitreaEvm::new(db, block_env, config_env, ext);
    let res = evm.transact(tx).unwrap();
    evm.commit(res.state);

    res.result
}

/// Contract code is committed to state only as `keccak256(runtime bytes)`, so everything
/// else a stored value carries -- jump table, padding, `original_len`, an EIP-7702
/// delegation target -- is unauthenticated and must be checked against those bytes.
///
/// The check runs where an unverified value can first enter: a read that reaches storage.
/// The `read_back` tests therefore commit and reopen the working set, because a value
/// written and read back on one working set is served from the offchain cache and checked
/// nothing. The `db_commit` tests cover the other half: that nothing on the commit path
/// puts an unverified value into that cache to begin with.
mod bytecode_canonicalization {
    use std::str::FromStr;

    use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
    use revm::bytecode::opcode::{JUMPDEST, POP, PUSH1, STOP};
    use revm::primitives::AddressMap;
    use revm::state::{Account, AccountInfo, Bytecode};
    use revm::{Database, DatabaseCommit};
    use sov_modules_api::default_context::ZkDefaultContext;
    use sov_modules_api::{SpecId as CitreaSpecId, StateMapAccessor, WorkingSet};
    use sov_prover_storage_manager::new_orphan_storage;
    use sov_state::{Witness, ZkStorage};

    use super::C;
    use crate::evm::db::{DBError, EvmDb};
    use crate::evm::stored_bytecode::StoredBytecode;
    use crate::smart_contracts::SimpleStorageContract;
    use crate::tests::utils::{commit, config_push_contracts};
    use crate::{Evm, EvmConfig};

    /// `PUSH1 0x5B; POP; JUMPDEST; STOP`
    ///
    /// The `0x5B` at index 1 is the PUSH's immediate, not an instruction; the one
    /// at index 3 is the only genuine jump destination. Telling the two apart is
    /// the entire job of jump analysis.
    const RUNTIME: [u8; 5] = [PUSH1, JUMPDEST, POP, JUMPDEST, STOP];

    fn stored(raw: impl Into<Bytes>) -> StoredBytecode {
        StoredBytecode::from_runtime(&Bytecode::new_raw(raw.into()))
    }

    /// Stores `stored` under `code_hash` the way genesis does, commits it, then reads it
    /// back on a fresh working set -- so the read misses the cache and reaches storage,
    /// which is the only place the verification runs.
    fn read_back(code_hash: B256, stored: StoredBytecode) -> Result<Bytecode, DBError> {
        let tmpdir = tempfile::tempdir().unwrap();
        let storage = new_orphan_storage(tmpdir.path()).unwrap();
        let evm = Evm::<C>::default();

        let mut working_set = WorkingSet::new(storage.clone());
        evm.offchain_code
            .set(&code_hash, &stored, &mut working_set.offchain_state());
        commit(working_set, storage.clone());

        let mut working_set = WorkingSet::new(storage);
        let mut db: EvmDb<'_, C> = evm.get_db(&mut working_set, CitreaSpecId::latest());
        db.code_by_hash(code_hash)
    }

    /// The legacy value for `raw` with jump-table bit `pc` set to `valid`.
    fn with_jump_bit(raw: &[u8], pc: usize, valid: bool) -> StoredBytecode {
        let honest = stored(raw.to_vec());
        let (padded, table) = honest.legacy_parts().unwrap();
        let mut table = table.to_vec();
        if valid {
            table[pc / 8] |= 1 << (pc % 8);
        } else {
            table[pc / 8] &= !(1 << (pc % 8));
        }
        StoredBytecode::forge_legacy(padded.clone(), raw.len() as u64, table)
    }

    #[test]
    fn code_by_hash_returns_honest_bytecode_unchanged() {
        for runtime in [
            Bytes::from(RUNTIME.to_vec()),
            Bytes::from(SimpleStorageContract::default().byte_code()),
            Bytecode::new_eip7702([0x11; 20].into()).original_bytes(),
        ] {
            // The loaded bytecode should match the runtime form produced at genesis
            // and by revm at deployment.
            let expected = Bytecode::new_raw(runtime.clone());
            let read = read_back(keccak256(&runtime), stored(runtime.clone())).unwrap();

            assert_eq!(read.original_byte_slice(), runtime.as_ref());
            assert_eq!(read.is_eip7702(), expected.is_eip7702());
            if let Some(table) = expected.legacy_jump_table() {
                let read_table = read.legacy_jump_table().unwrap();
                for pc in 0..read.bytecode().len() {
                    assert_eq!(read_table.is_valid(pc), table.is_valid(pc), "pc {pc}");
                }
            }
        }
    }

    #[test]
    fn code_by_hash_rejects_a_forged_jump_table() {
        let code_hash = keccak256(RUNTIME);

        // Flip the two jump table entries so the table allows a jump into the PUSH data
        // at index 1 and rejects the JUMPDEST at index 3.
        let forged = {
            let StoredBytecode::LegacyAnalyzed(_) = stored(RUNTIME.to_vec()) else {
                panic!("legacy bytecode expected");
            };
            let with_push_data = with_jump_bit(&RUNTIME, 1, true);
            let (padded, table) = with_push_data.legacy_parts().unwrap();
            let mut table = table.to_vec();
            table[0] &= !(1 << 3);
            StoredBytecode::forge_legacy(padded.clone(), RUNTIME.len() as u64, table)
        };
        // A well-formed value whose bytes hash correctly, so it survives any
        // check made against the code hash alone.
        assert_eq!(keccak256(forged.committed_bytes().unwrap()), code_hash);

        let honest_table = Bytecode::new_raw(RUNTIME.to_vec().into());
        let honest_table = honest_table.legacy_jump_table().unwrap();
        assert!(honest_table.is_valid(3), "the real JUMPDEST is reachable");
        assert!(
            !honest_table.is_valid(1),
            "PUSH data is not a jump destination"
        );

        assert_eq!(
            read_back(code_hash, forged),
            Err(DBError::MalformedCode),
            "a jump table that is not the one the code implies must be rejected"
        );
    }

    #[test]
    fn code_by_hash_rejects_a_jump_bit_in_the_padding() {
        // Mark a byte in the zero padding as a valid jump destination.
        let forged = with_jump_bit(&RUNTIME, RUNTIME.len() + 1, true);
        assert_eq!(
            read_back(keccak256(RUNTIME), forged),
            Err(DBError::MalformedCode)
        );
    }

    #[test]
    fn code_by_hash_rejects_an_eip7702_wrapper_around_contract_code() {
        let runtime = Bytes::from(SimpleStorageContract::default().byte_code());
        let code_hash = keccak256(&runtime);

        // A delegation variant whose `raw` is ordinary contract code hashes to the
        // genuine contract while delegating every call away from it.
        let forged = StoredBytecode::forge_eip7702([0xaa; 20].into(), 0, runtime);
        assert_eq!(keccak256(forged.committed_bytes().unwrap()), code_hash);

        assert_eq!(
            read_back(code_hash, forged),
            Err(DBError::MalformedCode),
            "these bytes are legacy code, not a delegation"
        );
    }

    #[test]
    fn code_by_hash_rejects_a_forged_eip7702_delegation_target() {
        let designator = Bytecode::new_eip7702([0x11; 20].into());
        let raw = designator.original_bytes();
        let code_hash = keccak256(&raw);

        // A genuine 23-byte designator whose cached `delegated_address` disagrees
        // with the bytes it is derived from.
        let forged = StoredBytecode::forge_eip7702([0xaa; 20].into(), 0, raw);

        assert_eq!(
            read_back(code_hash, forged),
            Err(DBError::MalformedCode),
            "the delegation target must be the one the designator bytes encode"
        );
    }

    #[test]
    fn code_by_hash_rejects_code_that_is_not_the_preimage_of_its_key() {
        assert_eq!(
            read_back(keccak256(RUNTIME), stored(vec![STOP])),
            Err(DBError::CodeHashMismatch)
        );
    }

    #[test]
    fn code_by_hash_rejects_an_original_len_past_its_buffer() {
        let honest = stored(RUNTIME.to_vec());
        let (padded, table) = honest.legacy_parts().unwrap();
        let forged = StoredBytecode::forge_legacy(padded.clone(), 200, table.to_vec());

        assert_eq!(
            read_back(keccak256(RUNTIME), forged),
            Err(DBError::MalformedCode)
        );
    }

    #[test]
    fn code_by_hash_rejects_an_original_len_inside_the_padding() {
        // Increasing `original_len` by one includes a padding byte in the code hash,
        // so the hash differs from the lookup key even though the length fits the buffer.
        let honest = stored(RUNTIME.to_vec());
        let (padded, table) = honest.legacy_parts().unwrap();
        let forged =
            StoredBytecode::forge_legacy(padded.clone(), RUNTIME.len() as u64 + 1, table.to_vec());
        let code_hash = keccak256(forged.committed_bytes().unwrap());

        assert_eq!(read_back(code_hash, forged), Err(DBError::MalformedCode));
    }

    /// Returns the code hash and two values with the same code bytes. The stored value
    /// uses the forged jump table from `code_by_hash_rejects_a_forged_jump_table`.
    fn honest_and_forged() -> (B256, Bytecode, StoredBytecode) {
        let code_hash = keccak256(RUNTIME);
        let honest = Bytecode::new_raw(RUNTIME.to_vec().into());
        let forged = with_jump_bit(&RUNTIME, 1, true);
        assert_eq!(keccak256(forged.committed_bytes().unwrap()), code_hash);
        (code_hash, honest, forged)
    }

    /// A deployment of `code` at `address`, shaped the way revm hands it to
    /// `DatabaseCommit::commit`.
    fn deployment(address: Address, code_hash: B256, code: &Bytecode) -> AddressMap<Account> {
        let mut account = Account::from(AccountInfo {
            balance: U256::ZERO,
            nonce: 1,
            code_hash,
            code: Some(code.clone()),
            account_id: None,
        });
        account.mark_created();
        account.mark_touch();

        let mut changes = AddressMap::default();
        changes.insert(address, account);
        changes
    }

    /// Regression test. `verify_code` only runs on a read that *misses* the offchain
    /// cache, so nothing may put an unverified value into that cache first. `db_commit`
    /// used to: it probed `offchain_code` for presence before writing newly deployed
    /// code, and in the circuit that probe's answer is a raw witness hint
    /// (`ZkStorage::get_offchain` ignores the key), i.e. fully prover-chosen. The cached
    /// hint then served the later `code_by_hash`, which saw a cache hit and verified
    /// nothing -- so the forged value below came back as `Ok`.
    ///
    /// Seeding native storage with it stands in for that hint.
    #[test]
    fn db_commit_does_not_seed_the_offchain_cache_with_unverified_code() {
        let (code_hash, honest, forged) = honest_and_forged();

        let tmpdir = tempfile::tempdir().unwrap();
        let storage = new_orphan_storage(tmpdir.path()).unwrap();
        let evm = Evm::<C>::default();

        let mut working_set = WorkingSet::new(storage.clone());
        evm.offchain_code
            .set(&code_hash, &forged, &mut working_set.offchain_state());
        commit(working_set, storage.clone());

        // Deploy, then read the code back on the same working set -- what a block that
        // deploys a contract and then calls it produces.
        let mut working_set = WorkingSet::new(storage);
        let mut db: EvmDb<'_, C> = evm.get_db(&mut working_set, CitreaSpecId::latest());
        db.commit(deployment(Address::from([0x42; 20]), code_hash, &honest));

        let read = db.code_by_hash(code_hash).unwrap();
        assert_eq!(
            StoredBytecode::from_runtime(&read),
            stored(RUNTIME.to_vec())
        );
    }

    /// The write condition is "this account did not already have this code", compared
    /// against the JMT, rather than "this code is not stored yet", which needed the
    /// offchain read. Both changed cases have to keep resolving: a second account
    /// deploying identical code rewrites the entry with revm's own canonical value, and
    /// an account whose code hash is unchanged writes nothing.
    #[test]
    fn db_commit_stores_code_per_account_not_per_code_hash() {
        let runtime = Bytes::from(SimpleStorageContract::default().byte_code());
        let code_hash = keccak256(&runtime);
        let honest = Bytecode::new_raw(runtime.clone());

        let tmpdir = tempfile::tempdir().unwrap();
        let storage = new_orphan_storage(tmpdir.path()).unwrap();
        let evm = Evm::<C>::default();

        let first = Address::from([0x11; 20]);
        let second = Address::from([0x22; 20]);

        for address in [first, second] {
            let mut working_set = WorkingSet::new(storage.clone());
            evm.get_db(&mut working_set, CitreaSpecId::latest())
                .commit(deployment(address, code_hash, &honest));
            commit(working_set, storage.clone());
        }

        // Touching `first` again leaves the stored entry alone, so this read reaches
        // storage and goes through `verify_code`.
        let mut working_set = WorkingSet::new(storage);
        let mut db: EvmDb<'_, C> = evm.get_db(&mut working_set, CitreaSpecId::latest());
        db.commit(deployment(first, code_hash, &honest));

        let read = db.code_by_hash(code_hash).unwrap();
        assert_eq!(read.original_byte_slice(), runtime.as_ref());
    }

    /// Records `stored` in an offchain witness, then resolves it through `ZkStorage`.
    fn read_back_zk(code_hash: B256, stored: StoredBytecode) -> Result<Bytecode, DBError> {
        let tmpdir = tempfile::tempdir().unwrap();
        let storage = new_orphan_storage(tmpdir.path()).unwrap();
        let evm = Evm::<C>::default();

        let mut working_set = WorkingSet::new(storage.clone());
        evm.offchain_code
            .set(&code_hash, &stored, &mut working_set.offchain_state());
        commit(working_set, storage.clone());

        // The storage value is added to the witness before `code_by_hash` validates it.
        let mut working_set = WorkingSet::new(storage);
        let _ = evm
            .get_db(&mut working_set, CitreaSpecId::latest())
            .code_by_hash(code_hash);
        let offchain_witness = working_set.checkpoint().freeze_offchain().1;

        let evm_zk = Evm::<ZkDefaultContext>::default();
        let mut zk_working_set =
            WorkingSet::with_witness(ZkStorage::new(), Witness::default(), offchain_witness);
        evm_zk
            .get_db(&mut zk_working_set, CitreaSpecId::latest())
            .code_by_hash(code_hash)
    }

    #[test]
    fn circuit_reads_honest_code_from_the_witness_hint() {
        let read = read_back_zk(keccak256(RUNTIME), stored(RUNTIME.to_vec())).unwrap();
        assert_eq!(read.original_byte_slice(), &RUNTIME[..]);
    }

    #[test]
    fn circuit_rejects_a_forged_jump_table_from_the_witness() {
        let (code_hash, _, forged) = honest_and_forged();

        assert_eq!(read_back_zk(code_hash, forged), Err(DBError::MalformedCode));
    }

    /// A canonical deployment must repair a forged value persisted by an earlier commit.
    #[test]
    fn an_honest_deploy_repairs_a_persisted_forgery() {
        let (code_hash, honest, forged) = honest_and_forged();

        let tmpdir = tempfile::tempdir().unwrap();
        let storage = new_orphan_storage(tmpdir.path()).unwrap();
        let evm = Evm::<C>::default();

        let mut working_set = WorkingSet::new(storage.clone());
        evm.offchain_code
            .set(&code_hash, &forged, &mut working_set.offchain_state());
        commit(working_set, storage.clone());

        let mut working_set = WorkingSet::new(storage.clone());
        evm.get_db(&mut working_set, CitreaSpecId::latest())
            .commit(deployment(Address::from([0x42; 20]), code_hash, &honest));
        commit(working_set, storage.clone());

        let mut working_set = WorkingSet::new(storage);
        let mut db: EvmDb<'_, C> = evm.get_db(&mut working_set, CitreaSpecId::latest());
        let read = db.code_by_hash(code_hash).unwrap();
        assert_eq!(
            StoredBytecode::from_runtime(&read),
            stored(RUNTIME.to_vec())
        );
    }

    /// Applies the forged jump-table primitive to the Bridge implementation in genesis.
    #[test]
    fn code_by_hash_rejects_a_zeroed_jump_table_on_the_real_bridge_bytecode() {
        let mut config = EvmConfig::default();
        config_push_contracts(&mut config, None);

        let bridge = Address::from_str("0x3200000000000000000000000000000000000002").unwrap();
        let runtime = config
            .data
            .into_iter()
            .find(|account| account.address == bridge)
            .expect("the Bridge is a genesis account")
            .code;

        let code_hash = keccak256(&runtime);
        let honest = stored(runtime.clone());
        let (padded, honest_table) = honest.legacy_parts().unwrap();

        let zeroed = vec![0u8; honest_table.len()];
        assert_ne!(
            honest_table,
            &zeroed[..],
            "the Bridge has jump destinations"
        );
        let forged = StoredBytecode::forge_legacy(padded.clone(), runtime.len() as u64, zeroed);
        assert_eq!(keccak256(forged.committed_bytes().unwrap()), code_hash);

        assert_eq!(
            read_back(code_hash, forged),
            Err(DBError::MalformedCode),
            "a Bridge with its jump destinations stripped must be rejected"
        );
    }
}
