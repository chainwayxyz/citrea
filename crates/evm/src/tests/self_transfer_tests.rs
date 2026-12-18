use std::str::FromStr;

use alloy_consensus::constants::KECCAK_EMPTY;
use alloy_consensus::TxReceipt;
use alloy_primitives::{address, keccak256, Address, Bytes, TxKind, U256};
use sov_modules_api::default_context::DefaultContext;
use sov_modules_api::hooks::HookL2BlockInfo;
use sov_modules_api::utils::generate_address;
use sov_modules_api::{Context, Module, StateVecAccessor};
use sov_rollup_interface::spec::SpecId as SovSpecId;

use crate::call::CallMessage;
use crate::tests::get_test_seq_pub_key;
use crate::tests::test_signer::TestSigner;
use crate::tests::utils::get_evm;
use crate::{AccountData, EvmConfig};

type C = DefaultContext;

const SELF_TRANSFER_CONTRACT: Address = address!("0x00000000000000000000000000000000005e1f00");

/// Runtime code that sends its whole balance to itself, selected by the first calldata byte:
/// 1 with `CALL`, 2 with `CALLCODE`, 3 with a `CALL` whose callee frame reverts.
/// 0 (and the self-call itself, which has empty calldata) stops, 4 reverts.
const SELF_TRANSFER_CODE: &str = "60003560f81c806001146023578060021460385780600314604d5780600414606b57005b600060006000600047305af160715760006000fd5b600060006000600047305af260715760006000fd5b600460f81b600052600060006001600047305af11560715760006000fd5b60006000fd5b00";

/// The L1 diff size of a transaction that moves value from an account to itself must match what
/// revm 21 charged when these blocks were first produced, which counted the account as changed.
#[test]
fn self_transfer_l1_diff_size() {
    let signer = TestSigner::new_default();
    let code = Bytes::from_str(SELF_TRANSFER_CODE).unwrap();
    let contract_balance = U256::from(1_000_000_000_000u64);
    let config = EvmConfig {
        data: vec![
            AccountData {
                address: signer.address(),
                balance: U256::from_str("100000000000000000000").unwrap(),
                code_hash: KECCAK_EMPTY,
                code: Bytes::default(),
                nonce: 0,
                storage: Default::default(),
            },
            AccountData {
                address: SELF_TRANSFER_CONTRACT,
                balance: contract_balance,
                code_hash: keccak256(&code),
                code,
                nonce: 1,
                storage: Default::default(),
            },
        ],
        ..Default::default()
    };
    let (mut evm, mut working_set, _spec_id, _ledger_db) = get_evm(&config);

    let l1_fee_rate = 1;
    let l2_height = 2;
    let l2_block_info = HookL2BlockInfo {
        l2_height,
        pre_state_root: [10u8; 32],
        current_spec: SovSpecId::latest(),
        sequencer_pub_key: get_test_seq_pub_key(),
        l1_fee_rate,
        timestamp: 0,
    };

    evm.begin_l2_block_hook(&l2_block_info, &mut working_set);
    {
        let sender_address = generate_address::<C>("sender");
        let context = C::new(sender_address, l2_height, SovSpecId::latest(), l1_fee_rate);
        let txs = [0u8, 1, 2, 3]
            .into_iter()
            .enumerate()
            .map(|(nonce, mode)| {
                signer
                    .sign_default_transaction(
                        TxKind::Call(SELF_TRANSFER_CONTRACT),
                        vec![mode],
                        nonce as u64,
                        0,
                    )
                    .unwrap()
            })
            .collect();
        evm.call(CallMessage { txs }, &context, &mut working_set)
            .unwrap();
    }
    evm.end_l2_block_hook(&l2_block_info, &mut working_set);
    evm.finalize_hook(&[99u8; 32], &mut working_set.accessory_state());

    let receipts = evm
        .receipts
        .iter(&mut working_set.accessory_state())
        .map(|receipt| (receipt.receipt.status(), receipt.l1_diff_size))
        .collect::<Vec<_>>();
    assert_eq!(receipts, [(true, 9), (true, 23), (true, 23), (true, 9)]);

    let contract = evm
        .account_info(&SELF_TRANSFER_CONTRACT, &mut working_set)
        .unwrap();
    assert_eq!(contract.balance, contract_balance);
}
