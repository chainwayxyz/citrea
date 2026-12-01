use std::net::SocketAddr;
use std::time::Duration;

use alloy_primitives::{Address, TxKind, U256, U32, U64};
use alloy_rpc_types::{BlockNumberOrTag, TransactionInput, TransactionRequest};
use async_trait::async_trait;
use bitcoin::hashes::Hash;
use bitcoin::Txid;
use bitcoin_da::helpers::parsers::{parse_relevant_transaction, ParsedTransaction};
use bitcoincore_rpc::RpcApi;
use borsh::BorshDeserialize;
use citrea_e2e::bitcoin::DEFAULT_FINALITY_DEPTH;
use citrea_e2e::config::{
    BatchProverConfig, BitcoinConfig, LightClientProverConfig, SequencerConfig, TestCaseConfig,
};
use citrea_e2e::framework::TestFramework;
use citrea_e2e::test_case::{TestCase, TestCaseRunner};
use citrea_e2e::traits::{NodeT, Restart};
use citrea_e2e::Result;
use citrea_evm::smart_contracts::SimpleStorageContract;
use citrea_evm::{AccountInfo, EvmRpcClient};
use citrea_fullnode::rpc::FullNodeRpcClient;
use citrea_light_client_prover::circuit::initial_values::bitcoinda::NIGHTLY_INITIAL_BATCH_PROOF_METHOD_IDS;
use citrea_light_client_prover::rpc::LightClientProverRpcClient;
use citrea_stf::runtime::DefaultContext;
use reth_tasks::TaskManager;
use sov_db::schema::types::L2HeightAndIndex;
use sov_ledger_rpc::LedgerRpcClient;
use sov_modules_api::BatchProofCircuitOutputV3;
use sov_rollup_interface::da::{DaTxRequest, SequencerCommitment};
use sov_rollup_interface::rpc::block::L2BlockResponse;
use sov_rollup_interface::zk::batch_proof::output::{BatchProofCircuitOutput, CumulativeStateDiff};
use sov_rollup_interface::zk::sp1::SP1Proof;
use tokio::time::sleep;

use super::light_client_test::{create_random_state_diff, TEN_MINS};
use super::{get_citrea_cli_path, get_citrea_path};
use crate::bitcoin::utils::{
    spawn_bitcoin_da_prover_service, spawn_bitcoin_da_sequencer_service, wait_for_prover_job,
    wait_for_prover_job_count, wait_for_zkproofs,
};
use crate::common::make_test_client;

fn calculate_merkle_root(blocks: &[Option<L2BlockResponse>]) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = blocks
        .iter()
        .flatten()
        .map(|block| block.header.hash)
        .collect();

    let tree = rs_merkle::MerkleTree::<rs_merkle::algorithms::Sha256>::from_leaves(&leaves);
    tree.root().unwrap()
}

struct PreStateRootMismatchTest {
    task_manager: TaskManager,
}

#[async_trait]
impl TestCase for PreStateRootMismatchTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_full_node: true,
            with_sequencer: true,
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(150)
    }

    async fn cleanup(self) -> Result<()> {
        self.task_manager
            .graceful_shutdown_with_timeout(Duration::from_secs(1));
        Ok(())
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        let task_executor = self.task_manager.executor();

        let da = f.bitcoin_nodes.get_mut(0).unwrap();
        let sequencer = f.sequencer.as_ref().unwrap();
        let full_node = f.full_node.as_ref().unwrap();

        let prover_da_service =
            spawn_bitcoin_da_prover_service(&task_executor, &da.config, Self::test_config().dir)
                .await;

        let max_l2_blocks_per_commitment = sequencer.max_l2_blocks_per_commitment();

        for _ in 0..max_l2_blocks_per_commitment {
            sequencer.client.send_publish_batch_request().await?;
        }

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitment1_l1_height = da.get_finalized_height(None).await?;

        full_node
            .wait_for_l1_height(commitment1_l1_height, None)
            .await?;
        let commitment_response = full_node
            .client
            .http_client()
            .get_sequencer_commitment_by_index(U32::from(1))
            .await?
            .unwrap();

        let commitment1 = SequencerCommitment {
            merkle_root: commitment_response.merkle_root,
            index: commitment_response.index.to::<u32>(),
            l2_end_block_number: commitment_response.l2_end_block_number.to::<u64>(),
        };

        let l1_hash = da.get_block_hash(commitment1_l1_height).await?;

        let genesis_state_root = full_node
            .client
            .http_client()
            .get_l2_genesis_state_root()
            .await?
            .unwrap()
            .0;

        // First proof
        let proof = create_serialized_fake_receipt_batch_proof_with_state_roots(
            genesis_state_root.try_into().unwrap(),
            max_l2_blocks_per_commitment,
            None,
            false,
            l1_hash.as_raw_hash().to_byte_array(),
            vec![commitment1.clone()],
            vec![commitment_response.merkle_root],
            None,
        );

        // Send the first proof
        prover_da_service
            .send_transaction_with_fee_rate(DaTxRequest::ZKProof(proof), 1.0)
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let proof1_l1_height = da.get_finalized_height(None).await?;

        full_node.wait_for_l1_height(proof1_l1_height, None).await?;

        for _ in 0..max_l2_blocks_per_commitment {
            sequencer.client.send_publish_batch_request().await?;
        }

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitment2_l1_height = da.get_finalized_height(None).await?;

        full_node
            .wait_for_l1_height(commitment2_l1_height, None)
            .await?;

        let commitment_response2 = full_node
            .client
            .http_client()
            .get_sequencer_commitment_by_index(U32::from(2))
            .await?
            .unwrap();

        let commitment2 = SequencerCommitment {
            merkle_root: commitment_response2.merkle_root,
            index: commitment_response2.index.to::<u32>(),
            l2_end_block_number: commitment_response2.l2_end_block_number.to::<u64>(),
        };

        let l1_hash = da.get_block_hash(commitment2_l1_height).await?;

        let commitment_2_state_root = sequencer
            .client
            .http_client()
            .get_l2_block_by_number(U64::from(commitment2.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;

        // Invalid proof with invalid starting state root
        let invalid_proof = create_serialized_fake_receipt_batch_proof_with_state_roots(
            [1; 32], // Invalid state root
            max_l2_blocks_per_commitment * 2,
            None,
            false,
            l1_hash.as_raw_hash().to_byte_array(),
            vec![commitment2.clone()],
            vec![commitment_2_state_root],
            Some(commitment1.serialize_and_calculate_sha_256()),
        );

        // Send the invalid proof
        prover_da_service
            .send_transaction_with_fee_rate(DaTxRequest::ZKProof(invalid_proof), 1.0)
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let invalid_proof_l1_height = da.get_finalized_height(None).await?;

        full_node
            .wait_for_l1_height(invalid_proof_l1_height, None)
            .await?;

        // Assert that proof wasn't accepted and is correctly discarded due to pre state root mismatch
        let proofs = full_node
            .client
            .http_client()
            .get_verified_batch_proofs_by_slot_height(U64::from(invalid_proof_l1_height))
            .await?;
        assert!(proofs.is_none());

        // Generate 1 blocks and assert that L1 sync is not halted and full node continues syncing
        da.generate(1).await?;
        full_node
            .wait_for_l1_height(invalid_proof_l1_height + 1, None)
            .await?;
        let final_scanned_l1_height = full_node
            .client
            .http_client()
            .get_last_scanned_l1_height()
            .await?;
        assert_eq!(
            final_scanned_l1_height.to::<u64>(),
            invalid_proof_l1_height + 1,
        );

        // Verify the first proof is still the only valid one
        let proven_height = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?
            .unwrap();

        assert_eq!(proven_height.height, max_l2_blocks_per_commitment);
        assert_eq!(proven_height.commitment_index, 1);

        Ok(())
    }
}

#[tokio::test]
async fn test_pre_state_root_mismatch() -> Result<()> {
    TestCaseRunner::new(PreStateRootMismatchTest {
        task_manager: TaskManager::current(),
    })
    .set_citrea_path(get_citrea_path())
    .run()
    .await
}

struct SequencerCommitmentHashMismatchTest {
    task_manager: TaskManager,
}

#[async_trait]
impl TestCase for SequencerCommitmentHashMismatchTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_full_node: true,
            ..Default::default()
        }
    }

    fn bitcoin_config() -> BitcoinConfig {
        BitcoinConfig {
            extra_args: vec!["-persistmempool=0", "-walletbroadcast=0"],
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(145)
    }

    async fn cleanup(self) -> Result<()> {
        self.task_manager
            .graceful_shutdown_with_timeout(Duration::from_secs(1));
        Ok(())
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        let task_executor = self.task_manager.executor();

        let da = f.bitcoin_nodes.get_mut(0).unwrap();
        let sequencer = f.sequencer.as_ref().unwrap();
        let full_node = f.full_node.as_ref().unwrap();

        let prover_da_service =
            spawn_bitcoin_da_prover_service(&task_executor, &da.config, Self::test_config().dir)
                .await;
        let sequencer_da_service =
            spawn_bitcoin_da_sequencer_service(&task_executor, &da.config, Self::test_config().dir)
                .await;

        let max_l2_blocks_per_commitment = sequencer.max_l2_blocks_per_commitment();

        for _ in 0..max_l2_blocks_per_commitment {
            sequencer.client.send_publish_batch_request().await?;
        }

        da.wait_mempool_len(2, None).await?;

        da.restart(None, None).await?;
        assert_eq!(da.get_raw_mempool().await?.len(), 0);

        let range1 = sequencer
            .client
            .http_client()
            .get_l2_block_range(U64::from(1), U64::from(max_l2_blocks_per_commitment))
            .await?;
        let correct_merkle_root = calculate_merkle_root(&range1);

        let correct_commitment = SequencerCommitment {
            merkle_root: correct_merkle_root,
            l2_end_block_number: max_l2_blocks_per_commitment,
            index: 1,
        };

        let wrong_merkle_root = [1; 32];
        let wrong_commitment = SequencerCommitment {
            merkle_root: wrong_merkle_root,
            l2_end_block_number: max_l2_blocks_per_commitment,
            index: 1,
        };

        // Send the `correct_commitment` so it's stored and will trigger the pre-hash mismatch against `wrong_commitment`
        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(correct_commitment.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitment_l1_height = da.get_finalized_height(None).await?;

        // Wait for full node to process the commitment
        full_node
            .wait_for_l1_height(commitment_l1_height, None)
            .await?;

        // Verify the correct commitment is stored and has the expected merkle_root
        let stored_commitment = full_node
            .client
            .http_client()
            .get_sequencer_commitment_by_index(U32::from(1))
            .await?
            .unwrap();
        assert_eq!(stored_commitment.merkle_root, correct_merkle_root);

        let finalized_height = da.get_finalized_height(None).await?;
        let l1_hash = da.get_block_hash(finalized_height).await?;

        let genesis_state_root = full_node
            .client
            .http_client()
            .get_l2_genesis_state_root()
            .await?
            .unwrap()
            .0;

        let wrong_commitment_state_root = sequencer
            .client
            .http_client()
            .get_l2_block_by_number(U64::from(wrong_commitment.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;

        // Create a fake proof against the wrong commitment
        let fake_proof = create_serialized_fake_receipt_batch_proof_with_state_roots(
            genesis_state_root.try_into().unwrap(),
            max_l2_blocks_per_commitment,
            None,
            false,
            l1_hash.as_raw_hash().to_byte_array(),
            vec![wrong_commitment.clone()],
            vec![wrong_commitment_state_root],
            None,
        );
        prover_da_service
            .send_transaction_with_fee_rate(DaTxRequest::ZKProof(fake_proof), 1.0)
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let proof_l1_height = da.get_finalized_height(None).await?;

        full_node.wait_for_l1_height(proof_l1_height, None).await?;

        // Assert that proof wasn't accepted and is correctly discarded due to hash mismatch
        let proofs = full_node
            .client
            .http_client()
            .get_verified_batch_proofs_by_slot_height(U64::from(proof_l1_height))
            .await?;
        assert!(proofs.is_none());

        // Generate 1 blocks and assert that L1 sync is not halted and full node continues syncing
        da.generate(1).await?;
        full_node
            .wait_for_l1_height(proof_l1_height + 1, None)
            .await?;
        let final_scanned_l1_height = full_node
            .client
            .http_client()
            .get_last_scanned_l1_height()
            .await?;
        assert_eq!(final_scanned_l1_height.to::<u64>(), proof_l1_height + 1,);

        Ok(())
    }
}

#[tokio::test]
async fn test_sequencer_commitment_hash_mismatch() -> Result<()> {
    TestCaseRunner::new(SequencerCommitmentHashMismatchTest {
        task_manager: TaskManager::current(),
    })
    .set_citrea_path(get_citrea_path())
    .run()
    .await
}

struct PendingCommitmentHaltingErrorTest {
    task_manager: TaskManager,
}

#[async_trait]
impl TestCase for PendingCommitmentHaltingErrorTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_full_node: true,
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(150)
    }

    async fn cleanup(self) -> Result<()> {
        self.task_manager
            .graceful_shutdown_with_timeout(Duration::from_secs(1));
        Ok(())
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        let task_executor = self.task_manager.executor();

        let da = f.bitcoin_nodes.get_mut(0).unwrap();
        let sequencer = f.sequencer.as_ref().unwrap();
        let full_node = f.full_node.as_mut().unwrap();

        let max_l2_blocks_per_commitment = sequencer.max_l2_blocks_per_commitment();

        let bitcoin_da_service =
            spawn_bitcoin_da_sequencer_service(&task_executor, &da.config, Self::test_config().dir)
                .await;

        // This should cause a halting error as merkle root doesn't match the expected root from known L2 blocks
        // Send it first then generate block so that it's pending then causes a mismatch
        let wrong_merkle_root_commitment = SequencerCommitment {
            merkle_root: [0xAA; 32], // Wrong merkle root
            l2_end_block_number: max_l2_blocks_per_commitment,
            index: 1,
        };

        bitcoin_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(wrong_merkle_root_commitment.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let l1_height = da.get_finalized_height(None).await?;

        full_node.wait_for_l1_height(l1_height, None).await?;

        for _ in 0..max_l2_blocks_per_commitment {
            sequencer.client.send_publish_batch_request().await?;
        }

        // Wait for l2 blocks and make sure the node is halted
        full_node
            .wait_for_l2_height(max_l2_blocks_per_commitment, None)
            .await?;
        // Generate a block and make sure fullnode doesn't process it
        da.generate(1).await?;

        // Sleep to trigger L1 block processing
        sleep(Duration::from_secs(1)).await;

        // Check that the full node has stopped processing L1 blocks due to halting error
        let last_scanned_l1_height = full_node
            .client
            .http_client()
            .get_last_scanned_l1_height()
            .await?;

        // The full node should be halted at commitment height + 1
        // It is processed and kept as pending at commitment height.
        // Next block triggers the HaltingError
        assert_eq!(last_scanned_l1_height.to::<u64>(), l1_height);

        // Verify that no commitment were processed
        let committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?;
        assert!(committed_height.is_none());

        for _ in 0..max_l2_blocks_per_commitment {
            sequencer.client.send_publish_batch_request().await?;
        }

        // Assert that full node can still process L2 blocks
        full_node
            .wait_for_l2_height(max_l2_blocks_per_commitment * 2, None)
            .await?;

        // Generate 5 blocks and assert that L1 sync is halted
        da.generate(5).await?;
        let final_scanned_l1_height = full_node
            .client
            .http_client()
            .get_last_scanned_l1_height()
            .await?;
        assert_eq!(
            final_scanned_l1_height.to::<u64>(),
            last_scanned_l1_height.to::<u64>(),
        );

        Ok(())
    }
}

#[tokio::test]
async fn test_halting_pending_commitment_merkle_root_mismatch() -> Result<()> {
    TestCaseRunner::new(PendingCommitmentHaltingErrorTest {
        task_manager: TaskManager::current(),
    })
    .set_citrea_path(get_citrea_path())
    .run()
    .await
}

struct FullNodeRestartTest;

#[async_trait]
impl TestCase for FullNodeRestartTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_sequencer: true,
            with_full_node: true,
            ..Default::default()
        }
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        let sequencer = f.sequencer.as_ref().unwrap();
        let full_node = f.full_node.as_mut().unwrap();

        let genesis_state_root = full_node
            .client
            .http_client()
            .get_l2_genesis_state_root()
            .await?
            .unwrap();

        full_node.restart(None, None).await?;

        let genesis_state_root_after = full_node
            .client
            .http_client()
            .get_l2_genesis_state_root()
            .await?
            .unwrap();

        // Verify genesis is not reprocessed
        assert_eq!(genesis_state_root.0, genesis_state_root_after.0);

        sequencer.client.send_publish_batch_request().await?;
        full_node.wait_for_l2_height(1, None).await?;

        let state_root_before = full_node
            .client
            .http_client()
            .get_head_l2_block()
            .await?
            .unwrap()
            .header
            .state_root;

        full_node.restart(None, None).await?;

        let state_root_after = full_node
            .client
            .http_client()
            .get_head_l2_block()
            .await?
            .unwrap()
            .header
            .state_root;

        // Verify state root persists across restarts
        assert_eq!(state_root_before, state_root_after);

        Ok(())
    }
}

#[tokio::test]
async fn test_full_node_restart() -> Result<()> {
    TestCaseRunner::new(FullNodeRestartTest)
        .set_citrea_path(get_citrea_path())
        .run()
        .await
}

struct L2StatusTest;

#[async_trait]
impl TestCase for L2StatusTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_sequencer: true,
            with_batch_prover: true,
            with_full_node: true,
            with_citrea_cli: true,
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(170)
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        let da = f.bitcoin_nodes.get(0).unwrap();
        let sequencer = f.sequencer.as_ref().unwrap();
        let batch_prover = f.batch_prover.as_ref().unwrap();
        let full_node = f.full_node.as_mut().unwrap();
        let citrea_cli = f.citrea_cli.as_ref().unwrap();
        let full_node_http_client = full_node.client.http_client().clone();

        let max_l2_blocks_per_commitment = sequencer.max_l2_blocks_per_commitment();

        let initial_committed_height = full_node_http_client.get_last_committed_l2_height().await?;
        assert_eq!(initial_committed_height, None);

        let initial_proven_height = full_node_http_client.get_last_proven_l2_height().await?;
        assert_eq!(initial_proven_height, None);

        let initial_l1_height = da.get_finalized_height(None).await?;
        full_node
            .wait_for_l1_height(initial_l1_height, None)
            .await?;
        let initial_heights_by_l1 = full_node_http_client
            .get_l2_status_heights_by_l1_height(U64::from(initial_l1_height))
            .await?
            .expect("L1 height should be processed");
        assert_eq!(initial_heights_by_l1.committed.height, 0);
        assert_eq!(initial_heights_by_l1.proven.height, 0);

        for _ in 0..max_l2_blocks_per_commitment {
            sequencer.client.send_publish_batch_request().await?;
        }

        da.wait_mempool_len(2, None).await?;

        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitment_l1_height = da.get_finalized_height(None).await?;

        full_node
            .wait_for_l1_height(commitment_l1_height, None)
            .await?;

        let committed_height = full_node_http_client
            .get_last_committed_l2_height()
            .await?
            .unwrap();

        assert_eq!(committed_height.height, max_l2_blocks_per_commitment);
        assert_eq!(committed_height.commitment_index, 1);

        let proven_height = full_node_http_client.get_last_proven_l2_height().await?;

        assert!(proven_height.is_none());

        let status_at_commitment_l1_height = full_node_http_client
            .get_l2_status_heights_by_l1_height(U64::from(commitment_l1_height))
            .await?
            .expect("L1 height should be processed");
        assert_eq!(
            status_at_commitment_l1_height.committed.height,
            max_l2_blocks_per_commitment
        );
        assert_eq!(status_at_commitment_l1_height.proven.height, 0);

        batch_prover
            .wait_for_l1_height(commitment_l1_height, None)
            .await?;

        da.wait_mempool_len(2, None).await?;

        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let batch_proof_l1_height = da.get_finalized_height(None).await?;

        full_node
            .wait_for_l1_height(batch_proof_l1_height, None)
            .await?;

        // Check that the proof was properly stored
        let proven_height = full_node_http_client
            .get_last_proven_l2_height()
            .await?
            .unwrap();

        // Proven height should match the committed height
        assert_eq!(proven_height.height, committed_height.height);
        assert_eq!(
            proven_height.commitment_index,
            committed_height.commitment_index
        );

        let status_at_proof_l1_height = full_node
            .client
            .http_client()
            .get_l2_status_heights_by_l1_height(U64::from(batch_proof_l1_height))
            .await?
            .expect("L1 height should be processed");
        assert_eq!(
            status_at_proof_l1_height.committed.height,
            max_l2_blocks_per_commitment
        );
        assert_eq!(
            status_at_proof_l1_height.proven.height,
            max_l2_blocks_per_commitment
        );

        for _ in 0..max_l2_blocks_per_commitment {
            sequencer.client.send_publish_batch_request().await?;
        }

        da.wait_mempool_len(2, None).await?;

        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let second_commitment_l1_height = da.get_finalized_height(None).await?;

        full_node
            .wait_for_l1_height(second_commitment_l1_height, None)
            .await?;

        let committed_height2 = full_node_http_client
            .get_last_committed_l2_height()
            .await?
            .unwrap();

        assert_eq!(committed_height2.height, max_l2_blocks_per_commitment * 2);
        assert_eq!(committed_height2.commitment_index, 2);

        // Proven height should still be at the first commitment
        let proven_height2 = full_node_http_client
            .get_last_proven_l2_height()
            .await?
            .unwrap();

        assert_eq!(proven_height2.height, max_l2_blocks_per_commitment);
        assert_eq!(proven_height2.commitment_index, 1);

        // Try a future non-existent L1 height
        let future_l1_height = second_commitment_l1_height + 1_000;
        let status = full_node
            .client
            .http_client()
            .get_l2_status_heights_by_l1_height(U64::from(future_l1_height))
            .await?;
        assert!(status.is_none());

        let status_at_commitment_l1_height = full_node_http_client
            .get_l2_status_heights_by_l1_height(U64::from(commitment_l1_height))
            .await?
            .expect("L1 height should be processed");
        assert_eq!(
            status_at_commitment_l1_height.committed.height,
            max_l2_blocks_per_commitment
        );
        assert_eq!(status_at_commitment_l1_height.proven.height, 0);

        full_node.wait_until_stopped().await?;

        // Rollback to genesis and check that committed and proven height are correctly reset
        citrea_cli
            .run(
                "rollback",
                &[
                    "--node-type",
                    "full-node",
                    "--db-path",
                    full_node.config.rollup.storage.path.to_str().unwrap(),
                    "--l2-target",
                    "0",
                    "--l1-target",
                    &f.initial_da_height.to_string(),
                    "--sequencer-commitment-index",
                    "0",
                ],
            )
            .await?;

        full_node.start(None, None).await?;

        let proven_height = full_node_http_client.get_last_proven_l2_height().await?;

        assert!(proven_height.is_none());

        let committed_height = full_node_http_client.get_last_committed_l2_height().await?;

        assert!(committed_height.is_none());

        let status_at_l1_target = full_node_http_client
            .get_l2_status_heights_by_l1_height(U64::from(f.initial_da_height))
            .await?
            .expect("L1 target height should be processed");
        assert_eq!(status_at_l1_target.committed.height, 0);
        assert_eq!(status_at_l1_target.proven.height, 0);

        // After rescanning, the status heights are rebuilt to their pre-rollback values
        full_node
            .wait_for_l1_height(second_commitment_l1_height, None)
            .await?;

        let status_at_commitment_l1_height = full_node_http_client
            .get_l2_status_heights_by_l1_height(U64::from(commitment_l1_height))
            .await?
            .expect("L1 height should be processed");
        assert_eq!(
            status_at_commitment_l1_height.committed.height,
            max_l2_blocks_per_commitment
        );
        assert_eq!(status_at_commitment_l1_height.proven.height, 0);

        let status_at_proof_l1_height = full_node_http_client
            .get_l2_status_heights_by_l1_height(U64::from(batch_proof_l1_height))
            .await?
            .expect("L1 height should be processed");
        assert_eq!(
            status_at_proof_l1_height.committed.height,
            max_l2_blocks_per_commitment
        );
        assert_eq!(
            status_at_proof_l1_height.proven.height,
            max_l2_blocks_per_commitment
        );

        Ok(())
    }
}

#[tokio::test]
async fn test_l2_status_heights() -> Result<()> {
    TestCaseRunner::new(L2StatusTest)
        .set_citrea_path(get_citrea_path())
        .set_citrea_cli_path(get_citrea_cli_path())
        .run()
        .await
}

struct OutOfOrderCommitmentsTest {
    task_manager: TaskManager,
}

#[async_trait]
impl TestCase for OutOfOrderCommitmentsTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_full_node: true,
            ..Default::default()
        }
    }

    fn bitcoin_config() -> BitcoinConfig {
        BitcoinConfig {
            // Extra args required for dropping wallet txs on bitcoin restart
            extra_args: vec!["-persistmempool=0", "-walletbroadcast=0"],
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(150)
    }

    async fn cleanup(self) -> Result<()> {
        self.task_manager
            .graceful_shutdown_with_timeout(Duration::from_secs(1));
        Ok(())
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        let task_executor = self.task_manager.executor();

        let da = f.bitcoin_nodes.get_mut(0).unwrap();
        let sequencer = f.sequencer.as_ref().unwrap();
        let full_node = f.full_node.as_ref().unwrap();

        let max_l2_blocks_per_commitment = sequencer.max_l2_blocks_per_commitment();

        let bitcoin_da_service =
            spawn_bitcoin_da_sequencer_service(&task_executor, &da.config, Self::test_config().dir)
                .await;

        for _ in 0..max_l2_blocks_per_commitment * 2 {
            sequencer.client.send_publish_batch_request().await?;
        }

        da.wait_mempool_len(4, None).await?;

        let range1 = sequencer
            .client
            .http_client()
            .get_l2_block_range(U64::from(1), U64::from(max_l2_blocks_per_commitment))
            .await?;

        let merkle_root1 = calculate_merkle_root(&range1);

        let range2 = sequencer
            .client
            .http_client()
            .get_l2_block_range(
                U64::from(max_l2_blocks_per_commitment + 1),
                U64::from(max_l2_blocks_per_commitment * 2),
            )
            .await?;

        let merkle_root2 = calculate_merkle_root(&range2);

        let first_commitment = SequencerCommitment {
            merkle_root: merkle_root1,
            l2_end_block_number: max_l2_blocks_per_commitment,
            index: 1,
        };

        let second_commitment = SequencerCommitment {
            merkle_root: merkle_root2,
            l2_end_block_number: max_l2_blocks_per_commitment * 2,
            index: 2,
        };

        let zero_index_commitment = SequencerCommitment {
            merkle_root: merkle_root1,
            l2_end_block_number: max_l2_blocks_per_commitment,
            index: 0,
        };

        // Restart and remove txs from mempool
        da.restart(None, None).await?;
        let mempool = da.get_raw_mempool().await?;
        assert_eq!(mempool.len(), 0, "Mempool should be empty after restart");

        // Send the zero index commitment first, should be ignored
        bitcoin_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(zero_index_commitment.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;

        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let second_batch_height = da.get_finalized_height(None).await?;

        full_node
            .wait_for_l1_height(second_batch_height, None)
            .await?;

        // Check that zero index commitment is successfully skipped
        let committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?;
        assert!(committed_height.is_none());

        // Send the second commitment first
        bitcoin_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(second_commitment.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;

        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let second_batch_height = da.get_finalized_height(None).await?;

        full_node
            .wait_for_l1_height(second_batch_height, None)
            .await?;

        // Check out of order processing
        let committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?;
        // Assert that out of order commitment hasn't been processed
        assert!(committed_height.is_none());

        // Send the first commitment
        bitcoin_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(first_commitment.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;

        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let finalized_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(finalized_height, None).await?;
        // Process out of order seq on following block
        da.generate(1).await?;
        full_node
            .wait_for_l1_height(finalized_height + 1, None)
            .await?;

        let final_committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();

        // Assert that pending commitments were processed
        assert_eq!(
            final_committed_height.height,
            max_l2_blocks_per_commitment * 2
        );
        assert_eq!(final_committed_height.commitment_index, 2);

        Ok(())
    }
}

#[tokio::test]
async fn test_out_of_order_commitments() -> Result<()> {
    TestCaseRunner::new(OutOfOrderCommitmentsTest {
        task_manager: TaskManager::current(),
    })
    .set_citrea_path(get_citrea_path())
    .run()
    .await
}

struct ConflictingCommitmentsTest {
    task_manager: TaskManager,
}

#[async_trait]
impl TestCase for ConflictingCommitmentsTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_full_node: true,
            with_sequencer: true,
            ..Default::default()
        }
    }

    fn bitcoin_config() -> BitcoinConfig {
        BitcoinConfig {
            extra_args: vec!["-persistmempool=0", "-walletbroadcast=0"],
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(150)
    }

    async fn cleanup(self) -> Result<()> {
        self.task_manager
            .graceful_shutdown_with_timeout(Duration::from_secs(1));
        Ok(())
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        let task_executor = self.task_manager.executor();

        let da = f.bitcoin_nodes.get_mut(0).unwrap();
        let sequencer = f.sequencer.as_ref().unwrap();
        let full_node = f.full_node.as_ref().unwrap();

        let max_l2_blocks_per_commitment = sequencer.max_l2_blocks_per_commitment();

        let bitcoin_da_service =
            spawn_bitcoin_da_sequencer_service(&task_executor, &da.config, Self::test_config().dir)
                .await;

        for _ in 0..max_l2_blocks_per_commitment {
            sequencer.client.send_publish_batch_request().await?;
        }

        da.wait_mempool_len(2, None).await?;

        // Restart and remove txs from mempool
        da.restart(None, None).await?;
        assert_eq!(
            da.get_raw_mempool().await?.len(),
            0,
            "Mempool should be empty"
        );

        let range1 = sequencer
            .client
            .http_client()
            .get_l2_block_range(U64::from(1), U64::from(max_l2_blocks_per_commitment))
            .await?;

        let correct_merkle_root = calculate_merkle_root(&range1);
        let commitment_a = SequencerCommitment {
            merkle_root: correct_merkle_root,
            l2_end_block_number: max_l2_blocks_per_commitment,
            index: 1,
        };

        // Create another conflicting commitment B with same index but different l2_end_block_number
        let commitment_b = SequencerCommitment {
            merkle_root: correct_merkle_root,
            l2_end_block_number: max_l2_blocks_per_commitment - 1,
            index: 1,
        };

        // Create another conflicting commitment B with same index but different merkle root
        let conflicting_commitment_different_root = SequencerCommitment {
            merkle_root: [1u8; 32],
            l2_end_block_number: max_l2_blocks_per_commitment,
            index: 1,
        };

        // Send commitment A
        bitcoin_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment_a.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let l1_height_a = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height_a, None).await?;

        // Assert that commitment A was processed
        let committed_height_a = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();

        assert_eq!(committed_height_a.height, max_l2_blocks_per_commitment);
        assert_eq!(committed_height_a.commitment_index, 1);

        // Send conflicting commitment with different merkle root, should be ignored
        bitcoin_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(conflicting_commitment_different_root.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let l1_height_b = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height_b, None).await?;

        // The full node should ignore commitment with conflicting merkle root
        let committed_height_b = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();

        // The committed height should still match commitment A
        assert_eq!(committed_height_b.height, max_l2_blocks_per_commitment);
        assert_eq!(committed_height_b.commitment_index, 1);

        // Send conflicting commitment B
        bitcoin_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment_b.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let l1_height_b = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height_b, None).await?;

        // The full node should ignore second commitment with conflicting index
        let committed_height_b = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();

        // The committed height should still match commitment A
        assert_eq!(committed_height_b.height, max_l2_blocks_per_commitment);
        assert_eq!(committed_height_b.commitment_index, 1);

        for _ in 0..max_l2_blocks_per_commitment {
            sequencer.client.send_publish_batch_request().await?;
        }

        da.wait_mempool_len(2, None).await?;

        let range2 = sequencer
            .client
            .http_client()
            .get_l2_block_range(
                U64::from(max_l2_blocks_per_commitment + 1),
                U64::from(max_l2_blocks_per_commitment * 2),
            )
            .await?;

        let merkle_root2 = calculate_merkle_root(&range2);
        let commitment_c = SequencerCommitment {
            merkle_root: merkle_root2,
            l2_end_block_number: max_l2_blocks_per_commitment * 2,
            index: 2,
        };

        // Send commitment C that follows A
        bitcoin_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment_c.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(4, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let l1_height_c = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height_c, None).await?;

        // Check that commitment C is correctly handled and follows A
        let final_committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();

        assert_eq!(
            final_committed_height.height,
            max_l2_blocks_per_commitment * 2
        );
        assert_eq!(final_committed_height.commitment_index, 2);

        Ok(())
    }
}

#[tokio::test]
async fn test_conflicting_commitments() -> Result<()> {
    TestCaseRunner::new(ConflictingCommitmentsTest {
        task_manager: TaskManager::current(),
    })
    .set_citrea_path(get_citrea_path())
    .run()
    .await
}

struct ConflictingPendingCommitmentTest {
    task_manager: TaskManager,
}

#[async_trait]
impl TestCase for ConflictingPendingCommitmentTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_full_node: true,
            with_sequencer: true,
            ..Default::default()
        }
    }

    fn sequencer_config() -> SequencerConfig {
        SequencerConfig {
            // High enough that the sequencer never publishes commitments on its own
            max_l2_blocks_per_commitment: 10_000,
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(150)
    }

    async fn cleanup(self) -> Result<()> {
        self.task_manager
            .graceful_shutdown_with_timeout(Duration::from_secs(1));
        Ok(())
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        /*
        A commitment that is already pending must not lose its index to a conflicting one.

        The sequencer publishes L2 blocks 1-10, then two conflicting commitments are sent at
        index 1: commitment A : L2 [1, 1000], commitment B : L2 [1, 10].
        Without the pending conflict check, commitment B is processed straight away and takes
        index 1 from commitment A, which is still sitting in the pending table.
         */
        let task_executor = self.task_manager.executor();

        let da = f.bitcoin_nodes.get_mut(0).unwrap();
        let sequencer = f.sequencer.as_ref().unwrap();
        let full_node = f.full_node.as_ref().unwrap();

        let sequencer_da_service =
            spawn_bitcoin_da_sequencer_service(&task_executor, &da.config, Self::test_config().dir)
                .await;

        for _ in 1..=10 {
            sequencer.client.send_publish_batch_request().await?;
        }
        full_node.wait_for_l2_height(10, None).await?;

        let commitment_a = SequencerCommitment {
            merkle_root: [0xAA; 32],
            l2_end_block_number: 1000,
            index: 1,
        };
        let merkle_root_b = calculate_merkle_root(
            &sequencer
                .client
                .http_client()
                .get_l2_block_range(U64::from(1), U64::from(10))
                .await?,
        );
        let commitment_b = SequencerCommitment {
            merkle_root: merkle_root_b,
            l2_end_block_number: 10,
            index: 1,
        };

        // Commitment A reaches beyond the synced L2 blocks, so it is stored as pending
        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment_a.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height, None).await?;

        assert!(
            full_node
                .client
                .http_client()
                .get_last_committed_l2_height()
                .await?
                .is_none(),
            "Commitment A should be pending, not processed"
        );

        // Commitment B covers an already synced L2 range, but index 1 is taken by pending
        // commitment A, so it must be discarded
        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment_b.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height, None).await?;

        assert!(
            full_node
                .client
                .http_client()
                .get_sequencer_commitment_by_index(U32::from(1))
                .await?
                .is_none(),
            "Conflicting commitment B must not take index 1 from pending commitment A"
        );
        assert!(full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .is_none());

        // Commitment B should have been discarded, not halted the full node
        da.generate(1).await?;
        let l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height, None).await?;

        let last_scanned_l1_height = full_node
            .client
            .http_client()
            .get_last_scanned_l1_height()
            .await?;
        assert_eq!(last_scanned_l1_height.to::<u64>(), l1_height);

        Ok(())
    }
}

#[tokio::test]
async fn test_conflicting_pending_commitment() -> Result<()> {
    TestCaseRunner::new(ConflictingPendingCommitmentTest {
        task_manager: TaskManager::current(),
    })
    .set_citrea_path(get_citrea_path())
    .run()
    .await
}

struct OutOfRangeProofTest {
    task_manager: TaskManager,
}

#[async_trait]
impl TestCase for OutOfRangeProofTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_full_node: true,
            with_sequencer: true,
            with_light_client_prover: true,
            with_citrea_cli: true,
            ..Default::default()
        }
    }

    fn bitcoin_config() -> BitcoinConfig {
        BitcoinConfig {
            // Extra args required for dropping wallet txs on bitcoin restart
            extra_args: vec!["-persistmempool=0", "-walletbroadcast=0"],
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(170)
    }

    fn light_client_prover_config() -> LightClientProverConfig {
        LightClientProverConfig {
            initial_da_height: 171,
            ..Default::default()
        }
    }

    async fn cleanup(self) -> Result<()> {
        self.task_manager
            .graceful_shutdown_with_timeout(Duration::from_secs(1));
        Ok(())
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        let task_executor = self.task_manager.executor();

        let da = f.bitcoin_nodes.get_mut(0).unwrap();
        let sequencer = f.sequencer.as_ref().unwrap();
        let light_client_prover = f.light_client_prover.as_mut().unwrap();
        let full_node = f.full_node.as_mut().unwrap();
        let citrea_cli = f.citrea_cli.as_ref().unwrap();

        // Stopping lcp so it doesn't sync over the rolled back state
        light_client_prover.wait_until_stopped().await?;

        let max_l2_blocks_per_commitment = sequencer.max_l2_blocks_per_commitment();

        let prover_da_service =
            spawn_bitcoin_da_prover_service(&task_executor, &da.config, Self::test_config().dir)
                .await;

        let sequencer_da_service =
            spawn_bitcoin_da_sequencer_service(&task_executor, &da.config, Self::test_config().dir)
                .await;

        let genesis_state_root = full_node
            .client
            .http_client()
            .get_l2_genesis_state_root()
            .await?
            .unwrap()
            .0
            .try_into()
            .unwrap();

        // Generate two commitments to test pending proof over commitment ranges
        for _ in 0..max_l2_blocks_per_commitment * 2 {
            sequencer.client.send_publish_batch_request().await?;
        }

        da.wait_mempool_len(4, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitments_l1_height = da.get_finalized_height(None).await?;

        full_node
            .wait_for_l1_height(commitments_l1_height, None)
            .await?;

        let range1 = sequencer
            .client
            .http_client()
            .get_l2_block_range(U64::from(1), U64::from(max_l2_blocks_per_commitment))
            .await?;
        let merkle_root1 = calculate_merkle_root(&range1);
        let commitment1 = SequencerCommitment {
            merkle_root: merkle_root1,
            l2_end_block_number: max_l2_blocks_per_commitment,
            index: 1,
        };

        let range2 = sequencer
            .client
            .http_client()
            .get_l2_block_range(
                U64::from(max_l2_blocks_per_commitment + 1),
                U64::from(max_l2_blocks_per_commitment * 2),
            )
            .await?;
        let merkle_root2 = calculate_merkle_root(&range2);
        let commitment2 = SequencerCommitment {
            merkle_root: merkle_root2,
            l2_end_block_number: max_l2_blocks_per_commitment * 2,
            index: 2,
        };

        // Generate a third commitment for second proof
        for _ in 0..max_l2_blocks_per_commitment {
            sequencer.client.send_publish_batch_request().await?;
        }

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitments_l1_height = da.get_finalized_height(None).await?;
        full_node
            .wait_for_l1_height(commitments_l1_height, None)
            .await?;

        let range3 = sequencer
            .client
            .http_client()
            .get_l2_block_range(
                U64::from(max_l2_blocks_per_commitment * 2 + 1),
                U64::from(max_l2_blocks_per_commitment * 3),
            )
            .await?;
        let merkle_root3 = calculate_merkle_root(&range3);
        let commitment3 = SequencerCommitment {
            merkle_root: merkle_root3,
            l2_end_block_number: max_l2_blocks_per_commitment * 3,
            index: 3,
        };

        // Generate a fourth commitment for third proof
        for _ in 0..max_l2_blocks_per_commitment {
            sequencer.client.send_publish_batch_request().await?;
        }

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitments_l1_height = da.get_finalized_height(None).await?;
        full_node
            .wait_for_l1_height(commitments_l1_height, None)
            .await?;

        let range4 = sequencer
            .client
            .http_client()
            .get_l2_block_range(
                U64::from(max_l2_blocks_per_commitment * 3 + 1),
                U64::from(max_l2_blocks_per_commitment * 4),
            )
            .await?;
        let merkle_root4 = calculate_merkle_root(&range4);
        let commitment4 = SequencerCommitment {
            merkle_root: merkle_root4,
            l2_end_block_number: max_l2_blocks_per_commitment * 4,
            index: 4,
        };

        /*
         ** Test that a proof is discarded if it's over a range of sequencer commitment that hasn't been processed yet
         ** Send proof first then the two commitments in order.
         */
        // Rollback bitcoin to initial height and drop existing txs so that we can re-send them out of order
        let initial_height_hash = da.get_block_hash(f.initial_da_height + 1).await?;
        da.invalidate_block(&initial_height_hash).await?;
        let block_count = da.get_block_count().await?;
        assert_eq!(block_count, f.initial_da_height);
        // Restart and remove rolledback txs from mempool
        da.restart(None, None).await?;
        assert_eq!(
            da.get_raw_mempool().await?.len(),
            0,
            "Mempool should be empty"
        );

        // Rollback full node to genesis
        full_node.wait_until_stopped().await?;
        citrea_cli
            .run(
                "rollback",
                &[
                    "--node-type",
                    "full-node",
                    "--db-path",
                    full_node.config.rollup.storage.path.to_str().unwrap(),
                    "--l2-target",
                    "0",
                    "--l1-target",
                    &f.initial_da_height.to_string(),
                    "--sequencer-commitment-index",
                    "0",
                ],
            )
            .await?;

        full_node.start(None, None).await?;

        // Create first proof
        let commitment1_state_root = sequencer
            .client
            .http_client()
            .get_l2_block_by_number(U64::from(commitment1.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;
        let commitment2_state_root = sequencer
            .client
            .http_client()
            .get_l2_block_by_number(U64::from(commitment2.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;

        let current_l1_height = da.get_finalized_height(None).await?;
        let current_l1_hash = da.get_block_hash(current_l1_height).await?;

        let proof1 = create_serialized_fake_receipt_batch_proof_with_state_roots(
            genesis_state_root,
            max_l2_blocks_per_commitment * 2,
            None,
            false,
            current_l1_hash.as_raw_hash().to_byte_array(),
            vec![commitment1.clone(), commitment2.clone()],
            vec![commitment1_state_root, commitment2_state_root],
            None,
        );

        // Send the proof first. It should be discard as none of its commitments exist
        prover_da_service
            .send_transaction_with_fee_rate(DaTxRequest::ZKProof(proof1.clone()), 1.0)
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let proof_l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(proof_l1_height, None).await?;

        // The proof should be discarded and not be processed
        let proven_height = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?;
        assert!(
            proven_height.is_none(),
            "No proof should be processed without commitments"
        );

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment1.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitment1_l1_height = da.get_finalized_height(None).await?;
        full_node
            .wait_for_l1_height(commitment1_l1_height, None)
            .await?;

        // The first commitment should be processed and no proof should be pending
        let committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();
        assert_eq!(committed_height.height, max_l2_blocks_per_commitment);
        assert_eq!(committed_height.commitment_index, 1);

        let proven_height = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?;
        assert!(proven_height.is_none(), "Proof should have been discarded");

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment2.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitment2_l1_height = da.get_finalized_height(None).await?;
        full_node
            .wait_for_l1_height(commitment2_l1_height, None)
            .await?;

        // Both commitments should be processed and make sure the proof was discarded
        let committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();
        assert_eq!(committed_height.height, max_l2_blocks_per_commitment * 2);
        assert_eq!(committed_height.commitment_index, 2);

        // Make sure proof was discarded even after processing its commitment range
        // It was discarded as at the time of proof processing, the commitment range wasn't valid
        let proven_height = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?;
        assert!(proven_height.is_none(), "Proof should have been discarded");

        /*
         ** Test that a proof is discarded if it's starting
         ** Send the two first commitments in order then send the first proof. It should be processed and valid over the range commitment range [1, 2].
         ** Then send third proof over range [4] (missing proof over range 3) that should be left pending.
         ** Then send second proof over range [3] that should be processed and then trigger a processing of pending third proof
         */

        // Rollback bitcoin to initial height and drop existing txs so that we can re-send them out of order
        let initial_height_hash = da.get_block_hash(f.initial_da_height + 1).await?;
        da.invalidate_block(&initial_height_hash).await?;
        let block_count = da.get_block_count().await?;
        assert_eq!(block_count, f.initial_da_height);
        // Restart and remove rolledback txs from mempool
        da.restart(None, None).await?;
        assert_eq!(
            da.get_raw_mempool().await?.len(),
            0,
            "Mempool should be empty"
        );

        // Rollback full node to genesis
        full_node.wait_until_stopped().await?;
        citrea_cli
            .run(
                "rollback",
                &[
                    "--node-type",
                    "full-node",
                    "--db-path",
                    full_node.config.rollup.storage.path.to_str().unwrap(),
                    "--l2-target",
                    "0",
                    "--l1-target",
                    &f.initial_da_height.to_string(),
                    "--sequencer-commitment-index",
                    "0",
                ],
            )
            .await?;

        full_node.start(None, None).await?;

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment1.clone()),
                1.0,
            )
            .await
            .unwrap();

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment2.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(4, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitment2_l1_height = da.get_finalized_height(None).await?;
        full_node
            .wait_for_l1_height(commitment2_l1_height, None)
            .await?;

        // Both commitments should be processed
        let committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();
        assert_eq!(committed_height.height, max_l2_blocks_per_commitment * 2);
        assert_eq!(committed_height.commitment_index, 2);

        // Send the proof first. It should be processed as its commitments exist
        prover_da_service
            .send_transaction_with_fee_rate(DaTxRequest::ZKProof(proof1), 1.0)
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let proof_l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(proof_l1_height, None).await?;

        // The proof should have been processed
        let proven_height = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?
            .unwrap();

        assert_eq!(proven_height.height, max_l2_blocks_per_commitment * 2);
        assert_eq!(proven_height.commitment_index, 2);

        // Send commitments for proof 2 and proof 3
        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment3.clone()),
                1.0,
            )
            .await
            .unwrap();

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment4.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(4, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitment4_l1_height = da.get_finalized_height(None).await?;
        full_node
            .wait_for_l1_height(commitment4_l1_height, None)
            .await?;

        // Both commitments should be processed
        let committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();
        assert_eq!(committed_height.height, max_l2_blocks_per_commitment * 4);
        assert_eq!(committed_height.commitment_index, 4);

        // Create third proof
        let current_l1_hash = da.get_block_hash(commitment4_l1_height).await?;
        let commitment3_state_root = sequencer
            .client
            .http_client()
            .get_l2_block_by_number(U64::from(commitment3.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;
        let commitment4_state_root = sequencer
            .client
            .http_client()
            .get_l2_block_by_number(U64::from(commitment4.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;

        let proof3 = create_serialized_fake_receipt_batch_proof_with_state_roots(
            commitment3_state_root,
            max_l2_blocks_per_commitment * 4,
            None,
            false,
            current_l1_hash.as_raw_hash().to_byte_array(),
            vec![commitment4.clone()],
            vec![commitment4_state_root],
            Some(commitment3.serialize_and_calculate_sha_256()),
        );
        // Send the third proof first. It should be set as pending as its commitments exist but it's starting commitment index is not proven proof last commitment index + 1
        prover_da_service
            .send_transaction_with_fee_rate(DaTxRequest::ZKProof(proof3), 1.0)
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let proof_l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(proof_l1_height, None).await?;

        // The proof should be pending
        let proven_height = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?
            .unwrap();

        assert_eq!(proven_height.height, max_l2_blocks_per_commitment * 2);
        assert_eq!(proven_height.commitment_index, 2);

        light_client_prover.start(None, None).await?;

        light_client_prover
            .wait_for_l1_height(proof_l1_height, None)
            .await?;
        let lcp = light_client_prover
            .client
            .http_client()
            .get_light_client_proof_by_l1_height(U64::from(proof_l1_height))
            .await?
            .unwrap();
        assert_eq!(
            lcp.light_client_proof_output.last_l2_height,
            U64::from(proven_height.height)
        );
        assert_eq!(
            lcp.light_client_proof_output
                .last_sequencer_commitment_index,
            U32::from(proven_height.commitment_index)
        );

        // Create second proof
        let current_l1_hash = da.get_block_hash(proof_l1_height).await?;

        // Recreate proof2 with valid L1 hash
        let proof2 = create_serialized_fake_receipt_batch_proof_with_state_roots(
            commitment2_state_root,
            max_l2_blocks_per_commitment * 3,
            None,
            false,
            current_l1_hash.as_raw_hash().to_byte_array(),
            vec![commitment3.clone()],
            vec![commitment3_state_root],
            Some(commitment2.serialize_and_calculate_sha_256()),
        );

        // Now send the second proof. It should be processed and trigger a processing of pending proof3
        prover_da_service
            .send_transaction_with_fee_rate(DaTxRequest::ZKProof(proof2), 1.0)
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let proof_l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(proof_l1_height, None).await?;

        // All proofs should have been processed
        let proven_height = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?
            .unwrap();

        assert_eq!(proven_height.height, max_l2_blocks_per_commitment * 4);
        assert_eq!(proven_height.commitment_index, 4);

        light_client_prover
            .wait_for_l1_height(proof_l1_height, None)
            .await?;
        let lcp = light_client_prover
            .client
            .http_client()
            .get_light_client_proof_by_l1_height(U64::from(proof_l1_height))
            .await?
            .unwrap();
        assert_eq!(
            lcp.light_client_proof_output.last_l2_height,
            U64::from(proven_height.height)
        );
        assert_eq!(
            lcp.light_client_proof_output
                .last_sequencer_commitment_index,
            U32::from(proven_height.commitment_index)
        );

        Ok(())
    }
}

#[tokio::test]
async fn test_out_of_range_proof() -> Result<()> {
    TestCaseRunner::new(OutOfRangeProofTest {
        task_manager: TaskManager::current(),
    })
    .set_citrea_path(get_citrea_path())
    .set_citrea_cli_path(get_citrea_cli_path())
    .run()
    .await
}

struct OverlappingProofRangesTest {
    task_manager: TaskManager,
}

#[async_trait]
impl TestCase for OverlappingProofRangesTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_full_node: true,
            with_sequencer: true,
            with_light_client_prover: true,
            with_citrea_cli: true,
            ..Default::default()
        }
    }

    fn bitcoin_config() -> BitcoinConfig {
        BitcoinConfig {
            extra_args: vec!["-persistmempool=0", "-walletbroadcast=0"],
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(170)
    }

    fn light_client_prover_config() -> LightClientProverConfig {
        LightClientProverConfig {
            initial_da_height: 171,
            ..Default::default()
        }
    }

    async fn cleanup(self) -> Result<()> {
        self.task_manager
            .graceful_shutdown_with_timeout(Duration::from_secs(1));
        Ok(())
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        let task_executor = self.task_manager.executor();

        let da = f.bitcoin_nodes.get_mut(0).unwrap();
        let sequencer = f.sequencer.as_ref().unwrap();
        let light_client_prover = f.light_client_prover.as_mut().unwrap();
        let full_node = f.full_node.as_mut().unwrap();
        let citrea_cli = f.citrea_cli.as_ref().unwrap();

        let sequencer_da_service =
            spawn_bitcoin_da_sequencer_service(&task_executor, &da.config, Self::test_config().dir)
                .await;

        let prover_da_service =
            spawn_bitcoin_da_prover_service(&task_executor, &da.config, Self::test_config().dir)
                .await;

        let finalized_height = da.get_finalized_height(None).await?;

        // Wait for light client prover to create light client proof.
        light_client_prover
            .wait_for_l1_height(finalized_height, None)
            .await
            .unwrap();

        // Expect light client prover to have generated light client proof
        let lcp = light_client_prover
            .client
            .http_client()
            .get_light_client_proof_by_l1_height(U64::from(finalized_height))
            .await?;
        let lcp_output = lcp.unwrap().light_client_proof_output;

        // Stopping lcp so it doesn't sync over the rolled back state
        light_client_prover.wait_until_stopped().await?;

        let genesis_state_root = lcp_output.l2_state_root;

        let max_l2_blocks_per_commitment = sequencer.max_l2_blocks_per_commitment();

        // Generate 3 commitments
        for _ in 0..max_l2_blocks_per_commitment * 3 {
            sequencer.client.send_publish_batch_request().await?;
        }

        da.wait_mempool_len(6, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitments_l1_height = da.get_finalized_height(None).await?;

        full_node
            .wait_for_l1_height(commitments_l1_height, None)
            .await?;

        let range1 = sequencer
            .client
            .http_client()
            .get_l2_block_range(U64::from(1), U64::from(max_l2_blocks_per_commitment))
            .await?;
        let merkle_root1 = calculate_merkle_root(&range1);

        let range2 = sequencer
            .client
            .http_client()
            .get_l2_block_range(
                U64::from(max_l2_blocks_per_commitment + 1),
                U64::from(max_l2_blocks_per_commitment * 2),
            )
            .await?;
        let merkle_root2 = calculate_merkle_root(&range2);

        let range3 = sequencer
            .client
            .http_client()
            .get_l2_block_range(
                U64::from(max_l2_blocks_per_commitment * 2 + 1),
                U64::from(max_l2_blocks_per_commitment * 3),
            )
            .await?;
        let merkle_root3 = calculate_merkle_root(&range3);

        let commitment1 = SequencerCommitment {
            merkle_root: merkle_root1,
            l2_end_block_number: max_l2_blocks_per_commitment,
            index: 1,
        };

        let commitment2 = SequencerCommitment {
            merkle_root: merkle_root2,
            l2_end_block_number: max_l2_blocks_per_commitment * 2,
            index: 2,
        };

        let commitment3 = SequencerCommitment {
            merkle_root: merkle_root3,
            l2_end_block_number: max_l2_blocks_per_commitment * 3,
            index: 3,
        };

        // Rollback Bitcoin to initial height
        let initial_height_hash = da.get_block_hash(f.initial_da_height + 1).await?;
        da.invalidate_block(&initial_height_hash).await?;
        let block_count = da.get_block_count().await?;
        assert_eq!(block_count, f.initial_da_height);
        da.restart(None, None).await?;
        assert_eq!(
            da.get_raw_mempool().await?.len(),
            0,
            "Mempool should be empty"
        );

        // Rollback fullnode to genesis
        full_node.wait_until_stopped().await?;
        citrea_cli
            .run(
                "rollback",
                &[
                    "--node-type",
                    "full-node",
                    "--db-path",
                    full_node.config.rollup.storage.path.to_str().unwrap(),
                    "--l2-target",
                    "0",
                    "--l1-target",
                    &f.initial_da_height.to_string(),
                    "--sequencer-commitment-index",
                    "0",
                ],
            )
            .await?;

        full_node.start(None, None).await?;

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment1.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        // The rolled back full node resyncs L2 from genesis. A commitment found before its
        // L2 blocks stays pending until a later L1 block, so sync them before mining it.
        full_node
            .wait_for_l2_height(commitment1.l2_end_block_number, None)
            .await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitment_l1_height = da.get_finalized_height(None).await?;

        full_node
            .wait_for_l1_height(commitment_l1_height, None)
            .await?;

        let committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();
        assert_eq!(committed_height.height, max_l2_blocks_per_commitment);
        assert_eq!(committed_height.commitment_index, 1);

        let commitment1_state_root = sequencer
            .client
            .http_client()
            .get_l2_block_by_number(U64::from(commitment1.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment2.clone()),
                1.0,
            )
            .await
            .unwrap();

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment3.clone()),
                1.0,
            )
            .await
            .unwrap();

        for _ in 0..max_l2_blocks_per_commitment {
            sequencer.client.send_publish_batch_request().await?;
        }
        da.wait_mempool_len(6, None).await?;

        let range4 = sequencer
            .client
            .http_client()
            .get_l2_block_range(
                U64::from(max_l2_blocks_per_commitment * 3 + 1),
                U64::from(max_l2_blocks_per_commitment * 4),
            )
            .await?;
        let merkle_root4 = calculate_merkle_root(&range4);

        let commitment4 = SequencerCommitment {
            merkle_root: merkle_root4,
            l2_end_block_number: max_l2_blocks_per_commitment * 4,
            index: 4,
        };

        full_node
            .wait_for_l2_height(commitment4.l2_end_block_number, None)
            .await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitments_l1_height = da.get_finalized_height(None).await?;
        full_node
            .wait_for_l1_height(commitments_l1_height, None)
            .await?;

        let committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();
        assert_eq!(committed_height.height, max_l2_blocks_per_commitment * 4);
        assert_eq!(committed_height.commitment_index, 4);

        let commitment2_state_root = sequencer
            .client
            .http_client()
            .get_l2_block_by_number(U64::from(commitment2.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;
        let commitment3_state_root = sequencer
            .client
            .http_client()
            .get_l2_block_by_number(U64::from(commitment3.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;
        let commitment4_state_root = sequencer
            .client
            .http_client()
            .get_l2_block_by_number(U64::from(commitment4.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;

        // Rollback Bitcoin to initial height and clear transactions
        let initial_height_hash = da.get_block_hash(f.initial_da_height + 1).await?;
        da.invalidate_block(&initial_height_hash).await?;
        let block_count = da.get_block_count().await?;
        assert_eq!(block_count, f.initial_da_height);

        // Restart Bitcoin node and clear mempool
        da.restart(None, None).await?;
        assert_eq!(
            da.get_raw_mempool().await?.len(),
            0,
            "Mempool should be empty"
        );

        // Rollback fullnode to genesis
        full_node.wait_until_stopped().await?;
        citrea_cli
            .run(
                "rollback",
                &[
                    "--node-type",
                    "full-node",
                    "--db-path",
                    full_node.config.rollup.storage.path.to_str().unwrap(),
                    "--l2-target",
                    "0",
                    "--l1-target",
                    &f.initial_da_height.to_string(),
                    "--sequencer-commitment-index",
                    "0",
                ],
            )
            .await?;

        full_node.start(None, None).await?;

        // Send all 4 commitments in order
        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment1.clone()),
                1.0,
            )
            .await
            .unwrap();

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment2.clone()),
                1.0,
            )
            .await
            .unwrap();

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment3.clone()),
                1.0,
            )
            .await
            .unwrap();

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment4.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(8, None).await?;
        full_node
            .wait_for_l2_height(commitment4.l2_end_block_number, None)
            .await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitments_l1_height = da.get_finalized_height(None).await?;
        full_node
            .wait_for_l1_height(commitments_l1_height, None)
            .await?;

        // Check that all commitments were processed
        let committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();
        assert_eq!(committed_height.height, max_l2_blocks_per_commitment * 4);
        assert_eq!(committed_height.commitment_index, 4);

        // Create proof_a over commitments [1,2,3]
        let current_l1_hash = da.get_block_hash(commitments_l1_height).await?;

        let proof_a = create_serialized_fake_receipt_batch_proof_with_state_roots(
            genesis_state_root,
            max_l2_blocks_per_commitment * 3,
            None,
            false,
            current_l1_hash.as_raw_hash().to_byte_array(),
            vec![
                commitment1.clone(),
                commitment2.clone(),
                commitment3.clone(),
            ],
            vec![
                commitment1_state_root,
                commitment2_state_root,
                commitment3_state_root,
            ],
            None,
        );

        // Send proof_a over commitments [1,2,3]
        prover_da_service
            .send_transaction_with_fee_rate(DaTxRequest::ZKProof(proof_a.clone()), 1.0)
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let proof_a_l1_height = da.get_finalized_height(None).await?;
        full_node
            .wait_for_l1_height(proof_a_l1_height, None)
            .await?;

        let proof_output_a = wait_for_zkproofs(full_node, proof_a_l1_height, None, 1)
            .await
            .unwrap()[0]
            .clone()
            .proof_output;
        assert_eq!(
            proof_output_a
                .sequencer_commitment_index_range
                .0
                .to::<u32>(),
            1
        );
        assert_eq!(
            proof_output_a
                .sequencer_commitment_index_range
                .1
                .to::<u32>(),
            3
        );

        // Assert that proof was processed
        let proven_height_a = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?
            .unwrap();
        assert_eq!(proven_height_a.height, max_l2_blocks_per_commitment * 3);
        assert_eq!(proven_height_a.commitment_index, 3);

        light_client_prover.start(None, None).await?;

        light_client_prover
            .wait_for_l1_height(proof_a_l1_height, None)
            .await?;
        let lcp = light_client_prover
            .client
            .http_client()
            .get_light_client_proof_by_l1_height(U64::from(proof_a_l1_height))
            .await?
            .unwrap();
        assert_eq!(
            lcp.light_client_proof_output.last_l2_height,
            U64::from(proven_height_a.height)
        );
        assert_eq!(
            lcp.light_client_proof_output
                .last_sequencer_commitment_index,
            U32::from(proven_height_a.commitment_index)
        );

        // Create proof_b with overlapping range of [2,3,4] using current L1 hash
        let current_l1_hash = da.get_block_hash(proof_a_l1_height).await?;

        let proof_b = create_serialized_fake_receipt_batch_proof_with_state_roots(
            commitment1_state_root,
            max_l2_blocks_per_commitment * 4,
            None,
            false,
            current_l1_hash.as_raw_hash().to_byte_array(),
            vec![
                commitment2.clone(),
                commitment3.clone(),
                commitment4.clone(),
            ],
            vec![
                commitment2_state_root,
                commitment3_state_root,
                commitment4_state_root,
            ],
            Some(commitment1.serialize_and_calculate_sha_256()),
        );

        // Send proof_b with overlapping range of [2,3,4]
        prover_da_service
            .send_transaction_with_fee_rate(DaTxRequest::ZKProof(proof_b.clone()), 1.0)
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let proof_b_l1_height = da.get_finalized_height(None).await?;
        full_node
            .wait_for_l1_height(proof_b_l1_height, None)
            .await?;

        let proof_output_b = wait_for_zkproofs(full_node, proof_b_l1_height, None, 1)
            .await
            .unwrap()[0]
            .clone()
            .proof_output;
        assert_eq!(
            proof_output_b
                .sequencer_commitment_index_range
                .0
                .to::<u32>(),
            2
        );
        assert_eq!(
            proof_output_b
                .sequencer_commitment_index_range
                .1
                .to::<u32>(),
            4
        );

        // Verify second proof was processed and proven height is now at index 4
        let proven_height_b = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?
            .unwrap();
        assert_eq!(proven_height_b.height, max_l2_blocks_per_commitment * 4);
        assert_eq!(proven_height_b.commitment_index, 4);

        light_client_prover
            .wait_for_l1_height(proof_b_l1_height, None)
            .await?;
        let lcp = light_client_prover
            .client
            .http_client()
            .get_light_client_proof_by_l1_height(U64::from(proof_b_l1_height))
            .await?
            .unwrap();
        assert_eq!(
            lcp.light_client_proof_output.last_l2_height,
            U64::from(proven_height_b.height)
        );
        assert_eq!(
            lcp.light_client_proof_output
                .last_sequencer_commitment_index,
            U32::from(proven_height_b.commitment_index)
        );

        Ok(())
    }
}

#[tokio::test]
async fn test_overlapping_proof_ranges() -> Result<()> {
    TestCaseRunner::new(OverlappingProofRangesTest {
        task_manager: TaskManager::current(),
    })
    .set_citrea_path(get_citrea_path())
    .set_citrea_cli_path(get_citrea_cli_path())
    .run()
    .await
}

struct UnsyncedCommitmentL2RangeTest {
    task_manager: TaskManager,
}

#[async_trait]
impl TestCase for UnsyncedCommitmentL2RangeTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_full_node: true,
            with_sequencer: true,
            with_batch_prover: true,
            with_light_client_prover: true,
            ..Default::default()
        }
    }

    fn sequencer_config() -> SequencerConfig {
        SequencerConfig {
            max_l2_blocks_per_commitment: 10_000,
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(195)
    }

    fn light_client_prover_config() -> LightClientProverConfig {
        LightClientProverConfig {
            initial_da_height: 171,
            ..Default::default()
        }
    }

    async fn cleanup(self) -> Result<()> {
        self.task_manager
            .graceful_shutdown_with_timeout(Duration::from_secs(1));
        Ok(())
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        /*
        Sequencer max l2 blocks is 10000 so it does not publish commitments
        Sequencer publish 1-10
        Full node sync 1-10
        Stop full node
        Sequencer publish 11-30
        Create commitments 1-3
        Prover create proof over range [1]
        Prover create proof over range [2]
        Prover create proof over range [3]
        Get all proofs from prover
        Stop prover
        Stop sequencer (so full node can't sync)
        Start full node
        Full node will get all the commitments and proofs
        Assert only the first proof is valid
        Assert the committed and proven heights
        Start Sequencer
        Sync full node
        Assert the committed and proven heights
        They should be the latest ones

         */
        let task_executor = self.task_manager.executor();

        let da = f.bitcoin_nodes.get_mut(0).unwrap();
        let sequencer = f.sequencer.as_mut().unwrap();
        let batch_prover = f.batch_prover.as_mut().unwrap();
        let full_node = f.full_node.as_mut().unwrap();
        let light_client_prover = f.light_client_prover.as_mut().unwrap();

        let sequencer_da_service =
            spawn_bitcoin_da_sequencer_service(&task_executor, &da.config, Self::test_config().dir)
                .await;

        let sequencer_client = sequencer.client.clone();

        for _ in 1..=10 {
            sequencer_client.send_publish_batch_request().await?;
        }
        sequencer_client.wait_for_l2_block(10, None).await?;

        full_node.wait_for_l2_height(10, None).await?;
        full_node.wait_until_stopped().await?;

        for _ in 11..=30 {
            sequencer_client.send_publish_batch_request().await?;
        }

        sequencer_client.wait_for_l2_block(30, None).await?;

        let l2_range_blocks = sequencer_client
            .http_client()
            .get_l2_block_range(U64::from(1), U64::from(10))
            .await?;

        let merkle_root_1 = calculate_merkle_root(&l2_range_blocks);

        let l2_range_blocks = sequencer_client
            .http_client()
            .get_l2_block_range(U64::from(11), U64::from(20))
            .await?;

        let merkle_root_2 = calculate_merkle_root(&l2_range_blocks);

        let l2_range_blocks = sequencer_client
            .http_client()
            .get_l2_block_range(U64::from(21), U64::from(30))
            .await?;

        let merkle_root_3 = calculate_merkle_root(&l2_range_blocks);

        let commitment_1 = SequencerCommitment {
            merkle_root: merkle_root_1,
            l2_end_block_number: 10,
            index: 1,
        };
        let commitment_2 = SequencerCommitment {
            merkle_root: merkle_root_2,
            l2_end_block_number: 20,
            index: 2,
        };
        let commitment_3 = SequencerCommitment {
            merkle_root: merkle_root_3,
            l2_end_block_number: 30,
            index: 3,
        };

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment_1.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitments_1_l1_height = da.get_finalized_height(None).await?;

        batch_prover
            .wait_for_l1_height(commitments_1_l1_height, None)
            .await?;

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let proof_1_l1_height = da.get_finalized_height(None).await?;

        // Wait for proving job to start
        let job_ids = wait_for_prover_job_count(batch_prover, 1, None)
            .await
            .unwrap();
        assert_eq!(job_ids.len(), 1);
        let job_id = job_ids[0];

        // Wait for proving job to finish
        let response = wait_for_prover_job(batch_prover, job_id, None)
            .await
            .unwrap();

        assert_eq!(
            response
                .proof
                .clone()
                .unwrap()
                .proof_output
                .sequencer_commitment_index_range,
            (U32::from(1), U32::from(1))
        );
        // Extract proof_a over range [1]
        let _proof_a = response.proof.unwrap().proof;

        /*------- */

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment_2.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitments_2_l1_height = da.get_finalized_height(None).await?;

        batch_prover
            .wait_for_l1_height(commitments_2_l1_height, None)
            .await?;

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let proof_2_l1_height = da.get_finalized_height(None).await?;

        let job_ids = wait_for_prover_job_count(batch_prover, 1, None)
            .await
            .unwrap();
        assert_eq!(job_ids.len(), 1);
        let job_id = job_ids[0];

        // Wait for proving job to finish
        let response = wait_for_prover_job(batch_prover, job_id, None)
            .await
            .unwrap();

        assert_eq!(
            response
                .proof
                .clone()
                .unwrap()
                .proof_output
                .sequencer_commitment_index_range,
            (U32::from(2), U32::from(2))
        );
        // Extract proof_b over range [2]
        let _proof_b = response.proof.unwrap().proof;

        /*------- */

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment_3.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let commitments_3_l1_height = da.get_finalized_height(None).await?;

        batch_prover
            .wait_for_l1_height(commitments_3_l1_height, None)
            .await?;

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let proof_3_l1_height = da.get_finalized_height(None).await?;

        let job_ids = wait_for_prover_job_count(batch_prover, 1, None)
            .await
            .unwrap();
        assert_eq!(job_ids.len(), 1);
        let job_id = job_ids[0];

        // Wait for proving job to finish
        let response = wait_for_prover_job(batch_prover, job_id, None)
            .await
            .unwrap();
        assert_eq!(
            response
                .proof
                .clone()
                .unwrap()
                .proof_output
                .sequencer_commitment_index_range,
            (U32::from(3), U32::from(3))
        );
        // Extract proof_c over range [3]
        let _proof_c = response.proof.unwrap().proof;

        // We are done with batch prover
        batch_prover.wait_until_stopped().await?;

        // Stop sequencer for now
        sequencer.wait_until_stopped().await?;

        let finalized_height = da.get_finalized_height(None).await?;

        // Start full node
        full_node.start(None, None).await?;

        full_node.wait_for_l1_height(finalized_height, None).await?;

        // Check that the first commitment was processed
        let committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();
        assert_eq!(committed_height.height, commitment_1.l2_end_block_number);
        assert_eq!(committed_height.commitment_index, 1);

        // Check that the first proof was processed
        let proof_output_1 = wait_for_zkproofs(full_node, proof_1_l1_height, None, 1)
            .await
            .unwrap()[0]
            .clone()
            .proof_output;
        assert_eq!(
            proof_output_1
                .sequencer_commitment_index_range
                .0
                .to::<u32>(),
            1
        );
        assert_eq!(
            proof_output_1
                .sequencer_commitment_index_range
                .1
                .to::<u32>(),
            1
        );
        // Check the proven height and index
        let proven_height = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?
            .unwrap();
        assert_eq!(proven_height.height, commitment_1.l2_end_block_number);
        assert_eq!(proven_height.commitment_index, 1);

        // Start the sequencer so the full node can sync
        sequencer.start(None, None).await?;

        full_node
            .wait_for_l2_height(commitment_3.l2_end_block_number, None)
            .await?;

        // Process one l1 block to trigger pending commitment and pending proof processing
        da.generate(1).await?;
        let finalized_height = da.get_finalized_height(None).await?;

        full_node.wait_for_l1_height(finalized_height, None).await?;

        // The proofs should have been processed now
        let proof_output_2 = wait_for_zkproofs(full_node, proof_2_l1_height, None, 1)
            .await
            .unwrap();

        assert!(proof_output_2.len() == 1);

        assert_eq!(
            proof_output_2[0]
                .clone()
                .proof_output
                .sequencer_commitment_index_range,
            (U32::from(2), U32::from(2))
        );

        // The proofs should have been processed now
        let proof_output_3 = wait_for_zkproofs(full_node, proof_3_l1_height, None, 1)
            .await
            .unwrap();

        assert!(proof_output_3.len() == 1);

        assert_eq!(
            proof_output_3[0]
                .clone()
                .proof_output
                .sequencer_commitment_index_range,
            (U32::from(3), U32::from(3))
        );

        let committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();
        // Assert that the last committed height is now at the last commitment
        assert_eq!(committed_height.height, commitment_3.l2_end_block_number);

        // Assert that the last proven height is now at the last commitment
        let proven_height = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?
            .unwrap();
        assert_eq!(proven_height.height, commitment_3.l2_end_block_number);
        assert_eq!(proven_height.commitment_index, 3);

        light_client_prover
            .wait_for_l1_height(finalized_height, None)
            .await?;
        let lcp = light_client_prover
            .client
            .http_client()
            .get_light_client_proof_by_l1_height(U64::from(finalized_height))
            .await?
            .unwrap();
        assert_eq!(
            lcp.light_client_proof_output.last_l2_height,
            U64::from(committed_height.height)
        );
        assert_eq!(
            lcp.light_client_proof_output
                .last_sequencer_commitment_index,
            U32::from(committed_height.commitment_index)
        );
        assert_eq!(
            lcp.light_client_proof_output.last_l2_height,
            U64::from(proven_height.height)
        );
        assert_eq!(
            lcp.light_client_proof_output
                .last_sequencer_commitment_index,
            U32::from(proven_height.commitment_index)
        );

        Ok(())
    }
}

#[tokio::test]
async fn test_unsynced_commitment_l2_range_test() -> Result<()> {
    TestCaseRunner::new(UnsyncedCommitmentL2RangeTest {
        task_manager: TaskManager::current(),
    })
    .set_citrea_path(get_citrea_path())
    .set_citrea_cli_path(get_citrea_cli_path())
    .run()
    .await
}

struct FullNodeLcpChunkProofTest {
    task_manager: TaskManager,
}

#[async_trait]
impl TestCase for FullNodeLcpChunkProofTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_full_node: true,
            with_sequencer: true,
            with_light_client_prover: true,
            with_batch_prover: true,
            ..Default::default()
        }
    }

    fn bitcoin_config() -> BitcoinConfig {
        BitcoinConfig {
            extra_args: vec![
                "-persistmempool=0",
                "-walletbroadcast=0",
                "-fallbackfee=0.00001",
            ],
            ..Default::default()
        }
    }

    fn batch_prover_config() -> BatchProverConfig {
        BatchProverConfig {
            // prevent proving
            proof_sampling_number: 999_999_999_999,
            ..Default::default()
        }
    }

    fn sequencer_config() -> SequencerConfig {
        SequencerConfig {
            max_l2_blocks_per_commitment: 10,
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(204)
    }

    fn light_client_prover_config() -> LightClientProverConfig {
        LightClientProverConfig {
            initial_da_height: 171,
            ..Default::default()
        }
    }

    async fn cleanup(self) -> Result<()> {
        self.task_manager
            .graceful_shutdown_with_timeout(Duration::from_secs(1));
        Ok(())
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        /*
        Sequencer max l2 blocks is 10000 so it does not publish commitments
        Sequencer publish 1-40
        Full node sync 1-40
        Stop full node
        Sequencer publish 1-10, 11-20, 21-30, 31-40
        Create commitments 1..4
        create fake proof over range [1,2] with 2 chunks
        send to da
        mine them in correct order chunk1 - chunk2 - aggregate
        see the same results in lcp and full node
        create fake proof over range [3,4] with 2 chunks
        send to da
        mine them with wrong order chunk1 - aggregate - chunk2
        see that both full node and lcp did not process that proof
        create fake proof over range [3,4] with 2 chunks
        mine chunk 1 to block n
        mine chunk 2 to block n+1
        mine aggregate to block n+2
        see that both full node and lcp processes the proof
        create fake proof over range [5,6] with 2 chunks
        mine chunk 1 to block m
        mine aggregate to block m+1
        mine chunk 2 to block m+2
        see that because the order is wrong the proof is not processed for both lcp and full node
         */
        let task_executor = self.task_manager.executor();

        let da = f.bitcoin_nodes.get_mut(0).unwrap();
        let sequencer = f.sequencer.as_mut().unwrap();
        let _batch_prover = f.batch_prover.as_mut().unwrap();
        let full_node = f.full_node.as_mut().unwrap();
        let light_client_prover = f.light_client_prover.as_mut().unwrap();

        let batch_prover_da_service =
            spawn_bitcoin_da_prover_service(&task_executor, &da.config, Self::test_config().dir)
                .await;

        da.generate(DEFAULT_FINALITY_DEPTH).await?;

        let genesis_state_root = full_node
            .client
            .http_client()
            .get_l2_genesis_state_root()
            .await?
            .unwrap()
            .0
            .try_into()
            .unwrap();

        let sequencer_client = sequencer.client.clone();

        for _ in 1..=60 {
            sequencer_client.send_publish_batch_request().await?;
        }
        sequencer_client.wait_for_l2_block(60, None).await?;
        full_node.wait_for_l2_height(60, None).await?;

        // Wait for 6 sequencer commitments
        da.wait_mempool_len(12, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let finalized_height = da.get_finalized_height(None).await?;

        // Wait for full node to process sequencer commitments
        full_node.wait_for_l1_height(finalized_height, None).await?;

        let commitment_1 = full_node
            .client
            .http_client()
            .get_sequencer_commitment_by_index(U32::from(1))
            .await?
            .map(|c| SequencerCommitment {
                merkle_root: c.merkle_root,
                l2_end_block_number: c.l2_end_block_number.to::<u64>(),
                index: c.index.to::<u32>(),
            })
            .unwrap();
        let commitment_1_state_root = sequencer_client
            .http_client()
            .get_l2_block_by_number(U64::from(commitment_1.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;
        let commitment_2 = full_node
            .client
            .http_client()
            .get_sequencer_commitment_by_index(U32::from(2))
            .await?
            .map(|c| SequencerCommitment {
                merkle_root: c.merkle_root,
                l2_end_block_number: c.l2_end_block_number.to::<u64>(),
                index: c.index.to::<u32>(),
            })
            .unwrap();
        let commitment_2_state_root = sequencer_client
            .http_client()
            .get_l2_block_by_number(U64::from(commitment_2.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;
        let commitment_3 = full_node
            .client
            .http_client()
            .get_sequencer_commitment_by_index(U32::from(3))
            .await?
            .map(|c| SequencerCommitment {
                merkle_root: c.merkle_root,
                l2_end_block_number: c.l2_end_block_number.to::<u64>(),
                index: c.index.to::<u32>(),
            })
            .unwrap();
        let commitment_3_state_root = sequencer_client
            .http_client()
            .get_l2_block_by_number(U64::from(commitment_3.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;
        let commitment_4 = full_node
            .client
            .http_client()
            .get_sequencer_commitment_by_index(U32::from(4))
            .await?
            .map(|c| SequencerCommitment {
                merkle_root: c.merkle_root,
                l2_end_block_number: c.l2_end_block_number.to::<u64>(),
                index: c.index.to::<u32>(),
            })
            .unwrap();
        let commitment_4_state_root = sequencer_client
            .http_client()
            .get_l2_block_by_number(U64::from(commitment_4.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;
        let commitment_5 = full_node
            .client
            .http_client()
            .get_sequencer_commitment_by_index(U32::from(5))
            .await?
            .map(|c| SequencerCommitment {
                merkle_root: c.merkle_root,
                l2_end_block_number: c.l2_end_block_number.to::<u64>(),
                index: c.index.to::<u32>(),
            })
            .unwrap();
        let commitment_5_state_root = sequencer_client
            .http_client()
            .get_l2_block_by_number(U64::from(commitment_5.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;
        let commitment_6 = full_node
            .client
            .http_client()
            .get_sequencer_commitment_by_index(U32::from(6))
            .await?
            .map(|c| SequencerCommitment {
                merkle_root: c.merkle_root,
                l2_end_block_number: c.l2_end_block_number.to::<u64>(),
                index: c.index.to::<u32>(),
            })
            .unwrap();
        let commitment_6_state_root = sequencer_client
            .http_client()
            .get_l2_block_by_number(U64::from(commitment_6.l2_end_block_number))
            .await?
            .unwrap()
            .header
            .state_root;

        let state_diff_60kb = create_random_state_diff(60);

        let l1_hash = da.get_block_hash(finalized_height).await?;

        // Create a 60kb (compressed size) batch proof (not 1mb because if testing feature is enabled max body size is 39700), this batch proof will consist of 2 chunks and 1 aggregate transactions because 60kb/40kb = 2 chunks
        let verifiable_60kb_batch_proof =
            create_serialized_fake_receipt_batch_proof_with_state_roots(
                genesis_state_root,
                20,
                Some(state_diff_60kb.clone()),
                false,
                l1_hash.as_raw_hash().to_byte_array(),
                vec![commitment_1.clone(), commitment_2.clone()],
                vec![commitment_1_state_root, commitment_2_state_root],
                None,
            );

        let _ = batch_prover_da_service
            .test_send_separate_chunk_transaction_with_fee_rate(
                DaTxRequest::ZKProof(verifiable_60kb_batch_proof),
                1.0,
            )
            .await
            .unwrap();

        // In total 2 chunks 1 aggregate with all of them having reveal and commit txs we should have 6 txs in mempool
        da.wait_mempool_len(6, Some(TEN_MINS)).await?;

        let txs = da.get_raw_mempool().await?;
        assert_eq!(txs.len(), 6);

        let mut reveals = vec![Txid::all_zeros(), Txid::all_zeros(), Txid::all_zeros()];

        let mut commits = Vec::with_capacity(3);

        for txid in txs {
            let tx = da
                .get_transaction(&txid, None)
                .await?
                .transaction()
                .unwrap();

            let parsed = parse_relevant_transaction(&tx);
            match parsed {
                Ok(ParsedTransaction::Aggregate(_)) => {
                    // Make sure the aggregate tx is the last one
                    reveals[2] = txid;
                }
                Ok(ParsedTransaction::Chunk(_)) => {
                    if reveals[0] == Txid::all_zeros() {
                        reveals[0] = txid;
                    } else if reveals[1] == Txid::all_zeros() {
                        reveals[1] = txid;
                    }
                }
                Err(_) => commits.push(txid),
                _ => {}
            }
        }

        // Make sure commits are before reveals
        commits.extend(reveals);
        let tx_ids_in_order = commits.clone();

        let addr = da
            .get_new_address(None, None)
            .await?
            .assume_checked()
            .to_string();
        da.generate_block(
            addr,
            tx_ids_in_order.iter().map(|tx| tx.to_string()).collect(),
        )
        .await?;

        da.generate(DEFAULT_FINALITY_DEPTH - 1).await?;
        let finalized_height = da.get_finalized_height(None).await?;

        // Wait for full node to process proofs
        full_node.wait_for_l1_height(finalized_height, None).await?;
        // Wait for lcp to process proofs
        light_client_prover
            .wait_for_l1_height(finalized_height, None)
            .await?;

        // Check that the proof was processed
        let last_proven_l2_height = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?
            .unwrap();
        assert_eq!(last_proven_l2_height.height, 20);
        assert_eq!(last_proven_l2_height.commitment_index, 2);

        // Expect the same results in lcp
        let lcp = light_client_prover
            .client
            .http_client()
            .get_light_client_proof_by_l1_height(U64::from(finalized_height))
            .await?;
        let lcp_output = lcp.unwrap().light_client_proof_output;
        assert_eq!(
            lcp_output.last_l2_height,
            U64::from(last_proven_l2_height.height)
        );
        assert_eq!(
            lcp_output.last_sequencer_commitment_index,
            U32::from(last_proven_l2_height.commitment_index)
        );

        let last_state_root = lcp_output.l2_state_root;

        let l1_hash = da.get_block_hash(finalized_height).await?;

        // Create a 60kb (compressed size) batch proof this batch proof will consist of 2 chunks and 1 aggregate transactions because 60kb/40kb = 2 chunks
        let verifiable_60kb_batch_proof =
            create_serialized_fake_receipt_batch_proof_with_state_roots(
                last_state_root,
                40,
                Some(state_diff_60kb.clone()),
                false,
                l1_hash.as_raw_hash().to_byte_array(),
                vec![commitment_3.clone(), commitment_4.clone()],
                vec![commitment_3_state_root, commitment_4_state_root],
                Some(commitment_2.serialize_and_calculate_sha_256()),
            );

        let _ = batch_prover_da_service
            .test_send_separate_chunk_transaction_with_fee_rate(
                DaTxRequest::ZKProof(verifiable_60kb_batch_proof),
                1.0,
            )
            .await
            .unwrap();

        // In total 2 chunks 1 aggregate with all of them having reveal and commit txs we should have 6 txs in mempool
        da.wait_mempool_len(6, Some(TEN_MINS)).await?;

        let txs = da.get_raw_mempool().await?;
        assert_eq!(txs.len(), 6);

        let mut reveals = vec![Txid::all_zeros(), Txid::all_zeros(), Txid::all_zeros()];

        let mut commits = Vec::with_capacity(3);

        for txid in txs {
            let tx = da
                .get_transaction(&txid, None)
                .await?
                .transaction()
                .unwrap();

            let parsed = parse_relevant_transaction(&tx);
            match parsed {
                Ok(ParsedTransaction::Aggregate(_)) => {
                    // Make sure the aggregate tx is the last one
                    reveals[1] = txid;
                }
                Ok(ParsedTransaction::Chunk(_)) => {
                    if reveals[0] == Txid::all_zeros() {
                        reveals[0] = txid;
                        // Put one reveal in wrong order (after aggregate)
                    } else if reveals[2] == Txid::all_zeros() {
                        reveals[2] = txid;
                    }
                }
                Err(_) => commits.push(txid),
                _ => {}
            }
        }

        // Make sure commits are before reveals
        commits.extend(reveals);
        let tx_ids_in_wrong_order = commits.clone();

        let addr = da
            .get_new_address(None, None)
            .await?
            .assume_checked()
            .to_string();
        da.generate_block(
            addr.clone(),
            tx_ids_in_wrong_order
                .iter()
                .map(|tx| tx.to_string())
                .collect(),
        )
        .await?;

        da.generate(DEFAULT_FINALITY_DEPTH).await?;

        let finalized_height = da.get_finalized_height(None).await?;

        // Wait for full node to process proofs
        full_node.wait_for_l1_height(finalized_height, None).await?;

        // Wait for lcp to process proofs
        light_client_prover
            .wait_for_l1_height(finalized_height, None)
            .await?;

        // Check that the proof was not processed and the last proven height is still the same
        let last_proven_l2_height = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?
            .unwrap();
        assert_eq!(last_proven_l2_height.height, 20);
        assert_eq!(last_proven_l2_height.commitment_index, 2);

        // Expect the same results in lcp
        let lcp = light_client_prover
            .client
            .http_client()
            .get_light_client_proof_by_l1_height(U64::from(finalized_height))
            .await?;
        let lcp_output = lcp.unwrap().light_client_proof_output;
        assert_eq!(
            lcp_output.last_l2_height,
            U64::from(last_proven_l2_height.height)
        );
        assert_eq!(
            lcp_output.last_sequencer_commitment_index,
            U32::from(last_proven_l2_height.commitment_index)
        );

        let block_20_sr = sequencer_client
            .http_client()
            .get_l2_block_by_number(U64::from(20u64))
            .await?
            .unwrap()
            .header
            .state_root;

        // Test chunks are in previous l1 blocks of the aggregate and the proof is still valid because aggregate is the last one
        let l1_hash = da.get_block_hash(finalized_height).await?;

        // Create a 60kb (compressed size) batch proof this batch proof will consist of 2 chunks and 1 aggregate transactions because 60kb/40kb = 2 chunks
        let verifiable_60kb_batch_proof =
            create_serialized_fake_receipt_batch_proof_with_state_roots(
                block_20_sr,
                40,
                Some(state_diff_60kb.clone()),
                false,
                l1_hash.as_raw_hash().to_byte_array(),
                vec![commitment_3.clone(), commitment_4.clone()],
                vec![commitment_3_state_root, commitment_4_state_root],
                Some(commitment_2.serialize_and_calculate_sha_256()),
            );

        let _ = batch_prover_da_service
            .test_send_separate_chunk_transaction_with_fee_rate(
                DaTxRequest::ZKProof(verifiable_60kb_batch_proof),
                1.0,
            )
            .await
            .unwrap();

        // In total 2 chunks 1 aggregate with all of them having reveal and commit txs we should have 6 txs in mempool
        da.wait_mempool_len(6, Some(TEN_MINS)).await?;

        let txs = da.get_raw_mempool().await?;
        assert_eq!(txs.len(), 6);

        let mut reveals = [Txid::all_zeros(), Txid::all_zeros(), Txid::all_zeros()];

        let mut commits = Vec::with_capacity(3);

        for txid in txs {
            let tx = da
                .get_transaction(&txid, None)
                .await?
                .transaction()
                .unwrap();

            let parsed = parse_relevant_transaction(&tx);
            match parsed {
                Ok(ParsedTransaction::Aggregate(_)) => {
                    // Make sure the aggregate tx is the last one
                    reveals[2] = txid;
                }
                Ok(ParsedTransaction::Chunk(_)) => {
                    // all chunks come before the aggregate
                    if reveals[0] == Txid::all_zeros() {
                        reveals[0] = txid;
                    } else if reveals[1] == Txid::all_zeros() {
                        reveals[1] = txid;
                    }
                }
                Err(_) => commits.push(txid),
                _ => {}
            }
        }

        commits.push(reveals[0]);
        let commits_and_first_chunk = commits.clone();

        // First chunk in block n
        da.generate_block(
            addr.clone(),
            commits_and_first_chunk
                .iter()
                .map(|tx| tx.to_string())
                .collect(),
        )
        .await?;

        // Second chunk in block n+1
        da.generate_block(addr.clone(), vec![reveals[1].to_string()])
            .await?;

        // Aggregate in block n+2
        da.generate_block(addr.clone(), vec![reveals[2].to_string()])
            .await?;

        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let finalized_height = da.get_finalized_height(None).await?;
        // Wait for full node to process proofs
        full_node.wait_for_l1_height(finalized_height, None).await?;
        // Wait for lcp to process proofs
        light_client_prover
            .wait_for_l1_height(finalized_height, None)
            .await?;
        // Check that the proof was processed
        let last_proven_l2_height = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?
            .unwrap();
        assert_eq!(last_proven_l2_height.height, 40);
        assert_eq!(last_proven_l2_height.commitment_index, 4);
        // Expect the same results in lcp
        let lcp = light_client_prover
            .client
            .http_client()
            .get_light_client_proof_by_l1_height(U64::from(finalized_height))
            .await?;
        let lcp_output = lcp.unwrap().light_client_proof_output;
        assert_eq!(
            lcp_output.last_l2_height,
            U64::from(last_proven_l2_height.height)
        );
        assert_eq!(
            lcp_output.last_sequencer_commitment_index,
            U32::from(last_proven_l2_height.commitment_index)
        );

        //////

        let last_state_root = lcp_output.l2_state_root;

        // Test chunk1 in previous l1 blocks and chunk2 comes after aggregate should fail because aggregate is not the last one
        let l1_hash = da.get_block_hash(finalized_height).await?;

        // Create a 60kb (compressed size) batch proof this batch proof will consist of 2 chunks and 1 aggregate transactions because 60kb/40kb = 2 chunks
        let verifiable_60kb_batch_proof =
            create_serialized_fake_receipt_batch_proof_with_state_roots(
                last_state_root,
                60,
                Some(state_diff_60kb.clone()),
                false,
                l1_hash.as_raw_hash().to_byte_array(),
                vec![commitment_5.clone(), commitment_6.clone()],
                vec![commitment_5_state_root, commitment_6_state_root],
                Some(commitment_4.serialize_and_calculate_sha_256()),
            );

        let _ = batch_prover_da_service
            .test_send_separate_chunk_transaction_with_fee_rate(
                DaTxRequest::ZKProof(verifiable_60kb_batch_proof),
                1.0,
            )
            .await
            .unwrap();

        // In total 2 chunks 1 aggregate with all of them having reveal and commit txs we should have 6 txs in mempool
        da.wait_mempool_len(6, Some(TEN_MINS)).await?;

        let txs = da.get_raw_mempool().await?;
        assert_eq!(txs.len(), 6);

        let mut reveals = [Txid::all_zeros(), Txid::all_zeros(), Txid::all_zeros()];

        let mut commits = Vec::with_capacity(3);

        for txid in txs {
            let tx = da
                .get_transaction(&txid, None)
                .await?
                .transaction()
                .unwrap();

            let parsed = parse_relevant_transaction(&tx);
            match parsed {
                Ok(ParsedTransaction::Aggregate(_)) => {
                    // Make sure the aggregate tx is in the middle
                    reveals[1] = txid;
                }
                Ok(ParsedTransaction::Chunk(_)) => {
                    // all chunks come before the aggregate
                    if reveals[0] == Txid::all_zeros() {
                        reveals[0] = txid;
                    } else if reveals[2] == Txid::all_zeros() {
                        reveals[2] = txid;
                    }
                }
                Err(_) => commits.push(txid),
                _ => {}
            }
        }

        commits.push(reveals[0]);
        let commits_and_first_chunk = commits.clone();

        // First chunk in block n
        da.generate_block(
            addr.clone(),
            commits_and_first_chunk
                .iter()
                .map(|tx| tx.to_string())
                .collect(),
        )
        .await?;

        // Secondly aggregate in block n+1
        da.generate_block(addr.clone(), vec![reveals[1].to_string()])
            .await?;

        // Finally last chunk in block n+2
        da.generate_block(addr.clone(), vec![reveals[2].to_string()])
            .await?;

        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let finalized_height = da.get_finalized_height(None).await?;
        // Wait for full node to process proofs
        full_node.wait_for_l1_height(finalized_height, None).await?;
        // Wait for lcp to process proofs
        light_client_prover
            .wait_for_l1_height(finalized_height, None)
            .await?;
        // Check that the proof was not processed and state root etc is still the same
        let last_proven_l2_height = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?
            .unwrap();
        assert_eq!(last_proven_l2_height.height, 40);
        assert_eq!(last_proven_l2_height.commitment_index, 4);
        // Expect the same results in lcp
        let lcp = light_client_prover
            .client
            .http_client()
            .get_light_client_proof_by_l1_height(U64::from(finalized_height))
            .await?;
        let lcp_output = lcp.unwrap().light_client_proof_output;
        assert_eq!(
            lcp_output.last_l2_height,
            U64::from(last_proven_l2_height.height)
        );
        assert_eq!(
            lcp_output.last_sequencer_commitment_index,
            U32::from(last_proven_l2_height.commitment_index)
        );

        Ok(())
    }
}
#[tokio::test]
async fn test_full_node_lcp_chunk_proof() -> Result<()> {
    TestCaseRunner::new(FullNodeLcpChunkProofTest {
        task_manager: TaskManager::current(),
    })
    .set_citrea_path(get_citrea_path())
    .set_citrea_cli_path(get_citrea_cli_path())
    .run()
    .await
}

struct FullNodeL1SyncHaltOnMerkleRootMismatch {
    task_manager: TaskManager,
}

#[async_trait]
impl TestCase for FullNodeL1SyncHaltOnMerkleRootMismatch {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_full_node: true,
            with_sequencer: true,
            ..Default::default()
        }
    }

    fn sequencer_config() -> SequencerConfig {
        SequencerConfig {
            max_l2_blocks_per_commitment: 50000,
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(145)
    }

    async fn cleanup(self) -> Result<()> {
        self.task_manager
            .graceful_shutdown_with_timeout(Duration::from_secs(1));
        Ok(())
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        /*
        Sequencer publish 1-5
        Creates commitment 1
        Full node sync 1-5
        Verify commitment 1
        send commitment with wrong merkle root index 2 last l2 10
        create a proof over range [2] with that wrong commitment
        Observe full node l1 sync halt at commitment 2 l1 height - 1


        */
        let da = f.bitcoin_nodes.get_mut(0).unwrap();
        let sequencer = f.sequencer.as_mut().unwrap();
        let full_node = f.full_node.as_mut().unwrap();

        for _ in 1..=10 {
            sequencer.client.send_publish_batch_request().await?;
        }
        sequencer.client.wait_for_l2_block(10, None).await?;
        full_node.wait_for_l2_height(10, None).await?; // let it sync

        let range1 = sequencer
            .client
            .http_client()
            .get_l2_block_range(U64::from(1), U64::from(5))
            .await?;

        let merkle_root = calculate_merkle_root(&range1);

        let correct_commitment = SequencerCommitment {
            index: 1,
            l2_end_block_number: 5,
            merkle_root,
        };
        let task_executor = self.task_manager.executor();
        let sequencer_da_service =
            spawn_bitcoin_da_sequencer_service(&task_executor, &da.config, Self::test_config().dir)
                .await;

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(correct_commitment),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let finalized_height = da.get_finalized_height(None).await?;

        full_node.wait_for_l1_height(finalized_height, None).await?;
        let last_committed_l2 = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();
        assert_eq!(last_committed_l2.commitment_index, 1);
        assert_eq!(last_committed_l2.height, 5);

        let wrong_merkle_root_commitment = SequencerCommitment {
            index: 2,
            l2_end_block_number: 10,
            merkle_root: [0u8; 32],
        };

        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(wrong_merkle_root_commitment),
                1.0,
            )
            .await
            .unwrap();
        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let finalized_height = da.get_finalized_height(None).await?;

        // Full node should never process this commitment
        sleep(Duration::from_secs(15)).await;
        let full_node_last_scanned_l1_height = full_node
            .client
            .http_client()
            .get_last_scanned_l1_height()
            .await?;

        // Full node should halt at the last commitment, so the last processed l1 height should be the finalized height - 1
        assert_eq!(
            full_node_last_scanned_l1_height.to::<u64>(),
            finalized_height - 1
        );

        // Also confirm that l2 sync continues
        for _ in 11..=20 {
            sequencer.client.send_publish_batch_request().await?;
        }
        sequencer.client.wait_for_l2_block(20, None).await?;

        // See that l2 sync still works
        full_node.wait_for_l2_height(20, None).await?;

        da.generate(DEFAULT_FINALITY_DEPTH).await?;

        // See full node l1 sync is still halted
        let full_node_last_scanned_l1_height = full_node
            .client
            .http_client()
            .get_last_scanned_l1_height()
            .await?;
        assert_eq!(
            full_node_last_scanned_l1_height.to::<u64>(),
            finalized_height - 1
        );

        for _ in 21..=30 {
            sequencer.client.send_publish_batch_request().await?;
        }
        sequencer.client.wait_for_l2_block(30, None).await?;

        // See that l2 sync still works
        full_node.wait_for_l2_height(30, None).await?;

        let seq_block = sequencer
            .client
            .http_client()
            .get_l2_block_by_number(U64::from(30))
            .await?;
        let full_node_block = full_node
            .client
            .http_client()
            .get_l2_block_by_number(U64::from(30))
            .await?;
        // See that rpc works for full node and the blocks are the same
        assert_eq!(seq_block, full_node_block);

        Ok(())
    }
}

#[tokio::test]
async fn test_full_node_l1_sync_halt_on_merkle_root_mismatch() -> Result<()> {
    TestCaseRunner::new(FullNodeL1SyncHaltOnMerkleRootMismatch {
        task_manager: TaskManager::current(),
    })
    .set_citrea_path(get_citrea_path())
    .set_citrea_cli_path(get_citrea_cli_path())
    .run()
    .await
}

struct UnsyncedFirstCommitmentTest {
    task_manager: TaskManager,
}

#[async_trait]
impl TestCase for UnsyncedFirstCommitmentTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_full_node: true,
            with_sequencer: true,
            ..Default::default()
        }
    }

    fn sequencer_config() -> SequencerConfig {
        SequencerConfig {
            max_l2_blocks_per_commitment: 5,
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(145)
    }

    async fn cleanup(self) -> Result<()> {
        self.task_manager
            .graceful_shutdown_with_timeout(Duration::from_secs(1));
        Ok(())
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        /*
        Stop full node
        Sequencer publish 1-10
        Creates commitments 1-2
        Stop sequencer (so full node can't sync)

        Start full node
        Full node is unable to process commitments, assert last committed l2 is None

        Start sequencer
        Full node sync 1-10
        Generate one l1 block
        Assert last committed l2 is 10 with commitment index 2
        */
        let da = f.bitcoin_nodes.get_mut(0).unwrap();
        let sequencer = f.sequencer.as_mut().unwrap();
        let full_node = f.full_node.as_mut().unwrap();

        // stop the full node
        full_node.wait_until_stopped().await?;

        for _ in 1..=10 {
            sequencer.client.send_publish_batch_request().await?;
        }
        sequencer.client.wait_for_l2_block(10, None).await?;

        da.wait_mempool_len(4, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let finalized_height = da.get_finalized_height(None).await?;

        // stop sequencer so full node doesn't sync
        sequencer.wait_until_stopped().await?;

        // restart full node
        full_node.start(None, None).await?;

        full_node.wait_for_l1_height(finalized_height, None).await?;
        let last_committed_l2 = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?;
        assert!(last_committed_l2.is_none());

        sequencer.start(None, None).await?;
        full_node.wait_for_l2_height(10, None).await?; // let it sync
        da.generate(1).await?; // trigger processing pending commitments
        let finalized_height = da.get_finalized_height(None).await?;

        full_node.wait_for_l1_height(finalized_height, None).await?;
        let last_committed_l2 = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?;
        assert_eq!(
            last_committed_l2,
            Some(L2HeightAndIndex {
                height: 10,
                commitment_index: 2,
            })
        );
        Ok(())
    }
}

#[tokio::test]
async fn test_unsynced_first_commitment() -> Result<()> {
    TestCaseRunner::new(UnsyncedFirstCommitmentTest {
        task_manager: TaskManager::current(),
    })
    .set_citrea_path(get_citrea_path())
    .set_citrea_cli_path(get_citrea_cli_path())
    .run()
    .await
}

#[allow(clippy::too_many_arguments)]
pub fn create_serialized_fake_receipt_batch_proof_with_state_roots(
    initial_state_root: [u8; 32],
    last_l2_height: u64,
    state_diff: Option<CumulativeStateDiff>,
    malformed_journal: bool,
    last_l1_hash_on_bitcoin_light_client_contract: [u8; 32],
    sequencer_commitments: Vec<SequencerCommitment>,
    state_roots_of_seq_comms: Vec<[u8; 32]>,
    prev_sequencer_commitment_hash: Option<[u8; 32]>,
) -> Vec<u8> {
    let method_id = NIGHTLY_INITIAL_BATCH_PROOF_METHOD_IDS.inner()[0].1;

    let sequencer_commitment_hashes = sequencer_commitments
        .iter()
        .map(|c| c.serialize_and_calculate_sha_256())
        .collect::<Vec<_>>();
    let previous_commitment_index = if sequencer_commitments[0].index == 1 {
        None
    } else {
        Some(sequencer_commitments[0].index - 1)
    };
    let mut state_roots = vec![initial_state_root];

    // For the sake of easiness of impl tests, we can use merkle root as state root
    state_roots.extend(state_roots_of_seq_comms);

    let batch_proof_output = BatchProofCircuitOutput::V3(BatchProofCircuitOutputV3 {
        state_roots,
        last_l2_height,
        final_l2_block_hash: [0u8; 32],
        state_diff: state_diff.unwrap_or_default(),
        sequencer_commitment_hashes,
        last_l1_hash_on_bitcoin_light_client_contract,
        sequencer_commitment_index_range: (
            sequencer_commitments[0].index,
            sequencer_commitments[sequencer_commitments.len() - 1].index,
        ),
        previous_commitment_index,
        previous_commitment_hash: prev_sequencer_commitment_hash,
    });
    let mut output_serialized = borsh::to_vec(&batch_proof_output).unwrap();

    // Distorts the output and make it unparsable
    if malformed_journal {
        output_serialized.push(1u8);
    }

    borsh::to_vec(&SP1Proof::Mock {
        program: method_id,
        public_values: output_serialized,
    })
    .unwrap()
}

struct StateDiffRpcTest;

#[async_trait]
impl TestCase for StateDiffRpcTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_sequencer: true,
            with_full_node: true,
            ..Default::default()
        }
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        let sequencer = f.sequencer.as_ref().unwrap();
        let full_node = f.full_node.as_ref().unwrap();

        let seq_test_client = make_test_client(SocketAddr::new(
            sequencer.config.rpc_bind_host().parse()?,
            sequencer.config.rpc_bind_port(),
        ))
        .await?;

        // Fresh address that is not in the genesis config, so its balance is exactly
        // the sum of the transfers below
        let addr = Address::from([0x11; 20]);

        const BLOCK_COUNT: u64 = 5;
        const TRANSFER_AMOUNT: u128 = 1_000_000;
        for _ in 0..BLOCK_COUNT {
            let _ = seq_test_client
                .send_eth(addr, None, None, None, TRANSFER_AMOUNT)
                .await?;
            sequencer.client.send_publish_batch_request().await?;
        }

        sequencer.wait_for_l2_height(BLOCK_COUNT, None).await?;
        full_node.wait_for_l2_height(BLOCK_COUNT, None).await?;

        let client = full_node.client.http_client();

        // The recipient's account record in the diff:
        // "E/i/" ++ address        => account id (u64, borsh)
        // "E/a/" ++ account id     => AccountInfo (borsh)
        let account_idx_key = [b"E/i/".as_slice(), addr.as_slice()].concat();
        let mut account_key = None;

        let mut prev_post_root = None;
        for height in 1..=BLOCK_COUNT {
            let diff = client
                .get_state_diff_by_block_number(U64::from(height))
                .await?;

            assert_eq!(diff.block_number, U64::from(height));

            // Re-executed roots and hash must match the stored block
            let block = client
                .get_l2_block_by_number(U64::from(height))
                .await?
                .unwrap();
            assert_eq!(diff.post_state_root.0, block.header.state_root);
            assert_eq!(diff.block_hash.0, block.header.hash);

            // Pre state root chains to the previous block's post state root
            if let Some(prev) = prev_post_root {
                assert_eq!(diff.pre_state_root, prev);
            }
            prev_post_root = Some(diff.post_state_root);

            // Every block carried an EVM transfer, so the diff cannot be empty
            assert!(!diff.state_diff.is_empty());

            // Keys are strictly ascending: sorted and deduplicated
            assert!(diff.state_diff.windows(2).all(|w| w[0].key < w[1].key));

            // The recipient is created in block 1, so its address -> account id mapping
            // must be part of the first diff. Later blocks only update the account record.
            if height == 1 {
                let idx_entry = diff
                    .state_diff
                    .iter()
                    .find(|e| e.key.as_ref() == account_idx_key.as_slice())
                    .expect("Recipient account id mapping must be in the first block's diff");
                let account_id = u64::deserialize(&mut idx_entry.value.as_ref().unwrap().as_ref())?;
                account_key = Some([b"E/a/".as_slice(), &borsh::to_vec(&account_id)?].concat());
            }

            // The recipient's account record must be in every diff with the exact
            // cumulative balance of the transfers so far
            let account_entry = diff
                .state_diff
                .iter()
                .find(|e| e.key.as_ref() == account_key.as_ref().unwrap().as_slice())
                .expect("Recipient account record must be in every block's diff");
            let account_info =
                AccountInfo::deserialize(&mut account_entry.value.as_ref().unwrap().as_ref())?;
            assert_eq!(
                account_info.balance,
                U256::from(TRANSFER_AMOUNT * height as u128)
            );
            assert_eq!(account_info.nonce, 0);

            // Deterministic across calls
            let diff_again = client
                .get_state_diff_by_block_number(U64::from(height))
                .await?;
            assert_eq!(diff, diff_again);
        }

        // Genesis is not re-executable
        assert!(client
            .get_state_diff_by_block_number(U64::from(0u64))
            .await
            .is_err());
        // Unknown (future) height
        assert!(client
            .get_state_diff_by_block_number(U64::from(u64::MAX))
            .await
            .is_err());

        Ok(())
    }
}

#[tokio::test]
async fn test_full_node_state_diff_rpc() -> Result<()> {
    TestCaseRunner::new(StateDiffRpcTest)
        .set_citrea_path(get_citrea_path())
        .run()
        .await
}

struct PendingCommitmentNotOverwrittenTest {
    task_manager: TaskManager,
}

#[async_trait]
impl TestCase for PendingCommitmentNotOverwrittenTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_full_node: true,
            with_sequencer: true,
            ..Default::default()
        }
    }

    fn sequencer_config() -> SequencerConfig {
        SequencerConfig {
            // High enough that the sequencer never publishes commitments on its own,
            // every commitment in this test is crafted and sent manually.
            max_l2_blocks_per_commitment: 10_000,
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(150)
    }

    async fn cleanup(self) -> Result<()> {
        self.task_manager
            .graceful_shutdown_with_timeout(Duration::from_secs(1));
        Ok(())
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        /*
        A commitment that is only pending must not lose its index to a conflicting pending commitment.

        Sequencer publishes L2 blocks 1-30, full node syncs them.
        Commitments used, all of them valid against the synced L2 blocks:
            commitment 1  : L2 [1, 10]
            commitment 2  : L2 [11, 20]
            commitment 3a : L2 [21, 30]
            commitment 3b : L2 [21, 29]

        DA writes, in order:
            commitment 2  -> pending,
            commitment 3a -> pending,
            commitment 3b -> must be rejected because index 3 is already pending,
            commitment 1  -> unblocks the chain, commitments 1, 2 and 3a get processed
         */
        let task_executor = self.task_manager.executor();

        let da = f.bitcoin_nodes.get_mut(0).unwrap();
        let sequencer = f.sequencer.as_ref().unwrap();
        let full_node = f.full_node.as_ref().unwrap();

        let sequencer_da_service =
            spawn_bitcoin_da_sequencer_service(&task_executor, &da.config, Self::test_config().dir)
                .await;

        for _ in 1..=30 {
            sequencer.client.send_publish_batch_request().await?;
        }
        sequencer.client.wait_for_l2_block(30, None).await?;
        full_node.wait_for_l2_height(30, None).await?;

        let sequencer_client = sequencer.client.http_client();

        let mut commitments = Vec::with_capacity(4);
        // The last two are conflicting commitments at index 3.
        // Both are valid against the L2 blocks the full node has synced.
        let commitments_ranges = [(1, (1, 10)), (2, (11, 20)), (3, (21, 30)), (3, (21, 29))];

        for (index, (start, end)) in commitments_ranges {
            let merkle_root = calculate_merkle_root(
                &sequencer_client
                    .get_l2_block_range(U64::from(start), U64::from(end))
                    .await?,
            );
            commitments.push(SequencerCommitment {
                merkle_root,
                l2_end_block_number: end,
                index,
            });
        }

        let [commitment_1, commitment_2, commitment_3a, commitment_3b] =
            <[SequencerCommitment; 4]>::try_from(commitments).unwrap();
        assert_ne!(
            commitment_3a.serialize_and_calculate_sha_256(),
            commitment_3b.serialize_and_calculate_sha_256()
        );

        // Send commitment 2 first. Index 1 is unknown so it is stored as pending.
        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment_2.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height, None).await?;

        assert!(full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .is_none());
        assert!(
            full_node
                .client
                .http_client()
                .get_sequencer_commitment_by_index(U32::from(2))
                .await?
                .is_none(),
            "Commitment 2 should be pending, not processed"
        );

        // Send commitment 3a.
        // Its predecessor (2) is only pending, not processed, so 3a is stored as pending.
        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment_3a.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height, None).await?;

        assert!(
            full_node
                .client
                .http_client()
                .get_sequencer_commitment_by_index(U32::from(3))
                .await?
                .is_none(),
            "Commitment 3a should be pending, not processed"
        );

        // Send the conflicting commitment 3b. It must not replace pending commitment 3a.
        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment_3b.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height, None).await?;

        // Send commitment 1, which makes the whole pending chain processable.
        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment_1.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height, None).await?;

        // Process one more L1 block to make sure pending commitments are drained
        da.generate(1).await?;
        let l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height, None).await?;

        // Commitment 3a was seen first at index 3, so it stays canonical and the conflicting
        // commitment 3b is discarded
        let stored_commitment_3 = full_node
            .client
            .http_client()
            .get_sequencer_commitment_by_index(U32::from(3))
            .await?
            .unwrap();
        assert_eq!(
            stored_commitment_3.merkle_root, commitment_3a.merkle_root,
            "Conflicting commitment 3b must not replace pending commitment 3a"
        );
        assert_eq!(
            stored_commitment_3.l2_end_block_number.to::<u64>(),
            commitment_3a.l2_end_block_number
        );

        let committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();
        assert_eq!(committed_height.commitment_index, 3);
        assert_eq!(committed_height.height, commitment_3a.l2_end_block_number);
        Ok(())
    }
}

#[tokio::test]
async fn test_pending_commitment_not_overwritten() -> Result<()> {
    TestCaseRunner::new(PendingCommitmentNotOverwrittenTest {
        task_manager: TaskManager::current(),
    })
    .set_citrea_path(get_citrea_path())
    .run()
    .await
}

struct PendingProofDroppedOnPermanentErrorTest {
    task_manager: TaskManager,
}

#[async_trait]
impl TestCase for PendingProofDroppedOnPermanentErrorTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_full_node: true,
            with_sequencer: true,
            ..Default::default()
        }
    }

    fn sequencer_config() -> SequencerConfig {
        SequencerConfig {
            // High enough that the sequencer never publishes commitments on its own,
            // every commitment in this test is crafted and sent manually.
            max_l2_blocks_per_commitment: 10_000,
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(150)
    }

    async fn cleanup(self) -> Result<()> {
        self.task_manager
            .graceful_shutdown_with_timeout(Duration::from_secs(1));
        Ok(())
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        /*
        A pending proof that can never become valid must be dropped.

        DA writes, in order:
            commitment 2 (L2: 11-20)
            commitment 3 (L2: 21-30), 4 (L2: 31-40)
            proof [3, 3] -> has invalid pre state root.
            proof [3, 4]
            commitment 1 (L2: 1-10)
            proof [1, 2]

        If the failing proof over [3, 3] were kept in the pending proofs table instead, every retry
        would stop at it and the proven height would stay at commitment index 2 forever.
         */
        let task_executor = self.task_manager.executor();

        let da = f.bitcoin_nodes.get_mut(0).unwrap();
        let sequencer = f.sequencer.as_ref().unwrap();
        let full_node = f.full_node.as_ref().unwrap();

        let sequencer_da_service =
            spawn_bitcoin_da_sequencer_service(&task_executor, &da.config, Self::test_config().dir)
                .await;
        let prover_da_service =
            spawn_bitcoin_da_prover_service(&task_executor, &da.config, Self::test_config().dir)
                .await;

        for _ in 1..=40 {
            sequencer.client.send_publish_batch_request().await?;
        }
        sequencer.client.wait_for_l2_block(40, None).await?;
        full_node.wait_for_l2_height(40, None).await?;

        let sequencer_client = sequencer.client.http_client();

        let mut commitments = Vec::with_capacity(4);
        let commitments_ranges = [(1, (1, 10)), (2, (11, 20)), (3, (21, 30)), (4, (31, 40))];

        for (index, (start, end)) in commitments_ranges {
            let merkle_root = calculate_merkle_root(
                &sequencer_client
                    .get_l2_block_range(U64::from(start), U64::from(end))
                    .await?,
            );
            commitments.push(SequencerCommitment {
                merkle_root,
                l2_end_block_number: end,
                index,
            });
        }

        let genesis_state_root: [u8; 32] = full_node
            .client
            .http_client()
            .get_l2_genesis_state_root()
            .await?
            .unwrap()
            .0
            .try_into()
            .unwrap();

        let mut state_roots = Vec::with_capacity(4);
        for commitment in &commitments {
            state_roots.push(
                sequencer_client
                    .get_l2_block_by_number(U64::from(commitment.l2_end_block_number))
                    .await?
                    .unwrap()
                    .header
                    .state_root,
            );
        }
        let [commitment_1, commitment_2, commitment_3, commitment_4] =
            <[SequencerCommitment; 4]>::try_from(commitments).unwrap();
        let [state_root_1, state_root_2, state_root_3, state_root_4] =
            <[[u8; 32]; 4]>::try_from(state_roots).unwrap();

        // Send commitment 2 first. Its predecessor is unknown so it is stored as pending.
        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment_2.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height, None).await?;

        // Commitments 3 and 4 follow, both pending as well
        for commitment in [&commitment_3, &commitment_4] {
            sequencer_da_service
                .send_transaction_with_fee_rate(
                    DaTxRequest::SequencerCommitment(commitment.clone()),
                    1.0,
                )
                .await
                .unwrap();
        }

        da.wait_mempool_len(4, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height, None).await?;

        assert!(
            full_node
                .client
                .http_client()
                .get_last_committed_l2_height()
                .await?
                .is_none(),
            "Commitments 2, 3 and 4 should all be pending"
        );

        // Proof over [3, 3] with a false initial state root, and a correct proof over [3, 4].
        // Both reference commitments that are only pending, so both are stored as pending before
        // their initial state root is checked.
        let l1_hash = da.get_block_hash(l1_height).await?;
        let invalid_proof_3 = create_serialized_fake_receipt_batch_proof_with_state_roots(
            [1; 32], // false initial state root
            commitment_3.l2_end_block_number,
            None,
            false,
            l1_hash.as_raw_hash().to_byte_array(),
            vec![commitment_3.clone()],
            vec![state_root_3],
            Some(commitment_2.serialize_and_calculate_sha_256()),
        );
        let proof_34 = create_serialized_fake_receipt_batch_proof_with_state_roots(
            state_root_2,
            commitment_4.l2_end_block_number,
            None,
            false,
            l1_hash.as_raw_hash().to_byte_array(),
            vec![commitment_3.clone(), commitment_4.clone()],
            vec![state_root_3, state_root_4],
            Some(commitment_2.serialize_and_calculate_sha_256()),
        );
        for proof in [invalid_proof_3, proof_34] {
            prover_da_service
                .send_transaction_with_fee_rate(DaTxRequest::ZKProof(proof), 1.0)
                .await
                .unwrap();
        }

        da.wait_mempool_len(4, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let proofs_l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(proofs_l1_height, None).await?;

        assert!(full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?
            .is_none());

        // Send commitment 1, which makes the whole pending chain processable
        sequencer_da_service
            .send_transaction_with_fee_rate(
                DaTxRequest::SequencerCommitment(commitment_1.clone()),
                1.0,
            )
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height, None).await?;

        // Process one more L1 block to make sure pending commitments are drained
        da.generate(1).await?;
        let l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height, None).await?;

        let committed_height = full_node
            .client
            .http_client()
            .get_last_committed_l2_height()
            .await?
            .unwrap();
        assert_eq!(committed_height.commitment_index, 4);
        assert_eq!(committed_height.height, commitment_4.l2_end_block_number);

        // The proof over [3, 3] failed on its initial state root by now, and the proof over [3, 4]
        // is still waiting for commitments 1 and 2 to be proven
        assert!(full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?
            .is_none());

        // Send a proof over commitment range [1, 2], which moves the proven index to 2 and lets
        // the pending proof over [3, 4] be processed
        let l1_hash = da.get_block_hash(l1_height).await?;
        let proof_12 = create_serialized_fake_receipt_batch_proof_with_state_roots(
            genesis_state_root,
            commitment_2.l2_end_block_number,
            None,
            false,
            l1_hash.as_raw_hash().to_byte_array(),
            vec![commitment_1.clone(), commitment_2.clone()],
            vec![state_root_1, state_root_2],
            None,
        );
        prover_da_service
            .send_transaction_with_fee_rate(DaTxRequest::ZKProof(proof_12), 1.0)
            .await
            .unwrap();

        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height, None).await?;

        // Process one more L1 block to make sure pending proofs are drained
        da.generate(1).await?;
        let l1_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(l1_height, None).await?;

        let proven_height = full_node
            .client
            .http_client()
            .get_last_proven_l2_height()
            .await?
            .unwrap();
        assert_eq!(
            proven_height.commitment_index, 4,
            "The proof over [3, 4] should have been processed"
        );
        assert_eq!(proven_height.height, commitment_4.l2_end_block_number);

        // Only the proof over [3, 4] was applied out of the two proofs sent in that L1 block
        let verified_proofs = full_node
            .client
            .http_client()
            .get_verified_batch_proofs_by_slot_height(U64::from(proofs_l1_height))
            .await?
            .unwrap();
        assert_eq!(verified_proofs.len(), 1);
        assert_eq!(
            verified_proofs[0]
                .proof_output
                .sequencer_commitment_index_range,
            (U32::from(3), U32::from(4))
        );

        Ok(())
    }
}

#[tokio::test]
async fn test_pending_proof_dropped_on_permanent_error() -> Result<()> {
    TestCaseRunner::new(PendingProofDroppedOnPermanentErrorTest {
        task_manager: TaskManager::current(),
    })
    .set_citrea_path(get_citrea_path())
    .run()
    .await
}

struct EstimateTxExpensesHonorsBlockTagTest;

#[async_trait]
impl TestCase for EstimateTxExpensesHonorsBlockTagTest {
    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_full_node: true,
            with_batch_prover: true,
            ..Default::default()
        }
    }

    fn sequencer_config() -> SequencerConfig {
        SequencerConfig {
            // will generate a commitment for blocks 1-2
            max_l2_blocks_per_commitment: 2,
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(150)
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        let da = f.bitcoin_nodes.get_mut(0).unwrap();
        let sequencer = f.sequencer.as_ref().expect("Sequencer not running");
        let full_node = f.full_node.as_ref().expect("Full node not running");

        let seq_test_client = make_test_client(SocketAddr::new(
            sequencer.config().rpc_bind_host().parse()?,
            sequencer.config().rpc_bind_port(),
        ))
        .await
        .unwrap();

        let contract = SimpleStorageContract::default();
        let contract_address = seq_test_client.from_addr.create(0);

        // Block 1 is empty, so that a numbered tag reaches the pre-deployment state.
        sequencer.client.send_publish_batch_request().await?;
        sequencer.wait_for_l2_height(1, None).await?;

        // Block 2 deploys the contract
        let _ = seq_test_client
            .deploy_contract(contract.byte_code(), None)
            .await
            .unwrap();
        sequencer.client.send_publish_batch_request().await?;
        sequencer.wait_for_l2_height(2, None).await?;

        // Block 3 sets a storage slot
        let _ = seq_test_client
            .contract_transaction(contract_address, contract.set_call_data(478), None)
            .await;
        sequencer.client.send_publish_batch_request().await?;
        sequencer.wait_for_l2_height(3, None).await?;
        full_node.wait_for_l2_height(3, None).await?;

        // Let sequencer generate the commitment for blocks 1-2, so the safe tag points to block 2
        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let finalized_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(finalized_height, None).await?;

        let set_storage_tx_request = TransactionRequest {
            from: Some(seq_test_client.from_addr),
            to: Some(TxKind::Call(contract_address)),
            input: TransactionInput::new(contract.set_call_data(5).into()),
            ..Default::default()
        };

        // Helper functions to estimate gas and diff size at a given block tag.
        let estimate_at = async |tag: BlockNumberOrTag| {
            EvmRpcClient::<DefaultContext>::eth_estimate_gas(
                full_node.client.http_client(),
                set_storage_tx_request.clone(),
                Some(tag),
                None,
            )
            .await
            .unwrap()
        };

        let diff_size_at = async |tag: BlockNumberOrTag| {
            EvmRpcClient::<DefaultContext>::eth_estimate_diff_size(
                full_node.client.http_client(),
                set_storage_tx_request.clone(),
                Some(tag),
                None,
            )
            .await
            .unwrap()
        };

        let no_contract = estimate_at(BlockNumberOrTag::Earliest).await;
        let slot_unset = estimate_at(BlockNumberOrTag::Number(2)).await;
        let slot_set = estimate_at(BlockNumberOrTag::Latest).await;

        // No contract is just a plain call to an empty account. Beyond that, SSTORE is priced off
        // the slot's current value: overwriting one that already holds a value pays less than
        // writing one that is still zero (cold write).
        assert!(no_contract < slot_set);
        assert!(slot_set < slot_unset);

        // Number 0 and finalized point to the genesis block
        assert_eq!(estimate_at(BlockNumberOrTag::Number(0)).await, no_contract);
        assert_eq!(estimate_at(BlockNumberOrTag::Finalized).await, no_contract);
        // Safe points to the block number 2
        assert_eq!(estimate_at(BlockNumberOrTag::Safe).await, slot_unset);
        // Block 3 is the latest block
        assert_eq!(estimate_at(BlockNumberOrTag::Number(3)).await, slot_set);

        let diff_no_contract = diff_size_at(BlockNumberOrTag::Earliest).await;
        let diff_slot_unset = diff_size_at(BlockNumberOrTag::Number(2)).await;
        let diff_slot_set = diff_size_at(BlockNumberOrTag::Latest).await;

        // The same three-way split applies to the diff size's gas field.
        assert!(diff_no_contract.gas < diff_slot_set.gas);
        assert!(diff_slot_set.gas < diff_slot_unset.gas);

        // The diff size only splits two ways: touching no contract writes no storage, while
        // writing a slot costs the same diff whether or not it already held a value.
        assert!(diff_no_contract.l1_diff_size < diff_slot_unset.l1_diff_size);
        assert_eq!(diff_slot_unset.l1_diff_size, diff_slot_set.l1_diff_size);

        // eth_estimateGas adds an l1 fee overhead to the gas estimate depending on the base fee and l1 fee of the block.
        // Compare block 1 and pending through the diff size endpoint to avoid the overhead.
        assert_eq!(
            diff_size_at(BlockNumberOrTag::Number(1)).await,
            diff_no_contract
        );
        assert_eq!(diff_size_at(BlockNumberOrTag::Pending).await, diff_slot_set);

        // Mine the batch proof so that the full node can process it and update its finalized tag
        da.wait_mempool_len(2, None).await?;
        da.generate(DEFAULT_FINALITY_DEPTH).await?;
        let finalized_height = da.get_finalized_height(None).await?;
        full_node.wait_for_l1_height(finalized_height, None).await?;

        // The finalized tag now points to block 2, which corresponds to the slot being unset.
        assert_eq!(estimate_at(BlockNumberOrTag::Finalized).await, slot_unset);
        assert_eq!(
            diff_size_at(BlockNumberOrTag::Finalized).await,
            diff_slot_unset
        );

        Ok(())
    }
}

#[tokio::test]
async fn estimate_tx_expenses_honors_block_tag() -> Result<()> {
    TestCaseRunner::new(EstimateTxExpensesHonorsBlockTagTest)
        .set_citrea_path(get_citrea_path())
        .run()
        .await
}
