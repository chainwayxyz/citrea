use std::sync::Arc;
use std::thread::sleep;
use std::time::Duration;

use citrea_common::backup::BackupManager;
use citrea_common::{NodeType, PruningConfig};
use jmt::storage::TreeWriter;
use jmt::KeyHash;
use reth_tasks::TaskManager;
use sov_db::ledger_db::{LedgerDB, SharedLedgerOps};
use sov_db::native_db::NativeDB;
use sov_db::rocks_db_config::RocksdbConfig;
use sov_db::schema::tables::{
    CommitmentsByNumber, JmtNodes, JmtValues, KeyHashToKey, L2BlockByHash, L2BlockByNumber,
    L2RangeByL1Height, L2Witness, LastPrunedL2Height, LightClientProofBySlotNumber,
    ModuleAccessoryState, ProofsBySlotNumber, ProofsBySlotNumberV2, ProverStateDiffs,
    PruningHeightKey, ShortHeaderProofBySlotHash, SlotByHash, StaleNodes,
    VerifiedBatchProofsBySlotNumber,
};
use sov_db::schema::types::l2_block::{StoredL2Block, StoredTransaction};
use sov_db::schema::types::light_client_proof::{
    StoredLatestDaState, StoredLightClientProof, StoredLightClientProofOutput,
};
use sov_db::schema::types::{L2BlockNumber, SlotNumber};
use sov_db::state_db::StateDB;
use sov_schema_db::schema::{KeyDecoder, KeyEncoder, ValueCodec};
use sov_schema_db::DB;
use sov_state::Storage;
use tokio::sync::broadcast;
use tokio::time::Instant;

use crate::pruning::criteria::{Criteria, DistanceCriteria};
use crate::pruning::ledger::prune_ledger_db;
use crate::pruning::native::prune_native_db;
use crate::pruning::service::RetryBackoff;
use crate::pruning::state::prune_state_db;
use crate::pruning::{Pruner, PrunerService};
use crate::rollback::state::rollback_state_db;

#[tokio::test(flavor = "multi_thread")]
async fn test_pruning_simple_run() {
    let task_manager = TaskManager::current();
    let task_executor = task_manager.executor();

    let tmpdir = tempfile::tempdir().unwrap();
    let rocksdb_config = RocksdbConfig::new(tmpdir.path(), None, None);
    let ledger_db = LedgerDB::with_config(&rocksdb_config).unwrap();
    {
        let (sender, receiver) = broadcast::channel(1);

        let native_db = NativeDB::setup_schema_db(&rocksdb_config).unwrap();
        let state_db = StateDB::setup_schema_db(&rocksdb_config).unwrap();

        let pruner = Pruner::new(
            PruningConfig { distance: 5 },
            ledger_db.inner(),
            Arc::new(state_db),
            Arc::new(native_db),
        );
        let backup_manager = Arc::new(BackupManager::new(NodeType::Sequencer, None, None));
        let pruner_service = PrunerService::new(pruner, 0, receiver, backup_manager).unwrap();

        task_executor.spawn_with_graceful_shutdown_signal(|shutdown| {
            pruner_service.run(NodeType::Sequencer, shutdown)
        });

        sleep(Duration::from_secs(1));

        for i in 1..=10 {
            let _ = sender.send(i);
        }

        sleep(Duration::from_secs(1));

        task_manager.graceful_shutdown();
    }
    tokio::time::sleep(Duration::from_secs(1)).await;

    let storage_manager =
        sov_prover_storage_manager::ProverStorageManager::new(sov_state::Config {
            path: tmpdir.path().to_path_buf(),
            db_max_open_files: None,
        })
        .unwrap();
    let finalized_storage = storage_manager.create_final_view_storage();

    let native_height = finalized_storage
        .get_last_pruned_l2_height()
        .unwrap()
        .expect("Last pruned L2 height should be set");
    let ledger_height = ledger_db
        .get_last_pruned_l2_height()
        .unwrap()
        .expect("Last pruned L2 height should be set");

    assert_eq!(native_height, 5);
    assert_eq!(ledger_height, 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_pruning_resumes_after_a_database_fails() {
    let tmpdir = tempfile::tempdir().unwrap();
    let config = RocksdbConfig::new(tmpdir.path(), None, None);
    let ledger_db = LedgerDB::with_config(&config).unwrap();
    let native_db = Arc::new(NativeDB::setup_schema_db(&config).unwrap());
    // A DB without the state column families makes the state pruner fail.
    let pruner = Pruner::new(
        PruningConfig { distance: 5 },
        ledger_db.inner(),
        native_db.clone(),
        native_db.clone(),
    );
    let error = pruner.prune(NodeType::FullNode, 5, None).await.unwrap_err();
    assert!(error.to_string().contains("Failed to prune state database"));

    assert_eq!(ledger_db.get_last_pruned_l2_height().unwrap(), Some(5));
    assert_eq!(
        NativeDB::new(native_db.clone())
            .get_last_pruned_l2_height()
            .unwrap(),
        Some(5)
    );
    assert_eq!(pruner.pending_target().unwrap(), Some(5));

    // Resume the pending target on startup, even if no new block arrives.
    let pruner = Pruner::new(
        PruningConfig { distance: 5 },
        ledger_db.inner(),
        Arc::new(StateDB::setup_schema_db(&config).unwrap()),
        native_db.clone(),
    );
    let (_sender, receiver) = broadcast::channel(1);
    let backup_manager = Arc::new(BackupManager::new(NodeType::FullNode, None, None));
    let service = PrunerService::new(pruner, 5, receiver, backup_manager).unwrap();
    let task_manager = TaskManager::current();
    task_manager
        .executor()
        .spawn_with_graceful_shutdown_signal(|shutdown| service.run(NodeType::FullNode, shutdown));
    tokio::time::timeout(Duration::from_secs(5), async {
        while native_db
            .get::<LastPrunedL2Height>(&PruningHeightKey::PendingTarget)
            .unwrap()
            .is_some()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(ledger_db.get_last_pruned_l2_height().unwrap(), Some(5));
    task_manager.graceful_shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_pruning_retries_a_failed_run_without_new_blocks() {
    let tmpdir = tempfile::tempdir().unwrap();
    let config = RocksdbConfig::new(tmpdir.path(), None, None);
    let ledger_db = LedgerDB::with_config(&config).unwrap().inner();
    let native_db = Arc::new(NativeDB::setup_schema_db(&config).unwrap());
    ledger_db
        .put::<RawL2BlockByNumber>(&5, &vec![0xff])
        .unwrap();
    let pruner = Pruner::new(
        PruningConfig { distance: 5 },
        ledger_db.clone(),
        Arc::new(StateDB::setup_schema_db(&config).unwrap()),
        native_db.clone(),
    );
    pruner.prune(NodeType::FullNode, 5, None).await.unwrap_err();

    // Native pruning still runs when ledger pruning fails. Use it to observe the startup attempt.
    let key = b"key".to_vec();
    for version in [2, 3] {
        native_db
            .put::<ModuleAccessoryState>(&(key.clone(), version), &Some(vec![version as u8]))
            .unwrap();
    }
    let old_entry = (key, 2);

    // No new block arrives.
    let (_sender, receiver) = broadcast::channel(1);
    let backup_manager = Arc::new(BackupManager::new(NodeType::FullNode, None, None));
    let service = PrunerService::new(pruner, 5, receiver, backup_manager.clone())
        .unwrap()
        .with_first_retry_delay(Duration::from_millis(50));
    let task_manager = TaskManager::current();
    task_manager
        .executor()
        .spawn_with_graceful_shutdown_signal(|shutdown| service.run(NodeType::FullNode, shutdown));

    tokio::time::timeout(Duration::from_secs(5), async {
        while native_db
            .get::<ModuleAccessoryState>(&old_entry)
            .unwrap()
            .is_some()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Wait for the startup attempt to release the permit before fixing the ledger.
        let _permit = backup_manager.start_pruning().await;
        assert_eq!(
            native_db
                .get::<LastPrunedL2Height>(&PruningHeightKey::PendingTarget)
                .unwrap(),
            Some(5)
        );
        ledger_db
            .put::<L2BlockByNumber>(&L2BlockNumber(5), &l2_block_with_tx_body(5))
            .unwrap();
    })
    .await
    .expect("The pending target should be attempted at startup");

    tokio::time::timeout(Duration::from_secs(5), async {
        while native_db
            .get::<LastPrunedL2Height>(&PruningHeightKey::PendingTarget)
            .unwrap()
            .is_some()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("The pending target should be retried without a block notification");
    assert!(ledger_db
        .get::<L2BlockByNumber>(&L2BlockNumber(5))
        .unwrap()
        .unwrap()
        .txs[0]
        .body
        .is_none());
    task_manager.graceful_shutdown();
}

fn l2_block_with_tx_body(height: u64) -> StoredL2Block {
    StoredL2Block {
        height,
        hash: [height as u8; 32],
        prev_hash: [height as u8 - 1; 32],
        txs: vec![StoredTransaction {
            hash: [height as u8; 32],
            body: Some(vec![height as u8; 100]),
        }],
        state_root: [height as u8; 32],
        signature: vec![],
        tx_merkle_root: [0; 32],
        l1_fee_rate: 0,
        timestamp: height,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_pruning_below_head() {
    let tmpdir = tempfile::tempdir().unwrap();
    let config = RocksdbConfig::new(tmpdir.path(), None, None);
    let ledger_db = LedgerDB::with_config(&config).unwrap();
    for height in 1..=20 {
        ledger_db
            .inner()
            .put::<L2BlockByNumber>(&L2BlockNumber(height), &l2_block_with_tx_body(height))
            .unwrap();
    }
    let pruner = Pruner::new(
        PruningConfig { distance: 3 },
        ledger_db.inner(),
        Arc::new(StateDB::setup_schema_db(&config).unwrap()),
        Arc::new(NativeDB::setup_schema_db(&config).unwrap()),
    );

    // One run, whose batches are written as they fill up.
    let cutoff = pruner
        .prune_below_head(NodeType::FullNode, 20)
        .await
        .unwrap();

    assert_eq!(cutoff, 17);
    assert_eq!(ledger_db.get_last_pruned_l2_height().unwrap(), Some(17));
    assert_eq!(pruner.pending_target().unwrap(), None);
    for height in 1..=20 {
        let block = ledger_db
            .inner()
            .get::<L2BlockByNumber>(&L2BlockNumber(height))
            .unwrap()
            .unwrap();
        assert_eq!(block.txs[0].body.is_none(), height <= 17, "block {height}");
    }
}

#[test]
fn test_pruning_retry_backoff() {
    let mut backoff = RetryBackoff::default();
    let start = Instant::now();
    assert!(backoff.is_ready(start));

    let delays: Vec<_> = (0..9)
        .map(|_| backoff.record_failure(start).as_secs())
        .collect();
    assert_eq!(delays, [60, 120, 240, 480, 960, 1920, 3600, 3600, 3600]);
    assert_eq!(backoff.failures(), 9);
    assert!(!backoff.is_ready(start + Duration::from_secs(3599)));
    assert!(backoff.is_ready(start + Duration::from_secs(3600)));

    backoff.reset();
    assert!(backoff.is_ready(start));
    assert_eq!(backoff.record_failure(start), Duration::from_secs(60));
}

#[test]
pub fn test_pruning_should_prune() {
    let criteria = DistanceCriteria { distance: 1000 };
    assert_eq!(criteria.should_prune(0, 1000), None);
    assert_eq!(criteria.should_prune(0, 1999), None);
    assert_eq!(criteria.should_prune(0, 2000), Some(1000));

    assert_eq!(criteria.should_prune(1000, 2500), None);
    assert_eq!(criteria.should_prune(1000, 2999), None);
    assert_eq!(criteria.should_prune(1000, 3000), Some(2000));
    assert_eq!(criteria.should_prune(u64::MAX - 1000, u64::MAX), None);

    let criteria = DistanceCriteria { distance: 0 };
    assert_eq!(criteria.should_prune(0, 0), None);
    let criteria = DistanceCriteria { distance: u64::MAX };
    assert_eq!(criteria.should_prune(0, u64::MAX), None);
}

#[test]
pub fn test_pruning_ledger_db_l2_blocks() {
    let tmpdir = tempfile::tempdir().unwrap();
    let rocksdb_config = RocksdbConfig::new(tmpdir.path(), None, None);
    let ledger_db = LedgerDB::with_config(&rocksdb_config).unwrap().inner();

    for i in 1u64..=20 {
        let l2_block = StoredL2Block {
            height: i,

            hash: [i as u8; 32],
            prev_hash: [(i as u8) - 1; 32],
            txs: vec![StoredTransaction {
                hash: [i as u8; 32],
                body: Some(vec![i as u8; 100]), // 100 bytes per tx
            }],

            state_root: [i as u8; 32],
            signature: vec![],
            tx_merkle_root: [0; 32],
            l1_fee_rate: 0,
            timestamp: i,
        };

        ledger_db
            .put::<L2BlockByNumber>(&L2BlockNumber(i), &l2_block)
            .unwrap();
        ledger_db
            .put::<L2BlockByHash>(&[i as u8; 32], &L2BlockNumber(i))
            .unwrap();
        ledger_db
            .put::<L2Witness>(&L2BlockNumber(i), &(vec![5; 32], vec![6; 32]))
            .unwrap();
        ledger_db
            .put::<ProverStateDiffs>(&L2BlockNumber(i), &vec![])
            .unwrap();
    }

    assert!(ledger_db
        .get::<L2BlockByNumber>(&L2BlockNumber(1))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<L2BlockByNumber>(&L2BlockNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<L2BlockByNumber>(&L2BlockNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db.get::<L2BlockByHash>(&[1; 32]).unwrap().is_some());
    assert!(ledger_db.get::<L2BlockByHash>(&[10; 32]).unwrap().is_some());
    assert!(ledger_db.get::<L2BlockByHash>(&[20; 32]).unwrap().is_some());

    prune_ledger_db(NodeType::Sequencer, ledger_db.clone(), 0, 10, None).unwrap();

    let block_1 = ledger_db
        .get::<L2BlockByNumber>(&L2BlockNumber(1))
        .unwrap()
        .expect("Block header should be retained");

    assert_eq!(
        block_1.txs.len(),
        1,
        "Transaction count should be preserved"
    );
    assert!(
        block_1.txs[0].body.is_none(),
        "Transaction body should be pruned"
    );
    assert_eq!(
        block_1.txs[0].hash, [1u8; 32],
        "Transaction hash should be retained"
    );

    assert_eq!(block_1.height, 1);
    assert_eq!(block_1.hash, [1u8; 32]);

    assert!(
        ledger_db.get::<L2BlockByHash>(&[1; 32]).unwrap().is_some(),
        "Block hash mapping should be retained"
    );

    let block_10 = ledger_db
        .get::<L2BlockByNumber>(&L2BlockNumber(10))
        .unwrap()
        .expect("Block header should be retained");
    assert!(
        block_10.txs[0].body.is_none(),
        "Transaction body should be pruned"
    );
    assert_eq!(block_10.height, 10);
    assert!(
        ledger_db.get::<L2BlockByHash>(&[10; 32]).unwrap().is_some(),
        "Block hash mapping should be retained"
    );

    // NOT pruned
    let block_20 = ledger_db
        .get::<L2BlockByNumber>(&L2BlockNumber(20))
        .unwrap()
        .expect("Non-pruned block should exist");

    assert_eq!(block_20.txs.len(), 1);
    assert!(
        block_20.txs[0].body.is_some(),
        "Non-pruned block should have tx body"
    );
    assert!(ledger_db.get::<L2BlockByHash>(&[20; 32]).unwrap().is_some());
}

// Writes raw bytes into the L2 block table.
sov_schema_db::define_schema!(
    RawL2BlockByNumber,
    u64,
    Vec<u8>,
    L2BlockByNumber::COLUMN_FAMILY_NAME
);

impl KeyEncoder<RawL2BlockByNumber> for u64 {
    fn encode_key(&self) -> sov_schema_db::schema::Result<Vec<u8>> {
        Ok(self.to_be_bytes().to_vec())
    }
}

impl KeyDecoder<RawL2BlockByNumber> for u64 {
    fn decode_key(data: &[u8]) -> sov_schema_db::schema::Result<Self> {
        Ok(u64::from_be_bytes(
            data.try_into().map_err(anyhow::Error::from)?,
        ))
    }
}

impl ValueCodec<RawL2BlockByNumber> for Vec<u8> {
    fn encode_value(&self) -> sov_schema_db::schema::Result<Vec<u8>> {
        Ok(self.clone())
    }

    fn decode_value(data: &[u8]) -> sov_schema_db::schema::Result<Self> {
        Ok(data.to_vec())
    }
}

#[test]
fn test_pruning_ledger_db_fails_on_an_undecodable_l2_block() {
    let tmpdir = tempfile::tempdir().unwrap();
    let rocksdb_config = RocksdbConfig::new(tmpdir.path(), None, None);
    let ledger_db = LedgerDB::with_config(&rocksdb_config).unwrap().inner();
    for height in [1, 3] {
        ledger_db
            .put::<L2BlockByNumber>(&L2BlockNumber(height), &l2_block_with_tx_body(height))
            .unwrap();
    }
    ledger_db
        .put::<RawL2BlockByNumber>(&2, &vec![0xff])
        .unwrap();

    // The iterator does not move past a record it cannot decode, so skipping it would never end.
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        sender
            .send(prune_ledger_db(NodeType::FullNode, ledger_db, 0, 3, None))
            .unwrap()
    });
    let result = receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("Pruning should stop at the undecodable block");
    assert!(result.is_err());
}

#[test]
pub fn test_pruning_ledger_db_batch_prover_l2_blocks() {
    let tmpdir = tempfile::tempdir().unwrap();
    let rocksdb_config = RocksdbConfig::new(tmpdir.path(), None, None);
    let ledger_db = LedgerDB::with_config(&rocksdb_config).unwrap().inner();

    for i in 1u64..=20 {
        let l2_block = StoredL2Block {
            height: i,

            hash: [i as u8; 32],
            prev_hash: [(i as u8) - 1; 32],
            txs: vec![StoredTransaction {
                hash: [i as u8; 32],
                body: Some(vec![i as u8; 100]), // 100 bytes per tx
            }],

            state_root: [i as u8; 32],
            signature: vec![],
            tx_merkle_root: [0; 32],
            l1_fee_rate: 0,
            timestamp: i,
        };

        ledger_db
            .put::<L2BlockByNumber>(&L2BlockNumber(i), &l2_block)
            .unwrap();
        ledger_db
            .put::<L2Witness>(&L2BlockNumber(i), &(vec![5; 32], vec![6; 32]))
            .unwrap();
        ledger_db
            .put::<ProverStateDiffs>(&L2BlockNumber(i), &vec![])
            .unwrap();
    }

    assert!(ledger_db
        .get::<L2BlockByNumber>(&L2BlockNumber(1))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<L2BlockByNumber>(&L2BlockNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<L2BlockByNumber>(&L2BlockNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<L2Witness>(&L2BlockNumber(1))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<L2Witness>(&L2BlockNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<L2Witness>(&L2BlockNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<ProverStateDiffs>(&L2BlockNumber(1))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProverStateDiffs>(&L2BlockNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProverStateDiffs>(&L2BlockNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<L2Witness>(&L2BlockNumber(1))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<L2Witness>(&L2BlockNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<L2Witness>(&L2BlockNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<ProverStateDiffs>(&L2BlockNumber(1))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProverStateDiffs>(&L2BlockNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProverStateDiffs>(&L2BlockNumber(20))
        .unwrap()
        .is_some());

    prune_ledger_db(NodeType::BatchProver, ledger_db.clone(), 0, 10, None).unwrap();

    let block_1 = ledger_db
        .get::<L2BlockByNumber>(&L2BlockNumber(1))
        .unwrap()
        .expect("Block header should be retained");

    assert_eq!(
        block_1.txs.len(),
        1,
        "Transaction count should be preserved"
    );
    assert!(
        block_1.txs[0].body.is_none(),
        "Transaction body should be pruned"
    );
    assert_eq!(
        block_1.txs[0].hash, [1u8; 32],
        "Transaction hash should be retained"
    );

    assert_eq!(block_1.height, 1);
    assert_eq!(block_1.hash, [1u8; 32]);

    let block_10 = ledger_db
        .get::<L2BlockByNumber>(&L2BlockNumber(10))
        .unwrap()
        .expect("Block header should be retained");
    assert!(
        block_10.txs[0].body.is_none(),
        "Transaction body should be pruned"
    );
    assert_eq!(block_10.height, 10);

    // NOT pruned
    let block_20 = ledger_db
        .get::<L2BlockByNumber>(&L2BlockNumber(20))
        .unwrap()
        .expect("Non-pruned block should exist");
    assert_eq!(block_20.txs.len(), 1);
    assert!(
        block_20.txs[0].body.is_some(),
        "Non-pruned block should have tx body"
    );

    assert!(ledger_db
        .get::<ProverStateDiffs>(&L2BlockNumber(1))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<ProverStateDiffs>(&L2BlockNumber(10))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<ProverStateDiffs>(&L2BlockNumber(20))
        .unwrap()
        .is_some());
}

fn prepare_slots_data(ledger_db: &DB) {
    for da_slot_height in 2u64..=20 {
        ledger_db
            .put::<L2RangeByL1Height>(
                &SlotNumber(da_slot_height),
                &(
                    L2BlockNumber(da_slot_height - 1),
                    L2BlockNumber(da_slot_height),
                ),
            )
            .unwrap();
        ledger_db
            .put::<CommitmentsByNumber>(&SlotNumber(da_slot_height), &vec![])
            .unwrap();
        ledger_db
            .put::<ProofsBySlotNumber>(&SlotNumber(da_slot_height), &vec![])
            .unwrap();
        ledger_db
            .put::<ProofsBySlotNumberV2>(&SlotNumber(da_slot_height), &vec![])
            .unwrap();
        ledger_db
            .put::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(da_slot_height), &vec![])
            .unwrap();
        ledger_db
            .put::<LightClientProofBySlotNumber>(
                &SlotNumber(da_slot_height),
                &StoredLightClientProof {
                    proof: vec![1; 32],
                    light_client_proof_output: StoredLightClientProofOutput {
                        l2_state_root: [0u8; 32],
                        light_client_proof_method_id: [1u32; 8],
                        latest_da_state: StoredLatestDaState {
                            block_hash: [0; 32],
                            block_height: da_slot_height,
                            total_work: [0; 32],
                            current_target_bits: 0,
                            epoch_start_time: 0,
                            prev_11_timestamps: [0; 11],
                        },
                        last_l2_height: da_slot_height,
                        lcp_state_root: [0; 32],
                        last_sequencer_commitment_index: 1,
                    },
                },
            )
            .unwrap();
        ledger_db
            .put::<SlotByHash>(&[da_slot_height as u8; 32], &SlotNumber(da_slot_height))
            .unwrap();
    }

    assert!(ledger_db
        .get::<L2RangeByL1Height>(&SlotNumber(2))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<L2RangeByL1Height>(&SlotNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<L2RangeByL1Height>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<CommitmentsByNumber>(&SlotNumber(2))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<CommitmentsByNumber>(&SlotNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<CommitmentsByNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<ProofsBySlotNumber>(&SlotNumber(2))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProofsBySlotNumber>(&SlotNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProofsBySlotNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<ProofsBySlotNumberV2>(&SlotNumber(2))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProofsBySlotNumberV2>(&SlotNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProofsBySlotNumberV2>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(2))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<LightClientProofBySlotNumber>(&SlotNumber(2))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<LightClientProofBySlotNumber>(&SlotNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<LightClientProofBySlotNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());
}

#[test]
pub fn test_pruning_ledger_db_fullnode_slots() {
    let tmpdir = tempfile::tempdir().unwrap();
    let rocksdb_config = RocksdbConfig::new(tmpdir.path(), None, None);
    let ledger_db = LedgerDB::with_config(&rocksdb_config).unwrap().inner();

    prepare_slots_data(&ledger_db);

    prune_ledger_db(NodeType::FullNode, ledger_db.clone(), 0, 10, None).unwrap();

    // SHOULD NOT CHANGE
    assert!(ledger_db
        .get::<ProofsBySlotNumber>(&SlotNumber(2))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProofsBySlotNumber>(&SlotNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProofsBySlotNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<ProofsBySlotNumberV2>(&SlotNumber(2))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProofsBySlotNumberV2>(&SlotNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProofsBySlotNumberV2>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<LightClientProofBySlotNumber>(&SlotNumber(2))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<LightClientProofBySlotNumber>(&SlotNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<LightClientProofBySlotNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());

    // SHOULD BE PRUNED UP TO 10
    assert!(ledger_db
        .get::<L2RangeByL1Height>(&SlotNumber(2))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<L2RangeByL1Height>(&SlotNumber(10))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<L2RangeByL1Height>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<CommitmentsByNumber>(&SlotNumber(2))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<CommitmentsByNumber>(&SlotNumber(10))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<CommitmentsByNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(2))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(10))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());
}

#[test]
fn test_pruning_ledger_slots_with_unordered_hashes() {
    let tmpdir = tempfile::tempdir().unwrap();
    let rocksdb_config = RocksdbConfig::new(tmpdir.path(), None, None);
    let ledger_db = LedgerDB::with_config(&rocksdb_config).unwrap().inner();
    prepare_slots_data(&ledger_db);

    let recent_hash = [0; 32];
    let old_hash = [255; 32];
    for (hash, slot) in [(recent_hash, SlotNumber(20)), (old_hash, SlotNumber(2))] {
        ledger_db.put::<SlotByHash>(&hash, &slot).unwrap();
        ledger_db
            .put::<ShortHeaderProofBySlotHash>(&hash, &vec![1])
            .unwrap();
    }

    prune_ledger_db(NodeType::FullNode, ledger_db.clone(), 0, 10, None).unwrap();

    assert_eq!(ledger_db.get::<SlotByHash>(&old_hash).unwrap(), None);
    assert_eq!(
        ledger_db
            .get::<ShortHeaderProofBySlotHash>(&old_hash)
            .unwrap(),
        None
    );
    assert_eq!(
        ledger_db.get::<SlotByHash>(&recent_hash).unwrap(),
        Some(SlotNumber(20))
    );
    assert!(ledger_db
        .get::<ShortHeaderProofBySlotHash>(&recent_hash)
        .unwrap()
        .is_some());
}

#[test]
fn test_pruning_keeps_slot_ranges_until_dependent_tables_are_pruned() {
    use sov_db::schema::tables::LEDGER_TABLES;
    use sov_schema_db::Schema;

    let tmpdir = tempfile::tempdir().unwrap();
    let column_families = LEDGER_TABLES
        .iter()
        .copied()
        .filter(|&name| name != VerifiedBatchProofsBySlotNumber::COLUMN_FAMILY_NAME)
        .map(str::to_owned)
        .collect();
    let config = RocksdbConfig::new(tmpdir.path(), None, Some(column_families));
    let ledger_db = LedgerDB::with_config(&config).unwrap().inner();
    for height in 1..=5 {
        let slot = SlotNumber(height);
        let hash = [height as u8; 32];
        ledger_db
            .put::<L2RangeByL1Height>(&slot, &(L2BlockNumber(height), L2BlockNumber(height)))
            .unwrap();
        ledger_db.put::<SlotByHash>(&hash, &slot).unwrap();
    }

    // Hashes can be pruned in batches before the attempt fails on the missing proof table.
    assert!(prune_ledger_db(NodeType::FullNode, ledger_db.clone(), 0, 5, None).is_err());
    assert_eq!(ledger_db.get::<SlotByHash>(&[1; 32]).unwrap(), None);
    for height in 1..=5 {
        assert!(ledger_db
            .get::<L2RangeByL1Height>(&SlotNumber(height))
            .unwrap()
            .is_some());
    }
    drop(ledger_db);

    let config = RocksdbConfig::new(tmpdir.path(), None, None);
    let ledger_db = LedgerDB::with_config(&config).unwrap().inner();
    ledger_db
        .put::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(5), &vec![])
        .unwrap();
    prune_ledger_db(NodeType::FullNode, ledger_db.clone(), 0, 5, None).unwrap();
    assert_eq!(ledger_db.get::<SlotByHash>(&[5; 32]).unwrap(), None);
    assert!(ledger_db
        .get::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(5))
        .unwrap()
        .is_none());
    assert_eq!(
        ledger_db.get::<L2RangeByL1Height>(&SlotNumber(5)).unwrap(),
        None
    );
}

#[test]
pub fn test_pruning_ledger_db_light_client_slots() {
    let tmpdir = tempfile::tempdir().unwrap();
    let rocksdb_config = RocksdbConfig::new(tmpdir.path(), None, None);
    let ledger_db = LedgerDB::with_config(&rocksdb_config).unwrap().inner();

    prepare_slots_data(&ledger_db);

    prune_ledger_db(NodeType::LightClientProver, ledger_db.clone(), 0, 10, None).unwrap();

    // SHOULD NOT CHANGE
    assert!(ledger_db
        .get::<ProofsBySlotNumber>(&SlotNumber(2))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProofsBySlotNumber>(&SlotNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProofsBySlotNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<ProofsBySlotNumberV2>(&SlotNumber(2))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProofsBySlotNumberV2>(&SlotNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<ProofsBySlotNumberV2>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(2))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());

    // SHOULD BE PRUNED UP TO 10
    assert!(ledger_db
        .get::<L2RangeByL1Height>(&SlotNumber(2))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<L2RangeByL1Height>(&SlotNumber(10))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<L2RangeByL1Height>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<CommitmentsByNumber>(&SlotNumber(2))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<CommitmentsByNumber>(&SlotNumber(10))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<CommitmentsByNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<LightClientProofBySlotNumber>(&SlotNumber(2))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<LightClientProofBySlotNumber>(&SlotNumber(10))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<LightClientProofBySlotNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());
}

#[test]
pub fn test_pruning_ledger_db_batch_prover_slots() {
    let tmpdir = tempfile::tempdir().unwrap();
    let rocksdb_config = RocksdbConfig::new(tmpdir.path(), None, None);
    let ledger_db = LedgerDB::with_config(&rocksdb_config).unwrap().inner();

    prepare_slots_data(&ledger_db);

    prune_ledger_db(NodeType::BatchProver, ledger_db.clone(), 0, 10, None).unwrap();

    // SHOULD NOT CHANGE
    assert!(ledger_db
        .get::<LightClientProofBySlotNumber>(&SlotNumber(2))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<LightClientProofBySlotNumber>(&SlotNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<LightClientProofBySlotNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(2))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(10))
        .unwrap()
        .is_some());
    assert!(ledger_db
        .get::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());

    // SHOULD BE PRUNED UP TO 10
    assert!(ledger_db
        .get::<L2RangeByL1Height>(&SlotNumber(2))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<L2RangeByL1Height>(&SlotNumber(10))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<L2RangeByL1Height>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<CommitmentsByNumber>(&SlotNumber(2))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<CommitmentsByNumber>(&SlotNumber(10))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<CommitmentsByNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<ProofsBySlotNumber>(&SlotNumber(2))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<ProofsBySlotNumber>(&SlotNumber(10))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<ProofsBySlotNumber>(&SlotNumber(20))
        .unwrap()
        .is_some());

    assert!(ledger_db
        .get::<ProofsBySlotNumberV2>(&SlotNumber(2))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<ProofsBySlotNumberV2>(&SlotNumber(10))
        .unwrap()
        .is_none());
    assert!(ledger_db
        .get::<ProofsBySlotNumberV2>(&SlotNumber(20))
        .unwrap()
        .is_some());
}

fn prepare_state_data(state_db: &StateDB) {
    let tree = jmt::Sha256Jmt::new(state_db);
    let key_hash = KeyHash([9u8; 32]);
    let key_preimage = b"state-key".to_vec();

    state_db
        .put_preimages(vec![(key_hash, key_preimage.as_slice())])
        .unwrap();

    for version in 0u64..=20 {
        let (_, tree_update) = tree
            .put_value_set([(key_hash, Some(vec![version as u8; 4]))], version)
            .unwrap();

        state_db.write_node_batch(&tree_update.node_batch).unwrap();
        state_db
            .set_stale_nodes(&tree_update.stale_node_index_batch)
            .unwrap();
    }
}

#[test]
pub fn test_pruning_state_db() {
    let tmpdir = tempfile::tempdir().unwrap();
    let rocksdb_config = RocksdbConfig::new(tmpdir.path(), None, None);

    let state_db = Arc::new(StateDB::setup_schema_db(&rocksdb_config).unwrap());
    let state_writer = StateDB::new(state_db.clone());
    let key_preimage = b"state-key".to_vec();

    prepare_state_data(&state_writer);
    state_db
        .write_schemas(state_writer.freeze().unwrap())
        .unwrap();

    assert!(state_db
        .get::<JmtValues>(&(key_preimage.clone(), 1))
        .unwrap()
        .is_some());
    assert!(state_db
        .get::<JmtValues>(&(key_preimage.clone(), 10))
        .unwrap()
        .is_some());
    assert!(state_db
        .get::<JmtValues>(&(key_preimage.clone(), 11))
        .unwrap()
        .is_some());
    assert!(state_db
        .get::<JmtValues>(&(key_preimage.clone(), 20))
        .unwrap()
        .is_some());

    prune_state_db(state_db.clone(), 10, None).unwrap();

    assert!(state_db
        .get::<JmtValues>(&(key_preimage.clone(), 1))
        .unwrap()
        .is_some());
    assert!(state_db
        .get::<JmtValues>(&(key_preimage.clone(), 10))
        .unwrap()
        .is_none());
    assert!(state_db
        .get::<JmtValues>(&(key_preimage.clone(), 11))
        .unwrap()
        .is_some());
    assert!(state_db
        .get::<JmtValues>(&(key_preimage.clone(), 20))
        .unwrap()
        .is_some());
}

#[test]
fn test_pruning_state_db_skips_missing_nodes_and_preimages() {
    let tmpdir = tempfile::tempdir().unwrap();
    let rocksdb_config = RocksdbConfig::new(tmpdir.path(), None, None);
    let state_db = Arc::new(StateDB::setup_schema_db(&rocksdb_config).unwrap());
    let state_writer = StateDB::new(state_db.clone());
    prepare_state_data(&state_writer);
    state_db
        .write_schemas(state_writer.freeze().unwrap())
        .unwrap();

    let mut indices = state_db.iter::<StaleNodes>().unwrap();
    indices.seek_to_first();
    let stale_node = indices
        .map(|index| index.unwrap().key.node_key)
        .find(|node_key| node_key.version() == 5)
        .unwrap();
    state_db.delete::<JmtNodes>(&stale_node).unwrap();
    state_db.delete::<KeyHashToKey>(&[9; 32]).unwrap();

    prune_state_db(state_db.clone(), 10, None).unwrap();

    assert!(stale_since_versions(&state_db)
        .iter()
        .all(|&version| version > 11));
    // The values cannot be found without the preimage, so they stay.
    assert!(state_db
        .get::<JmtValues>(&(b"state-key".to_vec(), 10))
        .unwrap()
        .is_some());
}

#[test]
fn test_pruning_keeps_values_read_by_retained_versions() {
    let dir = tempfile::tempdir().unwrap();
    let config = RocksdbConfig::new(dir.path(), None, None);
    let db = Arc::new(StateDB::setup_schema_db(&config).unwrap());
    let state = StateDB::new(db.clone());
    let tree = jmt::Sha256Jmt::new(&state);
    let a = KeyHash([1; 32]);
    let b = KeyHash([2; 32]);
    state
        .put_preimages([(a, &b"a"[..]), (b, &b"b"[..])])
        .unwrap();

    for (version, key, value) in [
        (0, a, None),
        (1, a, None),
        (2, a, Some(vec![2])),
        (3, b, Some(vec![3])),
        (4, b, Some(vec![4])),
        (5, a, Some(vec![5])),
    ] {
        let (_, update) = tree.put_value_set([(key, value)], version).unwrap();
        state.write_node_batch(&update.node_batch).unwrap();
        state
            .set_stale_nodes(&update.stale_node_index_batch)
            .unwrap();
    }
    db.write_schemas(state.freeze().unwrap()).unwrap();

    // Inserting B moved A's leaf, but version 4 still uses A's value from version 2.
    prune_state_db(db.clone(), 2, None).unwrap();
    let state = StateDB::new(db.clone());
    let tree = jmt::Sha256Jmt::new(&state);
    assert_eq!(tree.get_with_proof(a, 4).unwrap().0, Some(vec![2]));
    // The stale leaf goes even though its value stays, so later runs do not scan it again.
    assert!(stale_since_versions(&db).iter().all(|&version| version > 3));

    // Once the replacement is inside the cutoff, the old value can be removed.
    prune_state_db(db.clone(), 4, None).unwrap();
    assert_eq!(db.get::<JmtValues>(&(b"a".to_vec(), 2)).unwrap(), None);
    assert_eq!(tree.get_with_proof(a, 5).unwrap().0, Some(vec![5]));
    assert_eq!(stale_since_versions(&db), Vec::<u64>::new());
}

#[test]
fn test_pruning_state_keeps_retained_versions_readable() {
    const LAST_VERSION: u64 = 40;

    let dir = tempfile::tempdir().unwrap();
    let config = RocksdbConfig::new(dir.path(), None, None);
    let db = Arc::new(StateDB::setup_schema_db(&config).unwrap());
    let state = StateDB::new(db.clone());
    let tree = jmt::Sha256Jmt::new(&state);
    // Shared hash prefixes make leaves move down and back up as keys come and go.
    let keys: Vec<_> = [0x10, 0x11, 0x11, 0x20, 0x21, 0x90]
        .into_iter()
        .zip([0x00, 0x00, 0x10, 0x00, 0x00, 0x00])
        .zip(0u8..)
        .map(|((first, second), i)| {
            let mut hash = [i; 32];
            hash[..2].copy_from_slice(&[first, second]);
            (KeyHash(hash), vec![b'k', i])
        })
        .collect();
    state
        .put_preimages(keys.iter().map(|(hash, key)| (*hash, key.as_slice())))
        .unwrap();

    // A fixed xorshift sequence, so a failure can be replayed.
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    // The value of every key at every version.
    let mut history = vec![];
    let mut current = vec![None; keys.len()];
    for version in 0..=LAST_VERSION {
        let mut updated: Vec<_> = (0..keys.len()).filter(|_| random() % 5 == 0).collect();
        if updated.is_empty() {
            updated.push(random() as usize % keys.len());
        }
        let mut updates = vec![];
        for i in updated {
            // Delete about one key in three.
            let value = (random() % 3 != 0).then(|| version.to_be_bytes().to_vec());
            current[i] = value.clone();
            updates.push((keys[i].0, value));
        }
        let (_, update) = tree.put_value_set(updates, version).unwrap();
        state.write_node_batch(&update.node_batch).unwrap();
        state
            .set_stale_nodes(&update.stale_node_index_batch)
            .unwrap();
        history.push(current.clone());
    }
    db.write_schemas(state.freeze().unwrap()).unwrap();

    let state = StateDB::new(db.clone());
    let tree = jmt::Sha256Jmt::new(&state);
    for to_block in [2, 5, 6, 13, 21, 34] {
        prune_state_db(db.clone(), to_block, None).unwrap();
        for version in to_block + 1..=LAST_VERSION {
            for (i, (hash, _)) in keys.iter().enumerate() {
                assert_eq!(
                    tree.get_with_proof(*hash, version).unwrap().0,
                    history[version as usize][i],
                    "key {i} at version {version} after pruning to block {to_block}"
                );
            }
        }
    }

    // Values replaced at or before the last cutoff are gone, apart from genesis values.
    // Tombstones are kept, since no leaf refers to them.
    let mut values = db.iter::<JmtValues>().unwrap();
    values.seek_to_first();
    let values: Vec<_> = values.map(|value| value.unwrap().into_tuple()).collect();
    for pair in values.windows(2) {
        let (((key, version), value), ((next_key, next_version), _)) = (&pair[0], &pair[1]);
        assert!(
            key != next_key || value.is_none() || *version <= 1 || *next_version > 35,
            "value of {key:?} at version {version} was replaced at {next_version}"
        );
    }
}

#[test]
fn test_pruning_after_a_rollback_keeps_nodes_used_by_the_new_chain() {
    let dir = tempfile::tempdir().unwrap();
    let config = RocksdbConfig::new(dir.path(), None, None);
    let db = Arc::new(StateDB::setup_schema_db(&config).unwrap());
    let a = KeyHash([1; 32]);
    let b = KeyHash([2; 32]);
    let state = StateDB::new(db.clone());
    state
        .put_preimages([(a, &b"a"[..]), (b, &b"b"[..])])
        .unwrap();
    db.write_schemas(state.freeze().unwrap()).unwrap();
    let write = |version: u64, keys: &[KeyHash]| {
        let state = StateDB::new(db.clone());
        let tree = jmt::Sha256Jmt::new(&state);
        let updates = keys.iter().map(|key| (*key, Some(vec![version as u8])));
        let (_, update) = tree.put_value_set(updates, version).unwrap();
        state.write_node_batch(&update.node_batch).unwrap();
        state
            .set_stale_nodes(&update.stale_node_index_batch)
            .unwrap();
        db.write_schemas(state.freeze().unwrap()).unwrap();
    };

    for (version, keys) in [
        (0, &[a, b][..]),
        (1, &[a, b]),
        (2, &[a]),
        (3, &[b]),
        (4, &[a]),
    ] {
        write(version, keys);
    }
    // Version 4 replaced A's leaf from version 2. The new chain leaves A unchanged.
    let retained_indexes: Vec<_> = stale_since_versions(&db)
        .into_iter()
        .filter(|&version| version <= 3)
        .collect();
    rollback_state_db(db.clone(), 3).unwrap();
    assert_eq!(stale_since_versions(&db), retained_indexes);
    for version in 4..=6 {
        write(version, &[b]);
    }

    prune_state_db(db.clone(), 4, None).unwrap();
    let state = StateDB::new(db.clone());
    let tree = jmt::Sha256Jmt::new(&state);
    for version in 5..=6 {
        assert_eq!(tree.get_with_proof(a, version).unwrap().0, Some(vec![2]));
        assert_eq!(
            tree.get_with_proof(b, version).unwrap().0,
            Some(vec![version as u8])
        );
    }
}

/// Returns the versions since which the remaining non-genesis nodes are stale.
fn stale_since_versions(db: &DB) -> Vec<u64> {
    let mut indices = db.iter::<StaleNodes>().unwrap();
    indices.seek_to_first();
    indices
        .map(|index| index.unwrap().key)
        .filter(|index| index.node_key.version() != 1)
        .map(|index| index.stale_since_version)
        .collect()
}

fn prepare_native_data(native_db: &NativeDB) {
    for version in 1u64..=20 {
        native_db
            .set_values(
                [(b"E/c/some-bytecode".to_vec(), Some(vec![version as u8]))],
                version,
            )
            .unwrap();
    }

    for block in 1u64..=20 {
        let version = block + 1;
        native_db
            .set_values(
                [(format!("E/blocks/e{block}").into_bytes(), Some(vec![1u8]))],
                version,
            )
            .unwrap();
        native_db
            .set_values(
                [(format!("E/receipts/e{block}").into_bytes(), Some(vec![1u8]))],
                version,
            )
            .unwrap();
        native_db
            .set_values(
                [(
                    format!("E/transactions/e{block}").into_bytes(),
                    Some(vec![1u8]),
                )],
                version,
            )
            .unwrap();
    }
}

#[test]
fn test_pruning_native_db_keeps_entries_read_at_the_cutoff() {
    let tmpdir = tempfile::tempdir().unwrap();
    let rocksdb_config = RocksdbConfig::new(tmpdir.path(), None, None);
    let native_db = Arc::new(NativeDB::setup_schema_db(&rocksdb_config).unwrap());
    let native_writer = NativeDB::new(native_db.clone());
    let blocks_len = b"E/blocks/l".to_vec();
    let transactions_len = b"E/transactions/l".to_vec();
    for (key, version) in [
        (&blocks_len, 1),
        (&transactions_len, 3),
        (&blocks_len, 5),
        (&transactions_len, 8),
        (&blocks_len, 15),
    ] {
        native_writer
            .set_values([(key.clone(), Some(vec![version as u8]))], version)
            .unwrap();
    }
    native_db
        .write_schemas(native_writer.freeze().unwrap())
        .unwrap();

    // Pruning up to block 10 keeps version 11 readable.
    prune_native_db(native_db.clone(), 10, None).unwrap();

    let remaining = |key: &Vec<u8>| {
        [1, 3, 5, 8, 15]
            .into_iter()
            .filter(|&version| {
                native_db
                    .get::<ModuleAccessoryState>(&(key.clone(), version))
                    .unwrap()
                    .is_some()
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(remaining(&blocks_len), [5, 15]);
    assert_eq!(remaining(&transactions_len), [8]);
    let reader = NativeDB::new(native_db.clone());
    assert_eq!(
        reader.get_value_option(&blocks_len, 11).unwrap(),
        Some(vec![5])
    );
    assert_eq!(
        reader.get_value_option(&transactions_len, 11).unwrap(),
        Some(vec![8])
    );
}

#[test]
pub fn test_pruning_native_db() {
    let tmpdir = tempfile::tempdir().unwrap();
    let rocksdb_config = RocksdbConfig::new(tmpdir.path(), None, None);

    let native_db = Arc::new(NativeDB::setup_schema_db(&rocksdb_config).unwrap());
    let native_writer = NativeDB::new(native_db.clone());

    let code_key = b"E/c/some-bytecode".to_vec();
    let block_key_1 = b"E/blocks/e1".to_vec();
    let block_key_10 = b"E/blocks/e10".to_vec();
    let block_key_11 = b"E/blocks/e11".to_vec();
    let receipt_key_10 = b"E/receipts/e10".to_vec();
    let tx_key_10 = b"E/transactions/e10".to_vec();

    prepare_native_data(&native_writer);
    native_db
        .write_schemas(native_writer.freeze().unwrap())
        .unwrap();

    assert!(native_db
        .get::<ModuleAccessoryState>(&(block_key_1.clone(), 2))
        .unwrap()
        .is_some());
    assert!(native_db
        .get::<ModuleAccessoryState>(&(block_key_10.clone(), 11))
        .unwrap()
        .is_some());
    assert!(native_db
        .get::<ModuleAccessoryState>(&(block_key_11.clone(), 12))
        .unwrap()
        .is_some());

    assert!(native_db
        .get::<ModuleAccessoryState>(&(receipt_key_10.clone(), 11))
        .unwrap()
        .is_some());
    assert!(native_db
        .get::<ModuleAccessoryState>(&(tx_key_10.clone(), 11))
        .unwrap()
        .is_some());

    prune_native_db(native_db.clone(), 10, None).unwrap();

    assert!(native_db
        .get::<ModuleAccessoryState>(&(block_key_1.clone(), 2))
        .unwrap()
        .is_none());
    assert!(native_db
        .get::<ModuleAccessoryState>(&(block_key_10.clone(), 11))
        .unwrap()
        .is_none());
    assert!(native_db
        .get::<ModuleAccessoryState>(&(block_key_11.clone(), 12))
        .unwrap()
        .is_some());

    assert!(native_db
        .get::<ModuleAccessoryState>(&(receipt_key_10.clone(), 11))
        .unwrap()
        .is_none());
    assert!(native_db
        .get::<ModuleAccessoryState>(&(tx_key_10.clone(), 11))
        .unwrap()
        .is_none());

    assert!(native_db
        .get::<ModuleAccessoryState>(&(code_key.clone(), 1))
        .unwrap()
        .is_some());
    assert!(native_db
        .get::<ModuleAccessoryState>(&(code_key.clone(), 10))
        .unwrap()
        .is_some());
    assert!(native_db
        .get::<ModuleAccessoryState>(&(code_key.clone(), 20))
        .unwrap()
        .is_some());
}
