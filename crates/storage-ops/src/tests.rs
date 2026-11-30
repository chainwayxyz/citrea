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
    L2RangeByL1Height, L2Witness, LastPrunedBlock, LastPrunedL2Height,
    LightClientProofBySlotNumber, ModuleAccessoryState, ProofsBySlotNumber, ProofsBySlotNumberV2,
    ProverStateDiffs, PruningHeightKey, ShortHeaderProofBySlotHash, SlotByHash, StaleNodes,
    VerifiedBatchProofsBySlotNumber,
};
use sov_db::schema::types::l2_block::{StoredL2Block, StoredTransaction};
use sov_db::schema::types::light_client_proof::{
    StoredLatestDaState, StoredLightClientProof, StoredLightClientProofOutput,
};
use sov_db::schema::types::{L2BlockNumber, SlotNumber};
use sov_db::state_db::StateDB;
use sov_schema_db::schema::{KeyDecoder, KeyEncoder, ValueCodec};
use sov_schema_db::{Schema, DB};
use sov_state::Storage;
use tokio::sync::broadcast;
use tokio::time::Instant;

use crate::pruning::criteria::{Criteria, DistanceCriteria};
use crate::pruning::ledger::prune_ledger_db;
use crate::pruning::native::prune_native_db;
use crate::pruning::service::RetryBackoff;
use crate::pruning::state::prune_state_db;
use crate::pruning::{Pruner, PrunerService, ShutdownCheck};
use crate::rollback::state::rollback_state_db;
use crate::rollback::Rollback;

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
    // Pruning keeps the head.
    ledger_db
        .put::<L2BlockByNumber>(&L2BlockNumber(6), &l2_block_with_tx_body(6))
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

#[tokio::test(flavor = "multi_thread")]
async fn test_pruning_does_not_resume_a_target_at_or_above_the_head() {
    let tmpdir = tempfile::tempdir().unwrap();
    let config = RocksdbConfig::new(tmpdir.path(), None, None);
    let ledger_db = LedgerDB::with_config(&config).unwrap();
    let native_db = Arc::new(NativeDB::setup_schema_db(&config).unwrap());
    let head = 5;
    for height in 1..=head {
        ledger_db
            .inner()
            .put::<L2BlockByNumber>(&L2BlockNumber(height), &l2_block_with_tx_body(height))
            .unwrap();
        // EVM blocks are written at block_number + 1.
        native_db
            .put::<ModuleAccessoryState>(
                &(format!("E/blocks/e{height}").into_bytes(), height + 1),
                &Some(vec![1]),
            )
            .unwrap();
    }
    // A run saved its target before deleting anything, and the chain was then rolled back below
    // it, by a release that did not check for pruning.
    for key in [PruningHeightKey::RpcCutoff, PruningHeightKey::PendingTarget] {
        native_db.put::<LastPrunedL2Height>(&key, &8).unwrap();
    }
    ledger_db.inner().put::<LastPrunedBlock>(&(), &8).unwrap();
    let pruner = Pruner::new(
        PruningConfig { distance: 3 },
        ledger_db.inner(),
        Arc::new(StateDB::setup_schema_db(&config).unwrap()),
        native_db.clone(),
    );

    let error = pruner.prune(NodeType::FullNode, 2, None).await.unwrap_err();
    assert!(error.to_string().contains("head"), "{error:?}");
    let error = pruner
        .prune_below_head(NodeType::FullNode, head)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("head"), "{error:?}");

    let head_block = ledger_db
        .inner()
        .get::<L2BlockByNumber>(&L2BlockNumber(head))
        .unwrap()
        .unwrap();
    assert!(head_block.txs[0].body.is_some());
    assert!(native_db
        .get::<ModuleAccessoryState>(&(format!("E/blocks/e{head}").into_bytes(), head + 1))
        .unwrap()
        .is_some());
    assert_eq!(pruner.pending_target().unwrap(), Some(8));
}

#[tokio::test(flavor = "multi_thread")]
async fn test_rollback_rejects_targets_in_pruned_or_pending_history() {
    type SaveCutoff = fn(&DB, &DB);
    let saved_cutoffs: [(&str, SaveCutoff); 3] = [
        ("finished run", |ledger_db, _| {
            ledger_db.put::<LastPrunedBlock>(&(), &5).unwrap();
        }),
        ("RPC cutoff", |_, native_db| {
            native_db
                .put::<LastPrunedL2Height>(&PruningHeightKey::RpcCutoff, &5)
                .unwrap();
        }),
        ("pending target", |_, native_db| {
            native_db
                .put::<LastPrunedL2Height>(&PruningHeightKey::PendingTarget, &5)
                .unwrap();
        }),
    ];
    for (saved, save_cutoff) in saved_cutoffs {
        let tmpdir = tempfile::tempdir().unwrap();
        let config = RocksdbConfig::new(tmpdir.path(), None, None);
        let ledger_db = LedgerDB::with_config(&config).unwrap();
        let native_db = Arc::new(NativeDB::setup_schema_db(&config).unwrap());
        for height in 1..=10 {
            ledger_db
                .inner()
                .put::<L2BlockByNumber>(&L2BlockNumber(height), &l2_block_with_tx_body(height))
                .unwrap();
        }
        save_cutoff(&ledger_db.inner(), &native_db);
        let rollback = Rollback::new(
            ledger_db.inner(),
            Arc::new(StateDB::setup_schema_db(&config).unwrap()),
            native_db,
        );

        for target in [4, 5] {
            let error = rollback
                .execute(NodeType::FullNode, Some(target), None, None)
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("pruned"),
                "{saved}, target {target}: {error:?}"
            );
            assert_eq!(
                ledger_db.get_head_l2_block_height().unwrap(),
                Some(10),
                "{saved}, target {target}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_pruning_loops_check_for_shutdown_on_the_first_record_and_periodically() {
    /// Returns which of the first `INTERVAL + 1` checks fail.
    fn failed_checks(mut check: ShutdownCheck<'_>) -> Vec<bool> {
        (0..=ShutdownCheck::INTERVAL)
            .map(|_| check.check().is_err())
            .collect()
    }
    assert!(failed_checks(ShutdownCheck::new(None))
        .iter()
        .all(|failed| !failed));

    let task_manager = TaskManager::current();
    let (sender, receiver) = std::sync::mpsc::channel();
    task_manager
        .executor()
        .spawn_with_graceful_shutdown_signal(|shutdown| async move {
            drop(shutdown.clone().await);
            sender
                .send(failed_checks(ShutdownCheck::new(Some(&shutdown))))
                .unwrap();
        });
    task_manager.graceful_shutdown();

    let failed = receiver.recv().unwrap();
    let interval = ShutdownCheck::INTERVAL as usize;
    assert!(failed[0]);
    assert!(failed[1..interval].iter().all(|failed| !failed));
    assert!(failed[interval]);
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
fn test_pruning_ledger_slots_in_numeric_order() {
    let tmpdir = tempfile::tempdir().unwrap();
    let rocksdb_config = RocksdbConfig::new(tmpdir.path(), None, None);
    let ledger_db = LedgerDB::with_config(&rocksdb_config).unwrap().inner();

    // Slot ranges are keyed by borsh, little-endian, slot numbers, so RocksDB stores slot 256
    // before 255, and 255 before 511. Only the ranges of 255 and 256 end at the cutoff.
    let slots = [(255, 1..=5), (256, 6..=10), (511, 11..=20)];
    let hash = |slot: u64| {
        let mut hash = [0; 32];
        hash[..8].copy_from_slice(&slot.to_be_bytes());
        hash
    };
    for (slot, l2_blocks) in slots.clone() {
        let slot_number = SlotNumber(slot);
        ledger_db
            .put::<L2RangeByL1Height>(
                &slot_number,
                &(
                    L2BlockNumber(*l2_blocks.start()),
                    L2BlockNumber(*l2_blocks.end()),
                ),
            )
            .unwrap();
        ledger_db
            .put::<CommitmentsByNumber>(&slot_number, &vec![])
            .unwrap();
        ledger_db
            .put::<SlotByHash>(&hash(slot), &slot_number)
            .unwrap();
        ledger_db
            .put::<ShortHeaderProofBySlotHash>(&hash(slot), &vec![1])
            .unwrap();
        ledger_db
            .put::<VerifiedBatchProofsBySlotNumber>(&slot_number, &vec![])
            .unwrap();
    }

    prune_ledger_db(NodeType::FullNode, ledger_db.clone(), 0, 10, None).unwrap();

    for (slot, l2_blocks) in slots {
        let kept = *l2_blocks.end() > 10;
        let slot_number = SlotNumber(slot);
        let present = [
            ledger_db
                .get::<L2RangeByL1Height>(&slot_number)
                .unwrap()
                .is_some(),
            ledger_db
                .get::<CommitmentsByNumber>(&slot_number)
                .unwrap()
                .is_some(),
            ledger_db.get::<SlotByHash>(&hash(slot)).unwrap().is_some(),
            ledger_db
                .get::<ShortHeaderProofBySlotHash>(&hash(slot))
                .unwrap()
                .is_some(),
            ledger_db
                .get::<VerifiedBatchProofsBySlotNumber>(&slot_number)
                .unwrap()
                .is_some(),
        ];
        assert_eq!(present, [kept; 5], "slot {slot}");
    }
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
fn test_pruning_state_db_removes_values_replaced_by_the_cutoff() {
    let dir = tempfile::tempdir().unwrap();
    let config = RocksdbConfig::new(dir.path(), None, None);
    let db = Arc::new(StateDB::setup_schema_db(&config).unwrap());
    // `None` is a tombstone. "a" is a prefix of "ab", but their values are not adjacent.
    let values: [(&[u8], u64, Option<u8>); 11] = [
        (b"a", 1, Some(1)),
        (b"a", 3, Some(3)),
        (b"a", 5, None),
        (b"a", 8, Some(8)),
        (b"ab", 2, None),
        (b"ab", 4, Some(4)),
        (b"ab", 6, Some(6)),
        (b"b", 7, Some(7)),
        (b"c", 1, Some(1)),
        (b"d", 2, Some(2)),
        (b"d", 9, None),
    ];
    for (key, version, value) in values {
        db.put::<JmtValues>(&(key.to_vec(), version), &value.map(|v| vec![v]))
            .unwrap();
    }

    // Reads at version 6 and later must keep working.
    prune_state_db(db.clone(), 5, None).unwrap();

    let mut remaining = db.iter::<JmtValues>().unwrap();
    remaining.seek_to_first();
    // Storage orders keys by their length prefix first, so compare sorted lists.
    let mut remaining: Vec<_> = remaining.map(|value| value.unwrap().key).collect();
    remaining.sort();
    let expected: Vec<(Vec<u8>, u64)> = [
        // Genesis stays. The tombstone at 5 is the newest at the cutoff and hides 1 and 3.
        (&b"a"[..], 1),
        (b"a", 5),
        (b"a", 8),
        (b"ab", 6),
        (b"b", 7),
        (b"c", 1),
        (b"d", 2),
        (b"d", 9),
    ]
    .into_iter()
    .map(|(key, version)| (key.to_vec(), version))
    .collect();
    assert_eq!(remaining, expected);
}

#[test]
fn test_pruning_state_db_needs_neither_stale_nodes_nor_preimages() {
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
    // Values are pruned by key, so a missing node or preimage does not keep them.
    let value = |version| {
        state_db
            .get::<JmtValues>(&(b"state-key".to_vec(), version))
            .unwrap()
    };
    assert!(value(10).is_none());
    assert!(value(11).is_some());
    assert!(value(1).is_some());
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
    let keys = keys_with_shared_hash_prefixes();
    state
        .put_preimages(keys.iter().map(|(hash, key)| (*hash, key.as_slice())))
        .unwrap();

    let mut random = xorshift(0x2545_f491_4f6c_dd1d);
    // The value of every key at every version.
    let mut history = vec![];
    let mut current = vec![None; keys.len()];
    for version in 0..=LAST_VERSION {
        let mut updated: Vec<_> = (0..keys.len())
            .filter(|_| random().is_multiple_of(5))
            .collect();
        if updated.is_empty() {
            updated.push(random() as usize % keys.len());
        }
        let mut updates = vec![];
        for i in updated {
            // Delete about one key in three.
            let value = (!random().is_multiple_of(3)).then(|| version.to_be_bytes().to_vec());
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

/// Six keys whose hashes share prefixes, so that leaves move down and back up as keys come and
/// go, with their preimages.
fn keys_with_shared_hash_prefixes() -> Vec<(KeyHash, Vec<u8>)> {
    [0x10, 0x11, 0x11, 0x20, 0x21, 0x90]
        .into_iter()
        .zip([0x00, 0x00, 0x10, 0x00, 0x00, 0x00])
        .zip(0u8..)
        .map(|((first, second), i)| {
            let mut hash = [i; 32];
            hash[..2].copy_from_slice(&[first, second]);
            (KeyHash(hash), vec![b'k', i])
        })
        .collect()
}

/// A fixed xorshift sequence, so that a failure can be replayed.
fn xorshift(mut seed: u64) -> impl FnMut() -> u64 {
    move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    }
}

/// Opens a state DB with the preimages of `keys`.
fn state_db_with_preimages(dir: &std::path::Path, keys: &[(KeyHash, Vec<u8>)]) -> Arc<DB> {
    let db = Arc::new(StateDB::setup_schema_db(&RocksdbConfig::new(dir, None, None)).unwrap());
    let state = StateDB::new(db.clone());
    state
        .put_preimages(keys.iter().map(|(hash, key)| (*hash, key.as_slice())))
        .unwrap();
    db.write_schemas(state.freeze().unwrap()).unwrap();
    db
}

/// Writes a version of the state with the given changes.
fn write_state_version(db: &Arc<DB>, version: u64, changes: &[(KeyHash, Option<Vec<u8>>)]) {
    let state = StateDB::new(db.clone());
    let tree = jmt::Sha256Jmt::new(&state);
    let (_, update) = tree.put_value_set(changes.to_vec(), version).unwrap();
    state.write_node_batch(&update.node_batch).unwrap();
    state
        .set_stale_nodes(&update.stale_node_index_batch)
        .unwrap();
    db.write_schemas(state.freeze().unwrap()).unwrap();
}

/// Discards the nodes and values of the state versions after `target` but keeps their stale
/// indexes, which the rollbacks of earlier releases did not delete.
fn discard_state_versions_keeping_stale_indexes(db: &DB, target: u64) {
    db.delete_range_raw::<JmtNodes>(
        (target + 1).to_be_bytes().to_vec(),
        u64::MAX.to_be_bytes().to_vec(),
    )
    .unwrap();
    let mut values = db.iter::<JmtValues>().unwrap();
    values.seek_to_first();
    for value in values {
        let (key, version) = value.unwrap().key;
        if version > target {
            db.delete::<JmtValues>(&(key, version)).unwrap();
        }
    }
}

/// Returns the keys of the stored JMT nodes.
fn stored_node_keys(db: &DB) -> Vec<jmt::storage::NodeKey> {
    let mut nodes = db.iter::<JmtNodes>().unwrap();
    nodes.seek_to_first();
    nodes.map(|node| node.unwrap().key).collect()
}

/// Asserts that two state DBs store the same JMT nodes.
fn assert_same_nodes(actual: &DB, expected: &DB, context: &str) {
    let (actual, expected) = (stored_node_keys(actual), stored_node_keys(expected));
    let missing: Vec<_> = expected
        .iter()
        .filter(|key| !actual.contains(key))
        .collect();
    let extra: Vec<_> = actual
        .iter()
        .filter(|key| !expected.contains(key))
        .collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "{context}: missing nodes {missing:?}, extra nodes {extra:?}"
    );
}

#[test]
fn test_pruning_deletes_the_nodes_of_a_removed_path() {
    let dir = tempfile::tempdir().unwrap();
    let keys = keys_with_shared_hash_prefixes();
    let db = state_db_with_preimages(dir.path(), &keys);
    // The hashes of keys 1 and 2 share their first two nibbles, so the tree holds them below a
    // chain of internal nodes. Deleting key 1 moves key 2 up and removes the chain, so the
    // version that does it copies neither the chain nor the parents of the two old leaves.
    let (one, two, other) = (keys[1].0, keys[2].0, keys[5].0);
    write_state_version(&db, 0, &[(one, Some(vec![0])), (two, Some(vec![0]))]);
    write_state_version(&db, 1, &[(other, Some(vec![1]))]);
    write_state_version(&db, 2, &[(one, None)]);
    write_state_version(&db, 3, &[(other, Some(vec![3]))]);

    prune_state_db(db.clone(), 1, None).unwrap();

    let remaining: Vec<_> = stored_node_keys(&db)
        .into_iter()
        .filter(|key| key.version() == 0)
        .collect();
    assert!(remaining.is_empty(), "kept stale nodes {remaining:?}");
    let state = StateDB::new(db.clone());
    let tree = jmt::Sha256Jmt::new(&state);
    for version in 2..=3 {
        assert_eq!(tree.get_with_proof(one, version).unwrap().0, None);
        assert_eq!(tree.get_with_proof(two, version).unwrap().0, Some(vec![0]));
    }
}

#[test]
fn test_pruning_keeps_nodes_that_stale_indexes_of_discarded_versions_name() {
    let dir = tempfile::tempdir().unwrap();
    let a = KeyHash([1; 32]);
    let b = KeyHash([2; 32]);
    let db = state_db_with_preimages(dir.path(), &[(a, b"a".to_vec()), (b, b"b".to_vec())]);
    let write = |version: u64, keys: &[KeyHash]| {
        let changes: Vec<_> = keys
            .iter()
            .map(|key| (*key, Some(vec![version as u8])))
            .collect();
        write_state_version(&db, version, &changes);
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
    // Version 4 marked A's leaf from version 2 as stale. The new chain leaves A unchanged.
    discard_state_versions_keeping_stale_indexes(&db, 3);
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
    // The index goes with the run, so later runs do not check it again.
    assert!(stale_since_versions(&db).iter().all(|&version| version > 5));
}

#[test]
fn test_pruning_after_a_rollback_that_kept_stale_indexes_deletes_what_pruning_a_clean_chain_does() {
    const TARGET: u64 = 12;
    const LAST_DISCARDED: u64 = 24;
    const LAST_VERSION: u64 = 40;

    let keys = keys_with_shared_hash_prefixes();
    let mut random = xorshift(0x9e37_79b9_7f4a_7c15);
    // Every version changes the tree: it writes a new value and deletes only existing keys, so
    // that each one replaces the root. Each other key changes with a chance of one in `odds`.
    let mut changes = |version: u64, present: &mut Vec<bool>, odds: u64| {
        let written = random() as usize % keys.len();
        let value = version.to_be_bytes().to_vec();
        let mut updates = vec![(keys[written].0, Some(value.clone()))];
        present[written] = true;
        for i in (0..keys.len()).filter(|&i| i != written) {
            if !random().is_multiple_of(odds) {
                continue;
            }
            let delete = present[i] && random().is_multiple_of(2);
            present[i] = !delete;
            updates.push((keys[i].0, (!delete).then(|| value.clone())));
        }
        updates
    };
    let mut present = vec![false; keys.len()];
    let shared: Vec<_> = (0..=TARGET).map(|v| changes(v, &mut present, 4)).collect();
    // The discarded versions mark most nodes as stale, and the replayed ones keep using them.
    let mut discarded_present = present.clone();
    let discarded: Vec<_> = (TARGET + 1..=LAST_DISCARDED)
        .map(|v| changes(v, &mut discarded_present, 1))
        .collect();
    let replayed: Vec<_> = (TARGET + 1..=LAST_VERSION)
        .map(|v| changes(v, &mut present, 8))
        .collect();
    let chain: Vec<_> = shared.iter().chain(&replayed).collect();

    let clean_dir = tempfile::tempdir().unwrap();
    let clean = state_db_with_preimages(clean_dir.path(), &keys);
    for (version, changes) in (0..).zip(&chain) {
        write_state_version(&clean, version, changes);
    }
    let rolled_back_dir = tempfile::tempdir().unwrap();
    let rolled_back = state_db_with_preimages(rolled_back_dir.path(), &keys);
    for (version, changes) in (0..).zip(shared.iter().chain(&discarded)) {
        write_state_version(&rolled_back, version, changes);
    }
    discard_state_versions_keeping_stale_indexes(&rolled_back, TARGET);
    for (version, changes) in (TARGET + 1..).zip(&replayed) {
        write_state_version(&rolled_back, version, changes);
    }
    assert_same_nodes(&rolled_back, &clean, "before pruning");

    let state = StateDB::new(rolled_back.clone());
    let tree = jmt::Sha256Jmt::new(&state);
    let mut values = vec![None; keys.len()];
    let mut history = vec![];
    for changes in &chain {
        for (hash, value) in changes.iter() {
            let i = keys.iter().position(|(key, _)| key == hash).unwrap();
            values[i] = value.clone();
        }
        history.push(values.clone());
    }
    for to_block in [3, 9, 13, 17, 22, 30, 34] {
        // Every index of the clean chain is right, so its nodes at the cutoff must all go.
        let mut stale = clean.iter::<StaleNodes>().unwrap();
        stale.seek_to_first();
        let stale: Vec<_> = stale
            .map(|index| index.unwrap().key)
            .filter(|index| index.stale_since_version <= to_block + 1)
            .filter(|index| index.node_key.version() != 1)
            .map(|index| index.node_key)
            .collect();
        prune_state_db(clean.clone(), to_block, None).unwrap();
        let clean_nodes = stored_node_keys(&clean);
        let kept: Vec<_> = stale
            .iter()
            .filter(|key| clean_nodes.contains(key))
            .collect();
        assert!(
            kept.is_empty(),
            "pruning to block {to_block} kept stale nodes {kept:?}"
        );
        prune_state_db(rolled_back.clone(), to_block, None).unwrap();

        // The discarded indexes keep no stale node and remove no node in use.
        assert_same_nodes(
            &rolled_back,
            &clean,
            &format!("after pruning to block {to_block}"),
        );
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
}

/// Opens a state DB with versions 0 to 4 of one key and, after its current stale indexes, a
/// stale index as releases before v2.2.0 stored them. Returns the legacy index's key.
fn state_db_with_a_legacy_stale_index() -> (tempfile::TempDir, Arc<DB>, Vec<u8>) {
    let dir = tempfile::tempdir().unwrap();
    let config = RocksdbConfig::new(dir.path(), None, None);
    let db = Arc::new(StateDB::setup_schema_db(&config).unwrap());
    let key = KeyHash([1; 32]);
    let state = StateDB::new(db.clone());
    state.put_preimages([(key, &b"key"[..])]).unwrap();
    db.write_schemas(state.freeze().unwrap()).unwrap();
    for version in 0..=4 {
        let state = StateDB::new(db.clone());
        let tree = jmt::Sha256Jmt::new(&state);
        let (_, update) = tree
            .put_value_set([(key, Some(vec![version as u8]))], version)
            .unwrap();
        state.write_node_batch(&update.node_batch).unwrap();
        state
            .set_stale_nodes(&update.stale_node_index_batch)
            .unwrap();
        db.write_schemas(state.freeze().unwrap()).unwrap();
    }

    // Releases before v2.2.0 stored stale indexes with borsh, which encodes their versions
    // little-endian. Such a key orders after every current one and does not decode as one.
    let index = decode_stale_index(&stored_stale_keys(&db)[0]);
    let legacy_key = borsh::to_vec(&index).unwrap();
    let stale_nodes = db.get_cf_handle(StaleNodes::COLUMN_FAMILY_NAME).unwrap();
    db.put_cf(stale_nodes, &legacy_key, &[]).unwrap();
    assert_eq!(stored_stale_keys(&db).last(), Some(&legacy_key));
    (dir, db, legacy_key)
}

fn stored_stale_keys(db: &DB) -> Vec<Vec<u8>> {
    let stale_nodes = db.get_cf_handle(StaleNodes::COLUMN_FAMILY_NAME).unwrap();
    db.iter_cf(stale_nodes, None)
        .map(|record| record.unwrap().0.into_vec())
        .collect()
}

fn decode_stale_index(key: &[u8]) -> jmt::storage::StaleNodeIndex {
    <jmt::storage::StaleNodeIndex as KeyDecoder<StaleNodes>>::decode_key(key).unwrap()
}

#[test]
fn test_rollback_with_stale_indexes_of_releases_before_v2_2_0() {
    let (_dir, db, legacy_key) = state_db_with_a_legacy_stale_index();
    let current = |db: &DB| -> Vec<_> {
        stored_stale_keys(db)
            .into_iter()
            .filter(|key| *key != legacy_key)
            .map(|key| decode_stale_index(&key))
            .collect()
    };
    let retained: Vec<_> = current(&db)
        .into_iter()
        .filter(|index| index.stale_since_version <= 3)
        .collect();
    assert!(!retained.is_empty());

    rollback_state_db(db.clone(), 3).unwrap();

    assert_eq!(current(&db), retained);
}

#[test]
fn test_pruning_stops_before_stale_indexes_of_releases_before_v2_2_0() {
    let (_dir, db, legacy_key) = state_db_with_a_legacy_stale_index();
    let is_genesis = |key: &Vec<u8>| decode_stale_index(key).node_key.version() == 1;
    let keys = stored_stale_keys(&db);
    assert!(keys[..keys.len() - 1].iter().any(|key| !is_genesis(key)));

    // Every current index is stale at the cutoff, so nothing in them ends the scan.
    prune_state_db(db.clone(), 10, None).unwrap();

    // Only the indexes of genesis nodes, which pruning keeps, and the legacy index remain.
    let keys = stored_stale_keys(&db);
    let (last, current) = keys.split_last().unwrap();
    assert_eq!(*last, legacy_key);
    assert!(current.iter().all(is_genesis));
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
