use std::collections::BTreeSet;
use std::ops::RangeInclusive;
use std::sync::Arc;

use citrea_common::NodeType;
use jmt::storage::{StaleNodeIndex, TreeWriter};
use jmt::KeyHash;
use sov_db::ledger_db::{BatchProverLedgerOps, LedgerDB, NodeLedgerOps, SharedLedgerOps};
use sov_db::native_db::NativeDB;
use sov_db::rocks_db_config::RocksdbConfig;
use sov_db::schema::tables::{
    CommitmentIndicesByL1, CommitmentsByNumber, JmtNodes, JobIdOfCommitment, L2RangeByL1Height,
    L2StatusHeights, LastPrunedBlock, LightClientProofBySlotNumber, ModuleAccessoryState,
    ProverLastScannedSlot, ProvingSessionInfoBySlotNumber, ShortHeaderProofBySlotHash, SlotByHash,
    StaleNodes, VerifiedBatchProofsBySlotNumber, BATCH_PROVER_LEDGER_TABLES, STATE_TABLES,
};
use sov_db::schema::types::batch_proof::{StoredBatchProofOutput, StoredVerifiedProof};
use sov_db::schema::types::light_client_proof::{
    StoredLatestDaState, StoredLightClientProof, StoredLightClientProofOutput,
};
use sov_db::schema::types::{L2BlockNumber, L2HeightAndIndex, L2HeightStatus, SlotNumber};
use sov_db::state_db::StateDB;
use sov_rollup_interface::da::SequencerCommitment;
use sov_rollup_interface::zk::batch_proof::output::v3::BatchProofCircuitOutputV3;
use sov_rollup_interface::zk::{ProvingSessionInfo, Sp1ExecutionStats};
use sov_schema_db::schema::{KeyCodec, KeyDecoder, KeyEncoder};
use sov_schema_db::{Schema, SchemaBatch, DB};
use tempfile::TempDir;
use uuid::Uuid;

use super::node::batch_prover::BatchProverLedgerRollback;
use super::types::{LedgerNodeRollback, RollbackContext};
use super::Rollback;
use crate::pruning::state::prune_state_db;

/// A JMT write: the key hash, its preimage, and the new value (`None` deletes the key).
type StateWrite<'a> = (KeyHash, &'a [u8], Option<&'a [u8]>);

struct TestDbs {
    ledger_db: LedgerDB,
    ledger: Arc<DB>,
    state: Arc<DB>,
    native: Arc<DB>,
    // Fields drop in declaration order, so the directory goes after the databases close.
    dir: TempDir,
}

impl TestDbs {
    fn open() -> Self {
        Self::open_with_ledger_tables(None)
    }

    fn open_with_ledger_tables(ledger_tables: Option<&[&str]>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ledger_tables =
            ledger_tables.map(|tables| tables.iter().map(|t| t.to_string()).collect());
        let config = RocksdbConfig::new(dir.path(), None, ledger_tables);

        let ledger_db = LedgerDB::with_config(&config).unwrap();
        Self {
            ledger: ledger_db.inner(),
            ledger_db,
            state: Arc::new(StateDB::setup_schema_db(&config).unwrap()),
            native: Arc::new(NativeDB::setup_schema_db(&config).unwrap()),
            dir,
        }
    }

    fn rollback(&self) -> Rollback {
        Rollback::new(self.ledger.clone(), self.state.clone(), self.native.clone())
    }

    /// Commits `writes` as JMT `version`, the way `ProverStorage` commits a state update.
    fn commit_state_version(&self, version: u64, writes: &[StateWrite]) {
        let state = StateDB::new(self.state.clone());
        state
            .put_preimages(writes.iter().map(|(key_hash, key, _)| (*key_hash, *key)))
            .unwrap();

        let (_, update) = jmt::Sha256Jmt::new(&state)
            .put_value_set(
                writes
                    .iter()
                    .map(|(key_hash, _, value)| (*key_hash, value.map(<[u8]>::to_vec))),
                version,
            )
            .unwrap();
        state.write_node_batch(&update.node_batch).unwrap();
        state
            .set_stale_nodes(&update.stale_node_index_batch)
            .unwrap();

        self.state.write_schemas(state.freeze().unwrap()).unwrap();
    }

    fn last_state_version(&self) -> u64 {
        StateDB::new(self.state.clone()).next_version() - 1
    }

    fn state_root(&self, version: u64) -> [u8; 32] {
        jmt::Sha256Jmt::new(&StateDB::new(self.state.clone()))
            .get_root_hash(version)
            .unwrap()
            .0
    }

    fn commit_light_client_state_through(&self, last_version: u64) {
        self.commit_state_version(0, &[]);
        for version in 1..=last_version {
            let value = version.to_be_bytes();
            self.commit_state_version(version, &[(KeyHash([1; 32]), b"key", Some(&value))]);
        }
    }

    /// Stores the proof of L1 block `slot`, which commits to the state version the light-client
    /// prover committed for the block.
    fn put_light_client_proof(&self, slot: u64, initial_da_height: u64) {
        let mut proof = light_client_proof(slot);
        proof.light_client_proof_output.lcp_state_root =
            self.state_root(slot - initial_da_height + 1);
        self.ledger
            .put::<LightClientProofBySlotNumber>(&SlotNumber(slot), &proof)
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_rollback_reports_every_failure_and_writes_nothing() {
    // The full node ledger rollback reads `L2BlockByNumber`, which this ledger does not have.
    let dbs = TestDbs::open_with_ledger_tables(Some(&[
        LastPrunedBlock::table_name(),
        ProverLastScannedSlot::table_name(),
    ]));
    dbs.commit_light_client_state_through(12);
    put_malformed_native_key(&dbs.native);

    let err = dbs
        .rollback()
        .execute(NodeType::FullNode, Some(9), None, None)
        .await
        .expect_err("ledger rollback failure must be reported");

    let err = err.to_string();
    assert!(err.contains("ledger"), "{err}");
    assert!(err.contains("native"), "{err}");
    // The state rollback alone would succeed, but rolling back the state without the ledger
    // would leave the node unable to start.
    assert_eq!(dbs.last_state_version(), 12);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_rollback_of_empty_dbs_is_noop() {
    let dbs = TestDbs::open();

    dbs.rollback()
        .execute(NodeType::FullNode, Some(5), None, Some(1))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_rollback_to_max_l2_heights_preserves_stale_indices() {
    let dbs = TestDbs::open();
    dbs.commit_light_client_state_through(2);

    let stale_indices = || {
        let mut iter = dbs.state.iter::<StaleNodes>().unwrap();
        iter.seek_to_first();
        iter.map(|record| record.unwrap().key).collect::<Vec<_>>()
    };
    let expected = stale_indices();
    assert!(!expected.is_empty());

    for l2_target in [u64::MAX - 1, u64::MAX] {
        dbs.rollback()
            .execute(NodeType::FullNode, Some(l2_target), None, None)
            .await
            .unwrap();
        assert_eq!(stale_indices(), expected);
        assert_eq!(dbs.last_state_version(), 2);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_rollback_rejects_l1_target_above_last_scanned_slot() {
    for node_type in [
        NodeType::FullNode,
        NodeType::BatchProver,
        NodeType::LightClientProver,
    ] {
        let dbs = TestDbs::open();
        dbs.ledger
            .put::<ProverLastScannedSlot>(&(), &SlotNumber(10))
            .unwrap();

        dbs.rollback()
            .with_light_client_initial_da_height(1)
            .execute(node_type, None, Some(20), None)
            .await
            .expect_err("rolling back to an unscanned L1 height must fail");

        // Moving the last scanned slot forward would make the node skip L1 blocks.
        assert_eq!(
            dbs.ledger.get::<ProverLastScannedSlot>(&()).unwrap(),
            Some(SlotNumber(10)),
            "{node_type:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_rollback_rejects_l2_target_below_last_pruned_block() {
    for node_type in [
        NodeType::Sequencer,
        NodeType::FullNode,
        NodeType::BatchProver,
    ] {
        let dbs = TestDbs::open();
        dbs.ledger.put::<LastPrunedBlock>(&(), &10).unwrap();

        // Pruning up to L2 block 10 keeps the state of block 10 and later intact only.
        dbs.rollback()
            .execute(node_type, Some(9), None, None)
            .await
            .expect_err("rolling back into pruned state must fail");

        dbs.rollback()
            .execute(node_type, Some(10), None, None)
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_light_client_prover_rollback_maps_l1_target_to_state_version() {
    for initial_da_height in [1, 101] {
        let dbs = TestDbs::open();

        // The prover committed version 11 before it could advance the ledger cursor past
        // the tenth block.
        dbs.commit_light_client_state_through(11);
        let last_scanned_l1_height = initial_da_height + 9;
        let l1_target = last_scanned_l1_height - 1;
        for slot in l1_target..=last_scanned_l1_height {
            dbs.put_light_client_proof(slot, initial_da_height);
        }
        dbs.ledger
            .put::<ProverLastScannedSlot>(&(), &SlotNumber(last_scanned_l1_height))
            .unwrap();

        dbs.rollback()
            .with_light_client_initial_da_height(initial_da_height)
            .execute(NodeType::LightClientProver, None, Some(l1_target), None)
            .await
            .unwrap();

        assert_eq!(
            dbs.last_state_version(),
            9,
            "initial DA height {initial_da_height}"
        );
        assert!(dbs
            .ledger
            .get::<LightClientProofBySlotNumber>(&SlotNumber(l1_target))
            .unwrap()
            .is_some());
        assert!(dbs
            .ledger
            .get::<LightClientProofBySlotNumber>(&SlotNumber(last_scanned_l1_height))
            .unwrap()
            .is_none());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_light_client_prover_rollback_rejects_wrong_initial_da_height() {
    const INITIAL_DA_HEIGHT: u64 = 150;
    const LAST_SCANNED_L1_HEIGHT: u64 = 180;
    const LAST_VERSION: u64 = LAST_SCANNED_L1_HEIGHT - INITIAL_DA_HEIGHT + 1;

    let open_prover_dbs = || {
        let dbs = TestDbs::open();
        dbs.commit_light_client_state_through(LAST_VERSION);
        for slot in INITIAL_DA_HEIGHT..=LAST_SCANNED_L1_HEIGHT {
            dbs.put_light_client_proof(slot, INITIAL_DA_HEIGHT);
        }
        dbs.ledger
            .put::<ProverLastScannedSlot>(&(), &SlotNumber(LAST_SCANNED_L1_HEIGHT))
            .unwrap();
        dbs
    };

    for (initial_da_height, l1_target) in [
        // Too low: the target maps to a later version than the one committed for it.
        (140, 170),
        // Too low, with a target before the real initial height.
        (140, 145),
        // Too low, with the target right before it, which maps to the empty tree.
        (140, 139),
        // Too high: the target maps to an earlier version.
        (155, 170),
        // Too high, with the target right before it, which maps to the empty tree.
        (171, 170),
    ] {
        let dbs = open_prover_dbs();

        dbs.rollback()
            .with_light_client_initial_da_height(initial_da_height)
            .execute(NodeType::LightClientProver, None, Some(l1_target), None)
            .await
            .expect_err("a wrong initial DA height must be rejected");

        let case = format!("initial DA height {initial_da_height}, L1 target {l1_target}");
        assert_eq!(dbs.last_state_version(), LAST_VERSION, "{case}");
        assert_eq!(
            dbs.ledger.get::<ProverLastScannedSlot>(&()).unwrap(),
            Some(SlotNumber(LAST_SCANNED_L1_HEIGHT)),
            "{case}"
        );
    }

    let dbs = open_prover_dbs();
    dbs.rollback()
        .with_light_client_initial_da_height(INITIAL_DA_HEIGHT)
        .execute(NodeType::LightClientProver, None, Some(170), None)
        .await
        .unwrap();
    assert_eq!(dbs.last_state_version(), 170 - INITIAL_DA_HEIGHT + 1);

    let dbs = open_prover_dbs();
    dbs.rollback()
        .with_light_client_initial_da_height(INITIAL_DA_HEIGHT)
        .execute(
            NodeType::LightClientProver,
            None,
            Some(INITIAL_DA_HEIGHT - 1),
            None,
        )
        .await
        .unwrap();
    assert_eq!(dbs.last_state_version(), 0);
    assert_eq!(
        dbs.ledger.get::<ProverLastScannedSlot>(&()).unwrap(),
        Some(SlotNumber(INITIAL_DA_HEIGHT - 1))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_rollback_without_last_scanned_slot_keeps_it_unset() {
    for node_type in [NodeType::FullNode, NodeType::BatchProver] {
        let dbs = TestDbs::open();
        // The node stopped while it processed its first L1 block, before it saved its last
        // scanned L1 height.
        dbs.ledger
            .put::<SlotByHash>(&slot_hash(L1_TARGET), &SlotNumber(L1_TARGET))
            .unwrap();

        dbs.rollback()
            .execute(node_type, None, Some(0), None)
            .await
            .unwrap();

        // The node keeps scanning from its configured start height instead of L1 block 1.
        assert_eq!(
            dbs.ledger.get::<ProverLastScannedSlot>(&()).unwrap(),
            None,
            "{node_type:?}"
        );
        assert!(
            dbs.ledger
                .get::<SlotByHash>(&slot_hash(L1_TARGET))
                .unwrap()
                .is_none(),
            "{node_type:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_light_client_prover_rollback_before_saving_first_l1_cursor() {
    let dbs = TestDbs::open();
    dbs.commit_light_client_state_through(1);

    dbs.rollback()
        .with_light_client_initial_da_height(101)
        .execute(NodeType::LightClientProver, None, Some(100), None)
        .await
        .unwrap();

    assert_eq!(dbs.last_state_version(), 0);
    // The prover keeps starting at its configured initial DA height, even if the one passed to
    // the rollback was wrong.
    assert_eq!(dbs.ledger.get::<ProverLastScannedSlot>(&()).unwrap(), None);
}

/// Slots on both sides of 256, where the little-endian key order of the slot-keyed ledger tables
/// stops matching the numeric order.
const SLOTS: RangeInclusive<u64> = 1..=300;
const L1_TARGET: u64 = 100;

fn slot_hash(slot: u64) -> [u8; 32] {
    let mut hash = [0; 32];
    hash[..8].copy_from_slice(&slot.to_be_bytes());
    hash
}

fn light_client_proof(slot: u64) -> StoredLightClientProof {
    StoredLightClientProof {
        proof: vec![1; 32],
        light_client_proof_output: StoredLightClientProofOutput {
            l2_state_root: [0; 32],
            light_client_proof_method_id: [1; 8],
            latest_da_state: StoredLatestDaState {
                block_hash: slot_hash(slot),
                block_height: slot,
                total_work: [0; 32],
                current_target_bits: 0,
                epoch_start_time: 0,
                prev_11_timestamps: [0; 11],
            },
            last_l2_height: slot,
            lcp_state_root: [0; 32],
            last_sequencer_commitment_index: 1,
        },
    }
}

/// Asserts that `T` keeps the slots up to `L1_TARGET` and nothing above it.
fn assert_slots_rolled_back<T>(ledger: &DB)
where
    T: Schema<Key = SlotNumber>,
    SlotNumber: KeyCodec<T>,
{
    for slot in SLOTS {
        assert_eq!(
            ledger.get::<T>(&SlotNumber(slot)).unwrap().is_some(),
            slot <= L1_TARGET,
            "{} slot {slot}",
            T::COLUMN_FAMILY_NAME
        );
    }
}

fn assert_slot_hashes_rolled_back(ledger: &DB) {
    for slot in SLOTS {
        let hash = slot_hash(slot);
        let kept = slot <= L1_TARGET;
        assert_eq!(
            ledger.get::<SlotByHash>(&hash).unwrap().is_some(),
            kept,
            "SlotByHash slot {slot}"
        );
        assert_eq!(
            ledger
                .get::<ShortHeaderProofBySlotHash>(&hash)
                .unwrap()
                .is_some(),
            kept,
            "ShortHeaderProofBySlotHash slot {slot}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_sequencer_rollback_deletes_every_slot_above_target() {
    // The sequencer can have committed L2 blocks even if the later marker write failed.
    for last_scanned in [None, Some(SlotNumber(L1_TARGET - 1))] {
        let dbs = TestDbs::open();
        for slot in SLOTS {
            dbs.ledger
                .put::<CommitmentsByNumber>(&SlotNumber(slot), &vec![])
                .unwrap();
            dbs.ledger
                .put::<L2RangeByL1Height>(
                    &SlotNumber(slot),
                    &(L2BlockNumber(slot), L2BlockNumber(slot)),
                )
                .unwrap();
        }
        if let Some(last_scanned) = last_scanned {
            dbs.ledger
                .put::<ProverLastScannedSlot>(&(), &last_scanned)
                .unwrap();
        }

        dbs.rollback()
            .execute(NodeType::Sequencer, None, Some(L1_TARGET), None)
            .await
            .unwrap();

        assert_slots_rolled_back::<CommitmentsByNumber>(&dbs.ledger);
        assert_slots_rolled_back::<L2RangeByL1Height>(&dbs.ledger);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_batch_prover_rollback_deletes_every_slot_above_target() {
    let dbs = TestDbs::open();
    for slot in SLOTS {
        // Only some L1 blocks carry sequencer commitments, but every scanned block is indexed.
        if slot % 50 == 0 {
            dbs.ledger
                .put::<CommitmentIndicesByL1>(&SlotNumber(slot), &vec![slot as u32])
                .unwrap();
        }
        dbs.ledger
            .put::<SlotByHash>(&slot_hash(slot), &SlotNumber(slot))
            .unwrap();
        dbs.ledger
            .put::<ShortHeaderProofBySlotHash>(&slot_hash(slot), &vec![1])
            .unwrap();
    }
    dbs.ledger
        .put::<ProverLastScannedSlot>(&(), &SlotNumber(*SLOTS.end()))
        .unwrap();

    dbs.rollback()
        .execute(NodeType::BatchProver, None, Some(L1_TARGET), None)
        .await
        .unwrap();

    for slot in SLOTS.filter(|slot| slot % 50 == 0) {
        assert_eq!(
            dbs.ledger
                .get::<CommitmentIndicesByL1>(&SlotNumber(slot))
                .unwrap()
                .is_some(),
            slot <= L1_TARGET,
            "CommitmentIndicesByL1 slot {slot}"
        );
    }
    assert_slot_hashes_rolled_back(&dbs.ledger);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_full_node_rollback_deletes_rows_of_the_block_in_progress() {
    let dbs = TestDbs::open();
    // The node processed L1 block 120 and stopped on block 121 after it wrote the block's rows,
    // before it saved 121 as its last scanned L1 height.
    for slot in [L1_TARGET, 120, 121] {
        dbs.ledger
            .put::<CommitmentsByNumber>(&SlotNumber(slot), &vec![])
            .unwrap();
        dbs.ledger
            .put::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(slot), &vec![])
            .unwrap();
        dbs.ledger
            .put::<L2RangeByL1Height>(
                &SlotNumber(slot),
                &(L2BlockNumber(slot), L2BlockNumber(slot)),
            )
            .unwrap();
        for status in [L2HeightStatus::Committed, L2HeightStatus::Proven] {
            dbs.ledger
                .put::<L2StatusHeights>(&(status, slot), &l2_height_and_index(slot))
                .unwrap();
        }
    }
    dbs.ledger
        .put::<ProverLastScannedSlot>(&(), &SlotNumber(120))
        .unwrap();

    dbs.rollback()
        .execute(NodeType::FullNode, None, Some(L1_TARGET), None)
        .await
        .unwrap();

    for slot in [120, 121] {
        let slot_number = SlotNumber(slot);
        assert!(dbs
            .ledger
            .get::<CommitmentsByNumber>(&slot_number)
            .unwrap()
            .is_none());
        assert!(dbs
            .ledger
            .get::<VerifiedBatchProofsBySlotNumber>(&slot_number)
            .unwrap()
            .is_none());
        assert!(dbs
            .ledger
            .get::<L2RangeByL1Height>(&slot_number)
            .unwrap()
            .is_none());
    }
    // The node reads its committed and proven heights from the status row with the highest L1
    // height, which must not be one of the discarded L1 blocks.
    for status in [L2HeightStatus::Committed, L2HeightStatus::Proven] {
        assert_eq!(
            dbs.ledger_db
                .get_highest_l2_height_for_status(status, None)
                .unwrap(),
            Some(l2_height_and_index(L1_TARGET)),
            "{status:?}"
        );
    }
}

fn l2_height_and_index(slot: u64) -> L2HeightAndIndex {
    L2HeightAndIndex {
        height: slot,
        commitment_index: slot as u32,
    }
}

fn commitment(index: u32) -> SequencerCommitment {
    SequencerCommitment {
        merkle_root: [index as u8; 32],
        index,
        l2_end_block_number: u64::from(index) * 10,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_full_node_rollback_rejects_keeping_commitments_of_deleted_rows() {
    // Commitment 4 was found and committed at L1 block 100. Commitment 5 was found in block 100
    // or 121, and committed in block 121, which the node stopped on before it saved 121 as its
    // last scanned L1 height.
    let open_full_node_dbs = |found_at: u64| {
        let dbs = TestDbs::open();
        put_commitments(&dbs.ledger_db, 4..=5);
        let found = [
            (L1_TARGET, vec![commitment(4)]),
            (found_at, vec![commitment(5)]),
        ];
        for (slot, commitments) in found {
            let mut stored = dbs
                .ledger
                .get::<CommitmentsByNumber>(&SlotNumber(slot))
                .unwrap()
                .unwrap_or_default();
            stored.extend(commitments);
            dbs.ledger
                .put::<CommitmentsByNumber>(&SlotNumber(slot), &stored)
                .unwrap();
        }
        for (slot, index) in [(L1_TARGET, 4), (121, 5)] {
            dbs.ledger
                .put::<L2StatusHeights>(
                    &(L2HeightStatus::Committed, slot),
                    &L2HeightAndIndex {
                        height: u64::from(index) * 10,
                        commitment_index: index,
                    },
                )
                .unwrap();
        }
        dbs.ledger
            .put::<ProverLastScannedSlot>(&(), &SlotNumber(120))
            .unwrap();
        dbs
    };

    for found_at in [L1_TARGET, 121] {
        // The rescan of block 121 skips commitment 5 if it is kept, so it would not restore the
        // rows of block 121.
        for last_commitment_index in [None, Some(5), Some(6)] {
            let dbs = open_full_node_dbs(found_at);

            let err = dbs
                .rollback()
                .execute(
                    NodeType::FullNode,
                    None,
                    Some(L1_TARGET),
                    last_commitment_index,
                )
                .await
                .expect_err("keeping a commitment of a deleted row must be rejected");

            let case = format!("found at {found_at}, last commitment {last_commitment_index:?}");
            assert!(err.to_string().contains("commitment 5"), "{case}: {err:?}");
            assert_eq!(
                dbs.ledger.get::<ProverLastScannedSlot>(&()).unwrap(),
                Some(SlotNumber(120)),
                "{case}"
            );
        }
    }

    // The rescan finds commitment 5 again in block 121 if it is rolled back too.
    let dbs = open_full_node_dbs(121);
    dbs.rollback()
        .execute(NodeType::FullNode, None, Some(L1_TARGET), Some(4))
        .await
        .unwrap();
    assert!(dbs
        .ledger
        .get::<CommitmentsByNumber>(&SlotNumber(121))
        .unwrap()
        .is_none());
    assert_eq!(
        dbs.ledger_db
            .get_highest_l2_height_for_status(L2HeightStatus::Committed, None)
            .unwrap()
            .map(|committed| committed.commitment_index),
        Some(4)
    );
}

/// A verified proof of commitments `min_index` to `max_index`, whose bytes name the range.
fn verified_proof(min_index: u32, max_index: u32) -> StoredVerifiedProof {
    let StoredBatchProofOutput::V3(mut output) = batch_proof_output();
    output.sequencer_commitment_index_range = (min_index, max_index);
    StoredVerifiedProof {
        proof: vec![min_index as u8, max_index as u8],
        proof_output: StoredBatchProofOutput::V3(output),
    }
}

/// The bytes of the verified proofs that L1 block `slot` holds.
fn verified_proofs_of(ledger: &DB, slot: u64) -> Option<Vec<Vec<u8>>> {
    ledger
        .get::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(slot))
        .unwrap()
        .map(|proofs| proofs.into_iter().map(|proof| proof.proof).collect())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_full_node_rollback_requeues_proofs_accepted_above_target() {
    let dbs = TestDbs::open();
    // Block 80 holds the proof of commitments 1-3, which the node accepted there, and the proof of
    // commitments 4-6, which waited for commitments that were pending. Block 95 holds the proof of
    // commitment 7. Block 101 holds the proof of commitment 8, and accepted every waiting proof,
    // but the node stopped before it saved 101 as its last scanned L1 height.
    let verified = [
        (80, vec![verified_proof(1, 3), verified_proof(4, 6)]),
        (95, vec![verified_proof(7, 7)]),
        (101, vec![verified_proof(8, 8)]),
    ];
    for (slot, proofs) in &verified {
        dbs.ledger
            .put::<VerifiedBatchProofsBySlotNumber>(&SlotNumber(*slot), proofs)
            .unwrap();
    }
    for (slot, index) in [(80, 3), (101, 8)] {
        dbs.ledger
            .put::<L2StatusHeights>(
                &(L2HeightStatus::Proven, slot),
                &L2HeightAndIndex {
                    height: u64::from(index) * 10,
                    commitment_index: index,
                },
            )
            .unwrap();
    }
    // A proof of commitments 9-10 found in block 99 still waits for commitments, and the proof of
    // commitment 11 found in block 101 is found again by the rescan.
    dbs.ledger_db
        .store_pending_proof(9, 10, vec![9, 10], 99)
        .unwrap();
    dbs.ledger_db
        .store_pending_proof(11, 11, vec![11, 11], 101)
        .unwrap();
    dbs.ledger
        .put::<ProverLastScannedSlot>(&(), &SlotNumber(L1_TARGET))
        .unwrap();

    dbs.rollback()
        .execute(NodeType::FullNode, None, Some(L1_TARGET), None)
        .await
        .unwrap();

    // The rescan from block 101 retries the pending proofs, so it accepts the proofs found up to
    // the target again, and finds the proof of commitment 8 again.
    let pending = dbs
        .ledger_db
        .get_pending_proofs()
        .unwrap()
        .map(|row| {
            let ((min_index, max_index), (proof, found_at)) = row.unwrap().into_tuple();
            (min_index, max_index, proof, found_at)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        pending,
        vec![
            (4, 6, vec![4, 6], 80),
            (7, 7, vec![7, 7], 95),
            (9, 10, vec![9, 10], 99),
        ]
    );
    // Accepting a proof stores it under the block it was found in again.
    assert_eq!(verified_proofs_of(&dbs.ledger, 80), Some(vec![vec![1, 3]]));
    assert_eq!(verified_proofs_of(&dbs.ledger, 95), None);
    assert_eq!(verified_proofs_of(&dbs.ledger, 101), None);
    assert_eq!(
        dbs.ledger_db
            .get_highest_l2_height_for_status(L2HeightStatus::Proven, None)
            .unwrap()
            .map(|proven| proven.commitment_index),
        Some(3)
    );

    // Running the rollback again changes nothing.
    dbs.rollback()
        .execute(NodeType::FullNode, None, Some(L1_TARGET), None)
        .await
        .unwrap();
    assert_eq!(dbs.ledger_db.get_pending_proofs().unwrap().count(), 3);
    assert_eq!(verified_proofs_of(&dbs.ledger, 80), Some(vec![vec![1, 3]]));
}

#[tokio::test(flavor = "multi_thread")]
async fn test_batch_prover_rollback_keeps_indices_of_kept_commitments() {
    // Commitment 4, the last one that the rollback keeps, and commitment 5 were published in L1
    // block 150, like the last commitment of P0 and the next one in the SP1 migration.
    let open_batch_prover_dbs = || {
        let dbs = TestDbs::open();
        put_commitments(&dbs.ledger_db, 1..=5);
        for index in [4, 5] {
            dbs.ledger_db
                .put_commitment_index_by_l1(SlotNumber(150), index)
                .unwrap();
        }
        dbs.ledger
            .put::<ProverLastScannedSlot>(&(), &SlotNumber(200))
            .unwrap();
        dbs
    };
    let indices_of_block_150 = |dbs: &TestDbs| {
        dbs.ledger
            .get::<CommitmentIndicesByL1>(&SlotNumber(150))
            .unwrap()
    };

    for (last_commitment_index, indices) in [
        (None, Some(vec![4, 5])),
        (Some(5), Some(vec![4, 5])),
        (Some(4), Some(vec![4])),
        (Some(3), None),
    ] {
        let dbs = open_batch_prover_dbs();

        dbs.rollback()
            .execute(
                NodeType::BatchProver,
                None,
                Some(L1_TARGET),
                last_commitment_index,
            )
            .await
            .unwrap();

        assert_eq!(
            indices_of_block_150(&dbs),
            indices,
            "{last_commitment_index:?}"
        );
    }

    // The rescan of block 150 skips commitment 4, which is stored, and stores commitment 5 again
    // to be proven.
    let dbs = open_batch_prover_dbs();
    dbs.rollback()
        .execute(NodeType::BatchProver, None, Some(L1_TARGET), Some(4))
        .await
        .unwrap();
    for index in [4, 5] {
        if dbs
            .ledger_db
            .get_commitment_by_index(index)
            .unwrap()
            .is_none()
        {
            dbs.ledger_db
                .put_commitment_by_index(&commitment(index))
                .unwrap();
            dbs.ledger_db
                .put_commitment_index_by_l1(SlotNumber(150), index)
                .unwrap();
            dbs.ledger_db.put_prover_pending_commitment(index).unwrap();
        }
    }
    assert_eq!(indices_of_block_150(&dbs), Some(vec![4, 5]));
    let pending: Vec<u32> = dbs
        .ledger_db
        .get_prover_pending_commitments()
        .unwrap()
        .iter()
        .map(|commitment| commitment.index)
        .collect();
    assert_eq!(pending, vec![5]);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_light_client_prover_rollback_deletes_every_proof_above_target() {
    let dbs = TestDbs::open();
    dbs.commit_light_client_state_through(L1_TARGET);
    for slot in SLOTS {
        dbs.ledger
            .put::<LightClientProofBySlotNumber>(&SlotNumber(slot), &light_client_proof(slot))
            .unwrap();
    }
    dbs.put_light_client_proof(L1_TARGET, 1);
    dbs.ledger
        .put::<ProverLastScannedSlot>(&(), &SlotNumber(*SLOTS.end()))
        .unwrap();

    dbs.rollback()
        .with_light_client_initial_da_height(1)
        .execute(NodeType::LightClientProver, None, Some(L1_TARGET), None)
        .await
        .unwrap();

    assert_slots_rolled_back::<LightClientProofBySlotNumber>(&dbs.ledger);
}

/// The hash of a block that was reorged out at `slot`.
fn reorged_slot_hash(slot: u64) -> [u8; 32] {
    let mut hash = slot_hash(slot);
    hash[31] = 1;
    hash
}

/// Indexes every slot in `SLOTS`, plus a block reorged out at slot 150.
fn put_slot_hashes(ledger: &DB) {
    for slot in SLOTS {
        ledger
            .put::<SlotByHash>(&slot_hash(slot), &SlotNumber(slot))
            .unwrap();
        ledger
            .put::<ShortHeaderProofBySlotHash>(&slot_hash(slot), &vec![1])
            .unwrap();
    }
    ledger
        .put::<SlotByHash>(&reorged_slot_hash(150), &SlotNumber(150))
        .unwrap();
    ledger
        .put::<ShortHeaderProofBySlotHash>(&reorged_slot_hash(150), &vec![1])
        .unwrap();
    ledger
        .put::<ProverLastScannedSlot>(&(), &SlotNumber(*SLOTS.end()))
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_rollback_deletes_slot_hashes_of_reorged_blocks() {
    for node_type in [NodeType::FullNode, NodeType::BatchProver] {
        let dbs = TestDbs::open();
        put_slot_hashes(&dbs.ledger);

        dbs.rollback()
            .execute(node_type, None, Some(L1_TARGET), None)
            .await
            .unwrap();

        assert_slot_hashes_rolled_back(&dbs.ledger);
        let reorged = reorged_slot_hash(150);
        assert!(
            dbs.ledger.get::<SlotByHash>(&reorged).unwrap().is_none(),
            "{node_type:?}"
        );
        assert!(
            dbs.ledger
                .get::<ShortHeaderProofBySlotHash>(&reorged)
                .unwrap()
                .is_none(),
            "{node_type:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_light_client_prover_rollback_deletes_slot_hashes_and_sessions() {
    let dbs = TestDbs::open();
    dbs.commit_light_client_state_through(L1_TARGET);
    for slot in SLOTS {
        dbs.ledger
            .put::<SlotByHash>(&slot_hash(slot), &SlotNumber(slot))
            .unwrap();
        dbs.ledger
            .put::<ProvingSessionInfoBySlotNumber>(&SlotNumber(slot), &session_info())
            .unwrap();
    }
    dbs.put_light_client_proof(L1_TARGET, 1);
    dbs.ledger
        .put::<ProverLastScannedSlot>(&(), &SlotNumber(*SLOTS.end()))
        .unwrap();

    dbs.rollback()
        .with_light_client_initial_da_height(1)
        .execute(NodeType::LightClientProver, None, Some(L1_TARGET), None)
        .await
        .unwrap();

    assert_slots_rolled_back::<ProvingSessionInfoBySlotNumber>(&dbs.ledger);
    for slot in SLOTS {
        assert_eq!(
            dbs.ledger
                .get::<SlotByHash>(&slot_hash(slot))
                .unwrap()
                .is_some(),
            slot <= L1_TARGET,
            "SlotByHash slot {slot}"
        );
    }
}

fn session_info() -> ProvingSessionInfo {
    ProvingSessionInfo::LocalExecution(Sp1ExecutionStats {
        instruction_count: 0,
        syscall_count: 0,
        gas: 0,
    })
}

fn batch_proof_output() -> StoredBatchProofOutput {
    StoredBatchProofOutput::V3(BatchProofCircuitOutputV3 {
        state_roots: vec![],
        final_l2_block_hash: [0; 32],
        state_diff: Default::default(),
        last_l2_height: 0,
        sequencer_commitment_hashes: vec![],
        sequencer_commitment_index_range: (0, 0),
        last_l1_hash_on_bitcoin_light_client_contract: [0; 32],
        previous_commitment_index: None,
        previous_commitment_hash: None,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn test_batch_prover_rollback_drops_jobs_with_rolled_back_commitments() {
    let finished_job = Uuid::from_u128(1);
    let mixed_job = Uuid::from_u128(2);
    let rolled_back_job = Uuid::from_u128(3);

    for mixed_job_has_proof in [true, false] {
        let dbs = TestDbs::open();
        let ledger_db = &dbs.ledger_db;
        put_commitments(ledger_db, 1..=6);

        ledger_db
            .insert_new_proving_job(finished_job, &vec![1, 2])
            .unwrap();
        ledger_db
            .put_proof_by_job_id(finished_job, vec![], batch_proof_output(), session_info())
            .unwrap();
        ledger_db
            .finalize_proving_job(finished_job, [1; 32])
            .unwrap();

        // The mixed job proves commitment 3, which stays, and commitments 4 and 5, which are
        // rolled back. Its proof either waits for DA submission or is still being generated.
        ledger_db
            .insert_new_proving_job(mixed_job, &vec![3, 4, 5])
            .unwrap();
        if mixed_job_has_proof {
            ledger_db
                .put_proof_by_job_id(mixed_job, vec![], batch_proof_output(), session_info())
                .unwrap();
        }

        ledger_db
            .insert_new_proving_job(rolled_back_job, &vec![6])
            .unwrap();

        dbs.rollback()
            .execute(NodeType::BatchProver, None, None, Some(3))
            .await
            .unwrap();

        // No proof covering rolled-back commitments is resubmitted to DA.
        assert!(
            ledger_db
                .get_pending_l1_submission_jobs()
                .unwrap()
                .is_empty(),
            "mixed job has proof: {mixed_job_has_proof}"
        );
        assert_eq!(
            ledger_db
                .get_commitment_indices_by_job_id(finished_job)
                .unwrap(),
            Some(vec![1, 2])
        );
        for job in [mixed_job, rolled_back_job] {
            assert_eq!(
                ledger_db.get_commitment_indices_by_job_id(job).unwrap(),
                None
            );
            assert!(ledger_db.get_proof_by_job_id(job).unwrap().is_none());
        }

        // On restart, the prover reschedules in-flight jobs and proves the pending commitments:
        // only commitment 3 is left to prove again.
        assert_eq!(ledger_db.reschedule_in_flight_proving_jobs().unwrap(), 0);
        let pending: Vec<u32> = ledger_db
            .get_prover_pending_commitments()
            .unwrap()
            .iter()
            .map(|commitment| commitment.index)
            .collect();
        assert_eq!(
            pending,
            vec![3],
            "mixed job has proof: {mixed_job_has_proof}"
        );
        assert_eq!(ledger_db.get_job_id_by_commitment_index(3).unwrap(), None);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_batch_prover_rollback_keeps_jobs_whose_proof_was_sent_to_da() {
    let sent_job = Uuid::from_u128(1);

    let dbs = TestDbs::open();
    let ledger_db = &dbs.ledger_db;
    put_commitments(ledger_db, 1..=5);

    // The job's proof of commitments 3, 4 and 5 is on DA. Commitments 4 and 5 are rolled back.
    ledger_db
        .insert_new_proving_job(sent_job, &vec![3, 4, 5])
        .unwrap();
    ledger_db
        .put_proof_by_job_id(sent_job, vec![], batch_proof_output(), session_info())
        .unwrap();
    ledger_db.finalize_proving_job(sent_job, [1; 32]).unwrap();

    dbs.rollback()
        .execute(NodeType::BatchProver, None, None, Some(3))
        .await
        .unwrap();

    // The proof on DA still proves commitment 3, so it is not proven again.
    assert_eq!(ledger_db.reschedule_in_flight_proving_jobs().unwrap(), 0);
    assert!(ledger_db
        .get_prover_pending_commitments()
        .unwrap()
        .is_empty());
    assert_eq!(
        ledger_db.get_job_id_by_commitment_index(3).unwrap(),
        Some(sent_job)
    );
    assert_eq!(
        ledger_db
            .get_proof_by_job_id(sent_job)
            .unwrap()
            .expect("the record of the sent proof must be kept")
            .l1_tx_id,
        Some([1; 32])
    );
    // The job lists only commitments that still exist, as the job RPC expects.
    assert_eq!(
        ledger_db
            .get_commitment_indices_by_job_id(sent_job)
            .unwrap(),
        Some(vec![3])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_batch_prover_rollback_requeues_only_commitments_of_the_dropped_job() {
    let old_job = Uuid::from_u128(1);
    let new_job = Uuid::from_u128(2);

    for new_job_sent_proof in [true, false] {
        let dbs = TestDbs::open();
        let ledger_db = &dbs.ledger_db;
        put_commitments(ledger_db, 1..=5);

        // The old job proves commitments 3, 4 and 5. The operator queues commitments 3 and 4
        // again with `set_commitments`, which leaves them in the old job, and a new job proves
        // them.
        ledger_db
            .insert_new_proving_job(old_job, &vec![3, 4, 5])
            .unwrap();
        for index in [3, 4] {
            ledger_db.put_prover_pending_commitment(index).unwrap();
        }
        ledger_db
            .delete_prover_pending_commitments(vec![3, 4])
            .unwrap();
        ledger_db
            .insert_new_proving_job(new_job, &vec![3, 4])
            .unwrap();
        if new_job_sent_proof {
            ledger_db
                .put_proof_by_job_id(new_job, vec![], batch_proof_output(), session_info())
                .unwrap();
            ledger_db.finalize_proving_job(new_job, [1; 32]).unwrap();
        }

        // Commitment 5 is rolled back, which drops the old job.
        dbs.rollback()
            .execute(NodeType::BatchProver, None, None, Some(4))
            .await
            .unwrap();

        let case = format!("new job sent its proof: {new_job_sent_proof}");
        assert_eq!(
            ledger_db.get_commitment_indices_by_job_id(old_job).unwrap(),
            None,
            "{case}"
        );
        for index in [3, 4] {
            assert_eq!(
                ledger_db.get_job_id_by_commitment_index(index).unwrap(),
                Some(new_job),
                "{case}, commitment {index}"
            );
        }
        assert!(
            ledger_db
                .get_prover_pending_commitments()
                .unwrap()
                .is_empty(),
            "{case}"
        );
    }

    // A dropped job can own a commitment that is no longer stored, which the prover could not read
    // as a pending commitment.
    let dbs = TestDbs::open();
    let ledger_db = &dbs.ledger_db;
    put_commitments(ledger_db, 4..=5);
    ledger_db
        .insert_new_proving_job(old_job, &vec![3, 4, 5])
        .unwrap();

    dbs.rollback()
        .execute(NodeType::BatchProver, None, None, Some(4))
        .await
        .unwrap();

    let pending: Vec<u32> = ledger_db
        .get_prover_pending_commitments()
        .unwrap()
        .iter()
        .map(|commitment| commitment.index)
        .collect();
    assert_eq!(pending, vec![4]);
    for index in [3, 4] {
        assert_eq!(
            ledger_db.get_job_id_by_commitment_index(index).unwrap(),
            None,
            "commitment {index}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_batch_prover_ledger_rollback_counts_existing_tables() {
    let dbs = TestDbs::open();
    let ledger_db = &dbs.ledger_db;
    put_commitments(ledger_db, 1..=5);
    let job = Uuid::from_u128(1);
    ledger_db.insert_new_proving_job(job, &vec![3, 4]).unwrap();
    ledger_db
        .put_commitment_index_by_l1(SlotNumber(150), 4)
        .unwrap();
    put_slot_hashes(&dbs.ledger);

    let result = BatchProverLedgerRollback::new(dbs.ledger.clone())
        .prepare(
            RollbackContext {
                l2_target: None,
                l1_target: Some(L1_TARGET),
                last_sequencer_commitment_index: Some(3),
            },
            &mut SchemaBatch::new(),
        )
        .unwrap();

    // `rollback_ledger` looks the counters up by table name and warns about every table without
    // one.
    for table in [
        JobIdOfCommitment::table_name(),
        CommitmentIndicesByL1::table_name(),
    ] {
        assert!(result.processed_tables.contains_key(table), "{table}");
    }
    for table in result.processed_tables.keys() {
        assert!(BATCH_PROVER_LEDGER_TABLES.contains(table), "{table}");
    }
}

fn put_commitments(ledger_db: &LedgerDB, indices: RangeInclusive<u32>) {
    for index in indices {
        ledger_db
            .put_commitment_by_index(&commitment(index))
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_pruning_after_state_rollback_keeps_canonical_nodes() {
    // B1 and B2 share their first nibble, so they hang off one internal node, which A does not.
    let a = KeyHash([0x10; 32]);
    let b1 = KeyHash([0x21; 32]);
    let b2 = KeyHash([0x22; 32]);

    let dbs = TestDbs::open();
    dbs.commit_state_version(0, &[]);
    dbs.commit_state_version(1, &[(a, b"a", Some(b"1"))]);
    dbs.commit_state_version(2, &[(b1, b"b1", Some(b"2")), (b2, b"b2", Some(b"2"))]);
    for version in 3..=10u64 {
        let value = version.to_be_bytes();
        dbs.commit_state_version(version, &[(a, b"a", Some(&value))]);
    }

    // The abandoned branch updates B1, which marks the shared internal node stale.
    dbs.commit_state_version(11, &[(b1, b"b1", Some(b"11"))]);
    dbs.commit_state_version(12, &[(a, b"a", Some(b"12"))]);

    // Roll back to L2 block 9, i.e. state version 10. Retrying must also succeed if the state
    // batch made it to disk before the process stopped.
    for _ in 0..2 {
        dbs.rollback()
            .execute(NodeType::FullNode, Some(9), None, None)
            .await
            .unwrap();
        assert_eq!(dbs.last_state_version(), 10);
    }

    // The canonical branch only touches A, so the shared internal node stays live.
    for version in 11..=13u64 {
        let value = version.to_be_bytes();
        dbs.commit_state_version(version, &[(a, b"a", Some(&value))]);
    }
    prune_state_db(dbs.state.clone(), 12, None).unwrap();

    let state = StateDB::new(dbs.state.clone());
    let (value, _proof) = jmt::Sha256Jmt::new(&state)
        .get_with_proof(b2, 13)
        .expect("B2 must still be reachable after pruning");
    assert_eq!(value, Some(b"2".to_vec()));
}

#[tokio::test(flavor = "multi_thread")]
async fn test_state_rollback_removes_values_of_deleted_keys() {
    let k = KeyHash([0x10; 32]);
    let a = KeyHash([0x20; 32]);

    let dbs = TestDbs::open();
    dbs.commit_state_version(0, &[]);
    dbs.commit_state_version(1, &[(k, b"k", Some(b"1"))]);
    for version in 2..=10u64 {
        let value = version.to_be_bytes();
        dbs.commit_state_version(version, &[(a, b"a", Some(&value))]);
    }

    // The abandoned branch deletes K, then deletes it again while it is already absent. Neither
    // deletion creates a JMT leaf, but both store an empty value for K.
    dbs.commit_state_version(11, &[(k, b"k", None)]);
    dbs.commit_state_version(12, &[(k, b"k", None)]);

    // Roll back to L2 block 9, i.e. state version 10.
    dbs.rollback()
        .execute(NodeType::FullNode, Some(9), None, None)
        .await
        .unwrap();

    // The canonical branch does not touch K.
    for version in 11..=13u64 {
        let value = version.to_be_bytes();
        dbs.commit_state_version(version, &[(a, b"a", Some(&value))]);
    }

    let state = StateDB::new(dbs.state.clone());
    for version in 10..=13 {
        assert_eq!(
            state.get_value_option_by_key(version, b"k").unwrap(),
            Some(b"1".to_vec()),
            "version {version}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_state_rollback_removes_values_of_deleted_absent_keys() {
    let k = KeyHash([0x10; 32]);
    let a = KeyHash([0x20; 32]);

    let dbs = TestDbs::open();
    dbs.commit_state_version(0, &[]);
    for version in 1..=11u64 {
        let value = version.to_be_bytes();
        dbs.commit_state_version(version, &[(a, b"a", Some(&value))]);
    }

    // The abandoned branch's only write to K deletes it while it is absent. That leaves no
    // trace in the tree, but it stores an empty value for K.
    dbs.commit_state_version(12, &[(k, b"k", None)]);

    // Roll back to L2 block 9, i.e. state version 10.
    dbs.rollback()
        .execute(NodeType::FullNode, Some(9), None, None)
        .await
        .unwrap();

    // The canonical branch sets K, then leaves it unchanged.
    dbs.commit_state_version(11, &[(k, b"k", Some(b"11"))]);
    dbs.commit_state_version(12, &[(a, b"a", Some(b"12"))]);

    let state = StateDB::new(dbs.state.clone());
    assert_eq!(
        state.get_value_option_by_key(12, b"k").unwrap(),
        Some(b"11".to_vec())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_state_rollback_removes_stale_indices_of_missing_nodes() {
    let dbs = TestDbs::open();
    dbs.commit_light_client_state_through(12);

    // Earlier releases deleted the nodes above the rollback target but kept their stale indexes,
    // so a database rolled back by them holds stale indexes whose nodes are gone.
    let orphaned_index = {
        let mut iter = dbs.state.iter::<StaleNodes>().unwrap();
        iter.seek_to_last();
        iter.next().unwrap().unwrap().key
    };
    assert!(orphaned_index.stale_since_version > 10);
    dbs.state
        .delete::<JmtNodes>(&orphaned_index.node_key)
        .unwrap();

    // Roll back to L2 block 9, i.e. state version 10.
    dbs.rollback()
        .execute(NodeType::FullNode, Some(9), None, None)
        .await
        .unwrap();

    assert_eq!(dbs.last_state_version(), 10);
    let mut stale_indices = dbs.state.iter::<StaleNodes>().unwrap();
    stale_indices.seek_to_first();
    for index in stale_indices {
        assert!(index.unwrap().key.stale_since_version <= 10);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_state_rollback_with_stale_indices_of_earlier_releases() {
    let dbs = TestDbs::open();
    dbs.commit_light_client_state_through(12);

    let stale_nodes = dbs
        .state
        .get_cf_handle(StaleNodes::COLUMN_FAMILY_NAME)
        .unwrap();
    let stored_stale_keys = || {
        dbs.state
            .iter_cf(stale_nodes, None)
            .map(|record| record.unwrap().0.into_vec())
            .collect::<Vec<_>>()
    };
    let decode = |key: &[u8]| <StaleNodeIndex as KeyDecoder<StaleNodes>>::decode_key(key).unwrap();
    let canonical_indices = stored_stale_keys()
        .iter()
        .map(|key| decode(key))
        .filter(|index| index.stale_since_version <= 10)
        .collect::<Vec<_>>();
    assert!(!canonical_indices.is_empty());

    // Releases before v2.2.0 stored stale indexes with borsh, which encodes their versions
    // little-endian. Such a key orders after every current one and does not decode as one.
    let legacy_key = borsh::to_vec(&canonical_indices[0]).unwrap();
    dbs.state.put_cf(stale_nodes, &legacy_key, &[]).unwrap();

    // Roll back to L2 block 9, i.e. state version 10.
    dbs.rollback()
        .execute(NodeType::FullNode, Some(9), None, None)
        .await
        .unwrap();

    assert_eq!(dbs.last_state_version(), 10);
    let current_indices = stored_stale_keys()
        .into_iter()
        .filter(|key| *key != legacy_key)
        .map(|key| decode(&key))
        .collect::<Vec<_>>();
    assert_eq!(current_indices, canonical_indices);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_native_rollback_deletes_every_version_above_target() {
    let dbs = TestDbs::open();
    // "E/a" is a prefix of "E/ab", and "E/hot" has enough versions up to the target for the scan
    // to seek past them.
    let writes: [(&[u8], Vec<u64>); 6] = [
        (b"E/blocks/e\x09", vec![10]),
        (b"E/blocks/e\x0a", vec![11]),
        (b"E/a", vec![3, 11]),
        (b"E/ab", vec![2, 10, 12]),
        (b"E/hot", (1..=20).collect()),
        (b"E/new", vec![11, 12]),
    ];
    for (key, versions) in &writes {
        for &version in versions {
            dbs.native
                .put::<ModuleAccessoryState>(&(key.to_vec(), version), &Some(vec![1]))
                .unwrap();
        }
    }

    // Roll back to L2 block 9, i.e. version 10.
    dbs.rollback()
        .execute(NodeType::FullNode, Some(9), None, None)
        .await
        .unwrap();

    let expected = writes
        .iter()
        .flat_map(|(key, versions)| versions.iter().map(|&version| (key.to_vec(), version)))
        .filter(|(_, version)| *version <= 10)
        .collect::<BTreeSet<_>>();
    let mut rows = dbs.native.iter::<ModuleAccessoryState>().unwrap();
    rows.seek_to_first();
    let left = rows.map(|row| row.unwrap().key).collect::<BTreeSet<_>>();
    assert_eq!(left, expected);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_rollback_writes_native_db_before_state_db() {
    let dbs = TestDbs::open();
    dbs.commit_light_client_state_through(12);
    for version in 1..=12 {
        dbs.native
            .put::<ModuleAccessoryState>(&(b"E/a".to_vec(), version), &Some(vec![1]))
            .unwrap();
    }

    // A read-only state DB lets the rollback build its state batch, and fails to write it.
    dbs.state.flush().unwrap();
    let config = RocksdbConfig::new(dbs.dir.path(), None, None);
    let read_only_state = DB::open_cf_readonly(
        &config.as_raw_options(true).db_options,
        dbs.dir.path().join(StateDB::DB_PATH_SUFFIX),
        "state-db",
        STATE_TABLES.to_vec(),
    )
    .unwrap();
    let rollback = Rollback::new(
        dbs.ledger.clone(),
        Arc::new(read_only_state),
        dbs.native.clone(),
    );

    let err = rollback
        .execute(NodeType::FullNode, Some(9), None, None)
        .await
        .expect_err("writing to a read-only state DB must fail");
    assert!(err.to_string().contains("state"), "{err:?}");

    // On start, a node whose state is ahead of its ledger rolls back or refuses to start, while
    // it does not check its native DB. The state is written last, so it is still ahead.
    assert_eq!(dbs.last_state_version(), 12);
    let mut rows = dbs.native.iter::<ModuleAccessoryState>().unwrap();
    rows.seek_to_first();
    let versions = rows.map(|row| row.unwrap().key.1).collect::<Vec<_>>();
    assert_eq!(versions, (1..=10).collect::<Vec<_>>());
}

/// Stores a native DB row whose key has a byte after its version.
fn put_malformed_native_key(native: &DB) {
    let mut key =
        <(Vec<u8>, u64) as KeyEncoder<ModuleAccessoryState>>::encode_key(&(b"E/a".to_vec(), 11))
            .unwrap();
    key.push(0);
    native
        .put_cf(
            native
                .get_cf_handle(ModuleAccessoryState::COLUMN_FAMILY_NAME)
                .unwrap(),
            &key,
            &[],
        )
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_native_rollback_rejects_malformed_keys() {
    let dbs = TestDbs::open();
    // The scan reads the version from the end of the key, so it checks the length the key starts
    // with instead of reading another row's bytes as one.
    put_malformed_native_key(&dbs.native);

    let err = dbs
        .rollback()
        .execute(NodeType::FullNode, Some(9), None, None)
        .await
        .expect_err("a malformed key must fail the rollback");
    assert!(err.to_string().contains("native"), "{err:?}");
}

/// Stores a row whose value the current release cannot decode, like a proving session a release
/// before the SP1 migration stored.
fn put_undecodable_row<T: Schema<Key = SlotNumber>>(ledger: &DB, slot: u64)
where
    SlotNumber: KeyCodec<T>,
{
    let key = <SlotNumber as KeyEncoder<T>>::encode_key(&SlotNumber(slot)).unwrap();
    ledger
        .put_cf(
            ledger.get_cf_handle(T::COLUMN_FAMILY_NAME).unwrap(),
            &key,
            &[0xff; 3],
        )
        .unwrap();
}

/// Lists the slots `T` holds without decoding their values.
fn stored_slots<T: Schema<Key = SlotNumber>>(ledger: &DB) -> Vec<u64>
where
    SlotNumber: KeyCodec<T>,
{
    let cf_handle = ledger.get_cf_handle(T::COLUMN_FAMILY_NAME).unwrap();
    ledger
        .iter_cf(cf_handle, None)
        .map(|record| {
            let (key, _) = record.unwrap();
            <SlotNumber as KeyDecoder<T>>::decode_key(&key).unwrap().0
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn test_light_client_prover_rollback_deletes_undecodable_rows() {
    let dbs = TestDbs::open();
    dbs.commit_light_client_state_through(1);
    for slot in [L1_TARGET, 200] {
        put_undecodable_row::<ProvingSessionInfoBySlotNumber>(&dbs.ledger, slot);
    }
    // The proof of the target identifies its state version, so it has to be readable.
    dbs.put_light_client_proof(L1_TARGET, L1_TARGET);
    put_undecodable_row::<LightClientProofBySlotNumber>(&dbs.ledger, 200);
    dbs.ledger
        .put::<ProverLastScannedSlot>(&(), &SlotNumber(200))
        .unwrap();

    dbs.rollback()
        .with_light_client_initial_da_height(L1_TARGET)
        .execute(NodeType::LightClientProver, None, Some(L1_TARGET), None)
        .await
        .unwrap();

    assert_eq!(
        stored_slots::<ProvingSessionInfoBySlotNumber>(&dbs.ledger),
        vec![L1_TARGET]
    );
    assert_eq!(
        stored_slots::<LightClientProofBySlotNumber>(&dbs.ledger),
        vec![L1_TARGET]
    );
}
