use std::ops::RangeInclusive;
use std::sync::Arc;

use citrea_common::NodeType;
use jmt::storage::TreeWriter;
use jmt::KeyHash;
use sov_db::ledger_db::{LedgerDB, SharedLedgerOps};
use sov_db::native_db::NativeDB;
use sov_db::rocks_db_config::RocksdbConfig;
use sov_db::schema::tables::{
    CommitmentIndicesByL1, CommitmentsByNumber, L2RangeByL1Height, LastPrunedBlock,
    LightClientProofBySlotNumber, ProverLastScannedSlot, ProvingSessionInfoBySlotNumber,
    ShortHeaderProofBySlotHash, SlotByHash,
};
use sov_db::schema::types::light_client_proof::{
    StoredLatestDaState, StoredLightClientProof, StoredLightClientProofOutput,
};
use sov_db::schema::types::{L2BlockNumber, SlotNumber};
use sov_db::state_db::StateDB;
use sov_rollup_interface::zk::{ProvingSessionInfo, Sp1ExecutionStats};
use sov_schema_db::schema::KeyCodec;
use sov_schema_db::{Schema, DB};
use tempfile::TempDir;

use super::Rollback;

/// A JMT write: the key hash, its preimage, and the new value (`None` deletes the key).
type StateWrite<'a> = (KeyHash, &'a [u8], Option<&'a [u8]>);

struct TestDbs {
    _dir: TempDir,
    ledger: Arc<DB>,
    state: Arc<DB>,
    native: Arc<DB>,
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

        Self {
            ledger: LedgerDB::with_config(&config).unwrap().inner(),
            state: Arc::new(StateDB::setup_schema_db(&config).unwrap()),
            native: Arc::new(NativeDB::setup_schema_db(&config).unwrap()),
            _dir: dir,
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
}

#[tokio::test(flavor = "multi_thread")]
async fn test_rollback_reports_ledger_failure() {
    // The full node ledger rollback reads `L2BlockByNumber`, which this ledger does not have.
    let dbs = TestDbs::open_with_ledger_tables(Some(&[
        LastPrunedBlock::table_name(),
        ProverLastScannedSlot::table_name(),
    ]));

    let err = dbs
        .rollback()
        .execute(NodeType::FullNode, Some(5), None, None)
        .await
        .expect_err("ledger rollback failure must be reported");

    assert!(err.to_string().contains("ledger"), "{err:?}");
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
async fn test_rollback_rejects_l1_target_above_last_scanned_slot() {
    for node_type in [NodeType::FullNode, NodeType::LightClientProver] {
        let dbs = TestDbs::open();
        dbs.ledger
            .put::<ProverLastScannedSlot>(&(), &SlotNumber(10))
            .unwrap();

        dbs.rollback()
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

        // The light client prover commits the empty tree as version 0, then one version per
        // L1 block starting at its initial DA height.
        dbs.commit_state_version(0, &[]);
        for version in 1..=10u64 {
            let value = version.to_be_bytes();
            dbs.commit_state_version(version, &[(KeyHash([1; 32]), b"key", Some(&value))]);
        }
        let last_scanned_l1_height = initial_da_height + 9;
        dbs.ledger
            .put::<ProverLastScannedSlot>(&(), &SlotNumber(last_scanned_l1_height))
            .unwrap();

        dbs.rollback()
            .execute(
                NodeType::LightClientProver,
                None,
                Some(last_scanned_l1_height - 4),
                None,
            )
            .await
            .unwrap();

        assert_eq!(
            dbs.last_state_version(),
            6,
            "initial DA height {initial_da_height}"
        );
    }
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
    dbs.ledger
        .put::<ProverLastScannedSlot>(&(), &SlotNumber(*SLOTS.end()))
        .unwrap();

    dbs.rollback()
        .execute(NodeType::Sequencer, None, Some(L1_TARGET), None)
        .await
        .unwrap();

    assert_slots_rolled_back::<CommitmentsByNumber>(&dbs.ledger);
    assert_slots_rolled_back::<L2RangeByL1Height>(&dbs.ledger);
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
async fn test_light_client_prover_rollback_deletes_every_proof_above_target() {
    let dbs = TestDbs::open();
    for slot in SLOTS {
        dbs.ledger
            .put::<LightClientProofBySlotNumber>(&SlotNumber(slot), &light_client_proof(slot))
            .unwrap();
    }
    dbs.ledger
        .put::<ProverLastScannedSlot>(&(), &SlotNumber(*SLOTS.end()))
        .unwrap();

    dbs.rollback()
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
    for slot in SLOTS {
        dbs.ledger
            .put::<SlotByHash>(&slot_hash(slot), &SlotNumber(slot))
            .unwrap();
        dbs.ledger
            .put::<ProvingSessionInfoBySlotNumber>(
                &SlotNumber(slot),
                &ProvingSessionInfo::LocalExecution(Sp1ExecutionStats {
                    instruction_count: slot,
                    syscall_count: 0,
                    gas: 0,
                }),
            )
            .unwrap();
    }
    dbs.ledger
        .put::<ProverLastScannedSlot>(&(), &SlotNumber(*SLOTS.end()))
        .unwrap();

    dbs.rollback()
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
