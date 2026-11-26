use std::sync::Arc;

use citrea_common::NodeType;
use sov_db::ledger_db::{LedgerDB, SharedLedgerOps};
use sov_db::native_db::NativeDB;
use sov_db::rocks_db_config::RocksdbConfig;
use sov_db::schema::tables::{LastPrunedBlock, ProverLastScannedSlot};
use sov_db::schema::types::SlotNumber;
use sov_db::state_db::StateDB;
use sov_schema_db::DB;
use tempfile::TempDir;

use super::Rollback;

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
