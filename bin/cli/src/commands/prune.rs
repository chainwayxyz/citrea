use std::path::PathBuf;
use std::sync::Arc;

use citrea_common::{NodeType, PruningConfig};
use citrea_storage_ops::pruning::Pruner;
use sov_db::ledger_db::{LedgerDB, SharedLedgerOps};
use sov_db::native_db::NativeDB;
use sov_db::rocks_db_config::RocksdbConfig;
use sov_db::state_db::StateDB;
use tracing::{debug, info};

use super::NodeTypeArg;
use crate::commands::cfs_from_node_type;

pub(crate) async fn prune(
    node_type: NodeTypeArg,
    db_path: PathBuf,
    distance: u64,
) -> anyhow::Result<()> {
    anyhow::ensure!(distance > 0, "Pruning distance must be greater than zero");

    info!(
        "Pruning DB at {} with pruning distance of {}",
        db_path.display(),
        distance
    );
    let node: NodeType = node_type.into();
    anyhow::ensure!(
        matches!(node, NodeType::FullNode | NodeType::Sequencer),
        "L2 pruning is supported for full nodes and sequencers"
    );
    let config = PruningConfig { distance };

    let column_families = cfs_from_node_type(node_type);

    let rocksdb_config = RocksdbConfig::new(&db_path, None, Some(column_families.to_vec()));
    let ledger_db = LedgerDB::with_config(&rocksdb_config)?;
    let native_db = NativeDB::setup_schema_db(&rocksdb_config)?;
    let state_db = StateDB::setup_schema_db(&rocksdb_config)?;

    let Some(l2_block_number) = ledger_db.get_head_l2_block_height()? else {
        return Ok(());
    };
    let last_pruned_block_number = ledger_db.get_last_pruned_l2_height()?.unwrap_or(0);

    let up_to_block = l2_block_number.saturating_sub(distance);

    let pruner = Pruner::new(
        config,
        ledger_db.inner(),
        Arc::new(state_db),
        Arc::new(native_db),
    );
    if let Some(pending_target) = pruner.pending_target()? {
        let up_to_block = up_to_block.max(pending_target);
        debug!(up_to_block, "Resuming interrupted L2 pruning");
        pruner.prune(node, up_to_block, None).await?;
    } else if up_to_block > last_pruned_block_number {
        debug!(up_to_block, "Pruning historical L2 blocks");
        pruner.prune(node, up_to_block, None).await?;
    }
    Ok(())
}
