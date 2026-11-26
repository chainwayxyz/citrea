use std::sync::Arc;

use citrea_common::config::PruningConfig;
use citrea_common::NodeType;
use futures::future;
use native::prune_native_db;
use reth_tasks::shutdown::GracefulShutdown;
use sov_db::schema::tables::{LastPrunedBlock, LastPrunedL2Height, PruningHeightKey};
use sov_schema_db::SchemaBatch;
use state::prune_state_db;
use tracing::{debug, info};

use self::criteria::{Criteria, DistanceCriteria};
pub use self::service::*;
use crate::pruning::ledger::prune_ledger_db;

pub(crate) mod criteria;
pub(crate) mod ledger;
pub(crate) mod native;
pub(crate) mod service;
pub(crate) mod state;

fn check_pruning_result(
    result: Result<anyhow::Result<()>, tokio::task::JoinError>,
    db_name: &str,
) -> anyhow::Result<()> {
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(anyhow::anyhow!("Failed to prune {db_name} database: {e:?}")),
        Err(e) => Err(anyhow::anyhow!(
            "Pruning task for {db_name} database panicked: {e:?}"
        )),
    }
}

pub struct Pruner {
    /// Access to ledger tables.
    ledger_db: Arc<sov_schema_db::DB>,
    /// Access to native DB.
    native_db: Arc<sov_schema_db::DB>,
    /// Access to state DB.
    state_db: Arc<sov_schema_db::DB>,
    /// The number of L2 blocks to keep, and the most a single run prunes.
    distance: u64,
    /// Criteria to decide pruning
    criteria: Box<dyn Criteria + Send + Sync>,
}

impl Pruner {
    pub fn new(
        config: PruningConfig,
        ledger_db: Arc<sov_schema_db::DB>,
        state_db: Arc<sov_schema_db::DB>,
        native_db: Arc<sov_schema_db::DB>,
    ) -> Self {
        // distance is the only criteria implemented at the moment.
        let criteria = Box::new(DistanceCriteria {
            distance: config.distance,
        });
        Self {
            ledger_db,
            state_db,
            native_db,
            distance: config.distance,
            criteria,
        }
    }

    pub fn pending_target(&self) -> anyhow::Result<Option<u64>> {
        self.native_db
            .get::<LastPrunedL2Height>(&PruningHeightKey::PendingTarget)
    }

    pub fn should_prune(&self, last_pruned_l2_height: u64, current_l2_height: u64) -> Option<u64> {
        self.criteria
            .should_prune(last_pruned_l2_height, current_l2_height)
    }

    /// Prunes everything except the last `distance` blocks up to `head`.
    ///
    /// An interrupted run is finished first. Then each run prunes at most `distance` blocks,
    /// as the pruning service does, so that a run's write batches stay bounded.
    pub async fn prune_below_head(&self, node_type: NodeType, head: u64) -> anyhow::Result<u64> {
        anyhow::ensure!(
            self.distance > 0,
            "Pruning distance must be greater than zero"
        );
        let target = head.saturating_sub(self.distance);

        let mut cutoff = self.ledger_db.get::<LastPrunedBlock>(&())?.unwrap_or(0);
        if let Some(pending_target) = self.pending_target()? {
            debug!(pending_target, "Resuming interrupted L2 pruning");
            cutoff = self.prune(node_type, pending_target, None).await?;
        }

        while cutoff < target {
            let up_to_block = cutoff.saturating_add(self.distance).min(target);
            info!(up_to_block, target, "Pruning historical L2 blocks");
            cutoff = self.prune(node_type, up_to_block, None).await?;
        }
        Ok(cutoff)
    }

    /// Prune everything
    pub async fn prune(
        &self,
        node_type: NodeType,
        up_to_block: u64,
        shutdown_signal: Option<GracefulShutdown>,
    ) -> anyhow::Result<u64> {
        let previous_cutoff = self.ledger_db.get::<LastPrunedBlock>(&())?;
        // Blocks up to the cutoff of a finished run have nothing left to prune.
        // An interrupted run may have stopped anywhere, so scan from the start after one.
        let first_l2_block = match (self.pending_target()?, previous_cutoff) {
            (None, Some(cutoff)) => cutoff.saturating_add(1),
            _ => 0,
        };

        let up_to_block = up_to_block.max(previous_cutoff.unwrap_or(0)).max(
            self.native_db
                .get::<LastPrunedL2Height>(&PruningHeightKey::RpcCutoff)?
                .unwrap_or(0),
        );

        // Make the range unavailable to both RPC providers before deleting any data.
        // Keep the target across restarts until every database has finished pruning.
        let mut batch = SchemaBatch::new();
        batch.put::<LastPrunedL2Height>(&PruningHeightKey::RpcCutoff, &up_to_block)?;
        batch.put::<LastPrunedL2Height>(&PruningHeightKey::PendingTarget, &up_to_block)?;
        self.native_db.write_schemas(batch)?;
        self.ledger_db.put::<LastPrunedBlock>(&(), &up_to_block)?;

        let ledger_db = self.ledger_db.clone();
        let native_db = self.native_db.clone();
        let state_db = self.state_db.clone();

        let ledger_shutdown_signal = shutdown_signal.clone();
        let ledger_pruning_handle = tokio::task::spawn_blocking(move || {
            prune_ledger_db(
                node_type,
                ledger_db,
                first_l2_block,
                up_to_block,
                ledger_shutdown_signal.as_ref(),
            )
        });

        let state_shutdown_signal = shutdown_signal.clone();
        let state_db_pruning_handle = tokio::task::spawn_blocking(move || {
            prune_state_db(state_db, up_to_block, state_shutdown_signal.as_ref())
        });

        let native_shutdown_signal = shutdown_signal.clone();
        let native_db_pruning_handle = tokio::task::spawn_blocking(move || {
            prune_native_db(native_db, up_to_block, native_shutdown_signal.as_ref())
        });

        let [ledger_result, state_result, native_result] = future::join_all([
            ledger_pruning_handle,
            state_db_pruning_handle,
            native_db_pruning_handle,
        ])
        .await
        .try_into()
        .expect("join_all returned unexpected number of results");

        check_pruning_result(ledger_result, "ledger")?;
        check_pruning_result(state_result, "state")?;
        check_pruning_result(native_result, "native")?;

        self.native_db
            .delete::<LastPrunedL2Height>(&PruningHeightKey::PendingTarget)?;
        Ok(up_to_block)
    }
}
