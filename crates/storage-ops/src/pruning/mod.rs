use std::sync::Arc;

use citrea_common::config::PruningConfig;
use citrea_common::utils::shutdown_requested;
use citrea_common::NodeType;
use futures::future;
use native::prune_native_db;
use reth_tasks::shutdown::GracefulShutdown;
use sov_db::schema::tables::{LastPrunedBlock, LastPrunedL2Height, PruningHeightKey};
use sov_schema_db::schema::{KeyCodec, ValueCodec};
use sov_schema_db::{Schema, SchemaBatch, DB};
use state::prune_state_db;
use tracing::info;

use self::criteria::{Criteria, DistanceCriteria};
pub use self::service::*;
use crate::pruning::ledger::prune_ledger_db;

pub(crate) mod criteria;
pub(crate) mod ledger;
pub(crate) mod native;
pub(crate) mod service;
pub(crate) mod state;

/// The most writes a pruning task collects before writing them, so that the memory used by a
/// run does not grow with the number of blocks it prunes. Unit tests write tiny batches to
/// cover runs that span several of them.
const MAX_BATCH_WRITES: usize = if cfg!(test) { 3 } else { 100_000 };

/// A write batch that is written out whenever it is full.
struct BoundedBatch<'a> {
    db: &'a DB,
    batch: SchemaBatch,
    writes: usize,
}

impl<'a> BoundedBatch<'a> {
    fn new(db: &'a DB) -> Self {
        Self {
            db,
            batch: SchemaBatch::new(),
            writes: 0,
        }
    }

    fn put<S: Schema>(
        &mut self,
        key: &impl KeyCodec<S>,
        value: &impl ValueCodec<S>,
    ) -> anyhow::Result<()> {
        self.batch.put::<S>(key, value)?;
        self.writes += 1;
        Ok(())
    }

    fn delete<S: Schema>(&mut self, key: &impl KeyCodec<S>) -> anyhow::Result<()> {
        self.batch.delete::<S>(key)?;
        self.writes += 1;
        Ok(())
    }

    /// Writes the batch if it is full. Call it only between writes that may land separately.
    fn write_if_full(&mut self) -> anyhow::Result<()> {
        if self.writes >= MAX_BATCH_WRITES {
            self.write()?;
        }
        Ok(())
    }

    /// Writes what is left in the batch.
    fn write(&mut self) -> anyhow::Result<()> {
        if self.writes > 0 {
            self.db.write_schemas(std::mem::take(&mut self.batch))?;
            self.writes = 0;
        }
        Ok(())
    }
}

/// Checks for a shutdown on the first record and then every few records of a pruning loop.
///
/// A check polls the shutdown future that every pruning task shares. Checking each record makes
/// the tasks contend on it, which measurably slows down a run of all of them.
pub(crate) struct ShutdownCheck<'a> {
    signal: Option<&'a GracefulShutdown>,
    records: u32,
}

impl<'a> ShutdownCheck<'a> {
    pub(crate) const INTERVAL: u32 = 1024;

    pub(crate) fn new(signal: Option<&'a GracefulShutdown>) -> Self {
        Self { signal, records: 0 }
    }

    /// Fails if a shutdown was requested and the check is due.
    pub(crate) fn check(&mut self) -> anyhow::Result<()> {
        let due = self.records.is_multiple_of(Self::INTERVAL);
        self.records = self.records.wrapping_add(1);
        if due && self.signal.is_some_and(shutdown_requested) {
            anyhow::bail!("Shutting down pruner");
        }
        Ok(())
    }
}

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
    /// The number of L2 blocks to keep.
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

    /// Prunes everything except the last `distance` blocks up to `head`, in a single run.
    ///
    /// The run also finishes an interrupted one, since it prunes at least up to its target.
    pub async fn prune_below_head(&self, node_type: NodeType, head: u64) -> anyhow::Result<u64> {
        anyhow::ensure!(
            self.distance > 0,
            "Pruning distance must be greater than zero"
        );
        let target = head.saturating_sub(self.distance);

        let cutoff = self.ledger_db.get::<LastPrunedBlock>(&())?.unwrap_or(0);
        let pending_target = self.pending_target()?;
        if cutoff >= target && pending_target.is_none() {
            return Ok(cutoff);
        }
        let target = target.max(pending_target.unwrap_or(0));
        info!(target, ?pending_target, "Pruning historical L2 blocks");
        self.prune(node_type, target, None).await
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
