use std::sync::Arc;

use anyhow::Context;
use citrea_common::NodeType;
use futures::future;
use ledger::rollback_ledger;
use native::rollback_native_db;
use sov_db::schema::tables::{LastPrunedBlock, ProverLastScannedSlot};
use sov_db::schema::types::SlotNumber;
use sov_db::state_db::StateDB;
use state::rollback_state_db;
use tracing::info;
use types::RollbackContext;

mod ledger;
mod native;
mod node;
pub mod service;
mod state;
#[cfg(test)]
mod tests;
mod types;

fn check_rollback_result(
    result: Result<anyhow::Result<()>, tokio::task::JoinError>,
    db_name: &str,
) -> anyhow::Result<()> {
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(anyhow::anyhow!(
            "Failed to roll back {db_name} database: {e:?}"
        )),
        Err(e) => Err(anyhow::anyhow!(
            "Rollback task for {db_name} database panicked: {e:?}"
        )),
    }
}

pub struct Rollback {
    /// Access to ledger tables.
    ledger_db: Arc<sov_schema_db::DB>,
    /// Access to native DB.
    native_db: Arc<sov_schema_db::DB>,
    /// Access to state DB.
    state_db: Arc<sov_schema_db::DB>,
    /// The first L1 block the light-client prover processes.
    light_client_initial_da_height: Option<u64>,
}

impl Rollback {
    pub fn new(
        ledger_db: Arc<sov_schema_db::DB>,
        state_db: Arc<sov_schema_db::DB>,
        native_db: Arc<sov_schema_db::DB>,
    ) -> Self {
        // distance is the only criteria implemented at the moment.
        Self {
            ledger_db,
            state_db,
            native_db,
            light_client_initial_da_height: None,
        }
    }

    /// Supplies the prover's configured starting height for light-client L1 rollback.
    pub fn with_light_client_initial_da_height(mut self, initial_da_height: u64) -> Self {
        self.light_client_initial_da_height = Some(initial_da_height);
        self
    }

    fn light_client_target_version(&self, l1_target: u64) -> anyhow::Result<u64> {
        let initial_da_height = self
            .light_client_initial_da_height
            .context("The initial DA height is required for light-client L1 rollback")?;
        let last_scanned_l1_height = self
            .ledger_db
            .get::<ProverLastScannedSlot>(&())?
            .map(|slot| slot.0)
            .or_else(|| initial_da_height.checked_sub(1))
            .context("Cannot roll back the light client before it has scanned L1 block 0")?;
        anyhow::ensure!(
            l1_target <= last_scanned_l1_height,
            "Cannot roll back to L1 height {l1_target} as the last scanned L1 height is {last_scanned_l1_height}"
        );
        anyhow::ensure!(
            l1_target >= initial_da_height.saturating_sub(1),
            "Cannot roll back to L1 height {l1_target} as the initial DA height is {initial_da_height}"
        );

        // Version 0 is the empty tree. Each L1 block starting at the configured initial height
        // commits one version, even if the ledger cursor still points to the previous block.
        let Some(block_offset) = l1_target.checked_sub(initial_da_height) else {
            return Ok(0);
        };
        let target_version = block_offset
            .checked_add(1)
            .context("Light-client rollback target exceeds the maximum state version")?;
        let state = StateDB::new(self.state_db.clone());
        anyhow::ensure!(
            jmt::Sha256Jmt::new(&state)
                .get_root_hash_option(target_version)?
                .is_some(),
            "State DB is missing version {target_version} for L1 height {l1_target}"
        );
        Ok(target_version)
    }

    /// Rollback the provided L2/L1 block combination.
    pub async fn execute(
        &self,
        node_type: NodeType,
        l2_target: Option<u64>,
        l1_target: Option<u64>,
        last_sequencer_commitment_index: Option<u32>,
    ) -> anyhow::Result<()> {
        info!(
            "Rolling back {:?} node until L2 {:?}, L1 {:?}",
            node_type, l2_target, l1_target
        );

        // Validate the targets before touching any database, so that an invalid target leaves
        // every database untouched.
        // The sequencer uses this marker for reporting and recovers its L1 position from
        // the light-client contract.
        if let (Some(l1_target), NodeType::FullNode | NodeType::BatchProver) =
            (l1_target, node_type)
        {
            let last_scanned_l1_height = self
                .ledger_db
                .get::<ProverLastScannedSlot>(&())?
                .unwrap_or(SlotNumber(0))
                .0;

            // The ledger rollback sets the last scanned L1 height to the target. A target above it
            // would move the last scanned height forward and make the node skip L1 blocks.
            anyhow::ensure!(
                l1_target <= last_scanned_l1_height,
                "Cannot roll back to L1 height {l1_target} as the last scanned L1 height is {last_scanned_l1_height}"
            );
        }

        if let (Some(l2_target), NodeType::FullNode | NodeType::BatchProver | NodeType::Sequencer) =
            (l2_target, node_type)
        {
            // Pruning up to an L2 height deletes the JMT nodes that only the state below that
            // height references, so that state cannot be rolled back to.
            if let Some(last_pruned_l2_height) = self.ledger_db.get::<LastPrunedBlock>(&())? {
                anyhow::ensure!(
                    l2_target >= last_pruned_l2_height,
                    "Cannot roll back to L2 height {l2_target} as the state below L2 height {last_pruned_l2_height} has been pruned"
                );
            }
        }

        let target_version = match node_type {
            NodeType::FullNode | NodeType::BatchProver | NodeType::Sequencer => {
                // State version is L2 height + 1. If that overflows, no state can be newer.
                l2_target.and_then(|l2| l2.checked_add(1))
            }
            NodeType::LightClientProver => l1_target
                .map(|l1_target| self.light_client_target_version(l1_target))
                .transpose()?,
        };

        let mut db_names = Vec::with_capacity(3);
        let mut futures = Vec::with_capacity(3);

        let ledger_db = self.ledger_db.clone();
        let native_db = self.native_db.clone();
        let state_db = self.state_db.clone();

        let ledger_rollback_handle = tokio::task::spawn_blocking(move || {
            let context = RollbackContext {
                l2_target,
                l1_target,
                last_sequencer_commitment_index,
            };
            rollback_ledger(node_type, ledger_db, context)
        });
        db_names.push("ledger");
        futures.push(ledger_rollback_handle);

        if let Some(target_version) = target_version {
            let state_db_rollback_handle =
                tokio::task::spawn_blocking(move || rollback_state_db(state_db, target_version));

            db_names.push("state");
            futures.push(state_db_rollback_handle);

            let native_db_rollback_handle =
                tokio::task::spawn_blocking(move || rollback_native_db(native_db, target_version));

            db_names.push("native");
            futures.push(native_db_rollback_handle);
        };

        let results = future::join_all(futures).await;
        for (db_name, result) in db_names.into_iter().zip(results) {
            check_rollback_result(result, db_name)?;
        }

        Ok(())
    }
}
