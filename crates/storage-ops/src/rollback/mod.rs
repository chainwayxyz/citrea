use std::sync::Arc;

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
        }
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
        let last_scanned_l1_height = self
            .ledger_db
            .get::<ProverLastScannedSlot>(&())?
            .unwrap_or(SlotNumber(0))
            .0;

        if let Some(l1_target) = l1_target {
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

        // If node is light client, the target version is the L1 height
        // as light client prover does not hold L2 state.
        let target_version = match node_type {
            NodeType::FullNode | NodeType::BatchProver | NodeType::Sequencer => {
                l2_target.map(|l2| l2 + 1)
            } // +1 because version = height + 1
            NodeType::LightClientProver => match l1_target {
                Some(_) if last_scanned_l1_height == 0 => {
                    info!("No state rollback needed: no L1 slots have been scanned.");
                    None
                }
                Some(l1_target) => {
                    // Get highest state version from the state DB
                    let state_db_last_version = StateDB::new(self.state_db.clone())
                        .next_version()
                        .saturating_sub(1);

                    // Each scanned L1 block adds one state version on top of the empty tree at
                    // version 0, so the last state version cannot exceed the number of L1 heights
                    // up to the last scanned one. It equals the last scanned height when the
                    // initial DA height is 1.
                    anyhow::ensure!(
                        state_db_last_version <= last_scanned_l1_height + 1,
                        "State DB version {state_db_last_version} is ahead of the last scanned L1 height {last_scanned_l1_height}"
                    );

                    // This is done because the state DB version will start from 0 but the L1 height starts from a random value
                    // We take the difference with the last scanned l1 height and the target l1 height we want to rollback to
                    // and subtract it from the latest state DB version to get the target state version.
                    let difference = last_scanned_l1_height.saturating_sub(l1_target);
                    Some(state_db_last_version.saturating_sub(difference))
                }
                None => None,
            },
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
