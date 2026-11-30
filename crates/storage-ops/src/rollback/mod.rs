use std::sync::Arc;

use anyhow::Context;
use citrea_common::NodeType;
use ledger::prepare_ledger_rollback;
use native::prepare_native_db_rollback;
use sov_db::schema::tables::{
    LastPrunedBlock, LightClientProofBySlotNumber, ProverLastScannedSlot,
};
use sov_db::schema::types::light_client_proof::StoredLightClientProof;
use sov_db::schema::types::SlotNumber;
use sov_db::state_db::StateDB;
use sov_schema_db::rocksdb::WriteBatch;
use state::prepare_state_db_rollback;
use tracing::info;
use types::RollbackContext;

mod ledger;
mod native;
mod node;
mod state;
#[cfg(test)]
mod tests;
mod types;
mod versioned;

/// The rollback of the state or native DB, built but not written yet.
pub(crate) struct PreparedRollback {
    batch: WriteBatch,
    /// How many versioned values the rollback deletes.
    deletions: u64,
}

impl PreparedRollback {
    /// Writes the rollback in one atomic, synchronous write.
    fn commit(self, db: &sov_schema_db::DB, db_name: &str) -> anyhow::Result<()> {
        db.write(self.batch)?;
        info!(
            "Rolled back {} versioned values from {db_name} DB",
            self.deletions
        );
        Ok(())
    }
}

/// Returns the result of the task that built the rollback of `db_name`, or the error that names
/// the database.
fn prepared<T>(
    result: Result<anyhow::Result<T>, tokio::task::JoinError>,
    db_name: &str,
) -> Result<T, String> {
    match result {
        Ok(Ok(prepared)) => Ok(prepared),
        Ok(Err(e)) => Err(format!("Failed to roll back {db_name} database: {e:?}")),
        Err(e) => Err(format!(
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

        // A wrong initial DA height maps the target to another state version, and rolling back to
        // it cannot be undone. The prover stores a proof for every L1 block it has processed
        // before it moves the cursor past it, so the proof of the target identifies its version.
        let proof = self
            .ledger_db
            .get::<LightClientProofBySlotNumber>(&SlotNumber(l1_target))?;

        // Version 0 is the empty tree. Each L1 block starting at the configured initial height
        // commits one version, even if the ledger cursor still points to the previous block.
        let Some(block_offset) = l1_target.checked_sub(initial_da_height) else {
            anyhow::ensure!(
                proof.is_none(),
                "L1 height {l1_target} has a light-client proof, so the initial DA height cannot be {initial_da_height}"
            );
            // The block before the initial height has no proof, whatever the initial height is.
            // If the prover processed the initial block, its proof checks the initial height
            // instead: one that is too low would move the cursor before the real one, and the
            // prover would refuse to process the next block.
            if last_scanned_l1_height >= initial_da_height {
                let initial_proof = self
                    .ledger_db
                    .get::<LightClientProofBySlotNumber>(&SlotNumber(initial_da_height))?
                    .with_context(|| {
                        format!("L1 height {initial_da_height} has no light-client proof, so it cannot be the initial DA height")
                    })?;
                self.ensure_light_client_proof_matches_version(
                    initial_da_height,
                    &initial_proof,
                    1,
                    initial_da_height,
                )?;
            }
            return Ok(0);
        };
        let target_version = block_offset
            .checked_add(1)
            .context("Light-client rollback target exceeds the maximum state version")?;

        let proof = proof.with_context(|| {
            format!("Cannot roll back to L1 height {l1_target} as it has no light-client proof")
        })?;
        self.ensure_light_client_proof_matches_version(
            l1_target,
            &proof,
            target_version,
            initial_da_height,
        )?;
        Ok(target_version)
    }

    /// Ensures that the light-client proof of `l1_height` commits to state version `version`.
    fn ensure_light_client_proof_matches_version(
        &self,
        l1_height: u64,
        proof: &StoredLightClientProof,
        version: u64,
        initial_da_height: u64,
    ) -> anyhow::Result<()> {
        let state = StateDB::new(self.state_db.clone());
        let state_root = jmt::Sha256Jmt::new(&state)
            .get_root_hash_option(version)?
            .with_context(|| {
                format!("State DB is missing version {version} for L1 height {l1_height}")
            })?;
        anyhow::ensure!(
            state_root.0 == proof.light_client_proof_output.lcp_state_root,
            "The state root of version {version} does not match the light-client proof of L1 height {l1_height}. Is the initial DA height {initial_da_height} correct?"
        );
        Ok(())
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
        // Only the full node and the batch prover resume scanning L1 from their last scanned L1
        // height. The sequencer only reports it and recovers its L1 position from the
        // light-client contract.
        if let (Some(l1_target), NodeType::FullNode | NodeType::BatchProver) =
            (l1_target, node_type)
        {
            // Without a last scanned L1 height, the node starts scanning at its configured height,
            // and the ledger rollback keeps it that way.
            if let Some(SlotNumber(last_scanned_l1_height)) =
                self.ledger_db.get::<ProverLastScannedSlot>(&())?
            {
                // The ledger rollback sets the last scanned L1 height to the target. A target above
                // it would move the last scanned height forward and make the node skip L1 blocks.
                anyhow::ensure!(
                    l1_target <= last_scanned_l1_height,
                    "Cannot roll back to L1 height {l1_target} as the last scanned L1 height is {last_scanned_l1_height}"
                );
            }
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

        // Every database rollback is built before any is written, so that a row that cannot be
        // rolled back leaves every database untouched.
        let ledger_db = self.ledger_db.clone();
        let context = RollbackContext {
            l2_target,
            l1_target,
            last_sequencer_commitment_index,
        };
        let ledger = tokio::task::spawn_blocking(move || {
            prepare_ledger_rollback(node_type, ledger_db, context)
        });
        let versioned = target_version.map(|target_version| {
            let state_db = self.state_db.clone();
            let native_db = self.native_db.clone();
            (
                tokio::task::spawn_blocking(move || {
                    prepare_state_db_rollback(&state_db, target_version)
                }),
                tokio::task::spawn_blocking(move || {
                    prepare_native_db_rollback(&native_db, target_version)
                }),
            )
        });

        let ledger = prepared(ledger.await, "ledger");
        let (state, native) = match versioned {
            Some((state, native)) => (
                prepared(state.await, "state").map(Some),
                prepared(native.await, "native").map(Some),
            ),
            None => (Ok(None), Ok(None)),
        };
        let (ledger, state, native) = match (ledger, state, native) {
            (Ok(ledger), Ok(state), Ok(native)) => (ledger, state, native),
            (ledger, state, native) => {
                let errors = [ledger.err(), state.err(), native.err()];
                anyhow::bail!(
                    "{}\nNo database was rolled back.",
                    errors.into_iter().flatten().collect::<Vec<_>>().join("\n")
                );
            }
        };

        // The ledger goes first and the state last. On start, a node compares only its ledger and
        // state heights: it rolls a state one L2 block ahead of its ledger back, refuses to start
        // with the state further ahead or behind, and takes matching heights as a finished
        // rollback. Nothing checks the native DB, so it must be rolled back before the state.
        let ledger_db = self.ledger_db.clone();
        let state_db = self.state_db.clone();
        let native_db = self.native_db.clone();
        tokio::task::spawn_blocking(move || {
            ledger
                .commit(&ledger_db)
                .context("Failed to roll back ledger database. No database was rolled back.")?;
            if let Some(native) = native {
                native.commit(&native_db, "native").context(
                    "Failed to roll back native database after the ledger database was rolled back. Run the rollback again before starting the node.",
                )?;
            }
            if let Some(state) = state {
                state.commit(&state_db, "state").context(
                    "Failed to roll back state database after the ledger and native databases were rolled back. Run the rollback again before starting the node.",
                )?;
            }
            anyhow::Ok(())
        })
        .await
        .context("Rollback task panicked")??;

        Ok(())
    }
}
