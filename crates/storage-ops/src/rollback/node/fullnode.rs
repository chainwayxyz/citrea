use std::sync::Arc;

use sov_db::schema::tables::{
    CommitmentsByNumber, L2BlockByHash, L2BlockByNumber, L2RangeByL1Height, L2StatusHeights,
    PendingProofs, PendingSequencerCommitments, ProverLastScannedSlot, SequencerCommitmentByIndex,
    ShortHeaderProofBySlotHash, SlotByHash, VerifiedBatchProofsBySlotNumber,
};
use sov_db::schema::types::batch_proof::{StoredBatchProofOutput, StoredVerifiedProof};
use sov_db::schema::types::{L2BlockNumber, L2HeightAndIndex, L2HeightStatus, SlotNumber};
use sov_schema_db::{ScanDirection, SchemaBatch, DB};

use super::{keys_above, keys_matching, slot_hashes_above, slots_above};
use crate::increment_table_counter;
use crate::rollback::types::{LedgerNodeRollback, Result, RollbackContext, RollbackResult};

pub struct FullNodeLedgerRollback {
    ledger_db: Arc<DB>,
}

impl FullNodeLedgerRollback {
    pub fn new(ledger_db: Arc<DB>) -> Self {
        Self { ledger_db }
    }

    fn rollback_l2(
        &self,
        l2_target: u64,
        batch: &mut SchemaBatch,
        mut rollback_result: RollbackResult,
    ) -> Result {
        // Begin rollback for L2 tables
        let mut l2_blocks = self
            .ledger_db
            .iter_with_direction::<L2BlockByNumber>(Default::default(), ScanDirection::Backward)?;
        l2_blocks.seek_to_last();

        for record in l2_blocks {
            let record = record?;
            let l2_block_number = record.key;
            let l2_block_hash = record.value.hash;

            if l2_block_number <= L2BlockNumber(l2_target) {
                break;
            }

            batch.delete::<L2BlockByNumber>(&l2_block_number)?;
            increment_table_counter!("L2BlockByNumber", rollback_result);

            batch.delete::<L2BlockByHash>(&l2_block_hash)?;
            increment_table_counter!("L2BlockByHash", rollback_result);
        }

        Ok(rollback_result)
    }

    fn rollback_commitments(
        &self,
        last_sequencer_commitment_index: u32,
        batch: &mut SchemaBatch,
        mut rollback_result: RollbackResult,
    ) -> Result {
        let mut comm_iter = self
            .ledger_db
            .iter_with_direction::<SequencerCommitmentByIndex>(
                Default::default(),
                ScanDirection::Backward,
            )?;
        comm_iter.seek_to_last();

        for record in comm_iter {
            let comm_idx = record?.key;
            if comm_idx <= last_sequencer_commitment_index {
                break;
            }

            batch.delete::<SequencerCommitmentByIndex>(&comm_idx)?;
            increment_table_counter!("SequencerCommitmentByIndex", rollback_result);

            batch.delete::<PendingSequencerCommitments>(&comm_idx)?;
            increment_table_counter!("PendingSequencerCommitments", rollback_result);
        }

        Ok(rollback_result)
    }

    fn rollback_slots(
        &self,
        l1_target: u64,
        last_sequencer_commitment_index: Option<u32>,
        batch: &mut SchemaBatch,
        mut rollback_result: RollbackResult,
    ) -> Result {
        // The rescan of an L1 block skips the commitments that are stored, so it does not write
        // the rows of the commitments that the rollback keeps again.
        let ensure_commitment_rolled_back = |index: u32, row: &str| -> anyhow::Result<()> {
            let kept = last_sequencer_commitment_index.is_none_or(|last| index <= last)
                && self
                    .ledger_db
                    .get::<SequencerCommitmentByIndex>(&index)?
                    .is_some();
            anyhow::ensure!(
                !kept,
                "Cannot roll back to L1 height {l1_target}: {row} records sequencer commitment {index}, which the rollback keeps, and the rescan would not restore the row as it skips stored commitments. Roll back that commitment too, or roll back to an earlier L1 height"
            );
            Ok(())
        };

        // Processing an L1 block writes its rows before it advances the last scanned L1 height,
        // so rows of the block that was in progress when the node stopped lie above it.
        for slot in slots_above::<L2RangeByL1Height>(&self.ledger_db, l1_target)? {
            batch.delete::<L2RangeByL1Height>(&slot)?;
            increment_table_counter!("L2RangeByL1Height", rollback_result);
        }

        for slot in slots_above::<CommitmentsByNumber>(&self.ledger_db, l1_target)? {
            for commitment in self
                .ledger_db
                .get::<CommitmentsByNumber>(&slot)?
                .unwrap_or_default()
            {
                ensure_commitment_rolled_back(
                    commitment.index,
                    &format!("The commitments of L1 height {}", slot.0),
                )?;
            }
            batch.delete::<CommitmentsByNumber>(&slot)?;
            increment_table_counter!("CommitmentsByNumber", rollback_result);
        }

        for slot in slots_above::<VerifiedBatchProofsBySlotNumber>(&self.ledger_db, l1_target)? {
            batch.delete::<VerifiedBatchProofsBySlotNumber>(&slot)?;
            increment_table_counter!("VerifiedBatchProofsBySlotNumber", rollback_result);
        }

        // The node reads and updates the status row with the highest L1 height, so a row left
        // above the target would keep reporting heights of the discarded L1 blocks.
        for key in keys_above::<L2StatusHeights>(&self.ledger_db, l1_target, |key| key.1)? {
            // A commitment can be found before the target and committed after it, once the node
            // has synced its L2 blocks.
            if key.0 == L2HeightStatus::Committed {
                if let Some(committed) = self.ledger_db.get::<L2StatusHeights>(&key)? {
                    ensure_commitment_rolled_back(
                        committed.commitment_index,
                        &format!("The committed L2 height at L1 height {}", key.1),
                    )?;
                }
            }
            batch.delete::<L2StatusHeights>(&key)?;
            increment_table_counter!("L2StatusHeights", rollback_result);
        }

        for slot_hash in slot_hashes_above(&self.ledger_db, l1_target)? {
            batch.delete::<ShortHeaderProofBySlotHash>(&slot_hash)?;
            increment_table_counter!("ShortHeaderProofBySlotHash", rollback_result);
            batch.delete::<SlotByHash>(&slot_hash)?;
            increment_table_counter!("SlotByHash", rollback_result);
        }

        Ok(rollback_result)
    }

    fn clear_pending_proofs(
        &self,
        l1_target: u64,
        batch: &mut SchemaBatch,
        mut rollback_result: RollbackResult,
    ) -> Result {
        // ledger_db.drop_cf requires a mutable ref to DB so we just iterate.
        let mut pending_proofs = self
            .ledger_db
            .iter_with_direction::<PendingProofs>(Default::default(), ScanDirection::Backward)?;
        pending_proofs.seek_to_last();

        for pending_proof in pending_proofs {
            let pending_proof = pending_proof?;
            let (_, proof_l1_height) = pending_proof.value;

            if proof_l1_height <= l1_target {
                continue;
            }

            batch.delete::<PendingProofs>(&pending_proof.key)?;
            increment_table_counter!("PendingProofs", rollback_result);
        }

        Ok(rollback_result)
    }

    /// Moves the proofs found at or below the target, but accepted above it, back to the pending
    /// proofs.
    ///
    /// A proof waits as pending until the commitments and the proofs it builds on are processed,
    /// which can happen in a later L1 block. The node then stores it as verified under the L1 block
    /// that it was found in, records it as proven at the current block, and drops it from the
    /// pending proofs. The rollback deletes the proven height, and the rescan of the blocks above
    /// the target would not find the proof again, so every later proof would wait for it.
    fn requeue_proofs_accepted_above(
        &self,
        l1_target: u64,
        batch: &mut SchemaBatch,
        mut rollback_result: RollbackResult,
    ) -> Result {
        // The node reads its proven height from the status row with the highest L1 height. If
        // that row is kept, so is every proof that the node accepted.
        if self
            .highest_proven_row_at_or_below(u64::MAX)?
            .is_none_or(|(l1_height, _)| l1_height <= l1_target)
        {
            return Ok(rollback_result);
        }

        // Each accepted proof ends at a higher commitment index than the proven height before
        // it, and becomes the proven height. A verified proof that ends after the proven height
        // that the rollback keeps was accepted after it.
        let kept_proven_index = self
            .highest_proven_row_at_or_below(l1_target)?
            .map_or(0, |(_, proven)| proven.commitment_index);

        // Proofs found above the target are deleted, and the rescan finds them again.
        for slot in keys_matching::<VerifiedBatchProofsBySlotNumber>(&self.ledger_db, |slot| {
            slot.0 <= l1_target
        })? {
            let proofs = self
                .ledger_db
                .get::<VerifiedBatchProofsBySlotNumber>(&slot)?
                .unwrap_or_default();
            let (kept, requeued): (Vec<_>, Vec<_>) = proofs
                .into_iter()
                .partition(|proof| commitment_index_range(proof).1 <= kept_proven_index);
            if requeued.is_empty() {
                continue;
            }

            for proof in requeued {
                let (min_index, max_index) = commitment_index_range(&proof);
                tracing::warn!(
                    "Requeuing the proof of commitments {min_index}-{max_index} found at L1 height {}, as it was accepted after L1 height {l1_target}",
                    slot.0
                );
                // This runs after `clear_pending_proofs`, and the last write of a key in a batch
                // wins, so this replaces the deletion of a pending proof of the same commitments
                // found above the target.
                batch.put::<PendingProofs>(&(min_index, max_index), &(proof.proof, slot.0))?;
            }

            // Accepting the proof again stores it under its L1 height once more.
            if kept.is_empty() {
                batch.delete::<VerifiedBatchProofsBySlotNumber>(&slot)?;
            } else {
                batch.put::<VerifiedBatchProofsBySlotNumber>(&slot, &kept)?;
            }
            increment_table_counter!("VerifiedBatchProofsBySlotNumber", rollback_result);
        }

        Ok(rollback_result)
    }

    /// Returns the L1 height and the value of the proven status row with the highest L1 height at
    /// or below `l1_height`.
    fn highest_proven_row_at_or_below(
        &self,
        l1_height: u64,
    ) -> anyhow::Result<Option<(u64, L2HeightAndIndex)>> {
        let mut rows = self
            .ledger_db
            .iter_with_direction::<L2StatusHeights>(Default::default(), ScanDirection::Backward)?;
        rows.seek_for_prev(&(L2HeightStatus::Proven, l1_height))?;
        match rows.next().transpose()? {
            Some(row) if row.key.0 == L2HeightStatus::Proven => Ok(Some((row.key.1, row.value))),
            _ => Ok(None),
        }
    }

    fn clear_pending_sequencer_commitments(
        &self,
        l1_target: u64,
        batch: &mut SchemaBatch,
        mut rollback_result: RollbackResult,
    ) -> Result {
        let mut pending_sequencer_commitments = self
            .ledger_db
            .iter_with_direction::<PendingSequencerCommitments>(
                Default::default(),
                ScanDirection::Backward,
            )?;
        pending_sequencer_commitments.seek_to_last();

        for sequencer_commitment in pending_sequencer_commitments {
            let sequencer_commitment = sequencer_commitment?;
            let (_, commitment_l1_height) = sequencer_commitment.value;
            if commitment_l1_height <= l1_target {
                continue;
            }
            batch.delete::<PendingSequencerCommitments>(&sequencer_commitment.key)?;

            increment_table_counter!("PendingSequencerCommitments", rollback_result);
        }

        Ok(rollback_result)
    }
}

/// Returns the first and last sequencer commitment indices that `proof` proves.
fn commitment_index_range(proof: &StoredVerifiedProof) -> (u32, u32) {
    match &proof.proof_output {
        StoredBatchProofOutput::V3(output) => output.sequencer_commitment_index_range,
    }
}

impl LedgerNodeRollback for FullNodeLedgerRollback {
    fn prepare(&self, context: RollbackContext, batch: &mut SchemaBatch) -> Result {
        let mut rollback_result = RollbackResult::default();

        if let Some(l2_target) = context.l2_target {
            rollback_result = self.rollback_l2(l2_target, batch, rollback_result)?;
        }

        if let Some(last_sequencer_commitment_index) = context.last_sequencer_commitment_index {
            rollback_result =
                self.rollback_commitments(last_sequencer_commitment_index, batch, rollback_result)?;
        }

        if let Some(l1_target) = context.l1_target {
            rollback_result = self.rollback_slots(
                l1_target,
                context.last_sequencer_commitment_index,
                batch,
                rollback_result,
            )?;
            rollback_result = self.clear_pending_proofs(l1_target, batch, rollback_result)?;
            rollback_result =
                self.requeue_proofs_accepted_above(l1_target, batch, rollback_result)?;
            rollback_result =
                self.clear_pending_sequencer_commitments(l1_target, batch, rollback_result)?;

            // Without a last scanned L1 height, the node scans from its configured start height.
            if self.ledger_db.get::<ProverLastScannedSlot>(&())?.is_some() {
                batch.put::<ProverLastScannedSlot>(&(), &SlotNumber(l1_target))?;
            }
        }
        Ok(rollback_result)
    }
}
