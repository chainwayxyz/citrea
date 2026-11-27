use std::sync::Arc;

use sov_db::schema::tables::{
    CommitmentsByNumber, L2BlockByHash, L2BlockByNumber, L2RangeByL1Height, L2StatusHeights,
    PendingProofs, PendingSequencerCommitments, ProverLastScannedSlot, SequencerCommitmentByIndex,
    ShortHeaderProofBySlotHash, SlotByHash, VerifiedBatchProofsBySlotNumber,
};
use sov_db::schema::types::{L2BlockNumber, SlotNumber};
use sov_schema_db::{ScanDirection, SchemaBatch, DB};

use super::{keys_above, slot_hashes_above, slots_above};
use crate::increment_table_counter;
use crate::rollback::types::{LedgerNodeRollback, Result, RollbackContext, RollbackResult};

pub struct FullNodeLedgerRollback {
    ledger_db: Arc<DB>,
}

impl FullNodeLedgerRollback {
    pub fn new(ledger_db: Arc<DB>) -> Self {
        Self { ledger_db }
    }

    fn rollback_l2(&self, l2_target: u64, mut rollback_result: RollbackResult) -> Result {
        let mut batch = SchemaBatch::new();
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

        self.ledger_db.write_schemas(batch)?;
        Ok(rollback_result)
    }

    fn rollback_commitments(
        &self,
        last_sequencer_commitment_index: u32,
        mut rollback_result: RollbackResult,
    ) -> Result {
        let mut batch = SchemaBatch::new();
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

        self.ledger_db.write_schemas(batch)?;
        Ok(rollback_result)
    }

    fn rollback_slots(&self, l1_target: u64, mut rollback_result: RollbackResult) -> Result {
        let mut batch = SchemaBatch::new();

        // Processing an L1 block writes its rows before it advances the last scanned L1 height,
        // so rows of the block that was in progress when the node stopped lie above it.
        for slot in slots_above::<L2RangeByL1Height>(&self.ledger_db, l1_target)? {
            batch.delete::<L2RangeByL1Height>(&slot)?;
            increment_table_counter!("L2RangeByL1Height", rollback_result);
        }

        for slot in slots_above::<CommitmentsByNumber>(&self.ledger_db, l1_target)? {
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
            batch.delete::<L2StatusHeights>(&key)?;
            increment_table_counter!("L2StatusHeights", rollback_result);
        }

        for slot_hash in slot_hashes_above(&self.ledger_db, l1_target)? {
            batch.delete::<ShortHeaderProofBySlotHash>(&slot_hash)?;
            increment_table_counter!("ShortHeaderProofBySlotHash", rollback_result);
            batch.delete::<SlotByHash>(&slot_hash)?;
            increment_table_counter!("SlotByHash", rollback_result);
        }

        self.ledger_db.write_schemas(batch)?;
        Ok(rollback_result)
    }

    fn clear_pending_proofs(&self, l1_target: u64, mut rollback_result: RollbackResult) -> Result {
        let mut batch = SchemaBatch::new();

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

        self.ledger_db.write_schemas(batch)?;

        Ok(rollback_result)
    }

    fn clear_pending_sequencer_commitments(
        &self,
        l1_target: u64,
        mut rollback_result: RollbackResult,
    ) -> Result {
        let mut batch = SchemaBatch::new();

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

        self.ledger_db.write_schemas(batch)?;
        Ok(rollback_result)
    }
}

impl LedgerNodeRollback for FullNodeLedgerRollback {
    fn execute(&self, context: RollbackContext) -> Result {
        let mut rollback_result = RollbackResult::default();

        if let Some(l2_target) = context.l2_target {
            rollback_result = self.rollback_l2(l2_target, rollback_result)?;
        }

        if let Some(last_sequencer_commitment_index) = context.last_sequencer_commitment_index {
            rollback_result =
                self.rollback_commitments(last_sequencer_commitment_index, rollback_result)?;
        }

        if let Some(l1_target) = context.l1_target {
            rollback_result = self.rollback_slots(l1_target, rollback_result)?;
            rollback_result = self.clear_pending_proofs(l1_target, rollback_result)?;
            rollback_result =
                self.clear_pending_sequencer_commitments(l1_target, rollback_result)?;

            // Without a last scanned L1 height, the node scans from its configured start height.
            if self.ledger_db.get::<ProverLastScannedSlot>(&())?.is_some() {
                self.ledger_db
                    .put::<ProverLastScannedSlot>(&(), &SlotNumber(l1_target))?;
            }
        }
        self.ledger_db.flush()?;
        Ok(rollback_result)
    }
}
