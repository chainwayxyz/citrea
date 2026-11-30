use std::sync::Arc;

use sov_db::schema::tables::{
    CommitmentIndicesByJobId, CommitmentIndicesByL1, JobIdOfCommitment, L2BlockByHash,
    L2BlockByNumber, PendingL1SubmissionJobs, ProofByJobId, ProverLastScannedSlot,
    ProverPendingCommitments, ProverStateDiffs, ProvingSessionInfoByJobId,
    SequencerCommitmentByIndex, ShortHeaderProofBySlotHash, SlotByHash,
};
use sov_db::schema::types::{L2BlockNumber, SlotNumber};
use sov_schema_db::{ScanDirection, SchemaBatch, DB};

use super::{slot_hashes_above, slots_above};
use crate::increment_table_counter;
use crate::rollback::types::{LedgerNodeRollback, Result, RollbackContext, RollbackResult};

pub struct BatchProverLedgerRollback {
    ledger_db: Arc<DB>,
}

impl BatchProverLedgerRollback {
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

            batch.delete::<ProverStateDiffs>(&l2_block_number)?;
            increment_table_counter!("ProverStateDiffs", rollback_result);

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
        // First handle sequencer commitments
        let mut comm_iter = self
            .ledger_db
            .iter_with_direction::<SequencerCommitmentByIndex>(
                Default::default(),
                ScanDirection::Backward,
            )?;
        comm_iter.seek_to_last();

        // Delete individual commitment entries
        for record in comm_iter {
            let comm_idx = record?.key;
            if comm_idx <= last_sequencer_commitment_index {
                break;
            }

            batch.delete::<SequencerCommitmentByIndex>(&comm_idx)?;
            increment_table_counter!("SequencerCommitmentByIndex", rollback_result);

            batch.delete::<JobIdOfCommitment>(&comm_idx)?;
            increment_table_counter!(JobIdOfCommitment::table_name(), rollback_result);

            batch.delete::<ProverPendingCommitments>(&comm_idx)?;
            increment_table_counter!("ProverPendingCommitments", rollback_result);
        }

        // Now handle jobs that contain commitments we're rolling back. A job that covers any
        // rolled back commitment and whose proof is not on DA yet is dropped as a whole: resuming
        // or submitting it would prove deleted commitments. Its remaining commitments go back to
        // pending to be proven again.
        let mut jobs_iter = self
            .ledger_db
            .iter_with_direction::<CommitmentIndicesByJobId>(
                Default::default(),
                ScanDirection::Backward,
            )?;
        jobs_iter.seek_to_last();

        for job_record in jobs_iter {
            let job_record = job_record?;
            let job_id = job_record.key;
            let commitment_indices = job_record.value;

            if commitment_indices
                .iter()
                .all(|&idx| idx <= last_sequencer_commitment_index)
            {
                continue;
            }

            let kept_indices: Vec<u32> = commitment_indices
                .iter()
                .copied()
                .filter(|&idx| idx <= last_sequencer_commitment_index)
                .collect();

            // A proof that was already sent to DA still proves the kept commitments, so proving
            // them again would only pay for a duplicate. The job keeps the record of the sent
            // proof and only lists the kept commitments, as the rolled back ones are deleted.
            if !kept_indices.is_empty()
                && self
                    .ledger_db
                    .get::<ProofByJobId>(&job_id)?
                    .is_some_and(|proof| proof.l1_tx_id.is_some())
            {
                tracing::warn!(
                    "Keeping job {} whose proof was sent to DA. Job indices: {:?}, kept: {:?}",
                    job_id,
                    commitment_indices,
                    kept_indices
                );
                batch.put::<CommitmentIndicesByJobId>(&job_id, &kept_indices)?;
                continue;
            }

            let mut rescheduled = vec![];
            for idx in kept_indices {
                // `set_commitments` queues a commitment again without removing it from its job, so
                // a newer job can own it, and may have published its proof already. Only the
                // commitments that this job still owns lose their assignment and are proven again.
                if self.ledger_db.get::<JobIdOfCommitment>(&idx)? != Some(job_id) {
                    continue;
                }
                batch.delete::<JobIdOfCommitment>(&idx)?;
                increment_table_counter!(JobIdOfCommitment::table_name(), rollback_result);

                // The prover reads every pending commitment from the stored commitments.
                if self
                    .ledger_db
                    .get::<SequencerCommitmentByIndex>(&idx)?
                    .is_some()
                {
                    batch.put::<ProverPendingCommitments>(&idx, &())?;
                    rescheduled.push(idx);
                }
            }

            tracing::warn!(
                "Dropping job {} with rolled back commitments. Job indices: {:?}, rescheduling for proving: {:?}",
                job_id,
                commitment_indices,
                rescheduled
            );

            batch.delete::<CommitmentIndicesByJobId>(&job_id)?;
            increment_table_counter!("CommitmentIndicesByJobId", rollback_result);

            batch.delete::<PendingL1SubmissionJobs>(&job_id)?;
            increment_table_counter!("PendingL1SubmissionJobs", rollback_result);

            batch.delete::<ProofByJobId>(&job_id)?;
            increment_table_counter!("ProofByJobId", rollback_result);

            batch.delete::<ProvingSessionInfoByJobId>(&job_id)?;
            increment_table_counter!("ProvingSessionInfoByJobId", rollback_result);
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
        for slot in slots_above::<CommitmentIndicesByL1>(&self.ledger_db, l1_target)? {
            // The rescan of the block indexes the commitments it stores again, and skips the
            // stored ones, so the row keeps the commitments that the rollback keeps. The last
            // commitment that a rollback keeps can share its L1 block with the first one that it
            // rolls back.
            let indices = self
                .ledger_db
                .get::<CommitmentIndicesByL1>(&slot)?
                .unwrap_or_default();
            let mut kept_indices = Vec::with_capacity(indices.len());
            for &index in &indices {
                let kept = last_sequencer_commitment_index.is_none_or(|last| index <= last)
                    && self
                        .ledger_db
                        .get::<SequencerCommitmentByIndex>(&index)?
                        .is_some();
                if kept {
                    kept_indices.push(index);
                }
            }

            if kept_indices.len() == indices.len() {
                continue;
            }
            if kept_indices.is_empty() {
                batch.delete::<CommitmentIndicesByL1>(&slot)?;
            } else {
                batch.put::<CommitmentIndicesByL1>(&slot, &kept_indices)?;
            }
            increment_table_counter!(CommitmentIndicesByL1::table_name(), rollback_result);
        }

        // Every scanned L1 block is indexed, not only the ones carrying commitments.
        for slot_hash in slot_hashes_above(&self.ledger_db, l1_target)? {
            batch.delete::<ShortHeaderProofBySlotHash>(&slot_hash)?;
            increment_table_counter!("ShortHeaderProofBySlotHash", rollback_result);
            batch.delete::<SlotByHash>(&slot_hash)?;
            increment_table_counter!("SlotByHash", rollback_result);
        }

        Ok(rollback_result)
    }
}

impl LedgerNodeRollback for BatchProverLedgerRollback {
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

            // Without a last scanned L1 height, the prover scans from its configured start height.
            if self.ledger_db.get::<ProverLastScannedSlot>(&())?.is_some() {
                batch.put::<ProverLastScannedSlot>(&(), &SlotNumber(l1_target))?;
            }
        }

        Ok(rollback_result)
    }
}
