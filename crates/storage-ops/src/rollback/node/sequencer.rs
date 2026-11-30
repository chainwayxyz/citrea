use std::sync::Arc;

use sov_db::schema::tables::{
    CommitmentsByNumber, L2BlockByHash, L2BlockByNumber, L2RangeByL1Height, ProverLastScannedSlot,
    SequencerCommitmentByIndex, StateDiffByBlockNumber,
};
use sov_db::schema::types::{L2BlockNumber, SlotNumber};
use sov_schema_db::{ScanDirection, SchemaBatch, DB};

use super::slots_above;
use crate::increment_table_counter;
use crate::rollback::types::{LedgerNodeRollback, Result, RollbackContext, RollbackResult};

pub struct SequencerLedgerRollback {
    ledger_db: Arc<DB>,
}

impl SequencerLedgerRollback {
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

            batch.delete::<StateDiffByBlockNumber>(&l2_block_number)?;
            increment_table_counter!("StateDiffByBlockNumber", rollback_result);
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
        }

        Ok(rollback_result)
    }

    fn rollback_slots(
        &self,
        l1_target: u64,
        batch: &mut SchemaBatch,
        mut rollback_result: RollbackResult,
    ) -> Result {
        for slot in slots_above::<CommitmentsByNumber>(&self.ledger_db, l1_target)? {
            batch.delete::<CommitmentsByNumber>(&slot)?;
            increment_table_counter!("CommitmentsByNumber", rollback_result);
        }

        for slot in slots_above::<L2RangeByL1Height>(&self.ledger_db, l1_target)? {
            batch.delete::<L2RangeByL1Height>(&slot)?;
            increment_table_counter!("L2RangeByL1Height", rollback_result);
        }

        Ok(rollback_result)
    }
}

impl LedgerNodeRollback for SequencerLedgerRollback {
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
            rollback_result = self.rollback_slots(l1_target, batch, rollback_result)?;

            batch.put::<ProverLastScannedSlot>(&(), &SlotNumber(l1_target))?;
        }

        Ok(rollback_result)
    }
}
