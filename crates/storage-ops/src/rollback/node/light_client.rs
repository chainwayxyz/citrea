use std::sync::Arc;

use sov_db::schema::tables::{
    LightClientProofBySlotNumber, ProverLastScannedSlot, ProvingSessionInfoBySlotNumber, SlotByHash,
};
use sov_db::schema::types::SlotNumber;
use sov_schema_db::{SchemaBatch, DB};

use super::{slot_hashes_above, slots_above};
use crate::increment_table_counter;
use crate::rollback::types::{LedgerNodeRollback, Result, RollbackContext, RollbackResult};

pub struct LightClientLedgerRollback {
    ledger_db: Arc<DB>,
}

impl LightClientLedgerRollback {
    pub fn new(ledger_db: Arc<DB>) -> Self {
        Self { ledger_db }
    }

    fn rollback_slots_by_number(
        &self,
        l1_target: u64,
        batch: &mut SchemaBatch,
        mut rollback_result: RollbackResult,
    ) -> Result {
        for slot in slots_above::<LightClientProofBySlotNumber>(&self.ledger_db, l1_target)? {
            batch.delete::<LightClientProofBySlotNumber>(&slot)?;
            increment_table_counter!("LightClientProofBySlotNumber", rollback_result);
        }

        for slot in slots_above::<ProvingSessionInfoBySlotNumber>(&self.ledger_db, l1_target)? {
            batch.delete::<ProvingSessionInfoBySlotNumber>(&slot)?;
            increment_table_counter!("ProvingSessionInfoBySlotNumber", rollback_result);
        }

        for slot_hash in slot_hashes_above(&self.ledger_db, l1_target)? {
            batch.delete::<SlotByHash>(&slot_hash)?;
            increment_table_counter!("SlotByHash", rollback_result);
        }

        Ok(rollback_result)
    }
}

impl LedgerNodeRollback for LightClientLedgerRollback {
    fn prepare(&self, context: RollbackContext, batch: &mut SchemaBatch) -> Result {
        let mut rollback_result = RollbackResult::default();

        if let Some(l1_target) = context.l1_target {
            rollback_result = self.rollback_slots_by_number(l1_target, batch, rollback_result)?;

            // Without a last scanned L1 height, the prover starts at its configured initial DA
            // height. Saving the target would make it start right after the target, which is
            // before that height if the initial DA height passed to the rollback is too low.
            if self.ledger_db.get::<ProverLastScannedSlot>(&())?.is_some() {
                batch.put::<ProverLastScannedSlot>(&(), &SlotNumber(l1_target))?;
            }
        }

        Ok(rollback_result)
    }
}
