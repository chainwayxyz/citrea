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
        mut rollback_result: RollbackResult,
    ) -> Result {
        let mut batch = SchemaBatch::new();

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

        self.ledger_db.write_schemas(batch)?;
        Ok(rollback_result)
    }
}

impl LedgerNodeRollback for LightClientLedgerRollback {
    fn execute(&self, context: RollbackContext) -> Result {
        let mut rollback_result = RollbackResult::default();

        if let Some(l1_target) = context.l1_target {
            rollback_result = self.rollback_slots_by_number(l1_target, rollback_result)?;

            self.ledger_db
                .put::<ProverLastScannedSlot>(&(), &SlotNumber(l1_target))?;
        }

        self.ledger_db.flush()?;
        Ok(rollback_result)
    }
}
