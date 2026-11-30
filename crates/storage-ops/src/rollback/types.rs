use std::collections::HashMap;

use sov_schema_db::SchemaBatch;

pub type Result = anyhow::Result<RollbackResult>;

#[derive(Default)]
pub struct RollbackResult {
    pub(crate) processed_tables: HashMap<&'static str, u32>,
}

pub struct RollbackContext {
    pub(crate) l2_target: Option<u64>,
    pub(crate) l1_target: Option<u64>,
    pub(crate) last_sequencer_commitment_index: Option<u32>,
}

pub trait LedgerNodeRollback {
    /// Adds the rollback of the ledger to `batch`, without writing it.
    fn prepare(&self, context: RollbackContext, batch: &mut SchemaBatch) -> Result;
}
