use std::sync::Arc;

use citrea_common::NodeType;
use sov_db::schema::tables::{
    BATCH_PROVER_LEDGER_TABLES, FULL_NODE_LEDGER_TABLES, LIGHT_CLIENT_PROVER_LEDGER_TABLES,
    SEQUENCER_LEDGER_TABLES,
};
use sov_schema_db::{SchemaBatch, DB};
use tracing::{debug, info, warn};

use super::types::{RollbackContext, RollbackResult};
use crate::rollback::node::batch_prover::BatchProverLedgerRollback;
use crate::rollback::node::fullnode::FullNodeLedgerRollback;
use crate::rollback::node::light_client::LightClientLedgerRollback;
use crate::rollback::node::sequencer::SequencerLedgerRollback;
use crate::rollback::types::LedgerNodeRollback;

/// The rollback of the ledger, built but not written yet.
pub(crate) struct PreparedLedgerRollback {
    batch: SchemaBatch,
    tables: &'static [&'static str],
    result: RollbackResult,
}

/// Builds the rollback of the ledger, without writing it.
pub(crate) fn prepare_ledger_rollback(
    node_type: NodeType,
    ledger_db: Arc<DB>,
    context: RollbackContext,
) -> anyhow::Result<PreparedLedgerRollback> {
    debug!(
        "Rolling back {}, down to L2 block {:?}, L1 block {:?}",
        node_type, context.l2_target, context.l1_target
    );
    let mut batch = SchemaBatch::new();
    let (tables, result) = match node_type {
        NodeType::Sequencer => (
            SEQUENCER_LEDGER_TABLES,
            SequencerLedgerRollback::new(ledger_db).prepare(context, &mut batch),
        ),
        NodeType::FullNode => (
            FULL_NODE_LEDGER_TABLES,
            FullNodeLedgerRollback::new(ledger_db).prepare(context, &mut batch),
        ),
        NodeType::BatchProver => (
            BATCH_PROVER_LEDGER_TABLES,
            BatchProverLedgerRollback::new(ledger_db).prepare(context, &mut batch),
        ),
        NodeType::LightClientProver => (
            LIGHT_CLIENT_PROVER_LEDGER_TABLES,
            LightClientLedgerRollback::new(ledger_db).prepare(context, &mut batch),
        ),
    };

    Ok(PreparedLedgerRollback {
        batch,
        tables,
        result: result?,
    })
}

impl PreparedLedgerRollback {
    /// Writes the rollback in one atomic, synchronous write.
    pub(crate) fn commit(self, ledger_db: &DB) -> anyhow::Result<()> {
        ledger_db.write_schemas(self.batch)?;

        for table in self.tables {
            if let Some(table_result) = self.result.processed_tables.get(table) {
                info!("Deleted {} records from {}", table_result, table);
            } else {
                warn!(
                    "Table {} was not rolled back, advise to look into this ASAP",
                    table
                );
            }
        }

        Ok(())
    }
}
