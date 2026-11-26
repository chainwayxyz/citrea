use std::sync::Arc;
use std::time::Instant;

use citrea_common::utils::shutdown_requested;
use jmt::storage::Node;
use reth_tasks::shutdown::GracefulShutdown;
use sov_db::schema::tables::{JmtNodes, JmtValues, KeyHashToKey, StaleNodes};
use sov_schema_db::SchemaBatch;
use tracing::info;

/// Prune state DB
pub(crate) fn prune_state_db(
    state_db: Arc<sov_schema_db::DB>,
    to_block: u64,
    shutdown_signal: Option<&GracefulShutdown>,
) -> anyhow::Result<()> {
    info!("Pruning state DB, up to L2 block {}", to_block);
    let start = Instant::now();

    let to_version = to_block + 1;

    let mut indices = state_db.iter::<StaleNodes>()?;

    indices.seek_to_first();

    let mut deletions = 0;

    let mut batch = SchemaBatch::new();
    for index in indices {
        if shutdown_signal.is_some_and(shutdown_requested) {
            anyhow::bail!("Shutting down pruner");
        }

        let index = index?.key;
        if index.stale_since_version > to_version {
            break;
        }

        let node_version = index.node_key.version();
        if node_version == 1 {
            // Keep the nodes referenced by genesis.
            continue;
        }

        let node = state_db
            .get::<JmtNodes>(&index.node_key)?
            .ok_or_else(|| anyhow::anyhow!("Missing JMT node for stale index {index:?}"))?;
        if let Node::Leaf(leaf) = node {
            let key = state_db
                .get::<KeyHashToKey>(&leaf.key_hash().0)?
                .ok_or_else(|| anyhow::anyhow!("Missing key preimage for stale index {index:?}"))?;
            let value_key = (key, node_version);
            let mut values = state_db.iter::<JmtValues>()?;
            values.seek(&value_key)?;

            // A leaf can move to a new node without writing the value again.
            // Only prune a value written at this node's version once a replacement
            // is visible at the cutoff, including replacement by a tombstone.
            if values
                .next()
                .transpose()?
                .is_some_and(|entry| entry.key == value_key)
            {
                let replaced = values
                    .next()
                    .transpose()?
                    .is_some_and(|entry| entry.key.0 == value_key.0 && entry.key.1 <= to_version);
                if !replaced {
                    continue;
                }
                batch.delete::<JmtValues>(&value_key)?;
                deletions += 1;
            }
        }

        batch.delete::<JmtNodes>(&index.node_key)?;
        batch.delete::<StaleNodes>(&index)?;
        deletions += 1;
    }

    state_db
        .write_schemas(batch)
        .map_err(|e| anyhow::anyhow!("Could not delete state data: {e:?}"))?;

    let duration = start.elapsed();
    info!(
        "State DB pruning completed, up_to_block={}, deletions={}, duration={}ms",
        to_block,
        deletions,
        duration.as_millis()
    );
    Ok(())
}
