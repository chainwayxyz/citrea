use std::sync::Arc;
use std::time::Instant;

use citrea_common::utils::shutdown_requested;
use jmt::storage::Node;
use reth_tasks::shutdown::GracefulShutdown;
use sov_db::schema::tables::{JmtNodes, JmtValues, KeyHashToKey, StaleNodes};
use sov_schema_db::SchemaBatch;
use tracing::info;

/// The JMT version of the genesis state. Its nodes and values are never pruned.
const GENESIS_VERSION: u64 = 1;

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
        if node_version == GENESIS_VERSION {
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

            // A leaf that moves to a new node keeps the value it was written with, so this
            // leaf holds the newest value written at or before its version. When the key is
            // written again, the newest leaf holding the old value goes stale at that version.
            // Remove the old value once a newer one, or a tombstone, is visible at the cutoff.
            // Until then the value stays for the leaf that replaced this one.
            let mut values = state_db.iter::<JmtValues>()?;
            values.seek_for_prev(&(&key, node_version))?;
            if let Some(value) = values.next().transpose()? {
                let (value_key, value_version) = value.key;
                let replaced = values
                    .next()
                    .transpose()?
                    .is_some_and(|next| next.key.0 == value_key && next.key.1 <= to_version);
                if value_key == key && value_version != GENESIS_VERSION && replaced {
                    batch.delete::<JmtValues>(&(value_key, value_version))?;
                    deletions += 1;
                }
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
