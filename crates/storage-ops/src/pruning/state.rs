use std::sync::Arc;
use std::time::Instant;

use citrea_common::utils::shutdown_requested;
use jmt::storage::Node;
use reth_tasks::shutdown::GracefulShutdown;
use sov_db::schema::tables::{JmtNodes, JmtValues, KeyHashToKey, StaleNodes};
use tracing::{info, warn};

use super::BoundedBatch;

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

    let mut batch = BoundedBatch::new(&state_db);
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

        // A missing node or preimage should not happen. It must not stop pruning either,
        // since the stale node is unused at the cutoff. Without the preimage the leaf's
        // value cannot be found, so it stays.
        match state_db.get::<JmtNodes>(&index.node_key)? {
            Some(Node::Leaf(leaf)) => match state_db.get::<KeyHashToKey>(&leaf.key_hash().0)? {
                Some(key) => {
                    deletions += prune_replaced_value(
                        &state_db,
                        &key,
                        node_version,
                        to_version,
                        &mut batch,
                    )?;
                }
                None => warn!(
                    ?index,
                    "Missing key preimage for a stale JMT leaf, keeping its value"
                ),
            },
            Some(_) => {}
            None => warn!(
                ?index,
                "Missing JMT node for a stale index, removing the index"
            ),
        }

        batch.delete::<JmtNodes>(&index.node_key)?;
        batch.delete::<StaleNodes>(&index)?;
        deletions += 1;
        // A stale node, its index and its value are deleted together.
        batch.write_if_full()?;
    }

    batch
        .write()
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

/// Deletes the value held by a stale leaf with `key` and `node_version` once it has been replaced
/// at or before `to_version`. Returns the number of deleted values.
fn prune_replaced_value(
    state_db: &sov_schema_db::DB,
    key: &[u8],
    node_version: u64,
    to_version: u64,
    batch: &mut BoundedBatch<'_>,
) -> anyhow::Result<usize> {
    // A leaf that moves to a new node keeps the value it was written with, so this
    // leaf holds the newest value written at or before its version. When the key is
    // written again, the newest leaf holding the old value goes stale at that version.
    // Remove the old value once a newer one, or a tombstone, is visible at the cutoff.
    // Until then the value stays for the leaf that replaced this one.
    let mut values = state_db.iter::<JmtValues>()?;
    values.seek_for_prev(&(key, node_version))?;
    let Some(value) = values.next().transpose()? else {
        return Ok(0);
    };
    let (value_key, value_version) = value.key;
    let replaced = values
        .next()
        .transpose()?
        .is_some_and(|next| next.key.0 == value_key && next.key.1 <= to_version);
    if value_key != key || value_version == GENESIS_VERSION || !replaced {
        return Ok(0);
    }
    batch.delete::<JmtValues>(&(value_key, value_version))?;
    Ok(1)
}
