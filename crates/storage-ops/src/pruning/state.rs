use std::sync::Arc;
use std::time::Instant;

use reth_tasks::shutdown::GracefulShutdown;
use sov_db::schema::tables::{JmtNodes, JmtValues, StaleNodes};
use sov_schema_db::rocksdb::ReadOptions;
use tracing::info;

use super::{BoundedBatch, ShutdownCheck};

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

    let mut batch = BoundedBatch::new(&state_db);
    let nodes = prune_stale_nodes(&state_db, to_version, &mut batch, shutdown_signal)?;
    let values = prune_replaced_values(&state_db, to_version, &mut batch, shutdown_signal)?;
    batch
        .write()
        .map_err(|e| anyhow::anyhow!("Could not delete state data: {e:?}"))?;

    let duration = start.elapsed();
    info!(
        "State DB pruning completed, up_to_block={}, nodes={}, values={}, duration={}ms",
        to_block,
        nodes,
        values,
        duration.as_millis()
    );
    Ok(())
}

/// Deletes the nodes that went stale at or before `to_version`, and their indexes. Returns the
/// number of deleted nodes.
///
/// The trees at `to_version` and later do not use them, so they are deleted without being read.
fn prune_stale_nodes(
    state_db: &sov_schema_db::DB,
    to_version: u64,
    batch: &mut BoundedBatch<'_>,
    shutdown_signal: Option<&GracefulShutdown>,
) -> anyhow::Result<usize> {
    // Keys start with the big-endian stale-since version, so the bound keeps the scan to the
    // indexes stale at the cutoff. Releases before v2.2.0 stored stale indexes little-endian,
    // which orders them after every current key and does not decode. Without the bound, a scan
    // past every current index, such as right after an upgrade, would fail on them.
    let mut opts = ReadOptions::default();
    opts.set_async_io(true);
    opts.set_iterate_upper_bound(to_version.saturating_add(1).to_be_bytes());
    let mut indices = state_db.iter_with_opts::<StaleNodes>(opts)?;
    indices.seek_to_first();

    let mut deletions = 0;
    let mut shutdown = ShutdownCheck::new(shutdown_signal);
    for index in indices {
        shutdown.check()?;

        let index = index?.key;
        if index.node_key.version() == GENESIS_VERSION {
            // Keep the nodes referenced by genesis.
            continue;
        }

        batch.delete::<JmtNodes>(&index.node_key)?;
        batch.delete::<StaleNodes>(&index)?;
        deletions += 1;
        // A stale node and its index are deleted together.
        batch.write_if_full()?;
    }
    Ok(deletions)
}

/// Deletes the values that a newer value of the same key replaced at or before `to_version`.
/// Returns the number of deleted values.
///
/// A read at a version returns the newest value of the key written at or before it. Reads at
/// `to_version` and later therefore return the newest value at or before `to_version`, or a later
/// one, and never the values it replaced. Tombstones count as values. Genesis values stay, like the
/// genesis nodes, so that the genesis state stays readable.
fn prune_replaced_values(
    state_db: &sov_schema_db::DB,
    to_version: u64,
    batch: &mut BoundedBatch<'_>,
    shutdown_signal: Option<&GracefulShutdown>,
) -> anyhow::Result<usize> {
    // Values are ordered by key, then by version, so a key's values are adjacent, oldest first.
    // The scan reads a snapshot, so writing deletions does not affect it.
    let mut values = state_db.iter::<JmtValues>()?;
    values.seek_to_first();

    let mut deletions = 0;
    // The newest value at or before the cutoff seen so far, if it can be deleted once replaced.
    let mut replaceable: Option<(Vec<u8>, u64)> = None;
    let mut shutdown = ShutdownCheck::new(shutdown_signal);
    for value in values {
        shutdown.check()?;

        let (key, version) = value?.key;
        if version > to_version {
            continue;
        }
        if let Some(replaced) = replaceable.take_if(|(replaceable_key, _)| *replaceable_key == key)
        {
            batch.delete::<JmtValues>(&replaced)?;
            deletions += 1;
            batch.write_if_full()?;
        }
        replaceable = (version != GENESIS_VERSION).then_some((key, version));
    }
    Ok(deletions)
}
