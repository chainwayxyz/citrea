use std::sync::Arc;
use std::time::Instant;

use reth_tasks::shutdown::GracefulShutdown;
use sov_db::schema::tables::ModuleAccessoryState;
use tracing::info;

use super::{BoundedBatch, ShutdownCheck};

/// Prune native DB
pub(crate) fn prune_native_db(
    native_db: Arc<sov_schema_db::DB>,
    up_to_block: u64,
    shutdown_signal: Option<&GracefulShutdown>,
) -> anyhow::Result<()> {
    info!("Pruning native DB, up to L2 block {}", up_to_block);
    let start = Instant::now();

    // Entries are ordered by key, then by version, so the entries of a key are adjacent and come
    // oldest first. Scan forward: RocksDB reads ahead only for forward scans.
    let mut iter = native_db
        .iter::<ModuleAccessoryState>()
        .map_err(|e| anyhow::anyhow!("Failed to create iterator for native DB pruning: {e:?}"))?;

    iter.seek_to_first();

    // The iterator reads a snapshot, so writing deletions does not affect it.
    let mut batch = BoundedBatch::new(&native_db);
    let mut deletions_count = 0;
    // The newest entry seen so far of the current key at or before the cutoff version.
    let mut newest_at_cutoff: Option<(Vec<u8>, u64)> = None;

    let cutoff_version = up_to_block + 1;
    let mut shutdown = ShutdownCheck::new(shutdown_signal);
    for entry in iter {
        let entry = entry?;
        shutdown.check()?;

        let (key, version) = entry.key;

        // Skip the offchain state records for evm.code
        if key.starts_with(b"E/c/".as_slice()) {
            continue;
        }

        // These entries and their hash indexes are written at block_number + 1.
        let block_entry = key.starts_with(b"E/blocks/e") || key.starts_with(b"E/block_hashes/");
        let transaction_entry = [
            b"E/transactions/e".as_slice(),
            b"E/receipts/e",
            b"E/transaction_hashes/",
        ]
        .iter()
        .any(|prefix| key.starts_with(prefix));
        if block_entry || transaction_entry {
            if version <= cutoff_version && !(block_entry && version == 1) {
                batch.delete::<ModuleAccessoryState>(&(key, version))?;
                batch.write_if_full()?;
                deletions_count += 1;
            }
            continue;
        }

        // Reads at the cutoff version and later use the newest entry at or before it.
        // Keep that entry and delete the older ones.
        if version > cutoff_version {
            continue;
        }
        if let Some(replaced) = newest_at_cutoff.take_if(|(newest_key, _)| *newest_key == key) {
            batch.delete::<ModuleAccessoryState>(&replaced)?;
            batch.write_if_full()?;
            deletions_count += 1;
        }
        newest_at_cutoff = Some((key, version));
    }

    batch
        .write()
        .map_err(|e| anyhow::anyhow!("Failed to delete batch during native DB pruning: {e:?}"))?;

    let duration = start.elapsed();
    info!(
        "Native DB pruning completed, up_to_block={}, deletions={}, duration={}ms",
        up_to_block,
        deletions_count,
        duration.as_millis()
    );
    Ok(())
}
