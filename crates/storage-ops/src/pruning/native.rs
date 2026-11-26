use std::sync::Arc;
use std::time::Instant;

use citrea_common::utils::shutdown_requested;
use reth_tasks::shutdown::GracefulShutdown;
use sov_db::schema::tables::ModuleAccessoryState;
use sov_schema_db::ScanDirection;
use tracing::info;

/// Prune native DB
pub(crate) fn prune_native_db(
    native_db: Arc<sov_schema_db::DB>,
    up_to_block: u64,
    shutdown_signal: Option<&GracefulShutdown>,
) -> anyhow::Result<()> {
    info!("Pruning native DB, up to L2 block {}", up_to_block);
    let start = Instant::now();

    // Entries are ordered by key, then by version, and iterated backwards. So the entries of a
    // key are adjacent and come newest first.
    let mut iter = native_db
        .iter_with_direction::<ModuleAccessoryState>(Default::default(), ScanDirection::Backward)
        .map_err(|e| anyhow::anyhow!("Failed to create iterator for native DB pruning: {e:?}"))?;

    iter.seek_to_last();

    let mut keys_to_delete = vec![];
    let mut current_key = None;
    let mut kept_entry_at_cutoff = false;

    let cutoff_version = up_to_block + 1;
    for entry in iter {
        let entry = entry?;
        if shutdown_signal.is_some_and(shutdown_requested) {
            anyhow::bail!("Shutting down pruner");
        }

        let key = &entry.key.0;
        let version = entry.key.1;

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
                keys_to_delete.push(entry.key);
            }
            continue;
        }

        // Reads at the cutoff version and later use the newest entry at or before it.
        // Keep that entry and delete the older ones.
        if current_key.as_ref() != Some(key) {
            current_key = Some(key.clone());
            kept_entry_at_cutoff = false;
        }
        if version <= cutoff_version {
            if kept_entry_at_cutoff {
                keys_to_delete.push(entry.key);
            } else {
                kept_entry_at_cutoff = true;
            }
        }
    }

    let deletions_count = keys_to_delete.len();
    native_db
        .delete_batch::<ModuleAccessoryState>(keys_to_delete)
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
