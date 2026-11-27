use std::sync::Arc;

use anyhow::Context;
use jmt::storage::Node;
use sov_db::schema::tables::{JmtNodes, JmtValues, KeyHashToKey, StaleNodes};
use sov_schema_db::rocksdb::IteratorMode;
use sov_schema_db::{ScanDirection, Schema, SchemaBatch};
use tracing::{error, info};

pub(crate) fn rollback_state_db(
    state_db: Arc<sov_schema_db::DB>,
    target_version: u64,
) -> anyhow::Result<()> {
    info!(
        "Rolling back state DB, down to target version {}",
        target_version
    );

    // The discarded versions may have marked nodes that are still live at the target as stale.
    // Clear their indexes before removing those versions so a failed deletion aborts the rollback
    // of the state DB.
    //
    // Keys start with the big-endian stale-since version, so the discarded indexes are the keys
    // from the first discarded version on. Releases before v2.2.0 stored stale indexes with
    // borsh, little-endian, which orders them after every current key and does not decode, so
    // read the last key without decoding it. The range drops those legacy indexes too, which is
    // harmless: pruning stops before it reaches them.
    let first_discarded_key = target_version.saturating_add(1).to_be_bytes();
    let stale_nodes = state_db.get_cf_handle(StaleNodes::COLUMN_FAMILY_NAME)?;
    let last_key = state_db
        .iter_cf(stale_nodes, Some(IteratorMode::End))
        .next()
        .transpose()?
        .map(|(key, _)| key);
    if let Some(last_key) = last_key.filter(|key| key[..] >= first_discarded_key[..]) {
        // Append a byte to include the last key in the half-open range.
        let mut end = last_key.into_vec();
        end.push(0);
        state_db
            .delete_range_raw::<StaleNodes>(first_discarded_key.to_vec(), end)
            .context("Could not delete stale JMT indexes from discarded versions")?;
    }

    let mut indices = state_db
        .iter_with_direction::<JmtNodes>(Default::default(), ScanDirection::Backward)
        .expect("Tried to rollback state DB but could not obtain an iterator");

    indices.seek_to_last();

    let mut iter = indices.peekable();

    let last_version = iter.peek().and_then(|r| r.as_ref().ok());
    let last_version = last_version.unwrap().key.version() + 1;

    let mut deletions = 0;

    let mut batch = SchemaBatch::new();
    for node in iter {
        let Ok(node) = node else {
            break;
        };

        let node_key = node.key;
        let node_value = node.value;

        // Exit loop if we go down below the target block
        if node_key.version() <= target_version {
            break;
        }

        let key_hash = match node_value {
            Node::Null | Node::Internal(_) => {
                continue;
            }
            Node::Leaf(leaf) => leaf.key_hash(),
        };

        let key_preimage = match state_db.get::<KeyHashToKey>(&key_hash.0) {
            Ok(Some(key)) => key,
            _ => {
                error!("Could not read key from key hash");
                continue;
            }
        };

        if let Err(e) = batch.delete::<JmtValues>(&(key_preimage, node_key.version())) {
            error!(
                "Could not add JMT value deletion to schema batch operation: {:?}",
                e
            );
        }

        deletions += 2;
    }

    if let Err(e) = state_db.write_schemas(batch) {
        error!("Could not delete state data: {:?}", e);
    }

    if last_version > target_version {
        let mut last_version_output = Vec::with_capacity(8);
        let last_version_bytes = last_version.to_be_bytes();
        last_version_output.extend_from_slice(&last_version_bytes);

        let mut target_version_output = Vec::with_capacity(8);
        // Delete starting from/including the block AFTER `down_to_block`.
        let target_version_bytes = (target_version + 1).to_be_bytes();
        target_version_output.extend_from_slice(&target_version_bytes);

        if let Err(e) = state_db.delete_range_raw::<JmtNodes>(
            target_version_bytes.to_vec(),
            last_version_bytes.to_vec(),
        ) {
            error!(
                "Could not delete JmtNodes range {:?} to {:?}: {:?}",
                target_version + 1,
                last_version,
                e
            );
        }
    }

    let _ = state_db.flush();

    info!("Rolled back {} records from state DB", deletions);
    Ok(())
}
