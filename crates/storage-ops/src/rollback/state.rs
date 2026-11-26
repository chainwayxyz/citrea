use std::collections::BTreeSet;
use std::sync::Arc;

use jmt::storage::Node;
use sov_db::schema::tables::{JmtNodes, JmtValues, KeyHashToKey, StaleNodes};
use sov_schema_db::{ScanDirection, SchemaBatch};
use tracing::info;

pub(crate) fn rollback_state_db(
    state_db: Arc<sov_schema_db::DB>,
    target_version: u64,
) -> anyhow::Result<()> {
    info!(
        "Rolling back state DB, down to target version {}",
        target_version
    );

    let Some(first_discarded_version) = target_version.checked_add(1) else {
        return Ok(());
    };

    let mut nodes =
        state_db.iter_with_direction::<JmtNodes>(Default::default(), ScanDirection::Backward)?;

    nodes.seek_to_last();

    let mut iter = nodes.peekable();

    let last_version = match iter.peek() {
        Some(Ok(node)) => node.key.version() + 1,
        Some(Err(e)) => anyhow::bail!("Could not read the last JMT node: {e:?}"),
        None => {
            info!("State DB is empty, nothing to roll back");
            return Ok(());
        }
    };

    // Collect every key written after the target version. Inserts and updates create a leaf at
    // the version they happen, and updates and deletions mark the key's previous leaf stale. A
    // deletion creates no leaf but still stores an empty value, which would shadow the key's value
    // once the replayed branch reaches that version.
    let mut key_hashes = BTreeSet::new();
    for node in iter {
        let node = node?;

        // Exit loop if we go down below the target block
        if node.key.version() <= target_version {
            break;
        }

        if let Node::Leaf(leaf) = node.value {
            key_hashes.insert(leaf.key_hash().0);
        }
    }

    let mut stale_indices =
        state_db.iter_with_direction::<StaleNodes>(Default::default(), ScanDirection::Backward)?;
    stale_indices.seek_to_last();

    for index in stale_indices {
        let index = index?.key;

        if index.stale_since_version <= target_version {
            break;
        }

        let node = state_db
            .get::<JmtNodes>(&index.node_key)?
            .ok_or_else(|| anyhow::anyhow!("Missing stale JMT node {:?}", index.node_key))?;
        if let Node::Leaf(leaf) = node {
            key_hashes.insert(leaf.key_hash().0);
        }
    }

    let mut deletions = 0;

    let mut batch = SchemaBatch::new();
    for key_hash in key_hashes {
        let key_preimage = state_db
            .get::<KeyHashToKey>(&key_hash)?
            .ok_or_else(|| anyhow::anyhow!("Missing preimage for JMT key hash {key_hash:?}"))?;

        let mut values = state_db.iter::<JmtValues>()?;
        values.seek(&(key_preimage.as_slice(), first_discarded_version))?;

        for value in values {
            let (key, version) = value?.key;
            if key != key_preimage {
                break;
            }

            batch.delete::<JmtValues>(&(key, version))?;
            deletions += 1;
        }
    }

    state_db.write_schemas(batch)?;

    if last_version > target_version {
        let mut last_version_output = Vec::with_capacity(8);
        let last_version_bytes = last_version.to_be_bytes();
        last_version_output.extend_from_slice(&last_version_bytes);

        let mut target_version_output = Vec::with_capacity(8);
        // Delete starting from/including the block AFTER `down_to_block`.
        let target_version_bytes = first_discarded_version.to_be_bytes();
        target_version_output.extend_from_slice(&target_version_bytes);

        state_db.delete_range_raw::<JmtNodes>(
            target_version_bytes.to_vec(),
            last_version_bytes.to_vec(),
        )?;
    }

    // Stale node indices recorded after the target describe the rolled back branch. Pruning would
    // otherwise delete nodes they list that the replayed branch still uses. The index keys start
    // with the big-endian stale-since version.
    state_db.delete_range_raw::<StaleNodes>(
        first_discarded_version.to_be_bytes().to_vec(),
        u64::MAX.to_be_bytes().to_vec(),
    )?;

    state_db.flush()?;

    info!("Rolled back {} JMT values from state DB", deletions);

    Ok(())
}
