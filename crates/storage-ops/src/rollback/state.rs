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

    // Delete values, nodes, and stale indexes in one batch so an interrupted rollback cannot
    // leave stale indexes pointing at discarded nodes.
    let mut batch = SchemaBatch::new();

    // Collect every key written after the target version. Inserts and updates create a leaf at
    // the version they happen, and updates and deletions mark the key's previous leaf stale. A
    // deletion creates no leaf but still stores an empty value, which would shadow the key's value
    // once the replayed branch reaches that version.
    let mut nodes =
        state_db.iter_with_direction::<JmtNodes>(Default::default(), ScanDirection::Backward)?;
    nodes.seek_to_last();

    let mut key_hashes = BTreeSet::new();
    for node in nodes {
        let node = node?;

        if node.key.version() <= target_version {
            break;
        }

        if let Node::Leaf(leaf) = node.value {
            key_hashes.insert(leaf.key_hash().0);
        }
        batch.delete::<JmtNodes>(&node.key)?;
    }

    // Later stale indexes describe the discarded branch. Keeping them would let pruning delete
    // nodes that the replayed branch still uses.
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
        batch.delete::<StaleNodes>(&index)?;
    }

    let mut deletions = 0;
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
    state_db.flush()?;

    info!("Rolled back {} JMT values from state DB", deletions);

    Ok(())
}
