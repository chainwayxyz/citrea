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

    let mut indices =
        state_db.iter_with_direction::<JmtNodes>(Default::default(), ScanDirection::Backward)?;

    indices.seek_to_last();

    let mut iter = indices.peekable();

    let last_version = match iter.peek() {
        Some(Ok(node)) => node.key.version() + 1,
        Some(Err(e)) => anyhow::bail!("Could not read the last JMT node: {e:?}"),
        None => {
            info!("State DB is empty, nothing to roll back");
            return Ok(());
        }
    };

    let mut deletions = 0;

    let mut batch = SchemaBatch::new();
    for node in iter {
        let node = node?;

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

        let key_preimage = state_db
            .get::<KeyHashToKey>(&key_hash.0)?
            .ok_or_else(|| anyhow::anyhow!("Missing preimage for JMT key hash {key_hash:?}"))?;

        batch.delete::<JmtValues>(&(key_preimage, node_key.version()))?;

        deletions += 2;
    }

    state_db.write_schemas(batch)?;

    if last_version > target_version {
        let mut last_version_output = Vec::with_capacity(8);
        let last_version_bytes = last_version.to_be_bytes();
        last_version_output.extend_from_slice(&last_version_bytes);

        let mut target_version_output = Vec::with_capacity(8);
        // Delete starting from/including the block AFTER `down_to_block`.
        let target_version_bytes = (target_version + 1).to_be_bytes();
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
        (target_version + 1).to_be_bytes().to_vec(),
        u64::MAX.to_be_bytes().to_vec(),
    )?;

    state_db.flush()?;

    info!("Rolled back {} records from state DB", deletions);

    Ok(())
}
