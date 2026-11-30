use sov_db::schema::tables::{JmtNodes, JmtValues, StaleNodes};
use sov_schema_db::rocksdb::{IteratorMode, WriteBatch};
use sov_schema_db::{Schema, DB};
use tracing::info;

use super::versioned::delete_versions_above;
use super::PreparedRollback;

/// Builds the rollback of the state DB to `target_version`, without writing it.
pub(crate) fn prepare_state_db_rollback(
    state_db: &DB,
    target_version: u64,
) -> anyhow::Result<PreparedRollback> {
    info!(
        "Rolling back state DB, down to target version {}",
        target_version
    );

    // Delete values, nodes, and stale indexes in one write so an interrupted rollback cannot
    // leave stale indexes pointing at discarded nodes.
    let mut batch = WriteBatch::default();
    let Some(first_discarded_version) = target_version.checked_add(1) else {
        return Ok(PreparedRollback {
            batch,
            deletions: 0,
        });
    };

    // Nodes are keyed by their version and stale indexes by the version they became stale at,
    // both big-endian first, so each table holds its discarded rows in one key range. Later stale
    // indexes describe the discarded branch, and keeping them would let pruning delete nodes that
    // the replayed branch still uses. Releases before v2.2.0 stored stale indexes little-endian,
    // which orders them after every current one, so the range drops them too. Pruning stops
    // before it reaches them, so they are never read.
    let first_discarded_key = first_discarded_version.to_be_bytes();
    for cf_name in [JmtNodes::COLUMN_FAMILY_NAME, StaleNodes::COLUMN_FAMILY_NAME] {
        let cf_handle = state_db.get_cf_handle(cf_name)?;
        let Some((last_key, _)) = state_db
            .iter_cf(cf_handle, Some(IteratorMode::End))
            .next()
            .transpose()?
        else {
            continue;
        };

        if *last_key >= first_discarded_key[..] {
            // The end of the range is exclusive, and appending a byte orders after the last key.
            let mut range_end = last_key.into_vec();
            range_end.push(0);
            batch.delete_range_cf(
                cf_handle,
                first_discarded_key.as_slice(),
                range_end.as_slice(),
            );
        }
    }

    // Values are keyed by state key first, so the values written after the target are spread
    // over the table. Every write stores a value, even the deletion of an absent key, which
    // leaves no trace in the tree, so every key is checked.
    let values_cf_handle = state_db.get_cf_handle(JmtValues::COLUMN_FAMILY_NAME)?;
    let deletions = delete_versions_above(state_db, values_cf_handle, target_version, &mut batch)?;

    Ok(PreparedRollback { batch, deletions })
}
