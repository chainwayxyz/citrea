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

    // One batch, so an interrupted rollback cannot leave stale indexes of discarded nodes.
    let mut batch = WriteBatch::default();
    let Some(first_discarded_version) = target_version.checked_add(1) else {
        return Ok(PreparedRollback {
            batch,
            deletions: 0,
        });
    };

    // Nodes and stale indexes are keyed by a big-endian version first, so the discarded rows of
    // each table form one key range. Stale indexes of the discarded branch would let pruning
    // delete nodes that the replayed branch uses. The range also drops the little-endian stale
    // indexes of releases before v2.2.0, which sort last and which pruning never reaches.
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
            // The range end is exclusive, so extend the last key to sort after it.
            let mut range_end = last_key.into_vec();
            range_end.push(0);
            batch.delete_range_cf(
                cf_handle,
                first_discarded_key.as_slice(),
                range_end.as_slice(),
            );
        }
    }

    // Every write stores a value, including the deletion of an absent key, which leaves no node in
    // the tree. So the rollback finds the values by scanning the table instead of following nodes.
    let values_cf_handle = state_db.get_cf_handle(JmtValues::COLUMN_FAMILY_NAME)?;
    let deletions = delete_versions_above(state_db, values_cf_handle, target_version, &mut batch)?;

    Ok(PreparedRollback { batch, deletions })
}
