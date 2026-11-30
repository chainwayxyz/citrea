use sov_db::schema::tables::ModuleAccessoryState;
use sov_schema_db::rocksdb::WriteBatch;
use sov_schema_db::{Schema, DB};
use tracing::debug;

use super::versioned::delete_versions_above;
use super::PreparedRollback;

/// Builds the rollback of the native DB to `target_version`, without writing it.
pub(crate) fn prepare_native_db_rollback(
    native_db: &DB,
    target_version: u64,
) -> anyhow::Result<PreparedRollback> {
    debug!(
        "Rolling back native DB, down to L2 block {}",
        target_version
    );

    // The version value is always ahead of block number by one.
    let cf_handle = native_db.get_cf_handle(ModuleAccessoryState::COLUMN_FAMILY_NAME)?;
    let mut batch = WriteBatch::default();
    let deletions = delete_versions_above(native_db, cf_handle, target_version, &mut batch)?;

    Ok(PreparedRollback { batch, deletions })
}
