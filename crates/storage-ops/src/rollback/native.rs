use std::sync::Arc;

use sov_db::schema::tables::ModuleAccessoryState;
use sov_schema_db::rocksdb::WriteBatch;
use sov_schema_db::Schema;
use tracing::debug;

use super::versioned::delete_versions_above;

/// Rollback native DB
pub(crate) fn rollback_native_db(
    native_db: Arc<sov_schema_db::DB>,
    target_version: u64,
) -> anyhow::Result<()> {
    debug!(
        "Rolling back native DB, down to L2 block {}",
        target_version
    );

    // The version value is always ahead of block number by one.
    let cf_handle = native_db.get_cf_handle(ModuleAccessoryState::COLUMN_FAMILY_NAME)?;
    let mut batch = WriteBatch::default();
    let deletions = delete_versions_above(&native_db, cf_handle, target_version, &mut batch)?;

    native_db.write(batch)?;
    native_db.flush()?;

    debug!("Rolled back {} native DB records", deletions);

    Ok(())
}
