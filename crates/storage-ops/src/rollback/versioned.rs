use sov_schema_db::rocksdb::{ColumnFamily, ReadOptions, WriteBatch};
use sov_schema_db::DB;

/// How many versions of a key up to the target the scan steps over before it seeks past the rest.
/// A seek costs about as much as stepping over dozens of rows, so most keys, which have a few
/// versions, are cheaper to step over, while the keys that many blocks write are skipped in one
/// seek. Higher values speed up keys with a few versions and slow down keys with many.
const STEPS_BEFORE_SEEK: usize = 8;

/// Adds the deletion of every row of `cf_handle` whose version is above `target_version` to
/// `batch`, and returns how many there are.
///
/// `JmtValues` and `ModuleAccessoryState` key a row by the borsh-encoded key followed by the
/// big-endian version, so the versions of a key are adjacent and ascending, and the rows written
/// after the target are spread over the whole table. The scan reads the keys in place and never
/// the values.
pub(crate) fn delete_versions_above(
    db: &DB,
    cf_handle: &ColumnFamily,
    target_version: u64,
    batch: &mut WriteBatch,
) -> anyhow::Result<u64> {
    let Some(first_discarded_version) = target_version.checked_add(1) else {
        return Ok(0);
    };

    let mut read_opts = ReadOptions::default();
    // The scan reads each block once, so caching its blocks would only evict others.
    read_opts.fill_cache(false);
    read_opts.set_readahead_size(2 << 20);
    let mut rows = db.raw_iter_cf_opt(cf_handle, read_opts);
    rows.seek_to_first();

    let mut deletions = 0;
    let mut kept_key = Vec::new();
    let mut kept_versions = 0;
    let mut seek_key = Vec::new();
    while let Some(row_key) = rows.key() {
        let (key, version) = split_versioned_key(row_key)?;

        if version > target_version {
            batch.delete_cf(cf_handle, row_key);
            deletions += 1;
            rows.next();
            continue;
        }

        if key == kept_key.as_slice() {
            kept_versions += 1;
        } else {
            kept_key.clear();
            kept_key.extend_from_slice(key);
            kept_versions = 1;
        }

        if kept_versions < STEPS_BEFORE_SEEK {
            rows.next();
        } else {
            seek_key.clear();
            seek_key.extend_from_slice(key);
            seek_key.extend_from_slice(&first_discarded_version.to_be_bytes());
            rows.seek(&seek_key);
            kept_versions = 0;
        }
    }
    rows.status()?;

    Ok(deletions)
}

/// Splits a row key into the borsh-encoded key and the version that follows it.
fn split_versioned_key(row_key: &[u8]) -> anyhow::Result<(&[u8], u64)> {
    let (key, version) = row_key
        .split_last_chunk::<8>()
        .filter(|(key, _)| {
            key.split_first_chunk::<4>()
                .is_some_and(|(len, _)| u32::from_le_bytes(*len) as usize == key.len() - 4)
        })
        .ok_or_else(|| anyhow::anyhow!("Invalid versioned key {row_key:?}"))?;
    Ok((key, u64::from_be_bytes(*version)))
}
