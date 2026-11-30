use sov_db::schema::tables::SlotByHash;
use sov_db::schema::types::SlotNumber;
use sov_schema_db::rocksdb::ReadOptions;
use sov_schema_db::schema::{KeyCodec, KeyDecoder};
use sov_schema_db::{Schema, DB};

pub(super) mod batch_prover;
pub(super) mod fullnode;
pub(super) mod light_client;
pub(super) mod sequencer;

/// Returns the slots above `l1_target` that the slot-keyed table `T` holds.
///
/// The borsh key codec encodes slots little-endian, so RocksDB does not order these tables by slot
/// and the whole table is scanned.
fn slots_above<T>(ledger_db: &DB, l1_target: u64) -> anyhow::Result<Vec<SlotNumber>>
where
    T: Schema<Key = SlotNumber>,
    SlotNumber: KeyCodec<T>,
{
    keys_matching::<T>(ledger_db, |slot| slot.0 > l1_target)
}

/// Returns the keys of `T` that `matches` selects, scanning the whole table.
///
/// Only the keys are decoded, so rows whose values the current release can no longer decode, such
/// as the proving sessions stored before the SP1 migration, are still rolled back.
fn keys_matching<T>(
    ledger_db: &DB,
    matches: impl Fn(&T::Key) -> bool,
) -> anyhow::Result<Vec<T::Key>>
where
    T: Schema,
    T::Key: KeyCodec<T>,
{
    let cf_handle = ledger_db.get_cf_handle(T::COLUMN_FAMILY_NAME)?;

    // Keep large values, such as proofs, out of the block cache.
    let mut read_opts = ReadOptions::default();
    read_opts.fill_cache(false);
    let mut rows = ledger_db.raw_iter_cf_opt(cf_handle, read_opts);
    rows.seek_to_first();

    let mut keys = vec![];
    while let Some(key) = rows.key() {
        let key = <T::Key as KeyDecoder<T>>::decode_key(key)?;
        if matches(&key) {
            keys.push(key);
        }
        rows.next();
    }
    rows.status()?;

    Ok(keys)
}

/// Returns the hash of every L1 block above `l1_target` that `SlotByHash` holds, including blocks
/// that share a height after an L1 reorg.
fn slot_hashes_above(ledger_db: &DB, l1_target: u64) -> anyhow::Result<Vec<[u8; 32]>> {
    let mut iter = ledger_db.iter::<SlotByHash>()?;
    iter.seek_to_first();

    let mut hashes = vec![];
    for record in iter {
        let record = record?;
        if record.value.0 > l1_target {
            hashes.push(record.key);
        }
    }

    Ok(hashes)
}
