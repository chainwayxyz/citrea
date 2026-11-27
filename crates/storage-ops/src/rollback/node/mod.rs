use sov_db::schema::tables::SlotByHash;
use sov_db::schema::types::SlotNumber;
use sov_schema_db::schema::{KeyCodec, KeyDecoder};
use sov_schema_db::{Schema, DB};

pub(super) mod batch_prover;
pub(super) mod fullnode;
pub(super) mod light_client;
pub(super) mod sequencer;

/// Returns the slots above `l1_target` that the slot-keyed table `T` holds.
///
/// Most slot-keyed ledger tables use the borsh key codec, which encodes integers as little-endian,
/// so RocksDB does not order their keys by slot number. Walking such a table backwards and stopping
/// at the first slot at or below the target skips slots, so the whole table is scanned.
///
/// Only the keys are decoded, so rows whose values the current release can no longer decode, such
/// as the proving sessions stored before the SP1 migration, are still rolled back.
fn slots_above<T>(ledger_db: &DB, l1_target: u64) -> anyhow::Result<Vec<SlotNumber>>
where
    T: Schema<Key = SlotNumber>,
    SlotNumber: KeyCodec<T>,
{
    keys_above::<T>(ledger_db, l1_target, |slot| slot.0)
}

/// Returns the keys of `T` whose L1 height, as `l1_height_of` reads it from the key, is above
/// `l1_target`. Like [`slots_above`], it scans the whole table and decodes only the keys.
fn keys_above<T>(
    ledger_db: &DB,
    l1_target: u64,
    l1_height_of: impl Fn(&T::Key) -> u64,
) -> anyhow::Result<Vec<T::Key>>
where
    T: Schema,
    T::Key: KeyCodec<T>,
{
    let cf_handle = ledger_db.get_cf_handle(T::COLUMN_FAMILY_NAME)?;

    let mut keys = vec![];
    for record in ledger_db.iter_cf(cf_handle, None) {
        let (key, _) = record?;
        let key = <T::Key as KeyDecoder<T>>::decode_key(&key)?;
        if l1_height_of(&key) > l1_target {
            keys.push(key);
        }
    }

    Ok(keys)
}

/// Returns the hash of every L1 block above `l1_target` that `SlotByHash` holds.
///
/// After an L1 reorg several blocks share a height, so a height-to-hash map would keep only one of
/// them.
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
