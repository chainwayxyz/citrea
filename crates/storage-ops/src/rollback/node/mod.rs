use sov_db::schema::types::SlotNumber;
use sov_schema_db::schema::KeyCodec;
use sov_schema_db::{Schema, DB};

pub(super) mod batch_prover;
pub(super) mod fullnode;
pub(super) mod light_client;
pub(super) mod sequencer;

/// Returns the slots above `l1_target` that the slot-keyed table `T` holds.
///
/// Slot-keyed ledger tables use the borsh key codec, which encodes integers as little-endian, so
/// RocksDB does not order their keys by slot number. Walking such a table backwards and stopping
/// at the first slot at or below the target skips slots, so the whole table is scanned.
fn slots_above<T>(ledger_db: &DB, l1_target: u64) -> anyhow::Result<Vec<SlotNumber>>
where
    T: Schema<Key = SlotNumber>,
    SlotNumber: KeyCodec<T>,
{
    let mut iter = ledger_db.iter::<T>()?;
    iter.seek_to_first();

    let mut slots = vec![];
    for record in iter {
        let slot = record?.key;
        if slot.0 > l1_target {
            slots.push(slot);
        }
    }

    Ok(slots)
}
