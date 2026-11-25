//! Offchain storage format of contract code.
//!
//! Node databases and batch-proof witnesses store `Evm::offchain_code` values in the BCS layout
//! of revm 21's `Bytecode`. The layout includes legacy code with 33 zero bytes of padding and a
//! jump table spanning the padded code, an unused EOF variant, and EIP-7702 delegation values.
//! `StoredBytecode` defines that layout independently of revm so upgrades keep existing
//! databases and witnesses readable.
//!
//! The golden vectors in `tests/encoding_golden.json` pin the encoding.

use alloy_primitives::{Address, Bytes};
use revm::bytecode::eip7702::{EIP7702_MAGIC_BYTES, EIP7702_VERSION};
use revm::bytecode::{Bytecode, JumpTable};
use serde::{Deserialize, Serialize};

/// Number of zero bytes appended to legacy code.
const LEGACY_PADDING: usize = 33;

/// `core::any::type_name::<bitvec::order::Lsb0>()`, which bitvec writes as the bit order of a
/// serialized `BitVec`.
const LSB0_ORDER: &str = "bitvec::order::Lsb0";

/// Contract code in its offchain storage format.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoredBytecode {
    /// Legacy code with its jump-destination analysis.
    LegacyAnalyzed(StoredLegacyBytecode),
    /// Reserved for EOF. Citrea never enabled EOF and rejects this variant on decode.
    Eof(Unsupported),
    /// EIP-7702 delegation designator.
    Eip7702(StoredEip7702Bytecode),
}

/// Legacy code, laid out like revm 21's `LegacyAnalyzedBytecode`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredLegacyBytecode {
    /// The original code followed by [`LEGACY_PADDING`] zero bytes.
    bytecode: Bytes,
    /// Length of the original code.
    original_len: u64,
    /// Valid jump destinations, one bit per byte of `bytecode`.
    jump_table: StoredJumpTable,
}

/// A `bitvec::BitVec<u8, Lsb0>` in bitvec 1.0's serde layout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StoredJumpTable {
    order: String,
    head: StoredBitIdx,
    bits: u64,
    data: Vec<u8>,
}

/// The register width and first live bit index from bitvec's `BitIdx<u8>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StoredBitIdx {
    width: u8,
    index: u8,
}

/// EIP-7702 delegation, laid out like revm 21's `Eip7702Bytecode`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEip7702Bytecode {
    delegated_address: Address,
    version: u8,
    raw: Bytes,
}

/// A variant payload that cannot be constructed or decoded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Unsupported {}

/// The stored value fails the format checks for conversion to runtime bytecode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MalformedBytecode;

impl StoredBytecode {
    /// Returns the offchain form of runtime code.
    pub fn from_runtime(code: &Bytecode) -> Self {
        let original = code.original_byte_slice();
        if code.is_eip7702() {
            return Self::Eip7702(StoredEip7702Bytecode {
                delegated_address: Address::from_slice(&original[3..]),
                version: EIP7702_VERSION,
                raw: code.original_bytes(),
            });
        }

        let len = original.len();
        let mut padded = Vec::with_capacity(len + LEGACY_PADDING);
        padded.extend_from_slice(original);
        padded.resize(len + LEGACY_PADDING, 0);

        // revm analyzes the unpadded code. The zero padding adds no jump destinations.
        let bits = len + LEGACY_PADDING;
        let mut data = vec![0u8; bits.div_ceil(8)];
        if let Some(table) = code.legacy_jump_table() {
            let live = &table.as_slice()[..len.div_ceil(8)];
            data[..live.len()].copy_from_slice(live);
            // Clear any bits at or past `len` in the last live byte.
            if !len.is_multiple_of(8) {
                data[len / 8] &= (1u8 << (len % 8)) - 1;
            }
        }

        Self::LegacyAnalyzed(StoredLegacyBytecode {
            bytecode: padded.into(),
            original_len: len as u64,
            jump_table: StoredJumpTable {
                order: LSB0_ORDER.to_owned(),
                head: StoredBitIdx { width: 8, index: 0 },
                bits: bits as u64,
                data,
            },
        })
    }

    /// Returns the bytes the code hash commits to, without trusting any derived field.
    pub fn committed_bytes(&self) -> Option<Bytes> {
        match self {
            Self::LegacyAnalyzed(legacy) => {
                let len = usize::try_from(legacy.original_len).ok()?;
                (len <= legacy.bytecode.len()).then(|| legacy.bytecode.slice(..len))
            }
            Self::Eof(never) => match *never {},
            Self::Eip7702(eip7702) => Some(eip7702.raw.clone()),
        }
    }

    /// Rebuilds runtime code from a stored value without re-analysing it.
    ///
    /// Use values with the layout produced by [`Self::from_runtime`]. This conversion checks
    /// the padding and jump table layout for memory safety. Before converting values read from
    /// storage, `verify_code` checks the code hash and analyzes the bytecode again to verify
    /// the jump destinations.
    pub fn to_runtime(&self) -> Result<Bytecode, MalformedBytecode> {
        match self {
            Self::LegacyAnalyzed(legacy) => {
                let len = usize::try_from(legacy.original_len).map_err(|_| MalformedBytecode)?;
                let bits = len.checked_add(LEGACY_PADDING).ok_or(MalformedBytecode)?;
                let table = &legacy.jump_table;
                let canonical_shape = legacy.bytecode.len() == bits
                    && legacy.bytecode[len..].iter().all(|b| *b == 0)
                    && table.bits == bits as u64
                    && table.data.len() == bits.div_ceil(8)
                    && table.head == StoredBitIdx { width: 8, index: 0 }
                    && table.order == LSB0_ORDER;
                if !canonical_shape {
                    return Err(MalformedBytecode);
                }
                if len == 0 {
                    return Ok(Bytecode::new());
                }
                let jump_table = JumpTable::from_slice(&table.data, bits);
                // SAFETY: the code is followed by 33 zero bytes, which covers the longest
                // immediate revm can read past the end of the code (a trailing PUSH32) plus a
                // final STOP, and the jump table covers every byte of `bytecode`.
                Ok(unsafe { Bytecode::new_analyzed(legacy.bytecode.clone(), len, jump_table) })
            }
            Self::Eof(never) => match *never {},
            Self::Eip7702(eip7702) => {
                let code = Bytecode::new_eip7702_raw(eip7702.raw.clone())
                    .map_err(|_| MalformedBytecode)?;
                (eip7702.version == EIP7702_VERSION
                    && eip7702.raw.starts_with(EIP7702_MAGIC_BYTES)
                    && eip7702.delegated_address.as_slice() == &eip7702.raw[3..])
                    .then_some(code)
                    .ok_or(MalformedBytecode)
            }
        }
    }
}

#[cfg(test)]
impl StoredBytecode {
    /// Builds a legacy value from arbitrary parts, as a forged witness or database entry could.
    pub(crate) fn forge_legacy(bytecode: Bytes, original_len: u64, jump_table: Vec<u8>) -> Self {
        let bits = bytecode.len() as u64;
        Self::LegacyAnalyzed(StoredLegacyBytecode {
            bytecode,
            original_len,
            jump_table: StoredJumpTable {
                order: LSB0_ORDER.to_owned(),
                head: StoredBitIdx { width: 8, index: 0 },
                bits,
                data: jump_table,
            },
        })
    }

    /// Builds an EIP-7702 value from arbitrary parts.
    pub(crate) fn forge_eip7702(delegated_address: Address, version: u8, raw: Bytes) -> Self {
        Self::Eip7702(StoredEip7702Bytecode {
            delegated_address,
            version,
            raw,
        })
    }

    /// The padded code and raw jump table of a legacy value.
    pub(crate) fn legacy_parts(&self) -> Option<(&Bytes, &[u8])> {
        match self {
            Self::LegacyAnalyzed(legacy) => Some((&legacy.bytecode, &legacy.jump_table.data)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use revm::bytecode::opcode::{JUMPDEST, PUSH1, PUSH32, STOP};

    use super::*;

    #[test]
    fn eof_values_do_not_decode() {
        // The decoder rejects variant 1 (EOF) regardless of its payload.
        for bytes in [vec![1u8], vec![1, 0, 0, 0], vec![1; 64]] {
            assert!(bcs::from_bytes::<StoredBytecode>(&bytes).is_err());
        }
    }

    #[test]
    fn runtime_roundtrip_keeps_code_and_jump_destinations() {
        for raw in [
            vec![],
            vec![STOP],
            vec![PUSH1, JUMPDEST, JUMPDEST, STOP],
            vec![JUMPDEST, PUSH32, 1],
            vec![JUMPDEST; 40],
            hex::decode("ef01001111111111111111111111111111111111111111").unwrap(),
        ] {
            let code = Bytecode::new_raw(raw.clone().into());
            let stored = StoredBytecode::from_runtime(&code);
            assert_eq!(stored.committed_bytes(), Some(Bytes::copy_from_slice(&raw)));
            let restored = stored.to_runtime().unwrap();
            assert_eq!(restored.original_byte_slice(), &raw[..]);
            assert_eq!(restored.is_eip7702(), code.is_eip7702());
            if let Some(table) = code.legacy_jump_table() {
                let restored_table = restored.legacy_jump_table().unwrap();
                for pc in 0..raw.len() + LEGACY_PADDING {
                    assert_eq!(restored_table.is_valid(pc), table.is_valid(pc), "pc {pc}");
                }
            }
        }
    }

    #[test]
    fn to_runtime_rejects_short_padding() {
        let honest = StoredBytecode::from_runtime(&Bytecode::new_raw(vec![PUSH32].into()));
        let (bytecode, table) = honest.legacy_parts().unwrap();
        // Drop the padding a trailing PUSH32 reads into.
        let short = StoredBytecode::forge_legacy(bytecode.slice(..2), 1, table[..1].to_vec());
        assert_eq!(short.to_runtime(), Err(MalformedBytecode));
    }
}
